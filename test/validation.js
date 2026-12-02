/* global describe, it, before */
/*
  Input validation required by the BBS draft: public keys (octets_to_pubkey),
  signatures (octets_to_signature), proofs (octets_to_proof), disclosed
  indexes, generator counts, and verifying the signature before ProofGen.
  Invalid inputs to verify and proofVerify return false; invalid inputs to
  sign and proofGen throw.
*/
import {API_ID_BBS_SHA, bytesToHex, concat, hexToBytes, messages_to_scalars,
  octets_to_pubkey, prepareGenerators, proofGen, proofVerify, sign, verify}
  from '../lib/BBS.js';
import {assert} from 'chai';
import {bls12_381 as bls} from '@noble/curves/bls12-381.js';
import {readFile} from 'fs/promises';

const api_id = API_ID_BBS_SHA;
const PATH = './test/fixture_data/bls12-381-sha-256/';
// 10 messages
const sigBundle = JSON.parse(await readFile(PATH +
  'signature/signature004.json'));
// 10 messages, disclosed indexes [0, 2, 4, 6]
const proofBundle = JSON.parse(await readFile(PATH + 'proof/proof003.json'));

const r = bls.fields.Fr.ORDER;
const identityG1 = bls.G1.Point.ZERO.toBytes(true);
const identityG2 = bls.G2.Point.ZERO.toBytes(true);
const scalarBytes = n => hexToBytes(n.toString(16).padStart(64, '0'));

// Replace length bytes of octets starting at index
function splice(octets, index, bytes) {
  const out = octets.slice();
  out.set(bytes, index);
  return out;
}

async function rejects(promise) {
  try {
    await promise;
  } catch(err) {
    return err;
  }
  assert.fail('expected an error');
}

describe('Input validation ' + api_id, function() {
  let gens; let PK; let header; let signature; let msgScalars;
  let proof; let ph; let disclosedIndexes; let disclosedScalars;
  before(async function() {
    gens = await prepareGenerators(20, api_id);
    PK = hexToBytes(sigBundle.signerKeyPair.publicKey);
    header = hexToBytes(sigBundle.header);
    signature = hexToBytes(sigBundle.signature);
    msgScalars = await messages_to_scalars(
      sigBundle.messages.map(m => hexToBytes(m)), api_id);
    proof = hexToBytes(proofBundle.proof);
    ph = hexToBytes(proofBundle.presentationHeader);
    disclosedIndexes = proofBundle.disclosedIndexes;
    disclosedScalars = await messages_to_scalars(proofBundle.messages
      .filter((m, i) => disclosedIndexes.includes(i))
      .map(m => hexToBytes(m)), api_id);
    // Sanity check: the unmodified inputs are valid
    assert.isTrue(await verify(PK, signature, header, msgScalars, gens,
      api_id));
    assert.isTrue(await proofVerify(hexToBytes(proofBundle.signerPublicKey),
      proof, hexToBytes(proofBundle.header), ph, disclosedScalars,
      disclosedIndexes, gens, api_id));
  });

  describe('octets_to_pubkey', function() {
    it('accepts a valid public key', function() {
      assert.equal(bytesToHex(octets_to_pubkey(PK).toBytes(true)),
        sigBundle.signerKeyPair.publicKey);
    });
    it('rejects the identity point', function() {
      assert.throws(() => octets_to_pubkey(identityG2), TypeError);
    });
    it('rejects bytes that are not a G2 point', function() {
      assert.throws(() => octets_to_pubkey(new Uint8Array(96).fill(0xaa)),
        TypeError);
      assert.throws(() => octets_to_pubkey(PK.slice(0, 95)), TypeError);
    });
  });

  describe('verify', function() {
    it('rejects a signature for the identity public key', async function() {
      // With SK = 0 the public key is the identity point, and without the
      // identity check this signature verifies for any messages.
      const forged = await sign(0n, identityG2, header, msgScalars, gens,
        api_id);
      assert.isFalse(await verify(identityG2, forged, header, msgScalars,
        gens, api_id));
    });
    it('rejects A equal to the identity point', async function() {
      const bad = splice(signature, 0, identityG1);
      assert.isFalse(await verify(PK, bad, header, msgScalars, gens, api_id));
    });
    it('rejects e = 0 and e >= r', async function() {
      for(const e of [0n, r, r + 1n]) {
        const bad = splice(signature, 48, scalarBytes(e));
        assert.isFalse(await verify(PK, bad, header, msgScalars, gens,
          api_id));
      }
    });
    it('rejects a signature of the wrong length', async function() {
      assert.isFalse(await verify(PK, signature.slice(0, 79), header,
        msgScalars, gens, api_id));
    });
    it('rejects an invalid public key', async function() {
      assert.isFalse(await verify(new Uint8Array(96).fill(0xaa), signature,
        header, msgScalars, gens, api_id));
    });
  });

  describe('proofVerify', function() {
    let proofPK; let proofHeader;
    before(function() {
      proofPK = hexToBytes(proofBundle.signerPublicKey);
      proofHeader = hexToBytes(proofBundle.header);
    });
    const check = (p, idxs = disclosedIndexes, pk = proofPK) =>
      proofVerify(pk, p, proofHeader, ph, disclosedScalars, idxs, gens,
        api_id);

    it('rejects Abar, Bbar or D equal to the identity point', async function() {
      for(const i of [0, 1, 2]) {
        assert.isFalse(await check(splice(proof, 48 * i, identityG1)));
      }
    });
    it('rejects zero scalars', async function() {
      // e^, r1^, r3^, the first m^, and c (the last scalar)
      for(const offset of [144, 176, 208, 240, proof.length - 32]) {
        assert.isFalse(await check(splice(proof, offset, scalarBytes(0n))));
      }
    });
    it('rejects disclosed indexes out of range or out of order',
      async function() {
        for(const idxs of [[0, 2, 4, 10], [-1, 2, 4, 6], [2, 0, 4, 6],
          [0, 2, 2, 6], [0, 2, 4, 6.5]]) {
          assert.isFalse(await check(proof, idxs));
        }
      });
    it('rejects a proof needing more generators than given', async function() {
      // Extra non-zero scalars make U, and so L, larger than the generators
      const extra = new Uint8Array(32 * 30).fill(1);
      assert.isFalse(await check(concat(proof, extra)));
    });
    it('rejects the identity public key', async function() {
      assert.isFalse(await check(proof, disclosedIndexes, identityG2));
    });
  });

  describe('proofGen', function() {
    const gen = (idxs, sig = signature, opts = []) => proofGen(PK, sig,
      header, ph, msgScalars, idxs, gens, api_id, ...opts);

    it('rejects disclosed indexes out of range or out of order',
      async function() {
        for(const idxs of [[0, 10], [-1, 2], [2, 0], [1, 1], [0.5], '0']) {
          const err = await rejects(gen(idxs));
          assert.instanceOf(err, TypeError);
          assert.include(err.message, 'disclosed_indexes');
        }
      });
    it('rejects an invalid signature', async function() {
      // Valid encoding, but signed over different messages
      const other = await sign(1n, PK, header, msgScalars, gens, api_id);
      const err = await rejects(gen([0, 1], other));
      assert.include(err.message, 'invalid signature');
    });
    it('rejects too few generators', async function() {
      const few = {P1: gens.P1, generators: gens.generators.slice(0, 10)};
      const err = await rejects(proofGen(PK, signature, header, ph,
        msgScalars, [0], few, api_id));
      assert.include(err.message, 'not enough generators');
    });
    it('skips signature verification when asked', async function() {
      const p = await gen([0, 3], signature, [undefined, false]);
      assert.isTrue(await proofVerify(PK, p, header, ph,
        [msgScalars[0], msgScalars[3]], [0, 3], gens, api_id));
    });
  });

  describe('sign', function() {
    it('needs L + 1 generators', async function() {
      const SK = hexToBytes(sigBundle.signerKeyPair.secretKey);
      const few = {P1: gens.P1, generators: gens.generators.slice(0, 10)};
      const err = await rejects(sign(SK, PK, header, msgScalars, few, api_id));
      assert.include(err.message, 'not enough generators');
      const enough = {P1: gens.P1, generators: gens.generators.slice(0, 11)};
      const sig = await sign(SK, PK, header, msgScalars, enough, api_id);
      assert.equal(bytesToHex(sig), sigBundle.signature);
    });
  });
});
