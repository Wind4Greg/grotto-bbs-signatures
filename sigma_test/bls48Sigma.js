/* global describe, it, before, TextDecoder, TextEncoder */
/* eslint-disable max-len */
/* The experimental Sigma ciphersuite sigma-proofs_Shake256_BLS48581
   (lib/Sigma.js), and Blind BBS (lib/BlindSigma.js) and pseudonyms
   (lib/PseudonymSigma.js) running on it for BLS48-581 api_ids.
   No draft defines this suite, so there are no test vectors: these check the
   SHAKE256 duplex sponge against SHAKE256 itself, sizes, round trips,
   determinism with the seeded test PRNG, and rejection of altered inputs. */
import {API_ID_BBS_BLS48_SHAKE, API_ID_BLIND_BBS_SHAKE,
  API_ID_PSEUDONYM_BBS_SHAKE, API_ID_BLIND_BBS_BLS48_SHAKE as BLIND_ID,
  calculate_random_scalars, getSuite, hexToBytes, keyGen,
  API_ID_PSEUDONYM_BBS_BLS48_SHAKE as NYM_ID, os2ip, prepareGenerators,
  publicFromPrivate} from '../lib/BBS.js';
import {BlindProofGen, BlindProofVerify, BlindSign, BlindVerify, calcM, Commit,
  commitTag, deserialize_and_validate_commit, octets_to_proof, proofTag}
  from '../lib/BlindSigma.js';
import {BlindSignWithNym, CommitWithNym, nymProofTag, ProofGenWithNym,
  ProofVerifyWithNym, VerifyFinalizeWithNym} from '../lib/PseudonymSigma.js';
import {concatBytes, SIGMA_BLS12381, SIGMA_BLS48581, sigmaSuite}
  from '../lib/Sigma.js';
import {assert} from 'chai';
import {shake256} from '@noble/hashes/sha3.js';

const te = new TextEncoder();
const S48 = SIGMA_BLS48581;
const ikm = hexToBytes('746869732d49532d6a7573742d616e2d546573742d494b4d2d746f2d67656e65726174652d246528724074232d6b6579');
const header = te.encode('header');
const ph = te.encode('presentation header');
const msg = s => ['HASH', te.encode(s)];
const messages = ['given name', 'family name', 'birth date', 'country'].map(msg);
const blindMessages = ['prover secret 1', 'prover secret 2'].map(msg);
const L = messages.length;
const M = blindMessages.length;
const flip = (bytes, i) => {
  const out = bytes.slice();
  out[i] ^= 1;
  return out;
};
// Deterministic rand_scalars for repeatable proofs.
const fixedScalars = order => count =>
  Array.from({length: count}, (_, i) => (BigInt(i) * 0x1234567n + 99n) % order);

describe('Sigma suite sigma-proofs_Shake256_BLS48581', function() {
  this.timeout(600000);
  it('has the BLS48-581 parameters', function() {
    assert.equal(S48.id, 'sigma-proofs_Shake256_BLS48581');
    assert.equal(S48.NE, 73);
    assert.equal(S48.NS, 65);
    // Ns + 32 bytes: the same 97 bytes as BBS's expand_len for BLS48-581
    assert.equal(S48.FIELD_BYTES, 97);
    assert.equal(S48.FIELD_BYTES, getSuite(BLIND_ID).EXPAND_LEN);
    assert.equal(S48.ORDER, getSuite(BLIND_ID).rPrimeOrder);
    assert.equal(SIGMA_BLS12381.FIELD_BYTES, 48);
  });
  it('is selected for BLS48-581 api_ids only', function() {
    for(const id of [API_ID_BBS_BLS48_SHAKE, BLIND_ID, NYM_ID,
      'BLIND_' + BLIND_ID]) {
      assert.strictEqual(sigmaSuite(id), S48);
    }
    for(const id of [API_ID_BLIND_BBS_SHAKE, API_ID_PSEUDONYM_BBS_SHAKE]) {
      assert.strictEqual(sigmaSuite(id), SIGMA_BLS12381);
    }
    assert.throws(() => sigmaSuite('BBS_unknown_'), /unsupported/);
  });
  it('the duplex sponge is SHAKE256 over session_id || 0^(136 - 32) || input', function() {
    const sid = Uint8Array.from({length: 32}, (_, i) => i);
    const pad = new Uint8Array(136 - 32);
    const x = te.encode('first input');
    const y = te.encode('second input');
    const ds = new S48.DuplexSponge(sid);
    ds.absorb(x);
    const a = ds.squeeze(40);
    const b = ds.squeeze(100);
    const ref = shake256(concatBytes(sid, pad, x), {dkLen: 140});
    assert.deepEqual(a, ref.slice(0, 40));
    assert.deepEqual(b, ref.slice(40, 140));
    // Absorbing after a squeeze restarts the output stream.
    ds.absorb(y);
    assert.deepEqual(ds.squeeze(50),
      shake256(concatBytes(sid, pad, x, y), {dkLen: 50}));
    // Different from the SHAKE128 suite's sponge on the same input
    const ds128 = new SIGMA_BLS12381.DuplexSponge(sid);
    ds128.absorb(x);
    assert.notDeepEqual(ds128.squeeze(40), a);
  });
  it('session IDs and scalars use the suite sponge and 97-byte decoding', function() {
    const sid = S48.deriveSessionId('tag');
    assert.equal(sid.length, 32);
    assert.notDeepEqual(sid, SIGMA_BLS12381.deriveSessionId('tag'));
    assert.throws(() => S48.decodeScalar(new Uint8Array(81)), /expects 97 bytes/);
    const big = new Uint8Array(97).fill(0xff);
    assert.isTrue(S48.decodeScalar(big) < S48.ORDER);
    const rng = S48.testDRNG('prng');
    const k = [rng(), rng()];
    assert.isTrue(k.every(v => v < S48.ORDER));
    assert.notEqual(k[0], k[1]);
    assert.deepEqual([S48.testDRNG('prng')(), S48.testDRNG('prng')()], [k[0], k[0]]);
  });
  it('scalar and element codecs use 65 and 73 bytes', function() {
    const s = S48.ORDER - 1n;
    const enc = S48.serializeScalars([s, 1n]);
    assert.equal(enc.length, 130);
    assert.deepEqual(S48.deserializeScalars(enc), [s, 1n]);
    assert.throws(() => S48.serializeScalars([S48.ORDER]), /range/);
    const nonCanonical = S48.serializeScalars([0n]);
    nonCanonical.set(S48.serializeScalars([S48.ORDER - 1n]));
    nonCanonical[64] += 1; // ORDER itself
    assert.throws(() => S48.deserializeScalars(nonCanonical), /non-canonical/);
    const P = S48.Point.BASE.multiply(5n);
    const pts = S48.serializeElements([P, S48.Point.ZERO]);
    assert.equal(pts.length, 146);
    const [P2, Z] = S48.deserializeElements(pts);
    assert.isTrue(P2.equals(P) && Z.equals(S48.Point.ZERO));
    // A BLS12-381 element is not a BLS48-581 element
    assert.throws(() => S48.deserializeElements(
      SIGMA_BLS12381.serializeElements([SIGMA_BLS12381.Point.BASE])));
  });
  // DLEQ: X = x * G, Y = x * H
  const dleq = x => {
    const H = S48.Point.BASE.multiply(7n);
    const inst = new S48.LinearRelation();
    const iH = inst.addElement(H);
    const iX = inst.addElement(S48.Point.BASE.multiply(x));
    const iY = inst.addElement(H.multiply(x));
    inst.addEquation([[iX]], [[0, 1]]);
    inst.addEquation([[iY]], [[0, iH]]);
    return inst;
  };
  it('compact and batchable proofs verify, and altered ones do not', function() {
    const x = 123456789n;
    const inst = dleq(x);
    const compact = S48.proveCompact('dleq', inst, [x]);
    assert.equal(compact.length, 2 * 65);
    assert.isTrue(S48.verifyCompact('dleq', inst, compact));
    assert.isFalse(S48.verifyCompact('other', inst, compact));
    assert.isFalse(S48.verifyCompact('dleq', inst, flip(compact, 129)));
    assert.isFalse(S48.verifyCompact('dleq', dleq(x + 1n), compact));
    const batch = S48.proveBatchable('dleq', inst, [x]);
    assert.equal(batch.length, 2 * 73 + 65);
    assert.isTrue(S48.verifyBatchable('dleq', inst, batch));
    assert.isFalse(S48.verifyBatchable('dleq', inst, flip(batch, 200)));
    // A wrong witness does not give a valid proof
    assert.isFalse(S48.verifyCompact('dleq', inst,
      S48.proveCompact('dleq', inst, [x + 1n])));
  });
  it('proofs are deterministic given the nonces', function() {
    const inst = dleq(42n);
    const a = S48.proveCompact('dleq', inst, [42n], S48.testDRNG('n'));
    const b = S48.proveCompact('dleq', inst, [42n], S48.testDRNG('n'));
    assert.deepEqual(a, b);
  });
  it('the linear relation serializes with 65-byte scalars and 73-byte elements', function() {
    const inst = dleq(5n);
    const enc = S48.serializeLinearRelation(inst);
    // 4 + per equation (4 + (4 + 65) + 4 + (4 + 4 + 65)) + 3 elements
    assert.equal(enc.length, 4 + 2 * (4 + 69 + 4 + 73) + 3 * 73);
    assert.deepEqual(S48.serializeLinearRelation(
      S48.deserializeLinearRelation(enc)), enc);
  });
});

describe('Blind BBS with Sigma proofs over BLS48-581 (' + BLIND_ID + ')', function() {
  this.timeout(600000);
  const P = 73;
  const S = 65;
  let SK; let PK; let commitWithProof; let secretProverBlind; let sig;
  before(async function() {
    const skBytes = await keyGen(ikm, te.encode('key info'), '', BLIND_ID);
    PK = publicFromPrivate(skBytes, BLIND_ID);
    SK = os2ip(skBytes);
    [commitWithProof, secretProverBlind] = await Commit(blindMessages, BLIND_ID);
    sig = await BlindSign(SK, PK, commitWithProof, header, messages, BLIND_ID);
  });
  it('tags name the SHAKE256 suite', function() {
    const tail = t => new TextDecoder().decode(t);
    assert.include(tail(commitTag(BLIND_ID)), 'COMMIT_CMPT-with-sigma-proofs_Shake256_BLS48581');
    assert.include(tail(proofTag(BLIND_ID, ph)), 'BLINDPROOF_CMPT-with-sigma-proofs_Shake256_BLS48581-');
    assert.include(tail(commitTag(API_ID_BLIND_BBS_SHAKE)), 'sigma-proofs_Shake128_BLS12381');
  });
  it('commitment with proof: C || challenge || M + 1 responses', async function() {
    assert.equal(commitWithProof.length, P + (M + 2) * S);
    assert.equal(calcM(commitWithProof, BLIND_ID), M);
    assert.isTrue(secretProverBlind < S48.ORDER);
    const blindGens = await prepareGenerators(M + 1, 'BLIND_' + BLIND_ID);
    const C = deserialize_and_validate_commit(commitWithProof, blindGens, BLIND_ID);
    assert.equal(C.toBytes(true).length, P);
    assert.throws(() => deserialize_and_validate_commit(
      flip(commitWithProof, P + 3), blindGens, BLIND_ID));
    assert.throws(() => deserialize_and_validate_commit(
      flip(commitWithProof, commitWithProof.length - 1), blindGens, BLIND_ID));
  });
  it('commitments are deterministic given the scalars and nonces', async function() {
    const run = () => Commit(blindMessages, BLIND_ID, fixedScalars(S48.ORDER),
      S48.testDRNG('commit nonces'));
    const [a] = await run();
    const [b] = await run();
    assert.deepEqual(a, b);
  });
  it('blind signature verifies', async function() {
    assert.equal(sig.length, P + S);
    assert.isTrue(await BlindVerify(PK, sig, header, messages, blindMessages,
      secretProverBlind, BLIND_ID));
  });
  it('proof with disclosure and committed disclosure', async function() {
    const disclosures = ['DISCLOSE', 'HIDE', 'COMMIT', 'DISCLOSE'];
    const blindDisclosures = ['DISCLOSE', 'COMMIT'];
    const [proof, addZkpInfo] = await BlindProofGen(PK, sig, header, ph,
      messages, blindMessages, disclosures, blindDisclosures,
      secretProverBlind, BLIND_ID);
    // 7 signed scalars (4 signer, prover blind, 2 blind), 3 disclosed: U = 4.
    const U = 4;
    const N = 2;
    assert.equal(addZkpInfo.commitment_rands.length, N);
    assert.equal(proof.length, (3 + N) * P + (4 + U + N) * S);
    const parsed = octets_to_proof(proof, U, N, BLIND_ID);
    assert.equal(parsed.commitments.length, N);
    const all = messages.concat(blindMessages);
    const allDisc = disclosures.concat(blindDisclosures);
    const disclosed = all.filter((_, i) => allDisc[i] === 'DISCLOSE');
    const verify = (prf, phx = ph, disc = disclosed) =>
      BlindProofVerify(PK, prf, header, phx, L, disc, allDisc, BLIND_ID);
    assert.isTrue(await verify(proof));
    assert.isFalse(await verify(proof, te.encode('other ph')));
    assert.isFalse(await verify(proof, ph, [msg('wrong'), ...disclosed.slice(1)]));
    assert.isFalse(await verify(flip(proof, 20)));
    assert.isFalse(await verify(flip(proof, proof.length - 1)));
    assert.isFalse(await verify(proof.slice(0, -S)));
  });
  it('a BLS12-381 api_id rejects the BLS48-581 proof', async function() {
    const disclosures = messages.map(() => 'HIDE');
    const blindDisclosures = blindMessages.map(() => 'HIDE');
    const [proof] = await BlindProofGen(PK, sig, header, ph, messages,
      blindMessages, disclosures, blindDisclosures, secretProverBlind, BLIND_ID);
    const allDisc = disclosures.concat(blindDisclosures);
    assert.isTrue(await BlindProofVerify(PK, proof, header, ph, L, [], allDisc,
      BLIND_ID));
    assert.isFalse(await BlindProofVerify(PK, proof, header, ph, L, [], allDisc,
      API_ID_BLIND_BBS_SHAKE));
  });
});

describe('Pseudonyms with Sigma proofs over BLS48-581 (' + NYM_ID + ')', function() {
  this.timeout(600000);
  const P = 73;
  const S = 65;
  const Nn = 2;
  const contextId = te.encode('verifier.example');
  let PK; let sig; let nymSecrets; let secretProverBlind;
  before(async function() {
    const skBytes = await keyGen(ikm, te.encode('key info'), '', NYM_ID);
    PK = publicFromPrivate(skBytes, NYM_ID);
    const SK = os2ip(skBytes);
    const proverNyms = calculate_random_scalars(Nn, NYM_ID);
    const [signerNymEntropy] = calculate_random_scalars(1, NYM_ID);
    let commitWithProof;
    [commitWithProof, secretProverBlind] = await CommitWithNym(blindMessages,
      proverNyms, NYM_ID);
    assert.equal(commitWithProof.length, P + (M + Nn + 2) * S);
    sig = await BlindSignWithNym(SK, PK, commitWithProof, Nn, signerNymEntropy,
      header, messages, NYM_ID);
    nymSecrets = await VerifyFinalizeWithNym(PK, sig, header, messages,
      blindMessages, proverNyms, signerNymEntropy, secretProverBlind, NYM_ID);
    assert.equal(nymSecrets.length, Nn);
  });
  it('tag names the SHAKE256 suite', function() {
    assert.include(new TextDecoder().decode(nymProofTag(NYM_ID, ph, contextId)),
      'NYMPROOF_CMPT-with-sigma-proofs_Shake256_BLS48581-');
  });
  it('proof with a pseudonym verifies, and altered inputs do not', async function() {
    const disclosures = ['DISCLOSE', 'HIDE', 'COMMIT', 'HIDE'];
    const blindDisclosures = ['HIDE', 'DISCLOSE'];
    const [proof, pseudonym] = await ProofGenWithNym(PK, sig, header, ph,
      nymSecrets, contextId, messages, blindMessages, disclosures,
      blindDisclosures, secretProverBlind, NYM_ID);
    assert.equal(pseudonym.toBytes(true).length, P);
    // 4 + 1 + 2 + 2 signed scalars, 2 disclosed: U = 7; N = 1
    assert.equal(proof.length, 4 * P + (4 + 7 + 1) * S);
    const all = messages.concat(blindMessages);
    const allDisc = disclosures.concat(blindDisclosures);
    const disclosed = all.filter((_, i) => allDisc[i] === 'DISCLOSE');
    const verify = (prf, nym = pseudonym, ctx = contextId, nn = Nn) =>
      ProofVerifyWithNym(PK, prf, header, ph, nym, ctx, nn, L, disclosed,
        allDisc, NYM_ID);
    assert.isTrue(await verify(proof));
    assert.isTrue(await verify(proof, pseudonym.toBytes(true)));
    assert.isFalse(await verify(flip(proof, proof.length - 1)));
    assert.isFalse(await verify(proof, pseudonym.double()));
    assert.isFalse(await verify(proof, pseudonym, te.encode('other context')));
    assert.isFalse(await verify(proof, pseudonym, contextId, Nn + 1));
    assert.isFalse(await verify(proof, S48.Point.BASE));
  });
  it('the pseudonym is stable per context and differs across contexts', async function() {
    const hide = [messages.map(() => 'HIDE'), blindMessages.map(() => 'HIDE')];
    const gen = ctx => ProofGenWithNym(PK, sig, header, ph, nymSecrets, ctx,
      messages, blindMessages, ...hide, secretProverBlind, NYM_ID);
    const [p1, n1] = await gen(contextId);
    const [p2, n2] = await gen(contextId);
    const [, n3] = await gen(te.encode('another.example'));
    assert.isTrue(n1.equals(n2));
    assert.isFalse(n1.equals(n3));
    assert.notDeepEqual(p1, p2); // fresh randomness per presentation
  });
});
