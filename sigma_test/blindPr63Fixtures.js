/* global describe, it, TextEncoder */
/* eslint-disable max-len */
/*
  Reproduces the test vectors of cfrg/draft-irtf-cfrg-bbs-blind-signatures
  PR #63 (head c6d4224) with lib/BlindSigma.js. Fixtures are copied into
  fixture_data/blind-pr63.

  Randomness per the PR's Test Vectors section: the signature randomizers,
  issuance blinding factor and committed-disclosure blinding scalars come from
  one call to the mocked BBS sampler with the recorded count; Sigma nonces
  come from the Sigma test PRNG seeded with the per-vector nonceTag.
*/
import {API_ID_BLIND_BBS_SHA, API_ID_BLIND_BBS_SHAKE, bytesToHex, hexToBytes,
  numberToHex, prepareGenerators, seeded_random_scalars} from '../lib/BBS.js';
import {BlindProofGen, BlindProofVerify, BlindSign, Commit,
  deserialize_and_validate_commit} from '../lib/BlindSigma.js';
import {readdir, readFile} from 'fs/promises';
import {assert} from 'chai';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {testDRNG} from '../lib/Sigma.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BASE = __dirname + '/fixture_data/blind-pr63/';
const te = new TextEncoder();
const hex = s => numberToHex(s, 32);
const pointHex = P => bytesToHex(P.toBytes(true));
const toMsgs = list => (list || []).map(([flag, v]) => [flag, hexToBytes(v)]);

async function loadDir(dir) {
  const out = [];
  for(const fn of (await readdir(dir)).sort()) {
    const obj = JSON.parse(await readFile(dir + fn));
    obj.filename = fn;
    out.push(obj);
  }
  return out;
}

// One mocked-sampler call with the recorded count, then pick entries.
function legacyBatch(rngParams, pick) {
  return async n => {
    const batch = await seeded_random_scalars(te.encode(rngParams.SEED),
      rngParams.DST, rngParams.count);
    return pick(batch, n);
  };
}

for(const [suite, api_id] of [['bls12-381-sha-256', API_ID_BLIND_BBS_SHA],
  ['bls12-381-shake-256', API_ID_BLIND_BBS_SHAKE]]) {
  const commits = await loadDir(BASE + suite + '/commit/');
  const sigs = await loadDir(BASE + suite + '/signature/');
  const proofs = await loadDir(BASE + suite + '/proof/');
  const generators = JSON.parse(await readFile(BASE + suite + '/generators.json'));

  describe(`PR #63 fixtures ${suite}: generators`, function() {
    it('commitment generators Y_0, Y_1', async function() {
      const {api_id: comApi, Y_0, Y_1} = generators.commitmentGenerators;
      assert.equal(comApi, 'COM_DIS_' + api_id);
      const gens = (await prepareGenerators(2, comApi)).generators;
      assert.deepEqual(gens.map(pointHex), [Y_0, Y_1]);
    });
  });

  describe(`PR #63 fixtures ${suite}: commitments`, function() {
    for(const f of commits) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const rng = f.mockRngParameters;
        const trace = {};
        const [cwp, blind] = await Commit(toMsgs(f.blindMessages), api_id,
          legacyBatch({SEED: rng.SEED, ...rng.commit}, b => [b[0]]),
          testDRNG(rng.commit.nonceTag), trace);
        assert.equal(hex(blind), f.proverBlind, 'proverBlind');
        assert.equal(hex(trace.nonces[0]), f.trace.random_scalars.s_tilde, 's_tilde');
        assert.deepEqual(trace.nonces.slice(1).map(hex), f.trace.random_scalars.m_tildes, 'm_tildes');
        assert.equal(bytesToHex(cwp), f.commitmentWithProof, 'commitmentWithProof');
        // The fixture verifies, and a tampered response does not.
        const M = f.blindMessages.length;
        const blindGens = (await prepareGenerators(M + 1, 'BLIND_' + api_id)).generators;
        const octs = hexToBytes(f.commitmentWithProof);
        deserialize_and_validate_commit(octs, blindGens, api_id);
        octs[octs.length - 1] ^= 1;
        assert.throws(() => deserialize_and_validate_commit(octs, blindGens, api_id));
      });
    }
  });

  describe(`PR #63 fixtures ${suite}: signatures`, function() {
    for(const f of sigs) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const sig = await BlindSign(BigInt('0x' + f.signerKeyPair.secretKey),
          hexToBytes(f.signerKeyPair.publicKey),
          hexToBytes(f.commitmentWithProof || ''), hexToBytes(f.header),
          toMsgs(f.messages), api_id);
        assert.equal(bytesToHex(sig), f.signature);
      });
    }
  });

  describe(`PR #63 fixtures ${suite}: proofs`, function() {
    for(const f of proofs) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const sigInfo = sigs.find(s => s.filename === f.signatureFile);
        const messages = toMsgs(sigInfo.messages);
        const blindMessages = toMsgs(sigInfo.blindMessages);
        const msgDisc = f.messageDisclosures;
        const blindDisc = f.blindMessageDisclosures || [];
        const proverBlind = sigInfo.proverBlind ? BigInt('0x' + sigInfo.proverBlind) : 0n;
        const rng = f.mockRngParameters;
        // Batch of 5 + U + 2N: r1 = [0], r2 = [1], s_i = [5+U, 5+U+N).
        const pick = (b, n) => {
          const N = n - 2;
          const U = rng.proof.count - 5 - 2 * N;
          return [b[0], b[1], ...b.slice(5 + U, 5 + U + N)];
        };
        const trace = {};
        const ph = hexToBytes(f.presentationHeader);
        const header = hexToBytes(f.header);
        const PK = hexToBytes(f.signerPublicKey);
        const [proof, addZkp] = await BlindProofGen(PK,
          hexToBytes(sigInfo.signature), header, ph, messages, blindMessages,
          msgDisc, blindDisc, proverBlind, api_id,
          legacyBatch({SEED: rng.SEED, ...rng.proof}, pick),
          testDRNG(rng.proof.nonceTag), trace);

        const t = f.trace;
        const rs = t.randomScalars;
        assert.equal(hex(trace.r1), rs.r1, 'r1');
        assert.equal(hex(trace.r2), rs.r2, 'r2');
        assert.deepEqual(trace.s.map(hex), rs.s_i, 's_i');
        assert.equal(pointHex(trace.Abar), t.Abar, 'Abar');
        assert.equal(pointHex(trace.Bbar), t.Bbar, 'Bbar');
        assert.equal(pointHex(trace.D), t.D, 'D');
        assert.equal(hex(trace.domain), t.domain, 'domain');
        const U = rs.m_tilde_scalars.length;
        const nonces = trace.nonces.map(hex);
        assert.deepEqual(nonces.slice(0, 3), [rs.e_Tilde, rs.r1_Tilde, rs.r3_Tilde], 'e~, r1~, r3~');
        assert.deepEqual(nonces.slice(3, 3 + U), rs.m_tilde_scalars, 'm~');
        assert.deepEqual(nonces.slice(3 + U), rs.s_tilde_i, 's~_i');
        assert.equal(pointHex(trace.commitment[0]), t.T1, 'T1');
        assert.equal(pointHex(trace.commitment[1]), t.T2, 'T2');
        assert.deepEqual(trace.commitments.map(pointHex), t.C_i, 'C_i');
        assert.deepEqual(trace.commitment.slice(2).map(pointHex), t.C_tilde_i, 'C~_i');
        assert.equal(hex(trace.challenge), t.challenge, 'challenge');
        assert.equal(bytesToHex(proof), f.proof, 'proof');
        if(f.add_zkp_info) {
          assert.deepEqual({
            committed_message_scalars: addZkp.committed_message_scalars.map(hex),
            commitment_rands: addZkp.commitment_rands.map(hex)
          }, f.add_zkp_info, 'add_zkp_info');
        }

        // Verify the fixture proof, and reject a tampered one.
        const allMsgs = [...messages, ...blindMessages];
        const allDisc = [...msgDisc, ...blindDisc];
        const disclosed = allMsgs.filter((m, i) => allDisc[i] === 'DISCLOSE');
        const proofOcts = hexToBytes(f.proof);
        assert.isTrue(await BlindProofVerify(PK, proofOcts, header, ph,
          messages.length, disclosed, allDisc, api_id), 'verify');
        proofOcts[proofOcts.length - 1] ^= 1;
        assert.isFalse(await BlindProofVerify(PK, proofOcts, header, ph,
          messages.length, disclosed, allDisc, api_id), 'tampered');
      });
    }
  });
}
