/* global describe, it, TextEncoder */
/* eslint-disable max-len */
/*
  Ports the pseudonym test vectors (pseudonym_test/fixture_data, old proof
  format) to the compact Sigma proofs of lib/PseudonymSigma.js. There are no
  reference vectors for the new format yet, so this checks that:
  - every value the Sigma change should not touch is reproduced exactly:
    commitment point, prover blind, signature, pseudonym, Abar, Bbar, D,
    domain, C_i and add_zkp_info;
  - the new commitments and proofs verify, have the expected lengths, and are
    rejected when tampered with or checked against the wrong context,
    pseudonym, presentation header or nym vector length.
  Randomness follows PR #63's test-vector rules, with nonce tags
  TestDRNG-SIGMA-PROOFS-CMPT-<ciphersuite>-<Relation>-<suite>-<fixture>.
*/
import {API_ID_PSEUDONYM_BBS_SHA, API_ID_PSEUDONYM_BBS_SHAKE, bytesToHex,
  hexToBytes, numberToHex, prepareGenerators, seeded_random_scalars} from '../lib/BBS.js';
import {BlindSignWithNym, CommitWithNym, ProofGenWithNym, ProofVerifyWithNym}
  from '../lib/PseudonymSigma.js';
import {CIPHERSUITE_ID, testDRNG} from '../lib/Sigma.js';
import {readdir, readFile} from 'fs/promises';
import {assert} from 'chai';
import {deserialize_and_validate_commit} from '../lib/BlindSigma.js';
import {dirname} from 'path';
import {fileURLToPath} from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BASE = __dirname + '/../pseudonym_test/fixture_data/';
// Proposed new-format vectors from NymTestGeneration/nymSigmaTestGen.js.
const GOLDEN = __dirname + '/fixture_data/nym-sigma/';
const te = new TextEncoder();
const hex = s => numberToHex(s, 32);
const pointHex = P => bytesToHex(P.toBytes(true));
const toMsgs = list => (list || []).map(([flag, v]) => [flag, hexToBytes(v)]);
const toScalars = list => list.map(s => BigInt('0x' + s));
const nonceTag = (relation, suite, fn) =>
  `TestDRNG-SIGMA-PROOFS-CMPT-${CIPHERSUITE_ID}-${relation}-${suite}-${fn.replace('.json', '')}`;

async function loadDir(dir) {
  const out = [];
  for(const fn of (await readdir(dir)).sort()) {
    const obj = JSON.parse(await readFile(dir + fn));
    obj.filename = fn;
    out.push(obj);
  }
  return out;
}

function legacyBatch(rng, pick) {
  return async n => pick(await seeded_random_scalars(te.encode(rng.SEED),
    rng.DST, rng.count), n);
}

async function commitFor(fixture, suite, api_id, trace = null) {
  const rng = fixture.mockRngParameters;
  return CommitWithNym(toMsgs(fixture.blindMessages),
    toScalars(fixture.proverNyms), api_id,
    legacyBatch({SEED: rng.SEED, ...rng.commit}, b => [b[0]]),
    testDRNG(nonceTag('CommitmentProof', suite, fixture.filename)), trace);
}

for(const [suite, api_id] of [['bls12-381-sha-256', API_ID_PSEUDONYM_BBS_SHA],
  ['bls12-381-shake-256', API_ID_PSEUDONYM_BBS_SHAKE]]) {
  const commits = await loadDir(BASE + suite + '/nymCommit/');
  const sigs = await loadDir(BASE + suite + '/nymSignature/');
  const proofs = await loadDir(BASE + suite + '/nymProof/');
  const golden = {
    nymCommit: await loadDir(GOLDEN + suite + '/nymCommit/'),
    nymProof: await loadDir(GOLDEN + suite + '/nymProof/')
  };
  const goldenFor = (kind, fn) => golden[kind].find(g => g.filename === fn);

  describe(`Pseudonym Sigma ${suite}: commitments`, function() {
    for(const f of commits) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const trace = {};
        const [cwp, blind] = await commitFor(f, suite, api_id, trace);
        const g = goldenFor('nymCommit', f.filename);
        assert.equal(bytesToHex(cwp), g.commitmentWithProof, 'golden commitmentWithProof');
        assert.deepEqual(trace.nonces.map(hex), [g.trace.random_scalars.s_tilde, ...g.trace.random_scalars.m_tildes], 'golden nonces');
        const M = f.blindMessages.length + f.proverNyms.length;
        assert.equal(hex(blind), f.proverBlind, 'proverBlind');
        assert.equal(bytesToHex(cwp.slice(0, 48)), f.commitmentWithProof.slice(0, 96), 'commitment point');
        assert.equal(cwp.length, 48 + (M + 2) * 32, 'length unchanged');
        const gens = (await prepareGenerators(M + 1, 'BLIND_' + api_id)).generators;
        deserialize_and_validate_commit(cwp, gens, api_id);
        cwp[60] ^= 1;
        assert.throws(() => deserialize_and_validate_commit(cwp, gens, api_id));
      });
    }
  });

  describe(`Pseudonym Sigma ${suite}: signatures`, function() {
    for(const f of sigs) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const [cwp] = await commitFor(f, suite, api_id);
        const sig = await BlindSignWithNym(BigInt('0x' + f.signerKeyPair.secretKey),
          hexToBytes(f.signerKeyPair.publicKey), cwp, f.proverNyms.length,
          BigInt('0x' + f.signer_nym_entropy), hexToBytes(f.header),
          toMsgs(f.messages), api_id);
        assert.equal(bytesToHex(sig), f.signature, 'signature unchanged');
      });
    }
  });

  describe(`Pseudonym Sigma ${suite}: proofs`, function() {
    for(const f of proofs) {
      it(`${f.filename}: ${f.caseName}`, async function() {
        const sigInfo = sigs.find(s => s.filename === f.signatureFile);
        const messages = toMsgs(sigInfo.messages);
        const blindMessages = toMsgs(sigInfo.blindMessages);
        const nymSecrets = toScalars(sigInfo.nym_secrets);
        const Nn = nymSecrets.length;
        const rng = f.mockRngParameters;
        const pick = (b, n) => {
          const N = n - 2;
          const U = rng.proof.count - 5 - 2 * N;
          return [b[0], b[1], ...b.slice(5 + U, 5 + U + N)];
        };
        const PK = hexToBytes(f.signerPublicKey);
        const header = hexToBytes(f.header);
        const ph = hexToBytes(f.presentationHeader);
        const contextId = hexToBytes(f.context_id);
        const trace = {};
        const [proof, pseudonym, addZkp] = await ProofGenWithNym(PK,
          hexToBytes(sigInfo.signature), header, ph, nymSecrets, contextId,
          messages, blindMessages, f.messageDisclosures,
          f.blindMessageDisclosures, BigInt('0x' + sigInfo.proverBlind), api_id,
          legacyBatch({SEED: rng.SEED, ...rng.proof}, pick),
          testDRNG(nonceTag('BbsProofWithPseudonym', suite, f.filename)), trace);

        // Unchanged by the Sigma proofs.
        const t = f.trace;
        assert.equal(pointHex(pseudonym), f.pseudonym, 'pseudonym');
        assert.equal(pointHex(trace.Abar), t.Abar, 'Abar');
        assert.equal(pointHex(trace.Bbar), t.Bbar, 'Bbar');
        assert.equal(pointHex(trace.D), t.D, 'D');
        assert.equal(hex(trace.domain), t.domain, 'domain');
        assert.deepEqual(trace.commitments.map(pointHex), t.C_i, 'C_i');
        if(f.add_zkp_info) {
          assert.deepEqual({
            committed_message_scalars: addZkp.committed_message_scalars.map(hex),
            commitment_rands: addZkp.commitment_rands.map(hex)
          }, f.add_zkp_info, 'add_zkp_info');
        }
        const g = goldenFor('nymProof', f.filename);
        assert.equal(bytesToHex(proof), g.proof, 'golden proof');
        assert.equal(hex(trace.challenge), g.trace.challenge, 'golden challenge');
        assert.equal(pointHex(trace.commitment.at(-1)), g.trace.Ut, 'golden Ut');
        // New format: points then challenge || responses; the old format
        // had an 8-byte length prefix and one scalar per commitment.
        const N = t.C_i.length;
        const U = t.randomScalars.m_tilde_scalars.length;
        assert.equal(proof.length, (3 + N) * 48 + (4 + U + N) * 32, 'proof length');
        assert.equal(hexToBytes(f.proof).length - proof.length, 8, '8 bytes shorter than old format');
        // The pseudonym equation is the last one and uses the nym nonces,
        // the last Nn hidden-message nonces.
        assert.equal(trace.commitment.length, 2 + N + 1, 'equation count');

        const allMsgs = [...messages, ...blindMessages];
        const allDisc = [...f.messageDisclosures, ...f.blindMessageDisclosures];
        const disclosed = allMsgs.filter((m, i) => allDisc[i] === 'DISCLOSE');
        const verify = (prf, nym, ctx, nn, phx) => ProofVerifyWithNym(PK, prf,
          header, phx, nym, ctx, nn, messages.length, disclosed, allDisc, api_id);
        assert.isTrue(await verify(proof, pseudonym, contextId, Nn, ph), 'verify');
        assert.isTrue(await verify(proof, pseudonym.toBytes(true), contextId, Nn, ph), 'verify octets');
        const tampered = proof.slice();
        tampered[tampered.length - 1] ^= 1;
        assert.isFalse(await verify(tampered, pseudonym, contextId, Nn, ph), 'tampered proof');
        assert.isFalse(await verify(proof, pseudonym.double(), contextId, Nn, ph), 'wrong pseudonym');
        assert.isFalse(await verify(proof, pseudonym, te.encode('other context'), Nn, ph), 'wrong context');
        assert.isFalse(await verify(proof, pseudonym, contextId, Nn + 1, ph), 'wrong nym length');
        assert.isFalse(await verify(proof, pseudonym, contextId, Nn, te.encode('other ph')), 'wrong ph');
      });
    }
  });
}
