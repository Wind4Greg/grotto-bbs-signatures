/* global console, process */
/* eslint-disable max-len */
/*
  Generates the pseudonym test vectors in the compact Sigma proof format
  (lib/PseudonymSigma.js; pseudonym draft PR #19, following Blind BBS PR #63),
  from inputs/, into outputs/sigma/. Run from the repository root:

    node NymTestGeneration/nymSigmaTestGen.js

  Randomness follows PR #63's test-vector rules. Nonce tags are
    TestDRNG-SIGMA-PROOFS-CMPT-<ciphersuite>-CommitmentProof-<suite>-<file>
    TestDRNG-SIGMA-PROOFS-CMPT-<ciphersuite>-BbsProofWithPseudonym-<suite>-<file>
  A signature vector reuses the commitment of the commit vector with the same
  blind messages and prover nyms when there is one, and otherwise commits
  under its own tag; either way its nonceTag is recorded (PR #19 records it
  only in the second case). Every output is self-checked, checked against the
  old-format vectors in pseudonym_test/fixture_data for all values the Sigma
  change leaves alone, and compared with PR #19's fixtures in
  sigma_test/fixture_data/nym-sigma.
*/
import {API_ID_PSEUDONYM_BBS_SHA, API_ID_PSEUDONYM_BBS_SHAKE, bytesToHex,
  hexToBytes, numberToHex} from '../lib/BBS.js';
import {BlindSignWithNym, CommitWithNym, ProofGenWithNym, ProofVerifyWithNym,
  VerifyFinalizeWithNym} from '../lib/PseudonymSigma.js';
import {commitPick, commitTrace, compareToReference, hex, legacyBatch,
  nonceTag, pointHex, proofPick, proofTrace}
  from '../BlindTestGeneration/sigmaGenUtils.js';
import {copyFile, mkdir, readdir, readFile, writeFile} from 'fs/promises';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {testDRNG} from '../lib/Sigma.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const OLD = __dirname + '/../pseudonym_test/fixture_data/';
const REF = __dirname + '/../sigma_test/fixture_data/nym-sigma/';
const toMsgs = list => (list || []).map(([flag, v]) => [flag, hexToBytes(v)]);
const toScalars = list => list.map(s => BigInt('0x' + s));
const problems = [];
const mismatches = [];

function expectSame(what, got, old) {
  if(JSON.stringify(got) !== JSON.stringify(old)) {
    problems.push(what);
  }
}

async function write(dir, fn, obj) {
  await mkdir(dir, {recursive: true});
  await writeFile(dir + fn, JSON.stringify(obj, null, 2) + '\n');
  // Compare with PR #19's fixture of the same name.
  const [suite, kind] = dir.split('/').filter(Boolean).slice(-2);
  let ref;
  try {
    ref = JSON.parse(await readFile(`${REF}${suite}/${kind}/${fn}`));
  } catch{
    return;
  }
  if(kind === 'nymSignature' && !ref.mockRngParameters.commit.nonceTag) {
    delete obj.mockRngParameters.commit.nonceTag;
  }
  const diff = compareToReference(obj, ref);
  if(diff.length) {
    mismatches.push(`${suite}/${kind}/${fn}: ${diff.join(', ')}`);
  }
}

async function commit(f, suite, tagFile, api_id) {
  const rng = f.mockRngParameters.commit;
  rng.count = f.blindMessages.length + f.proverNyms.length + 2;
  rng.nonceTag = nonceTag('CommitmentProof', suite, tagFile);
  const trace = {};
  const [cwp, blind] = await CommitWithNym(toMsgs(f.blindMessages),
    toScalars(f.proverNyms), api_id,
    legacyBatch(f.mockRngParameters.SEED, rng.DST, rng.count, commitPick),
    testDRNG(rng.nonceTag), trace);
  return {cwp, blind, trace};
}

for(const [suite, api_id] of [['bls12-381-sha-256', API_ID_PSEUDONYM_BBS_SHA],
  ['bls12-381-shake-256', API_ID_PSEUDONYM_BBS_SHAKE]]) {
  const inDir = `${__dirname}/inputs/${suite}/`;
  const outDir = `${__dirname}/outputs/sigma/${suite}/`;
  const oldDir = OLD + suite + '/';
  console.log(`== ${suite}`);
  await mkdir(outDir, {recursive: true});
  await copyFile(oldDir + 'generators.json', outDir + 'generators.json');

  // Commitments
  const commits = [];
  for(const fn of (await readdir(inDir + 'nymCommit/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'nymCommit/' + fn));
    const old = JSON.parse(await readFile(oldDir + 'nymCommit/' + fn));
    const {cwp, blind, trace} = await commit(f, suite, fn, api_id);
    f.proverBlind = hex(blind);
    f.commitmentWithProof = bytesToHex(cwp);
    f.trace = commitTrace(trace);
    expectSame(`${suite}/${fn} proverBlind`, f.proverBlind, old.proverBlind.padStart(64, '0'));
    expectSame(`${suite}/${fn} commitment point`, f.commitmentWithProof.slice(0, 96), old.commitmentWithProof.slice(0, 96));
    commits.push({fn, f});
    await write(outDir + 'nymCommit/', fn, f);
  }

  // Signatures
  for(const fn of (await readdir(inDir + 'nymSignature/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'nymSignature/' + fn));
    const old = JSON.parse(await readFile(oldDir + 'nymSignature/' + fn));
    const same = commits.find(({f: c}) =>
      JSON.stringify([c.blindMessages, c.proverNyms, c.mockRngParameters.SEED, c.mockRngParameters.commit.DST]) ===
      JSON.stringify([f.blindMessages, f.proverNyms, f.mockRngParameters.SEED, f.mockRngParameters.commit.DST]));
    const {cwp, blind} = await commit(f, suite, same ? same.fn : fn, api_id);
    const SK = BigInt('0x' + f.signerKeyPair.secretKey);
    const PK = hexToBytes(f.signerKeyPair.publicKey);
    const header = hexToBytes(f.header);
    const msgs = toMsgs(f.messages);
    const proverNyms = toScalars(f.proverNyms);
    const entropy = BigInt('0x' + f.signer_nym_entropy);
    const sig = await BlindSignWithNym(SK, PK, cwp, proverNyms.length, entropy,
      header, msgs, api_id);
    const nymSecrets = await VerifyFinalizeWithNym(PK, sig, header, msgs,
      toMsgs(f.blindMessages), proverNyms, entropy, blind, api_id);
    f.commitmentWithProof = bytesToHex(cwp);
    f.proverBlind = hex(blind);
    f.nym_secrets = nymSecrets.map(s => numberToHex(s, 32));
    f.signature = bytesToHex(sig);
    f.trace = old.trace; // B and domain do not depend on the commitment proof
    expectSame(`${suite}/${fn} signature`, f.signature, old.signature);
    expectSame(`${suite}/${fn} nym_secrets`, f.nym_secrets, old.nym_secrets);
    await write(outDir + 'nymSignature/', fn, f);
  }

  // Proofs
  for(const fn of (await readdir(inDir + 'nymProof/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'nymProof/' + fn));
    const old = JSON.parse(await readFile(oldDir + 'nymProof/' + fn));
    const sigInfo = JSON.parse(await readFile(outDir + 'nymSignature/' + f.signatureFile));
    const msgs = toMsgs(sigInfo.messages);
    const blindMsgs = toMsgs(sigInfo.blindMessages);
    const nymSecrets = toScalars(sigInfo.nym_secrets);
    const allDisc = [...f.messageDisclosures, ...f.blindMessageDisclosures];
    const Lt = msgs.length + 1 + blindMsgs.length + nymSecrets.length;
    const R = allDisc.filter(d => d === 'DISCLOSE').length;
    const N = allDisc.filter(d => d === 'COMMIT').length;
    const U = Lt - R;
    const rng = f.mockRngParameters.proof;
    rng.count = 5 + U + 2 * N;
    rng.nonceTag = nonceTag('BbsProofWithPseudonym', suite, fn);
    const PK = hexToBytes(f.signerPublicKey);
    const header = hexToBytes(f.header);
    const ph = hexToBytes(f.presentationHeader);
    const contextId = hexToBytes(f.context_id);
    const trace = {};
    const [proof, pseudonym, addZkp] = await ProofGenWithNym(PK,
      hexToBytes(sigInfo.signature), header, ph, nymSecrets, contextId, msgs,
      blindMsgs, f.messageDisclosures, f.blindMessageDisclosures,
      BigInt('0x' + sigInfo.proverBlind), api_id,
      legacyBatch(f.mockRngParameters.SEED, rng.DST, rng.count, proofPick(U)),
      testDRNG(rng.nonceTag), trace);
    const disclosed = [...msgs, ...blindMsgs].filter((m, i) => allDisc[i] === 'DISCLOSE');
    const valid = await ProofVerifyWithNym(PK, proof, header, ph, pseudonym,
      contextId, nymSecrets.length, msgs.length, disclosed, allDisc, api_id);
    if(valid !== f.result.valid) {
      throw new Error(`${suite}/${fn}: ProofVerifyWithNym returned ${valid}`);
    }
    f.L = msgs.length;
    f.proof = bytesToHex(proof);
    f.pseudonym = pointHex(pseudonym);
    f.add_zkp_info = {
      committed_message_scalars: addZkp.committed_message_scalars.map(hex),
      commitment_rands: addZkp.commitment_rands.map(hex)
    };
    f.trace = proofTrace(trace, U, pseudonym);
    f.trace.OP = pointHex(trace.OP);
    for(const k of ['pseudonym', 'add_zkp_info']) {
      expectSame(`${suite}/${fn} ${k}`, f[k], old[k]);
    }
    for(const k of ['A', 'Abar', 'Bbar', 'D', 'C_i', 'pseudonym', 'domain']) {
      expectSame(`${suite}/${fn} trace.${k}`, f.trace[k], old.trace[k]);
    }
    for(const k of ['r1', 'r2', 's_i']) {
      expectSame(`${suite}/${fn} trace.randomScalars.${k}`, f.trace.randomScalars[k], old.trace.randomScalars[k]);
    }
    await write(outDir + 'nymProof/', fn, f);
  }
}
if(problems.length) {
  console.log('Differences from the old-format vectors in values that should not change:');
  problems.forEach(p => console.log('  ' + p));
  process.exitCode = 1;
} else {
  console.log('All values independent of the proof system match the old-format vectors.');
}
if(mismatches.length) {
  console.log('Differences from PR #19\'s fixtures:');
  mismatches.forEach(p => console.log('  ' + p));
  process.exitCode = 1;
} else {
  console.log('All outputs match PR #19\'s fixtures.');
}
