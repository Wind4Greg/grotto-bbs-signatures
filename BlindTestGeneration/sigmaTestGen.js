/* global console */
/* eslint-disable max-len */
/*
  Generates the Blind BBS test vectors in the compact Sigma proof format of
  cfrg/draft-irtf-cfrg-bbs-blind-signatures PR #63, from inputs/, into
  outputs/sigma/. Run from the repository root:

    node BlindTestGeneration/sigmaTestGen.js

  Signature vectors reuse the commitment of the commit vector with the same
  blind messages (as PR #63's vectors do). Every output is self-checked, and
  compared with PR #63's fixtures in sigma_test/fixture_data/blind-pr63.
*/
import {API_ID_BLIND_BBS_SHA, API_ID_BLIND_BBS_SHAKE, bytesToHex, hexToBytes,
  prepareGenerators} from '../lib/BBS.js';
import {B_calculate, messages_to_scalars, traceInfo} from '../lib/BlindBBS.js';
import {BlindProofGen, BlindProofVerify, BlindSign, Commit,
  deserialize_and_validate_commit} from '../lib/BlindSigma.js';
import {commitPick, commitTrace, compareToReference, hex, legacyBatch, nonceTag,
  pointHex, proofPick, proofTrace} from './sigmaGenUtils.js';
import {mkdir, readdir, readFile, writeFile} from 'fs/promises';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {testDRNG} from '../lib/Sigma.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REF = __dirname + '/../sigma_test/fixture_data/blind-pr63/';
const toMsgs = list => (list || []).map(([flag, v]) => [flag, hexToBytes(v)]);
let mismatches = 0;

async function readRef(path) {
  try {
    return JSON.parse(await readFile(path));
  } catch{
    return null;
  }
}

async function emit(outDir, sub, fn, obj, refPath) {
  await mkdir(outDir + sub, {recursive: true});
  await writeFile(outDir + sub + fn, JSON.stringify(obj, null, 2) + '\n');
  const ref = await readRef(refPath);
  if(ref) {
    const diff = compareToReference(obj, ref);
    if(diff.length) {
      mismatches++;
      console.log(`  MISMATCH vs PR #63 ${sub}${fn}: ${diff.join(', ')}`);
    }
  }
}

for(const [suite, api_id] of [['bls12-381-sha-256', API_ID_BLIND_BBS_SHA],
  ['bls12-381-shake-256', API_ID_BLIND_BBS_SHAKE]]) {
  const inDir = `${__dirname}/inputs/${suite}/`;
  const outDir = `${__dirname}/outputs/sigma/${suite}/`;
  console.log(`== ${suite}`);

  // Generators, with the committed-disclosure generators Y_0, Y_1.
  const generators = JSON.parse(await readFile(inDir + 'generators.json'));
  const comApi = 'COM_DIS_' + api_id;
  const [Y_0, Y_1] = (await prepareGenerators(2, comApi)).generators;
  // The draft names the blind base Q2.
  if(generators.blindGenerators.Q1 && !generators.blindGenerators.Q2) {
    const {api_id: bApi, P1, Q1, MsgGenerators} = generators.blindGenerators;
    generators.blindGenerators = {api_id: bApi, P1, Q2: Q1, MsgGenerators};
  }
  generators.commitmentGenerators = {api_id: comApi, Y_0: pointHex(Y_0), Y_1: pointHex(Y_1)};
  await emit(outDir, '', 'generators.json', generators, REF + suite + '/generators.json');

  // Commitments
  const commits = [];
  for(const fn of (await readdir(inDir + 'commit/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'commit/' + fn));
    const msgs = toMsgs(f.blindMessages);
    const rng = f.mockRngParameters.commit;
    rng.count = msgs.length + 2;
    rng.nonceTag = nonceTag('CommitmentProof', suite, fn);
    const trace = {};
    const [cwp, blind] = await Commit(msgs, api_id,
      legacyBatch(f.mockRngParameters.SEED, rng.DST, rng.count, commitPick),
      testDRNG(rng.nonceTag), trace);
    f.proverBlind = hex(blind);
    f.commitmentWithProof = bytesToHex(cwp);
    f.trace = commitTrace(trace);
    commits.push(f);
    await emit(outDir, 'commit/', fn, f, REF + suite + '/commit/' + fn);
  }

  // Signatures
  for(const fn of (await readdir(inDir + 'signature/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'signature/' + fn));
    const blindMsgs = f.blindMessages || [];
    let cwp = new Uint8Array();
    let proverBlind;
    if(f.mockRngParameters.commit) {
      const c = commits.find(cf => JSON.stringify(cf.blindMessages) === JSON.stringify(blindMsgs));
      if(!c) {
        throw new Error(`${fn}: no commit vector with the same blind messages`);
      }
      cwp = hexToBytes(c.commitmentWithProof);
      proverBlind = c.proverBlind;
      f.mockRngParameters.commit.count = c.mockRngParameters.commit.count;
    }
    const SK = BigInt('0x' + f.signerKeyPair.secretKey);
    const PK = hexToBytes(f.signerKeyPair.publicKey);
    const header = hexToBytes(f.header);
    const msgs = toMsgs(f.messages);
    const sig = await BlindSign(SK, PK, cwp, header, msgs, api_id);
    f.commitmentWithProof = cwp.length ? bytesToHex(cwp) : null;
    if(proverBlind) {
      f.proverBlind = proverBlind;
    }
    f.signature = bytesToHex(sig);
    // Trace: B and domain, from the unchanged B_calculate.
    const M = blindMsgs.length;
    const gens = await prepareGenerators(msgs.length + 1, api_id);
    const blindGens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
    await B_calculate(PK, gens, blindGens,
      deserialize_and_validate_commit(cwp, blindGens.generators, api_id),
      await messages_to_scalars(msgs, api_id), header, api_id);
    f.trace = {B: traceInfo.BCalculate.B, domain: traceInfo.BCalculate.domain};
    await emit(outDir, 'signature/', fn, f, REF + suite + '/signature/' + fn);
  }

  // Proofs
  for(const fn of (await readdir(inDir + 'proof/')).sort()) {
    const f = JSON.parse(await readFile(inDir + 'proof/' + fn));
    const sigInfo = JSON.parse(await readFile(outDir + 'signature/' + f.signatureFile));
    const msgs = toMsgs(sigInfo.messages);
    const blindMsgs = toMsgs(sigInfo.blindMessages);
    const msgDisc = f.messageDisclosures;
    const blindDisc = f.blindMessageDisclosures || [];
    const allDisc = [...msgDisc, ...blindDisc];
    const Lt = msgs.length + 1 + blindMsgs.length;
    const R = allDisc.filter(d => d === 'DISCLOSE').length;
    const N = allDisc.filter(d => d === 'COMMIT').length;
    const U = Lt - R;
    const rng = f.mockRngParameters.proof;
    rng.count = 5 + U + 2 * N;
    rng.nonceTag = nonceTag('BbsProofWithCommitments', suite, fn);
    const PK = hexToBytes(f.signerPublicKey);
    const header = hexToBytes(f.header);
    const ph = hexToBytes(f.presentationHeader);
    const proverBlind = sigInfo.proverBlind ? BigInt('0x' + sigInfo.proverBlind) : 0n;
    const trace = {};
    const [proof, addZkp] = await BlindProofGen(PK, hexToBytes(sigInfo.signature),
      header, ph, msgs, blindMsgs, msgDisc, blindDisc, proverBlind, api_id,
      legacyBatch(f.mockRngParameters.SEED, rng.DST, rng.count, proofPick(U)),
      testDRNG(rng.nonceTag), trace);
    const disclosed = [...msgs, ...blindMsgs].filter((m, i) => allDisc[i] === 'DISCLOSE');
    const valid = await BlindProofVerify(PK, proof, header, ph, msgs.length,
      disclosed, allDisc, api_id);
    if(valid !== f.result.valid) {
      throw new Error(`${suite}/${fn}: BlindProofVerify returned ${valid}`);
    }
    f.L = msgs.length;
    f.proof = bytesToHex(proof);
    f.add_zkp_info = {
      committed_message_scalars: addZkp.committed_message_scalars.map(hex),
      commitment_rands: addZkp.commitment_rands.map(hex)
    };
    f.trace = proofTrace(trace, U);
    await emit(outDir, 'proof/', fn, f, REF + suite + '/proof/' + fn);
  }
}
console.log(mismatches ? `${mismatches} files differ from PR #63` :
  'All outputs match PR #63\'s fixtures.');
