/* Example code to test blind commitment functionality */
/* global URL, console, TextEncoder */
import {API_ID_BLIND_BBS_SHA, bytesToHex, hexToBytes, seeded_random_scalars}
  from '../../lib/BBS.js';
import {Commit} from '../../lib/BlindBBS.js';
import {readFile} from 'fs/promises';
import {testDRNG} from '../../lib/Sigma.js';
const path = '../../blind_test/fixture_data/bls12-381-sha-256/commit/';

const commitFixture = JSON.parse(await readFile(
  new URL(path + 'commit002.json', import.meta.url))
);

console.log(commitFixture);
// Messages are [flag, value] pairs, the flag is 'HASH' or 'RAW'
const msgs_in_octets = commitFixture.blindMessages.map(([flag, hexMsg]) =>
  [flag, hexToBytes(hexMsg)]);
// console.log(msgs_in_octets);
const api_id = API_ID_BLIND_BBS_SHA;
const seed = new TextEncoder().encode(commitFixture.mockRngParameters.SEED);
console.log(seed);
const {DST: rng_dst, count, nonceTag} = commitFixture.mockRngParameters.commit;
// Test vector randomness (Blind BBS draft, Test Vectors): secret_prover_blind
// is entry 0 of one mocked-sampler call with the recorded count, and the
// Sigma proof nonces come from the seeded test PRNG keyed by nonceTag.
// Real applications use the defaults (fresh randomness) instead.
const batch = await seeded_random_scalars(seed, rng_dst, count);
const rand_scalar_func = async () => [batch[0]];
const [commit_with_proof_octs, secret_prover_blind] =
  await Commit(msgs_in_octets, api_id, rand_scalar_func, testDRNG(nonceTag));
console.log(`commit with proof (hex): ${bytesToHex(commit_with_proof_octs)}`);
console.log(`secret prover blind (hex): ${secret_prover_blind.toString(16)}`);
const verified = bytesToHex(commit_with_proof_octs) ==
  commitFixture.commitmentWithProof;
console.log(`test vector verified: ${verified}`);
