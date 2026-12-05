/* global TextEncoder */
/* Helpers for generating Sigma-format (Blind BBS PR #63) test vectors,
   shared by BlindTestGeneration/sigmaTestGen.js and
   NymTestGeneration/nymSigmaTestGen.js. */
import {bytesToHex, numberToHex, seeded_random_scalars} from '../lib/BBS.js';
import {CIPHERSUITE_ID} from '../lib/Sigma.js';

const te = new TextEncoder();
export const hex = s => numberToHex(s, 32);
export const pointHex = P => bytesToHex(P.toBytes(true));

/** Per-vector Sigma nonce PRNG tag, as in PR #63's fixtures. */
export function nonceTag(relation, suite, filename) {
  return `TestDRNG-SIGMA-PROOFS-CMPT-${CIPHERSUITE_ID}-${relation}-${suite}-` +
    filename.replace('.json', '');
}

/**
 * One call to the mocked BBS sampler with `count` scalars, then pick the
 * entries the production algorithm draws (PR #63 Test Vectors section).
 */
export function legacyBatch(seed, dst, count, pick) {
  return async n => pick(await seeded_random_scalars(te.encode(seed), dst,
    count), n);
}

/** Commit: batch of M + 2, use entry 0 as secret_prover_blind. */
export const commitPick = b => [b[0]];

/** Proof: batch of 5 + U + 2N; r1 = [0], r2 = [1], s_i = [5+U, 5+U+N). */
export function proofPick(U) {
  return (b, n) => [b[0], b[1], ...b.slice(5 + U, 5 + U + n - 2)];
}

export function commitTrace(t) {
  return {random_scalars: {s_tilde: hex(t.nonces[0]),
    m_tildes: t.nonces.slice(1).map(hex)}};
}

/** Trace in the PR #63 layout; with a pseudonym, also pseudonym and Ut. */
export function proofTrace(t, U, pseudonym = null) {
  const N = t.commitments.length;
  const n = t.nonces.map(hex);
  const trace = {
    randomScalars: {
      r1: hex(t.r1), r2: hex(t.r2),
      e_Tilde: n[0], r1_Tilde: n[1], r3_Tilde: n[2],
      m_tilde_scalars: n.slice(3, 3 + U),
      s_i: t.s.map(hex),
      s_tilde_i: n.slice(3 + U)
    },
    A: pointHex(t.A), Abar: pointHex(t.Abar), Bbar: pointHex(t.Bbar),
    D: pointHex(t.D),
    T1: pointHex(t.commitment[0]), T2: pointHex(t.commitment[1]),
    C_i: t.commitments.map(pointHex),
    C_tilde_i: t.commitment.slice(2, 2 + N).map(pointHex)
  };
  if(pseudonym) {
    trace.pseudonym = pointHex(pseudonym);
    trace.Ut = pointHex(t.commitment[2 + N]);
  }
  trace.domain = hex(t.domain);
  trace.challenge = hex(t.challenge);
  return trace;
}

/**
 * Compares the keys a reference fixture has; returns a list of mismatches.
 */
export function compareToReference(generated, reference, path = '') {
  const out = [];
  for(const k of Object.keys(reference)) {
    const g = generated[k];
    const r = reference[k];
    if(r && typeof r === 'object' && !Array.isArray(r) && g &&
      typeof g === 'object') {
      out.push(...compareToReference(g, r, `${path}${k}.`));
    } else if(JSON.stringify(g) !== JSON.stringify(r)) {
      out.push(`${path}${k}`);
    }
  }
  return out;
}
