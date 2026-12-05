/* Blind BBS commitment and presentation proofs using compact Sigma proofs,
   as proposed in cfrg/draft-irtf-cfrg-bbs-blind-signatures PR #63
   ("Adopt compact Sigma proofs for blind issuance and presentations").

   This is a prototype alongside lib/BlindBBS.js while that PR is open: it
   replaces the commitment proof, the presentation proof and their
   serialization, and reuses BlindBBS.js for everything the PR leaves
   unchanged (message mapping, generators, B_calculate, FinalizeBlindSign).
   API is subject to change!
*/
/*global TextEncoder*/
import {B_calculate, calcM, FinalizeBlindSign, get_combined_idxs,
  messages_to_scalars, prepare_parameters} from './BlindBBS.js';
import {calculate_domain, calculate_random_scalars, getSuite,
  octets_to_pubkey, octets_to_sig, prepareGenerators} from './BBS.js';
import {concatBytes, LE, sigmaSuite} from './Sigma.js';

// Unchanged by PR #63; re-exported so this module can replace BlindBBS.js.
export {B_calculate, BlindVerify, calcM, FinalizeBlindSign, get_combined_idxs,
  messages_to_scalars, prepare_parameters} from './BlindBBS.js';

const te = new TextEncoder();

function I2OSP8(n) {
  return LE(n, 8).reverse();
}

function mul(P, k) {
  return k === 0n ? P.constructor.ZERO : P.multiply(k);
}

/**
 * Commitment Fiat-Shamir tag:
 * I2OSP(length(api_id), 8) || api_id || "COMMIT_CMPT-with-<ciphersuite>".
 *
 * @param {string} api_id - The API id.
 * @returns {Uint8Array} The tag.
 */
export function commitTag(api_id) {
  const id = te.encode(api_id);
  return concatBytes(I2OSP8(id.length), id,
    te.encode('COMMIT_CMPT-with-' + sigmaSuite(api_id).id));
}

/**
 * Presentation Fiat-Shamir tag: I2OSP(length(api_id), 8) || api_id ||
 * "BLINDPROOF_CMPT-with-<ciphersuite>-" || I2OSP(length(ph), 8) || ph.
 *
 * @param {string} api_id - The API id.
 * @param {Uint8Array} ph - The presentation header.
 * @returns {Uint8Array} The tag.
 */
export function proofTag(api_id, ph) {
  const id = te.encode(api_id);
  return concatBytes(I2OSP8(id.length), id,
    te.encode('BLINDPROOF_CMPT-with-' + sigmaSuite(api_id).id + '-'),
    I2OSP8(ph.length), ph);
}

/**
 * Relation CommitmentProof(Q_2, J_1, ..., J_M, C):
 *   Witness: secret_prover_blind, msg_1, ..., msg_M
 *   C = secret_prover_blind * Q_2 + msg_1 * J_1 + ... + msg_M * J_M
 *
 * @param {Array} blind_generators - (Q_2, J_1, ..., J_M).
 * @param {object} C - The commitment point.
 * @param {string} [api_id] - The API id; selects the Sigma suite.
 * @returns {object} The LinearRelation instance.
 */
export function commitmentRelation(blind_generators, C, api_id) {
  const instance = new (sigmaSuite(api_id).LinearRelation)();
  const gIdx = blind_generators.map(P => instance.addElement(P));
  const cIdx = instance.addElement(C);
  instance.addEquation([[cIdx]], gIdx.map((e, s) => [s, e]));
  return instance;
}

function extensionContext(undisclosed_indexes) {
  return {
    undisclosed_indexes,
    // Witness order is e, r1, r3, m_j1, ..., m_jU, s_1, ..., s_N.
    scalarIndex: i => {
      const k = undisclosed_indexes.indexOf(i);
      if(k < 0) {
        throw new RangeError(`message ${i} is disclosed`);
      }
      return 3 + k;
    }
  };
}

function isStrictlyAscending(indexes, L) {
  return indexes.every((v, i) => Number.isInteger(v) && v >= 0 && v < L &&
    (i === 0 || v > indexes[i - 1]));
}

/**
 * BbsProofWithCommitments: BbsProof AND N copies of
 * SignedMessageCommitment(Y_0, Y_1, C_h), compiled per sigma-protocols
 * Section 3.4. Elements: P1, Q_1, G_i1..G_iR, G_j1..G_jU, Abar, Bbar, D,
 * then Y_0, Y_1, C_1..C_N when N > 0. Witness: e, r1, r3, m_j1..m_jU,
 * s_1..s_N.
 *
 * @param {object} p - Parameters.
 * @param {object} p.P1 - The ciphersuite point P1.
 * @param {Array} p.generators - (Q_1, G_1, ..., G_L).
 * @param {bigint} p.domain - The domain scalar.
 * @param {Array<number>} p.disclosed_indexes - Ascending, in [0, L).
 * @param {Array<bigint>} p.disclosed_messages - Scalars for those indexes.
 * @param {Array<number>} p.commitment_indexes - Ascending, in [0, L).
 * @param {object} p.Abar - Point.
 * @param {object} p.Bbar - Point.
 * @param {object} p.D - Point.
 * @param {Array} p.commitments - (C_1, ..., C_N).
 * @param {object} p.Y_0 - Committed-disclosure generator.
 * @param {object} p.Y_1 - Committed-disclosure generator.
 * @param {string} [p.api_id] - The API id; selects the Sigma suite.
 * @returns {object} {instance, undisclosed_indexes}.
 */
export function presentationRelation({P1, generators, domain,
  disclosed_indexes, disclosed_messages, commitment_indexes, Abar, Bbar, D,
  commitments, Y_0, Y_1, api_id}) {
  const L = generators.length - 1;
  const disclosed = new Set(disclosed_indexes);
  const undisclosed_indexes = [];
  for(let i = 0; i < L; i++) {
    if(!disclosed.has(i)) {
      undisclosed_indexes.push(i);
    }
  }
  const U = undisclosed_indexes.length;
  const instance = new (sigmaSuite(api_id).LinearRelation)();
  const iP1 = instance.addElement(P1);
  const iQ1 = instance.addElement(generators[0]);
  const iGi = disclosed_indexes.map(i =>
    instance.addElement(generators[i + 1]));
  const iGj = undisclosed_indexes.map(j =>
    instance.addElement(generators[j + 1]));
  const iAbar = instance.addElement(Abar);
  const iBbar = instance.addElement(Bbar);
  const iD = instance.addElement(D);
  // Scalar indexes: e = 0, r1 = 1, r3 = 2, m_jk = 3 + k, s_h = 3 + U + h
  // Bbar = -e * Abar + r1 * D
  instance.addEquation([[iBbar]], [[0, iAbar, -1n], [1, iD]]);
  // P1 + domain * Q_1 + sum msg_ik * G_ik = r3 * D - sum m_jk * G_jk
  instance.addEquation(
    [[iP1], [iQ1, domain], ...iGi.map((e, k) => [e, disclosed_messages[k]])],
    [[2, iD], ...iGj.map((e, k) => [3 + k, e, -1n])]);
  const N = commitments.length;
  if(N > 0) {
    const iY0 = instance.addElement(Y_0);
    const iY1 = instance.addElement(Y_1);
    const iC = commitments.map(C => instance.addElement(C));
    for(let h = 0; h < N; h++) {
      const k = undisclosed_indexes.indexOf(commitment_indexes[h]);
      // C_h = s_h * Y_0 + m_(c_h) * Y_1
      instance.addEquation([[iC[h]]], [[3 + U + h, iY0], [3 + k, iY1]]);
    }
  }
  return {instance, undisclosed_indexes};
}

// ----------------------------------------------------------------------------
// Commitment
// ----------------------------------------------------------------------------

/**
 * Commit: commitment to committed_messages with a compact Sigma proof.
 *
 * @param {Array} committed_messages - [flag, Uint8Array] pairs.
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars; draws
 * secret_prover_blind.
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional Sigma trace sink.
 * @returns {Array} [commitment_with_proof, secret_prover_blind].
 */
export async function Commit(committed_messages, api_id,
  rand_scalars = calculate_random_scalars, nonce_rng = null,
  trace = null) {
  const msgScalars = await messages_to_scalars(committed_messages, api_id);
  const M = msgScalars.length;
  const gens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  return CoreCommit(gens.generators.slice(0, M + 1), msgScalars, api_id,
    rand_scalars, nonce_rng, trace);
}

/**
 * CoreCommit with a compact Sigma proof for the CommitmentProof relation.
 *
 * @param {Array} blind_generators - (Q_2, J_1, ..., J_M).
 * @param {Array<bigint>} committed_message_scalars - (msg_1, ..., msg_M).
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars.
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional Sigma trace sink.
 * @returns {Array} [commitment_with_proof, secret_prover_blind].
 */
export async function CoreCommit(blind_generators, committed_message_scalars,
  api_id, rand_scalars = calculate_random_scalars, nonce_rng = null,
  trace = null) {
  const M = committed_message_scalars.length;
  if(blind_generators.length !== M + 1) {
    throw new TypeError('Wrong size blind_generator array');
  }
  const [Q_2, ...J] = blind_generators;
  const [secret_prover_blind] = await rand_scalars(1);
  let C = mul(Q_2, secret_prover_blind);
  for(let i = 0; i < M; i++) {
    C = C.add(mul(J[i], committed_message_scalars[i]));
  }
  if(C.equals(Q_2.constructor.ZERO)) {
    throw new TypeError('CoreCommit: commitment is the identity');
  }
  const sigma = sigmaSuite(api_id);
  const instance = commitmentRelation(blind_generators, C, api_id);
  const narg = sigma.proveCompact(commitTag(api_id), instance,
    [secret_prover_blind, ...committed_message_scalars],
    nonce_rng ?? sigma.randomScalar, trace);
  return [concatBytes(C.toBytes(true), narg), secret_prover_blind];
}

/**
 * Validates an optional commitment with proof. Returns Identity_G1 for an
 * absent (empty) commitment; throws if a supplied one does not verify.
 *
 * @param {Uint8Array} commitment_with_proof - Commitment octets, or empty.
 * @param {Array|object} blind_generators - (Q_2, J_1, ..., J_M), or a
 * generator object {generators} as returned by prepareGenerators, of which the
 * first M + 1 are used.
 * @param {string} api_id - The API id.
 * @returns {object} The commitment point.
 */
export function deserialize_and_validate_commit(commitment_with_proof,
  blind_generators, api_id) {
  const {NE, NS, Point, deserializeElements, verifyCompact} =
    sigmaSuite(api_id);
  if(!commitment_with_proof || commitment_with_proof.length === 0) {
    return Point.ZERO;
  }
  if(commitment_with_proof.length < NE + 2 * NS) {
    throw new TypeError('commitment with proof too short');
  }
  const [C] = deserializeElements(commitment_with_proof.slice(0, NE));
  if(C.equals(Point.ZERO)) {
    throw new TypeError('commitment is the identity');
  }
  const narg = commitment_with_proof.slice(NE);
  if(!Array.isArray(blind_generators)) {
    const M = calcM(commitment_with_proof, api_id);
    if(blind_generators.generators.length < M + 1) {
      throw new TypeError('not enough generators');
    }
    blind_generators = blind_generators.generators.slice(0, M + 1);
  }
  if(narg.length !== (blind_generators.length + 1) * NS) {
    throw new TypeError('commitment proof length does not match generators');
  }
  if(!verifyCompact(commitTag(api_id), commitmentRelation(blind_generators,
    C, api_id), narg)) {
    throw new TypeError('Commitment did not validate!');
  }
  return C;
}

/**
 * BlindSign using a commitment with a compact Sigma proof.
 *
 * @param {bigint} SK - Secret key scalar.
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} commitment_with_proof - Commitment octets, or empty.
 * @param {Uint8Array} header - Header.
 * @param {Array} messages - Signer [flag, Uint8Array] pairs.
 * @param {string} api_id - The API id.
 * @returns {Uint8Array} The signature.
 */
export async function BlindSign(SK, PK, commitment_with_proof, header,
  messages, api_id) {
  const L = messages.length;
  const M = calcM(commitment_with_proof, api_id);
  const gens = await prepareGenerators(L + 1, api_id);
  const blindGens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  const commitment = deserialize_and_validate_commit(commitment_with_proof,
    blindGens.generators.slice(0, M + 1), api_id);
  const message_scalars = await messages_to_scalars(messages, api_id);
  const B = await B_calculate(PK, gens, blindGens, commitment,
    message_scalars, header, api_id);
  return FinalizeBlindSign(SK, B, api_id);
}

// ----------------------------------------------------------------------------
// Presentation proofs
// ----------------------------------------------------------------------------

/**
 * proof_to_octets: Abar || Bbar || D || C_1 || ... || C_N || narg_string.
 *
 * @param {object} Abar - Point.
 * @param {object} Bbar - Point.
 * @param {object} D - Point.
 * @param {Array} commitments - (C_1, ..., C_N).
 * @param {Uint8Array} narg - The compact NARG string.
 * @returns {Uint8Array} The proof octets.
 */
export function proof_to_octets(Abar, Bbar, D, commitments, narg) {
  return concatBytes(...[Abar, Bbar, D, ...commitments]
    .map(P => P.toBytes(true)), narg);
}

/**
 * octets_to_proof for U undisclosed messages and N commitments. Throws on
 * a bad length, an invalid point or an identity point.
 *
 * @param {Uint8Array} proof - Proof octets.
 * @param {number} U - Number of undisclosed messages.
 * @param {number} N - Number of committed disclosures.
 * @param {string} [api_id] - The API id; selects the curve and lengths.
 * @returns {object} {Abar, Bbar, D, commitments, narg}.
 */
export function octets_to_proof(proof, U, N, api_id) {
  const {NE, NS, Point, deserializeElements} = sigmaSuite(api_id);
  if(proof.length !== (3 + N) * NE + (4 + U + N) * NS) {
    throw new TypeError('octets_to_proof: bad proof length');
  }
  const offset = (3 + N) * NE;
  const points = deserializeElements(proof.slice(0, offset));
  if(points.some(P => P.equals(Point.ZERO))) {
    throw new TypeError('octets_to_proof: identity point');
  }
  const [Abar, Bbar, D, ...commitments] = points;
  return {Abar, Bbar, D, commitments, narg: proof.slice(offset)};
}

/**
 * CoreProofGen with a compact Sigma proof of BbsProofWithCommitments.
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} signature - Signature octets.
 * @param {object} gens - {P1, generators: (Q_1, G_1, ..., G_L, ...)}.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {Array<bigint>} messages - All L signed scalars.
 * @param {Array<number>} disclosed_indexes - Ascending, in [0, L).
 * @param {Array<number>} commitment_indexes - Ascending, in [0, L).
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars; called once with
 * 2 + N for (r1, r2, s_1, ..., s_N).
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional trace sink.
 * @param {object} [extension] - For interfaces that extend the relation
 * (e.g. pseudonyms): {tag, extend(instance, ctx)}. tag replaces the
 * presentation tag; extend appends elements and equations, where
 * ctx = {undisclosed_indexes, scalarIndex(i)} maps a signed message index to
 * its witness scalar index.
 * @returns {Array} [proof, add_zkp_info].
 */
export async function CoreProofGen(PK, signature, gens, header, ph, messages,
  disclosed_indexes, commitment_indexes, api_id,
  rand_scalars = calculate_random_scalars, nonce_rng = null,
  trace = null, extension = null) {
  const {A, e} = octets_to_sig(signature, api_id);
  const {Fr} = getSuite(api_id);
  const sigma = sigmaSuite(api_id);
  const L = messages.length;
  if(gens.generators.length < L + 1) {
    throw new TypeError('CoreProofGen: not enough generators');
  }
  const generators = gens.generators.slice(0, L + 1);
  if(!isStrictlyAscending(commitment_indexes, L) ||
    !isStrictlyAscending(disclosed_indexes, L) ||
    commitment_indexes.some(c => disclosed_indexes.includes(c))) {
    throw new TypeError('CoreProofGen: invalid indexes');
  }
  const N = commitment_indexes.length;
  const [Q_1, ...G] = generators;
  const domain = await calculate_domain(PK, Q_1, G, header, api_id);
  let B = gens.P1.add(mul(Q_1, domain));
  for(let i = 0; i < L; i++) {
    B = B.add(mul(G[i], messages[i]));
  }
  const [r1, r2, ...s] = await rand_scalars(2 + N);
  if(r2 === 0n) {
    throw new TypeError('CoreProofGen: r2 is zero');
  }
  const r3 = Fr.inv(r2);
  const D = mul(B, r2);
  const Abar = mul(A, Fr.mul(r1, r2));
  const Bbar = mul(D, r1).subtract(mul(Abar, e));
  if([Abar, Bbar, D].some(P => P.equals(sigma.Point.ZERO))) {
    throw new TypeError('CoreProofGen: identity point');
  }
  const [Y_0, Y_1] = (await prepareGenerators(2, 'COM_DIS_' + api_id))
    .generators;
  const commitments = commitment_indexes.map((c, h) =>
    mul(Y_0, s[h]).add(mul(Y_1, messages[c])));
  if(commitments.some(C => C.equals(sigma.Point.ZERO))) {
    throw new TypeError('CoreProofGen: identity commitment');
  }
  const {instance, undisclosed_indexes} = presentationRelation({
    P1: gens.P1, generators, domain, disclosed_indexes,
    disclosed_messages: disclosed_indexes.map(i => messages[i]),
    commitment_indexes, Abar, Bbar, D, commitments, Y_0, Y_1, api_id});
  if(extension) {
    extension.extend(instance, extensionContext(undisclosed_indexes));
  }
  const witness = [e, r1, r3, ...undisclosed_indexes.map(j => messages[j]),
    ...s];
  const sigmaTrace = trace ? {} : null;
  const tag = extension ? extension.tag : proofTag(api_id, ph);
  const narg = sigma.proveCompact(tag, instance, witness,
    nonce_rng ?? sigma.randomScalar, sigmaTrace);
  if(trace) {
    Object.assign(trace, {r1, r2, s, A, Abar, Bbar, D, domain, commitments,
      ...sigmaTrace});
  }
  const proof = proof_to_octets(Abar, Bbar, D, commitments, narg);
  const add_zkp_info = {
    committed_message_scalars: commitment_indexes.map(c => messages[c]),
    commitment_rands: s
  };
  return [proof, add_zkp_info];
}

/**
 * CoreProofVerify. Returns false (never throws) on invalid input.
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} proof - Proof octets.
 * @param {object} gens - {P1, generators: (Q_1, G_1, ..., G_L)}.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {Array<bigint>} disclosed_messages - Disclosed scalars.
 * @param {Array<number>} disclosed_indexes - Ascending, in [0, L).
 * @param {Array<number>} commitment_indexes - Ascending, in [0, L).
 * @param {string} api_id - The API id.
 * @param {object} [extension] - As for CoreProofGen.
 * @returns {boolean} Whether the proof is valid.
 */
export async function CoreProofVerify(PK, proof, gens, header, ph,
  disclosed_messages, disclosed_indexes, commitment_indexes, api_id,
  extension = null) {
  try {
    const W = octets_to_pubkey(PK, api_id);
    const {curve, pairingCheck} = getSuite(api_id);
    const generators = gens.generators;
    const L = generators.length - 1;
    const N = commitment_indexes.length;
    const R = disclosed_indexes.length;
    if(L < 0 || disclosed_messages.length !== R ||
      !isStrictlyAscending(commitment_indexes, L) ||
      !isStrictlyAscending(disclosed_indexes, L) ||
      commitment_indexes.some(c => disclosed_indexes.includes(c))) {
      return false;
    }
    const {Abar, Bbar, D, commitments, narg} =
      octets_to_proof(proof, L - R, N, api_id);
    const [Q_1, ...G] = generators;
    const domain = await calculate_domain(PK, Q_1, G, header, api_id);
    const [Y_0, Y_1] = (await prepareGenerators(2, 'COM_DIS_' + api_id))
      .generators;
    const {instance, undisclosed_indexes} = presentationRelation({
      P1: gens.P1, generators, domain, disclosed_indexes, disclosed_messages,
      commitment_indexes, Abar, Bbar, D, commitments, Y_0, Y_1, api_id});
    if(extension) {
      extension.extend(instance, extensionContext(undisclosed_indexes));
    }
    const tag = extension ? extension.tag : proofTag(api_id, ph);
    if(!sigmaSuite(api_id).verifyCompact(tag, instance, narg)) {
      return false;
    }
    // e(Abar, W) * e(-Bbar, BP2) == Identity_GT
    return pairingCheck([{g1: Abar, g2: W},
      {g1: Bbar.negate(), g2: curve.G2.Point.BASE}]);
  } catch{
    return false;
  }
}

function disclosureIndexes(disclosures, L, offset = 0) {
  const disclosed = [];
  const committed = [];
  for(let i = 0; i < L; i++) {
    if(disclosures[i] === 'DISCLOSE') {
      disclosed.push(i + offset);
    } else if(disclosures[i] === 'COMMIT') {
      committed.push(i + offset);
    } else if(disclosures[i] !== 'HIDE') {
      throw new TypeError(`invalid disclosure value: ${disclosures[i]}`);
    }
  }
  return [disclosed, committed];
}

/**
 * BlindProofGen with compact Sigma proofs. Same inputs as
 * BlindBBS.BlindProofGen plus an optional nonce_rng and trace.
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} signature - Signature octets.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {Array} messages - Signer [flag, Uint8Array] pairs.
 * @param {Array} blind_messages - Prover [flag, Uint8Array] pairs.
 * @param {Array} message_disclosures - DISCLOSE/HIDE/COMMIT per message.
 * @param {Array} blind_message_disclosures - Same, per blind message.
 * @param {bigint|null} secret_prover_blind - Prover blind, or null.
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars.
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional trace sink.
 * @returns {Array} [proof, add_zkp_info].
 */
export async function BlindProofGen(PK, signature, header, ph, messages,
  blind_messages, message_disclosures, blind_message_disclosures,
  secret_prover_blind, api_id, rand_scalars = calculate_random_scalars,
  nonce_rng = null, trace = null) {
  const L = messages.length;
  const M = blind_messages.length;
  if(message_disclosures.length !== L ||
    blind_message_disclosures.length !== M) {
    throw new TypeError('BlindProofGen: disclosure list length mismatch');
  }
  const [disclosed, committed] = disclosureIndexes(message_disclosures, L);
  const [blindDisclosed, blindCommitted] =
    disclosureIndexes(blind_message_disclosures, M);
  const [message_scalars, combinedGens] = await prepare_parameters(messages,
    blind_messages, L + 1, M + 1, secret_prover_blind, api_id);
  return CoreProofGen(PK, signature, combinedGens, header, ph, message_scalars,
    get_combined_idxs(L, disclosed, blindDisclosed),
    get_combined_idxs(L, committed, blindCommitted), api_id, rand_scalars,
    nonce_rng, trace);
}

/**
 * BlindProofVerify with compact Sigma proofs. message_disclosures covers
 * the signer messages followed by the prover's blind messages (not the
 * prover blind).
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} proof - Proof octets.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {number} issuer_known_messages_no - Number of signer messages.
 * @param {Array} disclosed_messages - Disclosed [flag, Uint8Array] pairs.
 * @param {Array} message_disclosures - DISCLOSE/HIDE/COMMIT per message.
 * @param {string} api_id - The API id.
 * @returns {boolean} Whether the proof is valid.
 */
export async function BlindProofVerify(PK, proof, header, ph,
  issuer_known_messages_no, disclosed_messages, message_disclosures, api_id) {
  try {
    const total = message_disclosures.length;
    if(issuer_known_messages_no > total) {
      return false;
    }
    const [disclosed, committed] = disclosureIndexes(message_disclosures,
      total);
    if(disclosed.length !== disclosed_messages.length) {
      return false;
    }
    const proofIndex = i => (i < issuer_known_messages_no ? i : i + 1);
    const gens = await prepareGenerators(issuer_known_messages_no + 1, api_id);
    const blindGens = await prepareGenerators(
      total - issuer_known_messages_no + 1, 'BLIND_' + api_id);
    const combinedGens = {P1: gens.P1,
      generators: [...gens.generators, ...blindGens.generators]};
    const scalars = await messages_to_scalars(disclosed_messages, api_id);
    return await CoreProofVerify(PK, proof, combinedGens, header, ph, scalars,
      disclosed.map(proofIndex), committed.map(proofIndex), api_id);
  } catch{
    return false;
  }
}
