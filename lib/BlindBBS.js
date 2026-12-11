/* Blind BBS signatures, draft-irtf-cfrg-bbs-blind-signatures-06.
   Commitment and presentation proofs are compact Sigma proofs
   (draft-irtf-cfrg-sigma-protocols-04, lib/Sigma.js).
   API is subject to change!
*/
/*global TextEncoder, console*/
/* eslint-disable max-len */
import {bytesToHex, calculate_domain, calculate_random_scalars,
  hash_to_scalar, numberToHex, octets_to_pubkey, octets_to_sig, os2ip,
  prepareGenerators, serialize, signature_to_octets, verify} from './BBS.js';
import {CIPHERSUITE_ID, concatBytes, deserializeElements, LE,
  LinearRelation, NE, NS, proveCompact, randomScalar, serializeElements,
  verifyCompact} from './Sigma.js';
import {bls12_381 as bls} from '@noble/curves/bls12-381.js';

const GEN_TRACE_INFO = false; // Set to true to send trace info to console.
const GEN_TRACE_OBJECT = true; // Set to true to generate trace info object for test vector generation.
export const traceInfo = {};

const SCALAR_LENGTH = 32;
// const EXPAND_LEN = 48;
const POINT_LENGTH = 48;
const rPrimeOrder = bls.fields.Fr.ORDER; // prime order of the subgroups G1, G2

/**
 * This function converts (hashes) byte array messages into scalars representing
 * the messages for use in signature/proof operations.
 *
 * @async
 * @param {Array} messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value. The string indicates whether the Uint8Array
 * should be hashed to a scalar or converted directly to a scalar.
 * Uint8Array is converted to a JavaScript BigInt and no hashing is performed
 *
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Array} - An array of scalars (bigint) representing the messages.
 * @throws {TypeError} If a RAW value is not less than the group order r, or a
 * message has a flag other than "RAW" or "HASH".
 */
export async function messages_to_scalars(messages, api_id) {
  const dst = new TextEncoder().encode(
    api_id + 'MAP_MSG_TO_SCALAR_AS_HASH_'
  );
  const scalars = [];
  for(let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    // Check if Uint8Array or Object with type information
    if(!Array.isArray(msg)) { // just a Uint8Array value so hash it
      const stuff = await hash_to_scalar(msg, dst, api_id);
      scalars.push(stuff);
    } else {
      switch(msg[0]) {
        case 'RAW': {
          const scalar = os2ip(msg[1]);
          if(scalar >= rPrimeOrder) {
            throw new TypeError(`RAW message ${i} is not a valid scalar (>= r)`);
          }
          scalars.push(scalar);
          break;
        }
        case 'HASH': {
          const stuff = await hash_to_scalar(msg[1], dst, api_id);
          scalars.push(stuff);
          break;
        }
        default:
          throw new TypeError(`Message ${i} has unknown flag: ${msg[0]}`);
      }
    }
  }
  return scalars;
}

export async function B_calculate(PK, generators, blind_generators, commitment,
  message_scalars, header, api_id) {
  // Deserialization:
  // 1. L = length(messages)
  const L = message_scalars.length;
  // 2. M = length(blind_generators) - 1
  const M = blind_generators.generators.length - 1;
  // 3. if L <= 0 or M <=0, return INVALID **TO STRICT?**
  // **TODO** implement above check once we resolve issue.
  // 5. (Q_1, H_1, ..., H_L) = generators
  const [Q_1, ...H] = generators.generators;
  // 6. (Q_2, J_1, ..., J_M) = blind_generators
  const [Q_2, ...J] = blind_generators.generators;

  // Procedure:
  // 1. domain = calculate_domain(PK, Q_1, (H_1, ..., H_L, Q_2, J_1, ..., J_M), header, api_id)
  const domain = await calculate_domain(PK, Q_1, [...H, Q_2, ...J], header, api_id);


  // Procedure:
  // 1. B = P1 + H_1 * msg_1 + ... + H_L * msg_L + commitment
  // We'll bring in Q_1 * domain in FinalizeBlindSign
  // **TODO**: RESOLVE INCONSISTENCY IN B COMPUTATION COMPARED TO PREVIOUS SPEC
  // **OLD** 5. B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L + commit
  // **OLD** let B = gens.P1;
  // **OLD** B = B.add(Q_1.multiply(domain));
  let B = generators.P1;
  B = B.add(Q_1.multiply(domain));
  for(let i = 0; i < message_scalars.length; i++) {
    B = B.add(H[i].multiply(message_scalars[i]));
  }
  B = B.add(commitment);
  // 2. if B is Identity_G1, return INVALID
  if(B.equals(bls.G1.Point.ZERO)) {
    new Error('B equals Identity_G1, Invalid!');
  }
  // 3. return B
  if(GEN_TRACE_OBJECT) {
    traceInfo.BCalculate = {
      B: bytesToHex(B.toBytes(true)),
      domain: numberToHex(domain, SCALAR_LENGTH),
    };
  }
  return B;
}

export async function FinalizeBlindSign(SK, B, api_id) {
  // TODO step 1 check
  const valArray = [
    {type: 'Scalar', value: SK},
    {type: 'GPoint', value: B}
  ];
  const e_serial_octs = serialize(valArray);
  // 3. e = BBS.hash_to_scalar(e_octs, signature_dst)
  const sig_dst = new TextEncoder().encode(api_id + 'H2S_');
  const e = await hash_to_scalar(e_serial_octs, sig_dst, api_id);
  // 4. A = B * (1 / (SK + e))
  // For this we need to work in Fr which noble-BLS12-381 provides
  const denom = bls.fields.Fr.add(bls.fields.Fr.create(SK), bls.fields.Fr.create(e));
  const num = bls.fields.Fr.inv(denom);
  const A = B.multiply(num);
  const sig = signature_to_octets(A, e);
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from FinalizeBlindSign',
      B: bytesToHex(B.toBytes(true)),
      A: bytesToHex(A.toBytes(true)),
      e: numberToHex(e, SCALAR_LENGTH),
      sig: bytesToHex(sig)
    };
    console.log(JSON.stringify(info, null, 2));
  }
  // 5. return signature_to_octets((A, e))
  return sig;
}

/**
 * Helper function to get the number of committed messages in a commitment with
 * proof.
 *
 * @param {Uint8Array} commitment_with_proof - The raw bytes for this value.
 * @returns {number} - The number of blind generators used by the commitment, if any.
 */
export function calcM(commitment_with_proof) {
  //  Note: commitment is a G1 point and proof = [s_hat, ...mHat, challenge];
  //  So M = (length(commitment_with_proof) - point_length - 2*scalar_length)/scalar_length
  if(!commitment_with_proof) {
    return 0;
  }
  if(commitment_with_proof.length == 0) {
    return 0;
  }
  const M = commitment_with_proof.length - POINT_LENGTH - 2 * SCALAR_LENGTH;
  if(M < 0 || M % SCALAR_LENGTH !== 0) {
    throw new Error('Invalid commitment with proof length');
  }
  return M / SCALAR_LENGTH;
}

/**
 *
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} signature - A previously computed signature.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Array} messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.
 * @param {Array} blind_messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.
 * @param {bigint} secret_prover_blind - For committed messages or 0n if not
 * used.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {boolean} - True or False depending on whether the signature
 *  is valid.
 */
export async function BlindVerify(PK, signature, header, messages, blind_messages,
  secret_prover_blind, api_id) {
  const L = messages.length;
  const M = blind_messages.length;
  const [allScalars, combinedGens] = await prepare_parameters(messages, blind_messages,
    L + 1, M + 1, secret_prover_blind, api_id);
  const res = await verify(PK, signature, header, allScalars, combinedGens, api_id);
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from BlindBBS BlindVerify',
      L, M,
      secret_prover_blind: numberToHex(secret_prover_blind, SCALAR_LENGTH)
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return res;
}

export function get_combined_idxs(L, disclosed_indexes, disclosed_commitment_indexes) {
  const combined_idxs = [];
  for(const i of disclosed_indexes) {
    combined_idxs.push(i);
  }
  for(const j of disclosed_commitment_indexes) {
    combined_idxs.push(L + j + 1);
  }
  return combined_idxs;
}
/**
 *
 * @param {Array} messages - A vector of octet strings. If not supplied, it
 * defaults to the empty array.
 * @param {Array} committed_messages - A vector of octet strings. If not
 * supplied, it defaults to the empty array.
 * @param {number} generators_number - The number of "regular" generators to prepare.
 * @param {number} blind_generators_number - The number of "blind" generators to prepare.
 * @param {bigint} secret_prover_blind - A scalar value or NONE (null).
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Array} - An array, [message_scalars, generators], containing message_scalars
 * of scalar values and a vector generators of points from the G1 subgroup.
 */
export async function prepare_parameters(messages, committed_messages,
  generators_number, blind_generators_number, secret_prover_blind, api_id) {
  const message_scalars = await messages_to_scalars(messages, api_id);
  let committed_message_scalars = [];
  // 3. if secret_prover_blind != NONE;
  //       committed_message_scalars.append(secret_prover_blind)
  if(secret_prover_blind !== null) {
    committed_message_scalars.push(bls.fields.Fr.create(secret_prover_blind));
  }
  // 4. committed_message_scalars.append(BBS.messages_to_scalars(committed_messages, api_id))
  const tempScalars = await messages_to_scalars(committed_messages, api_id);
  committed_message_scalars = committed_message_scalars.concat(tempScalars);
  // 5. generators = BBS.create_generators(generators_number, api_id)
  const gens = await prepareGenerators(generators_number, api_id);
  // 6. blind_generators = BBS.create_generators(blind_generators_number, "BLIND_" || api_id)
  const blindGens = await prepareGenerators(blind_generators_number, 'BLIND_' + api_id);
  const allScalars = [...message_scalars, ...committed_message_scalars];
  const combinedGens = {
    P1: gens.P1,
    generators: [...gens.generators, ...blindGens.generators]
  };
  // 7. return (message_scalars.append(committed_message_scalars), generators.append(blind_generators))
  return [allScalars, combinedGens];
}

const G1 = bls.G1.Point;
const Fr = bls.fields.Fr;
const te = new TextEncoder();

function I2OSP8(n) {
  return LE(n, 8).reverse();
}

function mul(P, k) {
  return k === 0n ? G1.ZERO : P.multiply(k);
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
    te.encode('COMMIT_CMPT-with-' + CIPHERSUITE_ID));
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
    te.encode('BLINDPROOF_CMPT-with-' + CIPHERSUITE_ID + '-'),
    I2OSP8(ph.length), ph);
}

/**
 * Relation CommitmentProof(Q_2, J_1, ..., J_M, C):
 *   Witness: secret_prover_blind, msg_1, ..., msg_M
 *   C = secret_prover_blind * Q_2 + msg_1 * J_1 + ... + msg_M * J_M
 *
 * @param {Array} blind_generators - (Q_2, J_1, ..., J_M).
 * @param {object} C - The commitment point.
 * @returns {LinearRelation} The instance.
 */
export function commitmentRelation(blind_generators, C) {
  const instance = new LinearRelation();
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
 * @returns {object} {instance, undisclosed_indexes}.
 */
export function presentationRelation({P1, generators, domain,
  disclosed_indexes, disclosed_messages, commitment_indexes, Abar, Bbar, D,
  commitments, Y_0, Y_1}) {
  const L = generators.length - 1;
  const disclosed = new Set(disclosed_indexes);
  const undisclosed_indexes = [];
  for(let i = 0; i < L; i++) {
    if(!disclosed.has(i)) {
      undisclosed_indexes.push(i);
    }
  }
  const U = undisclosed_indexes.length;
  const instance = new LinearRelation();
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
  rand_scalars = calculate_random_scalars, nonce_rng = randomScalar,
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
  api_id, rand_scalars = calculate_random_scalars, nonce_rng = randomScalar,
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
  if(C.equals(G1.ZERO)) {
    throw new TypeError('CoreCommit: commitment is the identity');
  }
  const instance = commitmentRelation(blind_generators, C);
  const narg = proveCompact(commitTag(api_id), instance,
    [secret_prover_blind, ...committed_message_scalars], nonce_rng, trace);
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
  if(!commitment_with_proof || commitment_with_proof.length === 0) {
    return G1.ZERO;
  }
  if(commitment_with_proof.length < NE + 2 * NS) {
    throw new TypeError('commitment with proof too short');
  }
  const [C] = deserializeElements(commitment_with_proof.slice(0, NE));
  if(C.equals(G1.ZERO)) {
    throw new TypeError('commitment is the identity');
  }
  const narg = commitment_with_proof.slice(NE);
  if(!Array.isArray(blind_generators)) {
    const M = calcM(commitment_with_proof);
    if(blind_generators.generators.length < M + 1) {
      throw new TypeError('not enough generators');
    }
    blind_generators = blind_generators.generators.slice(0, M + 1);
  }
  if(narg.length !== (blind_generators.length + 1) * NS) {
    throw new TypeError('commitment proof length does not match generators');
  }
  if(!verifyCompact(commitTag(api_id), commitmentRelation(blind_generators,
    C), narg)) {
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
  const M = calcM(commitment_with_proof);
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
  return concatBytes(serializeElements([Abar, Bbar, D, ...commitments]), narg);
}

/**
 * octets_to_proof for U undisclosed messages and N commitments. Throws on
 * a bad length, an invalid point or an identity point.
 *
 * @param {Uint8Array} proof - Proof octets.
 * @param {number} U - Number of undisclosed messages.
 * @param {number} N - Number of committed disclosures.
 * @returns {object} {Abar, Bbar, D, commitments, narg}.
 */
export function octets_to_proof(proof, U, N) {
  if(proof.length !== (3 + N) * NE + (4 + U + N) * NS) {
    throw new TypeError('octets_to_proof: bad proof length');
  }
  const offset = (3 + N) * NE;
  const points = deserializeElements(proof.slice(0, offset));
  if(points.some(P => P.equals(G1.ZERO))) {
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
  rand_scalars = calculate_random_scalars, nonce_rng = randomScalar,
  trace = null, extension = null) {
  const {A, e} = octets_to_sig(signature);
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
  if([Abar, Bbar, D].some(P => P.equals(G1.ZERO))) {
    throw new TypeError('CoreProofGen: identity point');
  }
  const [Y_0, Y_1] = (await prepareGenerators(2, 'COM_DIS_' + api_id))
    .generators;
  const commitments = commitment_indexes.map((c, h) =>
    mul(Y_0, s[h]).add(mul(Y_1, messages[c])));
  if(commitments.some(C => C.equals(G1.ZERO))) {
    throw new TypeError('CoreProofGen: identity commitment');
  }
  const {instance, undisclosed_indexes} = presentationRelation({
    P1: gens.P1, generators, domain, disclosed_indexes,
    disclosed_messages: disclosed_indexes.map(i => messages[i]),
    commitment_indexes, Abar, Bbar, D, commitments, Y_0, Y_1});
  if(extension) {
    extension.extend(instance, extensionContext(undisclosed_indexes));
  }
  const witness = [e, r1, r3, ...undisclosed_indexes.map(j => messages[j]),
    ...s];
  const sigmaTrace = trace ? {} : null;
  const tag = extension ? extension.tag : proofTag(api_id, ph);
  const narg = proveCompact(tag, instance, witness, nonce_rng, sigmaTrace);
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
    const W = octets_to_pubkey(PK);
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
      octets_to_proof(proof, L - R, N);
    const [Q_1, ...G] = generators;
    const domain = await calculate_domain(PK, Q_1, G, header, api_id);
    const [Y_0, Y_1] = (await prepareGenerators(2, 'COM_DIS_' + api_id))
      .generators;
    const {instance, undisclosed_indexes} = presentationRelation({
      P1: gens.P1, generators, domain, disclosed_indexes, disclosed_messages,
      commitment_indexes, Abar, Bbar, D, commitments, Y_0, Y_1});
    if(extension) {
      extension.extend(instance, extensionContext(undisclosed_indexes));
    }
    const tag = extension ? extension.tag : proofTag(api_id, ph);
    if(!verifyCompact(tag, instance, narg)) {
      return false;
    }
    // e(Abar, W) * e(Bbar, -BP2) == Identity_GT
    const gt = bls.fields.Fp12.finalExponentiate(bls.fields.Fp12.mul(
      bls.pairing(Abar, W, false),
      bls.pairing(Bbar, bls.G2.Point.BASE.negate(), false)));
    return bls.fields.Fp12.eql(gt, bls.fields.Fp12.ONE);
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
  nonce_rng = randomScalar, trace = null) {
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
