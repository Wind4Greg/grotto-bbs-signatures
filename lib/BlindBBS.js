/* Functions used in Blind BBS signature operations.
   API is subject to change!
*/
/*global TextEncoder, console*/
/* eslint-disable max-len */
import {API_ID_BLIND_BBS_SHAKE, bytesToHex, calculate_domain, calculate_random_scalars, concat,
  hash_to_scalar, i2osp, numberToHex, octets_to_proof as bbs_octets_to_proof,
  octets_to_pubkey, octets_to_sig, os2ip, prepareGenerators, ProofFinalize,
  getSuite, ProofInit, ProofVerifyInit, serialize, signature_to_octets, verify}
  from './BBS.js';

const GEN_TRACE_INFO = false; // Set to true to send trace info to console.
const GEN_TRACE_OBJECT = true; // Set to true to generate trace info object for test vector generation.
export const traceInfo = {};

// Curve-specific lengths, fields and groups come from getSuite(api_id).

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
          if(scalar >= getSuite(api_id).rPrimeOrder) {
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

/**
 * This operation is used by the Prover to create commitment to a set of
 * messages (committed_messages), that they intend to include in the blind
 * signature.
 *  Note that this operation returns both the serialized combination of the
 *  commitment and its proof of correctness (commitment_with_proof), as well as
 *  the random scalar used to blind the commitment (secret_prover_blind).
 *
 * @param {Array} committed_messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.
 * @param {string} api_id - The API id for the signature suite.
 * @param {Function} rand_scalars - A function for generating cryptographically
 *  secure random or pseudo random scalars.
 * @returns {Array}  - Comprising an octet string (Uint8Array) for the commitment with proof
 * and a the secret_prover_blind scalar in that order.
 */

export async function Commit(committed_messages, api_id,
  rand_scalars = calculate_random_scalars) {
  const msgScalars = await messages_to_scalars(committed_messages, api_id);
  const M = committed_messages.length;
  // 2. blind_generators = BBS.create_generators(length(committed_message_scalars) + 1, "BLIND_" || api_id)
  const startTime = new Date();
  const gens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  const endTime = new Date();
  // console.log(`Create generators time = ${endTime - startTime}ms`);
  const blind_generators = gens.generators.slice(0, M + 1);
  // 3. return CoreCommit(committed_message_scalars, blind_generators, api_id)
  return CoreCommit(blind_generators, msgScalars, api_id, rand_scalars);
}

/**
 *
 * @param {Array} blind_generators - An array of blind generators including Q2.
 * @param {Array} committed_message_scalars - An array of message scalars for the committed messages.
 * @param {string} api_id - The API id for the signature suite.
 * @param {Function} rand_scalars - A function for generating cryptographically
 * secure random or pseudo random scalars.
 * @returns {Array}  - Comprising an octet string (Uint8Array) for the commitment with proof
 * and a the secret_prover_blind scalar in that order.
 */
export async function CoreCommit(blind_generators, committed_message_scalars, api_id, rand_scalars) {
  const {Fr, SCALAR_LENGTH} = getSuite(api_id);
  // Deserialization:
  // 1. M = length(committed_messages)
  const M = committed_message_scalars.length;
  // 2. if length(blind_generators) != M + 1, return INVALID
  if(blind_generators.length !== M + 1) {
    throw new TypeError('Wrong size blind_generator array');
  }
  // 3. (Q_2, J_1, ..., J_M) = blind_generators[1..M+1]
  const [Q_2, ...J] = blind_generators;
  // Procedure:
  // 1. (secret_prover_blind, s~, m~_1, ..., m~_M) = BBS.get_random_scalars(M + 2)
  const [secret_prover_blind, s_tilde, ...m_tildes] = await rand_scalars(M + 2, api_id);
  // 2. C = Q_2 * secret_prover_blind + J_1 * msg_1 + ... + J_M * msg_M
  const startCommit = new Date();
  let C = Q_2.multiply(secret_prover_blind);
  for(let i = 0; i < committed_message_scalars.length; i++) {
    C = C.add(J[i].multiply(committed_message_scalars[i]));
  }
  const endCommit = new Date();
  // 3. Cbar = Q_2 * s~ + J_1 * m~_1 + ... + J_M * m~_M
  let Cbar = Q_2.multiply(s_tilde);
  for(let i = 0; i < committed_message_scalars.length; i++) {
    Cbar = Cbar.add(J[i].multiply(m_tildes[i]));
  }
  // 4. challenge = calculate_blind_challenge(C, Cbar, blind_generators, api_id)
  const challenge = await calculate_blind_challenge(C, Cbar, blind_generators,
    api_id);
  // 5. s^ = s~ + secret_prover_blind * challenge
  const s_hat = Fr.add(s_tilde, Fr.mul(secret_prover_blind, challenge));
  // 6. for m in (1, 2, ..., M): m^_i = m~_1 + msg_i * challenge
  const mHat = [];
  for(let i = 0; i < M; i++) {
    const mHati = Fr.add(m_tildes[i],
      Fr.mul(committed_message_scalars[i], challenge));
    mHat.push(mHati);
  }
  // 7. proof = (s^, (m^_1, ..., m^_M), challenge)
  const proof = [s_hat, ...mHat, challenge];
  // 8. commit_with_proof = commitment_with_proof_to_octets(C, proof)
  const commit_with_proof_octs = commitment_with_proof_to_octets(C, proof, api_id);
  const endProof = new Date();
  // console.log(`Commit time = ${endCommit - startCommit}ms, proof time = ${endProof - endCommit}ms`);
  // 9. return (commit_with_proof, secret_prover_blind)
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from Blind BBS CoreCommit',
      M,
      secret_prover_blind: numberToHex(secret_prover_blind, SCALAR_LENGTH),
      s_tilde: numberToHex(s_tilde, SCALAR_LENGTH),
      m_tildes: m_tildes.map(m => numberToHex(m, SCALAR_LENGTH)),
      C: bytesToHex(C.toBytes(true)),
      Cbar: bytesToHex(Cbar.toBytes(true))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  if(GEN_TRACE_OBJECT) {
    traceInfo['CoreCommit'] = {
      count_random_scalars: M + 2,
      s_tilde: numberToHex(s_tilde, SCALAR_LENGTH),
      m_tildes: m_tildes.map(m => numberToHex(m, SCALAR_LENGTH)),
    };
  }
  return [commit_with_proof_octs, secret_prover_blind];
}

async function calculate_blind_challenge(C, Cbar, generators, api_id) {
  // Deserialization:
  // 1. if length(generators) == 0, return INVALID
  if(generators.length == 0) {
    throw new TypeError('Wrong size blind_generator array');
  }
  // 2. M = length(generators) - 1
  const M = generators.length - 1;
  // Procedure:
  // 1. c_arr = (M)
  // 2. c_arr.append(generators)
  // 3. c_octs = serialize(c_arr.append(C, Cbar))
  // 4. return BBS.hash_to_scalar(c_octs, blind_challenge_dst)
  const dst = new TextEncoder().encode(api_id + 'H2S_');
  const c_array = [
    {type: 'NonNegInt', value: M},
  ];
  for(const g of generators) {
    c_array.push({type: 'GPoint', value: g});
  }
  c_array.push({type: 'GPoint', value: C});
  c_array.push({type: 'GPoint', value: Cbar});
  const c_for_hash = serialize(c_array, api_id);
  const c = await hash_to_scalar(c_for_hash, dst, api_id);
  return c;
}

function commitment_with_proof_to_octets(commitment, proof, api_id) {
  let c_array = [
    {type: 'GPoint', value: commitment}
  ];
  const commitment_octs = serialize(c_array, api_id);
  c_array = [];
  for(const scalar of proof) {
    c_array.push({type: 'Scalar', value: scalar});
  }
  const proof_octs = serialize(c_array, api_id);
  return concat(commitment_octs, proof_octs);
}

async function CoreCommitVerify(commitment, commitment_proof, blind_generators, api_id) {
  const {Fr, SCALAR_LENGTH, rPrimeOrder} = getSuite(api_id);
  // Deserialization:
  // 1. (s^, commitments, cp) = commitment_proof
  const [s_hat, commitments, cp] = commitment_proof;
  // 2. M = length(commitments)
  const M = commitments.length;
  // 3. (m^_1, ..., m^_M) = commitments
  const m_hats = commitments;
  // 4. if length(blind_generators) != M + 1, return INVALID
  if(blind_generators.length !== M + 1) {
    throw new TypeError('Wrong size blind_generator array');
  }
  // 5. (Q_2, J_1, ..., J_M) = blind_generators
  const [Q_2, ...Js] = blind_generators;
  // Procedure:
  // 1. Cbar = Q_2 * s^ + J_1 * m^_1 + ... + J_M * m^_M + commitment * (-cp)

  let Cbar = Q_2.multiply(s_hat);
  for(let i = 0; i < Js.length; i++) {
    Cbar = Cbar.add(Js[i].multiply(m_hats[i]));
  }
  Cbar = Cbar.add(commitment.multiply(Fr.neg(cp)));
  // 2. cv = calculate_blind_challenge(commitment, Cbar, blind_generators, api_id)
  const cv = await calculate_blind_challenge(commitment, Cbar, blind_generators, api_id);
  // 3. if cv != cp, return INVALID
  // 4. return VALID
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from Blind BBS verify commitment',
      M,
      s_hat: numberToHex(s_hat, SCALAR_LENGTH),
      m_hats: m_hats.map(m_hat => numberToHex(m_hat, SCALAR_LENGTH)),
      cp: numberToHex(cp, SCALAR_LENGTH),
      cv: numberToHex(cv, SCALAR_LENGTH),
      comparisonCheck: `cv == cp ${cv == cp}`,
      sizeCheck: `cp > order: ${rPrimeOrder < cp}`,
      C: bytesToHex(commitment.toBytes(true)),
      Cbar: bytesToHex(Cbar.toBytes(true))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return (cv == cp);
}

/**
 * Deserializes and validates a commitment with proof octet array.
 *
 * @param {Uint8Array} commitment_with_proof - Commitment with proof encoded in
 * a octet array.
 * @param {object} blind_generators - A (blind) BBS generator object.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Array} [commit, blind_gen_no], a tuple comprising a commitment, and the
 * number of commitment generators used. Or throws an Exception.
 */
export async function deserialize_and_validate_commit(commitment_with_proof,
  blind_generators, api_id) {
  // 1. if commitment_with_proof is the empty string (""), return Identity_G1
  if(!commitment_with_proof) {
    return getSuite(api_id).curve.G1.Point.ZERO;
  }
  if(commitment_with_proof.length == 0) {
    return getSuite(api_id).curve.G1.Point.ZERO;
  }

  // 2. com_res = octets_to_commitment_with_proof(commitment_with_proof)
  // 3.  if com_res is INVALID, return INVALID
  const com_res = octets_to_commitment_with_proof(commitment_with_proof, api_id);
  // 4.  (commit, commit_proof) = com_res
  const [commit, ...commit_proof] = com_res;
  // 5. if length(commit_proof[1]) + 1 != length(blind_generators), return INVALID
  const M = commit_proof[1].length;
  if(blind_generators.generators.length < M + 1) {
    throw new TypeError('not enough generators');
  }
  // 6. validation_res = CoreCommitVerify(commit, commit_proof, blind_generators, api_id)
  // 7. if validation_res is INVALID, return INVALID
  // 8. commitment
  const blind_generators_copy = blind_generators.generators.slice(0, M + 1);
  const res = await CoreCommitVerify(commit, commit_proof, blind_generators_copy, api_id);
  if(!res) {
    throw new TypeError('Commitment did not validate!');
  }
  return commit;
}

function octets_to_commitment_with_proof(commitment_octs, api_id) {
  const {curve, Fr, POINT_LENGTH, SCALAR_LENGTH} = getSuite(api_id);
  // 1.  commit_len_floor = octet_point_length + 2 * octet_scalar_length
  const commit_len_floor = POINT_LENGTH + 2 * SCALAR_LENGTH;
  // 2.  if length(commitment) < commit_len_floor, return INVALID ==> should be commitment_octs not commitment
  if(commitment_octs.length < commit_len_floor) {
    throw new TypeError('commitment octets too short');
  }
  // 3.  C_octets = commitment_octs[0..(octet_point_length - 1)]
  const C_octets = commitment_octs.slice(0, POINT_LENGTH);
  // console.log(`C_octets length = ${C_octets.length}`);
  // 4.  C = octets_to_point_g1(C_octets)
  const C = curve.G1.Point.fromBytes(C_octets);
  // TODO: Perform these checks...`
  // 5.  if C is INVALID, return INVALID
  // 6.  if C == Identity_G1, return INVALID
  // 7.  j = 0
  let j = 0;
  const scalars = [];
  // 8.  index = octet_point_length
  let index = POINT_LENGTH;
  // 9.  while index < length(commitment_octs):
  while(index < commitment_octs.length) {
  // 10.     end_index = index + octet_scalar_length - 1
    const end_index = index + SCALAR_LENGTH;
    // 11.     s_j = OS2IP(proof_octets[index..end_index]) ==> should be commitment_octets not proof_octets
    const s_j = os2ip(commitment_octs.slice(index, end_index));
    scalars.push(s_j);
    // 12.     if s_j = 0 or if s_j >= r, return INVALID
    if((s_j == 0) || (s_j >= Fr.ORDER)) {
      throw new TypeError('Invalid commitment proof scalars');
    }
    // 13.     index += octet_scalar_length
    index += SCALAR_LENGTH;
    // 14.     j += 1
    j++;
  }
  // 15. if index != length(commitment_octs), return INVALID
  if(index !== commitment_octs.length) {
    throw new TypeError('Invalid commitment proof length');
  }
  // 16. if j < 2, return INVALID
  if(j < 2) {
    throw new TypeError('Too few scalars in commitment_octs');
  }
  // Note form of commitment proof: [s_hat, ...mHat, challenge]
  // 17. msg_commitment = ()
  // 18. if j >= 3, set msg_commitment = (s_2, ..., s_(j-1))
  // 19. return (C, (s_0, msg_commitments, s_j))
  if(j === 2) { // [C, s_hat, ...mHat, challenge]
    return [C, scalars[0], [], scalars[1]];
  } else { // [C, s_hat, mHat array, challenge]
    return [C, scalars[0], scalars.slice(1, -1), scalars[scalars.length - 1]];
  }
}

/**
 * Blind signs a commitment after verification and optionally signs an
 * additional list of messages.
 *
 * @param {bigint} SK - A scalar secret key.
 * @param {Uint8Array} PK -  Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} commitment_with_proof - An octet array of the commitment
 * with proof.
 * @param {Uint8Array} header - Header as a byte array.
 * @param {Array} messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.

 * @param {string} api_id - The API id for the signature suite.
 * @returns {Uint8Array} - The signature.
 */
export async function BlindSign(SK, PK, commitment_with_proof, header, messages,
  api_id) {
  // Deserialization:
  // 1. L = length(messages)
  const L = messages.length;
  // calculate the number of blind generators used by the commitment,
  // if any.
  // 2. M = length(commitment_with_proof)
  // 3. if M != 0, M = M - octet_point_length - 2 * octet_scalar_length
  // 4. if M < 0 or M mod octet_scalar_length != 0, return INVALID
  // 5. M = M / octet_scalar_length
  const M = calcM(commitment_with_proof, api_id);
  // Procedure:
  // 1. generators = BBS.create_generators(L + 1, api_id)
  // 2. blind_generators = BBS.create_generators(M + 1, "BLIND_" || api_id)
  const gens = await prepareGenerators(L + 1, api_id);
  // console.log(`BlindSign M = ${M}`);
  const blindGens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  // 3.  commit = deserialize_and_validate_commit(commitment_with_proof, blind_generators, api_id)
  // 4.  if commit is INVALID, return INVALID
  const commitment = await deserialize_and_validate_commit(commitment_with_proof, blindGens, api_id);
  // 5.  (msg_1, ..., msg_L) = BBS.messages_to_scalars(messages, api_id)
  const message_scalars = await messages_to_scalars(messages, api_id);
  // 6.  res = B_calculate(generators, commit, messages)
  // 7.  if res is INVALID, return INVALID
  // 8.  (B) = res
  const B = await B_calculate(PK, gens, blindGens, commitment, message_scalars, header, api_id);
  // 9.  blind_sig = FinalizeBlindSign(SK, PK, B, api_id)
  const blind_sig = await FinalizeBlindSign(SK, B, api_id);
  // 10. if blind_sig is INVALID, return INVALID
  // 11. return blind_sig
  return blind_sig;
}

export async function B_calculate(PK, generators, blind_generators, commitment,
  message_scalars, header, api_id) {
  const {curve, SCALAR_LENGTH} = getSuite(api_id);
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
  if(B.equals(curve.G1.Point.ZERO)) {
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
  const {Fr, SCALAR_LENGTH} = getSuite(api_id);
  // TODO step 1 check
  const valArray = [
    {type: 'Scalar', value: SK},
    {type: 'GPoint', value: B}
  ];
  const e_serial_octs = serialize(valArray, api_id);
  // 3. e = BBS.hash_to_scalar(e_octs, signature_dst)
  const sig_dst = new TextEncoder().encode(api_id + 'H2S_');
  const e = await hash_to_scalar(e_serial_octs, sig_dst, api_id);
  // 4. A = B * (1 / (SK + e))
  // For this we need to work in Fr which noble-BLS12-381 provides
  const denom = Fr.add(Fr.create(SK), Fr.create(e));
  const num = Fr.inv(denom);
  const A = B.multiply(num);
  const sig = signature_to_octets(A, e, api_id);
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
 * @param {string} api_id - The API id, which fixes the point and scalar
 *  lengths.
 * @returns {number} - The number of blind generators used by the commitment, if any.
 */
export function calcM(commitment_with_proof, api_id = API_ID_BLIND_BBS_SHAKE) {
  const {POINT_LENGTH, SCALAR_LENGTH} = getSuite(api_id);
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
      secret_prover_blind: numberToHex(secret_prover_blind,
        getSuite(api_id).SCALAR_LENGTH)
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return res;
}

/**
 * Blind BBS proof generation.
 *
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} signature - A previously computed signature.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Uint8Array} ph - Presentation header, used during proof creation.
 * @param {Array} messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.
 * @param {Array} blind_messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value.
 * @param {Array} message_disclosures - Vector of strings in "HIDE", "DISCLOSE", "COMMIT"
 * must be the same length as the messages array.
 * @param {Array} blind_message_disclosures - Vector of strings in "HIDE", "DISCLOSE", "COMMIT"
 * must be the same length as the blind_messages array.
 * @param {bigint} secret_prover_blind - A scalar value. If not used it should
 * set to 0n.
 * @param {string} api_id - The API id for the signature suite.
 * @param {Function} rand_scalars - A function for generating cryptographically
 *  secure random or pseudo random scalars.
 * @returns {Array} - [proof, add_zkp_info] where proof is an octet string
 * (Uint8Array) and add_zkp_info is an object of the form
 * {committed_message_scalars, commitment_rands}: the scalars (bigint) of the
 * messages used in committed disclosure and the random scalars (bigint) used to
 * create the respective commitments. add_zkp_info is for use in external ZKPs
 * and must not be sent to the verifier. Throws an exception if invalid.
 */

export async function BlindProofGen(PK, signature, header, ph, messages,
  blind_messages, message_disclosures, blind_message_disclosures,
  secret_prover_blind, api_id,
  rand_scalars = calculate_random_scalars) {
  const L = messages.length;
  const M = blind_messages.length;
  let message_indexes = [];
  let blind_message_indexes = [];
  const com_message_indexes = [];
  const com_blind_message_indexes = [];
  for(let i = 0; i < L; i++) { // signer messages
    if(message_disclosures[i] == 'DISCLOSE') {
      message_indexes.push(i);
    }
    if(message_disclosures[i] == 'COMMIT') {
      com_message_indexes.push(i);
    }
  }
  for(let i = 0; i < M; i++) { // prover (blind) messages
    if(blind_message_disclosures[i] == 'DISCLOSE') {
      blind_message_indexes.push(i);
    }
    if(blind_message_disclosures[i] == 'COMMIT') {
      com_blind_message_indexes.push(i);
    }
  }
  if(message_indexes.length > L) {
    throw TypeError('BlindProofGen: to many disclosed indexes');
  }
  // 4. for i in disclosed_indexes, if i < 0 or i >= L, return INVALID
  for(const index of message_indexes) {
    if(index < 0 || index >= L) {
      throw TypeError('BlindProofGen: disclosed index out of bounds');
    }
  }
  // 5. if length(disclosed_commitment_indexes) > M, return INVALID
  if(blind_message_indexes.length > M) {
    throw TypeError('BlindProofGen: to many disclosed commitment indexes');
  }
  // 6. for j in disclosed_commitment_indexes, if i < 0 or i >= L, return INVALID
  for(const index of blind_message_indexes) {
    if(index < 0 || index >= M) {
      throw TypeError('BlindProofGen: disclosed commitment index out of bounds');
    }
  }
  const [message_scalars, combinedGens] = await prepare_parameters(messages, blind_messages,
    L + 1, M + 1, secret_prover_blind, api_id);
  const combined_disclosed_idxs = get_combined_idxs(L, message_indexes,
    blind_message_indexes);
  const combined_commit_idxs = get_combined_idxs(L, com_message_indexes,
    com_blind_message_indexes);
  // CoreProofGen(PK, signature, generators, header, ph, messages, disclosed_indexes, commitment_indexes, api_id)
  const [proof, add_zkp_info] = await CoreProofGen(PK, signature, combinedGens, header, ph, message_scalars,
    combined_disclosed_idxs, combined_commit_idxs, api_id, rand_scalars);
  return [proof, add_zkp_info];
}

/**
 * CoreProofGen: Generates an unlinkable, selective disclosure proof based on a
 * signature and message set, and related information.
 *
 * @async
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} signature - A previously computed signature.
 * @param {object} gens - Containing an array of group G1 generators created by
 * the {@link prepareGenerators} function and the point P1.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Uint8Array} ph - Presentation header, used during proof creation.
 * @param {Array} messages - Array of scalars (bigint) derived from actual
 *  messages. Computed by {@link messages_to_scalars}.
 * @param {Array} disclosed_indexes - Array of sorted (non-repeating) zero
 * based indices of the messages to be disclosed.
 * @param {Array} commitment_indexes - vector of non-negative integers in
 * ascending order. Indexes of committed messages. If not supplied, it  defaults
 * to the empty array.
 * @param {string} api_id - The API id for the signature suite.
 * @param {Function} rand_scalars - A function for generating cryptographically
 *  secure random or pseudo random scalars.
 * @returns {Uint8Array} - The proof as an byte array.
 */
async function CoreProofGen(PK, signature, gens, header, ph, messages,
  disclosed_indexes, commitment_indexes, api_id,
  rand_scalars = calculate_random_scalars
) {
  const {Fr, SCALAR_LENGTH} = getSuite(api_id);
  //  Y_0 and Y_1, fixed points of G1 computed as
  // (Y_0, Y_1) = BBS.create_generators(2, "COM_DIS_" || api_id)
  const comGens = await prepareGenerators(2, 'COM_DIS_' + api_id);
  const [Y_0, Y_1] = comGens.generators;
  /* TODO: indexes checks as below:
5. if commitment_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
6. if disclosed_indexes is not a strictly ascending list of integers
    in 0..L - 1, return INVALID
7. if disclosed_indexes and commitment_indexes are not disjoint,
    return INVALID
  */
  const L = messages.length;
  const R = disclosed_indexes.length;
  const N = commitment_indexes.length;
  const U = L - R;
  //   13. undisclosed_indexes = (0, 1, ..., L - 1) \ disclosed_indexes
  // 14. (j1, ..., jU) = undisclosed_indexes
  const allIndexes = [];
  for(let i = 0; i < L; i++) {
    allIndexes[i] = i;
  }
  const tempSet = new Set(allIndexes);
  for(const dis of disclosed_indexes) {
    tempSet.delete(dis);
  }
  const undisclosedIndexes = Array.from(tempSet); // these are the j_k

  const {A, e} = octets_to_sig(signature, api_id); // Get curve point and scalars
  // check that we have enough generators for the messages
  if(messages.length > gens.generators.length + 1) {
    throw new TypeError('Sign: not enough generators! string');
  }
  //   1.  init_random_scalars = BBS.calculate_random_scalars(5+U)
  // 2.  (r1, r2, e~, r1~, r3~, m~_j1, ..., m~_jU) = init_random_scalars
  const allRandScalars = await rand_scalars(5 + U + 2*N, api_id);
  const randScalars = allRandScalars.slice(0, 5 + U);
  const reducedGens = {P1: gens.P1, generators: gens.generators.slice(0, L + 1)};
  const init_res = await ProofInit(PK, [A, e], reducedGens,
    randScalars, header, messages, undisclosedIndexes, api_id);
  // Calculate the commitments and initiate the correctness proof
  const comRandScalars = allRandScalars.slice(5 + U, 5 + U + 2 * N);
  const comDis = []; // commitments for committed disclosure
  const comDisProofs = [];
  for(let i = 0; i < N; i++) {
  // 7.      idx = commitment_indexes[i]
    const idx = commitment_indexes[i];
    // 8.      C_i = Y_0 * s_i + Y_1 * messages[idx]
    const C_i = Y_0.multiply(comRandScalars[i]).add(Y_1.multiply(messages[idx]));
    comDis.push(C_i);
    // 9.      let k be the integer such that j_k == idx
    const k = undisclosedIndexes.indexOf(idx);
    const mTildeK = randScalars[5 + k];
    // 10. C~_i = Y_0 * s~_i + Y_1 * m~_k
    const sTilde_i = comRandScalars[N + i];
    const Ctilde_i = Y_0.multiply(sTilde_i).add(Y_1.multiply(mTildeK));
    comDisProofs.push(Ctilde_i);
  }
  // 11. commitment_init_res = {commitments: (C_1, ..., C_N),
  //                            commitments_proofs: (C~_1, ...,C~_N),
  //                            commitment_indexes: commitment_indexes}
  const commitment_init_res = {commitments: comDis,
    commitments_proofs: comDisProofs, commitment_indexes};

  const disclosed_messages = messages.filter((msg, i) =>
    disclosed_indexes.includes(i)
  );
  // 15. undisclosed_messages = (messages[j1], ..., messages[jU])
  const undisclosed_messages = messages.filter((msg, i) =>
    undisclosedIndexes.includes(i));
  // 12. challenge = ProofChallengeCalculate(init_res, commitment_init_res,
  //                 disclosed_messages, disclosed_indexes, ph, api_id)
  // 13. if challenge is INVALID, return INVALID
  const challenge = await ProofChallengeCalculate(init_res, commitment_init_res,
    disclosed_messages, disclosed_indexes, ph, api_id);
  // 14. bbs_proof = BBS.ProofFinalize(init_res, challenge, e, init_random_scalars, undisclosed_messages)
  const bbs_proof = await ProofFinalize(init_res, challenge, e, randScalars, messages,
    undisclosedIndexes, PK, api_id);
  // Finalize the commitment correctness proof
  // 15. for i in (1, 2, ..., N): s^_i =  s~_i + challenge * s_i
  const sHats = [];
  for(let i = 0; i < N; i++) {
    const s_i = comRandScalars[i];
    const sTilde_i = comRandScalars[N + i];
    const sHat_i = Fr.add(sTilde_i, Fr.mul(s_i, challenge));
    sHats.push(sHat_i);
  }
  // 16. commitments_proof = ((C_1, ..., C_N), (s^_1, ..., s^_N))
  const commitments_proof = {commitments: comDis, commitments_proof_scalars: sHats};
  const proof = proof_to_octets(bbs_proof, N, commitments_proof, api_id);
  // 18. add_zkp_info = {committed_message_scalars:(messages[commitment_indexes[1]], ...,
  //                         messages[commitment_indexes[N]]), commitment_rands: (s_1, ..., s_N)}
  const add_zkp_info = {
    committed_message_scalars: messages.filter((msg, i) =>
      commitment_indexes.includes(i),
    ),
    commitment_rands: comRandScalars.slice(0, N),
  };
  // 19. return [proof, add_zkp_info]
  if(GEN_TRACE_OBJECT) {
    const [Abar, Bbar, D, T1, T2, domain] = init_res;
    const [r1, r2, eTilde, r1Tilde, r3Tilde, ...mTildeU] = randScalars;
    traceInfo.CoreProofGen = {
      count_random_scalars: allRandScalars.length,
      randomScalars: {
        r1: numberToHex(r1, SCALAR_LENGTH),
        r2: numberToHex(r2, SCALAR_LENGTH),
        e_Tilde: numberToHex(eTilde, SCALAR_LENGTH),
        r1_Tilde: numberToHex(r1Tilde, SCALAR_LENGTH),
        r3_Tilde: numberToHex(r3Tilde, SCALAR_LENGTH),
        m_tilde_scalars: mTildeU.map(mT => numberToHex(mT, SCALAR_LENGTH)),
        s_i: comRandScalars.slice(0, N).map(s => numberToHex(s, SCALAR_LENGTH)),
        s_tilde_i: comRandScalars.slice(N, 2 * N).map(sT => numberToHex(sT, SCALAR_LENGTH)),
      },
      A: bytesToHex(A.toBytes(true)),
      Abar: bytesToHex(Abar.toBytes(true)),
      Bbar: bytesToHex(Bbar.toBytes(true)),
      D: bytesToHex(D.toBytes(true)),
      T1: bytesToHex(T1.toBytes(true)),
      T2: bytesToHex(T2.toBytes(true)),
      C_i: comDis.map(c => bytesToHex(c.toBytes(true))),
      C_tilde_i: comDisProofs.map(cT => bytesToHex(cT.toBytes(true))),
      domain: numberToHex(domain, SCALAR_LENGTH),
      challenge: numberToHex(challenge, SCALAR_LENGTH),
    };
  }
  return [proof, add_zkp_info];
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

export function proof_to_octets(bbs_proof_octs, commitments_count,
  commitments_proof, api_id = API_ID_BLIND_BBS_SHAKE) {
  // console.log(`bbs_proof_length: ${bbs_proof_len}`);
  let octs = concat(i2osp(bbs_proof_octs.length, 8), bbs_proof_octs);
  const c_array = [];
  for(let i = 0; i < commitments_count; i++) {
    c_array.push({type: 'GPoint', value: commitments_proof.commitments[i]});
  }
  for(let i = 0; i < commitments_count; i++) {
    c_array.push({type: 'Scalar', value: commitments_proof.commitments_proof_scalars[i]});
  }
  octs = concat(octs, serialize(c_array, api_id));
  return octs;
}

async function ProofChallengeCalculate(init_res, commitment_init_res, disclosed_messages, disclosed_indexes,
  ph, api_id
) {
  const dst = new TextEncoder().encode(api_id + 'H2S_');
  const [Abar, Bbar, D, T1, T2, domain] = init_res;
  //1. c_arr = (R, i1, msg_i1, i2, msg_i2, ..., iR, msg_iR, Abar, Bbar, D, T1, T2, domain)
  //2. c_octs = BBS.serialize(c_arr)
  const c_array = [
    {type: 'NonNegInt', value: disclosed_indexes.length}, // R
  ];
  for(let i = 0; i < disclosed_indexes.length; i++) { // i_j, msg_j
    c_array.push({type: 'NonNegInt', value: disclosed_indexes[i]});
    c_array.push({type: 'Scalar', value: disclosed_messages[i]});
  }
  c_array.push({type: 'GPoint', value: Abar});
  c_array.push({type: 'GPoint', value: Bbar});
  c_array.push({type: 'GPoint', value: D});
  c_array.push({type: 'GPoint', value: T1});
  c_array.push({type: 'GPoint', value: T2});
  c_array.push({type: 'Scalar', value: domain});
  let c_octs = serialize(c_array, api_id);
  // commitment_arr = (N, ci_1, C_1, C~_1, ..., ci_N, C_N, C~_N)
  const N = commitment_init_res.commitments.length;

  const commitment_indexes = commitment_init_res.commitment_indexes;
  const commitments = commitment_init_res.commitments;
  const commitment_proofs = commitment_init_res.commitments_proofs;
  const commitment_arr = [];
  commitment_arr.push({type: 'NonNegInt', value: N});
  for(let i = 0; i < N; i++) { // i_j, msg_j
    commitment_arr.push({type: 'NonNegInt', value: commitment_indexes[i]});
    commitment_arr.push({type: 'GPoint', value: commitments[i]});
    commitment_arr.push({type: 'GPoint', value: commitment_proofs[i]});
  }
  c_octs = concat(c_octs, serialize(commitment_arr, api_id));
  c_octs = concat(c_octs, i2osp(ph.length, 8));
  c_octs = concat(c_octs, ph);
  const c = await hash_to_scalar(c_octs, dst, api_id);
  return c;
}

/**
 *
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} proof - A previously computed proof.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Uint8Array} ph - Presentation header, used during proof creation.
 * @param {number} issuer_known_messages_no - Total number of signer messages.
 * @param {Array} disclosed_messages - Array of duplets of the form
 * [string, Uint8Array] where the string can take the  values "RAW" or "HASH" and
 * the Uint8Array is the message value,  where
 * disclosed signer messages are followed by disclosed prover messages.
 * @param {Object} message_disclosures - a map between message indexes and one of the
 * DISCLOSE, HIDE or COMMIT values.
 * @param {string} api_id - The API id for the signature suite.
 */
export async function BlindProofVerify(PK, proof, header, ph, issuer_known_messages_no,
  disclosed_messages, message_disclosures, api_id) {
  const {POINT_LENGTH, SCALAR_LENGTH} = getSuite(api_id);
  const bbs_proof_len = Number(os2ip(proof.slice(0, 8))); // need regular JS number for next calcs
  // This proof length floor assumes at least empty blind messages so room for prover blind...???
  const proofLenFloor = 3 * POINT_LENGTH + 4 * SCALAR_LENGTH;
  // console.log(`BBS proof length: ${bbs_proof_len}, proof length:  ${proof.length}, length_floor:  ${proofLenFloor}`);
  if(proof.length < proofLenFloor) {
    if(GEN_TRACE_INFO) {
      console.log('from BlindProofVerify: proof is too short.');
    }
    return false;
  }
  const undisclosed_msgs_no = Math.floor((bbs_proof_len - proofLenFloor) / SCALAR_LENGTH);
  // console.log(`undisclosed_msgs_no  = ${undisclosed_msgs_no}`);
  // 3. proof_msgs_no = undisclosed_msgs_no + length(disclosed_messages)
  const proof_msgs_no = undisclosed_msgs_no + disclosed_messages.length;
  // console.log(`proof_msgs_no = ${proof_msgs_no}`);
  // 4. if proof_msgs_no == 0, return INVALID
  if(proof_msgs_no === 0) {
    return false;
  }
  // 5. total_msgs_no = proof_msgs_no - 1
  const total_msgs_no = proof_msgs_no - 1;
  // console.log(`total_msgs_no = ${total_msgs_no}`);
  // 6. if issuer_known_messages_no > total_msgs_no, return INVALID
  if(issuer_known_messages_no > total_msgs_no) {
    return false;
  }
  // 7. if length(message_disclosures) != total_msgs_no, return INVALID
  if(message_disclosures.length != total_msgs_no) {
    console.log('Bad size of message_disclosures')
    return false;
  }
  const disclosed_indexes = [];
  const commitment_indexes = [];
  for(let i = 0; i < total_msgs_no; i++) {
    if(message_disclosures[i] == 'DISCLOSE') {
      disclosed_indexes.push(i);
    }
    if(message_disclosures[i] == 'COMMIT') {
      commitment_indexes.push(i);
    }
  }
  // console.log('disclosed_indexes:');
  // console.log(disclosed_indexes);
  // console.log('commitment_indexes:');
  // console.log(commitment_indexes);
  // 12. if length(disclosed_indexes) != length(disclosed_messages), return INVALID
  if(disclosed_indexes.length != disclosed_messages.length) {
    console.log('Issue with length of disclosed_indexes versus disclosed_messages');
    return false;
  }
  const proof_disclosed_indexes = disclosed_indexes.map(value => {
    if(value < issuer_known_messages_no) {
      return value;
    } else {
      return value + 1;
    }
  });
  const proof_commitment_indexes = commitment_indexes.map(value => {
    if(value < issuer_known_messages_no) {
      return value;
    } else {
      return value + 1;
    }
  });
  // console.log(proof_disclosed_indexes);
  const gens = await prepareGenerators(issuer_known_messages_no + 1, api_id);
  const blindGens = await prepareGenerators(total_msgs_no - issuer_known_messages_no + 1, 'BLIND_' + api_id);
  const message_scalars = await messages_to_scalars(disclosed_messages, api_id);
  const combinedGens = {
    P1: gens.P1,
    generators: [...gens.generators, ...blindGens.generators]
  };
  // console.log('Calling CoreProofVerify');
  const result = await CoreProofVerify(PK, proof, combinedGens, header, ph,
    message_scalars, proof_disclosed_indexes, proof_commitment_indexes, api_id);
  return result;
}

async function CoreProofVerify(PK, proof, generators, header, ph,
  disclosed_messages, disclosed_indexes, commitment_indexes, api_id) {
  const comGens = await prepareGenerators(2, 'COM_DIS_' + api_id);
  const [Y_0, Y_1] = comGens.generators;
  const {curve, pairingCheck} = getSuite(api_id);
  const W = octets_to_pubkey(PK, api_id);
  const proof_res = octets_to_proof(proof, commitment_indexes.length, api_id);
  const [bbs_proof_res, commitments_proof_res] = proof_res;
  // console.log('bbs_proof_res:');
  // console.log(bbs_proof_res);
  // console.log('commitments_proof_res:');
  // console.log(commitments_proof_res);
  // Note my bbs_proof_res = {Abar,  Bbar, D, eHat,  r1Hat, r3Hat, mHatU, c}
  // Note my commitments_proof_res = {commitments, s_vect}
  // 6.  (Abar, Bbar, D, e^, r1^, r3^, hats, cp) = bbs_proof_res
  const {Abar, Bbar, D, eHat, r1Hat,  r3Hat, mHatU:hats, c:cp} = bbs_proof_res;
  // console.log(hats);
  const commitments = commitments_proof_res.commitments;
  const commitments_proof = commitments_proof_res.s_vect;
  const N = commitments.length;
  const U = hats.length;
  const R = disclosed_indexes.length;
  const L = R + U; // all messages including secret prover blind
  // Recall that undisclosed includes secret prover blind which in the total list comes after issuer messages.
  // console.log(`N = ${N}, U = ${U}, R = ${R}, Recovered L  = ${L}`);
  // console.log('disclosed_indexes');
  // console.log(disclosed_indexes);
  // console.log('commitment_indexes:');
  // console.log(commitment_indexes);
  const allIndexes = [];
  for(let i = 0; i < L; i++) {
    allIndexes[i] = i;
  }
  const tempSet = new Set(allIndexes);
  for(const dis of disclosed_indexes) {
    tempSet.delete(dis);
  }
  const undisclosed_indexes = Array.from(tempSet); // Contains all undisclosed indexes
  // console.log('undisclosed_indexes:');
  // console.log(undisclosed_indexes);
  // 19. (j1, ..., jU) = undisclosed_indexes
  // 20. (m^_j1, ..., m^_jU) = hats
  // 21. (C_1, ... C_N) = commitments
  // 22. (s^_1, ..., s^_N) = commitments_proof

  //   Procedure:
  // 1.  init_res = BBS.ProofVerifyInit(PK, bbs_proof_res, generators, header, disclosed_messages, disclosed_indexes, api_id)
  // async function ProofVerifyInit(PK, proof_result, gens, header,  disclosed_messages, disclosed_indexes, api_id)
  const init_res = await ProofVerifyInit(PK, bbs_proof_res, generators, header, disclosed_messages, disclosed_indexes, api_id);
  // console.log(init_res);
  // 2.  if init_res is INVALID, return INVALID
  // 3.  for i in (1, 2, ..., N):
  const CHats = [];
  for(let i = 0; i < N; i++) {
    // 4.      idx = commitment_indexes[i]
    const idx = commitment_indexes[i];
    // 5.      let k be the integer such that j_k == idx
    const k = undisclosed_indexes.indexOf(idx);
    // console.log(`idx =  ${idx}, k = ${k}`);
    // 6.      C^_i = Y_0 * s^_i + Y_1 * m^_k - C_i * cp
    const sHat_i = commitments_proof[i];
    const mHat_k = hats[k];
    let CHat_i = Y_0.multiplyUnsafe(sHat_i).add(Y_1.multiplyUnsafe(mHat_k));
    CHat_i = CHat_i.subtract(commitments[i].multiplyUnsafe(cp));
    CHats.push(CHat_i);
  }
  // console.log('CHats:');
  // console.log(CHats);
  // 7.  commitment_init_res = {commitments: (C_1, ..., C_N), commitments_proofs: (C^_1, ...,C^_N), commitment_indexes: commitment_indexes}
  const commitment_init_res = {commitments, commitments_proofs:CHats, commitment_indexes};
  // 8.  challenge = ProofChallengeCalculate(init_res, commitment_init_res, disclosed_messages, disclosed_indexes, ph, api_id)
  const challenge = await ProofChallengeCalculate(init_res, commitment_init_res, disclosed_messages, disclosed_indexes,
    ph, api_id);
  // console.log(`challenge = ${challenge}, cp = ${cp}`);
  // 9.  if challenge is INVALID, return INVALID
  // 10. if cp != challenge, return INVALID
  if(cp != challenge) {
    return false;
  }
  // 11. if e(Abar, W) * e(Bbar, -BP2) != Identity_GT, return INVALID
  // 12. return VALID
  // 5. if e(Abar, W) * e(Bbar, -BP2) != Identity_GT, return INVALID
  // 6. return VALID
  // e(Bbar, -P2) as e(-Bbar, P2), so the base point's precomputed
  // Miller loop lines (BLS48-581) are used.
  const verified = pairingCheck([{g1: Abar, g2: W},
    {g1: Bbar.negate(), g2: curve.G2.Point.BASE}]);
  // console.log(`Verified = ${verified}`);
  return verified;
}

export function octets_to_proof(proof_octets, commitment_count,
  api_id = API_ID_BLIND_BBS_SHAKE) {
  const {curve, POINT_LENGTH, SCALAR_LENGTH} = getSuite(api_id);
  // console.log('proof_octets in  hex:');
  // console.log(bytesToHex(proof_octets));
  const INT_OCTET_LENGTH = 8;
  //   Procedure:
  // 1.  sidx = 0
  let sidx = 0;
  // 2.  eidx = int_octet_length - 1
  let eidx = INT_OCTET_LENGTH; // Using JavaScript slice which doesn't include end
  // 3.  if length(proof_octets) < eidx, return INVALID
  if(proof_octets.length < eidx) {
    console.log('Something is wrong with proof_octets');
    return null;
  }
  // 4.  bbs_proof_len = OS2IP(proof_octets[sidx, ..., eidx])
  const bbs_proof_len = Number(os2ip(proof_octets.slice(sidx, eidx)));
  // 5.  sidx = eidx + 1
  sidx = eidx;
  // 6.  eidx = sidx + bbs_proof_len
  eidx = sidx + bbs_proof_len;
  // 7.  if length(proof_octets) < eidx, return INVALID
  if(proof_octets.length < eidx) {
    console.log("problem with proof_octets and bbs_proof_len");
    return null;
  }
  // 8.  bbs_proof_octs = proof_octets[sidx, ..., eidx]
  const bbs_proof_octs = proof_octets.slice(sidx, eidx);
  // console.log(`bbs_proof starting index: ${sidx}, ending:  ${eidx} `);
  // console.log(`length bbs_proof_octs:  ${bbs_proof_octs.length}`);
  // console.log('bbs_proof_octs in hex:');
  // console.log(bytesToHex(bbs_proof_octs));

  // 9.  bbs_proof = BBS.octets_to_proof(bbs_proof_octs)
  const bbs_proof = bbs_octets_to_proof(bbs_proof_octs, api_id);
  // console.log('bbs_proof:');
  // console.log(bbs_proof);
  // 10. if bbs_proof is INVALID, return INVALID

  // Deserialize commitments_proof
  const N = commitment_count;
  // console.log(`commitment_count = ${commitment_count}`);
  // console.log(`eidx: ${eidx}, proof length: ${proof_octets.length}`);
  let len_floor = eidx + N*(POINT_LENGTH + INT_OCTET_LENGTH);
  if(proof_octets.length < len_floor) {
    console.log('Issue with proof_octets length and num commitments');
    return null;
  }

  const Cs = [];
  for(let i = 0; i < N; i++) {
    // 18.     sidx = eidx + 1
    sidx = eidx;
    eidx = sidx + POINT_LENGTH;
    const C_i = curve.G1.Point.fromBytes(proof_octets.slice(sidx, eidx));
    // 21.     if C_i is INVALID or Identity_G1, return INVALID
    // 22.     if subgroup_check_G1(C_i) returns INVALID, return INVALID
    Cs.push(C_i);
  }
  // console.log('C vector:');
  // console.log(Cs);

  const s_vect  = [];
  for(let i = 0; i < N; i++) {
    sidx = eidx;
    eidx = sidx + SCALAR_LENGTH;
    const s_i = os2ip(proof_octets.slice(sidx, eidx));
    // 27.     if s_i = 0 or if s_i >= r, return INVALID
    s_vect.push(s_i);
  }
  // console.log('s_vect:');
  // console.log(s_vect);
  // 28. commitments_proof = ((C_1, ..., C_N), (s_1, ..., s_N))
  const commitments_proof = {commitments: Cs, s_vect};
  // 29. if length(proof_octets) not equal to eidx, return INVALID

  // 30. return (bbs_proof, commitments_proof)
  return [bbs_proof, commitments_proof];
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
    committed_message_scalars.push(getSuite(api_id).Fr.create(secret_prover_blind));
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
