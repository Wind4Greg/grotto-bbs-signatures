/* Functions used in multiple BBS signature operations */

/*global TextEncoder, console*/
/* eslint-disable max-len */
import {bls48_581, H2C_SUITE_G1 as H2C_SUITE_BLS48} from './curves/bls48-581.js';
import {bls12_381 as bls} from '@noble/curves/bls12-381.js';
import {expand_message_xmd} from '@noble/curves/abstract/hash-to-curve.js';
import {randomBytes} from './randomBytes.js';
import {sha256} from '@noble/hashes/sha2.js';
import {shake256} from '@noble/hashes/sha3.js';

// Constants for hash to curve, cipher suite, and API
const H2C_SUITE_SHAKE = 'BLS12381G1_XOF:SHAKE-256_SSWU_RO_';
const H2C_SUITE_SHA = 'BLS12381G1_XMD:SHA-256_SSWU_RO_';
const CIPHERSUITE_ID_SHAKE = 'BBS_' + H2C_SUITE_SHAKE;
const CIPHERSUITE_ID_SHA = 'BBS_' + H2C_SUITE_SHA;
export const API_ID_BBS_SHAKE = CIPHERSUITE_ID_SHAKE + 'H2G_HM2S_';
export const API_ID_BBS_SHA = CIPHERSUITE_ID_SHA + 'H2G_HM2S_';
export const API_ID_BLIND_BBS_SHAKE = CIPHERSUITE_ID_SHAKE + 'BLIND_H2G_HM2S_';
export const API_ID_BLIND_BBS_SHA = CIPHERSUITE_ID_SHA + 'BLIND_H2G_HM2S_';
export const API_ID_PSEUDONYM_BBS_SHA = CIPHERSUITE_ID_SHA +
  'H2G_HM2S_PSEUDONYM_';
export const API_ID_PSEUDONYM_BBS_SHAKE = CIPHERSUITE_ID_SHAKE +
  'H2G_HM2S_PSEUDONYM_';
// Experimental: core BBS over BLS48-581 (draft-irtf-cfrg-pairing-friendly-
// curves Section 4.3), hash to G1 with SVDW. Not in any BBS draft.
export const API_ID_BBS_BLS48_SHAKE = 'BBS_' + H2C_SUITE_BLS48 + 'H2G_HM2S_';
export const API_ID_BLIND_BBS_BLS48_SHAKE = 'BBS_' + H2C_SUITE_BLS48 +
  'BLIND_H2G_HM2S_';
export const API_ID_PSEUDONYM_BBS_BLS48_SHAKE = 'BBS_' + H2C_SUITE_BLS48 +
  'H2G_HM2S_PSEUDONYM_';
export const SUPPORTED_API_IDS = [API_ID_BBS_SHAKE, API_ID_BBS_SHA,
  API_ID_BLIND_BBS_SHAKE, API_ID_BLIND_BBS_SHA];

const expandXMD = (msg, dst, len) => expand_message_xmd(msg, dst, len, sha256);
const expandXOF = (msg, dst, len) => expandMessageXOF(msg, dst, len);
// One-shot pairing product check: prod e(g1_i, g2_i) == 1 in GT.
const pairingCheck = (curve, finalExp) => pairs => {
  const GT = curve.fields.GT || curve.fields.Fp12;
  const f = curve.pairingBatch(pairs, false);
  return GT.eql(GT[finalExp](f), GT.ONE);
};

/* Ciphersuite parameters, selected by the hash-to-curve suite ID that starts
   every api_id (after 'BBS_'). octet_point_length is the compressed G1 size,
   expand_len = ceil((ceil(log2(r)) + k) / 8). */
const SUITES = [
  {h2c: H2C_SUITE_SHAKE, curve: bls, POINT_LENGTH: 48, SCALAR_LENGTH: 32,
    EXPAND_LEN: 48, expand: expandXOF,
    hashToG1: (msg, DST) => bls.G1.hashToCurve(msg,
      {DST, expand: 'xof', hash: shake256}),
    pairingCheck: pairingCheck(bls, 'finalExponentiate')},
  {h2c: H2C_SUITE_SHA, curve: bls, POINT_LENGTH: 48, SCALAR_LENGTH: 32,
    EXPAND_LEN: 48, expand: expandXMD,
    hashToG1: (msg, DST) => bls.G1.hashToCurve(msg, {DST}),
    pairingCheck: pairingCheck(bls, 'finalExponentiate')},
  {h2c: H2C_SUITE_BLS48, curve: bls48_581, POINT_LENGTH: 73, SCALAR_LENGTH: 65,
    EXPAND_LEN: 97, expand: expandXOF,
    hashToG1: (msg, DST) => bls48_581.G1.hashToCurve(msg, {DST}),
    // Window for precomputed multiplication tables of reused G1 points
    // (generators, and D and Abar in ProofInit). A fresh point costs about
    // 15 ms per constant-time multiplication without a table, 0.8 ms with.
    tableWindow: 4,
    // For "== 1" checks f^(3d) works as well as f^d (gcd(3, r) = 1), and is
    // cheaper; see Appendix B.1 of the pairing-friendly curves draft.
    pairingCheck: pairingCheck(bls48_581, 'finalExponentiate3')}
].map(s => Object.freeze({...s, Fr: s.curve.fields.Fr,
  rPrimeOrder: s.curve.fields.Fr.ORDER, ciphersuite_id: 'BBS_' + s.h2c}));

// Marks a G1 point for a lazily built multiplication table, if the suite
// uses tables. Returns the point.
function withTable(P, suite) {
  return suite.tableWindow ? P.precompute(suite.tableWindow, true) : P;
}

/**
 * Returns the ciphersuite parameters for an api_id, or any string that
 * contains a ciphersuite ID (a DST, or an api_id with a prefix such as
 * 'BLIND_').
 *
 * @param {string} api_id - The API id for the signature suite.
 * @returns {object} The suite: curve, Fr, lengths, expand, hashToG1 and
 *   pairingCheck.
 */
export function getSuite(api_id = API_ID_BBS_SHAKE) {
  const suite = SUITES.find(s => api_id.includes(s.ciphersuite_id));
  if(!suite) {
    throw new TypeError(`unsupported api_id: ${api_id}`);
  }
  return suite;
}

// BLS12-381 values, used only by trace output.
const SCALAR_LENGTH = 32;

const GEN_TRACE_INFO = false; // Set to true to send trace info to console

/**
 * Produces an appropriate secret key starting from initial key material. This
 * procedure enhances the entropy of the key material but is deterministic so
 * initial key material must be kept secret.
 *
 * @param {Uint8Array} key_material - Secret key material. Must be >= 32 bytes
 * long.
 * @param {Uint8Array} key_info - Optional key information.
 * @param {string} key_dst - Key domain separation tag, defaults
 * to 'KEYGEN_DST_'.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Uint8Array} Derived secret key as an array of bytes.
 */
export async function keyGen(key_material, key_info, key_dst = '',
  api_id = API_ID_BBS_SHAKE) {

  if(key_dst === '') {
    key_dst = api_id + 'KEYGEN_DST_';
  }
  if(key_material.length < 32 || key_material.length > 65535) {
    throw new TypeError('keyGen: bad length key_material');
  }
  const derive_input = concat(key_material, concat(i2osp(key_info.length, 2),
    key_info));
  const dst = new TextEncoder().encode(key_dst);
  const sk = await hash_to_scalar(derive_input, dst, api_id);
  return numberToBytesBE(sk, getSuite(api_id).SCALAR_LENGTH);
}

/**
 *
 * @param {Uint8Array} privateBytes - Private key bytes (octet_scalar_length).
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Uint8Array} Containing encoded public key in G2.
 */
export function publicFromPrivate(privateBytes, api_id = API_ID_BBS_SHAKE) {
  const {curve} = getSuite(api_id);
  const pointPk = curve.G2.Point.BASE.multiply(os2ip(privateBytes));
  return pointPk.toBytes(true);

}

/**
 * Creates a BBS signature over a list of "messages".
 *
 * @async
 * @param {bigint | Uint8Array } SK - A scalar or byte array for the
 * secret key.
 * @param {Uint8Array} PK -  Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} header - Header as a byte array.
 * @param {Array} messages - Array of scalars (bigint) derived from actual
 *  messages. Computed by {@link messages_to_scalars}.
 * @param {object} gen - Contains array of group G1 generators created by the
 *  {@link prepareGenerators} function and the point P1.
 * @param {string} api_id - The API id for the signature suite.
 */
export async function sign(SK, PK, header, messages, gen, api_id) {
  if(typeof SK !== 'bigint') { // if byte array convert to BigInt
    SK = os2ip(SK);
  }
  // check that we have enough generators for the messages (L + 1 needed)
  if(messages.length + 1 > gen.generators.length) {
    throw new TypeError('sign: not enough generators');
  }
  const L = messages.length;
  const dst = new TextEncoder().encode(api_id + 'H2S_');
  const [Q1, ...H] = gen.generators.slice(0, L + 1);
  const domain = await calculate_domain(PK, Q1, H, header, api_id);
  // e = hash_to_scalar(serialize((SK, domain, msg_1, ..., msg_L))) VERSION-FIVE
  // e = hash_to_scalar(serialize((SK, msg_1, ..., msg_L, domain)), VERSION-SIX
  const valArray = [
    {type: 'Scalar', value: SK}
  ];
  for(let i = 0; i < L; i++) {
    valArray.push({type: 'Scalar', value: messages[i]});
  }
  valArray.push({type: 'Scalar', value: domain});
  const e_serial_octs = serialize(valArray, api_id);
  const e = await hash_to_scalar(e_serial_octs, dst, api_id);
  // B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
  let B = gen.P1;
  B = B.add(Q1.multiply(domain));
  for(let i = 0; i < messages.length; i++) {
    B = B.add(H[i].multiply(messages[i]));
  }
  // A = B * (1 / (SK + e))
  const {Fr} = getSuite(api_id);
  const denom = Fr.add(Fr.create(SK), Fr.create(e));
  const num = Fr.inv(denom);
  const A = B.multiply(num);
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from BBS sign',
      domain: numberToHex(domain, SCALAR_LENGTH),
      B: bytesToHex(B.toBytes(true)),
      A: bytesToHex(A.toBytes(true)),
      e: numberToHex(e, SCALAR_LENGTH),
      msg_scalars: messages.map(m => numberToHex(m, SCALAR_LENGTH))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return signature_to_octets(A, e, api_id);
}

/**
 * Verify a BBS signature against a public key.
 *
 * @async
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} signature - A previously computed signature.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Array} messages - Array of scalars (bigint) derived from actual
 *  messages. Computed by {@link messages_to_scalars}.
 * @param {object} gens - Contains an array of group G1 generators created by
 * the {@link prepareGenerators} function and the point P1.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {boolean} - True or False depending on whether the signature
 *  is valid.
 */
export async function verify(PK, signature, header, messages, gens,
  api_id) {
  // Deserialization: an invalid signature or public key is INVALID
  let A; let e; let W;
  try {
    ({A, e} = octets_to_sig(signature, api_id)); // Get curve point and scalars
    W = octets_to_pubkey(PK, api_id);
  } catch{
    return false;
  }
  // dom_array = (PK, L, Q_1, Q_2, H_1, ..., H_L, ciphersuite_id, header)
  const L = messages.length;
  if(L + 1 > gens.generators.length) {
    throw new TypeError('verify: not enough generators');
  }
  const [Q1, ...H] = gens.generators.slice(0, L + 1);
  const domain = await calculate_domain(PK, Q1, H, header, api_id);
  // B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
  let B = gens.P1;
  B = B.add(Q1.multiplyUnsafe(domain));
  for(let i = 0; i < messages.length; i++) {
    if(messages[i] !== 0n) { // Noble curves won't multiply by zero.
      B = B.add(H[i].multiplyUnsafe(messages[i]));
    }
  }
  //  if e(A, W + P2 * e) * e(B, -P2) != Identity_GT,
  // return INVALID otherwise return VALID
  const {curve, pairingCheck} = getSuite(api_id);
  // Equivalently e(A, W) * e(A * e - B, P2) == Identity_GT, which needs a
  // G1 rather than a G2 scalar multiplication (much cheaper on BLS48-581).
  const AeMinusB = A.multiplyUnsafe(e).subtract(B);
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from BBS verify',
      domain: numberToHex(domain, SCALAR_LENGTH),
      L,
      B: bytesToHex(B.toBytes(true)),
      A: bytesToHex(A.toBytes(true)),
      e: numberToHex(e, SCALAR_LENGTH),
      msg_scalars: messages.map(m => numberToHex(m, SCALAR_LENGTH)),
      H: H.map(Hi => bytesToHex(Hi.toBytes(true))),
      Q1: bytesToHex(Q1.toBytes(true))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return pairingCheck([{g1: A, g2: W}, {g1: AeMinusB, g2: curve.G2.Point.BASE}]);
}

/**
 * Generates an unlinkable, selective disclosure proof based on a
 * signature and message set, and related information.
 *
 * @async
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} signature - A previously computed signature.
 * @param {Uint8Array} header - Header used when signature was created.
 * @param {Uint8Array} ph - Presentation header, used during proof creation.
 * @param {Array} messages - Array of scalars (bigint) derived from actual
 *  messages. Computed by {@link messages_to_scalars}.
 * @param {Array} disclosed_indexes - Array of sorted (non-repeating) zero
 * based indices of the messages to be disclosed.
 * @param {object} gens - Containing an array of group G1 generators created by
 * the {@link prepareGenerators} function and the point P1.
 * @param {string} api_id - The API id for the signature suite.
 * @param {Function} rand_scalars - A function for generating cryptographically
 *  secure random or pseudo random scalars.
 * @param {boolean} verify_signature - Verify the signature before creating
 *  the proof (default true). The prover MUST verify a signature when it is
 *  received, and verifying before every proof is RECOMMENDED. Only pass false
 *  if the signature was verified on receipt and kept in trusted storage.
 * @returns {Uint8Array} - The proof as an byte array.
 */
export async function proofGen(PK, signature, header, ph, messages,
  disclosed_indexes, gens, api_id,
  rand_scalars = calculate_random_scalars, verify_signature = true
) {
  const L = messages.length;
  // check that we have enough generators for the messages (L + 1 needed)
  if(L + 1 > gens.generators.length) {
    throw new TypeError('proofGen: not enough generators');
  }
  if(!validIndexes(disclosed_indexes, L)) {
    throw new TypeError('proofGen: disclosed_indexes must be integers in ' +
      'ascending order, without repeats, from 0 to L - 1');
  }
  if(verify_signature && !await verify(PK, signature, header, messages, gens,
    api_id)) {
    throw new TypeError('proofGen: invalid signature');
  }
  const R = disclosed_indexes.length;
  const U = L - R;
  const allIndexes = [];
  for(let i = 0; i < L; i++) {
    allIndexes[i] = i;
  }
  const tempSet = new Set(allIndexes);
  for(const dis of disclosed_indexes) {
    tempSet.delete(dis);
  }
  const undisclosedIndexes = Array.from(tempSet);
  const {A, e} = octets_to_sig(signature, api_id); // Get curve point and scalars
  const randScalars = await rand_scalars(5 + U, api_id);
  const reducedGens = {P1: gens.P1, generators: gens.generators.slice(0, L + 1)};
  const init_res = await ProofInit(PK, [A, e], reducedGens,
    randScalars, header, messages, undisclosedIndexes, api_id);
  const [Abar, Bbar, D, T1, T2, domain] = init_res;
  const disclosed_messages = messages.filter((msg, i) =>
    disclosed_indexes.includes(i)
  );
  const c = await calculate_challenge(Abar, Bbar, D, T1, T2, disclosed_indexes,
    disclosed_messages, domain, ph, api_id);
  const proof = await ProofFinalize(init_res, c, e, randScalars, messages,
    undisclosedIndexes, PK, api_id);
  return proof;
}

export async function ProofInit(PK, signature, gens, randScalars, header,
  messages, undisclosed_indexes, api_id) {
  const [A, e] = signature;
  const L = messages.length;
  const U = undisclosed_indexes.length;
  // Proof Initialization/ProofInit
  // (r1, r2, e~, r1~, r3~, m~_j1, ..., m~_jU) = random_scalars
  const [r1, r2, eTilde, r1Tilde, r3Tilde, ...mTildeU] = randScalars;
  // console.log('all random scalars:');
  // console.log(randScalars.map(rs => rs.toString(16)));
  const [Q1, ...H] = gens.generators;
  const domain = await calculate_domain(PK, Q1, H, header, api_id); // DIFFERENT FROM  ProofVerifyInit
  // console.log(`domain: ${domain.toString(16)}`);
  // B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
  let B = gens.P1;
  B = B.add(Q1.multiply(domain));
  for(let i = 0; i < messages.length; i++) {
    if(messages[i] !== 0n) {
      B = B.add(H[i].multiply(messages[i]));
    }
  }
  // 3. D = B * r2
  const suite = getSuite(api_id);
  const D = withTable(B.multiply(r2), suite);
  // 4. Abar = A * (r1 * r2)
  const Abar = withTable(A.multiply(suite.Fr.mul(r1, r2)), suite);
  // 5. Bbar = D * r1 - Abar * e
  const Bbar = D.multiply(r1).subtract(Abar.multiply(e));
  // 6. T1 = Abar * e~ + D * r1~
  const T1 = Abar.multiply(eTilde).add(D.multiply(r1Tilde));
  // 7. T2 = D * r3~ + H_j1 * m~_j1 + ... + H_jU * m~_jU
  let T2 = D.multiply(r3Tilde);
  for(let j = 0; j < U; j++) {
    T2 = T2.add(H[undisclosed_indexes[j]].multiply(mTildeU[j]));
  }
  if(GEN_TRACE_INFO) {
    // do paring check here too...
    const {curve, pairingCheck} = getSuite(api_id);
    const W = curve.G2.Point.fromBytes(PK);
    // e(Bbar, -P2) as e(-Bbar, P2), so the base point's precomputed
    // Miller loop lines (BLS48-581) are used.
    const valid = pairingCheck([{g1: Abar, g2: W},
      {g1: Bbar.negate(), g2: curve.G2.Point.BASE}]);
    const info = {
      info: 'from ProofInit',
      check: `pairing based check: ${valid}`,
      U, L,
      randomScalars: {
        r1: numberToHex(r1, SCALAR_LENGTH),
        r2: numberToHex(r2, SCALAR_LENGTH),
        e_Tilde: numberToHex(eTilde, SCALAR_LENGTH),
        r1_Tilde: numberToHex(r1Tilde, SCALAR_LENGTH),
        r3_Tilde: numberToHex(r3Tilde, SCALAR_LENGTH),
        m_tilde_scalars: mTildeU.map(mT => numberToHex(mT, SCALAR_LENGTH))
      },
      A: bytesToHex(A.toBytes(true)),
      Abar: bytesToHex(Abar.toBytes(true)),
      B: bytesToHex(B.toBytes(true)),
      Bbar: bytesToHex(Bbar.toBytes(true)),
      D: bytesToHex(D.toBytes(true)),
      T1: bytesToHex(T1.toBytes(true)),
      T2: bytesToHex(T2.toBytes(true)),
      domain: numberToHex(domain, SCALAR_LENGTH),
      undisclosed_indexes,
      Hundisclosed: undisclosed_indexes.map(u => bytesToHex(H[u].toBytes(true))),
      msg_scalars: messages.map(m => numberToHex(m, SCALAR_LENGTH))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return [Abar, Bbar, D, T1, T2, domain];
}

// Note PK is only used in a consistency check if GEN_TRACE_INFO is true
export function ProofFinalize(init_res, challenge, e, randScalars, messages,
  undisclosedIndexes, PK, api_id = API_ID_BBS_SHAKE) {
  // ProofFinalize:
  const {Fr} = getSuite(api_id);
  const [r1, r2, eTilde, r1Tilde, r3Tilde, ...mTildeU] = randScalars;
  // 1. r3 = r2^-1 (mod r)
  const r3 = Fr.inv(r2);
  // 2. e^ = e~ + e_value * challenge
  const eHat = Fr.add(eTilde, Fr.mul(e, challenge));
  // 3. r1^ = r1~ - r1 * challenge
  const r1Hat = Fr.sub(r1Tilde, Fr.mul(r1, challenge));
  // 4. r3^ = r3~ - r3 * challenge
  const r3Hat = Fr.sub(r3Tilde, Fr.mul(r3, challenge));
  // 5. for j in (1, ..., U): m^_j = m~_j + undisclosed_j * challenge (mod r)
  const mHatU = [];
  for(let j = 0; j < undisclosedIndexes.length; j++) {
    const mHatj = Fr.add(mTildeU[j],
      Fr.mul(messages[undisclosedIndexes[j]], challenge));
    mHatU.push(mHatj);
  }
  const [Abar, Bbar, D] = init_res;
  if(GEN_TRACE_INFO) {
    // Check if values are consistent, i.e., via the pairing check from verify
    const {curve, pairingCheck} = getSuite(api_id);
    const W = curve.G2.Point.fromBytes(PK);
    // e(Bbar, -P2) as e(-Bbar, P2), so the base point's precomputed
    // Miller loop lines (BLS48-581) are used.
    const valid = pairingCheck([{g1: Abar, g2: W},
      {g1: Bbar.negate(), g2: curve.G2.Point.BASE}]);
    const info = {
      info: 'from ProofFinalize',
      check: `pairing based check: ${valid}`,
      challenge: numberToHex(challenge, SCALAR_LENGTH),
      mHatU: mHatU.map(mHat => numberToHex(mHat, SCALAR_LENGTH)),
      undisclosed_msg_scalars: undisclosedIndexes.map(i =>
        numberToHex(messages[i], SCALAR_LENGTH))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return proof_to_octets(Abar, Bbar, D, eHat, r1Hat, r3Hat, mHatU, challenge,
    api_id);
}

/**
 * Verifies a previously generated proof against original signers public key,
 * and additional information.
 *
 * @async
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {Uint8Array} proof - The proof as a byte array.
 * @param {Uint8Array} header - Header used when original signature was created.
 * @param {Uint8Array} ph - Presentation header that was used during proof
 * creation.
 * @param {Array} disclosed_messages - Array of scalars (bigint) derived from
 *  actual  disclosed messages. Computed by {@link messages_to_scalars}.
 * @param {Array} disclosed_indexes - Array of sorted (non-repeating) zero
 * based indices corresponding to the disclosed messages.
 * @param {Array} gens - Contains an array of group G1 generators created by the
 *  {@link prepareGenerators} function and the point P1.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {boolean} - True or False depending on whether the proof is valid.
 */
export async function proofVerify(PK, proof, header, ph, disclosed_messages,
  disclosed_indexes, gens, api_id
) {
  // 1. proof_len_floor = 2 * octet_point_length + 4 * octet_scalar_length // error  2 -> 3
  const {POINT_LENGTH, SCALAR_LENGTH, curve, pairingCheck} = getSuite(api_id);
  const proof_len_floor = 3 * POINT_LENGTH + 4 * SCALAR_LENGTH;
  // 2. if length(proof) < proof_len_floor, return INVALID
  if(proof.length < proof_len_floor) {
    return false;
  }
  // 3. U = floor((length(proof) - proof_len_floor) / octet_scalar_length)
  const U = Math.floor((proof.length - proof_len_floor) / SCALAR_LENGTH);
  // 4. R = length(disclosed_indexes)
  const R = disclosed_indexes.length;
  const L = U + R;
  // Disclosed indexes must be ascending and in range 0 to L - 1
  if(!validIndexes(disclosed_indexes, L)) {
    return false;
  }
  // Check and prepare generators. L comes from the proof length, so an
  // oversized proof is INVALID rather than an error.
  if(gens.generators.length < L + 1) {
    return false;
  }
  // Setup reduced sized generators
  const reducedGens = {P1: gens.P1, generators: gens.generators.slice(0, L + 1)};
  // (Abar, Bbar, D, e^, r1^, r3^, commitments, c) = proof
  // (m^_j1, ...., m^_jU) = commitments
  let proof_result; let W;
  try {
    proof_result = octets_to_proof(proof, api_id);
    W = octets_to_pubkey(PK, api_id);
  } catch{
    return false;
  }
  const {c} = proof_result;
  // Check disclosed indexes length same as disclosed messages length
  if(disclosed_messages.length !== R) {
    // disclosed messages not the same as length of disclosed indexes
    return false;
  }
  const [Abar, Bbar, D, T1, T2, domain] = await ProofVerifyInit(PK,
    proof_result, reducedGens, header, disclosed_messages, disclosed_indexes, api_id);
  // 3. challenge = ProofChallengeCalculate(init_res, disclosed_indexes,
  //     messages, ph, api_id)
  // 4. if cp != challenge, return INVALID
  const cv = await calculate_challenge(Abar, Bbar, D, T1, T2, disclosed_indexes,
    disclosed_messages, domain, ph, api_id);
  if(c !== cv) {
    // console.log('c is not equal to cv');
    return false;
  }
  // 5. if e(Abar, W) * e(Bbar, -BP2) != Identity_GT, return INVALID
  // 6. return VALID
  // e(Bbar, -P2) as e(-Bbar, P2), so the base point's precomputed
  // Miller loop lines (BLS48-581) are used.
  return pairingCheck([{g1: Abar, g2: W},
    {g1: Bbar.negate(), g2: curve.G2.Point.BASE}]);
}

export async function ProofVerifyInit(PK, proof_result, gens, header,
  disclosed_messages, disclosed_indexes, api_id) {
  const {Abar, Bbar, D, eHat, r1Hat, r3Hat, mHatU, c} = proof_result;
  const R = disclosed_indexes.length;
  const U = mHatU.length;
  const L = R + U;
  const allIndexes = [];
  for(let i = 0; i < L; i++) {
    allIndexes[i] = i;
  }
  const tempSet = new Set(allIndexes);
  for(const dis of disclosed_indexes) {
    tempSet.delete(dis);
  }
  const undisclosed = Array.from(tempSet); // Contains all undisclosed indexes
  // 1. domain = calculate_domain(PK, Q_1, (H_1, ..., H_L), header, api_id)
  const [Q1, ...H] = gens.generators;
  const domain = await calculate_domain(PK, Q1, H, header, api_id);
  // 2. T1 = Bbar * c + Abar * e^ + D * r1^
  const T1 = Bbar.multiplyUnsafe(c).add(Abar.multiplyUnsafe(eHat)).add(D.multiplyUnsafe(r1Hat));
  // 3. Bv = P1 + Q_1 * domain + H_i1 * msg_i1 + ... + H_iR * msg_iR
  let Bv = gens.P1;
  Bv = Bv.add(Q1.multiplyUnsafe(domain));
  for(let i = 0; i < R; i++) {
    Bv = Bv.add(
      H[disclosed_indexes[i]].multiplyUnsafe(disclosed_messages[i])
    );
  }
  // 4. T2 = Bv * c + D * r3^ + H_j1 * m^_j1 + ... +  H_jU * m^_jU
  let T2 = Bv.multiplyUnsafe(c);
  T2 = T2.add(D.multiplyUnsafe(r3Hat));
  for(let j = 0; j < U; j++) {
    T2 = T2.add(H[undisclosed[j]].multiplyUnsafe(mHatU[j]));
  }
  if(GEN_TRACE_INFO) {
    const info = {
      info: 'from ProofVerifyInit',
      R, U, L,
      Abar: bytesToHex(Abar.toBytes(true)),
      Bbar: bytesToHex(Bbar.toBytes(true)),
      D: bytesToHex(D.toBytes(true)),
      T1: bytesToHex(T1.toBytes(true)),
      T2: bytesToHex(T2.toBytes(true)),
      domain: numberToHex(domain, SCALAR_LENGTH),
      challengeProof: numberToHex(c, SCALAR_LENGTH),
      undisclosed_indexes: undisclosed,
      Hundisclosed: undisclosed.map(u => bytesToHex(H[u].toBytes(true))),
      disclose_messages: disclosed_messages.map(m =>
        numberToHex(m, SCALAR_LENGTH))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return [Abar, Bbar, D, T1, T2, domain];
}

/**
 * Helper function to give the number of undisclosed messages in a proof. This
 * can be added to the number of disclosed messages to calculate the number of
 * generators needed in proof verification.
 *
 * @param {Uint8Array} proofOctets - Byte array containing the raw bytes of a
 * proof.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {number} - The number of undisclosed messages, U.
 */
export function numUndisclosed(proofOctets, api_id = API_ID_BBS_SHAKE) {
  let proof_result;
  try {
    proof_result = octets_to_proof(proofOctets, api_id);
  } catch{
    console.log('Problem with octets_to_proof');
    return false;
  }
  const {mHatU} = proof_result;
  return mHatU.length;
}
// General BBS related constants and functions

export function octets_to_proof(octets, api_id = API_ID_BBS_SHAKE) {
  const {POINT_LENGTH, SCALAR_LENGTH, rPrimeOrder} = getSuite(api_id);
  // Recover (Abar, Bbar, D, e^, r1^, r3^, commitments, c)  from octets
  const min_length = 3 * POINT_LENGTH + 4 * SCALAR_LENGTH; //+ U * SCALAR_LENGTH
  if(octets.length < min_length) {
    throw new TypeError('octets_to_proof: bad proof length, too short');
  }
  if((octets.length - min_length) % SCALAR_LENGTH !== 0) {
    throw new TypeError('octets_to_proof: bad proof length');
  }
  const U = (octets.length - min_length) / SCALAR_LENGTH;
  let index = 0;
  // Points: decoded with the subgroup check, and must not be the identity
  const [Abar, Bbar, D] = [0, 1, 2].map(i => octets_to_G1_point(
    octets.slice(i * POINT_LENGTH, (i + 1) * POINT_LENGTH),
    'octets_to_proof', api_id));
  index += 3 * POINT_LENGTH;
  const eHat = os2ip(octets.slice(index, index + SCALAR_LENGTH));
  if(eHat === 0n || eHat >= rPrimeOrder) {
    throw new TypeError('octets_to_proof: bad eHat value');
  }
  index += SCALAR_LENGTH;
  const r1Hat = os2ip(octets.slice(index, index + SCALAR_LENGTH));
  if(r1Hat === 0n || r1Hat >= rPrimeOrder) {
    throw new TypeError('octets_to_proof: bad r1Hat value');
  }
  index += SCALAR_LENGTH;
  const r3Hat = os2ip(octets.slice(index, index + SCALAR_LENGTH));
  if(r3Hat === 0n || r3Hat >= rPrimeOrder) {
    throw new TypeError('octets_to_proof: bad r3Hat value');
  }
  index += SCALAR_LENGTH;
  const mHatU = [];
  for(let j = 0; j < U; j++) {
    const mHatj = os2ip(octets.slice(index, index + SCALAR_LENGTH));
    if(mHatj === 0n || mHatj >= rPrimeOrder) {
      throw new TypeError('octets_to_proof: bad mHatj value');
    }
    mHatU.push(mHatj);
    index += SCALAR_LENGTH;
  }
  const c = os2ip(octets.slice(index, index + SCALAR_LENGTH));
  if(c === 0n || c >= rPrimeOrder) {
    throw new TypeError('octets_to_proof: bad c value');
  }
  return {Abar, Bbar, D, eHat, r1Hat, r3Hat, mHatU, c};
}

// proof_to_octets(Abar, Bbar, D, eHat, r1Hat, r3Hat, mHatU, c);
function proof_to_octets(Abar, Bbar, D, eHat, r1Hat, r3Hat, mHatU, c,
  api_id) {
  const {SCALAR_LENGTH} = getSuite(api_id);
  let octets = Abar.toBytes(true);
  octets = concat(octets, Bbar.toBytes(true));
  octets = concat(octets, D.toBytes(true));
  octets = concat(octets, numberToBytesBE(eHat, SCALAR_LENGTH));
  octets = concat(octets, numberToBytesBE(r1Hat, SCALAR_LENGTH));
  octets = concat(octets, numberToBytesBE(r3Hat, SCALAR_LENGTH));
  for(const mHatj of mHatU) {
    octets = concat(octets, numberToBytesBE(mHatj, SCALAR_LENGTH));
  }
  octets = concat(octets, numberToBytesBE(c, SCALAR_LENGTH));
  return octets;
}

export function signature_to_octets(A, e, api_id = API_ID_BBS_SHAKE) {
  const {SCALAR_LENGTH} = getSuite(api_id);
  let octets = A.toBytes(true);
  octets = concat(octets, numberToBytesBE(e, SCALAR_LENGTH));
  return octets;
}

export async function calculate_domain(PK, Q_1, H_Points, header, api_id) {
  const L = H_Points.length;
  const dom_array = [
    {type: 'PublicKey', value: PK},
    {type: 'NonNegInt', value: L},
    {type: 'GPoint', value: Q_1}
  ];
  for(let i = 0; i < L; i++) {
    dom_array.push({type: 'GPoint', value: H_Points[i]});
  }
  dom_array.push({type: 'CipherID', value: api_id});
  dom_array.push({type: 'PlainOctets', value: header});
  const dom_for_hash = serialize(dom_array, api_id);
  const dst = new TextEncoder().encode(api_id + 'H2S_');
  const domain = await hash_to_scalar(dom_for_hash, dst, api_id);
  if(GEN_TRACE_INFO) { //PK, L, Q_1, H_Points, header, api_id
    const info = {
      info: 'from BBS calculate domain',
      domain: numberToHex(domain, SCALAR_LENGTH),
      PK: bytesToHex(PK),
      L,
      Q_1: bytesToHex(Q_1.toBytes(true)),
      H: H_Points.map(Hi => bytesToHex(Hi.toBytes(true))),
      header: bytesToHex(header),
      api_id
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return domain;
}

// (Abar, Bbar, D, T1, T2, R, i1, ..., iR, msg_i1, ..., msg_iR, domain) Ver-5
// (R, i1, msg_i1, ..., iR, msg_iR, Abar, Bbar, D, T1, T2, domain) Version-6

export async function calculate_challenge(Abar, Bbar, D, T1, T2, i_array, msg_array,
  domain, ph, api_id
) {
  const dst = new TextEncoder().encode(api_id + 'H2S_');
  const c_array = [
    {type: 'NonNegInt', value: i_array.length}, // R
  ];
  for(let i = 0; i < i_array.length; i++) { // i_j, msg_j
    c_array.push({type: 'NonNegInt', value: i_array[i]});
    c_array.push({type: 'Scalar', value: msg_array[i]});
  }
  c_array.push({type: 'GPoint', value: Abar});
  c_array.push({type: 'GPoint', value: Bbar});
  c_array.push({type: 'GPoint', value: D});
  c_array.push({type: 'GPoint', value: T1});
  c_array.push({type: 'GPoint', value: T2});
  c_array.push({type: 'Scalar', value: domain});
  c_array.push({type: 'PlainOctets', value: ph});
  // c_for_hash = encode_for_hash(c_array)
  // if c_for_hash is INVALID, return INVALID
  // console.log('c_array from calc challenge:');
  // console.log(c_array);
  const c_for_hash = serialize(c_array, api_id);
  const c = await hash_to_scalar(c_for_hash, dst, api_id);
  return c;
}

/*
    The input element array will contain elements of the form
    {type: 'an elemType', value: thingy}
    elemTypes = ['PublicKey', 'NonNegInt', 'GPoint', 'Scalar',
    'PlainOctets', 'CipherID', 'ASCII'];
*/
export function serialize(elem_array, api_id = API_ID_BBS_SHAKE) {
  const {SCALAR_LENGTH} = getSuite(api_id);
  let octets = new Uint8Array();
  for(const element of elem_array) {
    switch(element.type) {
      case 'PublicKey':
        octets = concat(octets, element.value);
        break;
      case 'NonNegInt':
        octets = concat(octets, i2osp(element.value, 8));
        break;
      case 'GPoint':
        octets = concat(octets, element.value.toBytes(true));
        break;
      case 'Scalar':
        octets = concat(octets, numberToBytesBE(element.value, SCALAR_LENGTH));
        break;
      case 'PlainOctets':
        // TODO: check length
        octets = concat(
          octets,
          concat(i2osp(element.value.length, 8), element.value)
        );
        break;
      case 'CipherID':
        const te = new TextEncoder();
        octets = concat(octets, te.encode(element.value));
        break;
      case 'ASCII':
        let temp = new TextEncoder().encode(element.value);
        temp = concat(i2osp(temp.length, 8), temp);
        octets = concat(octets, temp);
        break;
      default:
        throw new Error(`bad type to encode for hash: type=${element.type}`);
    }
  }
  return octets;
}

export async function hash_to_scalar(msg_octets, dst, api_id) {
  // 1. uniform_bytes = expand_message(msg_octets, dst, expand_len)
  // 2. return OS2IP(uniform_bytes) mod r
  const {expand, EXPAND_LEN, rPrimeOrder} = getSuite(api_id);
  const uniform_bytes = await expand(msg_octets, dst, EXPAND_LEN);
  return os2ip(uniform_bytes) % rPrimeOrder;
}

/**
 * This function converts (hashes) byte array messages into scalars representing
 * the messages for use in signature/proof operations.
 *
 * @async
 * @param {Array} messages - Messages as an Array of Uint8Arrays, i.e., these
 * byte arrays not strings.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {Array} - An array of scalars (bigint) representing the messages.
 */
export async function messages_to_scalars(messages, api_id = API_ID_BBS_SHAKE) {
  // let ciphersuite_id = CIPHERSUITE_ID;
  // if(hashType === 'SHAKE-256') {
  //   ciphersuite_id = CIPHERSUITE_ID_SHAKE;
  // }
  const dst = new TextEncoder().encode(
    api_id + 'MAP_MSG_TO_SCALAR_AS_HASH_'
  );
  const scalars = [];
  for(let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    const stuff = await hash_to_scalar(msg, dst, api_id);
    scalars.push(stuff);
  }
  return scalars;
}

// Generator cache. create_generators(count, api_id) depends only on its
// inputs, its output is public, and its first n points do not depend on
// count, so each (api_id, generator_seed) keeps one growing list, extended
// on demand from the saved v. Callers get a fresh array each time; the
// points themselves are immutable.
const generatorCache = new Map();

/**
 * Empties the generator cache, for example to time generator creation.
 */
export function clearGeneratorCache() {
  generatorCache.clear();
}

/**
 * Cached create_generators(count, id) of the core draft (Section 4.1.1).
 *
 * @param {number} count - Number of generators wanted.
 * @param {string} id - The api_id, possibly prefixed (e.g. 'BLIND_').
 * @param {string} seed_suffix - The generator_seed is id || seed_suffix.
 * @returns {Promise<Array>} The first count generators.
 */
async function cachedGenerators(count, id, seed_suffix = 'MESSAGE_GENERATOR_SEED') {
  const key = id + '\u0000' + seed_suffix;
  let entry = generatorCache.get(key);
  if(!entry) {
    entry = {points: [], v: null, busy: Promise.resolve()};
    generatorCache.set(key, entry);
  }
  // Serialize extensions so concurrent callers never derive a point twice.
  const run = entry.busy.then(async () => {
    if(entry.points.length >= count) {
      return;
    }
    const suite = getSuite(id);
    const {expand, EXPAND_LEN, hashToG1} = suite;
    const te = new TextEncoder();
    const seed_dst = te.encode(id + 'SIG_GENERATOR_SEED_');
    const gen_dst_string = id + 'SIG_GENERATOR_DST_';
    if(entry.v === null) {
      entry.v = await expand(te.encode(id + seed_suffix), seed_dst, EXPAND_LEN);
    }
    for(let i = entry.points.length + 1; i <= count; i++) {
      const v = await expand(concat(entry.v, i2osp(i, 8)), seed_dst, EXPAND_LEN);
      const point = withTable(await hashToG1(v, gen_dst_string), suite);
      entry.v = v;
      entry.points.push(point);
    }
  });
  entry.busy = run.catch(() => {}); // a failure must not block later calls
  await run;
  return entry.points.slice(0, count);
}

/**
 * Prepares the "group G1 generators" used by the BBS signature suite.
 * These values can be reused in many calls to the sign, verify, proofGen, and
 * proofVerify functions. You must have enough generators for the number of
 * messages. You do not need to know what the "group G1" or a "generator" is!
 * These take a while to compute so we prepare them separately and reuse them.
 *
 * @async
 * @param {number} count - An integer that indicates the number of generators to
 * be created. This number must be large than the total number of messages in a
 * signature or proof.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {object} - Containing an array of group generators used by the
 * signature/proof suite, and the point P1.
 */
export async function prepareGenerators(count, api_id) {
  // P1 and generators[0, count-1], served from the cache below.
  const [generators, [P1]] = await Promise.all([
    cachedGenerators(count, api_id),
    // P1 (Section 6.1): generator_seed ciphersuite_id ||
    // 'H2G_HM2S_BP_MESSAGE_GENERATOR_SEED' with the DSTs of api_id
    // ciphersuite_id || 'H2G_HM2S_'.
    cachedGenerators(1, getSuite(api_id).ciphersuite_id + 'H2G_HM2S_',
      'BP_MESSAGE_GENERATOR_SEED')
  ]);
  const gen = {generators, P1};
  if(GEN_TRACE_INFO) {
    const [Q1, ...H] = gen.generators;
    const info = {
      info: 'from prepareGenerators',
      count,
      api_id,
      P1: bytesToHex(gen.P1.toBytes(true)),
      Q1: bytesToHex(Q1.toBytes(true)),
      MsgGenerators: H.map(h => bytesToHex(h.toBytes(true)))
    };
    console.log(JSON.stringify(info, null, 2));
  }
  return gen;
}

export function calculate_random_scalars(count, api_id = API_ID_BBS_SHAKE) {
  // 1. for i in (1, ..., count):
  // 2.     r_i = OS2IP(get_random(expand_len)) mod r
  // 3. return (r_1, r_2, ..., r_count)
  const {EXPAND_LEN, rPrimeOrder} = getSuite(api_id);
  const scalars = [];
  for(let i = 0; i < count; i++) {
    const r_i = os2ip(randomBytes(EXPAND_LEN)) % rPrimeOrder;
    scalars.push(r_i);
  }
  return scalars;
}

// The suite comes from dst, which starts with the ciphersuite ID.
export async function seeded_random_scalars(seed, dst, count) {
  const {expand, EXPAND_LEN, rPrimeOrder} = getSuite(dst);
  const MOCK_DST = new TextEncoder().encode(dst);
  // 1. out_len = expand_len * count
  const out_len = EXPAND_LEN * count;
  // 2. v = expand_message(SEED, dst, out_len)
  const v = await expand(seed, MOCK_DST, out_len);
  // 3. if v is INVALID, return INVALID
  const scalars = [];
  // 4. for i in (1, ..., count):
  // 5.     start_idx = (i-1) * expand_len
  // 6.     end_idx = i * expand_len - 1
  // 7.     r_i = OS2IP(v[start_idx..end_idx]) mod r
  for(let i = 0; i < count; i++) {
    const tv = v.slice(i * EXPAND_LEN, (i + 1) * EXPAND_LEN);
    scalars[i] = os2ip(tv) % rPrimeOrder;
  }
  // 8. return (r_1, ...., r_count)
  return scalars;
}

function expandMessageXOF(msg, DST, len_in_bytes) {
  const DST_prime = concat(DST, i2osp(DST.length, 1));
  const msg_prime = concat(concat(msg, i2osp(len_in_bytes, 2)), DST_prime);
  return shake256(msg_prime, {dkLen: len_in_bytes});
}

export function octets_to_sig(sig_octets, api_id = API_ID_BBS_SHAKE) {
  const {POINT_LENGTH, SCALAR_LENGTH, rPrimeOrder} = getSuite(api_id);
  if(sig_octets.length !== POINT_LENGTH + SCALAR_LENGTH) {
    throw new TypeError('octets_to_sig: bad signature length');
  }
  const A = octets_to_G1_point(sig_octets.slice(0, POINT_LENGTH),
    'octets_to_sig', api_id);
  const e = os2ip(sig_octets.slice(POINT_LENGTH));
  if(e === 0n || e >= rPrimeOrder) {
    throw new TypeError('octets_to_sig: bad e value');
  }
  return {A, e};
}

// Public key cache. On BLS48-581 decoding a public key, with its G2
// subgroup check, takes about 10 ms, and the Miller loop lines of W can be
// precomputed once (prepareG2, about 3.7 ms saved per pairing check). On
// BLS12-381 (noble) the saving is small. Verifiers often see the same key many times,
// so decoded keys are kept per curve, keyed by their full encoding, in
// least-recently-used order, at most PK_CACHE_SIZE per curve. Only valid
// keys are cached. Public keys are public, and the points are immutable.
const PK_CACHE_SIZE = 128;
const pkCaches = new Map(); // curve -> Map(hex encoding -> point)

/**
 * Empties the public key cache.
 */
export function clearPublicKeyCache() {
  pkCaches.clear();
}

/**
 * Decodes and validates a public key (octets_to_pubkey): a point of the G2
 * subgroup that is not the identity. Throws a TypeError if PK is invalid.
 * Valid keys are cached (see PK_CACHE_SIZE).
 *
 * @param {Uint8Array} PK - Public key as a compressed G2 point raw bytes.
 * @param {string} api_id - The API id for the signature suite.
 * @returns {object} - The public key as a G2 point.
 */
export function octets_to_pubkey(PK, api_id = API_ID_BBS_SHAKE) {
  const suite = getSuite(api_id);
  let cache = pkCaches.get(suite.curve);
  if(!cache) {
    cache = new Map();
    pkCaches.set(suite.curve, cache);
  }
  const key = PK instanceof Uint8Array ? bytesToHex(PK) : null;
  let W = key === null ? undefined : cache.get(key);
  if(W) {
    cache.delete(key); // most recently used goes last
    cache.set(key, W);
    return W;
  }
  try {
    W = suite.curve.G2.Point.fromBytes(PK); // with subgroup check
  } catch(err) {
    throw new TypeError('octets_to_pubkey: bad public key: ' + err.message);
  }
  if(W.is0()) {
    throw new TypeError('octets_to_pubkey: public key is the identity');
  }
  if(suite.curve.prepareG2) {
    suite.curve.prepareG2(W);
  }
  if(key !== null) {
    cache.set(key, W);
    if(cache.size > PK_CACHE_SIZE) {
      cache.delete(cache.keys().next().value); // least recently used
    }
  }
  return W;
}

// Decodes a G1 point that is in the subgroup and not the identity, as
// required for signature and proof points. Throws a TypeError otherwise.
function octets_to_G1_point(octets, caller, api_id) {
  let P;
  try {
    P = getSuite(api_id).curve.G1.Point.fromBytes(octets); // with subgroup check
  } catch(err) {
    throw new TypeError(`${caller}: bad point: ${err.message}`);
  }
  if(P.is0()) {
    throw new TypeError(`${caller}: point is the identity`);
  }
  return P;
}

// True if indexes is an array of integers in strictly ascending order, each
// from 0 to L - 1.
function validIndexes(indexes, L) {
  if(!Array.isArray(indexes)) {
    return false;
  }
  for(let i = 0; i < indexes.length; i++) {
    const idx = indexes[i];
    if(!Number.isInteger(idx) || idx < 0 || idx > L - 1 ||
      (i > 0 && idx <= indexes[i - 1])) {
      return false;
    }
  }
  return true;
}

// Some necessary utilities some borrowed others hacked

// Integer to Octet Stream borrowed from inside bls12-381 modified to
// handle larger length values
export function i2osp(value, length) {
  // This check fails if length is 4 or greater since the integer raps
  // around in the browser
  // See https://www.w3schools.com/js/js_bitwise.asp caveat on 32 bit integers
  // if (value < 0 || value >= 1 << (8 * length)) {
  //     throw new Error(`bad I2OSP call: value=${value} length=${length}`);
  // }
  // This works for larger length values
  if(value < 0 || value >= 2 ** (8 * length)) {
    throw new Error(`bad I2OSP call: value=${value} length=${length}`);
  }
  const res = Array.from({length}).fill(0);
  for(let i = length - 1; i >= 0; i--) {
    res[i] = value & 0xff;
    value >>>= 8; // zero fill right shift. Doesn't work with BigInt
  }
  return new Uint8Array(res);
}

// Octet Stream to Integer (bytesToNumberBE)
export function os2ip(bytes) {
  let result = 0n;
  for(let i = 0; i < bytes.length; i++) {
    result <<= 8n;
    result += BigInt(bytes[i]);
  }
  return result;
}

// Strange that this doesn't exist...
export function concat(buffer1, buffer2) {
  const tmp = new Uint8Array(buffer1.byteLength + buffer2.byteLength);
  for(let i = 0; i < buffer1.byteLength; i++) {
    tmp[i] = buffer1[i];
  }
  for(let i = 0; i < buffer2.byteLength; i++) {
    tmp[i + buffer1.byteLength] = buffer2[i];
  }
  return tmp;
}

// from noble but not exported
export function hexToBytes(hex) {
  if(typeof hex !== 'string') {
    throw new TypeError('hexToBytes: expected string, got ' + typeof hex);
  }
  if(hex.length % 2) {
    throw new Error('hexToBytes: received invalid unpadded hex');
  }
  const array = new Uint8Array(hex.length / 2);
  for(let i = 0; i < array.length; i++) {
    const j = i * 2;
    const hexByte = hex.slice(j, j + 2);
    if(hexByte.length !== 2) {
      throw new Error('Invalid byte sequence');
    }
    const byte = Number.parseInt(hexByte, 16);
    if(Number.isNaN(byte) || byte < 0) {
      throw new Error('Invalid byte sequence');
    }
    array[i] = byte;
  }
  return array;
}

const hexes = Array.from({length: 256}, (v, i) =>
  i.toString(16).padStart(2, '0')
);
export function bytesToHex(uint8a) {
  let hex = '';
  for(let i = 0; i < uint8a.length; i++) {
    hex += hexes[uint8a[i]];
  }
  return hex;
}
export function numberToHex(num, byteLength) {
  if(!byteLength) {
    throw new Error('byteLength target must be specified');
  }
  const hex = num.toString(16);
  const p1 = hex.length & 1 ? `0${hex}` : hex;
  return p1.padStart(byteLength * 2, '0');
}

export function numberToBytesBE(num, byteLength) {
  const res = hexToBytes(numberToHex(num, byteLength));
  if(res.length !== byteLength) {
    throw new Error('numberToBytesBE: wrong byteLength');
  }
  return res;
}
