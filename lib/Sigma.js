/* Sigma protocols for linear relations over a prime-order group, with the
   Fiat-Shamir transformation, following:
   - draft-irtf-cfrg-sigma-protocols-04 (ciphersuite
     sigma-proofs_Shake128_BLS12381)
   - draft-irtf-cfrg-fiat-shamir-04 (SHAKE128 duplex sponge)

   makeSigmaSuite builds the protocol for one ciphersuite. Two are defined:
   - SIGMA_BLS12381: sigma-proofs_Shake128_BLS12381, from the drafts. The
     module-level exports (NE, NS, proveCompact, ...) are this suite's.
   - SIGMA_BLS48581: sigma-proofs_Shake256_BLS48581, EXPERIMENTAL and not in
     any draft. BLS48-581 G1 (Ne = 73, Ns = 65), and a SHAKE256 duplex sponge
     (rate 136 bytes, capacity 512 bits) built exactly like the SHAKE128 one.
     Scalars are decoded from Ns + 32 bytes instead of Ns + 16, so that the
     bias is below 2^-256 (Ns + 32 = 97 is also BBS's expand_len there).
   sigmaSuite(api_id) picks the suite for a BBS api_id.
   API is subject to change!
*/
/*global TextEncoder*/
import {shake128, shake256} from '@noble/hashes/sha3.js';
import {bls12_381 as bls} from '@noble/curves/bls12-381.js';
import {bls48_581} from './curves/bls48-581.js';
import {getSuite} from './BBS.js';
import {randomBytes} from './randomBytes.js';

const SESSION_ID_DOMAIN = 'irtf-cfrg-fiat-shamir/session-id';

const te = new TextEncoder();

function toBytes(x) {
  return typeof x === 'string' ? te.encode(x) : x;
}

export function concatBytes(...arrays) {
  const out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
  let pos = 0;
  for(const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

function bytesEqual(a, b) {
  if(a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for(let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** LE(n, w): n as a w-byte little-endian string. */
export function LE(n, w) {
  const v = BigInt(n);
  if(v < 0n || v >= 1n << BigInt(8 * w)) {
    throw new RangeError(`LE: ${n} does not fit in ${w} bytes`);
  }
  const out = new Uint8Array(w);
  let x = v;
  for(let i = 0; i < w; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** LE2IP(x): little-endian bytes to a non-negative integer. */
export function LE2IP(bytes) {
  let n = 0n;
  for(let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

const U32_LIMIT = 2 ** 32;

/** ValidateInstance (sigma-protocols Section 3.5). */
export function validateInstance(instance) {
  const numElements = instance.numElements();
  const used = new Set();
  const okIndex = i => Number.isInteger(i) && i >= 0 && i < U32_LIMIT;
  if(!okIndex(instance.numEquations())) {
    return false;
  }
  for(const eq of instance.equations) {
    if(!okIndex(eq.image.length) || !okIndex(eq.terms.length)) {
      return false;
    }
    for(const [e] of eq.image) {
      if(!okIndex(e) || e >= numElements) {
        return false;
      }
      used.add(e);
    }
    for(const [s, e] of eq.terms) {
      if(!okIndex(s) || !okIndex(e) || e >= numElements) {
        return false;
      }
      used.add(e);
    }
  }
  for(let e = 2; e < numElements; e++) {
    if(!used.has(e)) {
      return false;
    }
  }
  return true;
}

/**
 * Builds the Sigma protocol for one ciphersuite.
 *
 * @param {object} p - Parameters.
 * @param {string} p.id - The ciphersuite identifier.
 * @param {Function} p.Point - The group's point class (noble weierstrass):
 * ZERO, BASE, fromBytes (with subgroup check), toBytes(true).
 * @param {bigint} p.order - The group order.
 * @param {number} p.NE - Serialized group element length.
 * @param {number} p.NS - Serialized scalar length.
 * @param {Function} p.xof - The XOF (noble shake128 or shake256).
 * @param {number} p.rate - The sponge rate R in bytes (>= 32).
 * @param {number} p.extraBytes - DecodeField reads Ns + extraBytes bytes.
 * @returns {object} The suite: its parameters and operations.
 */
export function makeSigmaSuite({id, Point, order, NE, NS, xof, rate,
  extraBytes}) {
  const G1 = Point;
  const ORDER = order;
  const FIELD_BYTES = NS + extraBytes;

  function mod(a) {
    const r = a % ORDER;
    return r >= 0n ? r : r + ORDER;
  }

  // --------------------------------------------------------------------------
  // Duplex sponge (fiat-shamir Section 4.2) over the suite XOF
  // --------------------------------------------------------------------------

  /**
   * XOF duplex sponge over the suite XOF. The state is the absorbed byte
   * string M and the number of bytes squeezed since M last changed.
   */
  class DuplexSponge {
    /**
     * @param {Uint8Array} sessionId - A 32-byte session identifier.
     */
    constructor(sessionId) {
      if(!(sessionId instanceof Uint8Array) || sessionId.length !== 32) {
        throw new TypeError('session_id must be a 32-byte Uint8Array');
      }
      this.hasher = xof.create();
      this.hasher.update(concatBytes(sessionId,
        new Uint8Array(rate - 32)));
      this.offset = 0;
    }

    absorb(x) {
      const bytes = toBytes(x);
      if(bytes.length > 0) {
        this.hasher.update(bytes);
        this.offset = 0;
      }
    }

    squeeze(n) {
      const out = this.hasher.clone().xof(this.offset + n)
        .slice(this.offset, this.offset + n);
      this.offset += n;
      return out;
    }
  }

  /**
   * DeriveSessionID (fiat-shamir Section 5.1).
   *
   * @param {Uint8Array|string} tag - Application tag.
   * @returns {Uint8Array} The 32-byte session identifier.
   */
  function deriveSessionId(tag) {
    const ds = new DuplexSponge(te.encode(SESSION_ID_DOMAIN));
    ds.absorb(toBytes(tag));
    return ds.squeeze(32);
  }

  /** DecodeField: Ns + extraBytes bytes, little-endian, mod p. */
  function decodeScalar(buf) {
    if(buf.length !== FIELD_BYTES) {
      throw new RangeError(`decodeScalar expects ${FIELD_BYTES} bytes`);
    }
    return LE2IP(buf) % ORDER;
  }

  // --------------------------------------------------------------------------
  // Codecs (sigma-protocols Section 8.2)
  // --------------------------------------------------------------------------

  function serializeScalars(scalars) {
    return concatBytes(...scalars.map(s => {
      if(typeof s !== 'bigint' || s < 0n || s >= ORDER) {
        throw new RangeError('scalar out of range');
      }
      const out = new Uint8Array(NS);
      let x = s;
      for(let i = NS - 1; i >= 0; i--) {
        out[i] = Number(x & 0xffn);
        x >>= 8n;
      }
      return out;
    }));
  }

  /** Deserializes scalars; throws unless canonical and in [0, p). */
  function deserializeScalars(buf) {
    if(buf.length % NS !== 0) {
      throw new RangeError('scalar buffer length not a multiple of Ns');
    }
    const out = [];
    for(let i = 0; i < buf.length; i += NS) {
      let n = 0n;
      for(let j = i; j < i + NS; j++) {
        n = (n << 8n) | BigInt(buf[j]);
      }
      if(n >= ORDER) {
        throw new RangeError('non-canonical scalar');
      }
      out.push(n);
    }
    return out;
  }

  function serializeElements(points) {
    return concatBytes(...points.map(P => P.toBytes(true)));
  }

  /**
   * Deserializes compressed G1 points with full validation (on curve, in the
   * prime-order subgroup, canonical encoding). The identity is accepted.
   */
  function deserializeElements(buf) {
    if(buf.length % NE !== 0) {
      throw new RangeError('element buffer length not a multiple of Ne');
    }
    const out = [];
    for(let i = 0; i < buf.length; i += NE) {
      const enc = buf.slice(i, i + NE);
      const P = G1.fromBytes(enc);
      P.assertValidity();
      // Reject any encoding that does not round-trip (non-canonical forms).
      if(!bytesEqual(P.toBytes(true), enc)) {
        throw new RangeError('non-canonical group element encoding');
      }
      out.push(P);
    }
    return out;
  }

  // --------------------------------------------------------------------------
  // Linear relations (sigma-protocols Section 3)
  // --------------------------------------------------------------------------

  /**
   * A LinearRelation: elements[i] has element index i + 2; index 0 is the
   * identity and index 1 the generator. Each equation has
   *   image: [[element_index, coeff], ...]            (left-hand side)
   *   terms: [[scalar_index, element_index, coeff], ...] (right-hand side)
   */
  class LinearRelation {
    constructor(elements = [], equations = []) {
      this.elements = elements;
      this.equations = equations;
    }

    /**
     * Appends a group element and returns its element index.
     *
     * @param {object} P - A G1 point.
     * @returns {number} The element index.
     */
    addElement(P) {
      this.elements.push(P);
      return this.elements.length + 1;
    }

    /**
     * Appends an equation. Coefficients may be any bigint and are reduced
     * modulo p; they default to 1.
     *
     * @param {Array} image - Pairs [element_index, coeff?].
     * @param {Array} terms - Triples [scalar_index, element_index, coeff?].
     */
    addEquation(image, terms) {
      this.equations.push({
        image: image.map(([e, c = 1n]) => [e, mod(BigInt(c))]),
        terms: terms.map(([s, e, c = 1n]) => [s, e, mod(BigInt(c))])
      });
    }

    element(index) {
      if(index === 0) {
        return G1.ZERO;
      }
      if(index === 1) {
        return G1.BASE;
      }
      return this.elements[index - 2];
    }

    numElements() {
      return 2 + this.elements.length;
    }

    numEquations() {
      return this.equations.length;
    }

    numScalars() {
      let n = 0;
      for(const eq of this.equations) {
        for(const [s] of eq.terms) {
          n = Math.max(n, s + 1);
        }
      }
      return n;
    }
  }

  /** SerializeLinearRelation (sigma-protocols Section 3.6). */
  function serializeLinearRelation(instance) {
    const parts = [LE(instance.numEquations(), 4)];
    for(const eq of instance.equations) {
      parts.push(LE(eq.image.length, 4));
      for(const [e, c] of eq.image) {
        parts.push(LE(e, 4), serializeScalars([c]));
      }
      parts.push(LE(eq.terms.length, 4));
      for(const [s, e, c] of eq.terms) {
        parts.push(LE(s, 4), LE(e, 4), serializeScalars([c]));
      }
    }
    parts.push(serializeElements(instance.elements));
    return concatBytes(...parts);
  }

  /**
   * Inverse of serializeLinearRelation, used for test vectors. The element
   * list is the remainder of the buffer. Throws on malformed input.
   *
   * @param {Uint8Array} buf - A serialized LinearRelation.
   * @returns {LinearRelation} The relation.
   */
  function deserializeLinearRelation(buf) {
    let pos = 0;
    const need = n => {
      if(pos + n > buf.length) {
        throw new RangeError('truncated linear relation');
      }
    };
    const u32 = () => {
      need(4);
      const v = Number(LE2IP(buf.slice(pos, pos + 4)));
      pos += 4;
      return v;
    };
    const scalar = () => {
      need(NS);
      const [s] = deserializeScalars(buf.slice(pos, pos + NS));
      pos += NS;
      return s;
    };
    const instance = new LinearRelation();
    const numEq = u32();
    for(let i = 0; i < numEq; i++) {
      const image = [];
      const nImage = u32();
      for(let j = 0; j < nImage; j++) {
        const e = u32();
        image.push([e, scalar()]);
      }
      const terms = [];
      const nTerms = u32();
      for(let j = 0; j < nTerms; j++) {
        const s = u32();
        const e = u32();
        terms.push([s, e, scalar()]);
      }
      instance.equations.push({image, terms});
    }
    instance.elements = deserializeElements(buf.slice(pos));
    return instance;
  }

  function mul(P, k) {
    // multiply() rejects 0; the result is then the identity.
    return k === 0n ? G1.ZERO : P.multiply(k);
  }

  /** map(instance, scalars): evaluates each equation's right-hand side. */
  function mapInstance(instance, scalars) {
    return instance.equations.map(eq => eq.terms.reduce(
      (acc, [s, e, c]) =>
        acc.add(mul(instance.element(e), mod(c * scalars[s]))),
      G1.ZERO));
  }

  /** image(instance): evaluates each equation's left-hand side. */
  function imageInstance(instance) {
    return instance.equations.map(eq => eq.image.reduce(
      (acc, [e, c]) => acc.add(mul(instance.element(e), c)), G1.ZERO));
  }

  /**
   * For verifiers: map(instance, response) - challenge * image(instance),
   * per equation, in variable time. Everything here is public (instance,
   * response and challenge come from the statement and the proof), so
   * variable-time multiplication is safe; provers must use mapInstance,
   * which is constant time, since their nonces are secret. Coefficients of
   * the same element are merged, so each distinct element is multiplied
   * once per equation.
   *
   * @param {object} instance - The LinearRelation.
   * @param {Array<bigint>} response - The response scalars.
   * @param {bigint} challenge - The challenge.
   * @returns {Array} One group element per equation.
   */
  function verifierCombination(instance, response, challenge) {
    return instance.equations.map(eq => {
      const coeffs = new Map();
      const addCoeff = (e, c) => coeffs.set(e, mod((coeffs.get(e) ?? 0n) + c));
      for(const [sIdx, e, c] of eq.terms) {
        addCoeff(e, c * response[sIdx]);
      }
      for(const [e, c] of eq.image) {
        addCoeff(e, -c * challenge);
      }
      let acc = G1.ZERO;
      for(const [e, c] of coeffs) {
        acc = acc.add(instance.element(e).multiplyUnsafe(c));
      }
      return acc;
    });
  }

  // --------------------------------------------------------------------------
  // Randomness
  // --------------------------------------------------------------------------

  /**
   * Default scalar sampler: OS entropy, reduced with DecodeField.
   *
   * @returns {bigint} A uniformly random scalar.
   */
  function randomScalar() {
    return decodeScalar(randomBytes(FIELD_BYTES));
  }

  /**
   * Seeded test PRNG of sigma-protocols Appendix A.1: a duplex sponge
   * initialized with DeriveSessionID(prngTag); each scalar is DecodeField of
   * Ns + extraBytes squeezed bytes. Must NOT be used outside of test vectors.
   *
   * @param {Uint8Array|string} prngTag - The PRNG tag.
   * @returns {Function} A function returning the next scalar.
   */
  function testDRNG(prngTag) {
    const ds = new DuplexSponge(deriveSessionId(prngTag));
    return () => decodeScalar(ds.squeeze(FIELD_BYTES));
  }

  // --------------------------------------------------------------------------
  // Sigma protocol and NARG strings (sigma-protocols Sections 4 and 5)
  // --------------------------------------------------------------------------

  /** DeriveChallenge (sigma-protocols Section 5.2). */
  function deriveChallenge(tag, instance, commitmentBytes) {
    const ds = new DuplexSponge(deriveSessionId(tag));
    ds.absorb(serializeLinearRelation(instance));
    ds.absorb(commitmentBytes);
    return decodeScalar(ds.squeeze(FIELD_BYTES));
  }

  function proverCommitment(instance, witness, rng) {
    if(witness.length !== instance.numScalars()) {
      throw new RangeError('witness length does not match the instance');
    }
    const nonces = witness.map(() => rng());
    return {commitment: mapInstance(instance, nonces), nonces};
  }

  function proverResponse(witness, nonces, challenge) {
    return nonces.map((k, i) => mod(k + witness[i] * challenge));
  }

  function simulateCommitment(instance, response, challenge) {
    return verifierCombination(instance, response, challenge);
  }

  /**
   * ProveBatchable: Group.serialize(commitment) || Scalar.serialize(response).
   *
   * @param {Uint8Array|string} tag - Session tag.
   * @param {LinearRelation} instance - The statement.
   * @param {Array<bigint>} witness - The witness scalars.
   * @param {Function} [rng] - Returns a random scalar per call.
   * @returns {Uint8Array} The NARG string.
   */
  function proveBatchable(tag, instance, witness, rng = randomScalar) {
    if(!validateInstance(instance)) {
      throw new TypeError('invalid instance');
    }
    const {commitment, nonces} = proverCommitment(instance, witness, rng);
    const commitmentBytes = serializeElements(commitment);
    const challenge = deriveChallenge(tag, instance, commitmentBytes);
    return concatBytes(commitmentBytes,
      serializeScalars(proverResponse(witness, nonces, challenge)));
  }

  /**
   * ProveCompact: Scalar.serialize([challenge]) || Scalar.serialize(response).
   *
   * @param {Uint8Array|string} tag - Session tag.
   * @param {LinearRelation} instance - The statement.
   * @param {Array<bigint>} witness - The witness scalars.
   * @param {Function} [rng] - Returns a random scalar per call.
   * @param {object} [trace] - If given, receives nonces, commitment, challenge
   * and response, for test-vector traces. Never expose these to a verifier.
   * @returns {Uint8Array} The NARG string.
   */
  function proveCompact(tag, instance, witness, rng = randomScalar,
    trace = null) {
    if(!validateInstance(instance)) {
      throw new TypeError('invalid instance');
    }
    const {commitment, nonces} = proverCommitment(instance, witness, rng);
    const challenge = deriveChallenge(tag, instance,
      serializeElements(commitment));
    const response = proverResponse(witness, nonces, challenge);
    if(trace) {
      Object.assign(trace, {nonces, commitment, challenge, response});
    }
    return concatBytes(serializeScalars([challenge]),
      serializeScalars(response));
  }

  /**
   * VerifyBatchable. Returns false (never throws) on any failure.
   *
   * @param {Uint8Array|string} tag - Session tag.
   * @param {LinearRelation} instance - The statement.
   * @param {Uint8Array} narg - The NARG string.
   * @returns {boolean} Whether the proof verifies.
   */
  function verifyBatchable(tag, instance, narg) {
    try {
      if(!validateInstance(instance)) {
        return false;
      }
      const commitLen = NE * instance.numEquations();
      if(narg.length !== commitLen + NS * instance.numScalars()) {
        return false;
      }
      const commitment = deserializeElements(narg.slice(0, commitLen));
      const response = deserializeScalars(narg.slice(commitLen));
      const challenge = deriveChallenge(tag, instance,
        narg.slice(0, commitLen));
      // map(response) = commitment + challenge * image, rearranged
      return verifierCombination(instance, response, challenge)
        .every((P, i) => P.equals(commitment[i]));
    } catch{
      return false;
    }
  }

  /**
   * VerifyCompact. Returns false (never throws) on any failure.
   *
   * @param {Uint8Array|string} tag - Session tag.
   * @param {LinearRelation} instance - The statement.
   * @param {Uint8Array} narg - The NARG string.
   * @returns {boolean} Whether the proof verifies.
   */
  function verifyCompact(tag, instance, narg) {
    try {
      if(!validateInstance(instance)) {
        return false;
      }
      if(narg.length !== NS + NS * instance.numScalars()) {
        return false;
      }
      const [challenge] = deserializeScalars(narg.slice(0, NS));
      const response = deserializeScalars(narg.slice(NS));
      const commitment = simulateCommitment(instance, response, challenge);
      const expected = deriveChallenge(tag, instance,
        serializeElements(commitment));
      return challenge === expected;
    } catch{
      return false;
    }
  }

  return Object.freeze({id, Point, ORDER, NE, NS, FIELD_BYTES,
    DuplexSponge, deriveSessionId, decodeScalar, serializeScalars,
    deserializeScalars, serializeElements, deserializeElements,
    LinearRelation, serializeLinearRelation, deserializeLinearRelation,
    mapInstance, imageInstance, randomScalar, testDRNG, deriveChallenge,
    proveBatchable, proveCompact, verifyBatchable, verifyCompact});
}

/** sigma-proofs_Shake128_BLS12381 (sigma-protocols-04 Section 8). */
export const SIGMA_BLS12381 = makeSigmaSuite({
  id: 'sigma-proofs_Shake128_BLS12381', Point: bls.G1.Point,
  order: bls.fields.Fr.ORDER, NE: 48, NS: 32, xof: shake128, rate: 168,
  extraBytes: 16});

/**
 * sigma-proofs_Shake256_BLS48581: EXPERIMENTAL, not defined by any draft.
 * BLS48-581 G1 with a SHAKE256 duplex sponge, targeting 256-bit security.
 */
export const SIGMA_BLS48581 = makeSigmaSuite({
  id: 'sigma-proofs_Shake256_BLS48581', Point: bls48_581.G1.Point,
  order: bls48_581.fields.Fr.ORDER, NE: 73, NS: 65, xof: shake256, rate: 136,
  extraBytes: 32});

/**
 * Returns the Sigma suite for a BBS api_id (or any string containing a BBS
 * ciphersuite ID).
 *
 * @param {string} api_id - The BBS API id.
 * @returns {object} The Sigma suite.
 */
export function sigmaSuite(api_id) {
  return getSuite(api_id).curve === bls48_581 ? SIGMA_BLS48581 :
    SIGMA_BLS12381;
}

// The BLS12-381 suite's operations, as before suites were added.
export const {DuplexSponge, deriveSessionId, decodeScalar, serializeScalars,
  deserializeScalars, serializeElements, deserializeElements, LinearRelation,
  serializeLinearRelation, deserializeLinearRelation, mapInstance,
  imageInstance, randomScalar, testDRNG, deriveChallenge, proveBatchable,
  proveCompact, verifyBatchable, verifyCompact, NE, NS, ORDER} =
  SIGMA_BLS12381;
export const CIPHERSUITE_ID = SIGMA_BLS12381.id;
