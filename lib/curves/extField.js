/* Generic tower extension fields for pairing-friendly curves.

   An extension K[t] / (t^d - beta), d = 2 or 3, of a field K is represented
   by arrays (never mutated) [a_0, ..., a_(d-1)] of K elements, meaning
   a_0 + a_1 * t + ... + a_(d-1) * t^(d-1). Flattening the nested arrays
   lists the GF(p) coefficients in the basis order of
   draft-irtf-cfrg-pairing-friendly-curves (Appendix C): each indeterminate
   contributes a stride equal to the degree of the field it extends.

   Every field (including the prime field wrapper) offers the same
   operations, so a tower is built by nesting extField calls. Not constant
   time; this is a prototype for exploring BBS over BLS48-581.

   Lazy reduction: lazyPrimeField() is GF(p) arithmetic without any modular
   reduction. A tower built on it (the "lazy twin") computes products whose
   GF(p) coefficients are correct modulo p but unreduced. In a Karatsuba
   tower the GF(p) multiplications only ever see sums of input coefficients,
   never earlier products, so the integers stay small (about twice the size
   of p plus a few bits). Passing the twin to extField makes mul and sqr
   run in the twin and reduce once at the end, which removes almost all of
   the costly BigInt % operations.
*/
import {FpLegendre} from '@noble/curves/abstract/modular.js';

const _0n = 0n;
const _1n = 1n;

/**
 * Wraps a noble prime field so it offers the tower interface.
 *
 * @param {object} Fp - Field from @noble/curves/abstract/modular.js.
 * @returns {object} The prime field with tower helpers.
 */
export function primeField(Fp) {
  const p = Fp.ORDER;
  return Object.freeze({
    name: 'Fp', degree: 1, p, Fp, ORDER: p, BITS: Fp.BITS, BYTES: Fp.BYTES,
    ZERO: Fp.ZERO, ONE: Fp.ONE,
    create: a => Fp.create(a),
    isValid: a => typeof a === 'bigint' && a >= _0n && a < p,
    is0: a => a === _0n,
    eql: (a, b) => a === b,
    neg: a => Fp.neg(a),
    add: (a, b) => Fp.add(a, b),
    sub: (a, b) => Fp.sub(a, b),
    mul: (a, b) => Fp.mul(a, b),
    sqr: a => Fp.sqr(a),
    inv: a => Fp.inv(a),
    div: (a, b) => Fp.div(a, b),
    pow: (a, e) => Fp.pow(a, e),
    sqrt: a => Fp.sqrt(a),
    mulFp: (a, k) => Fp.mul(a, k),
    frob: a => a,
    frobPow: a => a,
    norm: a => a,
    isSquare: a => FpLegendre(Fp, a) !== -1,
    flat: a => [a],
    fromFlat: c => Fp.create(c[0]),
    reduce: a => {
      const v = a % p;
      return v < _0n ? v + p : v;
    },
  });
}

/**
 * GF(p) arithmetic without reduction, for building lazy twins of towers.
 *
 * @param {bigint} p - The prime.
 * @returns {object} The unreduced prime field.
 */
export function lazyPrimeField(p) {
  return Object.freeze({
    name: 'Fp', degree: 1, p, ZERO: _0n, ONE: _1n,
    BYTES: Math.ceil(p.toString(2).length / 8),
    neg: a => -a,
    add: (a, b) => a + b,
    sub: (a, b) => a - b,
    mul: (a, b) => a * b,
    sqr: a => a * a,
    mulFp: (a, k) => a * k,
  });
}

/**
 * Builds K[t] / (t^d - beta).
 *
 * @param {object} K - Base field (primeField or another extField).
 * @param {number} d - Extension degree, 2 or 3.
 * @param {Function} mulByBeta - Multiplies a K element by beta.
 * @param {string} name - Field name, for messages.
 * @param {object} [lazy] - Optional lazy twin of this field (same
 *   construction over lazyPrimeField); mul and sqr then use it and reduce
 *   once.
 * @returns {object} The extension field.
 */
export function extField(K, d, mulByBeta, name, lazy) {
  if(d !== 2 && d !== 3) {
    throw new Error('extField: degree must be 2 or 3');
  }
  const {p} = K;
  const degree = K.degree * d;
  const pFp = K.name === 'Fp' ? K : K.pFp;
  // Elements are treated as immutable values but not frozen: freezing every
  // intermediate array costs about 25% of the pairing time. Only the shared
  // constants are frozen.
  const fr = a => a;
  const ZERO = Object.freeze(Array(d).fill(K.ZERO));
  const ONE = Object.freeze([K.ONE, ...Array(d - 1).fill(K.ZERO)]);
  const F = {
    name, degree, p, K, d, pFp, ZERO, ONE,
    ORDER: p ** BigInt(degree),
    BITS: (p ** BigInt(degree)).toString(2).length,
    BYTES: degree * pFp.BYTES,
  };
  F.create = a => fr(a.map(x => K.create(x)));
  F.isValid = a => Array.isArray(a) && a.length === d && a.every(K.isValid);
  F.is0 = a => a.every(K.is0);
  F.eql = (a, b) => a.every((x, i) => K.eql(x, b[i]));
  F.neg = a => fr(a.map(K.neg));
  F.add = (a, b) => fr(a.map((x, i) => K.add(x, b[i])));
  F.sub = (a, b) => fr(a.map((x, i) => K.sub(x, b[i])));
  F.mulBase = (a, k) => fr(a.map(x => K.mul(x, k))); // k in K
  F.mulFp = (a, k) => fr(a.map(x => K.mulFp(x, k))); // k in GF(p)
  F.embed = k => fr([k, ...Array(d - 1).fill(K.ZERO)]); // K -> F
  // t * a, where t is this field's generator.
  F.mulByGen = a => fr([mulByBeta(a[d - 1]), ...a.slice(0, d - 1)]);
  F.mulByBeta = mulByBeta;
  if(d === 2) {
    F.mul = (a, b) => {
      const v0 = K.mul(a[0], b[0]);
      const v1 = K.mul(a[1], b[1]);
      return fr([K.add(v0, mulByBeta(v1)),
        K.sub(K.sub(K.mul(K.add(a[0], a[1]), K.add(b[0], b[1])), v0), v1)]);
    };
    F.sqr = a => {
      // (a0 + a1 t)^2 = a0^2 + beta a1^2 + 2 a0 a1 t
      const v = K.mul(a[0], a[1]);
      const c0 = K.sub(K.sub(K.mul(K.add(a[0], a[1]),
        K.add(a[0], mulByBeta(a[1]))), v), mulByBeta(v));
      return fr([c0, K.add(v, v)]);
    };
    F.inv = a => {
      const n = K.inv(F.normDown(a));
      return fr([K.mul(a[0], n), K.neg(K.mul(a[1], n))]);
    };
    F.conj = a => fr([a[0], K.neg(a[1])]);
    // Norm to K: a0^2 - beta a1^2
    F.normDown = a => K.sub(K.sqr(a[0]), mulByBeta(K.sqr(a[1])));
  } else {
    F.mul = (a, b) => {
      const [a0, a1, a2] = a;
      const [b0, b1, b2] = b;
      const v0 = K.mul(a0, b0);
      const v1 = K.mul(a1, b1);
      const v2 = K.mul(a2, b2);
      const c0 = K.add(v0, mulByBeta(K.sub(K.sub(
        K.mul(K.add(a1, a2), K.add(b1, b2)), v1), v2)));
      const c1 = K.add(K.sub(K.sub(K.mul(K.add(a0, a1), K.add(b0, b1)), v0),
        v1), mulByBeta(v2));
      const c2 = K.sub(K.add(K.sub(K.mul(K.add(a0, a2), K.add(b0, b2)), v0),
        v1), v2);
      return fr([c0, c1, c2]);
    };
    F.sqr = a => F.mul(a, a);
    F.inv = a => {
      const [a0, a1, a2] = a;
      const c0 = K.sub(K.sqr(a0), mulByBeta(K.mul(a1, a2)));
      const c1 = K.sub(mulByBeta(K.sqr(a2)), K.mul(a0, a1));
      const c2 = K.sub(K.sqr(a1), K.mul(a0, a2));
      const t = K.add(K.mul(a0, c0),
        mulByBeta(K.add(K.mul(a2, c1), K.mul(a1, c2))));
      const ti = K.inv(t);
      return fr([K.mul(c0, ti), K.mul(c1, ti), K.mul(c2, ti)]);
    };
    // Norm to K: product of the three conjugates.
    F.normDown = a => {
      const [a0, a1, a2] = a;
      const c0 = K.sub(K.sqr(a0), mulByBeta(K.mul(a1, a2)));
      const c1 = K.sub(mulByBeta(K.sqr(a2)), K.mul(a0, a1));
      const c2 = K.sub(K.sqr(a1), K.mul(a0, a2));
      return K.add(K.mul(a0, c0), mulByBeta(K.add(K.mul(a2, c1),
        K.mul(a1, c2))));
    };
  }
  F.reduce = a => fr(a.map(K.reduce));
  if(lazy) {
    F.mul = (a, b) => F.reduce(lazy.mul(a, b));
    F.sqr = a => F.reduce(lazy.sqr(a));
  }
  // noble's weierstrass() also multiplies by small integers.
  const mulElem = F.mul;
  F.mul = (a, b) => (typeof b === 'bigint' ? F.mulFp(a, b) : mulElem(a, b));
  F.div = (a, b) => F.mul(a, F.inv(b));
  F.pow = (a, e) => {
    if(e < _0n) {
      return F.pow(F.inv(a), -e);
    }
    let r = ONE;
    let s = a;
    while(e > _0n) {
      if(e & _1n) {
        r = F.mul(r, s);
      }
      e >>= _1n;
      if(e > _0n) {
        s = F.sqr(s);
      }
    }
    return r;
  };
  // Norm to GF(p).
  F.norm = a => K.norm(F.normDown(a));
  F.isSquare = a => pFp.isSquare(F.norm(a));
  // Frobenius powers x -> x^(p^n): t^(p^n) = t * gamma_n with
  // gamma_n = beta^((p^n - 1) / d) in K. Since (p^n - 1) / d =
  // p (p^(n-1) - 1) / d + (p - 1) / d, gamma_n = gamma_(n-1)^p * gamma_1,
  // so each power costs one pass over the coefficients, not n.
  const gammaPows = [K.ONE]; // gamma_n, n = 0, 1, ...
  const gamma = n => {
    for(let j = gammaPows.length; j <= n; j++) {
      gammaPows[j] = j === 1 ?
        K.pow(mulByBeta(K.ONE), (p - _1n) / BigInt(d)) :
        K.mul(K.frob(gammaPows[j - 1]), gammaPows[1]);
    }
    return gammaPows[n];
  };
  const gammaTables = new Map(); // n -> [1, gamma_n, gamma_n^2]
  F.frobPow = (a, n) => {
    n %= degree;
    if(n === 0) {
      return a;
    }
    let g = gammaTables.get(n);
    if(!g) {
      const gn = gamma(n);
      g = [K.ONE, gn, K.mul(gn, gn)].slice(0, d);
      gammaTables.set(n, g);
    }
    return fr(a.map((x, i) => (i === 0 ? K.frobPow(x, n) :
      K.mul(K.frobPow(x, n), g[i]))));
  };
  F.frob = a => F.frobPow(a, 1);
  F.sqrt = a => {
    if(d !== 2) {
      throw new Error(name + '.sqrt: only for quadratic extensions');
    }
    // Complex method: a = (x0 + x1 t)^2 with x0^2 + beta x1^2 = a0 and
    // 2 x0 x1 = a1.
    const [a0, a1] = a;
    let root;
    if(K.is0(a1)) {
      if(K.isSquare(a0)) {
        root = fr([K.sqrt(a0), K.ZERO]);
      } else {
        // a0 / beta is then a square in K
        root = fr([K.ZERO, K.sqrt(K.div(a0, mulByBeta(K.ONE)))]);
      }
    } else {
      const s = K.sqrt(F.normDown(a));
      const half = K.inv(K.add(K.ONE, K.ONE));
      let delta = K.mul(K.add(a0, s), half);
      if(!K.isSquare(delta)) {
        delta = K.mul(K.sub(a0, s), half);
      }
      const x0 = K.sqrt(delta);
      root = fr([x0, K.div(K.mul(a1, half), x0)]);
    }
    if(!F.eql(F.sqr(root), a)) {
      throw new Error(name + '.sqrt: not a square');
    }
    return root;
  };
  F.flat = a => a.flatMap(K.flat);
  F.fromFlat = c => {
    const n = K.degree;
    return fr(Array.from({length: d}, (_, i) =>
      K.fromFlat(c.slice(i * n, (i + 1) * n))));
  };
  // Aliases expected by noble's weierstrass().
  F.addN = F.add;
  F.subN = F.sub;
  F.mulN = F.mul;
  F.sqrN = F.sqr;
  F.cmov = (a, b, c) => (c ? b : a);
  F.invertBatch = list => list.map(x => (F.is0(x) ? x : F.inv(x)));
  // Sign of the highest nonzero GF(p) coefficient (sign_GF_p^m of the
  // pairing-friendly curves draft), standing in for noble's isOdd.
  F.isOdd = a => {
    const c = F.flat(a);
    let i = c.length - 1;
    while(i > 0 && c[i] === _0n) {
      i--;
    }
    return c[i] > (p - _1n) / 2n;
  };
  return Object.freeze(F);
}
