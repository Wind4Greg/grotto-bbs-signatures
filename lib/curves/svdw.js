/* Shallue-van de Woestijne map and hash to curve (RFC 9380, Sections 3,
   6.6.1 and Appendix H.1) for short Weierstrass curves y^2 = x^3 + A x + B
   over a prime field. Generic, not constant time.
*/
import {hash_to_field} from '@noble/curves/abstract/hash-to-curve.js';

/**
 * Builds the SVDW map for a curve over a noble prime field.
 *
 * @param {object} Fp - Prime field from @noble/curves/abstract/modular.js.
 * @param {bigint} A - Curve coefficient A.
 * @param {bigint} B - Curve coefficient B.
 * @returns {object} {Z, map(u) => {x, y}}.
 */
export function svdwMap(Fp, A, B) {
  const p = Fp.ORDER;
  const half = (p - 1n) / 2n;
  const g = x => Fp.add(Fp.add(Fp.mul(Fp.sqr(x), x), Fp.mul(A, x)), B);
  const isSquare = x => {
    const l = Fp.pow(x, half);
    return l === 0n || l === 1n;
  };
  const sgn0 = x => x % 2n;
  // Appendix H.1, find_z_svdw
  const h = Z => Fp.neg(Fp.div(Fp.add(Fp.mul(3n, Fp.sqr(Z)), Fp.mul(4n, A)),
    Fp.mul(4n, g(Z))));
  let Z;
  for(let ctr = 1n; Z === undefined; ctr++) {
    for(const cand of [Fp.create(ctr), Fp.create(-ctr)]) {
      if(Fp.is0(g(cand))) {
        continue;
      }
      const hz = h(cand);
      if(Fp.is0(hz) || !isSquare(hz)) {
        continue;
      }
      if(isSquare(g(cand)) || isSquare(g(Fp.div(Fp.neg(cand), 2n)))) {
        Z = cand;
        break;
      }
    }
  }
  // Section 6.6.1 constants
  const gZ = g(Z);
  const t = Fp.add(Fp.mul(3n, Fp.sqr(Z)), Fp.mul(4n, A)); // 3 Z^2 + 4 A
  const c1 = gZ;
  const c2 = Fp.div(Fp.neg(Z), 2n);
  let c3 = Fp.sqrt(Fp.neg(Fp.mul(gZ, t)));
  if(sgn0(c3) === 1n) {
    c3 = Fp.neg(c3);
  }
  const c4 = Fp.div(Fp.mul(Fp.neg(4n), gZ), t);
  const inv0 = x => (Fp.is0(x) ? Fp.ZERO : Fp.inv(x));
  const map = u => {
    let tv1 = Fp.mul(Fp.sqr(u), c1);
    const tv2 = Fp.add(Fp.ONE, tv1);
    tv1 = Fp.sub(Fp.ONE, tv1);
    const tv3 = inv0(Fp.mul(tv1, tv2));
    const tv4 = Fp.mul(Fp.mul(Fp.mul(u, tv1), tv3), c3);
    const x1 = Fp.sub(c2, tv4);
    const x2 = Fp.add(c2, tv4);
    const x3 = Fp.add(Fp.mul(Fp.sqr(Fp.mul(Fp.sqr(tv2), tv3)), c4), Z);
    let x;
    if(isSquare(g(x1))) {
      x = x1;
    } else if(isSquare(g(x2))) {
      x = x2;
    } else {
      x = x3;
    }
    let y = Fp.sqrt(g(x));
    if(sgn0(u) !== sgn0(y)) {
      y = Fp.neg(y);
    }
    return {x, y};
  };
  return {Z, map};
}

/**
 * Hash to curve with the SVDW map (RFC 9380 Section 3, random oracle
 * variant): hash_to_field with count 2, map both, add, clear the cofactor.
 *
 * Cofactor clearing multiplies by h_eff (RFC 9380 Section 7), which may be
 * smaller than the cofactor h when the group structure allows it.
 *
 * The map can return a 2-torsion point with y = 0 (for instance u = 0 when
 * g(-Z/2) = 0), which noble points cannot represent. Such a point T is
 * handled through h_eff (T + Q) = h_eff T + h_eff Q, where h_eff T = O for
 * even h_eff.
 *
 * @param {Function} Point - A noble Weierstrass point class.
 * @param {object} Fp - Its prime field.
 * @param {bigint} A - Curve coefficient A.
 * @param {bigint} B - Curve coefficient B.
 * @param {object} defaults - The effective cofactor h_eff, and the
 *   hash_to_field options {expand, hash, k}.
 * @returns {object} The map constant Z, map(u) (affine {x, y}),
 *   mapToCurve(u), hashToField(msg, {DST}), encode(u0, u1) and
 *   hashToCurve(msg, {DST}).
 */
export function svdwHasher(Point, Fp, A, B, defaults) {
  const {Z, map} = svdwMap(Fp, A, B);
  const {h_eff, ...h2f} = defaults;
  const clear = P => (h_eff === 1n ? P : P.multiplyUnsafe(h_eff));
  const mapToCurve = u => Point.fromAffine(map(u));
  const hashToField = (msg, opts) => hash_to_field(msg, 2,
    {p: Fp.ORDER, m: 1, ...h2f, ...opts}).map(([u]) => u);
  // clear_cofactor(map_to_curve(u0) + map_to_curve(u1))
  const encode = (u0, u1) => {
    let Q = Point.ZERO;
    for(const pt of [map(u0), map(u1)]) {
      if(!Fp.is0(pt.y)) {
        Q = Q.add(Point.fromAffine(pt));
      } else if(h_eff % 2n !== 0n) {
        throw new Error('svdw: 2-torsion map output with odd h_eff');
      }
    }
    return clear(Q);
  };
  const hashToCurve = (msg, opts) => encode(...hashToField(msg, opts));
  return {Z, map, mapToCurve, hashToField, encode, hashToCurve};
}
