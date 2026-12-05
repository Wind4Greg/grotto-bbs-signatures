/* eslint-disable max-len */
/* BLS48-581 pairing-friendly curve, as specified in
   draft-irtf-cfrg-pairing-friendly-curves-16, Section 4.3 (parameters,
   extension tower, twist), Section 5 (point and scalar serialization) and
   Appendix A.2 (optimal ate pairing).

   Prototype for exploring BBS at the 256-bit security level. It reuses
   @noble/curves for the prime fields and short Weierstrass point arithmetic
   and adds the degree-48 tower and the pairing. Not constant time; see
   curve_test/BLS48-581.md for the optimizations done and not done.

   Hash to G1 is experimental: RFC 9380 defines no BLS48-581 suite. This uses
   the Shallue-van de Woestijne map (RFC 9380 Section 6.6.1, lib/curves/svdw.js)
   with hash_to_field over SHAKE-256 (k = 256, L = 105) by default, and clears
   the cofactor by multiplying by h_eff = 1 - chi. Suite ID used here:
   BLS48581G1_XOF:SHAKE-256_SVDW_RO_. See curve_test/BLS48-581-HashToG1.md.

   The exported object mirrors the parts of @noble/curves' bls12_381 that
   this library's BBS code uses: fields.Fr, fields.Fp48 (the GT field, also
   fields.GT) with finalExponentiate, G1.Point, G2.Point and
   pairing(P, Q, withFinalExponent).
*/
import {extField, lazyPrimeField, primeField} from './extField.js';
import {mul8, sqr8} from './bls48-581-fp8.js';
import {Field} from '@noble/curves/abstract/modular.js';
import {shake256} from '@noble/hashes/sha3.js';
import {svdwHasher} from './svdw.js';
import {weierstrass} from '@noble/curves/abstract/weierstrass.js';

const big = s => BigInt('0x' + s);

// Section 4.3 parameters. chi = -1 + 2^7 - 2^10 - 2^30 - 2^32.
export const CHI = -1n + 2n ** 7n - 2n ** 10n - 2n ** 30n - 2n ** 32n;
// Signed binary digits c_0..c_N of chi used by the Miller loop (A.2).
const CHI_DIGITS = (() => {
  const c = Array(33).fill(0);
  c[0] = -1;
  c[7] = 1;
  c[10] = -1;
  c[30] = -1;
  c[32] = -1;
  return c;
})();
const P = big('1280f73ff3476f313824e31d47012a0056e84f8d122131bb3be6c0f1f3975444' +
  'a48ae43af6e082acd9cd30394f4736daf68367a5513170ee0a578fdf721a4a48' +
  'ac3edc154e6565912b');
const R = big('2386f8a925e2885e233a9ccc1615c0d6c635387a3f0b3cbe003fad6bc972c2e6' +
  'e741969d34c4c92016a85c7cd0562303c4ccbe599467c24da118a5fe6fcd671c' +
  '01');
const H1 = big('85555841aaaec4ac');
const H2 = big('170e915cb0a6b7406b8d94042317f811d6bc3fc6e211ada42e58ccfcb3ac076a' +
  '7e4499d700a0c23dc4b0c078f92def8c87b7fe63e1eea270db353a4ef4d38b59' +
  '98ad8f0d042ea24c8f02be1c0c83992fe5d7725227bb27123a949e0876c0a8ce' +
  '0a67326db0e955dcb791b867f31d6bfa62fbdd5f44a00504df04e186fae033f1' +
  'eb43c1b1a08b6e086eff03c8fee9ebdd1e191a8a4b0466c90b389987de5637d5' +
  'dd13dab33196bd2e5afa6cd19cf0fc3fc7db7ece1f3fac742626b1b02fcee040' +
  '43b2ea96492f6afa51739597c54bb78aa6b0b99319fef9d09f768831018ee656' +
  '4c68d054c62f2e0b4549426fec24ab26957a669dba2a2b6945ce40c9aec6afde' +
  'da16c79e15546cd7771fa544d5364236690ea06832679562a68731420ae52d0d' +
  '35a90b8d10b688e31b6aee45f45b7a5083c71732105852decc888f64839a4de3' +
  '3b99521f0984a418d20fc7b0609530e454f0696fa2a8075ac01cc8ae3869e8d0' +
  'fe1f3788ffac4c01aa2720e431da333c83d9663bfb1fb7a1a7b90528482c6be7' +
  '892299030bb51a51dc7e91e9156874416bf4c26f1ea7ec578058563960ef92bb' +
  'bb8632d3a1b695f954af10e9a78e40acffc13b06540aae9da5287fc4429485d4' +
  '4e6289d8c0d6a3eb2ece35012452751839fb48bc14b515478e2ff412d930ac20' +
  '307561f3a5c998e6bcbfebd97effc6433033a2361bfcdc4fc74ad379a16c6dea' +
  '49c209b1');
const G1x = big('02af59b7ac340f2baf2b73df1e93f860de3f257e0e86868cf61abdbaedffb9f7' +
  '544550546a9df6f9645847665d859236ebdbc57db368b11786cb74da5d3a1e6d' +
  '8c3bce8732315af640');
const G1y = big('0cefda44f6531f91f86b3a2d1fb398a488a553c9efeb8a52e991279dd41b720e' +
  'f7bb7beffb98aee53e80f678584c3ef22f487f77c2876d1b2e35f37aef7b926b' +
  '576dbb5de3e2587a70');
const G2x = [
  '05d615d9a7871e4a38237fa45a2775debabbefc70344dbccb7de64db3a2ef156c46ff79baad1a8c42281a63ca0612f400503004d80491f510317b79766322154dec34fd0b4ace8bfab',
  '07c4973ece2258512069b0e86abc07e8b22bb6d980e1623e9526f6da12307f4e1c3943a00abfedf16214a76affa62504f0c3c7630d979630ffd75556a01afa143f1669b36676b47c57',
  '01fccc70198f1334e1b2ea1853ad83bc73a8a6ca9ae237ca7a6d6957ccbab5ab6860161c1dbd19242ffae766f0d2a6d55f028cbdfbb879d5fea8ef4cded6b3f0b46488156ca55a3e6a',
  '0be2218c25ceb6185c78d8012954d4bfe8f5985ac62f3e5821b7b92a393f8be0cc218a95f63e1c776e6ec143b1b279b9468c31c5257c200ca52310b8cb4e80bc3f09a7033cbb7feafe',
  '038b91c600b35913a3c598e4caa9dd63007c675d0b1642b5675ff0e7c5805386699981f9e48199d5ac10b2ef492ae589274fad55fc1889aa80c65b5f746c9d4cbb739c3a1c53f8cce5',
  '0c96c7797eb0738603f1311e4ecda088f7b8f35dcef0977a3d1a58677bb037418181df63835d28997eb57b40b9c0b15dd7595a9f177612f097fc7960910fce3370f2004d914a3c093a',
  '0b9b7951c6061ee3f0197a498908aee660dea41b39d13852b6db908ba2c0b7a449cef11f293b13ced0fd0caa5efcf3432aad1cbe4324c22d63334b5b0e205c3354e41607e60750e057',
  '0827d5c22fb2bdec5282624c4f4aaa2b1e5d7a9defaf47b5211cf741719728a7f9f8cfca93f29cff364a7190b7e2b0d4585479bd6aebf9fc44e56af2fc9e97c3f84e19da00fbc6ae34',
].map(big);
const G2y = [
  '00eb53356c375b5dfa497216452f3024b918b4238059a577e6f3b39ebfc435faab0906235afa27748d90f7336d8ae5163c1599abf77eea6d659045012ab12c0ff323edd3fe4d2d7971',
  '0284dc75979e0ff144da6531815fcadc2b75a422ba325e6fba01d72964732fcbf3afb096b243b1f192c5c3d1892ab24e1dd212fa097d760e2e588b423525ffc7b111471db936cd5665',
  '0b36a201dd008523e421efb70367669ef2c2fc5030216d5b119d3a480d370514475f7d5c99d0e90411515536ca3295e5e2f0c1d35d51a652269cbc7c46fc3b8fde68332a526a2a8474',
  '0aec25a4621edc0688223fbbd478762b1c2cded3360dcee23dd8b0e710e122d2742c89b224333fa40dced2817742770ba10d67bda503ee5e578fb3d8b8a1e5337316213da92841589d',
  '0d209d5a223a9c46916503fa5a88325a2554dc541b43dd93b5a959805f1129857ed85c77fa238cdce8a1e2ca4e512b64f59f430135945d137b08857fdddfcf7a43f47831f982e50137',
  '07d0d03745736b7a513d339d5ad537b90421ad66eb16722b589d82e2055ab7504fa83420e8c270841f6824f47c180d139e3aafc198caa72b679da59ed8226cf3a594eedc58cf90bee4',
  '0896767811be65ea25c2d05dfdd17af8a006f364fc0841b064155f14e4c819a6df98f425ae3a2864f22c1fab8c74b2618b5bb40fa639f53dccc9e884017d9aa62b3d41faeafeb23986',
  '035e2524ff89029d393a5c07e84f981b5e068f1406be8e50c87549b6ef8eca9a9533a3f8e69c31e97e1ad0333ec719205417300d8c4ab33f748e5ac66e84069c55d667ffcb732718b6',
].map(big);

// Fields and tower (Section 4.3):
//   GF(p^2)  = GF(p)[u]   / (u^2 + 1)
//   GF(p^4)  = GF(p^2)[v] / (v^2 + u + 1)
//   GF(p^8)  = GF(p^4)[w] / (w^2 + v)
//   GF(p^24) = GF(p^8)[z] / (z^3 + w)
//   GF(p^48) = GF(p^24)[s] / (s^2 + z)
const FpN = Field(P);
export const Fr = Field(R);
// Each level is built twice: over lazyPrimeField (no reductions) and over
// GF(p), whose mul and sqr run in the lazy twin and reduce once.
// The lazy GF(p^8) mul and sqr are replaced by the generated straight-line
// versions (bls48-581-fp8.js, same formulas), which every level above
// uses through the lazy twin.
function tower(Fp, lazyTwin = {}, fast8 = F => F) {
  const Fp2 = extField(Fp, 2, a => Fp.neg(a), 'Fp2', lazyTwin.Fp2);
  const Fp4 = extField(Fp2, 2, a => Fp2.neg(Fp2.add(Fp2.mulByGen(a), a)),
    'Fp4', lazyTwin.Fp4);
  const Fp8 = fast8(extField(Fp4, 2, a => Fp4.neg(Fp4.mulByGen(a)), 'Fp8',
    lazyTwin.Fp8));
  const Fp24 = extField(Fp8, 3, a => Fp8.neg(Fp8.mulByGen(a)), 'Fp24',
    lazyTwin.Fp24);
  const Fp48 = extField(Fp24, 2, a => Fp24.neg(Fp24.mulByGen(a)), 'Fp48',
    lazyTwin.Fp48);
  return {Fp2, Fp4, Fp8, Fp24, Fp48};
}
const Fp = primeField(FpN);
const lazy = tower(lazyPrimeField(P), {}, F => Object.freeze({...F,
  mul: (a, b) => (typeof b === 'bigint' ? F.mulFp(a, b) : mul8(a, b)),
  sqr: sqr8}));
const {Fp2, Fp4, Fp8, Fp24, Fp48: Fp48Base} = tower(Fp, lazy);

// w as an element of GF(p^8).
const W8 = Fp8.fromFlat([0n, 0n, 0n, 0n, 1n, 0n, 0n, 0n]);
// Twist coefficient b' = -1 / w.
const B2 = Fp8.neg(Fp8.inv(W8));

// Final exponentiation f^((p^48 - 1) / r).
//   Easy part: (p^24 - 1)(p^8 + 1), using conj = Frobenius^24.
//   Hard part d = (p^16 - p^8 + 1) / r, via [HHT20]:
//     3d = (chi-1)^2 (chi+p) (chi^2+p^2) (chi^4+p^4) (chi^8+p^8-1) + 3,
//   which gives f^(3 * easy * d); raising to 3^-1 mod r gives the
//   pairing of Appendix A (Appendix B.1: alpha = 3).
const ABS_CHI = -CHI;
const INV3 = Fr.inv(3n);

// Granger-Scott squaring in the cyclotomic subgroup G_{Phi_6}(p^8), which
// holds every value after the easy part (Phi_6(p^8) = p^16 - p^8 + 1).
// With z' = -z the tower reads GF(p^24) = GF(p^8)[z'] / (z'^3 - w) and
// GF(p^48) = GF(p^24)[s] / (s^2 - z'), the shape of the usual formulas
// with nonresidue w; a GF(p^24) value a0 + a1 z + a2 z^2 has z'-coordinates
// (a0, -a1, a2). Costs 9 GF(p^8) squarings instead of 12 multiplications,
// all computed in the lazy twin with one reduction at the end.
const L8 = lazy.Fp8;
function sqr4(a, b) { // (a + b t)^2 in GF(p^8)[t] / (t^2 - w)
  const a2 = L8.sqr(a);
  const b2 = L8.sqr(b);
  return [L8.add(L8.mulByGen(b2), a2),
    L8.sub(L8.sub(L8.sqr(L8.add(a, b)), a2), b2)];
}
function cyclotomicSqr([[g0, g1n, g2], [h0, h1n, h2]]) {
  const g1 = L8.neg(g1n);
  const h1 = L8.neg(h1n);
  const [t3, t4] = sqr4(g0, h1);
  const [t5, t6] = sqr4(h0, g2);
  const [t7, t8] = sqr4(g1, h2);
  const t9 = L8.mulByGen(t8);
  const tri = (t, c, sub) => { // 3 t - 2 c or 3 t + 2 c
    const d = sub ? L8.sub(t, c) : L8.add(t, c);
    return Fp8.reduce(L8.add(L8.add(d, d), t));
  };
  return [[tri(t3, g0, true), Fp8.neg(tri(t5, g1, true)), tri(t7, g2, true)],
    [tri(t9, h0, false), Fp8.neg(tri(t4, h1, false)), tri(t6, h2, false)]];
}
// a^e for a in the cyclotomic subgroup (so a^-1 = conj(a)), e >= 0.
function cyclotomicPow(a, e) {
  let r = Fp48Base.ONE;
  for(let i = e.toString(2).length - 1; i >= 0; i--) {
    r = cyclotomicSqr(r);
    if((e >> BigInt(i)) & 1n) {
      r = Fp48Base.mul(r, a);
    }
  }
  return r;
}

// Karabina's compressed squaring [Kar13], with the formulas of [AKLGL11]
// (Section 5.2) for GF(q^6) = GF(q)[s] / (s^6 - c), here q = p^8, c = w,
// s^2 = z' and s^6 = w. Karabina's coordinates (g0, ..., g5) of an element
// [[g0, g1, g2], [h0, h1, h2]] are (g0, -h1, h0, g2, -g1, h2), and the
// compressed form keeps (g2, g3, g4, g5) = (h0, g2, -g1, h2). One squaring
// takes 4 GF(p^8) squarings and 2 multiplications, against 9 squarings for
// cyclotomicSqr, but undoing the compression needs an inversion.
//   [Kar13] K. Karabina, "Squaring in cyclotomic subgroups", Math. Comp.
//     82 (2013). [AKLGL11] D. Aranha, K. Karabina, P. Longa, C. Gebotys,
//     J. Lopez, "Faster explicit formulas for computing pairings over
//     ordinary curves", EUROCRYPT 2011.
function compress([[, g1, g2], [h0, , h2]]) {
  return [h0, g2, Fp8.neg(g1), h2];
}
function compressedSqr([k2, k3, k4, k5]) {
  // h2 = 2 (g2 + 3 c g4 g5), h3 = 3 (g4^2 + c g5^2) - 2 g3,
  // h4 = 3 (g2^2 + c g3^2) - 2 g4, h5 = 2 (g5 + 3 g2 g3)
  const t45 = L8.mulByGen(L8.mul(k4, k5));
  const t23 = L8.mul(k2, k3);
  const s3 = L8.add(L8.sqr(k4), L8.mulByGen(L8.sqr(k5)));
  const s4 = L8.add(L8.sqr(k2), L8.mulByGen(L8.sqr(k3)));
  const three = x => L8.add(L8.add(x, x), x);
  const twice = x => L8.add(x, x);
  return [Fp8.reduce(twice(L8.add(k2, three(t45)))),
    Fp8.reduce(L8.sub(three(s3), twice(k3))),
    Fp8.reduce(L8.sub(three(s4), twice(k4))),
    Fp8.reduce(twice(L8.add(k5, three(t23))))];
}
// Decompresses a list together, with one inversion (Montgomery's trick):
// g1 = (c g5^2 + 3 g4^2 - 2 g3) / (4 g2), g0 = c (2 g1^2 + g2 g5 - 3 g3 g4)
// + 1. Returns null if some g2 = 0 (then the caller does not compress).
function decompressBatch(list) {
  const dens = list.map(([k2]) => Fp8.add(Fp8.add(k2, k2), Fp8.add(k2, k2)));
  if(dens.some(x => Fp8.is0(x))) {
    return null;
  }
  const prefix = [dens[0]];
  for(let i = 1; i < dens.length; i++) {
    prefix[i] = Fp8.mul(prefix[i - 1], dens[i]);
  }
  let inv = Fp8.inv(prefix[dens.length - 1]);
  const invs = [];
  for(let i = dens.length - 1; i > 0; i--) {
    invs[i] = Fp8.mul(inv, prefix[i - 1]);
    inv = Fp8.mul(inv, dens[i]);
  }
  invs[0] = inv;
  return list.map(([k2, k3, k4, k5], i) => {
    const three = x => Fp8.add(Fp8.add(x, x), x);
    const num = Fp8.sub(Fp8.add(Fp8.mulByGen(Fp8.sqr(k5)),
      three(Fp8.sqr(k4))), Fp8.add(k3, k3));
    const g1 = Fp8.mul(num, invs[i]);
    const g1sq = Fp8.sqr(g1);
    const g0 = Fp8.add(Fp8.mulByGen(Fp8.sub(Fp8.add(Fp8.add(g1sq, g1sq),
      Fp8.mul(k2, k5)), three(Fp8.mul(k3, k4)))), Fp8.ONE);
    return [[g0, Fp8.neg(k4), k3], [k2, Fp8.neg(g1), k5]];
  });
}
// |chi| = 2^32 + 2^30 + 2^10 - 2^7 + 1 (signed digits, five nonzero).
const CHI_POWERS = [7, 10, 30, 32];
if(2n ** 32n + 2n ** 30n + 2n ** 10n - 2n ** 7n + 1n !== ABS_CHI) {
  throw new Error('bls48-581: CHI_POWERS does not match chi');
}
function expChi(a) { // a^chi in the cyclotomic subgroup (inverse = conj)
  const F = Fp48Base;
  let c = compress(a);
  const snaps = [];
  for(let i = 0, j = 0; j < CHI_POWERS.length; j++) {
    for(; i < CHI_POWERS[j]; i++) {
      c = compressedSqr(c);
    }
    snaps.push(c);
  }
  const d = decompressBatch(snaps);
  if(!d) { // some a^(2^i) has g2 = 0, e.g. a = 1
    return F.conj(cyclotomicPow(a, ABS_CHI));
  }
  const [a7, a10, a30, a32] = d;
  const r = F.mul(F.mul(a32, a30), F.mul(F.mul(a10, F.conj(a7)), a));
  return F.conj(r);
}
function expChiN(a, n) {
  for(let i = 0; i < n; i++) {
    a = expChi(a);
  }
  return a;
}
function finalExponentiate3(f) {
  const F = Fp48Base;
  let g = F.mul(F.conj(f), F.inv(f)); // f^(p^24 - 1)
  g = F.mul(F.frobPow(g, 8), g); // ^(p^8 + 1)
  let a = F.mul(expChi(g), F.conj(g)); // g^(chi - 1)
  a = F.mul(expChi(a), F.conj(a)); // g^((chi - 1)^2)
  const b = F.mul(expChi(a), F.frob(a)); // ^(chi + p)
  const c = F.mul(expChiN(b, 2), F.frobPow(b, 2)); // ^(chi^2 + p^2)
  const e = F.mul(expChiN(c, 4), F.frobPow(c, 4)); // ^(chi^4 + p^4)
  const h = F.mul(F.mul(expChiN(e, 8), F.frobPow(e, 8)), F.conj(e)); // ^(chi^8 + p^8 - 1)
  return F.mul(h, F.mul(F.sqr(g), g)); // * g^3
}
function finalExponentiate(f) {
  return cyclotomicPow(finalExponentiate3(f), INV3);
}
const Fp48 = Object.freeze({...Fp48Base, finalExponentiate,
  finalExponentiate3, cyclotomicSqr, cyclotomicPow, expChi});

// Point serialization (Section 5.3 / 5.4); n = 73 bytes per GF(p) element.
const N = 73;
const HALF = (P - 1n) / 2n;
function signOf(F, y) { // sign_GF_p^m
  const c = F.flat(y);
  let i = c.length - 1;
  while(i > 0 && c[i] === 0n) {
    i--;
  }
  return c[i] > HALF ? 1 : 0;
}
function fe2os(F, x) { // coefficients in decreasing index order
  const c = F.flat(x).reverse();
  const out = new Uint8Array(c.length * N);
  c.forEach((v, i) => {
    out.set(hexToBytes(v.toString(16).padStart(2 * N, '0')), i * N);
  });
  return out;
}
function os2fe(F, bytes) {
  const m = F.degree;
  const c = [];
  for(let i = 0; i < m; i++) {
    const block = bytes.subarray((m - 1 - i) * N, (m - i) * N);
    const v = BigInt('0x' + bytesToHex(block));
    if(v >= P) {
      throw new Error('invalid encoding: coefficient >= p');
    }
    c.push(v);
  }
  return F.fromFlat(c);
}
function hexToBytes(h) {
  return Uint8Array.from(h.match(/../g).map(b => parseInt(b, 16)));
}
function bytesToHex(b) {
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}
function coder(F, b) {
  const m = F.degree;
  const toBytes = (_c, point, compressed = true) => {
    const len = compressed ? m * N : 2 * m * N;
    if(point.is0()) {
      const out = new Uint8Array(len);
      out[0] = (compressed ? 0x80 : 0) | 0x40;
      return out;
    }
    const {x, y} = point.toAffine();
    let out;
    if(compressed) {
      out = fe2os(F, x);
      out[0] |= 0x80 | (signOf(F, y) ? 0x20 : 0);
    } else {
      out = new Uint8Array(len);
      out.set(fe2os(F, x));
      out.set(fe2os(F, y), m * N);
    }
    return out;
  };
  const fromBytes = input => {
    if(!input.length) {
      throw new Error('invalid encoding: empty');
    }
    const bytes = Uint8Array.from(input);
    const mask = bytes[0] & 0xe0;
    if(mask === 0x20 || mask === 0x60 || mask === 0xe0) {
      throw new Error('invalid encoding: flags');
    }
    const C = mask >> 7;
    const I = (mask >> 6) & 1;
    const S = (mask >> 5) & 1;
    if(bytes.length !== (C ? m * N : 2 * m * N)) {
      throw new Error('invalid encoding: length ' + bytes.length);
    }
    bytes[0] &= 0x1f;
    if(I) {
      if(bytes.some(v => v !== 0)) {
        throw new Error('invalid encoding: infinity');
      }
      return {x: F.ZERO, y: F.ZERO};
    }
    if(!C) {
      return {x: os2fe(F, bytes.subarray(0, m * N)),
        y: os2fe(F, bytes.subarray(m * N))};
    }
    const x = os2fe(F, bytes);
    const y2 = F.add(F.mul(F.sqr(x), x), b);
    let y = F.sqrt(y2); // throws if not a square: x is not on the curve
    if(signOf(F, y) !== S) {
      y = F.neg(y);
    }
    return {x, y};
  };
  return {toBytes, fromBytes};
}

/* Subgroup membership tests with endomorphisms, replacing [r]P = O.

   G1: phi(x, y) = (beta x, y), beta a primitive cube root of unity, has
   phi^2 + phi + 1 = 0. If phi(P) = [lambda]P with lambda = -chi^8, then
   [lambda^2 + lambda + 1]P = O, and lambda^2 + lambda + 1 = chi^16 - chi^8 +
   1 = r, so P has order r (or is O). Conversely phi acts on G1 as
   multiplication by a root of x^2 + x + 1 mod r; beta below is the cube
   root for which that root is -chi^8 (checked in the tests). No condition
   on the curve is needed.

   G2: psi = untwist-Frobenius-twist satisfies psi^2 - t psi + p = 0 with
   t = chi + 1. If psi(Q) = [chi]Q then [chi^2 - t chi + p]Q = [p - chi]Q =
   [h1 r]Q = O. Q lies in E'(GF(p^8)) of order h2 r; as gcd(h1, h2) = 1 and
   r divides neither h1 nor h2, Q has order r (or is O). Conversely psi acts
   on G2 as [p] = [chi] mod r. The tests check gcd(h1, h2) = 1, r not
   dividing h1 or h2, and the Frobenius relation on a point outside G2.

   Both tests are proven for the BLS48 family in [EHGP22]: Proposition 8
   (G1, no exceptional cases) and Proposition 9 (G2, when r is prime). Their
   criterion gcd(chi(lambda), c) = 1 (Propositions 1 and 2), with
   chi(u) = q - u = h1 r for G2, is the condition checked above. [Sco21]
   (Sections 4 and 6) gives the same G2 argument via gcd(h1, h2) = 1 and
   notes that it applies to BLS-48.

   [Sco21] M. Scott, "A note on group membership tests for G1, G2 and GT on
     BLS pairing-friendly curves", IACR ePrint 2021/1130.
   [EHGP22] Y. El Housni, A. Guillevic, T. Piellard, "Co-factor clearing and
     subgroup membership testing on pairing-friendly curves", AFRICACRYPT
     2022, IACR ePrint 2022/352. */
// (x, y) -> (BETA x, y) has eigenvalue -chi^8 on G1.
const BETA = FpN.sqr(FpN.pow(2n, (P - 1n) / 3n));
const CHI8 = ABS_CHI ** 8n; // chi^8 = |chi|^8
// Subgroup checks remember the point objects that passed. noble runs the
// check on every toBytes (assertValidity), and a BLS48-581 G1 check costs
// about 2.2 ms, so re-encoding the same point (generators, proof points in a
// Fiat-Shamir transcript) would repeat it. Points are frozen, so a point
// that passed stays valid; failures are never remembered.
function rememberPasses(check) {
  const passed = new WeakSet();
  return (Point, Pt) => {
    if(passed.has(Pt)) {
      return true;
    }
    const ok = check(Point, Pt);
    if(ok) {
      passed.add(Pt);
    }
    return ok;
  };
}
const g1TorsionFree = rememberPasses((Point, Pt) => {
  if(Pt.is0()) {
    return true;
  }
  const {x, y} = Pt.toAffine();
  // [-chi^8] P = -[|chi|^8] P
  return Point.fromAffine({x: FpN.mul(x, BETA), y})
    .equals(Pt.multiplyUnsafe(CHI8).negate());
});
// psi(x', y') = (x'^p xi^(2(p-1)), y'^p xi^(3(p-1))), with xi^6 = -w:
// xi^(2(p-1)) = (-w)^((p-1)/3), xi^(3(p-1)) = (-w)^((p-1)/2).
let PSI;
function psi(Point, Qt) {
  if(!PSI) {
    const mw = Fp8.neg(W8);
    PSI = [Fp8.pow(mw, (P - 1n) / 3n), Fp8.pow(mw, (P - 1n) / 2n)];
  }
  if(Qt.is0()) {
    return Qt;
  }
  const {x, y} = Qt.toAffine();
  return Point.fromAffine({x: Fp8.mul(Fp8.frob(x), PSI[0]),
    y: Fp8.mul(Fp8.frob(y), PSI[1])});
}
const g2TorsionFree = rememberPasses((Point, Qt) =>
  // [chi] Q = -[|chi|] Q
  Qt.is0() || psi(Point, Qt).equals(Qt.multiplyUnsafe(ABS_CHI).negate()));

const g1coder = coder(Fp, 1n);
const G1Point = weierstrass({p: P, n: R, h: H1, a: 0n, b: 1n, Gx: G1x, Gy: G1y},
  {Fn: Fr, allowInfinityPoint: true, isTorsionFree: g1TorsionFree,
    ...g1coder});
// Experimental hash to G1 (see header).
export const H2C_SUITE_G1 = 'BLS48581G1_XOF:SHAKE-256_SVDW_RO_';
// h_eff = 1 - chi clears the cofactor h = (chi - 1)^2 / 3: E(GF(p)) has
// h-part Z/((chi - 1)/3) x Z/(chi - 1) [EHGP22, Theorem 2, k = 0 mod 6].
// This follows RFC 9380's h_eff = 1 - z for BLS12-381 G1.
export const H_EFF_G1 = 1n - CHI;
const G1Hasher = svdwHasher(G1Point, FpN, 0n, 1n, {h_eff: H_EFF_G1,
  expand: 'xof', hash: shake256, k: 256});

const g2coder = coder(Fp8, B2);
const G2Point = weierstrass({p: Fp8.ORDER, n: R, h: H2, a: Fp8.ZERO, b: B2,
  Gx: Fp8.fromFlat(G2x), Gy: Fp8.fromFlat(G2y)},
{Fp: Fp8, Fn: Fr, allowInfinityPoint: true, isTorsionFree: g2TorsionFree,
  ...g2coder});

// Optimal ate pairing (Appendix A.2), with the line function evaluated on
// the twist: for psi(x', y') = (x' xi^2, y' xi^3), xi = u s, the untwisted
// line l * (x_P - x_T) + y_T - y_P with l = l' xi equals
//   -y_P + (l' x_P) xi + (y'_T - l' x'_T) xi^3,
// and xi = u s, xi^2 = z, xi^3 = u z s in the tower above. So the line is
// a0 + (B + C z) s with a0 = -y_P in GF(p) and B, C in GF(p^8).
//
// Optimizations: the multiplication by a line uses this sparsity (10
// GF(p^8) multiplications instead of 18), computed in the lazy twin with
// one reduction; a product of pairings shares the squarings of f.
const L24 = lazy.Fp24;
const L48 = lazy.Fp48;
// (x0 + x1 z + x2 z^2) (B + C z), with z^3 = beta = -w; 5 multiplications.
function mulSparse24([x0, x1, x2], B, C) {
  const v0 = L8.mul(x0, B);
  const v1 = L8.mul(x1, C);
  return [L8.add(v0, L24.mulByBeta(L8.mul(x2, C))),
    L8.sub(L8.sub(L8.mul(L8.add(x0, x1), L8.add(B, C)), v0), v1),
    L8.add(v1, L8.mul(x2, B))];
}
// f * (a0 + (B + C z) s), a0 in GF(p), s^2 = -z.
function mulByLine([f0, f1], [a0, B, C]) {
  return Fp48Base.reduce([
    L24.add(L24.mulFp(f0, a0), L48.mulByBeta(mulSparse24(f1, B, C))),
    L24.add(L24.mulFp(f1, a0), mulSparse24(f0, B, C))]);
}
// One Miller step on the twist: the line through T and Rq (tangent if
// equal), and T + Rq. The line depends on P only through x_P and y_P, so a
// step returns its P-independent part: [lU, cU] with lU = l' u and
// cU = (y'_T - l' x'_T) u, giving the line [-y_P, lU x_P, cU] at P. A
// vertical line (only for T = -Rq, never for points of G2) is returned as
// {vx: x'_T}, and then T + Rq = O (null).
// u * a for a in GF(p^8): u (c0 + c1 u) = -c1 + c0 u in each GF(p^2) part.
const mulU8 = a => a.map(a4 => a4.map(([c0, c1]) => [Fp.neg(c1), c0]));
function lineStep(T, Rq) {
  const [xT, yT] = T;
  const [xR, yR] = Rq;
  let l;
  if(Fp8.eql(xT, xR) && Fp8.eql(yT, yR)) {
    l = Fp8.div(Fp8.mulFp(Fp8.sqr(xT), 3n), Fp8.add(yT, yT));
  } else if(Fp8.eql(xT, xR)) {
    return [{vx: xT}, null];
  } else {
    l = Fp8.div(Fp8.sub(yR, yT), Fp8.sub(xR, xT));
  }
  const lxT = Fp8.mul(l, xT);
  const x3 = Fp8.sub(Fp8.sub(Fp8.sqr(l), xT), xR);
  const y3 = Fp8.sub(Fp8.sub(lxT, Fp8.mul(l, x3)), yT);
  return [[mulU8(l), mulU8(Fp8.sub(yT, lxT))], [x3, y3]];
}
// The line of a step at P = (xP, yP), with negYP = -yP: sparse
// [a0, B, C], or a full GF(p^48) element for a vertical line
// x_P - x'_T z.
function evalLine(coef, xP, negYP) {
  if(coef.vx) {
    return Fp48.create([[Fp8.embed(Fp4.embed(Fp2.embed(xP))),
      Fp8.neg(coef.vx), Fp8.ZERO], Fp24.ZERO]);
  }
  return [negYP, Fp8.mulFp(coef[0], xP), coef[1]];
}
function mulLine(f, line) {
  return line.length === 3 ? mulByLine(f, line) : Fp48.mul(f, line);
}
// The P-independent line coefficients of the Miller loop for Q, in loop
// order: for each bit, the doubling step, then the addition step if the
// signed digit is nonzero.
function computeLines(Qt) {
  const {x: xQ, y: yQ} = Qt.toAffine();
  const Q = [xQ, yQ];
  const negQ = [xQ, Fp8.neg(yQ)];
  let T = CHI_DIGITS[32] === -1 ? negQ : Q;
  const lines = [];
  for(let i = 31; i >= 0; i--) {
    let c;
    [c, T] = lineStep(T, T);
    lines.push(c);
    if(CHI_DIGITS[i] !== 0) {
      [c, T] = lineStep(T, CHI_DIGITS[i] === 1 ? Q : negQ);
      lines.push(c);
    }
  }
  return lines;
}
// Precomputed lines, for G2 points that are paired repeatedly (the base
// point, and any point passed to prepareG2). Keyed by point object.
const preparedLines = new WeakMap();
function linesOf(Qt) {
  let lines = preparedLines.get(Qt);
  if(!lines && Qt === G2Point.BASE) {
    lines = computeLines(Qt);
    preparedLines.set(Qt, lines);
  }
  return lines || computeLines(Qt);
}

/**
 * Precomputes the Miller loop lines of a G2 point that will be paired
 * repeatedly (for example a public key), so later pairings with this same
 * point object skip all G2 arithmetic. The base point is prepared
 * automatically.
 *
 * @param {object} Qt - G2 point (on the twist), not the identity.
 * @returns {object} The same point, now prepared.
 */
export function prepareG2(Qt) {
  if(!preparedLines.has(Qt)) {
    preparedLines.set(Qt, computeLines(Qt));
  }
  return Qt;
}

/**
 * Product of Miller loops f_{chi,Q_i}(P_i), before the final
 * exponentiation, sharing the squarings of f. Lines of prepared G2 points
 * (see prepareG2) are not recomputed.
 *
 * @param {Array} pairs - [{g1, g2}] pairs of G1 and G2 points.
 * @returns {Array} Element of GF(p^48).
 */
export function millerLoopBatch(pairs) {
  const st = pairs.filter(({g1, g2}) => !g1.is0() && !g2.is0()).map(
    ({g1, g2}) => {
      const {x: xP, y: yP} = g1.toAffine();
      return {xP, negYP: Fp.neg(yP), lines: linesOf(g2)};
    });
  let f = Fp48.ONE;
  let k = 0;
  for(let i = 31; i >= 0; i--) {
    f = Fp48.sqr(f);
    const steps = CHI_DIGITS[i] !== 0 ? 2 : 1;
    for(const s of st) {
      for(let j = 0; j < steps; j++) {
        f = mulLine(f, evalLine(s.lines[k + j], s.xP, s.negYP));
      }
    }
    k += steps;
  }
  return f;
}

/**
 * Miller loop f_{chi,Q}(P), before the final exponentiation.
 *
 * @param {object} Pt - G1 point.
 * @param {object} Qt - G2 point (on the twist).
 * @returns {Array} Element of GF(p^48).
 */
export function millerLoop(Pt, Qt) {
  return millerLoopBatch([{g1: Pt, g2: Qt}]);
}

/**
 * Optimal ate pairing e(P, Q).
 *
 * @param {object} Pt - G1 point.
 * @param {object} Qt - G2 point.
 * @param {boolean} [withFinalExponent] - Apply the final exponentiation.
 * @returns {Array} Element of GF(p^48).
 */
export function pairing(Pt, Qt, withFinalExponent = true) {
  const f = millerLoop(Pt, Qt);
  return withFinalExponent ? finalExponentiate(f) : f;
}

/**
 * Product of pairings, sharing the Miller loop squarings and one final
 * exponentiation.
 *
 * @param {Array} pairs - [{g1, g2}] pairs.
 * @param {boolean} [withFinalExponent] - Apply the final exponentiation.
 * @returns {Array} Element of GF(p^48).
 */
export function pairingBatch(pairs, withFinalExponent = true) {
  const f = millerLoopBatch(pairs);
  return withFinalExponent ? finalExponentiate(f) : f;
}

export const bls48_581 = Object.freeze({
  CHI,
  fields: Object.freeze({Fp, Fp2, Fp4, Fp8, Fp24, Fp48, GT: Fp48, Fr}),
  G1: Object.freeze({Point: G1Point, COFACTOR: H1, H_EFF: H_EFF_G1,
    hashToCurve: G1Hasher.hashToCurve, hashToField: G1Hasher.hashToField,
    map: G1Hasher.map, mapToCurve: G1Hasher.mapToCurve,
    encode: G1Hasher.encode, SVDW_Z: G1Hasher.Z}),
  G2: Object.freeze({Point: G2Point, COFACTOR: H2,
    psi: Qt => psi(G2Point, Qt)}),
  millerLoop,
  millerLoopBatch,
  prepareG2,
  pairing,
  pairingBatch,
  lengths: Object.freeze({fp: N, scalar: 65, g1: N, g2: 8 * N,
    g1Uncompressed: 2 * N, g2Uncompressed: 16 * N}),
});
