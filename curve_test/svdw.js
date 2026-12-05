/* global describe, it, TextEncoder */
/* eslint-disable max-len */
/* Tests the generic Shallue-van de Woestijne map and hash to curve
   (lib/curves/svdw.js, RFC 9380 Sections 3, 6.6.1, Appendix H.1).
   RFC 9380 has no SVDW vectors, so this uses the gnark-crypto BN254 vectors
   for QUUX-V01-CS02-with-BN254G1_XMD:SHA-256_SVDW_RO_ and checks every
   stage (u0, u1, Q0, Q1, P). Then checks the BLS48-581 G1 hash. */
import {bls48_581, H2C_SUITE_G1} from '../lib/curves/bls48-581.js';
import {assert} from 'chai';
import {bn254} from '@noble/curves/bn254.js';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {readFileSync} from 'fs';
import {sha256} from '@noble/hashes/sha2.js';
import {svdwHasher} from '../lib/curves/svdw.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(__dirname + '/fixture_data/bn254-svdw-gnark.json'));
const te = new TextEncoder();

describe('SVDW hash to curve, BN254 vectors (gnark-crypto)', function() {
  const Point = bn254.G1.Point;
  const h = svdwHasher(Point, bn254.fields.Fp, 0n, 3n,
    {h_eff: 1n, expand: 'xmd', hash: sha256, k: 128});
  const aff = Q => Q.toAffine();
  const pt = ([x, y]) => ({x: BigInt(x), y: BigInt(y)});
  it('finds Z = 1 (Appendix H.1)', function() {
    assert.equal(h.Z, 1n);
  });
  for(const c of V.cases) {
    it(`msg "${c.msg.slice(0, 16)}${c.msg.length > 16 ? '...' : ''}"`, function() {
      const msg = te.encode(c.msg);
      const [u0, u1] = h.hashToField(msg, {DST: V.dst});
      assert.equal(u0, BigInt(c.u0), 'u0');
      assert.equal(u1, BigInt(c.u1), 'u1');
      assert.deepEqual(aff(h.mapToCurve(u0)), pt(c.Q0), 'Q0');
      assert.deepEqual(aff(h.mapToCurve(u1)), pt(c.Q1), 'Q1');
      assert.deepEqual(aff(h.hashToCurve(msg, {DST: V.dst})), pt(c.P), 'P');
    });
  }
});

describe('BLS48-581 hash to G1 (experimental suite ' + H2C_SUITE_G1 + ')', function() {
  this.timeout(60000);
  const {G1, fields: {Fr}} = bls48_581;
  const DST = 'QUUX-V01-CS02-with-' + H2C_SUITE_G1;
  it('Z = 2 for y^2 = x^3 + 1', function() {
    assert.equal(G1.SVDW_Z, 2n);
  });
  it('gives distinct points of order r, deterministically', function() {
    const P1 = G1.hashToCurve(te.encode('abc'), {DST});
    const P2 = G1.hashToCurve(te.encode('abcd'), {DST});
    for(const P of [P1, P2]) {
      P.assertValidity();
      assert.isFalse(P.is0());
      assert.isTrue(P.multiplyUnsafe(Fr.ORDER - 1n).equals(P.negate()));
    }
    assert.isFalse(P1.equals(P2));
    assert.isTrue(G1.hashToCurve(te.encode('abc'), {DST}).equals(P1));
  });
  it('map outputs are on the curve, with sgn0(y) = sgn0(u)', function() {
    const {Fp} = bls48_581.fields;
    for(const u of [1n, 2n, 3n, 12345678901234567890n]) {
      const {x, y} = G1.map(u);
      assert.equal(y % 2n, u % 2n);
      assert.equal(Fp.sqr(y), Fp.add(Fp.mul(Fp.sqr(x), x), 1n));
    }
  });
  it('h_eff = 1 - chi clears the cofactor h = (chi - 1)^2 / 3', function() {
    const {CHI} = bls48_581;
    const r = bls48_581.fields.Fr.ORDER;
    assert.equal(G1.H_EFF, 1n - CHI);
    assert.equal(G1.COFACTOR, (CHI - 1n) ** 2n / 3n);
    // EHGP22 Theorem 2: the h-part is Z/((chi - 1)/3) x Z/(chi - 1), so
    // [1 - chi] kills it, but [(1 - chi)/3] does not always.
    let needFull = 0;
    for(let u = 1n; u <= 20n; u++) {
      const P = G1.mapToCurve(u);
      const hPart = P.multiplyUnsafe(r - 1n).add(P); // [r] P
      assert.isFalse(hPart.is0());
      assert.isTrue(hPart.multiplyUnsafe(G1.H_EFF).is0());
      if(!hPart.multiplyUnsafe(G1.H_EFF / 3n).is0()) {
        needFull++;
      }
      assert.isTrue(P.multiplyUnsafe(G1.H_EFF).isTorsionFree());
    }
    assert.isAbove(needFull, 0);
  });
  it('u = 0 maps to the 2-torsion point (-1, 0), removed by clearing', function() {
    const {Fp} = bls48_581.fields;
    assert.deepEqual(G1.map(0n), {x: Fp.neg(1n), y: 0n});
    const u1 = 5n;
    const expected = G1.mapToCurve(u1).multiplyUnsafe(G1.H_EFF);
    assert.isTrue(G1.encode(0n, u1).equals(expected));
  });
});

describe('BLS48-581 hash to G1 regression vectors (self-generated)', function() {
  this.timeout(60000);
  const {G1, fields: {Fp}} = bls48_581;
  const H = JSON.parse(readFileSync(__dirname + '/fixture_data/bls48-581-hash-to-g1.json'));
  const aff = Q => {
    const {x, y} = Q.toAffine();
    return {x: BigInt(x), y: BigInt(y)};
  };
  const pt = ({x, y}) => ({x: BigInt(x), y: BigInt(y)});
  it('constants Z, c1, c2, c4 (RFC 9380 Section 6.6.1)', function() {
    assert.equal(BigInt(H.params.Z), G1.SVDW_Z);
    assert.equal(BigInt(H.params.h_eff), G1.H_EFF); // 1 - chi
    assert.equal(BigInt(H.params.c1), 9n); // g(Z) = Z^3 + 1
    assert.equal(BigInt(H.params.c2), Fp.neg(1n)); // -Z / 2
    assert.equal(BigInt(H.params.c4), Fp.neg(3n)); // -4 g(Z) / (3 Z^2)
    const c3 = BigInt(H.params.c3); // sqrt(-g(Z) * 3 Z^2) = sqrt(-108), sgn0 = 0
    assert.equal(Fp.sqr(c3), Fp.neg(108n));
    assert.equal(c3 % 2n, 0n);
  });
  for(const v of H.vectors) {
    it(`msg "${v.msg.slice(0, 16)}${v.msg.length > 16 ? '...' : ''}"`, function() {
      const msg = te.encode(v.msg);
      const [u0, u1] = G1.hashToField(msg, {DST: H.dst});
      assert.deepEqual([u0, u1], v.u.map(BigInt));
      assert.deepEqual(aff(G1.mapToCurve(u0)), pt(v.Q0));
      assert.deepEqual(aff(G1.mapToCurve(u1)), pt(v.Q1));
      assert.deepEqual(aff(G1.hashToCurve(msg, {DST: H.dst})), pt(v.P));
    });
  }
});
