/* global Buffer, describe, it, performance */
/* eslint-disable max-len */
/* Tests lib/curves/bls48-581.js against
   draft-irtf-cfrg-pairing-friendly-curves-16 (Section 4.3 parameters,
   Appendix C pairing vector, Appendix D.2 serialization vectors), plus
   field, group and pairing properties. */
import {bls48_581, CHI} from '../lib/curves/bls48-581.js';
import {extField, primeField} from '../lib/curves/extField.js';
import {mul8, sqr8} from '../lib/curves/bls48-581-fp8.js';
import {assert} from 'chai';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {fp8Source} from './tools/gen-bls48-581-fp8.js';
import {readFileSync} from 'fs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(__dirname + '/fixture_data/bls48-581-draft16.json'));
const {G1, G2, fields: {Fp, Fp8, Fp48, Fr}} = bls48_581;
const hex = b => Buffer.from(b).toString('hex');
const fromHex = h => Uint8Array.from(Buffer.from(h, 'hex'));
const p = Fp.ORDER;
const r = Fr.ORDER;
// Deterministic pseudo-random values for repeatable tests.
let seed = 12345n;
const rnd = m => {
  seed = (seed * 6364136223846793005n + 1442695040888963407n) % (1n << 600n);
  return (seed * 0x9e3779b97f4a7c15n) % m;
};
const randFp48 = () => Fp48.fromFlat(Array.from({length: 48}, () => rnd(p)));

describe('BLS48-581 parameters', function() {
  it('p, r and h follow from chi (Sections 2.4, 4.3)', function() {
    const c = CHI;
    assert.equal(c, -1n + 2n ** 7n - 2n ** 10n - 2n ** 30n - 2n ** 32n);
    assert.equal(p, BigInt('0x' + V.params.p));
    assert.equal(r, BigInt('0x' + V.params.r));
    assert.equal((c - 1n) ** 2n * (c ** 16n - c ** 8n + 1n) / 3n + c, p);
    assert.equal(c ** 16n - c ** 8n + 1n, r);
    assert.equal((c - 1n) ** 2n / 3n, BigInt('0x' + V.params.h));
    assert.equal(p.toString(2).length, 581);
    assert.equal(r.toString(2).length, 518);
  });
  it('final exponentiation hard part decomposition [HHT20]', function() {
    const c = CHI;
    const d = (p ** 16n - p ** 8n + 1n) / r;
    assert.equal((p ** 16n - p ** 8n + 1n) % r, 0n);
    assert.equal((c - 1n) ** 2n * (c + p) * (c ** 2n + p ** 2n) * (c ** 4n + p ** 4n) * (c ** 8n + p ** 8n - 1n) + 3n, 3n * d);
  });
});

describe('BLS48-581 tower fields', function() {
  this.timeout(20000);
  it('xi^6 = -w for xi = u s (Section 4.3)', function() {
    const xi = Fp48.fromFlat(Array.from({length: 48}, (_, i) => (i === 25 ? 1n : 0n))); // u * s: i1=1, i5=1
    const minusW = Fp48.fromFlat(Array.from({length: 48}, (_, i) => (i === 4 ? p - 1n : 0n)));
    assert.isTrue(Fp48.eql(Fp48.pow(xi, 6n), minusW));
  });
  it('inverse, and Frobenius equals x^p', function() {
    const a = randFp48();
    assert.isTrue(Fp48.eql(Fp48.mul(a, Fp48.inv(a)), Fp48.ONE));
    assert.isTrue(Fp48.eql(Fp48.frob(a), Fp48.pow(a, p)));
    const b = Fp8.fromFlat(Array.from({length: 8}, () => rnd(p)));
    assert.isTrue(Fp8.eql(Fp8.frob(b), Fp8.pow(b, p)));
  });
  it('conjugate is the p^24 Frobenius', function() {
    const a = randFp48();
    assert.isTrue(Fp48.eql(Fp48.conj(a), Fp48.frobPow(a, 24)));
  });
  it('square roots in GF(p^8)', function() {
    const b = Fp8.fromFlat(Array.from({length: 8}, () => rnd(p)));
    const sq = Fp8.sqr(b);
    const root = Fp8.sqrt(sq);
    assert.isTrue(Fp8.eql(Fp8.sqr(root), sq));
  });
});

describe('BLS48-581 groups and serialization (Section 5, Appendix D.2)', function() {
  this.timeout(60000);
  const s = V.serialization;
  it('generators are valid, of order r', function() {
    G1.Point.BASE.assertValidity();
    G2.Point.BASE.assertValidity();
    assert.isTrue(G1.Point.BASE.multiplyUnsafe(r - 1n).equals(G1.Point.BASE.negate()));
    assert.isTrue(G2.Point.BASE.multiplyUnsafe(r - 1n).equals(G2.Point.BASE.negate()));
  });
  it('encodes BP and BP\' as in Appendix D.2', function() {
    assert.equal(hex(G1.Point.BASE.toBytes(true)), s.G1_compressed);
    assert.equal(hex(G1.Point.BASE.toBytes(false)), s.G1_uncompressed);
    assert.equal(hex(G2.Point.BASE.toBytes(true)), s.G2_compressed);
    assert.equal(hex(G2.Point.BASE.toBytes(false)), s.G2_uncompressed);
  });
  it('decodes the Appendix D.2 encodings', function() {
    for(const k of ['G1_compressed', 'G1_uncompressed']) {
      assert.isTrue(G1.Point.fromBytes(fromHex(s[k])).equals(G1.Point.BASE), k);
    }
    for(const k of ['G2_compressed', 'G2_uncompressed']) {
      assert.isTrue(G2.Point.fromBytes(fromHex(s[k])).equals(G2.Point.BASE), k);
    }
  });
  it('identity encodings', function() {
    for(const [Pt, n] of [[G1.Point, 73], [G2.Point, 584]]) {
      const c = new Uint8Array(n);
      c[0] = 0xc0;
      const u = new Uint8Array(2 * n);
      u[0] = 0x40;
      assert.equal(hex(Pt.ZERO.toBytes(true)), hex(c));
      assert.equal(hex(Pt.ZERO.toBytes(false)), hex(u));
      assert.isTrue(Pt.fromBytes(c).is0());
      assert.isTrue(Pt.fromBytes(u).is0());
    }
  });
  it('round-trips random points, both signs', function() {
    for(let i = 0; i < 3; i++) {
      const P1 = G1.Point.BASE.multiply(rnd(r - 1n) + 1n);
      const Q1 = G2.Point.BASE.multiply(rnd(r - 1n) + 1n);
      for(const Pt of [P1, P1.negate()]) {
        assert.isTrue(G1.Point.fromBytes(Pt.toBytes(true)).equals(Pt));
      }
      for(const Q of [Q1, Q1.negate()]) {
        assert.isTrue(G2.Point.fromBytes(Q.toBytes(true)).equals(Q));
      }
    }
  });
  it('rejects bad flags, lengths, non-canonical and off-curve encodings', function() {
    const g1 = fromHex(s.G1_compressed);
    const bad = [];
    for(const flag of [0x20, 0x60, 0xe0]) {
      const b = g1.slice();
      b[0] = (b[0] & 0x1f) | flag;
      bad.push(b);
    }
    bad.push(g1.slice(0, 72));
    bad.push(fromHex(s.G2_compressed)); // a G2 encoding is not a G1 point
    const big = new Uint8Array(73);
    big.set(fromHex(V.params.p.padStart(146, '0')));
    big[0] |= 0x80; // x = p, not canonical
    bad.push(big);
    const inf = new Uint8Array(73);
    inf[0] = 0xc0;
    inf[72] = 1; // infinity flag with nonzero payload
    bad.push(inf);
    for(const b of bad) {
      assert.throws(() => G1.Point.fromBytes(b));
    }
    // x = 0: 0^3 + 1 = 1 is a square, so try x values until one is off the curve.
    let x = 1n;
    while(Fp.isSquare(Fp.add(Fp.mul(Fp.sqr(x), x), 1n))) {
      x++;
    }
    const off = fromHex(x.toString(16).padStart(146, '0'));
    off[0] |= 0x80;
    assert.throws(() => G1.Point.fromBytes(off));
  });
});

describe('BLS48-581 pairing (Appendix A.2, Appendix C)', function() {
  this.timeout(120000);
  const e = Array.from({length: 48}, (_, i) => BigInt('0x' + V.pairing['e_' + i]));
  it('e(BP, psi(BP\')) equals the Appendix C test vector', function() {
    const got = Fp48.flat(bls48_581.pairing(G1.Point.BASE, G2.Point.BASE));
    assert.deepEqual(got.map(x => x.toString(16)), e.map(x => x.toString(16)));
  });
  it('fast final exponentiation is the cube (Appendix B.1, alpha = 3)', function() {
    const f = bls48_581.millerLoop(G1.Point.BASE, G2.Point.BASE);
    const lit = Fp48.fromFlat(e);
    assert.isTrue(Fp48.eql(Fp48.finalExponentiate3(f), Fp48.mul(Fp48.sqr(lit), lit)));
  });
  it('is non-degenerate and has order r', function() {
    const g = Fp48.fromFlat(e);
    assert.isFalse(Fp48.eql(g, Fp48.ONE));
    assert.isTrue(Fp48.eql(Fp48.pow(g, r), Fp48.ONE));
  });
  it('is bilinear', function() {
    const a = rnd(r);
    const b = rnd(r);
    const lhs = bls48_581.pairing(G1.Point.BASE.multiply(a), G2.Point.BASE.multiply(b));
    const rhs = Fp48.pow(Fp48.fromFlat(e), Fr.mul(a, b));
    assert.isTrue(Fp48.eql(lhs, rhs));
  });
  it('identity inputs give 1', function() {
    assert.isTrue(Fp48.eql(bls48_581.pairing(G1.Point.ZERO, G2.Point.BASE), Fp48.ONE));
    assert.isTrue(Fp48.eql(bls48_581.pairing(G1.Point.BASE, G2.Point.ZERO), Fp48.ONE));
  });
  it('BBS-style check e(A, W) * e(B, -BP2) = 1 with one final exponentiation', function() {
    // A = [1/(sk + e)] B, W = [sk] BP2: e(A, W + [e] BP2) = e(B, BP2).
    const sk = rnd(r);
    const ee = rnd(r);
    const B = G1.Point.BASE.multiply(rnd(r - 1n) + 1n);
    const A = B.multiply(Fr.inv(Fr.add(sk, ee)));
    const W = G2.Point.BASE.multiply(sk);
    const ok = bls48_581.pairingBatch([
      {g1: A, g2: W.add(G2.Point.BASE.multiply(ee))},
      {g1: B, g2: G2.Point.BASE.negate()},
    ]);
    assert.isTrue(Fp48.eql(ok, Fp48.ONE));
    const bad = bls48_581.pairingBatch([
      {g1: A.double(), g2: W.add(G2.Point.BASE.multiply(ee))},
      {g1: B, g2: G2.Point.BASE.negate()},
    ]);
    assert.isFalse(Fp48.eql(bad, Fp48.ONE));
  });
});

describe('BLS48-581 performance code paths', function() {
  this.timeout(120000);
  const gcd = (a, b) => {
    while(b) {
      [a, b] = [b, a % b];
    }
    return a;
  };
  // Double-and-add for scalars of any size (noble requires scalars < r).
  const mulBig = (P0, k) => {
    const neg = k < 0n;
    let R = P0.constructor.ZERO;
    for(const bit of (neg ? -k : k).toString(2)) {
      R = R.double();
      if(bit === '1') {
        R = R.add(P0);
      }
    }
    return neg ? R.negate() : R;
  };
  // A point on E'(GF(p^8)) found from x, not checked for subgroup membership.
  const twistPoint = () => {
    const b2 = Fp8.neg(Fp8.inv(Fp8.fromFlat([0n, 0n, 0n, 0n, 1n, 0n, 0n, 0n])));
    let x = Fp8.fromFlat([5n, 1n, 2n, 3n, 4n, 5n, 6n, 7n]);
    for(;;) {
      try {
        const y = Fp8.sqrt(Fp8.add(Fp8.mul(Fp8.sqr(x), x), b2));
        return G2.Point.fromAffine({x, y});
      } catch{
        x = Fp8.add(x, Fp8.ONE);
      }
    }
  };
  it('conditions of the endomorphism subgroup tests hold', function() {
    const h1 = G1.COFACTOR;
    const h2 = G2.COFACTOR;
    assert.equal(p + 1n - (CHI + 1n), h1 * r); // trace t = chi + 1
    assert.equal(p - CHI, h1 * r);
    assert.equal(gcd(h1, h2), 1n);
    assert.notEqual(h1 % r, 0n);
    assert.notEqual(h2 % r, 0n);
    assert.equal((CHI ** 8n) ** 2n - CHI ** 8n + 1n, r); // lambda = -chi^8
  });
  it('psi satisfies psi^2 - t psi + p = 0 on a point outside G2', function() {
    const Q = twistPoint();
    assert.isTrue(mulBig(Q, r * G2.COFACTOR).is0()); // on E'(GF(p^8))
    assert.isFalse(mulBig(Q, r).is0()); // not in G2
    const t = CHI + 1n;
    const rel = G2.psi(G2.psi(Q)).subtract(mulBig(G2.psi(Q), t)).add(mulBig(Q, p));
    assert.isTrue(rel.is0());
  });
  it('endomorphisms act as [chi] on G2 and [-chi^8] on G1', function() {
    assert.isTrue(G2.psi(G2.Point.BASE).equals(mulBig(G2.Point.BASE, CHI)));
    assert.isTrue(G2.Point.BASE.isTorsionFree());
    assert.isTrue(G1.Point.BASE.isTorsionFree());
    assert.isTrue(G1.hashToCurve(new Uint8Array(3), {DST: 'x'}).isTorsionFree());
  });
  it('decoding rejects on-curve points outside G1 and G2', function() {
    const Q = twistPoint();
    assert.isFalse(Q.isTorsionFree());
    assert.throws(() => G2.Point.fromBytes(Q.toBytes(true)), /subgroup/);
    const P = G1.mapToCurve(7n); // on E, not cofactor cleared
    assert.isFalse(P.isTorsionFree());
    assert.isFalse(mulBig(P, r).is0());
    assert.throws(() => G1.Point.fromBytes(P.toBytes(true)), /subgroup/);
    assert.isTrue(G1.Point.fromBytes(P.multiplyUnsafe(G1.COFACTOR).toBytes(true))
      .isTorsionFree());
  });
  it('subgroup checks remember passes, never failures', function() {
    const P = G1.mapToCurve(11n); // on E, outside G1
    const Q = twistPoint(); // on E', outside G2
    for(let i = 0; i < 2; i++) {
      assert.isFalse(P.isTorsionFree());
      assert.throws(() => P.assertValidity());
      assert.isFalse(Q.isTorsionFree());
    }
    // A fresh valid point: the first check does the work, a repeat is cached
    const R = G1.Point.BASE.multiply(987654321n);
    const time = f => {
      const t0 = performance.now();
      f();
      return performance.now() - t0;
    };
    const first = time(() => assert.isTrue(R.isTorsionFree()));
    let again = 0;
    for(let i = 0; i < 20; i++) {
      again += time(() => assert.isTrue(R.isTorsionFree()));
    }
    assert.isBelow(again / 20, first / 4);
    // An equal point in a new object is checked on its own, and passes
    assert.isTrue(G1.Point.fromAffine(R.toAffine()).isTorsionFree());
    // Adding a non-subgroup point to a cached one gives a point that fails
    assert.isFalse(R.add(P).isTorsionFree());
  });
  it('cyclotomic squaring equals squaring after the easy part', function() {
    const g = Fp48.fromFlat(Array.from({length: 48}, (_, i) => BigInt('0x' + V.pairing['e_' + i])));
    assert.isTrue(Fp48.eql(Fp48.cyclotomicSqr(g), Fp48.sqr(g)));
    assert.isTrue(Fp48.eql(Fp48.cyclotomicPow(g, 12345n), Fp48.pow(g, 12345n)));
  });
  it('expChi (Karabina compressed squaring) equals a^chi', function() {
    const e = Fp48.fromFlat(Array.from({length: 48}, (_, i) => BigInt('0x' + V.pairing['e_' + i])));
    // e and a random element after the easy part are both cyclotomic
    let g = randFp48();
    g = Fp48.mul(Fp48.conj(g), Fp48.inv(g));
    g = Fp48.mul(Fp48.frobPow(g, 8), g);
    for(const a of [e, g]) {
      assert.isTrue(Fp48.eql(Fp48.expChi(a), Fp48.pow(a, CHI)));
    }
    // a = 1 cannot be decompressed (g2 = 0) and takes the fallback path
    assert.isTrue(Fp48.eql(Fp48.expChi(Fp48.ONE), Fp48.ONE));
  });
  it('frobPow(a, n) equals n Frobenius steps', function() {
    const a = randFp48();
    let b = a;
    for(let n = 1; n <= 48; n++) {
      b = Fp48.frobPow(b, 1);
      if([1, 2, 3, 4, 8, 16, 24, 47, 48].includes(n)) {
        assert.isTrue(Fp48.eql(Fp48.frobPow(a, n), b), 'n = ' + n);
      }
    }
    assert.isTrue(Fp48.eql(b, a)); // x^(p^48) = x
  });
  it('generated GF(p^8) mul8 and sqr8 match the generic tower', function() {
    // Reference tower without the generated code or lazy reduction.
    const F1 = primeField(Fp);
    const F2 = extField(F1, 2, x => F1.neg(x), 'Fp2');
    const F4 = extField(F2, 2, x => F2.neg(F2.add(F2.mulByGen(x), x)), 'Fp4');
    const F8 = extField(F4, 2, x => F4.neg(F4.mulByGen(x)), 'Fp8');
    const rand8 = () => F8.fromFlat(Array.from({length: 8}, () => rnd(p)));
    for(let i = 0; i < 20; i++) {
      const x = rand8();
      const y = rand8();
      assert.isTrue(F8.eql(Fp8.reduce(mul8(x, y)), F8.mul(x, y)));
      assert.isTrue(F8.eql(Fp8.reduce(sqr8(x)), F8.sqr(x)));
      assert.isTrue(F8.eql(Fp8.mul(x, y), F8.mul(x, y)));
      // Unreduced inputs, as the lazy tower passes them: negative values
      // and values above p.
      const xu = x.map(c => c.map(d => d.map(v => v - 3n * p)));
      const yu = y.map(c => c.map(d => d.map(v => v + 5n * p)));
      assert.isTrue(F8.eql(Fp8.reduce(mul8(xu, yu)), F8.mul(x, y)));
      assert.isTrue(F8.eql(Fp8.reduce(sqr8(xu)), F8.sqr(x)));
    }
  });
  it('lib/curves/bls48-581-fp8.js is up to date with its generator', function() {
    const file = readFileSync(__dirname + '/../lib/curves/bls48-581-fp8.js', 'utf8');
    assert.equal(file, fp8Source(),
      'run: node curve_test/tools/gen-bls48-581-fp8.js');
  });
  it('precomputed G2 lines give the same Miller loop values', function() {
    const P = G1.Point.BASE.multiply(99n);
    // The base point is prepared automatically; an equal point built
    // separately is not, so its lines are computed on the fly.
    const base = G2.Point.BASE;
    const baseCopy = G2.Point.fromAffine(base.toAffine());
    assert.isFalse(base === baseCopy);
    assert.isTrue(Fp48.eql(bls48_581.millerLoop(P, base), bls48_581.millerLoop(P, baseCopy)));
    // prepareG2 on another point, used alone and in a batch
    const Q = G2.Point.BASE.multiply(7n);
    const fresh = bls48_581.millerLoop(P, Q);
    const batch = bls48_581.millerLoopBatch([{g1: P, g2: Q}, {g1: G1.Point.BASE, g2: base}]);
    assert.strictEqual(bls48_581.prepareG2(Q), Q);
    assert.isTrue(Fp48.eql(bls48_581.millerLoop(P, Q), fresh));
    assert.isTrue(Fp48.eql(bls48_581.millerLoopBatch([{g1: P, g2: Q},
      {g1: G1.Point.BASE, g2: base}]), batch));
    // e(-B, P2) = e(B, -P2), the form the BBS checks now use
    const B = G1.Point.BASE.multiply(5n);
    assert.isTrue(Fp48.eql(bls48_581.pairing(B.negate(), base),
      bls48_581.pairing(B, base.negate())));
  });
  it('batched Miller loop equals the product of single loops', function() {
    const P2 = G1.Point.BASE.multiply(5n);
    const Q2 = G2.Point.BASE.multiply(7n);
    const batch = bls48_581.millerLoopBatch([{g1: G1.Point.BASE, g2: G2.Point.BASE},
      {g1: P2, g2: Q2}, {g1: G1.Point.ZERO, g2: Q2}]);
    const prod = Fp48.mul(bls48_581.millerLoop(G1.Point.BASE, G2.Point.BASE),
      bls48_581.millerLoop(P2, Q2));
    assert.isTrue(Fp48.eql(batch, prod));
  });
});
