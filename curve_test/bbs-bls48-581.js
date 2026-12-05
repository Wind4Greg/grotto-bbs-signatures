/* global describe, it, before, TextEncoder */
/* eslint-disable max-len */
/* Core BBS (lib/BBS.js) end to end over BLS48-581, with the experimental
   api_id BBS_BLS48581G1_XOF:SHAKE-256_SVDW_RO_H2G_HM2S_. No BBS draft defines
   this suite, so there are no test vectors: these check sizes, round trips
   and rejection of altered inputs. */
import {API_ID_BBS_BLS48_SHAKE as API_ID, API_ID_BBS_SHAKE, getSuite, hexToBytes,
  keyGen, messages_to_scalars, numUndisclosed, prepareGenerators, proofGen,
  proofVerify, publicFromPrivate, seeded_random_scalars, sign, verify}
  from '../lib/BBS.js';
import {assert} from 'chai';

const te = new TextEncoder();
const L = 6;
const msgs = Array.from({length: L}, (_, i) => te.encode(`message ${i}`));
const header = te.encode('header');
const ph = te.encode('presentation header');

describe('Core BBS over BLS48-581 (' + API_ID + ')', function() {
  this.timeout(600000);
  let SK; let PK; let gens; let scalars; let sig;
  before(async function() {
    const ikm = hexToBytes('746869732d49532d6a7573742d616e2d546573742d494b4d2d746f2d67656e65726174652d246528724074232d6b6579');
    SK = await keyGen(ikm, te.encode('key info'), '', API_ID);
    PK = publicFromPrivate(SK, API_ID);
    gens = await prepareGenerators(L + 1, API_ID);
    scalars = await messages_to_scalars(msgs, API_ID);
    sig = await sign(SK, PK, header, scalars, gens, API_ID);
  });
  it('suite parameters', function() {
    const s = getSuite(API_ID);
    assert.equal(s.POINT_LENGTH, 73);
    assert.equal(s.SCALAR_LENGTH, 65);
    assert.equal(s.EXPAND_LEN, 97); // ceil((518 + 256) / 8)
    assert.equal(s.ciphersuite_id, 'BBS_BLS48581G1_XOF:SHAKE-256_SVDW_RO_');
  });
  it('key, public key and signature sizes', function() {
    assert.equal(SK.length, 65);
    assert.equal(PK.length, 584);
    assert.equal(sig.length, 138);
  });
  it('generators are distinct points of G1', function() {
    const all = [gens.P1, ...gens.generators];
    const enc = new Set(all.map(P => P.toHex(true)));
    assert.equal(enc.size, all.length);
    all.forEach(P => P.assertValidity());
  });
  it('verify accepts the signature', async function() {
    assert.isTrue(await verify(PK, sig, header, scalars, gens, API_ID));
  });
  it('verify rejects a changed message, header or signature', async function() {
    const bad = scalars.slice();
    bad[2] = scalars[3];
    assert.isFalse(await verify(PK, sig, header, bad, gens, API_ID));
    assert.isFalse(await verify(PK, sig, te.encode('other'), scalars, gens, API_ID));
    const badSig = sig.slice();
    badSig[137] ^= 1; // changes e
    assert.isFalse(await verify(PK, badSig, header, scalars, gens, API_ID));
    assert.isFalse(await verify(PK, sig.slice(0, 80), header, scalars, gens, API_ID));
  });
  it('a BLS12-381 key or signature does not decode in this suite', async function() {
    const pk12 = publicFromPrivate(hexToBytes('11'.repeat(32)), API_ID_BBS_SHAKE);
    assert.isFalse(await verify(pk12, sig, header, scalars, gens, API_ID));
  });
  for(const disclosed of [[], [0, 2, 5], [0, 1, 2, 3, 4, 5]]) {
    it(`proof round trip, disclosed ${JSON.stringify(disclosed)}`, async function() {
      const U = L - disclosed.length;
      const proof = await proofGen(PK, sig, header, ph, scalars, disclosed, gens, API_ID);
      assert.equal(proof.length, 479 + 65 * U);
      assert.equal(numUndisclosed(proof, API_ID), U);
      const dm = disclosed.map(i => scalars[i]);
      assert.isTrue(await proofVerify(PK, proof, header, ph, dm, disclosed, gens, API_ID));
      assert.isFalse(await proofVerify(PK, proof, header, te.encode('other'), dm, disclosed, gens, API_ID));
      const badProof = proof.slice();
      badProof[proof.length - 1] ^= 1; // changes the challenge
      assert.isFalse(await proofVerify(PK, badProof, header, ph, dm, disclosed, gens, API_ID));
      if(disclosed.length > 0) {
        const dmBad = dm.slice();
        dmBad[0] = scalars[4] === dm[0] ? scalars[3] : scalars[4];
        assert.isFalse(await proofVerify(PK, proof, header, ph, dmBad, disclosed, gens, API_ID));
      }
    });
  }
  it('proofs with seeded randomness are deterministic', async function() {
    const seed = hexToBytes('332e313431353932363533353839373933323338343632363433333833323739');
    const rand = seeded_random_scalars.bind(null, seed, API_ID + 'MOCK_RANDOM_SCALARS_DST_');
    const p1 = await proofGen(PK, sig, header, ph, scalars, [1], gens, API_ID, rand, false);
    const p2 = await proofGen(PK, sig, header, ph, scalars, [1], gens, API_ID, rand, false);
    assert.deepEqual(p1, p2);
  });
});
