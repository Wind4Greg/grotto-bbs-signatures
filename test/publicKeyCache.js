/* global describe, it, beforeEach */
/* The public key cache in octets_to_pubkey: repeated keys come from the
   cache, invalid keys are never cached, curves are kept apart, and the
   cache holds at most 128 keys per curve (least recently used goes). */
import {API_ID_BBS_BLS48_SHAKE, API_ID_BBS_SHA, API_ID_BBS_SHAKE,
  clearPublicKeyCache, numberToBytesBE, octets_to_pubkey, publicFromPrivate}
  from '../lib/BBS.js';
import {assert} from 'chai';

const pk = (i, api_id = API_ID_BBS_SHAKE) =>
  publicFromPrivate(numberToBytesBE(BigInt(1000 + i), 32), api_id);

describe('Public key cache', function() {
  this.timeout(60000);
  beforeEach(clearPublicKeyCache);
  it('returns the cached point for repeated keys', function() {
    const PK = pk(1);
    const W = octets_to_pubkey(PK, API_ID_BBS_SHAKE);
    assert.strictEqual(octets_to_pubkey(PK.slice(), API_ID_BBS_SHAKE), W);
    // Both BLS12-381 suites share the curve, and so the cache.
    assert.strictEqual(octets_to_pubkey(PK, API_ID_BBS_SHA), W);
    assert.notStrictEqual(octets_to_pubkey(pk(2), API_ID_BBS_SHAKE), W);
  });
  it('keeps curves apart', function() {
    const W12 = octets_to_pubkey(pk(1), API_ID_BBS_SHAKE);
    const PK48 = pk(1, API_ID_BBS_BLS48_SHAKE);
    const W48 = octets_to_pubkey(PK48, API_ID_BBS_BLS48_SHAKE);
    assert.equal(PK48.length, 584);
    assert.strictEqual(octets_to_pubkey(PK48, API_ID_BBS_BLS48_SHAKE), W48);
    assert.notStrictEqual(W48, W12);
    // A BLS12-381 key is not a BLS48-581 key, cached or not.
    assert.throws(() => octets_to_pubkey(pk(1), API_ID_BBS_BLS48_SHAKE),
      /bad public key/);
  });
  it('never caches invalid keys', function() {
    const bad = pk(1);
    bad[10] ^= 1;
    assert.throws(() => octets_to_pubkey(bad, API_ID_BBS_SHAKE),
      /bad public key/);
    assert.throws(() => octets_to_pubkey(bad, API_ID_BBS_SHAKE),
      /bad public key/);
    const identity = new Uint8Array(96);
    identity[0] = 0xc0;
    assert.throws(() => octets_to_pubkey(identity, API_ID_BBS_SHAKE),
      /identity/);
    assert.throws(() => octets_to_pubkey(identity, API_ID_BBS_SHAKE),
      /identity/);
  });
  it('holds at most 128 keys, dropping the least recently used', function() {
    const keys = Array.from({length: 130}, (_, i) => pk(i));
    const first = octets_to_pubkey(keys[0]);
    const second = octets_to_pubkey(keys[1]);
    for(let i = 2; i < 128; i++) {
      octets_to_pubkey(keys[i]);
    }
    // Full (128). Using key 0 makes key 1 the least recently used.
    assert.strictEqual(octets_to_pubkey(keys[0]), first);
    octets_to_pubkey(keys[128]); // evicts key 1
    assert.strictEqual(octets_to_pubkey(keys[0]), first);
    const again = octets_to_pubkey(keys[1]); // decoded anew, evicts key 2
    assert.notStrictEqual(again, second);
    assert.isTrue(again.equals(second));
  });
});
