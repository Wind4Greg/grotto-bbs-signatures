/* global describe, it */
/* Input validation checks from the Blind BBS draft (cfrg PR #62). */
import {calcM, messages_to_scalars} from '../lib/BlindBBS.js';
import {API_ID_BLIND_BBS_SHA} from '../lib/BBS.js';
import {assert} from 'chai';
import {bls12_381 as bls} from '@noble/curves/bls12-381.js';

const r = bls.fields.Fr.ORDER;
const POINT_LENGTH = 48;
const SCALAR_LENGTH = 32;

function scalarBytes(n) {
  return Uint8Array.from(
    n.toString(16).padStart(64, '0').match(/../g).map(h => parseInt(h, 16)));
}

async function rejects(promise, msgPart) {
  try {
    await promise;
  } catch(e) {
    assert.include(e.message, msgPart);
    return;
  }
  assert.fail('expected rejection');
}

describe('Blind messages_to_scalars validation', function() {
  const api_id = API_ID_BLIND_BBS_SHA;
  it('accepts RAW value r - 1', async function() {
    const [s] = await messages_to_scalars([['RAW', scalarBytes(r - 1n)]],
      api_id);
    assert.equal(s, r - 1n);
  });
  it('rejects RAW value equal to r', async function() {
    await rejects(messages_to_scalars([['RAW', scalarBytes(r)]], api_id),
      'not a valid scalar');
  });
  it('rejects RAW value greater than r', async function() {
    await rejects(messages_to_scalars(
      [['HASH', new Uint8Array([1])], ['RAW', scalarBytes(r + 5n)]], api_id),
    'not a valid scalar');
  });
  it('rejects an unknown flag rather than dropping it', async function() {
    await rejects(messages_to_scalars(
      [['HASH', new Uint8Array([1])], ['raw', new Uint8Array([2])]], api_id),
    'unknown flag');
  });
});

describe('Blind calcM commitment length validation', function() {
  it('returns 0 for an absent commitment', function() {
    assert.equal(calcM(new Uint8Array(0)), 0);
    assert.equal(calcM(undefined), 0);
  });
  it('computes M for well-formed lengths', function() {
    for(const M of [0, 1, 5]) {
      const len = POINT_LENGTH + (M + 2) * SCALAR_LENGTH;
      assert.equal(calcM(new Uint8Array(len)), M);
    }
  });
  it('rejects lengths below the floor', function() {
    assert.throws(() => calcM(new Uint8Array(POINT_LENGTH + SCALAR_LENGTH)));
  });
  it('rejects lengths not a whole number of scalars', function() {
    for(const extra of [1, 31, 33]) {
      const len = POINT_LENGTH + 2 * SCALAR_LENGTH + extra;
      assert.throws(() => calcM(new Uint8Array(len)), /length/);
    }
  });
});
