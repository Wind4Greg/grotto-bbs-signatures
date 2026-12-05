/* global describe, it */
/* The generator cache in prepareGenerators: extending a cached list, or
   filling it from concurrent calls, gives the same points as deriving them
   from scratch, and callers cannot change what later callers get. The values
   themselves are checked against the draft's vectors elsewhere. */
import {API_ID_BBS_BLS48_SHAKE, API_ID_BBS_SHA, API_ID_BBS_SHAKE,
  API_ID_BLIND_BBS_SHAKE, bytesToHex, clearGeneratorCache, prepareGenerators}
  from '../lib/BBS.js';
import {assert} from 'chai';

const hex = gens => ({
  P1: bytesToHex(gens.P1.toBytes(true)),
  generators: gens.generators.map(g => bytesToHex(g.toBytes(true)))
});

describe('Generator cache', function() {
  this.timeout(60000);
  const ids = [API_ID_BBS_SHAKE, API_ID_BBS_SHA, API_ID_BBS_BLS48_SHAKE];
  for(const api_id of ids) {
    it('extending a cached list matches a fresh derivation ' + api_id,
      async function() {
        clearGeneratorCache();
        const fresh = hex(await prepareGenerators(7, api_id));
        clearGeneratorCache();
        const small = hex(await prepareGenerators(3, api_id));
        const grown = hex(await prepareGenerators(7, api_id));
        assert.deepEqual(grown, fresh);
        assert.deepEqual(small.generators, fresh.generators.slice(0, 3));
        assert.equal(small.P1, fresh.P1);
      });
  }
  it('concurrent calls derive each point once and agree', async function() {
    clearGeneratorCache();
    const ref = hex(await prepareGenerators(9, API_ID_BBS_SHAKE));
    clearGeneratorCache();
    const results = await Promise.all([4, 9, 2, 6].map(n =>
      prepareGenerators(n, API_ID_BBS_SHAKE)));
    for(const r of results) {
      const h = hex(r);
      const n = h.generators.length;
      assert.deepEqual(h.generators, ref.generators.slice(0, n));
      assert.equal(h.P1, ref.P1);
    }
    // Same point objects everywhere: nothing was derived twice
    for(const r of results) {
      r.generators.forEach((g, i) =>
        assert.strictEqual(g, results[1].generators[i]));
    }
    const again = await prepareGenerators(9, API_ID_BBS_SHAKE);
    assert.strictEqual(again.generators[8], results[1].generators[8]);
  });
  it('callers get their own arrays', async function() {
    const a = await prepareGenerators(4, API_ID_BBS_SHAKE);
    a.generators.length = 0;
    const b = await prepareGenerators(4, API_ID_BBS_SHAKE);
    assert.equal(b.generators.length, 4);
  });
  it('prefixed api_ids are cached separately', async function() {
    const core = await prepareGenerators(2, API_ID_BBS_SHAKE);
    const blind = await prepareGenerators(2, 'BLIND_' + API_ID_BLIND_BBS_SHAKE);
    assert.isFalse(core.generators[0].equals(blind.generators[0]));
    // P1 depends only on the ciphersuite
    assert.isTrue(core.P1.equals(blind.P1));
  });
});
