/* global describe, it, URL */
/* Checks lib/Sigma.js against the test vectors of
   draft-irtf-cfrg-fiat-shamir-04 (Appendix C) and
   draft-irtf-cfrg-sigma-protocols-04 (Appendix A.3, BLS12-381). */
import {bytesToHex, hexToBytes} from '../lib/BBS.js';
import {CIPHERSUITE_ID, deriveSessionId, deserializeLinearRelation,
  DuplexSponge, proveBatchable, proveCompact, serializeLinearRelation,
  testDRNG, verifyBatchable, verifyCompact} from '../lib/Sigma.js';
import {assert} from 'chai';
import {readFile} from 'fs/promises';

const vectors = JSON.parse(await readFile(new URL(
  './fixture_data/sigma-protocols-04-bls12381.json', import.meta.url)));

const SID = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const spongeVectors = [
  {name: 'init_squeeze', ops: [['squeeze', 32]],
    out: '63e1b3543377fab6fb8cf0f7698a9980ca0211d5bc4aba213dd7a6ef7dd63cfa'},
  {name: 'absorb_squeeze',
    ops: [['absorb', '68656c6c6f20776f726c64'], ['squeeze', 64]],
    out: 'f627ff348dfee50d2aa5918a2621a0c1daf74c7ef930d49b5ea6eae73455e8c7' +
      '56d433cbde0ade711bdd55d7ed5de38bb9adea8b2eec4402a0df090c16371413'},
  {name: 'absorb_split',
    ops: [['absorb', '6162'], ['absorb', '63'], ['squeeze', 32]],
    out: 'a629c32a309dda7605798fd07ce20ab14c76635446868eb46e20b6dfd1dd9e41'},
  {name: 'empty_absorb', ops: [['absorb', '616263'], ['squeeze', 32],
    ['absorb', ''], ['squeeze', 32]],
  out: 'a629c32a309dda7605798fd07ce20ab14c76635446868eb46e20b6dfd1dd9e41' +
      'd88e36c20e053248b90967a90051ba319688a10783c2ce174602eccc02e8d1a6'}
];

describe('Fiat-Shamir SHAKE128 duplex sponge vectors', function() {
  for(const v of spongeVectors) {
    it(v.name, function() {
      const ds = new DuplexSponge(hexToBytes(SID));
      let out = '';
      for(const [op, arg] of v.ops) {
        if(op === 'absorb') {
          ds.absorb(hexToBytes(arg));
        } else {
          out += bytesToHex(ds.squeeze(arg));
        }
      }
      assert.equal(out, v.out);
    });
  }
  it('derive_sid', function() {
    const tag = hexToBytes('696e7465726f702d746573742d763030');
    assert.equal(bytesToHex(deriveSessionId(tag)),
      'b508aca89eecac56cd33e4a28f817f43f849d035922f354173ae8466628308cf');
  });
});

describe('Sigma protocols BLS12-381 vectors', function() {
  for(const v of vectors) {
    const verify = v.Flavor === 'compact' ? verifyCompact : verifyBatchable;
    it(`${v.Id} -> ${v.Expected}`, function() {
      if(v.SessionId) {
        assert.equal(bytesToHex(deriveSessionId(v.Tag)), v.SessionId,
          'session id');
      }
      let instance;
      try {
        instance = deserializeLinearRelation(hexToBytes(v.Instance));
      } catch(e) {
        assert.equal(v.Expected, 'reject', `instance parse: ${e.message}`);
        return;
      }
      const ok = verify(v.Tag, instance, hexToBytes(v.NargString));
      assert.equal(ok, v.Expected === 'accept', v.Description);
    });
  }
});

describe('Sigma protocols BLS12-381 proof regeneration', function() {
  // Valid base vectors carry Relation and Witness; regenerate the NARG
  // string with the seeded test PRNG and compare bytes.
  for(const v of vectors.filter(v => v.Relation && v.Witness !== undefined)) {
    it(`${v.Id} reproduces NargString and instance encoding`, function() {
      const instance = deserializeLinearRelation(hexToBytes(v.Instance));
      assert.equal(bytesToHex(serializeLinearRelation(instance)), v.Instance);
      const witness = [];
      for(let i = 0; i < v.Witness.length; i += 64) {
        witness.push(BigInt('0x' + v.Witness.slice(i, i + 64)));
      }
      const compact = v.Flavor === 'compact';
      const flavor = compact ? 'CMPT' : 'DSFS';
      const rng = testDRNG(
        `TestDRNG-SIGMA-PROOFS-${flavor}-${CIPHERSUITE_ID}-${v.Relation}`);
      const prove = compact ? proveCompact : proveBatchable;
      assert.equal(bytesToHex(prove(v.Tag, instance, witness, rng)),
        v.NargString);
    });
  }
});
