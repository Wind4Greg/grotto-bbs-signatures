/* global before, describe, it, TextEncoder */
/* eslint-disable max-len */
/* Input checks from the pseudonym draft spec fixes (cfrg PR #18). */
import {API_ID_PSEUDONYM_BBS_SHA, bytesToHex, hexToBytes} from '../lib/BBS.js';
import {BlindSignWithNym, CommitWithNym, ProofGenWithNym, ProofVerifyWithNym}
  from '../lib/PseudonymBBS.js';
import {assert} from 'chai';
import {dirname} from 'path';
import {fileURLToPath} from 'url';
import {readFile} from 'fs/promises';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SIG = __dirname +
  '/fixture_data/bls12-381-sha-256/nymSignature/nymSignature001.json';
const api_id = API_ID_PSEUDONYM_BBS_SHA;
const toMsgs = list => (list || []).map(([flag, v]) => [flag, hexToBytes(v)]);

async function rejects(promise, what) {
  let err;
  await promise.catch(e => {
    err = e;
  });
  assert.instanceOf(err, TypeError, what);
}

describe('Pseudonym input checks (draft PR #18)', function() {
  let sig;
  before(async function() {
    sig = JSON.parse(await readFile(SIG));
  });
  const sign = (cwp, n) => BlindSignWithNym(BigInt('0x' + sig.signerKeyPair.secretKey),
    hexToBytes(sig.signerKeyPair.publicKey), cwp, n,
    BigInt('0x' + sig.signer_nym_entropy), hexToBytes(sig.header),
    toMsgs(sig.messages), api_id);

  it('CommitWithNym rejects empty prover_nyms', async function() {
    await rejects(CommitWithNym([], [], api_id), 'empty prover_nyms');
  });

  it('BlindSignWithNym requires a commitment and 1 <= length_nym_secrets <= M', async function() {
    const cwp = hexToBytes(sig.commitmentWithProof);
    const M = sig.blindMessages.length + sig.proverNyms.length;
    await rejects(sign(new Uint8Array(), 1), 'no commitment');
    await rejects(sign(cwp, 0), 'length_nym_secrets = 0');
    await rejects(sign(cwp, M + 1), 'length_nym_secrets > M');
    assert.equal(bytesToHex(await sign(cwp, sig.proverNyms.length)), sig.signature);
  });

  it('ProofGenWithNym defaults omitted disclosures to HIDE', async function() {
    const PK = hexToBytes(sig.signerKeyPair.publicKey);
    const header = hexToBytes(sig.header);
    const msgs = toMsgs(sig.messages);
    const blind = toMsgs(sig.blindMessages);
    const nyms = sig.nym_secrets.map(s => BigInt('0x' + s));
    const ctx = new TextEncoder().encode('context');
    const ph = new Uint8Array();
    const [proof, pseudonym] = await ProofGenWithNym(PK, hexToBytes(sig.signature),
      header, ph, nyms, ctx, msgs, blind, undefined, undefined,
      BigInt('0x' + sig.proverBlind), api_id);
    const nymOcts = pseudonym instanceof Uint8Array ? pseudonym : pseudonym.toBytes(true);
    const hide = [...msgs, ...blind].map(() => 'HIDE');
    assert.isTrue(await ProofVerifyWithNym(PK, proof, header, ph, nymOcts, ctx,
      nyms.length, msgs.length, [], hide, api_id));
  });
});
