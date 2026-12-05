/* global describe, it, before, TextEncoder */
/* eslint-disable max-len */
/* Blind BBS (lib/BlindBBS.js) and BBS pseudonyms (lib/PseudonymBBS.js) end to
   end over BLS48-581, with the experimental api_ids
     BBS_BLS48581G1_XOF:SHAKE-256_SVDW_RO_BLIND_H2G_HM2S_ and
     BBS_BLS48581G1_XOF:SHAKE-256_SVDW_RO_H2G_HM2S_PSEUDONYM_.
   No draft defines these suites, so there are no test vectors: these check
   sizes, round trips, committed disclosure and rejection of altered inputs. */
import {API_ID_BLIND_BBS_BLS48_SHAKE as BLIND_ID, calculate_random_scalars,
  getSuite, hexToBytes, keyGen, API_ID_PSEUDONYM_BBS_BLS48_SHAKE as NYM_ID,
  os2ip, prepareGenerators, publicFromPrivate} from '../lib/BBS.js';
import {BlindProofGen, BlindProofVerify, BlindSign, BlindVerify, calcM, Commit,
  deserialize_and_validate_commit, messages_to_scalars, octets_to_proof} from '../lib/BlindBBS.js';
import {BlindSignWithNym, CommitWithNym, ProofGenWithNym, ProofVerifyWithNym,
  VerifyFinalizeWithNym} from '../lib/PseudonymBBS.js';
import {assert} from 'chai';

const te = new TextEncoder();
const ikm = hexToBytes('746869732d49532d6a7573742d616e2d546573742d494b4d2d746f2d67656e65726174652d246528724074232d6b6579');
const header = te.encode('header');
const ph = te.encode('presentation header');
const msg = s => ['HASH', te.encode(s)];
const messages = ['given name', 'family name', 'birth date', 'country'].map(msg);
const blindMessages = ['prover secret 1', 'prover secret 2'].map(msg);
const L = messages.length;
const M = blindMessages.length;
// BlindProofVerify throws on undecodable points; either outcome is a rejection.
const rejected = async f => {
  try {
    return !(await f());
  } catch{
    return true;
  }
};
const flip = (bytes, i) => {
  const out = bytes.slice();
  out[i] ^= 1;
  return out;
};

describe('Blind BBS over BLS48-581 (' + BLIND_ID + ')', function() {
  this.timeout(600000);
  const {POINT_LENGTH: P, SCALAR_LENGTH: S} = getSuite(BLIND_ID);
  let SK; let PK; let commitWithProof; let secretProverBlind; let sig;
  before(async function() {
    const skBytes = await keyGen(ikm, te.encode('key info'), '', BLIND_ID);
    PK = publicFromPrivate(skBytes, BLIND_ID);
    SK = os2ip(skBytes); // the Blind and pseudonym APIs take SK as a bigint
    [commitWithProof, secretProverBlind] = await Commit(blindMessages, BLIND_ID);
    sig = await BlindSign(SK, PK, commitWithProof, header, messages, BLIND_ID);
  });
  it('suite parameters come from BLS48-581', function() {
    assert.equal(P, 73);
    assert.equal(S, 65);
    assert.equal(getSuite(BLIND_ID).ciphersuite_id, 'BBS_BLS48581G1_XOF:SHAKE-256_SVDW_RO_');
  });
  it('commitment with proof has BLS48-581 sizes', function() {
    // C, s^, m^_1..m^_M, challenge
    assert.equal(commitWithProof.length, P + (M + 2) * S);
    assert.equal(calcM(commitWithProof, BLIND_ID), M);
    assert.isTrue(secretProverBlind < getSuite(BLIND_ID).rPrimeOrder);
  });
  it('commitment validates, and an altered one does not', async function() {
    const blindGens = await prepareGenerators(M + 1, 'BLIND_' + BLIND_ID);
    const C = await deserialize_and_validate_commit(commitWithProof, blindGens, BLIND_ID);
    assert.equal(C.toBytes().length, P);
    let threw = false;
    try {
      await deserialize_and_validate_commit(flip(commitWithProof, P + 3), blindGens, BLIND_ID);
    } catch{
      threw = true;
    }
    assert.isTrue(threw);
  });
  it('blind signature verifies', async function() {
    assert.equal(sig.length, P + S);
    assert.isTrue(await BlindVerify(PK, sig, header, messages, blindMessages,
      secretProverBlind, BLIND_ID));
  });
  it('blind signature rejects a wrong prover blind or message', async function() {
    assert.isFalse(await BlindVerify(PK, sig, header, messages, blindMessages,
      secretProverBlind + 1n, BLIND_ID));
    assert.isFalse(await BlindVerify(PK, sig, header, messages,
      [blindMessages[0], msg('other')], secretProverBlind, BLIND_ID));
  });
  it('signing with no committed messages', async function() {
    const sig0 = await BlindSign(SK, PK, new Uint8Array(), header, messages, BLIND_ID);
    assert.isTrue(await BlindVerify(PK, sig0, header, messages, [], 0n, BLIND_ID));
  });
  it('proof with disclosure and committed disclosure verifies', async function() {
    const disclosures = ['DISCLOSE', 'HIDE', 'COMMIT', 'DISCLOSE'];
    const blindDisclosures = ['DISCLOSE', 'COMMIT'];
    const [proof, addZkpInfo] = await BlindProofGen(PK, sig, header, ph, messages,
      blindMessages, disclosures, blindDisclosures, secretProverBlind, BLIND_ID);
    const all = messages.concat(blindMessages);
    const allDisc = disclosures.concat(blindDisclosures);
    const disclosed = all.filter((_, i) => allDisc[i] === 'DISCLOSE');
    assert.isTrue(await BlindProofVerify(PK, proof, header, ph, L, disclosed,
      allDisc, BLIND_ID));
    // Committed disclosure: C_i = Y_0 * s_i + Y_1 * m_i
    const N = addZkpInfo.commitment_rands.length;
    assert.equal(N, 2);
    const [, comProof] = octets_to_proof(proof, N, BLIND_ID);
    const [Y0, Y1] = (await prepareGenerators(2, 'COM_DIS_' + BLIND_ID)).generators;
    const committed = all.filter((_, i) => allDisc[i] === 'COMMIT');
    const mScalars = await messages_to_scalars(committed, BLIND_ID);
    for(let i = 0; i < N; i++) {
      const C = Y0.multiply(addZkpInfo.commitment_rands[i]).add(Y1.multiply(mScalars[i]));
      assert.isTrue(C.equals(comProof.commitments[i]));
    }
    // Altered inputs fail
    assert.isFalse(await BlindProofVerify(PK, proof, header, te.encode('other ph'), L,
      disclosed, allDisc, BLIND_ID));
    assert.isFalse(await BlindProofVerify(PK, proof, header, ph, L,
      [msg('wrong'), ...disclosed.slice(1)], allDisc, BLIND_ID));
    assert.isTrue(await rejected(() => BlindProofVerify(PK, flip(proof, 20),
      header, ph, L, disclosed, allDisc, BLIND_ID)));
    // A flipped response scalar decodes fine but must fail verification
    assert.isFalse(await BlindProofVerify(PK, flip(proof, proof.length - 1),
      header, ph, L, disclosed, allDisc, BLIND_ID));
  });
});

describe('BBS pseudonyms over BLS48-581 (' + NYM_ID + ')', function() {
  this.timeout(600000);
  const {POINT_LENGTH: P, SCALAR_LENGTH: S} = getSuite(NYM_ID);
  const N = 2; // length of the nym vector
  const contextId = te.encode('verifier.example');
  let SK; let PK; let proverNyms; let commitWithProof; let secretProverBlind;
  let signerNymEntropy; let sig; let nymSecrets;
  before(async function() {
    const skBytes = await keyGen(ikm, te.encode('key info'), '', NYM_ID);
    PK = publicFromPrivate(skBytes, NYM_ID);
    SK = os2ip(skBytes); // the Blind and pseudonym APIs take SK as a bigint
    proverNyms = calculate_random_scalars(N, NYM_ID);
    [signerNymEntropy] = calculate_random_scalars(1, NYM_ID);
    [commitWithProof, secretProverBlind] = await CommitWithNym(blindMessages,
      proverNyms, NYM_ID);
    sig = await BlindSignWithNym(SK, PK, commitWithProof, N, signerNymEntropy,
      header, messages, NYM_ID);
    nymSecrets = await VerifyFinalizeWithNym(PK, sig, header, messages,
      blindMessages, proverNyms, signerNymEntropy, secretProverBlind, NYM_ID);
  });
  it('commitment covers blind messages and prover nyms', function() {
    assert.equal(calcM(commitWithProof, NYM_ID), M + N);
    assert.equal(sig.length, P + S);
  });
  it('nym secrets add the signer entropy to the last prover nym', function() {
    const {Fr} = getSuite(NYM_ID);
    assert.equal(nymSecrets.length, N);
    assert.equal(nymSecrets[0], proverNyms[0]);
    assert.equal(nymSecrets[1], Fr.add(proverNyms[1], signerNymEntropy));
  });
  it('VerifyFinalizeWithNym rejects wrong signer entropy', async function() {
    let threw = false;
    try {
      await VerifyFinalizeWithNym(PK, sig, header, messages, blindMessages,
        proverNyms, signerNymEntropy + 1n, secretProverBlind, NYM_ID);
    } catch{
      threw = true;
    }
    assert.isTrue(threw);
  });
  it('proof with pseudonym verifies; pseudonym is per context', async function() {
    const disclosures = ['DISCLOSE', 'HIDE', 'COMMIT', 'HIDE'];
    const blindDisclosures = ['HIDE', 'DISCLOSE'];
    const [proof, pseudonym] = await ProofGenWithNym(PK, sig, header, ph,
      nymSecrets, contextId, messages, blindMessages, disclosures,
      blindDisclosures, secretProverBlind, NYM_ID);
    const nymBytes = pseudonym.toBytes();
    assert.equal(nymBytes.length, P);
    const all = messages.concat(blindMessages);
    const allDisc = disclosures.concat(blindDisclosures);
    const disclosed = all.filter((_, i) => allDisc[i] === 'DISCLOSE');
    assert.isTrue(await ProofVerifyWithNym(PK, proof, header, ph, nymBytes,
      contextId, N, L, disclosed, allDisc, NYM_ID));
    // Same context, fresh proof: same pseudonym. Other context: different.
    const [, pseudonym2] = await ProofGenWithNym(PK, sig, header, ph, nymSecrets,
      contextId, messages, blindMessages, undefined, undefined,
      secretProverBlind, NYM_ID);
    assert.isTrue(pseudonym2.equals(pseudonym));
    const [, pseudonym3] = await ProofGenWithNym(PK, sig, header, ph, nymSecrets,
      te.encode('other.example'), messages, blindMessages, undefined, undefined,
      secretProverBlind, NYM_ID);
    assert.isFalse(pseudonym3.equals(pseudonym));
    // Altered inputs fail
    assert.isFalse(await ProofVerifyWithNym(PK, proof, header, ph, nymBytes,
      te.encode('other.example'), N, L, disclosed, allDisc, NYM_ID));
    assert.isFalse(await ProofVerifyWithNym(PK, proof, header, ph,
      pseudonym3.toBytes(), contextId, N, L, disclosed, allDisc, NYM_ID));
    assert.isFalse(await ProofVerifyWithNym(PK, flip(proof, 20), header, ph,
      nymBytes, contextId, N, L, disclosed, allDisc, NYM_ID));
  });
});
