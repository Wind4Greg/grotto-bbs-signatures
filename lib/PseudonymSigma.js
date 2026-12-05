/* BBS pseudonyms (draft-irtf-cfrg-bbs-per-verifier-linkability) on top of
   the compact Sigma proofs of Blind BBS PR #63 (lib/BlindSigma.js),
   following pseudonym draft PRs #18 and #19 (head c38e68b).

   The presentation relation BbsProofWithPseudonym is BbsProofWithCommitments
   AND-composed with

     Relation PseudonymDerivation(z, OP, Pseudonym):
       Witness: n_0, ..., n_(V-1)
       Equations:
         Pseudonym = n_0 * OP + z * n_1 * OP + ... + z^(V-1) * n_(V-1) * OP

   with z = hash_to_scalar(context_id, api_id || "VECT_NYM_SECRETS") and
   OP = hash_to_curve_g1(context_id, api_id). The n_k are the BbsProof
   witnesses of the last V = length_nym_secrets signed scalars. OP and
   Pseudonym are appended to the base elements and the equation follows the
   base equations.

   Fiat-Shamir tag:
     I2OSP(length(api_id), 8) || api_id
       || "NYMPROOF_CMPT-with-<Sigma ciphersuite>-"
       || I2OSP(length(ph), 8) || ph
       || I2OSP(length(context_id), 8) || context_id
   where the Sigma ciphersuite is sigma-proofs_Shake128_BLS12381, or the
   experimental sigma-proofs_Shake256_BLS48581 for BLS48-581 api_ids.
   API is subject to change!
*/
/*global TextEncoder*/
import {B_calculate, calcM, FinalizeBlindSign, get_combined_idxs,
  messages_to_scalars, prepare_parameters} from './BlindBBS.js';
import {calculate_random_scalars, getSuite, hash_to_scalar, prepareGenerators}
  from './BBS.js';
import {concatBytes, LE, sigmaSuite} from './Sigma.js';
import {CoreCommit, CoreProofGen, CoreProofVerify,
  deserialize_and_validate_commit} from './BlindSigma.js';
import {hash_to_curve_g1, VerifyFinalizeWithNym} from './PseudonymBBS.js';

export {VerifyFinalizeWithNym}; // unchanged by the Sigma proofs

const te = new TextEncoder();

function I2OSP8(n) {
  return LE(n, 8).reverse();
}

function combinedHeader(header, Nn) {
  return concatBytes(header, I2OSP8(Nn));
}

/**
 * Pseudonym proof Fiat-Shamir tag.
 *
 * @param {string} api_id - The API id.
 * @param {Uint8Array} ph - The presentation header.
 * @param {Uint8Array} context_id - The pseudonym context identifier.
 * @returns {Uint8Array} The tag.
 */
export function nymProofTag(api_id, ph, context_id) {
  const id = te.encode(api_id);
  return concatBytes(I2OSP8(id.length), id,
    te.encode('NYMPROOF_CMPT-with-' + sigmaSuite(api_id).id + '-'),
    I2OSP8(ph.length), ph, I2OSP8(context_id.length), context_id);
}

// A pseudonym equal to the identity or the group generator is INVALID.
function badPseudonym(P) {
  return P.equals(P.constructor.ZERO) || P.equals(P.constructor.BASE);
}

/**
 * Computes OP, z and the pseudonym OP * sum(nym_secrets[i] * z^i).
 *
 * @param {Uint8Array} context_id - The context identifier.
 * @param {Array<bigint>} nym_secrets - The nym secrets.
 * @param {string} api_id - The API id.
 * @returns {object} {OP, z, pseudonym}.
 */
export async function CalculatePseudonym(context_id, nym_secrets, api_id) {
  const {Fr} = getSuite(api_id);
  const OP = await hash_to_curve_g1(context_id, api_id);
  const z = await hash_to_scalar(context_id,
    te.encode(api_id + 'VECT_NYM_SECRETS'), api_id);
  let poly = 0n;
  for(let i = nym_secrets.length - 1; i >= 0; i--) {
    poly = Fr.add(Fr.mul(poly, z), Fr.create(nym_secrets[i]));
  }
  const pseudonym = poly === 0n ? OP.constructor.ZERO : OP.multiply(poly);
  return {OP, z, pseudonym};
}

function nymExtension(api_id, ph, context_id, OP, z, pseudonym, nymIndexes) {
  const {Fr} = getSuite(api_id);
  return {
    tag: nymProofTag(api_id, ph, context_id),
    extend(instance, ctx) {
      const iOP = instance.addElement(OP);
      const iNym = instance.addElement(pseudonym);
      let zk = 1n;
      const terms = nymIndexes.map(idx => {
        const term = [ctx.scalarIndex(idx), iOP, zk];
        zk = Fr.mul(zk, z);
        return term;
      });
      instance.addEquation([[iNym]], terms);
    }
  };
}

/**
 * CommitWithNym: commits to blind_messages followed by prover_nyms, with a
 * compact Sigma proof.
 *
 * @param {Array} blind_messages - [flag, Uint8Array] pairs.
 * @param {Array<bigint>} prover_nyms - Prover nym scalars.
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars.
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional Sigma trace sink.
 * @returns {Array} [commitment_with_proof, secret_prover_blind].
 */
export async function CommitWithNym(blind_messages, prover_nyms, api_id,
  rand_scalars = calculate_random_scalars, nonce_rng = null,
  trace = null) {
  if(!Array.isArray(prover_nyms) || prover_nyms.length < 1) {
    throw new TypeError('CommitWithNym: prover_nyms must not be empty');
  }
  const scalars = (await messages_to_scalars(blind_messages, api_id))
    .concat(prover_nyms);
  const M = scalars.length;
  const gens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  return CoreCommit(gens.generators.slice(0, M + 1), scalars, api_id,
    rand_scalars, nonce_rng, trace);
}

/**
 * BlindSignWithNym, validating a commitment with a compact Sigma proof.
 *
 * @param {bigint} SK - Secret key scalar.
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} commitment_with_proof - Commitment octets.
 * @param {number} length_nym_secrets - Number of nym secrets.
 * @param {bigint} signer_nym_entropy - Signer's nym entropy.
 * @param {Uint8Array} header - Header.
 * @param {Array} messages - Signer [flag, Uint8Array] pairs.
 * @param {string} api_id - The API id.
 * @returns {Uint8Array} The signature.
 */
export async function BlindSignWithNym(SK, PK, commitment_with_proof,
  length_nym_secrets, signer_nym_entropy, header, messages, api_id) {
  const L = messages.length;
  // The commitment is required and covers at least the nym secrets.
  if(!commitment_with_proof || commitment_with_proof.length === 0) {
    throw new TypeError('BlindSignWithNym: commitment_with_proof is required');
  }
  const M = calcM(commitment_with_proof, api_id);
  if(!Number.isInteger(length_nym_secrets) || length_nym_secrets < 1 ||
    length_nym_secrets > M) {
    throw new TypeError('BlindSignWithNym: invalid length_nym_secrets');
  }
  const gens = await prepareGenerators(L + 1, api_id);
  const blindGens = await prepareGenerators(M + 1, 'BLIND_' + api_id);
  const commitment = deserialize_and_validate_commit(commitment_with_proof,
    blindGens.generators.slice(0, M + 1), api_id);
  const message_scalars = await messages_to_scalars(messages, api_id);
  let B = await B_calculate(PK, gens, blindGens, commitment, message_scalars,
    combinedHeader(header, length_nym_secrets), api_id);
  B = B.add(blindGens.generators.at(-1).multiply(signer_nym_entropy));
  if(B.equals(B.constructor.ZERO)) {
    throw new Error('B equals Identity_G1, Invalid!');
  }
  return FinalizeBlindSign(SK, B, api_id);
}

/**
 * ProofGenWithNym with a compact Sigma proof.
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} signature - Signature octets.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {Array<bigint>} nym_secrets - The nym secrets.
 * @param {Uint8Array} context_id - The context identifier.
 * @param {Array} messages - Signer [flag, Uint8Array] pairs.
 * @param {Array} blind_messages - Prover [flag, Uint8Array] pairs.
 * @param {Array} [message_disclosures] - DISCLOSE/HIDE/COMMIT per message;
 *   all HIDE if omitted.
 * @param {Array} [blind_message_disclosures] - Same, per blind message.
 * @param {bigint} secret_prover_blind - The prover blind.
 * @param {string} api_id - The API id.
 * @param {Function} [rand_scalars] - (count) => scalars.
 * @param {Function} [nonce_rng] - Returns one Sigma nonce scalar per call.
 * @param {object} [trace] - Optional trace sink.
 * @returns {Array} [proof, pseudonym, add_zkp_info].
 */
export async function ProofGenWithNym(PK, signature, header, ph, nym_secrets,
  context_id, messages, blind_messages, message_disclosures,
  blind_message_disclosures, secret_prover_blind, api_id,
  rand_scalars = calculate_random_scalars, nonce_rng = null,
  trace = null) {
  const L = messages.length;
  const M = blind_messages.length;
  const Nn = nym_secrets.length;
  message_disclosures ??= messages.map(() => 'HIDE');
  blind_message_disclosures ??= blind_messages.map(() => 'HIDE');
  if(message_disclosures.length !== L ||
    blind_message_disclosures.length !== M) {
    throw new TypeError('ProofGenWithNym: disclosure list length mismatch');
  }
  if(Nn < 1) {
    throw new TypeError('ProofGenWithNym: nym_secrets must not be empty');
  }
  const allowed = ['DISCLOSE', 'HIDE', 'COMMIT'];
  if(![...message_disclosures, ...blind_message_disclosures]
    .every(d => allowed.includes(d))) {
    throw new TypeError('ProofGenWithNym: invalid disclosure value');
  }
  const idxs = (list, v) => list.reduce((a, d, i) => (d === v ? [...a, i] : a),
    []);
  const [scalars, combinedGens] = await prepare_parameters(messages,
    blind_messages, L + 1, M + Nn + 1, secret_prover_blind, api_id);
  const proof_scalars = scalars.concat(nym_secrets);
  const Lt = proof_scalars.length;
  const nymIndexes = Array.from({length: Nn}, (_, k) => Lt - Nn + k);
  const {OP, z, pseudonym} = await CalculatePseudonym(context_id, nym_secrets,
    api_id);
  if(badPseudonym(pseudonym)) {
    throw new Error('pseudonym is the identity or the generator, Invalid!');
  }
  if(trace) {
    trace.OP = OP;
  }
  const [proof, add_zkp_info] = await CoreProofGen(PK, signature,
    combinedGens, combinedHeader(header, Nn), ph, proof_scalars,
    get_combined_idxs(L, idxs(message_disclosures, 'DISCLOSE'),
      idxs(blind_message_disclosures, 'DISCLOSE')),
    get_combined_idxs(L, idxs(message_disclosures, 'COMMIT'),
      idxs(blind_message_disclosures, 'COMMIT')),
    api_id, rand_scalars, nonce_rng, trace,
    nymExtension(api_id, ph, context_id, OP, z, pseudonym, nymIndexes));
  return [proof, pseudonym, add_zkp_info];
}

/**
 * ProofVerifyWithNym with a compact Sigma proof. message_disclosures covers
 * the signer messages followed by the prover's blind messages.
 *
 * @param {Uint8Array} PK - Public key octets.
 * @param {Uint8Array} proof - Proof octets.
 * @param {Uint8Array} header - Header.
 * @param {Uint8Array} ph - Presentation header.
 * @param {Uint8Array|object} pseudonym - G1 point or its octets.
 * @param {Uint8Array} context_id - The context identifier.
 * @param {number} length_nym_secrets - Number of nym secrets.
 * @param {number} issuer_known_messages_no - Number of signer messages.
 * @param {Array} disclosed_messages - Disclosed [flag, Uint8Array] pairs.
 * @param {Array} message_disclosures - DISCLOSE/HIDE/COMMIT per message.
 * @param {string} api_id - The API id.
 * @returns {boolean} Whether the proof is valid.
 */
export async function ProofVerifyWithNym(PK, proof, header, ph, pseudonym,
  context_id, length_nym_secrets, issuer_known_messages_no, disclosed_messages,
  message_disclosures, api_id) {
  try {
    const Nn = length_nym_secrets;
    const total = message_disclosures.length;
    if(!Number.isInteger(Nn) || Nn < 1 || issuer_known_messages_no > total) {
      return false;
    }
    // Lower bound on the proof length before allocating generators.
    const {NE, NS, Point} = sigmaSuite(api_id);
    if(proof.length < 3 * NE + (4 + Nn) * NS) {
      return false;
    }
    const disclosed = [];
    const committed = [];
    for(let i = 0; i < total; i++) {
      const d = message_disclosures[i];
      if(d === 'DISCLOSE') {
        disclosed.push(i);
      } else if(d === 'COMMIT') {
        committed.push(i);
      } else if(d !== 'HIDE') {
        return false;
      }
    }
    if(disclosed.length !== disclosed_messages.length) {
      return false;
    }
    const nymPt = pseudonym instanceof Uint8Array ?
      Point.fromBytes(pseudonym) : pseudonym;
    nymPt.assertValidity();
    if(badPseudonym(nymPt)) {
      return false;
    }
    const proofIndex = i => (i < issuer_known_messages_no ? i : i + 1);
    const gens = await prepareGenerators(issuer_known_messages_no + 1, api_id);
    const blindGens = await prepareGenerators(
      total - issuer_known_messages_no + Nn + 1, 'BLIND_' + api_id);
    const combinedGens = {P1: gens.P1,
      generators: [...gens.generators, ...blindGens.generators]};
    const Lt = total + 1 + Nn;
    const nymIndexes = Array.from({length: Nn}, (_, k) => Lt - Nn + k);
    const {OP, z} = await CalculatePseudonym(context_id, [], api_id);
    const scalars = await messages_to_scalars(disclosed_messages, api_id);
    return await CoreProofVerify(PK, proof, combinedGens,
      combinedHeader(header, Nn), ph, scalars, disclosed.map(proofIndex),
      committed.map(proofIndex), api_id,
      nymExtension(api_id, ph, context_id, OP, z, nymPt, nymIndexes));
  } catch{
    return false;
  }
}
