# BBS Pseudonym Test Cases/Vectors

The test vectors in `fixture_data/` are those of
draft-irtf-cfrg-bbs-per-verifier-linkability-06 (compact Sigma proofs), copied
from the draft's `fixtures/fixture_data`; `NymTestGeneration/nymSigmaTestGen.js`
regenerates them (see its README). Every case exists for both BLS12-381-SHA-256 and
BLS12-381-SHAKE-256. Messages are `[flag, value]` pairs with flag `HASH` or
`RAW`.

## Commitment with Prover Nyms

(commitment_with_proof, secret_prover_blind) = **CommitWithNym**(blind_messages, prover_nyms, api_id)

Tests: `nymVectors.js` (generation, with the Sigma nonces, byte-for-byte),
`nymValidateCommitTest.js` (signer side validation and a tampered commitment).

1. Valid Zero Blind Messages, One Prover Nym Commitment with Proof
2. Valid Multiple Blind Messages, One Prover Nym Commitment with Proof
3. Valid Zero Blind Messages, Ten Prover Nyms Commitment with Proof
4. Valid Multiple Blind Messages, Ten Prover Nyms Commitment with Proof

## Blind Sign with Nym, Verify and Finalize

blind_sig = **BlindSignWithNym**(SK, PK, commitment_with_proof, length_nym_vector, signer_nym_entropy, header, messages, api_id)

nym_secrets = **VerifyFinalizeWithNym**(PK, signature, header, messages, blind_messages, prover_nyms, signer_nym_entropy, secret_prover_blind, api_id)

`VerifyFinalizeWithNym` throws if the signature is INVALID. Both operations use
the signature test vectors, which also hold `nym_secrets` and the trace of `B`
(after `signer_nym_entropy` is added).

Tests: `nymSignTest.js` (signature and domain), `nymVectors.js` (signature from
a regenerated commitment), `nymVerifyTest.js` (nym_secrets, plus wrong
signer_nym_entropy, wrong length prover_nyms and tampered signature).

1. Valid Zero Blind Messages, Zero Signer Messages Signature
2. Valid Multiple Blind Messages, Zero Signer Messages Signature
3. Valid Zero Blind Messages, Multiple Signer Messages Signature
4. Valid Multiple Blind Messages, Multiple Signer Messages Signature
5. Valid Zero Blind Messages, Multiple Signer Messages, Ten Nym Secrets Signature
6. Valid Multiple Blind Messages, Multiple Signer Messages, Ten Nym Secrets Signature
7. Valid Multiple Blind Messages, Mixed RAW and HASH Signer Messages Signature

## Proof Generation and Verification with Nym

(proof, pseudonym, add_zkp_info) = **ProofGenWithNym**(PK, signature, header, ph, nym_secrets, context_id, messages, blind_messages, message_disclosures, blind_message_disclosures, secret_prover_blind, api_id)

result = **ProofVerifyWithNym**(PK, proof, header, ph, pseudonym, context_id, length_nym_vector, issuer_known_messages_no, disclosed_messages, message_disclosures, api_id)

Disclosures are `DISCLOSE`, `HIDE` or `COMMIT`. Each proof test vector names
its signature in `signatureFile`.

Tests: `nymVectors.js` reproduces each proof byte-for-byte with its trace
(pseudonym, OP, Abar, Bbar, D, domain, C_i, challenge, `add_zkp_info`) and
checks rejection of wrong-length and tampered proofs. `nymProofVerifyTest.js`
checks verification, that
`add_zkp_info` opens the committed disclosure commitments, and that these are
INVALID: wrong context_id, tampered or identity pseudonym, wrong
length_nym_vector, bad message_disclosures length, tampered proof, modified
disclosed message and a COMMIT relabelled as HIDE.

Based on signature 004 (1 nym secret):

1. Valid All Blind Messages and All Signer Messages Revealed Proof
2. Valid Half Blind Messages and All Signer Messages Revealed Proof
3. Valid All Blind Messages and Half Signer Messages Revealed Proof
4. Valid Half Blind Messages and Half Signer Messages Revealed Proof
5. Valid Zero Blind Messages and Half Signer Messages Revealed Proof
6. Valid Half Blind Messages and Zero Signer Messages Revealed Proof
7. Valid Zero Blind Messages and Zero Signer Messages Revealed Proof
8. Valid Half Blind Messages Revealed, Signer Messages Revealed and Committed Proof
9. Valid Blind Messages Revealed and Committed, Half Signer Messages Revealed Proof
10. Valid Blind and Signer Messages Revealed and Committed Proof

Based on signature 007 (mixed RAW and HASH messages):

11. Valid Blind and Signer Messages Revealed and Committed, Mixed RAW and HASH Proof

Based on signature 006 (10 nym secrets):

101. Valid All Blind Messages and All Signer Messages Revealed Proof, Ten Nym Secrets
102. Valid Half Blind Messages and All Signer Messages Revealed Proof, Ten Nym Secrets
103. Valid All Blind Messages and Half Signer Messages Revealed Proof, Ten Nym Secrets
104. Valid Half Blind Messages and Half Signer Messages Revealed Proof, Ten Nym Secrets
105. Valid Blind and Signer Messages Revealed and Committed Proof, Ten Nym Secrets

The earlier 1000 nym secret cases have been dropped from the fixtures; they
remain in the git history.

## Performance Testing with Large Nym Secrets Vector

*Note*: these timings were taken with an earlier version of the API (e.g., `NymProofInit` is now `PseudonymProofInit`) and the old 1000 nym secret test vectors.

Timings for 1000 Nym Secrets, JavaScript

CommitWithNym:prepareGenerators time: 1595
Commit time = 2263ms, proof time = 3197ms
CommitWithNym:CoreCommit time: 5464

CommitWithNym:prepareGenerators time: 1564
Commit time = 2280ms, proof time = 3229ms
CommitWithNym:CoreCommit time: 5513

CommitWithNym:prepareGenerators time: 1577
Commit time = 2259ms, proof time = 3202ms
CommitWithNym:CoreCommit time: 5465

BlindSignWithNym:prepareGenerators-Blind time: 1583
BlindSignWithNym:deserialize_and_validate_commit: 3119
BlindSignWithNym:rest of blind sign: 878

BlindSignWithNym:prepareGenerators-Blind time: 1589
BlindSignWithNym:deserialize_and_validate_commit: 3222
BlindSignWithNym:rest of blind sign: 901

BlindSignWithNym:prepareGenerators-Blind time: 1546
BlindSignWithNym:deserialize_and_validate_commit: 3062
BlindSignWithNym:rest of blind sign: 870

VerifyFinalizeWithNym:prepare_parameters (including gens): 1608
VerifyFinalizeWithNym:verify (from BBS): 3258

VerifyFinalizeWithNym:prepare_parameters (including gens): 1687
VerifyFinalizeWithNym:verify (from BBS): 3380

VerifyFinalizeWithNym:prepare_parameters (including gens): 1574
VerifyFinalizeWithNym:verify (from BBS): 3203

### Proof Generation in Indexed Group Case:

ProofGenWithNym:prepare_parameters (including gens): 1578
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5400
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 6061
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 117

ProofGenWithNym:prepare_parameters (including gens): 1584
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5371
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 6015
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 120

ProofGenWithNym:prepare_parameters (including gens): 1595
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5855
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 6056
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 123

### Proof Generation with Polynomial Evaluation Case:

ProofGenWithNym:prepare_parameters (including gens): 1589
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5408
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 8
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 120

ProofGenWithNym:prepare_parameters (including gens): 1599
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5882
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 7
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 117

ProofGenWithNym:prepare_parameters (including gens): 1781
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5472
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 8
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 119

### Proof Generation with Inner Product Case:

ProofGenWithNym:prepare_parameters (including gens): 1601
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5519
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 22
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 133

ProofGenWithNym:prepare_parameters (including gens): 1587
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5418
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 22
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 128

ProofGenWithNym:prepare_parameters (including gens): 1589
ProofGenWithNym:CoreProofGenWithNym:ProofInit (BBS): 5399
ProofGenWithNym:CoreProofGenWithNym:NymProofInit: 22
ProofGenWithNym:CoreProofGenWithNym:ProofFinalize (BBS): 118

### Proof Verification Indexed Group Case

ProofVerifyWithNym:prepare_parameters (including gens): 1652
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3330
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 4004

ProofVerifyWithNym:prepare_parameters (including gens): 2101
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3269
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 3998

ProofVerifyWithNym:prepare_parameters (including gens): 1620
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3722
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 3931

### Proof Verification Polynomial Evaluation Case

ProofVerifyWithNym:prepare_parameters (including gens): 1650
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3278
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 8

ProofVerifyWithNym:prepare_parameters (including gens): 1668
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3309
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 8

ProofVerifyWithNym:prepare_parameters (including gens): 1602
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3274
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 8

### Proof Verification Inner Product Case

ProofVerifyWithNym:prepare_parameters (including gens): 1631
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3334
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 24

ProofVerifyWithNym:prepare_parameters (including gens): 1631
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3268
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 22

ProofVerifyWithNym:prepare_parameters (including gens): 2012
ProofVerifyWithNym:CoreProofVerifyWithNym:ProofVerifyInit(BBS) : 3352
ProofVerifyWithNym:CoreProofVerifyWithNym:NymProofVerifyInit : 22
