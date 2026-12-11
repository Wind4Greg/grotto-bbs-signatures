# Pseudonym (Nym) Test Vector Generation

Scripts that generate the BBS pseudonym test vectors for both ciphersuites from
the input files in `inputs/`. Results are written to `outputs/` (gitignored)
with the same directory layout.

Run from the repository root:

```
node NymTestGeneration/generatorsTestGen.js
node NymTestGeneration/nymSigmaTestGen.js
```

`nymSigmaTestGen.js` writes the commitment, signature and proof vectors of
draft-irtf-cfrg-bbs-per-verifier-linkability-06 (compact Sigma proofs) to
`outputs/sigma/`, and compares every output with the draft's fixtures in
`pseudonym_test/fixture_data`. It also self-checks: each signature is run
through `VerifyFinalizeWithNym`, which throws if the signature is invalid, and
each proof through `ProofVerifyWithNym`.

## Cases

| Signature | Notes |
|-----------|-------|
| 001–004 | 1 prover nym, with and without signer and blind messages |
| 005–006 | 10 prover nyms |
| 007 | 1 prover nym, mixed RAW and HASH messages |

| Proof | Signature | Notes |
|-------|-----------|-------|
| 001–007 | 004 | DISCLOSE/HIDE combinations |
| 008 | 004 | COMMIT on signer messages |
| 009 | 004 | COMMIT on blind messages |
| 010 | 004 | COMMIT on both |
| 011 | 007 | COMMIT on both, mixed RAW and HASH messages |
| 101–104 | 006 | 10 nym secrets, DISCLOSE/HIDE combinations |
| 105 | 006 | 10 nym secrets, COMMIT on both |

The 1000 nym secret cases from `pseudonym_test/fixture_data` are not included.
