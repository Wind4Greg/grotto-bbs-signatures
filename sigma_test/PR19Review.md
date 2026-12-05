# Review: pseudonym draft PR #19 (Sigma proofs), with a note for Blind BBS PR #63

Reviewed at head `c38e68b` (#19) and `c6d4224` (#63). Section numbers for the
Sigma and Fiat-Shamir drafts are those of draft-irtf-cfrg-sigma-protocols-04
and draft-irtf-cfrg-fiat-shamir-04.

---

## Comment for PR #19

I implemented this PR independently from the spec text (grotto-bbs-signatures,
on top of an implementation of Blind BBS #63), and all 54 fixtures reproduce
byte-for-byte. The algorithms are complete and unambiguous. The comments below
are about pre-parse validation, test-vector reproducibility, references and
editorial points.

### 1. Add a section listing the Sigma and Fiat-Shamir operations used

The draft has a section listing the BBS and Blind BBS operations it uses (with
section references), but nothing equivalent for the Sigma and Fiat-Shamir
drafts, apart from "Sigma notation and operations follow
[I-D.irtf-cfrg-sigma-protocols]". The Fiat-Shamir draft is never cited, though
an implementation needs its duplex sponge and `DeriveSessionID`. The hardest
parts to get right, the instance serialization absorbed into the challenge and
the SHAKE128 duplex sponge, are not named anywhere in the text. Please add a
section along the lines of the text at the end of this file. Ideally it goes
in Blind BBS #63, with this draft referring to it and adding only what it uses
beyond #63 (`Group.generator()`).

This would also pin the Sigma and Fiat-Shamir draft versions. Both drafts are
still changing, and the test vectors depend on the exact serialization and
sponge.

### 2. ProofVerifyWithNym: check the exact proof length

Deserialization step 16 checks a lower bound,
`length(proof) < 3 * octet_point_length + (4 + length_nym_secrets) * octet_scalar_length`,
with the note that it "limits generator allocation before proof parsing". All
quantities for an exact check are already known at this point:
`N = length(proof_commitment_indexes)`,
`U = total_msgs_no + 1 + length_nym_secrets - length(disclosed_indexes)`.
Suggest:

```
16. if length(proof) != (3 + N) * octet_point_length
                        + (4 + U + N) * octet_scalar_length,
    return INVALID
```

This is simpler and stricter. Also, the number of generators allocated is set
by `message_disclosures` and `length_nym_secrets`, not by the proof, so the
lower bound does not limit allocation as the note says.

### 3. Test vectors: nymSignature007 cannot be reproduced from the document

The Signature with Nym section says "The commitments are computed with the
mocked random scalar parameters of the Commitment with Nym test vectors."
That holds for nymSignature001-006, which reuse nymCommit001-004. It does not
hold for nymSignature007, whose commitment uses its own `nonceTag`
(`...-CommitmentProof-<suite>-nymSignature007`). That tag is in the fixture
but not in the template. Suggest showing `nonceTag` in every signature vector,
or at least stating which commit vector (or tag) each signature's commitment
comes from. Blind BBS #63's signature vectors have the same gap.

### 4. Test vectors: show OP

Every proof fixture includes `trace.OP`, but the template does not display it.
OP (hash-to-curve of `context_id` with `api_id`) is the main new intermediate
value, so showing it helps implementers isolate errors.

### 5. List of BBS and Blind BBS operations is incomplete

The core operations now use `BBS.calculate_domain`, `BBS.octets_to_signature`,
`BBS.octets_to_pubkey`, `BBS.hash_to_scalar` and `BBS.calculate_random_scalars`,
which are not in the list in "BBS and Blind BBS Signature Scheme Operations".
The section numbers given for `Blind.proof_to_octets` and
`Blind.octets_to_proof` (5.5.3, 5.5.4) should be checked against #63, where
they are under "Serialize" in "Utilities".

### 6. Ciphersuites section

"This document does not define new BBS ciphersuites." True, but both BBS
ciphersuites, including BLS12-381-SHA-256, now also need the
`sigma-proofs_Shake128_BLS12381` Sigma ciphersuite, so SHA-256 implementations
also need SHAKE128. Worth stating here.

### 7. Tag

The tag includes `I2OSP(length(context_id), 8) || context_id`. That is fine,
but redundant: OP and z are in the instance and are both derived from
`context_id`. Is it intentional? It is the only difference between this PR and
a direct extension of #63's presentation tag.

Section 5.1 of the Sigma draft suggests tags carry a version and epoch
(`FOO-V01-0001-CMPT-with-...`). The tags here (and in #63) have neither.
Consider adding a version marker so a future change to the relation or
encoding cannot produce colliding tags.

### 8. Notation: generator

The pseudonym check uses `Group.generator()` (Core Proof Generation step 16,
Core Proof Verification step 12), while "Pseudonyms" defines the excluded
point as `BP1`. They are the same point for BLS12-381 G1. Suggest using one
name (`BP1`, as the rest of the document does).

### 9. Editorial

- ProofVerifyWithNym deserialization jumps from step 5 to step 10.
- CoreProofVerifyWithNym step 12 packs four checks under one number.
- VerifyFinalizeWithNym's procedure goes 1-10 then 7, 8 (predates this PR).
- `api_id` is "the interface identifier" in the interface operations but
  "OPTIONAL, defaults to the empty string" in both core operations.
- CoreProofGenWithNym lists `context_id` and `length_nym_secrets` first,
  followed by a blank line, before the other inputs.
- Document History has no entry for this change.

### Predates this PR (for a later pass)

- `hash_to_curve_g1(context_id, api_id)` uses the bare `api_id` as the DST,
  whereas the BBS hash-to-curve uses append a suffix to `api_id`.
- The pseudonym is an input "point in G1"; only the general MUST in
  "Pseudonyms" says it must be decoded with `octets_to_point_g1`. No operation
  step decodes and subgroup-checks it.

---

## Comment for Blind BBS PR #63

Blind BBS uses the same Sigma and Fiat-Shamir operations and is the base that
the pseudonym draft builds on. Suggest #63 adds the section below (and adds
[I-D.irtf-cfrg-fiat-shamir] to the references), so the pseudonym draft can
refer to it. The signature-vector `nonceTag` point (3 above) also applies to
#63: signatures 001/003 reuse commit001 and 002/004 reuse commit002 without
saying so.

---

## Proposed section text

```markdown
# Sigma Protocol Operations

This document uses the Sigma protocols for linear relations of
[@!I-D.irtf-cfrg-sigma-protocols] and, through them, the Fiat-Shamir
transformation of [@!I-D.irtf-cfrg-fiat-shamir]. All proofs use the compact
NARG string format and the `sigma-proofs_Shake128_BLS12381` ciphersuite
(Section 8 of [@!I-D.irtf-cfrg-sigma-protocols]), for both BBS ciphersuites.
The operations used are:

- Relation notation (`Relation Name(...): Witness: ... Equations: ...`) and
  its AND-composition convention: Section 3.4 of
  [@!I-D.irtf-cfrg-sigma-protocols] ("Specifying the relation").
- `ValidateInstance`: Section 3.5 of [@!I-D.irtf-cfrg-sigma-protocols].
- `SerializeLinearRelation`: Section 3.6 of
  [@!I-D.irtf-cfrg-sigma-protocols]. Not called directly, but it determines
  the challenge through `DeriveChallenge`.
- `DeriveChallenge`: Section 5.2 of [@!I-D.irtf-cfrg-sigma-protocols].
  Called by `ProveCompact` and `VerifyCompact`.
- `ProveCompact`, `VerifyCompact`: Section 5.5 of
  [@!I-D.irtf-cfrg-sigma-protocols].
- `Group.serialize`, `Group.deserialize`, `Group.generator()`: Section 2.3.1
  of [@!I-D.irtf-cfrg-sigma-protocols], instantiated for BLS12-381 G1 in
  Section 8.2.1. `Group.generator()` is `BP1`.
- `DeriveSessionID`: Section 5.1 of [@!I-D.irtf-cfrg-fiat-shamir]. The tags
  defined in this document are its input (Section 5.1 of
  [@!I-D.irtf-cfrg-sigma-protocols]).
- The XOF duplex sponge (Section 4.2 of [@!I-D.irtf-cfrg-fiat-shamir])
  instantiated with SHAKE128 (Section 9.1 of [@!I-D.irtf-cfrg-fiat-shamir]).
- For test vectors only: the seeded PRNG of Appendix A.1 of
  [@!I-D.irtf-cfrg-sigma-protocols], keyed by each vector's `nonceTag`.

This document is aligned with draft-irtf-cfrg-sigma-protocols-04 and
draft-irtf-cfrg-fiat-shamir-04.
```
