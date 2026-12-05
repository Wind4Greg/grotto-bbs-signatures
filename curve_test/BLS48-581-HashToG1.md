# Hashing to G1 of BLS48-581: an experimental suite for review

**Status:** experimental prototype, not specified anywhere. We would like
cryptographers to review the choices below before we propose BLS48-581
ciphersuites for the BBS drafts.

## Context

The BBS signature drafts (core, Blind BBS, pseudonyms) use BLS12-381 only.
We are prototyping BBS at the 256-bit security level with BLS48-581, which
draft-irtf-cfrg-pairing-friendly-curves (Section 4.3) recommends for that
level. BBS hashes to G1 to derive its message generators and the base point
P1, and the pseudonym draft also hashes context identifiers to G1.

RFC 9380 defines no hash-to-curve suite for BLS48-581, so we defined one.
G1 is the order-r subgroup of E(GF(p)) with E: y^2 = x^3 + 1, where:

- p is 581 bits and r is 518 bits;
- the cofactor is h = (chi - 1)^2 / 3 = 0x85555841aaaec4ac;
- chi = -1 + 2^7 - 2^10 - 2^30 - 2^32.

## The suite

The parameters follow RFC 9380, Section 8:

| Parameter | Value |
|---|---|
| Suite ID | `BLS48581G1_XOF:SHAKE-256_SVDW_RO_` |
| encoding type | hash_to_curve (random oracle, Section 3) |
| E | y^2 = x^3 + 1 (A = 0, B = 1) |
| p, m | the BLS48-581 field prime, m = 1 |
| k | 256 |
| expand_message | expand_message_xof (Section 5.3.2) |
| H | SHAKE256 |
| L | ceil((581 + 256) / 8) = 105 |
| f | Shallue-van de Woestijne (Section 6.6.1) |
| Z | 2 |
| h_eff | 1 - chi = 0x140000382 (see below) |
| sgn0 | parity (Section 4.1, m = 1) |

Z = 2 is the output of find_z_svdw (Appendix H.1). The map constants of
Section 6.6.1 are then small:

| Constant | Definition | Value |
|---|---|---|
| c1 | g(Z) | 9 |
| c2 | -Z / 2 | -1 |
| c3 | sqrt(-g(Z) (3 Z^2 + 4 A)) with sgn0(c3) = 0 | sqrt(-108) |
| c4 | -4 g(Z) / (3 Z^2 + 4 A) | -3 |

Their full hex values are in
`curve_test/fixture_data/bls48-581-hash-to-g1.json`.

## Rationale

**Why SVDW instead of simplified SWU.** Simplified SWU needs A B != 0. Since
A = 0 here, it would have to run on an isogenous curve E' with A' B' != 0,
followed by the isogeny map, as RFC 9380 does for BLS12-381 with an
11-isogeny. We know of no published isogeny for BLS48-581, and finding one
was out of scope for the prototype. SVDW works on any short Weierstrass
curve, at the cost of a few extra field operations per map. That cost is
small next to a BBS operation: hashing takes about 4 ms here, while a
pairing product takes about 90 ms.

**Why k = 256 and SHAKE256.** The target is the 256-bit security level.
expand_message_xof with SHAKE256 supports k = 256 and matches the BBS
SHAKE-256 ciphersuites. With expand_message_xmd, RFC 9380 requires
b_in_bytes >= 2k / 8, so SHA-256 would not qualify, but SHA-512 would.

**Why h_eff = 1 - chi.** RFC 9380 permits clearing the cofactor with any
h_eff that maps E(GF(p)) onto G1 (Section 7). For BLS families with
k = 0 mod 6, the cofactor (x - 1)^2 / 3 has structure
Z/((x - 1)/3) x Z/(x - 1), so multiplying by x - 1 clears it
[EHGP22, Theorem 2]. For BLS48-581 that cofactor is exactly
h = (chi - 1)^2 / 3. Since r does not divide 1 - chi, multiplying by
1 - chi is a bijection on G1, and the h-part goes to O.

- **Precedent:** this follows RFC 9380's choice of h_eff = 1 - z for
  BLS12-381 G1, which rests on the same structure.
- **Cost:** 1 - chi = 0x140000382 has 33 bits, against 64 for h.
- **Sign:** 1 - chi (positive), not chi - 1, matching the BLS12-381
  convention. The two give P and -P, so the sign is part of the suite.
- **Numbers:** for 40 points from the map, [1 - chi] cleared the cofactor
  every time, and 27 of them needed the full 1 - chi rather than
  (1 - chi)/3. The tests repeat this check on 20 points.

## Exceptional inputs

The map can output the 2-torsion point (-1, 0), because g(-1) = 0 and
c2 = -1. This happens for exactly three inputs, u = 0, 1/3 and -1/3:

- For u = 0, x1 = c2 = -1.
- For u^2 = 1/c1 = 1/9, tv1 or tv2 is zero, so inv0 gives tv3 = 0 and
  again x1 = -1.
- u^2 = -1/9 would also qualify, but -1 is not a square mod p (p = 3 mod 4).

This agrees with RFC 9380, which allows the map to return any point of E.
Cofactor clearing removes it, because h_eff = 1 - chi is even.
hash_to_field reaches these inputs only with negligible
probability, about 3/p.

However, implementations may represent points only as members of
prime-order groups. noble-curves, for example, rejects points with y = 0.
Such implementations must handle the case explicitly. Ours drops a
2-torsion map output before adding the two map outputs, which gives the
same result after cofactor clearing because h_eff (T + Q) = h_eff Q for
2-torsion T and even h_eff.

## What has been checked

- **The generic SVDW code** (`lib/curves/svdw.js`) reproduces the
  gnark-crypto BN254 vectors for `BN254G1_XMD:SHA-256_SVDW_RO_` at every
  stage: u0, u1, Q0, Q1 and P. RFC 9380 has no SVDW vectors of its own.
- **For BLS48-581:**
  - find_z_svdw gives Z = 2;
  - c3^2 = -108 with sgn0(c3) = 0;
  - map outputs satisfy the curve equation and sgn0(y) = sgn0(u);
  - hash outputs are in G1, checked with [r - 1] P = -P;
  - the exceptional inputs map to (-1, 0), and encode(0, u1) equals
    h_eff * map(u1);
  - [1 - chi] clears the cofactor of map outputs, while (1 - chi)/3 does
    not always.
- **Test vectors:** regression vectors for the RFC 9380 test messages ("",
  "abc", "abcdef0123456789", "q128_...", "a512_...") with
  DST `QUUX-V01-CS02-with-BLS48581G1_XOF:SHAKE-256_SVDW_RO_` are in
  `curve_test/fixture_data/bls48-581-hash-to-g1.json`. They list u0, u1, Q0,
  Q1, P and the compressed P. **These are produced by this implementation
  only.** A second, independent implementation should confirm them before
  anyone relies on them.

## Not done

- **Constant time.** The implementation is not constant time. It uses
  is_square and sqrt directly, not the straight-line version in RFC 9380
  Appendix F.1. For BBS the hashed inputs are public (generator seeds), but
  pseudonym context identifiers may need more care.
- **No isogeny or SSWU alternative was explored.**

## Questions for reviewers

1. **Map choice.** Is SVDW acceptable for a standard, or should we find a
   low-degree isogeny E' -> E with A' B' != 0 and use simplified SWU, as
   RFC 9380 does for BLS12-381 and secp256k1?
2. **Effective cofactor.** Do you agree with h_eff = 1 - chi, including
   its sign, on the strength of [EHGP22, Theorem 2]? See "Why h_eff =
   1 - chi" above.
3. **Hash and security parameter.** Is k = 256 with SHAKE256 right for this
   curve? Should we also define an XMD:SHA-512 variant?
4. **Naming.** Is `BLS48581G1_XOF:SHAKE-256_SVDW_RO_` a sensible suite ID
   (RFC 9380, Section 8.10 conventions)?
5. **Exceptional inputs.** Should the specification call out the (-1, 0)
   outputs (u in {0, 1/3, -1/3}) for implementers, as we did above?

## Decisions

| Date | Decision | Reason |
|---|---|---|
| 2026-12-05 | h_eff = 1 - chi (was h) | Proven by [EHGP22, Theorem 2]; follows RFC 9380's BLS12-381 G1 convention; 33-bit instead of 64-bit multiplication. Changes every hash output, so the regression vectors were regenerated. |

## References

- [EHGP22] Y. El Housni, A. Guillevic, T. Piellard, "Co-factor clearing and
  subgroup membership testing on pairing-friendly curves", AFRICACRYPT
  2022, IACR ePrint 2022/352. Theorem 2 covers cofactor clearing;
  Propositions 8 and 9 cover the G1 and G2 membership tests for BLS48,
  which the prototype uses to decode points.
- [Sco21] M. Scott, "A note on group membership tests for G1, G2 and GT on
  BLS pairing-friendly curves", IACR ePrint 2021/1130.
- RFC 9380, "Hashing to Elliptic Curves".

## Related parameters (for context)

On the BBS side, hash_to_scalar would use
expand_len = ceil((518 + 256) / 8) = 97 bytes per scalar with
expand_message_xof and SHAKE256. Generators and P1 are derived exactly as
in the core BBS draft (Sections 4.1.1 and 6.1), using this hash to G1.
G1 points are 73 bytes and scalars 65 bytes.

## Reproducing

Code: `lib/curves/svdw.js` (generic SVDW and hash_to_curve) and
`lib/curves/bls48-581.js` (the suite). Tests: `npx mocha curve_test/svdw.js`.
