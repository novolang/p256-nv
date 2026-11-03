# Changelog

Every published version, newest first. This file is on the publish
allow-list, so it travels with the package: it is the only thing a
consumer deciding whether to upgrade can read.

## 0.1.1 — 2026-11-03

This release requires novo 0.23.0 or later.

## 0.1.0 — 2026-10-29

Bodies for the whole interface, and ECDSA. `stability = "experimental"`
and the toolchain floor is `novo >= 0.22.0`.

### Added

- `secret_key_from_bytes`, `public_key_from_bytes`, `public_key_bytes`,
  `secret_key_bytes`, `key_pair_from_secret`, `key_pair_from_random`,
  `validate`, `ecdh` and `KeyError.message`, after FIPS 186-4 D.1.2.3.
  The point arithmetic is the complete projective formulas of Renes,
  Costello and Batina (Eurocrypt 2016, algorithms 4 and 6) over
  Montgomery multiplication on ten 28-bit limbs; the scalar
  multiplication does the same work for every scalar.
- **`ecdsa_sign` and `ecdsa_verify`**, new: ECDSA over a 32-byte digest
  with the nonce of RFC 6979 (HMAC-SHA-256), signatures as the 64-byte
  `r || s` that JWS ES256 uses. `DIGEST_BYTES` and `SIGNATURE_BYTES` are
  the two new constants. This adds the `crypto-nv` dependency, for the
  HMAC. The 0.0.2 README said there was no ECDSA; jwt-nv's ES256 needs
  it and nothing else on the grid has it.
- `src/p256mod.nv`, `src/p256pt.nv` and `src/p256const.nv`: the
  arithmetic and the curve's numbers. Not part of the interface.
- Tests against OpenSSL, RFC 6979 appendix A.2.5 and Python integers,
  with the generators in `tests/generate/`, and against the 262 valid
  and invalid cases of Project Wycheproof's
  `ecdsa_secp256r1_sha256_p1363_test.json`
  (`tests/p256_wycheproof_tests.nv`, `tests/generate/gen_wycheproof.py`).

### Changed

- `key_pair_from_random` uses the first 32 bytes as the candidate scalar
  and refuses one outside `1 ..= n-1`; the 0.0.2 comment said the bytes
  were reduced. Fewer than 32 bytes is `BadLength`.
- `(0, 0)` is read as the encoding of the point at infinity, and
  `validate` answers `PointAtInfinity` for it.
- The embedded probe is removed: byte lists are outside the embedded
  tier.

## 0.0.2 — 2026-09-10

- **Toolchain floor is 0.8.9**: the bodies and signatures use what 0.8.9 added (`todo()`, a bound effect parameter, the four layers), and the manifest says so instead of letting an older toolchain fail on an undefined function.  No signature changed.

## 0.0.1 — 2026-09-09

The **interface**, before anyone implements it. Every signature, every
type and every effect row is published; every body is `todo()`, and the
release is stamped `NOT IMPLEMENTED — interface only`. Adding this
package works and calling it panics.

- `PublicKey`, `SecretKey`, `KeyPair` and the `KeyError` enum that says
  why a key was refused.
- `secret_key_from_bytes`, `public_key_from_bytes`, `public_key_bytes`,
  `secret_key_bytes`, `key_pair_from_secret`, `key_pair_from_random`,
  `validate` and `ecdh` — the P-256 surface LE Secure Connections needs
  and nothing else.
- Every function is `[]`. Entropy arrives as an argument to
  `key_pair_from_random`, which is what keeps the package `core` and
  what lets the same code run on a pairing peripheral.

Two things a reader should know before depending on it. The
implementation it will be ported from — `crypto-ble-ecc`'s
`prims/p256.nv` — is field arithmetic only and has no point operations
at all, so `0.1.0` is a bigger step than a port. And
`tests/embedded_probe.nv` does not build today: the `Error` trait is
absent from the prelude at `@tier(embedded)`, so `Result<T, KeyError>`
cannot be spelled for a device. That is an open toolchain defect
(`result-is-unusable-at-tier-embedded-no-error-trait`) and the
signatures keep the `Result` rather than retreating around it.
