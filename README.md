# p256-nv

## What this is

The NIST P-256 curve — secp256r1, prime256v1 — as much of it as
Bluetooth LE Secure Connections needs: a key pair from random bytes the
caller supplies, ECDH down to the shared X coordinate, and the
public-key validation that stands between a pairing peripheral and the
invalid-curve attack.  It also signs and verifies ECDSA over the curve,
with the nonce of RFC 6979, because JWT's ES256 and WebAuthn need that and
nothing else on the grid offers it.

It is deliberately not a general elliptic-curve library.  There is no
other curve and no SEC1 point compression, and ECDSA signs a 32-byte
digest the caller has computed.  A package that has one job and one
dependency, for the HMAC of the nonce, is one a firmware author can read
in an afternoon.

## Adding it, and checking it

```bash
novo pkg add p256-nv        # into your novo.toml
novo pkg build              # type- and effect-check the package
novo test tests --isolate   # one verdict per test
```

## Example

```novo
use p256

// The 32 bytes come from the host — an nRF52 RNG peripheral,
// /dev/urandom, a DRBG.  This package never asks for them itself.
fn pair(entropy: [u8], peer_x: [u8], peer_y: [u8]) -> ?[u8]
    match p256.key_pair_from_random(entropy)
        Err(_) => None
        Ok(me) =>
            match p256.public_key_from_bytes(peer_x, peer_y)
                Err(_)   => None
                Ok(peer) =>
                    match p256.ecdh(me.secret, peer)
                        Err(_)  => None
                        Ok(dh)  => Some(dh)
```

`dh` is the 32-byte DHKey that Core Vol 3 Part H § 2.3.5.6.1 hands to
f5.  f5 itself lives in [smp-nv](../smp-nv), for the reason below.

Signing and verifying take a digest, so the hash is the caller's choice
of hash and the package never sees the message:

```novo
use p256

fn sign_digest(sk: SecretKey, digest: [u8]) -> ?[u8]
    match p256.ecdsa_sign(sk, digest)
        Err(_)  => None
        Ok(sig) => Some(sig)    // 64 bytes, r then s, big-endian
```

## The layer, and why

`core`.  Every function is arithmetic over bytes the caller already
holds: nothing is read, nothing is written, no clock is consulted, and —
the one that decides the layer — **no randomness is drawn**.  A key pair
needs entropy, and entropy is a `[rand]` effect that belongs to the
host; so `key_pair_from_random` takes the bytes as an argument and this
package's whole surface stays `[]`.  That is what lets the same code run
on a peripheral's pairing path with no operating system under it.

The public functions take and return byte lists, which the embedded tier
does not admit, so the registry lists no embedded tier for `p256`.  Hosts
and firmware on a system tier use it as is.

**Timing.**  The arithmetic is written so that its work does not depend on
a secret: every field operation is a fixed sequence of limb operations
with masks in place of branches, the point formulas are the complete ones
(no case is branched on), and the scalar multiplication runs 256 rounds
of one doubling and one addition whatever the scalar.  Nothing here has
been measured on a device for leaks of the kind a power trace shows; the
claim is about the control flow and the memory accesses of the source.

## The load-bearing interface

`KeyError`, and specifically its `NotOnCurve` variant.

```novo
pub enum KeyError
    BadLength(got: Int, want: Int)
    ScalarOutOfRange
    NotOnCurve
    PointAtInfinity
```

Everything else here follows from one decision: **`ecdh` validates the
peer's key itself and refuses, rather than offering validation as a
separate call a caller may skip.**  Scalar multiplication against a
point that is not on the curve leaks the local private key over a
handful of pairings — CVE-2018-5383, which is the Bluetooth pairing
vulnerability that this check is the answer to — and an API that lets a
caller forget is an API that will be forgotten.

So the split is: `public_key_from_bytes` checks the widths and nothing
else, because a PDU parser wants to know it has 64 bytes before it
spends a field inversion; `validate` answers the curve question on
demand for a caller that wants it early; and `ecdh` asks it again
regardless.  Asking twice costs one curve-equation evaluation and is
worth it.

## Where f4, f5, f6 and g2 live, and why not here

In [smp-nv](../smp-nv), not here and not in
[crypto-nv](../crypto-nv).  Three shelves, one rule — **a function goes
where its specification is**:

- **crypto-nv** takes the primitives that any protocol could call and
  that a standards body outside Bluetooth defines: AES-128 (FIPS 197),
  AES-CMAC (RFC 4493), SHA-256 (FIPS 180-4).  Nothing about them is
  Bluetooth's.
- **p256-nv** takes the curve (FIPS 186-4 D.1.2.3).  Also not
  Bluetooth's: the same arithmetic serves TLS and JWT ES256, which is
  why `jwt-nv` depends on this package too.
- **smp-nv** takes f4, f5, f6, g2, h6, h7, c1, s1 and ah.  Every one of
  them is defined in Core Vol 3 Part H § 2.2 and used by nothing outside
  Bluetooth pairing.  They are AES-CMAC compositions with
  Bluetooth-specific key IDs, salts and byte orders; putting them in a
  general crypto package would be filing the Bluetooth spec under
  cryptography.

The dividing question is not "is it cryptography" — all of it is — but
"would a reader who has never opened the Bluetooth Core Specification
have any use for this function".  For AES-CMAC, yes.  For `f5`, no.

## How it is checked

Every expected value comes from OpenSSL (through the Python
`cryptography` package), except the deterministic ECDSA signatures.
Those come from a transcription of RFC 6979 that the generator first
checks against the two signatures RFC 6979 appendix A.2.5 publishes for
P-256 with SHA-256 (`sample` and `test`) and against OpenSSL's verifier.
The integer reference of the point formulas, in
`tests/generate/reference.py`, is checked against OpenSSL's public key
for every scalar before the scalar is written down. The numbers in
`src/p256const.nv` are checked against the curve OpenSSL reports by
`tests/generate/consts.py`.

- `tests/p256_reference_tests.nv` holds 40 key pairs (the scalars 1, 2, 3,
  n-1, n-2, 2^255, 2^128, 2^32-1 and (n-1)/2, and 31 random ones), 32 ECDH
  results, 20 validation verdicts, 57 deterministic signatures (including
  digests at n-1, n, n+1 and 2^256-1) and 145 verification verdicts on
  signatures made by OpenSSL with its own nonce, their high-`s` twins, and
  tampered copies.
- `tests/p256mod_tests.nv` holds the Montgomery arithmetic modulo p and
  modulo n against Python integers.
- `tests/p256_api_tests.nv` holds the refusals, the copies, the messages,
  and the one signature whose verification sum is the point at infinity.

`novo publish --dry-run` measures coverage of `src/`; four regions are
excused with a reason where they sit in `src/p256.nv`: the two
`PointAtInfinity` returns that a validated point and an in-range scalar
cannot reach, and the retry of a rejected RFC 6979 candidate, which
happens about once in 2^32 signatures.

## Status

Implemented, `experimental`.  Every function in the interface has a body,
and `ecdsa_sign` and `ecdsa_verify` are new in 0.1.0.

