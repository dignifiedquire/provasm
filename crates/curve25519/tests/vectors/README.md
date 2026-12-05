# Test vectors

The files here are byte-for-byte copies from [Project Wycheproof](https://github.com/C2SP/wycheproof)
at commit `90e36738d5898fa2e0cdaaa1ec83e774789c42d6`, under the Apache-2.0 license in `LICENSE`.
`cargo make vectors-check` compares each one with the submodule `thirdparty/wycheproof` and with the
checksums below.

| File | Source path | SHA-256 |
| --- | --- | --- |
| `x25519_test.json` | `testvectors_v1/x25519_test.json` | `3ef1889c8f2c86119faf4f47a12eac64a2d95d45224ff0f41703e707ba1657c5` |
| `x25519_jwk_test.json` | `testvectors_v1/x25519_jwk_test.json` | `cadfc6242ca18b8a2cb42eeed128825bcfd0b7ff171abc9eac85362c120705c7` |
| `LICENSE` | `LICENSE` | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

## Vectors the tests run

The four `x25519` routines compute the function of RFC 7748 for every input: they ignore the top
bit of the point, reduce a non-canonical point, and return zero for a point of low order without
the zero check of section 6.1 of the RFC. Every vector of `x25519_test.json` states the result of
that function, so the tests run all 518 (265 `valid`, 253 `acceptable`) and require the stated
shared secret, including the flags `Twist`, `NonCanonicalPublic`, `LowOrderPublic`,
`SmallPublicKey` and `ZeroSharedSecret`.

Each private key of `x25519_jwk_test.json` is a JSON Web Key holding the secret scalar `d` and its
public key `x`. The four `x25519base` routines must compute `x` from `d` for all 531 of them. The
13 vectors marked `invalid` have a malformed peer key only, which these tests do not read.

## Standard vectors

- `x25519_test.json` holds the two single-iteration vectors of section 5.2 of RFC 7748 as test
  cases 100 and 101, with the scalars already clamped.
- Both files hold the Diffie-Hellman example of section 6.1 of RFC 7748 as test case 102 (comment
  `RFC 8037, Section A.6`). The JSON Web Key of that case carries Alice's public key, the
  `x25519base` vector the tests held as a hand-typed constant before.
