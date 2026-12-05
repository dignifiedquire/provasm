# provasm-test-support

Reference arithmetic and test strategies for the tests of the provasm crates. The crate is
published so that the tests of each provasm crate build from crates.io. It is not meant for
other uses, and its interface changes without notice.

| Item | Purpose |
|---|---|
| `number`, `pack`, `unpack` | Convert between arrays of 64-bit words and `num_bigint::BigUint`. |
| `words`, `below` | `proptest` strategies for word arrays and for numbers below a modulus. |
| `Curve`, `Point` | NIST P-256, P-384, P-521, secp256k1 and SM2 with the group law in affine coordinates. |

## Minimum supported Rust version

Rust 1.88.

## Licence

Licensed under either of Apache-2.0 or MIT, at your option.
