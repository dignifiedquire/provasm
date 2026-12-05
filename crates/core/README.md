# provasm-core

Types shared by the provasm crates. A crate using one of them re-exports it, so this crate
is seldom a direct dependency.

| Type | Purpose |
|---|---|
| `Aligned32<T>` | A value at a 32-byte boundary, the alignment the AVX2 routines ask of their arguments. |
| `Adx` | Shows that an `x86_64` CPU has ADX and BMI2. |
| `Avx2` | Shows that an `x86_64` CPU has AVX2 and the older extensions the routines use with it. |
| `Aes` | Shows that an `aarch64` CPU has the AES and PMULL instructions. |
| `Sha3` | Shows that an `aarch64` CPU has the SHA-3 instructions. |

`detect` returns a token after looking at the CPU. The `unsafe` constructor `new_unchecked`
returns one without looking.

## Minimum supported Rust version

Rust 1.88.

## Licence

Licensed under either of Apache-2.0 or MIT, at your option.
