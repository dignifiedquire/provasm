# provasm-aes-gcm

Assembly for AES-GCM encryption and decryption, as Rust functions. Building it needs no C compiler and no assembler.

The `aarch64` code is formally verified. The `x86_64` code is not verified at the level of machine code, and a part of it has no proof at all: see "Code without a proof of its machine code".

The `aarch64` code is the `aes_gcm` family of [s2n-bignum](https://github.com/awslabs/s2n-bignum) at commit `67f472f3217d5b734e1e7a05d4cbc1477e7eec38`. The s2n-bignum authors do not maintain this crate.

The status is experimental, and the interface will change.

## Routines

| Architecture | Routines | Safe function | Timing and bounds proof |
|---|---|---|---|
| `aarch64` | 4 | 0 | 4 |
| `x86_64` | 33 | 0 | 0 |

## Code without a proof of its machine code

On `x86_64` this crate holds assembly from two other projects. No theorem is about its
machine code, and every function is `unsafe`.

| Module | Functions | Source | Licence | Assurance |
|---|---|---|---|---|
| `x86_64::raw` | 9 | Vale, from hacl-packages at commit `05c3d8fb321ed65e3db3a6a8b853019e86fb40a2` | `MIT OR Apache-2.0` | F\*/Vale proof at model level: correctness, memory safety, secret independence; printer and assembler trusted |
| `x86_64::unproved` | 24 | Linux at commit `c03c1a14507dfaf8b856c2608f9ac216021fc222` | `Apache-2.0 OR BSD-2-Clause` | No proof. Tested against Wycheproof and NIST CAVP here; deployed in Linux |

- **Vale.** The proof is written in F\* and is about a model of the instructions. Vale
  prints the assembly text from that model, and the printer and the assembler are trusted.
  The proof holds under conditions on the arguments, such as a correct key schedule, and the
  documentation of each function lists them. A Rust caller stands in for the verified C
  code of EverCrypt, and no proof covers that caller.
- **Linux.** The code has no proof. The tests of this crate run it against the Wycheproof and
  NIST CAVP vectors on CPUs having the extensions, and the Linux kernel uses the same
  source. No tool has checked here that its timing is independent of secrets.
- **Machine code.** The checker assembles the vendored source with clang and with the GNU
  assembler and compares the built code with each result. Alignment directives inside the
  code are left out on both sides, because the padding depends on the address of the
  function. For clang the checker marks the Vale instructions where LLVM would swap two
  operands, as the generated code does.
- **Landing pads.** These functions do not start with `endbr64`, unlike the s2n-bignum
  ones.

The functions without any proof are those of `x86_64::unproved`:

- `aes_gcm_precompute_aesni`
- `aes_gcm_aad_update_aesni`
- `aes_gcm_enc_update_aesni`
- `aes_gcm_dec_update_aesni`
- `aes_gcm_enc_final_aesni`
- `aes_gcm_dec_final_aesni`
- `aes_gcm_precompute_aesni_avx`
- `aes_gcm_aad_update_aesni_avx`
- `aes_gcm_enc_update_aesni_avx`
- `aes_gcm_dec_update_aesni_avx`
- `aes_gcm_enc_final_aesni_avx`
- `aes_gcm_dec_final_aesni_avx`
- `aes_gcm_precompute_vaes_avx2`
- `aes_gcm_aad_update_vaes_avx2`
- `aes_gcm_enc_update_vaes_avx2`
- `aes_gcm_dec_update_vaes_avx2`
- `aes_gcm_enc_final_vaes_avx2`
- `aes_gcm_dec_final_vaes_avx2`
- `aes_gcm_precompute_vaes_avx512`
- `aes_gcm_aad_update_vaes_avx512`
- `aes_gcm_enc_update_vaes_avx512`
- `aes_gcm_dec_update_vaes_avx512`
- `aes_gcm_enc_final_vaes_avx512`
- `aes_gcm_dec_final_vaes_avx512`

The sections below describe the s2n-bignum routines.

[`MANIFEST.md`](MANIFEST.md) lists every routine with its proof status.

## Interface

- **Raw functions.** `<arch>::raw::<routine>` has the interface of the assembly: pointers
  and lengths. It is `unsafe`, and its conditions are those of the upstream theorem.
- **Safe functions.** `<arch>::<routine>` takes references to arrays of the proved lengths
  and alignments. It does not check conditions on values; outside them the result is
  unspecified.
- **CPU tokens.** The safe function of a routine needing a CPU extension takes a token.
  Only run-time detection or an `unsafe` constructor produces one. A raw function takes
  none, and its caller must know that the CPU has the extension.

## What the proofs cover

The upstream proofs are written in HOL Light and are about bytes of machine code. A checker
in the repository confirms that the compiler emits those bytes for every routine. Where a
proof loads its bytes from an object file, the checker assembles the upstream source and
compares with that. The manifest marks these routines. Every routine has a theorem stating
its result; the table above counts those with a theorem stating constant time and memory
safety as well.

The safe functions, the tables and the CPU detection are ordinary Rust code. Tests cover
them, proofs do not.

## Minimum supported Rust version

Rust 1.88.

## Licence

The Rust code is licensed under either of Apache-2.0 or MIT, at your option. The assembly
comes from s2n-bignum; every generated file keeps the upstream header with its copyright
notice and licence identifier.

The `x86_64` assembly comes from two other sources. The Vale file of hacl-packages has no
header, and the licence of that repository covers it: MIT or Apache-2.0, with the notice
"Copyright (c) 2022 Cryspen Sarl". The Linux files are offered under Apache-2.0 or
BSD-2-Clause, with the notice "Copyright 2024 Google LLC" or "Copyright 2025 Google LLC". Every
generated file states the notice of its source, and `thirdparty` holds the sources and
their licence texts.
