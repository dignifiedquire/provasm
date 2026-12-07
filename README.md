# provasm

Formally verified assembly for cryptography, as Rust crates that build without a C compiler
or an assembler.

The code and its proofs come from [s2n-bignum](https://github.com/awslabs/s2n-bignum). The
crates here are maintained independently of it.

One crate also holds code from other sources, with less assurance: the `x86_64` part of
`provasm-aes-gcm`. See [Code without a proof of its machine code](#code-without-a-proof-of-its-machine-code).

The status is experimental. Nothing is published, and the interface will change.

## Crates

| Name | Content | s2n-bignum family | MSRV |
|---|---|---|---|
| [`provasm-aes-gcm`](crates/aes-gcm) | AES-GCM encryption and decryption. The `x86_64` code is not from s2n-bignum, and a part of it has no proof | `aes_gcm` | 1.88 |
| [`provasm-aes-xts`](crates/aes-xts) | AES-XTS encryption and decryption, aarch64 only | `aes-xts` | 1.88 |
| [`provasm-bigint`](crates/bigint) | Integer arithmetic of any length | `generic` | 1.88 |
| [`provasm-curve25519`](crates/curve25519) | Curve25519 field, scalar and point arithmetic | `curve25519` | 1.88 |
| [`provasm-fastmul`](crates/fastmul) | Multiplication, squaring and Montgomery reduction of fixed sizes | `fastmul` | 1.88 |
| [`provasm-k256`](crates/k256) | secp256k1 field, scalar and point arithmetic | `secp256k1` | 1.88 |
| [`provasm-keccak`](crates/keccak) | The 1600-bit Keccak permutation | `sha3` | 1.88 |
| [`provasm-p256`](crates/p256) | NIST P-256 field, scalar and point arithmetic | `p256` | 1.88 |
| [`provasm-p384`](crates/p384) | NIST P-384 field, scalar and point arithmetic | `p384` | 1.88 |
| [`provasm-p521`](crates/p521) | NIST P-521 field, scalar and point arithmetic | `p521` | 1.88 |
| [`provasm-ml-dsa`](crates/ml-dsa) | ML-DSA polynomial arithmetic | `mldsa` | 1.88 |
| [`provasm-ml-kem`](crates/ml-kem) | ML-KEM polynomial arithmetic | `mlkem` | 1.88 |
| [`provasm-sm2`](crates/sm2) | SM2 field, scalar and point arithmetic | `sm2` | 1.88 |
| [`provasm-core`](crates/core) | Types shared by the crates above | none | 1.88 |
| [`provasm-test-support`](crates/test-support) | Reference arithmetic for the tests | none | 1.88 |

These are all families of s2n-bignum.

## Code without a proof of its machine code

s2n-bignum has no AES-GCM for `x86_64`. `provasm-aes-gcm` takes it from two other sources,
and no theorem is about the machine code of either. Every function is `unsafe`.

| Module | Functions | Source | Assurance |
|---|---|---|---|
| `provasm_aes_gcm::x86_64::raw` | 9 | Vale, the tool of HACL\*, from [hacl-packages](https://github.com/cryspen/hacl-packages) | A proof in F\* about a model of the instructions: correctness, memory safety and secret independence. The printer of the assembly text and the assembler are trusted. |
| `provasm_aes_gcm::x86_64::unproved` | 24 | [Linux](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git) `arch/x86/crypto/aes-gcm-*.S` | No proof. Tested here against the Wycheproof and NIST CAVP vectors, and deployed in Linux. |

The 24 functions without any proof are `aes_gcm_precompute_*`, `aes_gcm_aad_update_*`,
`aes_gcm_enc_update_*`, `aes_gcm_dec_update_*`, `aes_gcm_enc_final_*` and `aes_gcm_dec_final_*`,
each with the endings `aesni`, `aesni_avx`, `vaes_avx2` and `vaes_avx512`. The
[README of the crate](crates/aes-gcm/README.md) and its manifest state the assurance of each
routine. The checker compares the built code of these functions with objects assembled from
the vendored sources.

## What it provides

- **The proved machine code.** Each routine is a Rust naked function holding the upstream
  assembly. A checker confirms that the compiler emits the same bytes the upstream proofs
  are about.
- **Raw functions.** `raw::<routine>` has the interface of the assembly: pointers and
  lengths. It is `unsafe`, and its documentation lists the conditions of the upstream
  theorem. Where the generator did not read every condition, the list is marked incomplete.
- **Safe functions.** Most routines also have a function taking references to arrays of the
  proved lengths and alignments. The crate supplies the constant tables the routines read.
- **CPU tokens.** A routine needing a CPU extension takes a token. Only run-time detection
  or an `unsafe` constructor produces one.

## Coverage

| Crate | aarch64 | x86_64 |
|---|---|---|
| `provasm-aes-gcm` | 4 routines | 33 routines, none from s2n-bignum |
| `provasm-aes-xts` | 2 routines | none |
| `provasm-bigint` | 74 routines | 71 routines |
| `provasm-curve25519` | 50 routines | 50 routines |
| `provasm-fastmul` | 18 routines | 17 routines |
| `provasm-k256` | 32 routines | 32 routines |
| `provasm-keccak` | 8 routines | 2 routines |
| `provasm-ml-dsa` | 17 routines | 19 routines |
| `provasm-ml-kem` | 10 routines | 12 routines |
| `provasm-p256` | 48 routines | 48 routines |
| `provasm-p384` | 44 routines | 44 routines |
| `provasm-p521` | 35 routines | 35 routines |
| `provasm-sm2` | 32 routines | 32 routines |

The `MANIFEST.md` of each crate lists its routines with their proof status.

A routine taking a length gets a safe function whose array lengths are const parameters.
A length the theorem states as a multiple of another is an array of arrays, such as
`&mut [[u64; K]; 3]`. Where the theorem states a size or a bound the generator
does not infer, only the raw function exists; the manifests show which routines these are.

## What the proofs cover

The upstream proofs are written in HOL Light and are about bytes of machine code.

- **Functional proof.** Every routine has a theorem stating its result under conditions on
  its arguments.
- **Timing and bounds proof.** About a quarter of the routines also have a theorem stating
  constant time and that every memory access, reads included, stays in the arguments and the
  stack. The manifest shows which.
- **Reads.** A functional theorem bounds what a routine writes and states its result. It does
  not bound what the routine reads, because a read changes no state in the model. For the
  safe functions without a timing and bounds theorem, a generated test (`tests/reads.rs` in
  each crate) calls the function with every argument placed directly before, and then
  directly after, inaccessible memory, so a read outside an argument faults. That is a test
  over the inputs it tries, not a proof.
- **Table addresses.** Fourteen `provasm-curve25519` routines refer to a table by address. Their
  theorems hold for any address the instruction can reach, and the linker fails otherwise.
- **Object files.** Thirteen aarch64 proofs load their bytes from the object file the
  upstream build makes. The checker assembles the upstream source and compares the built
  code with the result. It uses clang by default and the cross compiler in `REFERENCE_CC`
  if set. CI runs both clang and the GNU assembler, the one the upstream build uses.
- **Not covered.** The safe functions, the tables as Rust statics, and the CPU detection
  are ordinary Rust code. Tests cover them, proofs do not.

A safe function guarantees the lengths and alignments the theorem asks for, and that no
output overlaps another argument. A routine gets one only if no input value falls outside
its proof: either it has a timing and bounds theorem, or its functional theorem puts no
condition on the values in the caller's buffers. Otherwise only the raw function exists. In
the second case the writes and the result are proved for every input, and the reads are
tested, as said above. A safe function does not check conditions on values, such as a bound
on coefficients. For seven ML-DSA functions the proof does not cover two inputs that
overlap. References cannot rule this out, and the documentation of each function carries
the warning. Outside those conditions the result is unspecified.

## Example

```rust
use provasm_ml_dsa::Aligned32;

let mut polynomial = Aligned32([-1_i32; 256]);

#[cfg(target_arch = "aarch64")]
provasm_ml_dsa::aarch64::mldsa_caddq(&mut polynomial.0);

#[cfg(target_arch = "x86_64")]
if let Some(cpu) = provasm_ml_dsa::Avx2::detect() {
    provasm_ml_dsa::x86_64::mldsa_caddq(&mut polynomial, cpu);
}

assert_eq!(polynomial.0[0], 8_380_416);
```

## Layout

| Path | Content |
|---|---|
| `crates/<name>/` | A crate. Its `src`, `README.md` and `MANIFEST.md` are generated; `Cargo.toml` and `tests` are not. |
| `crates/core/` | `provasm-core`, written by hand. |
| `gen/` | The generator and the checker. |
| `thirdparty/s2n-bignum` | The upstream sources and proofs, as a pinned submodule. |
| `thirdparty/hacl-packages`, `thirdparty/linux` | The `x86_64` AES-GCM sources of Vale and Linux, as copies of single files with their checksums. |
| `gen/include` | The three macros the Linux files take from a kernel header. |

## Working on it

The tasks need [cargo-make](https://crates.io/crates/cargo-make) and
[cargo-nextest](https://nexte.st).

| Task | Command |
|---|---|
| Regenerate the library sources | `cargo run -p provasm-gen -- generate .` |
| Compare the built bytes with the proved bytes | `cargo run -p provasm-gen -- check .` |
| Format | `cargo make format` |
| Lint | `cargo make clippy` |
| Test | `cargo make test` |

The checker builds every generated crate for three aarch64 and three x86_64 targets: Linux, macOS and Windows. Install
them with `rustup target add`. The checker also needs clang. With `REFERENCE_CC` set to a
compiler using the GNU assembler, it assembles its reference objects with that one.

## Licence

The code written for this repository is licensed under either of
[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

The assembly comes from s2n-bignum. It offers each file under several licences. Every
generated file keeps the upstream header with its copyright notice and licence
identifier. Upstream files offered under Apache-2.0 only are left out, and the manifest
lists them.

The `x86_64` AES-GCM assembly comes from hacl-packages, under MIT or Apache-2.0, and from
Linux, under Apache-2.0 or BSD-2-Clause. [`thirdparty/hacl-packages`](thirdparty/hacl-packages)
and [`thirdparty/linux`](thirdparty/linux) hold the files, their checksums and their licence
texts, and every generated file states the notice of its source.
