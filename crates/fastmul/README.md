# provasm-fastmul

Formally verified assembly for multiplication, squaring and Montgomery reduction of fixed sizes, as Rust functions. Building it needs no C compiler and no assembler.

The code is the `fastmul` family of [s2n-bignum](https://github.com/awslabs/s2n-bignum) at commit `67f472f3217d5b734e1e7a05d4cbc1477e7eec38`. The s2n-bignum authors do not maintain this crate.

The status is experimental, and the interface will change.

## Routines

| Architecture | Routines | Safe function | Timing and bounds proof |
|---|---|---|---|
| `aarch64` | 18 | 17 | 5 |
| `x86_64` | 17 | 17 | 0 |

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
