# Files from Linux

The files in this directory are byte-for-byte copies from
[Linux](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git) at commit
`c03c1a14507dfaf8b856c2608f9ac216021fc222`, the tag `v7.3`. Each keeps its path in the
repository. `cargo make sources-check` compares each one with the checksums below.

| File | SHA-256 | Licence |
| --- | --- | --- |
| `arch/x86/crypto/aes-gcm-aesni-x86_64.S` | `10660f4490abe56297594dfcb9ff63bd50f8f5c1a62a2cd77c5b9c275829c670` | `Apache-2.0 OR BSD-2-Clause` |
| `arch/x86/crypto/aes-gcm-vaes-avx2.S` | `909bf9c8ca7023d417781e7bc192604d25fb02cf5dec6778b23a5fe2980fb21e` | `Apache-2.0 OR BSD-2-Clause` |
| `arch/x86/crypto/aes-gcm-vaes-avx512.S` | `fdbc297d2c07176a2ceb3c163e99cc6a2d21277678f0bf92f57288cd5adfff9e` | `Apache-2.0 OR BSD-2-Clause` |

## Licence

Each file states its licence in its first line, `SPDX-License-Identifier: Apache-2.0 OR
BSD-2-Clause`, and repeats both licences in full below it. The copyright notices are "Copyright
2024 Google LLC" for the first and the third file and "Copyright 2025 Google LLC" for the second.
Every Rust file generated from one of them keeps the whole header.

## Not copied

The kernel is not a submodule, and no file under the GPL is copied.

- `arch/x86/crypto/aesni-intel_glue.c` (`GPL-2.0-or-later`) declares the routines in C and holds
  the key structures and the CPU checks. The generator takes the prototypes from the comments of
  the three assembly files, which state them in full.
- `include/linux/linkage.h` and the headers it includes (`GPL-2.0`) define `SYM_FUNC_START`,
  `SYM_FUNC_END` and `RET`. The generator and the checker use the three definitions in
  `gen/include/linux/linkage.h`, written for this repository.
