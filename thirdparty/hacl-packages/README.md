# Files from hacl-packages

The files in this directory are byte-for-byte copies from
[cryspen/hacl-packages](https://github.com/cryspen/hacl-packages) at commit
`05c3d8fb321ed65e3db3a6a8b853019e86fb40a2` (2024-09-30). Each keeps its path in the repository.
`cargo make sources-check` compares each one with the checksums below.

| File | SHA-256 | Licence |
| --- | --- | --- |
| `vale/src/aesgcm-x86_64-linux.S` | `a378526daf7950127997c31a1c84fcfdf7e8efd990459a16594b4b54adb422ef` | `MIT OR Apache-2.0` |
| `include/internal/Vale.h` | `74d410865e312042fe39f0b219928d64aa9d6b586d1b20dfa4c86ea50ffc59e0` | `MIT` |
| `LICENSE` | `677b936639501a8ac8988780239f426f81a394254f6528f03938f26f89e06b74` | |
| `LICENSE-APACHE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | |

## Licence

- `vale/src/aesgcm-x86_64-linux.S` carries no licence header. The licence of the repository
  covers it: the files `LICENSE` (MIT, "Copyright (c) 2022 Cryspen Sarl") and `LICENSE-APACHE` at
  the root of the repository at this commit, copied here. The `README.md` of the repository states
  "HACL packages are licensed under either of Apache License, Version 2.0 [or] MIT license at your
  option".
- `include/internal/Vale.h` carries its own header, the MIT licence with "Copyright (c) 2016-2022
  INRIA, CMU and Microsoft Corporation" and "Copyright (c) 2022-2023 HACL\* Contributors".

## Use

- `aesgcm-x86_64-linux.S` is the output of the Vale tool for AES-GCM on `x86_64`. The generator
  turns nine of its eleven exported routines into Rust functions. It leaves out `gctr128_bytes` and
  `gctr256_bytes`, because `Vale.h` declares neither.
- `Vale.h` gives the C declarations the Rust signatures are derived from.

## Not copied

`vale/src/aesgcm-x86_64-darwin.S` at the same commit has the SHA-256
`08ca8c174eefa6bc4804b5c9b0664ecd4f426da67d0b651587959ed4b95a5094`. It differs from the Linux
file in the underscore before each of the eleven exported names and in the last line, which the
Linux file uses for the `.note.GNU-stack` section. The Rust functions for macOS come from the
Linux file.
