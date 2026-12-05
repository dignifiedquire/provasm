# Test vectors

The files here are byte-for-byte copies from [Project Wycheproof](https://github.com/C2SP/wycheproof)
at commit `90e36738d5898fa2e0cdaaa1ec83e774789c42d6`, under the Apache-2.0 license in `LICENSE`.
`cargo make vectors-check` compares each one with the submodule `thirdparty/wycheproof` and with the
checksums below.

| File | Source path | SHA-256 |
| --- | --- | --- |
| `aes_xts_test.json` | `testvectors_v1/aes_xts_test.json` | `e77d015cc17b672293ee0a6ed3aae945a7e2ca8bcfd4362402285d22f30abea9` |
| `LICENSE` | `LICENSE` | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

## Vectors the tests run

The routines implement AES-256-XTS, so the tests run the 41 vectors of the groups with a 512-bit
key, in both directions. Their messages hold 16 to 136 bytes, inside the range of 16 to 2^24 bytes
the theorems cover, and 20 of them end in a partial block. The tests skip the 82 vectors with a
256-bit or 384-bit key.

An IV shorter than 16 bytes is extended with zero bytes at the end, the encoding of a sector
number in little-endian order. Wycheproof does not document this reading. The vectors with short
IVs pass under it, and the vector with a 16-byte IV does not depend on it.

## Standard vectors

The file does not contain the vectors of IEEE Std 1619. A prefix of vector 10 of that standard was
in the tests as a hand-typed constant, and was removed because the standard is not freely
available and no vendored file backs it.
