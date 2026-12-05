# Test vectors

The files directly in this directory are byte-for-byte copies from
[Project Wycheproof](https://github.com/C2SP/wycheproof) at commit
`90e36738d5898fa2e0cdaaa1ec83e774789c42d6`, under the Apache-2.0 license in `LICENSE`.
`cargo make vectors-check` compares each one with the submodule `thirdparty/wycheproof` and with the
checksums below. The directory `nist/` holds files from NIST, described under "NIST vectors".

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

## NIST vectors

The file in `nist/` is a byte-for-byte copy from the archive `XTSTestVectors.zip` of the NIST
Cryptographic Algorithm Validation Program, linked from its
[block cipher modes page](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes).
`cargo make vectors-check` compares it with the checksum below.
The file uses CRLF line endings, and the rule `*.rsp -text` in `.gitattributes` keeps Git from
converting it.

- URL: <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/XTSTestVectors.zip>
- Retrieved: 2026-12-05
- SHA-256 of the archive: `67bb04b018182f65530596786e7783f817d2e56509bf3b1f066609b8e3e29c36`

| File | Path in the archive | SHA-256 |
| --- | --- | --- |
| `XTSGenAES256.rsp` | `format tweak value input - 128 hex str/XTSGenAES256.rsp` | `3476dffb2707016e3c0c995061fe71c2ba2b2e579eda9d3bbf5f55cff8575795` |

NIST states on its [Copyrights & Disclaimers](https://www.nist.gov/copyrights-disclaimers) page: "With
the exception of material marked as copyrighted, information presented on NIST sites are considered
public information and may be distributed or copied." The files carry no copyright mark.

The file holds 1000 vectors, each with a 512-bit key and a 128-bit tweak value `i`, the form the
routines take. The tests run the 600 with a data unit of 256 or 384 bits, in both directions. They
skip the 400 with a data unit of 140 or 250 bits, because the routines process whole bytes.

The archive also holds the file for AES-128 and a second directory, `format tweak value input -
data unit seq no`, whose files give the tweak as a data unit sequence number. None of these is
vendored.

## Standard vectors

The file does not contain the vectors of IEEE Std 1619. A prefix of vector 10 of that standard was
in the tests as a hand-typed constant, and was removed because the standard is not freely
available and no vendored file backs it.
