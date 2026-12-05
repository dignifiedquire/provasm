# Test vectors

The files directly in this directory are byte-for-byte copies from
[Project Wycheproof](https://github.com/C2SP/wycheproof) at commit
`90e36738d5898fa2e0cdaaa1ec83e774789c42d6`, under the Apache-2.0 license in `LICENSE`.
`cargo make vectors-check` compares each one with the submodule `thirdparty/wycheproof` and with the
checksums below. The directory `nist/` holds files from NIST, described under "NIST vectors".

| File | Source path | SHA-256 |
| --- | --- | --- |
| `aes_gcm_test.json` | `testvectors_v1/aes_gcm_test.json` | `18d7623643598bd9f244803d6ef0a482b775ffcf1793921fb48d93983e20b9c7` |
| `LICENSE` | `LICENSE` | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

## Vectors the tests run

The routines process whole blocks under a 96-bit nonce, so the tests run the groups with a 96-bit
IV, a 128-bit tag and a 128-bit or 256-bit key, and in them the vectors whose message is a whole
number of blocks. That is 38 vectors for AES-128 (11 valid, 27 invalid) and 36 for AES-256 (9
valid, 27 invalid). Every invalid vector carries a modified tag, and the test requires the computed
tag to differ from it.

The tests skip the 192-bit keys, the IVs of other lengths (flags `SmallIv`, `LongIv`,
`ZeroLengthIv`, and the `CounterWrap` vectors, which use 128-bit IVs) and the messages with a partial
last block.

## NIST vectors

The files in `nist/` are byte-for-byte copies from the archive `gcmtestvectors.zip` of the NIST
Cryptographic Algorithm Validation Program, linked from its
[block cipher modes page](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes).
`cargo make vectors-check` compares each one with the checksums below.
The files use CRLF line endings, and the rule `*.rsp -text` in `.gitattributes` keeps Git from
converting them.

- URL: <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip>
- Retrieved: 2026-12-05
- SHA-256 of the archive: `f9fc479e134cde2980b3bb7cddbcb567b2cd96fd753835243ed067699f26a023`

| File | Path in the archive | SHA-256 |
| --- | --- | --- |
| `gcmDecrypt128.rsp` | `gcmDecrypt128.rsp` | `0d1f98d0c9e176ede1f3e85484dd13de92c3436ca97df378ec3481e04c19a732` |
| `gcmDecrypt256.rsp` | `gcmDecrypt256.rsp` | `ed318735a517d5a85c82d2846c23dcf56e57a352fb0f0a163d9e7617a7bd12ad` |

NIST states on its [Copyrights & Disclaimers](https://www.nist.gov/copyrights-disclaimers) page: "With
the exception of material marked as copyrighted, information presented on NIST sites are considered
public information and may be distributed or copied." The files carry no copyright mark.

Each file holds 7875 vectors. The tests run the 1575 of each file with a 96-bit IV and a ciphertext
of 0, 128 or 256 bits, under every AAD length (0, 128, 160, 384 and 720 bits) and every tag length
(32, 64, 96, 104, 112, 120 and 128 bits). The test computes the 128-bit tag and compares its leading
bytes with a shorter tag. The files mark 823 of these vectors for AES-128 and 782 for AES-256 with
`FAIL`, and the test requires the tag computed in decryption to differ from the tag of each. The
other 752 vectors for AES-128 and 793 for AES-256 run in both directions: the test decrypts the
ciphertext, and encrypts the plaintext of the file to the same ciphertext and tag.

The tests skip the 6300 vectors of each file with an IV of another length (8, 1024 bits) or a
plaintext with a partial last block (104, 408 bits). The archive also holds the decrypt files for
192-bit keys and the encrypt files `gcmEncryptExtIV*.rsp`, which are not vendored: the four files
for 128-bit and 256-bit keys exceed the 10 MB limit of a crates.io package.

## Vectors the `x86_64` tests run

The routines of Linux take a 96-bit IV and any message length, for keys of 128, 192 and 256 bits.
The routines of Vale take any IV that is not empty, for keys of 128 and 256 bits.

| Routines | Wycheproof, valid and invalid | NIST, 128-bit keys | NIST, 256-bit keys |
| --- | --- | --- | --- |
| Linux, each of the four sets | 40 and 27 for 128-bit keys, 37 and 27 for 192-bit keys, 39 and 27 for 256-bit keys | 1262 accepted, 1363 rejected | 1308 accepted, 1317 rejected |
| Vale | 79 and 27 for 128-bit keys, 76 and 27 for 256-bit keys | 3864 accepted, 590 rejected, 3421 skipped | 3956 accepted, 566 rejected, 3353 skipped |

- The Linux tests skip the vectors with an IV of another length. They pass each tag length of the
  NIST files, 32 to 128 bits, to the routine comparing the tag.
- The Vale tests skip the six Wycheproof vectors with an empty IV. The routine comparing the tag
  takes 128 bits, so the tests skip the NIST vectors marked `FAIL` with a shorter tag. For an
  accepted vector with a shorter tag they compare the leading bytes of the computed tag.
- The NIST file for 192-bit keys is not vendored, see above, so no NIST vector covers AES-192.

## Standard vectors

The file does not contain the test cases of the GCM specification of McGrew and Viega. Test cases
3 and 15 of that document were in the tests as hand-typed constants, and were removed because no
vendored file backs them.
