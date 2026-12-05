# Test vectors

The files here are byte-for-byte copies from [Project Wycheproof](https://github.com/C2SP/wycheproof)
at commit `90e36738d5898fa2e0cdaaa1ec83e774789c42d6`, under the Apache-2.0 license in `LICENSE`.
`cargo make vectors-check` compares each one with the submodule `thirdparty/wycheproof` and with the
checksums below.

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

## Standard vectors

The file does not contain the test cases of the GCM specification of McGrew and Viega. Test cases
3 and 15 of that document were in the tests as hand-typed constants, and were removed because no
vendored file backs them.
