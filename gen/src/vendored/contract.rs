//! States what each vendored routine does and asks of its caller.
//!
//! No proof file gives these conditions in a form the generator reads. The ones for Vale
//! follow the `requires` clauses of the Vale procedures in hacl-star, and the ones for
//! Linux follow the comments of the assembly files and the offsets they define.

use super::Origin;
use crate::header::{Prototype, Type};

/// The licence notice of the Vale file.
pub(crate) const VALE_NOTICE: [&str; 5] = [
    "// The source has no header. The licence of the hacl-packages repository covers it,",
    "// with the notice of its LICENSE file:",
    "//",
    "// Copyright (c) 2022 Cryspen Sarl",
    "// SPDX-License-Identifier: MIT OR Apache-2.0",
];

/// The hacl-star commit whose Vale sources the conditions were read from.
const HACL_STAR: &str = "f557259007db9933442dde10aa995c1b00bd3446";

const GCM_ARGUMENTS: [&str; 17] = [
    "auth_b",
    "auth_bytes",
    "auth_num",
    "keys_b",
    "iv_b",
    "hkeys_b",
    "abytes_b",
    "in128x6_b",
    "out128x6_b",
    "len128x6_num",
    "in128_b",
    "out128_b",
    "len128_num",
    "inout_b",
    "plain_num",
    "scratch_b",
    "tag_b",
];

/// The documentation of a routine.
#[derive(Debug, Default)]
pub(crate) struct Contract {
    pub(crate) summary: String,
    /// The paragraphs after the summary, each a list of lines.
    pub(crate) body: Vec<Vec<String>>,
    /// The items of the safety section.
    pub(crate) requirements: Vec<String>,
    /// Whether a caller must look at the return value.
    pub(crate) is_result_used: bool,
}

fn lines(text: &[&str]) -> Vec<String> {
    text.iter().map(|line| (*line).to_owned()).collect()
}

fn vale_assurance(procedure: &str, file: &str) -> Vec<String> {
    vec![
        "Vale proves the procedure correct, memory safe and free of branches and".to_owned(),
        "addresses depending on secrets. The proof is about a model of the instructions and"
            .to_owned(),
        "holds under the conditions below. It does not cover the printer of the assembly text"
            .to_owned(),
        "or the assembler. The conditions are the `requires` clause of the procedure".to_owned(),
        format!("`{procedure}` in `{file}`"),
        format!("of hacl-star at commit `{HACL_STAR}`."),
    ]
}

fn linux_assurance() -> Vec<String> {
    lines(&[
        "No proof covers this routine. The tests of this crate run it against the",
        "Wycheproof and NIST CAVP vectors, and Linux uses the same source. Its design avoids",
        "branches and addresses depending on secrets, and no tool has checked that here.",
    ])
}

/// Gives the arguments of a Vale routine the names of its Vale procedure.
fn rename(prototype: &mut Prototype, names: &[&str]) -> Option<()> {
    if prototype.arguments.len() != names.len() {
        return None;
    }
    for (argument, name) in prototype.arguments.iter_mut().zip(names) {
        argument.name = (*name).to_owned();
    }
    Some(())
}

fn vale(symbol: &str, prototype: &mut Prototype) -> Option<Contract> {
    let bits = if symbol.contains("128") { 128 } else { 256 };
    let (key_bytes, round_key_bytes) = if bits == 128 { (16, 176) } else { (32, 240) };
    let cpu = "The CPU must have AES-NI, PCLMULQDQ, AVX, MOVBE, SSE2, SSSE3 and SSE4.1.".to_owned();
    let crypto = "vale/code/crypto/aes/x64";
    match symbol {
        "aes128_key_expansion" | "aes256_key_expansion" => {
            rename(prototype, &["input_key_b", "output_key_expansion_b"])?;
            Some(Contract {
                summary: format!("Expands an AES-{bits} key into its round keys."),
                body: vec![
                    lines(&[
                        "Writes the round keys of FIPS 197 in order, 16 bytes each. The return value is",
                        "not specified.",
                    ]),
                    vale_assurance(
                        "KeyExpansionStdcall",
                        &format!("{crypto}/Vale.AES.X64.AES.vaf"),
                    ),
                ],
                requirements: vec![
                    format!("`input_key_b` must be valid for reads of {key_bytes} bytes."),
                    format!(
                        "`output_key_expansion_b` must be valid for writes of {round_key_bytes} bytes."
                    ),
                    "`input_key_b` and `output_key_expansion_b` must not overlap.".to_owned(),
                    cpu,
                ],
                is_result_used: false,
            })
        }
        "aes128_keyhash_init" | "aes256_keyhash_init" => {
            rename(prototype, &["roundkeys_b", "hkeys_b"])?;
            Some(Contract {
                summary: format!("Computes the GHASH key table of an expanded AES-{bits} key."),
                body: vec![
                    lines(&[
                        "Encrypts the zero block and writes the table of its powers. The other routines",
                        "read the table as `hkeys_b`. The return value is not specified.",
                    ]),
                    vale_assurance(
                        "Keyhash_init",
                        &format!("{crypto}/Vale.AES.X64.GF128_Init.vaf"),
                    ),
                ],
                requirements: vec![
                    format!(
                        "`roundkeys_b` must be valid for reads of {round_key_bytes} bytes and hold the round keys [`aes{bits}_key_expansion`](super::aes{bits}_key_expansion()) writes."
                    ),
                    "`hkeys_b` must be valid for reads and writes of 128 bytes.".to_owned(),
                    "`roundkeys_b` and `hkeys_b` must not overlap.".to_owned(),
                    cpu,
                ],
                is_result_used: false,
            })
        }
        "compute_iv_stdcall" => {
            rename(
                prototype,
                &["iv_b", "num_bytes", "len", "j0_b", "iv_extra_b", "hkeys_b"],
            )?;
            Some(Contract {
                summary: "Computes the first counter block of GCM from a nonce.".to_owned(),
                body: vec![
                    lines(&[
                        "The nonce has `num_bytes` bytes. Its `len` whole 16-byte blocks are at `iv_b`, and",
                        "its remaining bytes are at the start of the 16-byte block `iv_extra_b`. The routine",
                        "writes the block to `j0_b` in the form the encryption and decryption routines take",
                        "as `iv_b`. `EverCrypt` fills the rest of `iv_extra_b` with zeros, and passes one",
                        "buffer as `j0_b` and `iv_extra_b`. The return value is not specified.",
                    ]),
                    vale_assurance("Compute_iv_stdcall", &format!("{crypto}/Vale.AES.X64.GCMencryptOpt.vaf")),
                ],
                requirements: vec![
                    "`iv_b` must be valid for reads of `16 * len` bytes.".to_owned(),
                    "`iv_extra_b` must be valid for reads of 16 bytes.".to_owned(),
                    "`j0_b` must be valid for writes of 16 bytes.".to_owned(),
                    "`hkeys_b` must be valid for reads of 128 bytes and hold the table `aes128_keyhash_init` or `aes256_keyhash_init` writes.".to_owned(),
                    "`num_bytes` must be greater than 0 and less than 2^61, and `len` must be `num_bytes / 16`, rounded down.".to_owned(),
                    "`iv_b`, `iv_extra_b` and `hkeys_b` must not overlap each other.".to_owned(),
                    "`j0_b` must not overlap `iv_b` or `hkeys_b`, and must be equal to `iv_extra_b` or not overlap it.".to_owned(),
                    cpu,
                ],
                is_result_used: false,
            })
        }
        "gcm128_encrypt_opt" | "gcm256_encrypt_opt" | "gcm128_decrypt_opt"
        | "gcm256_decrypt_opt" => {
            rename(prototype, &GCM_ARGUMENTS)?;
            let is_encrypt = symbol.contains("encrypt");
            let (verb, input, output, file, procedure) = if is_encrypt {
                (
                    "Encrypts",
                    "plaintext",
                    "ciphertext",
                    "Vale.AES.X64.GCMencryptOpt.vaf",
                    "Gcm_blocks_stdcall",
                )
            } else {
                (
                    "Decrypts",
                    "ciphertext",
                    "plaintext",
                    "Vale.AES.X64.GCMdecryptOpt.vaf",
                    "Gcm_blocks_decrypt_stdcall",
                )
            };
            let summary = if is_encrypt {
                format!("Encrypts a message with AES-{bits}-GCM and computes its tag.")
            } else {
                format!("Decrypts a message with AES-{bits}-GCM and compares its tag.")
            };
            let mut body = vec![
                vec![
                    format!("{verb} `plain_num` bytes of {input}. The caller passes them in three parts:"),
                    "`len128x6_num` 16-byte blocks at `in128x6_b`, then `len128_num` blocks at `in128_b`, then".to_owned(),
                    "the remaining bytes, fewer than 16, at the start of the 16-byte block `inout_b`. The".to_owned(),
                    format!("{output} of each part replaces it at `out128x6_b`, `out128_b` and `inout_b`. The"),
                    "additional data has `auth_bytes` bytes: `auth_num` whole blocks at `auth_b`, and the".to_owned(),
                    "remaining bytes at the start of the 16-byte block `abytes_b`. `EverCrypt` passes".to_owned(),
                    "every whole block as `in128x6_b` when there are 18 or more, rounded down to a".to_owned(),
                    "multiple of 6, and fills the rest of `inout_b` and `abytes_b` with zeros.".to_owned(),
                ],
            ];
            body.push(if is_encrypt {
                lines(&[
                    "Writes the 16-byte tag to `tag_b`. The return value is not specified.",
                ])
            } else {
                lines(&[
                    "Reads the 16-byte tag from `tag_b` and returns 0 if it is the tag of the message,",
                    "and another value if not. The routine writes the plaintext in both cases, so the",
                    "caller must discard it unless the result is 0.",
                ])
            });
            body.push(lines(&[
                "The procedure states the result for messages and additional data shorter than 2^32",
                "bytes. This is below the limit of GCM, and the caller must enforce it.",
            ]));
            body.push(vale_assurance(procedure, &format!("{crypto}/{file}")));
            Some(Contract {
                summary,
                body,
                requirements: vec![
                    "`auth_b` must be valid for reads of `16 * auth_num` bytes, and `abytes_b` of 16 bytes.".to_owned(),
                    format!("`keys_b` must be valid for reads of {round_key_bytes} bytes and hold the round keys `aes{bits}_key_expansion` writes."),
                    "`iv_b` must be valid for reads and writes of 16 bytes and hold the block `compute_iv_stdcall` writes for the nonce.".to_owned(),
                    format!("`hkeys_b` must be valid for reads of 128 bytes and hold the table `aes{bits}_keyhash_init` writes for the same key."),
                    "`in128x6_b` must be valid for reads and `out128x6_b` for writes of `16 * len128x6_num` bytes.".to_owned(),
                    "`in128_b` must be valid for reads and `out128_b` for writes of `16 * len128_num` bytes.".to_owned(),
                    "`inout_b` must be valid for reads and writes of 16 bytes.".to_owned(),
                    "`scratch_b` must be valid for reads and writes of 144 bytes.".to_owned(),
                    if is_encrypt {
                        "`tag_b` must be valid for writes of 16 bytes.".to_owned()
                    } else {
                        "`tag_b` must be valid for reads of 16 bytes.".to_owned()
                    },
                    "`auth_num` must be `auth_bytes / 16`, rounded down, and `auth_bytes` must be less than 2^32.".to_owned(),
                    "`len128x6_num` must be a multiple of 6, and either 0 or at least 18.".to_owned(),
                    "`len128x6_num + len128_num` must be `plain_num / 16`, rounded down, and `plain_num` must be less than 2^32.".to_owned(),
                    "`in128x6_b` and `out128x6_b` must be equal or must not overlap, and so must `in128_b` and `out128_b`.".to_owned(),
                    "`tag_b`, `iv_b`, `scratch_b` and `inout_b` must not overlap each other or any other buffer.".to_owned(),
                    "`in128x6_b` and `out128x6_b` must not overlap `in128_b` or `out128_b`.".to_owned(),
                    "`keys_b`, `hkeys_b`, `auth_b` and `abytes_b` must not overlap each other or a buffer the routine writes.".to_owned(),
                    cpu,
                ],
                is_result_used: !is_encrypt,
            })
        }
        _ => None,
    }
}

/// Returns the size and the alignment of the key structure the routine `symbol` takes.
fn key_structure(symbol: &str) -> (usize, usize, &'static str) {
    if symbol.ends_with("_vaes_avx512") {
        (
            624,
            64,
            "VAES, VPCLMULQDQ, AVX512BW, AVX512VL and BMI2, with AES-NI, PCLMULQDQ and AVX2",
        )
    } else if symbol.ends_with("_vaes_avx2") {
        (
            480,
            32,
            "VAES, VPCLMULQDQ and AVX2, with AES-NI and PCLMULQDQ",
        )
    } else if symbol.ends_with("_aesni_avx") {
        (480, 16, "AES-NI, PCLMULQDQ and AVX")
    } else {
        (480, 16, "AES-NI, PCLMULQDQ, SSSE3 and SSE4.1")
    }
}

fn linux(symbol: &str, prototype: &Prototype) -> Option<Contract> {
    let (size, alignment, extensions) = key_structure(symbol);
    let suffix = symbol.rsplit_once("_aesni").map_or_else(
        || symbol.rsplit_once("_vaes").map_or("", |(_, end)| end),
        |(_, end)| end,
    );
    let family = if symbol.contains("_vaes") {
        "vaes"
    } else {
        "aesni"
    };
    let precompute = format!("aes_gcm_precompute_{family}{suffix}");
    let key = format!(
        "`key` must be valid for reads of {size} bytes, aligned to {alignment} bytes, and hold a key structure [`{precompute}`](super::{precompute}()) has filled."
    );
    let cpu = format!("The CPU must have {extensions}.");
    let counter = "`le_ctr` must be valid for reads of `[u32; 4]`.".to_owned();
    let accumulator =
        "`ghash_acc` must be valid for reads and writes of 16 bytes and must not overlap another argument.".to_owned();
    let kind = symbol.strip_prefix("aes_gcm_")?;
    let pointers = prototype.arguments.iter();
    let pointers = pointers.filter(|argument| matches!(argument.ty, Type::Pointer { .. }));
    let mut contract = if kind.starts_with("precompute") {
        let powers = match size {
            624 => 320,
            _ if alignment == 32 => 288,
            _ => 272,
        };
        Contract {
            summary: "Derives the GHASH key powers of a key structure from its AES round keys.".to_owned(),
            body: vec![
                vec![
                    "The caller fills the start of the key structure, and the routine writes the rest:".to_owned(),
                    String::new(),
                    "| Offset | Content | Written by |".to_owned(),
                    "|---|---|---|".to_owned(),
                    "| 0 | The AES key length in bytes, 16, 24 or 32, as a `u32` | the caller |".to_owned(),
                    "| 16 | The AES round keys of FIPS 197 in order, 16 bytes each: 176, 208 or 240 bytes | the caller |".to_owned(),
                    format!("| {powers} | The powers of the GHASH key, and what else the other routines read, up to offset {size} | this routine |"),
                    String::new(),
                    "The sources vendored here have no routine expanding an AES key. The kernel does it".to_owned(),
                    "in C code outside this crate.".to_owned(),
                ],
            ],
            requirements: vec![
                format!("`key` must be valid for reads and writes of {size} bytes and aligned to {alignment} bytes."),
                "The four bytes at offset 0 of `key` must hold 16, 24 or 32, and the bytes from offset 16 the round keys of a key of that length.".to_owned(),
            ],
            is_result_used: false,
        }
    } else if kind.starts_with("aad_update") {
        Contract {
            summary: "Adds additional authenticated data to a GHASH accumulator.".to_owned(),
            body: Vec::new(),
            requirements: vec![
                key,
                accumulator,
                "`aad` must be valid for reads of `aadlen` bytes.".to_owned(),
                "`aadlen` must not be negative.".to_owned(),
            ],
            is_result_used: false,
        }
    } else if kind.starts_with("enc_update") || kind.starts_with("dec_update") {
        let verb = if kind.starts_with("enc") {
            "Encrypts"
        } else {
            "Decrypts"
        };
        Contract {
            summary: format!(
                "{verb} the next part of a message and adds its ciphertext to a GHASH accumulator."
            ),
            body: vec![lines(&[
                "`le_ctr` holds the 16 bytes of the counter block in reverse order, so its first word",
                "is the block counter. The caller enforces the length limit of GCM, 2^36 - 32 bytes",
                "for each message.",
            ])],
            requirements: vec![
                key,
                counter,
                accumulator,
                "`src` must be valid for reads and `dst` for writes of `datalen` bytes.".to_owned(),
                "`src` and `dst` must be equal or must not overlap.".to_owned(),
                "`datalen` must not be negative.".to_owned(),
            ],
            is_result_used: false,
        }
    } else if kind.starts_with("enc_final") {
        Contract {
            summary: "Computes the authentication tag of an encrypted message.".to_owned(),
            body: vec![lines(&[
                "The routine reads `le_ctr` and puts 1 in place of its first word, so the block counter",
                "the caller left there does not matter.",
            ])],
            requirements: vec![key, counter, accumulator],
            is_result_used: false,
        }
    } else if kind.starts_with("dec_final") {
        Contract {
            summary: "Computes the authentication tag of a decrypted message and compares it with the expected tag.".to_owned(),
            body: vec![lines(&[
                "The routine reads `le_ctr` and puts 1 in place of its first word, so the block counter",
                "the caller left there does not matter. The caller must discard the plaintext unless",
                "the result is `true`.",
            ])],
            requirements: vec![
                key,
                counter,
                "`ghash_acc` must be valid for reads of 16 bytes.".to_owned(),
                "`tag` must be valid for reads of 16 bytes, whatever `taglen` is.".to_owned(),
                "`taglen` must be at least 4 and at most 16.".to_owned(),
            ],
            is_result_used: true,
        }
    } else {
        return None;
    };
    // Each kind above names every pointer of its prototype.
    let is_complete = pointers.clone().all(|argument| {
        let name = format!("`{}`", argument.name);
        contract
            .requirements
            .iter()
            .any(|line| line.contains(&name))
    });
    if !is_complete {
        return None;
    }
    contract.body.push(linux_assurance());
    contract.requirements.push(cpu);
    Some(contract)
}

/// Returns the documentation of the routine `symbol`, and names the arguments of `prototype`.
pub(crate) fn of(origin: Origin, symbol: &str, prototype: &mut Prototype) -> Option<Contract> {
    match origin {
        Origin::Vale => vale(symbol, prototype),
        Origin::Linux => linux(symbol, prototype),
    }
}
