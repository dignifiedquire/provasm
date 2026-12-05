//! AES-GCM routines against independent crates and the Wycheproof and NIST vectors.
#![cfg(target_arch = "aarch64")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use core::array;
use std::{collections::HashMap, sync::LazyLock};

use aes::{
    Aes128, Aes256,
    cipher::{BlockCipherEncrypt, Key, KeyInit, KeyIvInit, StreamCipher, consts::U16},
};
use aes_gcm::{
    AesGcm,
    aead::{Aead, Payload, consts::U12},
};
use ctr::Ctr32BE;
use ghash::{GHash, universal_hash::UniversalHash};
use proptest::{collection::vec, prelude::*};
use provasm_aes_gcm::aarch64::raw;
use provasm_core::Aes;
use serde_json::Value;

const BLOCK: usize = 16;
const GUARD: [u8; BLOCK] = [0xa5; BLOCK];
const POLYVAL: u128 = 0xc200_0000_0000_0000_0000_0000_0000_0001;

type Routine =
    unsafe extern "C" fn(*const u8, u64, *mut u8, *mut u64, *mut u8, *const u8, *const u64) -> u64;

static CPU: LazyLock<Aes> = LazyLock::new(|| {
    Aes::detect().expect("the AES-GCM routines need a CPU with the AES and PMULL instructions")
});

#[derive(Clone, Copy, Debug)]
enum Direction {
    Encrypt,
    Decrypt,
}

trait Cipher: KeyInit + BlockCipherEncrypt<BlockSize = U16> {
    const ENCRYPT: Routine;
    const DECRYPT: Routine;
}

impl Cipher for Aes128 {
    const ENCRYPT: Routine = raw::aes128_gcm_enc;
    const DECRYPT: Routine = raw::aes128_gcm_dec;
}

impl Cipher for Aes256 {
    const ENCRYPT: Routine = raw::aes256_gcm_enc;
    const DECRYPT: Routine = raw::aes256_gcm_dec;
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct State {
    tag: [u8; BLOCK],
    ivec: [u8; BLOCK],
}

#[derive(Clone, Debug)]
struct Case {
    state: State,
    input: Vec<u8>,
    extra_bits: u64,
    is_in_place: bool,
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        a = (a << 1) ^ if a & 0x80 == 0 { 0 } else { 0x1b };
        b >>= 1;
    }
    product
}

fn sbox(x: u8) -> u8 {
    let inverse = (0..254).fold(1, |power, _| gf_mul(power, x));
    (0..5).fold(0x63, |sum, shift| sum ^ inverse.rotate_left(shift))
}

fn round_keys(key: &[u8]) -> Vec<u8> {
    let mut words: Vec<[u8; 4]> = key.as_chunks().0.to_vec();
    let nk = words.len();
    let mut rcon = 1;
    for i in nk..4 * (nk + 7) {
        let mut word = words[i - 1];
        if i % nk == 0 {
            word.rotate_left(1);
            word = word.map(sbox);
            word[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if nk == 8 && i % nk == 4 {
            word = word.map(sbox);
        }
        words.push(array::from_fn(|j| words[i - nk][j] ^ word[j]));
    }
    words.concat()
}

fn encrypt_block<C: Cipher>(key: &Key<C>, block: [u8; BLOCK]) -> [u8; BLOCK] {
    let mut block = block.into();
    C::new(key).encrypt_block(&mut block);
    block.into()
}

fn dot(a: u128, b: u128) -> u128 {
    let mut product = 0;
    for i in 0..128 {
        if (b >> i) & 1 == 1 {
            product ^= a;
        }
        product = if product & 1 == 1 {
            ((product ^ POLYVAL) >> 1) | (1 << 127)
        } else {
            product >> 1
        };
    }
    product
}

fn twist(h: u128) -> u128 {
    if h >> 127 == 1 {
        (h << 1) ^ POLYVAL
    } else {
        h << 1
    }
}

fn htable(h: [u8; BLOCK]) -> [u64; 12] {
    let twisted = twist(u128::from_be_bytes(h));
    let squared = dot(twisted, twisted);
    let cubed = dot(squared, twisted);
    let powers = [twisted, squared, cubed, dot(cubed, twisted)];
    let high = powers.map(|power| u64::try_from(power >> 64).unwrap());
    let low = powers.map(|power| u64::try_from(power & u128::from(u64::MAX)).unwrap());
    let middle: [u64; 4] = array::from_fn(|i| high[i] ^ low[i]);
    [
        high[0], low[0], middle[0], middle[1], high[1], low[1], high[2], low[2], middle[2],
        middle[3], high[3], low[3],
    ]
}

fn tag_words(tag: [u8; BLOCK]) -> [u64; 2] {
    let (halves, _) = tag.as_chunks();
    array::from_fn(|i| u64::from_ne_bytes(halves[i]))
}

fn tag_bytes(tag: [u64; 2]) -> [u8; BLOCK] {
    let halves = tag.map(u64::to_ne_bytes);
    array::from_fn(|i| halves[i / 8][i % 8])
}

fn counter_block(nonce: [u8; 12], counter: u32) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    block[..12].copy_from_slice(&nonce);
    block[12..].copy_from_slice(&counter.to_be_bytes());
    block
}

fn bits(len: usize) -> u64 {
    u64::try_from(len).unwrap() * 8
}

fn run<C: Cipher>(
    direction: Direction,
    key: &Key<C>,
    state: &mut State,
    len_bits: u64,
    source: &mut [u8],
    target: Option<&mut [u8]>,
) -> u64 {
    LazyLock::force(&CPU);
    let routine = match direction {
        Direction::Encrypt => C::ENCRYPT,
        Direction::Decrypt => C::DECRYPT,
    };
    let round_keys = round_keys(key);
    let htable = htable(encrypt_block::<C>(key, [0; BLOCK]));
    let mut tag = tag_words(state.tag);
    let whole = usize::try_from(len_bits / 128).unwrap() * BLOCK;
    assert!(source.len() >= whole);
    let input = source.as_mut_ptr();
    let output = target.map_or(input, |target| {
        assert!(target.len() >= whole);
        target.as_mut_ptr()
    });
    // SAFETY: The CPU has AES and PMULL. The input and the output hold the
    // 16 * (len_bits / 128) bytes the theorem states, and are one buffer or
    // two distinct ones, the two cases the theorem allows. The round keys hold
    // 176 bytes for AES-128 and 240 for AES-256, the tag two words, the counter
    // 16 bytes and the table 12 words. These are distinct live buffers.
    let returned = unsafe {
        routine(
            input.cast_const(),
            len_bits,
            output,
            tag.as_mut_ptr(),
            state.ivec.as_mut_ptr(),
            round_keys.as_ptr(),
            htable.as_ptr(),
        )
    };
    state.tag = tag_bytes(tag);
    returned
}

fn ghash(h: [u8; BLOCK], tag: [u8; BLOCK], data: &[u8]) -> [u8; BLOCK] {
    if data.is_empty() {
        return tag;
    }
    let mut data = data.to_vec();
    for (byte, tag) in data.iter_mut().zip(tag) {
        *byte ^= tag;
    }
    let mut hash = GHash::new(&h.into());
    hash.update_padded(&data);
    hash.finalize().into()
}

fn expected<C: Cipher>(
    direction: Direction,
    key: &Key<C>,
    state: &State,
    input: &[u8],
) -> (Vec<u8>, State) {
    let mut output = input.to_vec();
    Ctr32BE::<C>::new(key, &state.ivec.into()).apply_keystream(&mut output);
    let ciphertext = match direction {
        Direction::Encrypt => &output,
        Direction::Decrypt => input,
    };
    let (nonce, counter) = state.ivec.split_at(12);
    let blocks = u32::try_from(input.len() / BLOCK).unwrap();
    let counter = u32::from_be_bytes(counter.try_into().unwrap()).wrapping_add(blocks);
    let state = State {
        tag: ghash(encrypt_block::<C>(key, [0; BLOCK]), state.tag, ciphertext),
        ivec: counter_block(nonce.try_into().unwrap(), counter),
    };
    (output, state)
}

fn gcm<C: Cipher>(
    direction: Direction,
    key: &Key<C>,
    nonce: [u8; 12],
    aad: &[u8],
    input: &[u8],
) -> (Vec<u8>, [u8; BLOCK]) {
    let h = encrypt_block::<C>(key, [0; BLOCK]);
    let mut state = State {
        tag: ghash(h, [0; BLOCK], aad),
        ivec: counter_block(nonce, 2),
    };
    let mut output = vec![0; input.len()];
    let returned = run::<C>(
        direction,
        key,
        &mut state,
        bits(input.len()),
        &mut input.to_vec(),
        Some(&mut output),
    );
    assert_eq!(returned, u64::try_from(input.len()).unwrap());
    let lengths = [
        bits(aad.len()).to_be_bytes(),
        bits(input.len()).to_be_bytes(),
    ]
    .concat();
    let hash = ghash(h, state.tag, &lengths);
    let mask = encrypt_block::<C>(key, counter_block(nonce, 1));
    (output, array::from_fn(|i| hash[i] ^ mask[i]))
}

fn check<C: Cipher>(direction: Direction, key: &Key<C>, case: &Case) -> Result<(), TestCaseError> {
    let (expected_output, expected_state) = expected::<C>(direction, key, &case.state, &case.input);
    let len_bits = bits(case.input.len()) + case.extra_bits;
    let mut state = case.state;
    let mut source = [&case.input[..], &GUARD].concat();
    let mut target = vec![0xa5; source.len()];
    let separate = (!case.is_in_place).then_some(&mut target[..]);
    let returned = run::<C>(direction, key, &mut state, len_bits, &mut source, separate);
    let output = if case.is_in_place { source } else { target };
    prop_assert_eq!(output, [&expected_output[..], &GUARD].concat());
    prop_assert_eq!(state, expected_state);
    prop_assert_eq!(returned, len_bits / 8);
    Ok(())
}

fn check_aead<C: Cipher>(
    key: &Key<C>,
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(), TestCaseError> {
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let sealed = AesGcm::<C, U12>::new(key)
        .encrypt(&nonce.into(), payload)
        .map_err(|error| TestCaseError::fail(error.to_string()))?;
    let (ciphertext, tag) = sealed.split_at(plaintext.len());
    let (encrypted, encrypt_tag) = gcm::<C>(Direction::Encrypt, key, nonce, aad, plaintext);
    prop_assert_eq!(&encrypted[..], ciphertext);
    prop_assert_eq!(&encrypt_tag[..], tag);
    let (decrypted, decrypt_tag) = gcm::<C>(Direction::Decrypt, key, nonce, aad, ciphertext);
    prop_assert_eq!(&decrypted[..], plaintext);
    prop_assert_eq!(&decrypt_tag[..], tag);
    Ok(())
}

fn field(test: &Value, name: &str) -> Vec<u8> {
    hex::decode(test[name].as_str().unwrap()).unwrap()
}

fn check_wycheproof<C: Cipher>(key_bits: u64) -> (usize, usize) {
    let file: Value = serde_json::from_str(include_str!("vectors/aes_gcm_test.json")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in file["testGroups"].as_array().unwrap() {
        if group["keySize"] != key_bits || group["ivSize"] != 96 || group["tagSize"] != 128 {
            continue;
        }
        for test in group["tests"].as_array().unwrap() {
            let [key, iv, aad, msg, ct, tag] =
                ["key", "iv", "aad", "msg", "ct", "tag"].map(|name| field(test, name));
            if msg.len() % BLOCK != 0 {
                continue;
            }
            let key = Key::<C>::try_from(&key[..]).unwrap();
            let nonce = iv.try_into().unwrap();
            let (encrypted, encrypt_tag) = gcm::<C>(Direction::Encrypt, &key, nonce, &aad, &msg);
            let (decrypted, decrypt_tag) = gcm::<C>(Direction::Decrypt, &key, nonce, &aad, &ct);
            match test["result"].as_str().unwrap() {
                "valid" => {
                    assert_eq!((encrypted, &encrypt_tag[..]), (ct, &tag[..]), "{test}");
                    assert_eq!((decrypted, &decrypt_tag[..]), (msg, &tag[..]), "{test}");
                    valid += 1;
                }
                "invalid" => {
                    assert_ne!(&decrypt_tag[..], &tag[..], "{test}");
                    invalid += 1;
                }
                result => panic!("unexpected result {result}"),
            }
        }
    }
    (valid, invalid)
}

fn records(file: &str) -> Vec<HashMap<&str, &str>> {
    let mut group = HashMap::new();
    let mut records: Vec<HashMap<&str, &str>> = Vec::new();
    for line in file.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let (name, value) = header.strip_suffix(']').unwrap().split_once(" = ").unwrap();
            group.insert(name, value);
        } else if line == "FAIL" {
            records.last_mut().unwrap().insert(line, "");
        } else {
            let (name, value) = line.split_once(" =").unwrap();
            if name == "Count" {
                records.push(group.clone());
            }
            records.last_mut().unwrap().insert(name, value.trim());
        }
    }
    records
}

fn check_nist<C: Cipher>(file: &str) -> (usize, usize, usize) {
    let (mut encrypted, mut decrypted, mut rejected) = (0, 0, 0);
    for record in records(file) {
        let number = |name| record[name].parse::<u64>().unwrap();
        if number("IVlen") != 96 || number("PTlen") % 128 != 0 {
            continue;
        }
        let bytes = |name| hex::decode(record[name]).unwrap();
        let [key, iv, aad, ct, tag] = ["Key", "IV", "AAD", "CT", "Tag"].map(bytes);
        assert_eq!(bits(key.len()), number("Keylen"), "{record:?}");
        assert_eq!(bits(aad.len()), number("AADlen"), "{record:?}");
        assert_eq!(bits(ct.len()), number("PTlen"), "{record:?}");
        assert_eq!(bits(tag.len()), number("Taglen"), "{record:?}");
        let key = Key::<C>::try_from(&key[..]).unwrap();
        let nonce = iv.try_into().unwrap();
        let (output, decrypt_tag) = gcm::<C>(Direction::Decrypt, &key, nonce, &aad, &ct);
        if record.contains_key("FAIL") {
            assert_ne!(&decrypt_tag[..tag.len()], &tag[..], "{record:?}");
            rejected += 1;
            continue;
        }
        let pt = bytes("PT");
        assert_eq!(
            (output, &decrypt_tag[..tag.len()]),
            (pt.clone(), &tag[..]),
            "{record:?}"
        );
        decrypted += 1;
        let (output, encrypt_tag) = gcm::<C>(Direction::Encrypt, &key, nonce, &aad, &pt);
        assert_eq!(
            (output, &encrypt_tag[..tag.len()]),
            (ct, &tag[..]),
            "{record:?}"
        );
        encrypted += 1;
    }
    (encrypted, decrypted, rejected)
}

fn blocks() -> impl Strategy<Value = Vec<u8>> {
    (0..=18usize).prop_flat_map(|count| vec(any::<u8>(), count * BLOCK))
}

fn state() -> impl Strategy<Value = State> {
    let counter = prop_oneof![
        4 => any::<u32>(),
        1 => Just(2),
        2 => u32::MAX - 18..=u32::MAX,
    ];
    (any::<[u8; BLOCK]>(), any::<[u8; 12]>(), counter).prop_map(|(tag, nonce, counter)| State {
        tag,
        ivec: counter_block(nonce, counter),
    })
}

fn case() -> impl Strategy<Value = Case> {
    let extra_bits = prop_oneof![2 => Just(0), 1 => 1..128u64];
    (state(), blocks(), extra_bits, any::<bool>()).prop_map(
        |(state, input, extra_bits, is_in_place)| Case {
            state,
            input,
            extra_bits,
            is_in_place,
        },
    )
}

#[test]
fn aes128_gcm_computes_the_wycheproof_vectors() {
    assert_eq!(check_wycheproof::<Aes128>(128), (11, 27));
}

#[test]
fn aes256_gcm_computes_the_wycheproof_vectors() {
    assert_eq!(check_wycheproof::<Aes256>(256), (9, 27));
}

#[test]
fn aes128_gcm_computes_the_nist_vectors() {
    let file = include_str!("vectors/nist/gcmDecrypt128.rsp");
    assert_eq!(check_nist::<Aes128>(file), (752, 752, 823));
}

#[test]
fn aes256_gcm_computes_the_nist_vectors() {
    let file = include_str!("vectors/nist/gcmDecrypt256.rsp");
    assert_eq!(check_nist::<Aes256>(file), (793, 793, 782));
}

proptest! {
    #[test]
    fn aes128_enc(key in any::<[u8; 16]>(), case in case()) {
        check::<Aes128>(Direction::Encrypt, &key.into(), &case)?;
    }

    #[test]
    fn aes128_dec(key in any::<[u8; 16]>(), case in case()) {
        check::<Aes128>(Direction::Decrypt, &key.into(), &case)?;
    }

    #[test]
    fn aes256_enc(key in any::<[u8; 32]>(), case in case()) {
        check::<Aes256>(Direction::Encrypt, &key.into(), &case)?;
    }

    #[test]
    fn aes256_dec(key in any::<[u8; 32]>(), case in case()) {
        check::<Aes256>(Direction::Decrypt, &key.into(), &case)?;
    }

    #[test]
    fn aes128_aead(
        key in any::<[u8; 16]>(),
        nonce in any::<[u8; 12]>(),
        aad in vec(any::<u8>(), 0..40),
        plaintext in blocks(),
    ) {
        check_aead::<Aes128>(&key.into(), nonce, &aad, &plaintext)?;
    }

    #[test]
    fn aes256_aead(
        key in any::<[u8; 32]>(),
        nonce in any::<[u8; 12]>(),
        aad in vec(any::<u8>(), 0..40),
        plaintext in blocks(),
    ) {
        check_aead::<Aes256>(&key.into(), nonce, &aad, &plaintext)?;
    }
}
