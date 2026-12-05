//! Equivalence tests between the AES-256-XTS routines and the `xts-mode` crate.
#![cfg(target_arch = "aarch64")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use core::array;
use std::sync::LazyLock;

use aes::{Aes256, cipher::KeyInit};
use hex_literal::hex;
use proptest::{collection::vec, prelude::*};
use provasm_aes_xts::aarch64::raw;
use provasm_core::Aes;
use xts_mode::Xts128;

const BLOCK: usize = 16;
const GUARD: [u8; BLOCK] = [0xa5; BLOCK];
const ROUNDS: u32 = 14;
const MAX_LEN: usize = 1 << 24;

type Routine = unsafe extern "C" fn(*const u8, *mut u8, u64, *const u8, *const u8, *const u8);

static CPU: LazyLock<Aes> = LazyLock::new(|| {
    Aes::detect().expect("the AES-XTS routines need a CPU with the AES and PMULL instructions")
});

#[derive(Clone, Copy, Debug)]
enum Direction {
    Encrypt,
    Decrypt,
}

#[derive(Clone, Debug)]
struct Case {
    key1: [u8; 32],
    key2: [u8; 32],
    iv: [u8; BLOCK],
    input: Vec<u8>,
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

fn round_keys(key: &[u8; 32]) -> Vec<[u8; BLOCK]> {
    let mut words: Vec<[u8; 4]> = key.as_chunks().0.to_vec();
    let mut rcon = 1;
    for i in 8..60 {
        let mut word = words[i - 1];
        if i % 8 == 0 {
            word.rotate_left(1);
            word = word.map(sbox);
            word[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if i % 8 == 4 {
            word = word.map(sbox);
        }
        words.push(array::from_fn(|j| words[i - 8][j] ^ word[j]));
    }
    words.concat().as_chunks().0.to_vec()
}

fn inv_mix_columns(round_key: [u8; BLOCK]) -> [u8; BLOCK] {
    array::from_fn(|i| {
        let column = &round_key[i & !3..];
        [14, 11, 13, 9]
            .iter()
            .enumerate()
            .fold(0, |sum, (j, &factor)| {
                sum ^ gf_mul(column[(i + j) & 3], factor)
            })
    })
}

fn decryption_round_keys(key: &[u8; 32]) -> Vec<[u8; BLOCK]> {
    let mut round_keys = round_keys(key);
    round_keys.reverse();
    for round_key in &mut round_keys[1..14] {
        *round_key = inv_mix_columns(*round_key);
    }
    round_keys
}

fn schedule(round_keys: &[[u8; BLOCK]], len: usize) -> Vec<u8> {
    let mut schedule = round_keys.concat();
    schedule.extend(ROUNDS.to_ne_bytes());
    schedule.resize(len, 0);
    schedule
}

fn run(direction: Direction, case: &Case) -> Vec<u8> {
    LazyLock::force(&CPU);
    let len = case.input.len();
    assert!((BLOCK..=MAX_LEN).contains(&len));
    let (routine, key1, key2): (Routine, _, _) = match direction {
        Direction::Encrypt => (
            raw::aes_xts_encrypt,
            schedule(&round_keys(&case.key1), 244),
            schedule(&round_keys(&case.key2), 244),
        ),
        Direction::Decrypt => (
            raw::aes_xts_decrypt,
            schedule(&decryption_round_keys(&case.key1), 260),
            schedule(&round_keys(&case.key2), 260),
        ),
    };
    let mut output = [&vec![0; len][..], &GUARD].concat();
    // SAFETY: The CPU has AES and PMULL. The input holds `len` bytes and the
    // output at least as many, with `len` between 16 and 2^24. Each key holds
    // 244 bytes for encryption and 260 for decryption, and the tweak 16 bytes.
    // These are distinct live buffers.
    unsafe {
        routine(
            case.input.as_ptr(),
            output.as_mut_ptr(),
            u64::try_from(len).unwrap(),
            key1.as_ptr(),
            key2.as_ptr(),
            case.iv.as_ptr(),
        );
    }
    assert_eq!(output.split_off(len), GUARD);
    output
}

fn expected(direction: Direction, case: &Case) -> Vec<u8> {
    let xts = Xts128::new(
        Aes256::new(&case.key1.into()),
        Aes256::new(&case.key2.into()),
    );
    let mut output = case.input.clone();
    match direction {
        Direction::Encrypt => xts.encrypt_sector(&mut output, case.iv.into()),
        Direction::Decrypt => xts.decrypt_sector(&mut output, case.iv.into()),
    }
    output
}

fn input() -> impl Strategy<Value = Vec<u8>> {
    let len = prop_oneof![
        1 => Just(BLOCK),
        2 => (1..=12usize).prop_map(|blocks| blocks * BLOCK),
        1 => BLOCK + 1..2 * BLOCK,
        6 => BLOCK..=200,
    ];
    len.prop_flat_map(|len| vec(any::<u8>(), len))
}

fn case() -> impl Strategy<Value = Case> {
    (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        any::<[u8; BLOCK]>(),
        input(),
    )
        .prop_map(|(key1, key2, iv, input)| Case {
            key1,
            key2,
            iv,
            input,
        })
}

#[test]
fn ieee_p1619_vector_10_prefix() {
    let plaintext: [u8; 160] = array::from_fn(|i| u8::try_from(i).unwrap());
    let ciphertext = hex!(
        "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
        "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
        "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0"
        "c5cd4d5fff9dac89aeba122961d03a757123e9870f8acf1000020887891429ca"
        "2a3e7a7d7df7b10355165c8b9a6d0a7de8b062c4500dc4cd120c0f7418dae3d0"
    );
    let mut case = Case {
        key1: hex!("2718281828459045235360287471352662497757247093699959574966967627"),
        key2: hex!("3141592653589793238462643383279502884197169399375105820974944592"),
        iv: hex!("ff000000000000000000000000000000"),
        input: plaintext.to_vec(),
    };
    assert_eq!(run(Direction::Encrypt, &case), ciphertext);
    case.input = ciphertext.to_vec();
    assert_eq!(run(Direction::Decrypt, &case), plaintext);
}

#[test]
fn longest_input() {
    let mut case = Case {
        key1: array::from_fn(|i| u8::try_from(i).unwrap()),
        key2: array::from_fn(|i| u8::try_from(i + 32).unwrap()),
        iv: [0x5a; BLOCK],
        input: (0..=250).cycle().take(MAX_LEN).collect(),
    };
    let ciphertext = run(Direction::Encrypt, &case);
    assert!(ciphertext == expected(Direction::Encrypt, &case));
    let plaintext = core::mem::replace(&mut case.input, ciphertext);
    assert!(run(Direction::Decrypt, &case) == plaintext);
}

proptest! {
    #[test]
    fn encrypt(case in case()) {
        prop_assert_eq!(run(Direction::Encrypt, &case), expected(Direction::Encrypt, &case));
    }

    #[test]
    fn decrypt(case in case()) {
        prop_assert_eq!(run(Direction::Decrypt, &case), expected(Direction::Decrypt, &case));
    }
}
