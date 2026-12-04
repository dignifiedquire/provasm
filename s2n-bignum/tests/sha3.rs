//! Keccak permutations against a portable reference.
#![cfg(feature = "sha3")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

#[cfg(target_arch = "aarch64")]
use s2n_bignum::aarch64::sha3;
#[cfg(target_arch = "x86_64")]
use s2n_bignum::x86_64::sha3;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn reference(state: &mut [u64; 25]) {
    for constant in ROUND_CONSTANTS {
        let parity: [u64; 5] =
            core::array::from_fn(|x| (0..5).fold(0, |p, y| p ^ state[x + 5 * y]));
        for x in 0..5 {
            let mix = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= mix;
            }
        }
        let mut moved = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                moved[y + 5 * ((2 * x + 3 * y) % 5)] =
                    state[x + 5 * y].rotate_left(ROTATIONS[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] =
                    moved[x + 5 * y] ^ (!moved[(x + 1) % 5 + 5 * y] & moved[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= constant;
    }
}

fn states<const N: usize>() -> impl Iterator<Item = [u64; N]> {
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..32).map(move |case| {
        core::array::from_fn(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            match case {
                0 => 0,
                1 => u64::MAX,
                _ => seed,
            }
        })
    })
}

fn permute_each_state<const N: usize>(input: &[u64; N]) -> [u64; N] {
    let mut output = *input;
    for chunk in output.as_chunks_mut::<25>().0 {
        reference(chunk);
    }
    output
}

#[test]
fn reference_permutation_matches_the_known_answer_for_the_zero_state() {
    let mut state = [0u64; 25];
    reference(&mut state);
    assert_eq!(state[0], 0xF125_8F79_40E1_DDE7);
    assert_eq!(state[24], 0xEAF1_FF7B_5CEC_A249);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn every_permutation_variant_equals_the_reference_on_each_state() {
    let token = s2n_bignum::Sha3::detect().unwrap();
    for input in states::<25>() {
        let mut outputs = [input; 3];
        let [plain, alt, alt2] = &mut outputs;
        sha3::sha3_keccak_f1600(plain);
        sha3::sha3_keccak_f1600_alt(alt, token);
        sha3::sha3_keccak_f1600_alt2(alt2);
        assert_eq!(outputs, [permute_each_state(&input); 3]);
    }
    for input in states::<50>() {
        let mut outputs = [input; 2];
        let [plain, alt] = &mut outputs;
        sha3::sha3_keccak2_f1600(plain, token);
        sha3::sha3_keccak2_f1600_alt(alt, token);
        assert_eq!(outputs, [permute_each_state(&input); 2]);
    }
    for input in states::<100>() {
        let mut outputs = [input; 3];
        let [plain, alt, alt2] = &mut outputs;
        sha3::sha3_keccak4_f1600(plain, token);
        sha3::sha3_keccak4_f1600_alt(alt);
        sha3::sha3_keccak4_f1600_alt2(alt2, token);
        assert_eq!(outputs, [permute_each_state(&input); 3]);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn every_permutation_variant_equals_the_reference_on_each_state() {
    let token = s2n_bignum::Avx2::detect().unwrap();
    for input in states::<100>() {
        let mut state = input;
        sha3::sha3_keccak4_f1600(&mut state, token);
        assert_eq!(state, permute_each_state(&input));
        let mut state = input;
        sha3::sha3_keccak4_f1600_alt(&mut state, token);
        assert_eq!(state, permute_each_state(&input));
    }
}
