//! Equivalence tests between the Keccak permutations and a portable reference.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use keccak::Keccak;
use proptest::prelude::*;
#[cfg(target_arch = "aarch64")]
use provasm_keccak::aarch64 as sha3;
#[cfg(target_arch = "x86_64")]
use provasm_keccak::x86_64 as sha3;
use provasm_test_support::words;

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

fn permute_each_state<const N: usize>(input: &[u64; N]) -> [u64; N] {
    let mut output = *input;
    for chunk in output.as_chunks_mut::<25>().0 {
        reference(chunk);
    }
    output
}

fn permute_with_the_keccak_crate(mut state: [u64; 25]) -> [u64; 25] {
    Keccak::new().with_f1600(|f1600| f1600(&mut state));
    state
}

#[test]
fn reference_permutation_matches_the_keccak_crate_for_the_zero_state() {
    assert_eq!(
        permute_each_state(&[0; 25]),
        permute_with_the_keccak_crate([0; 25])
    );
}

proptest! {
    #[test]
    fn reference_permutation_matches_the_keccak_crate(input in words::<25>()) {
        prop_assert_eq!(permute_each_state(&input), permute_with_the_keccak_crate(input));
    }
}

#[cfg(target_arch = "aarch64")]
proptest! {
    #[test]
    fn keccak_f1600(input in words::<25>()) {
        let token = provasm_keccak::Sha3::detect().unwrap();
        let mut outputs = [input; 3];
        let [plain, alt, alt2] = &mut outputs;
        sha3::sha3_keccak_f1600(plain);
        sha3::sha3_keccak_f1600_alt(alt, token);
        sha3::sha3_keccak_f1600_alt2(alt2);
        prop_assert_eq!(outputs, [permute_each_state(&input); 3]);
    }

    #[test]
    fn keccak2_f1600(input in words::<50>()) {
        let token = provasm_keccak::Sha3::detect().unwrap();
        let mut outputs = [input; 2];
        let [plain, alt] = &mut outputs;
        sha3::sha3_keccak2_f1600(plain, token);
        sha3::sha3_keccak2_f1600_alt(alt, token);
        prop_assert_eq!(outputs, [permute_each_state(&input); 2]);
    }

    #[test]
    fn keccak4_f1600(input in words::<100>()) {
        let token = provasm_keccak::Sha3::detect().unwrap();
        let mut outputs = [input; 3];
        let [plain, alt, alt2] = &mut outputs;
        sha3::sha3_keccak4_f1600(plain, token);
        sha3::sha3_keccak4_f1600_alt(alt);
        sha3::sha3_keccak4_f1600_alt2(alt2, token);
        prop_assert_eq!(outputs, [permute_each_state(&input); 3]);
    }
}

#[cfg(target_arch = "x86_64")]
proptest! {
    #[test]
    fn keccak4_f1600(input in words::<100>()) {
        let token = provasm_keccak::Avx2::detect().unwrap();
        let mut outputs = [input; 2];
        let [plain, alt] = &mut outputs;
        sha3::sha3_keccak4_f1600(plain, token);
        sha3::sha3_keccak4_f1600_alt(alt, token);
        prop_assert_eq!(outputs, [permute_each_state(&input); 2]);
    }
}
