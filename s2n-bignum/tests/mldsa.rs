#![cfg(feature = "mldsa")]

use s2n_bignum::Aligned;
#[cfg(target_arch = "x86_64")]
use s2n_bignum::Avx2;
#[cfg(target_arch = "aarch64")]
use s2n_bignum::aarch64::mldsa;
#[cfg(target_arch = "x86_64")]
use s2n_bignum::x86_64::mldsa;

const Q: i64 = 8_380_417;

type Polynomial = Aligned<[i32; 256]>;

fn polynomials() -> impl Iterator<Item = [i32; 256]> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..64).map(move |case| {
        core::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let value = match case {
                0 => -(Q - 1),
                1 => Q - 1,
                2 => 0,
                _ => i64::try_from(state % (2 * Q.unsigned_abs() - 1)).unwrap() - (Q - 1),
            };
            i32::try_from(value).unwrap()
        })
    })
}

fn centered(value: i32) -> i32 {
    let residue = i64::from(value).rem_euclid(Q);
    let centered = if residue > Q / 2 {
        residue - Q
    } else {
        residue
    };
    i32::try_from(centered).unwrap()
}

#[cfg(target_arch = "aarch64")]
fn ntt(a: &mut Polynomial) {
    mldsa::mldsa_ntt_arm(&mut a.0);
}

#[cfg(target_arch = "aarch64")]
fn intt(a: &mut Polynomial) {
    mldsa::mldsa_intt_arm(&mut a.0);
}

#[cfg(target_arch = "aarch64")]
fn caddq(a: &mut Polynomial) {
    mldsa::mldsa_caddq(&mut a.0);
}

#[cfg(target_arch = "x86_64")]
fn ntt(a: &mut Polynomial) {
    mldsa::mldsa_ntt(a, Avx2::detect().unwrap());
}

#[cfg(target_arch = "x86_64")]
fn intt(a: &mut Polynomial) {
    mldsa::mldsa_intt(a, Avx2::detect().unwrap());
}

#[cfg(target_arch = "x86_64")]
fn caddq(a: &mut Polynomial) {
    mldsa::mldsa_caddq(a, Avx2::detect().unwrap());
}

#[test]
fn caddq_maps_every_tested_residue_to_its_canonical_value() {
    for input in polynomials() {
        let mut output = Aligned(input);
        caddq(&mut output);
        for (reduced, value) in output.0.iter().zip(input) {
            assert_eq!(i64::from(*reduced), i64::from(value).rem_euclid(Q));
        }
    }
}

#[test]
fn ntt_output_stays_within_the_proved_bound() {
    let bound = if cfg!(target_arch = "aarch64") {
        75_423_752
    } else {
        42_035_261
    };
    for input in polynomials() {
        let mut a = Aligned(input);
        ntt(&mut a);
        assert!(a.0.iter().all(|value| value.unsigned_abs() <= bound));
    }
}

#[test]
fn inverse_of_the_transform_returns_the_input_times_the_montgomery_radix() {
    let radix = (1i64 << 32) % Q;
    for input in polynomials() {
        let mut a = Aligned(input);
        ntt(&mut a);
        a.0 = a.0.map(centered);
        intt(&mut a);
        for (output, value) in a.0.iter().zip(input) {
            assert!(i64::from(output.unsigned_abs()) < Q);
            assert_eq!(
                i64::from(*output).rem_euclid(Q),
                (i64::from(value) * radix).rem_euclid(Q)
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn ntt_matches_the_definition_in_the_proof() {
    fn power(base: i64, mut exponent: u64) -> i64 {
        let (mut result, mut base) = (1, base % Q);
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = result * base % Q;
            }
            base = base * base % Q;
            exponent >>= 1;
        }
        result
    }
    for input in polynomials().take(8) {
        let mut a = Aligned(input);
        ntt(&mut a);
        for (k, output) in a.0.iter().enumerate() {
            let reversed = u64::from(u8::try_from(k).unwrap().reverse_bits());
            let expected = input.iter().zip(0u64..).fold(0, |sum, (value, j)| {
                (sum + i64::from(*value) * power(1753, (2 * reversed + 1) * j)).rem_euclid(Q)
            });
            assert_eq!(i64::from(*output).rem_euclid(Q), expected);
        }
    }
}
