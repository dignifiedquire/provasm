//! Fixed-size multiplication routines against the specifications their theorems state.
#![cfg(feature = "fastmul")]
#![allow(clippy::unwrap_used, reason = "tests")]

use num_bigint::BigUint;

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use s2n_bignum::aarch64::fastmul::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use s2n_bignum::x86_64::fastmul::*;
    use s2n_bignum::{Adx, x86_64::fastmul};

    fn cpu() -> Adx {
        Adx::detect().unwrap()
    }

    macro_rules! with_cpu {
        ($($name:ident($($argument:ident: $ty:ty),*);)*) => {$(
            pub(crate) fn $name($($argument: $ty),*) {
                fastmul::$name($($argument,)* cpu())
            }
        )*};
    }

    with_cpu! {
        bignum_kmul_16_32(z: &mut [u64; 32], x: &[u64; 16], y: &[u64; 16], t: &mut [u64; 32]);
        bignum_kmul_32_64(z: &mut [u64; 64], x: &[u64; 32], y: &[u64; 32], t: &mut [u64; 96]);
        bignum_ksqr_16_32(z: &mut [u64; 32], x: &[u64; 16], t: &mut [u64; 24]);
        bignum_ksqr_32_64(z: &mut [u64; 64], x: &[u64; 32], t: &mut [u64; 72]);
        bignum_mul_4_8(z: &mut [u64; 8], x: &[u64; 4], y: &[u64; 4]);
        bignum_mul_6_12(z: &mut [u64; 12], x: &[u64; 6], y: &[u64; 6]);
        bignum_mul_8_16(z: &mut [u64; 16], x: &[u64; 8], y: &[u64; 8]);
        bignum_sqr_4_8(z: &mut [u64; 8], x: &[u64; 4]);
        bignum_sqr_6_12(z: &mut [u64; 12], x: &[u64; 6]);
        bignum_sqr_8_16(z: &mut [u64; 16], x: &[u64; 8]);
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn number(words: &[u64]) -> BigUint {
    let sum = |sum: BigUint, word: &u64| (sum << 64) + *word;
    words.iter().rev().fold(BigUint::ZERO, sum)
}

fn samples<const N: usize>(seed: u64) -> Vec<[u64; N]> {
    let mut random = Random(seed);
    let mut samples = vec![[0; N], [u64::MAX; N]];
    samples.push(core::array::from_fn(|i| u64::from(i == 0)));
    samples.push(core::array::from_fn(|i| u64::from(i + 1 == N) << 63));
    samples.extend((0..28).map(|_| core::array::from_fn(|_| random.next())));
    samples
}

fn check_mul<const N: usize, const M: usize>(mul: fn(&mut [u64; M], &[u64; N], &[u64; N])) {
    for x in samples::<N>(1) {
        for y in samples::<N>(2) {
            let mut z = [u64::MAX; M];
            mul(&mut z, &x, &y);
            assert_eq!(number(&z), number(&x) * number(&y));
        }
    }
}

fn check_sqr<const N: usize, const M: usize>(sqr: fn(&mut [u64; M], &[u64; N])) {
    for x in samples::<N>(3) {
        let mut z = [u64::MAX; M];
        sqr(&mut z, &x);
        assert_eq!(number(&z), number(&x).pow(2));
    }
}

#[test]
fn mul_routines_return_the_full_product() {
    check_mul(routines::bignum_mul_4_8);
    check_mul(routines::bignum_mul_4_8_alt);
    check_mul(routines::bignum_mul_6_12);
    check_mul(routines::bignum_mul_6_12_alt);
    check_mul(routines::bignum_mul_8_16);
    check_mul(routines::bignum_mul_8_16_alt);
}

#[test]
fn sqr_routines_return_the_full_square() {
    check_sqr(routines::bignum_sqr_4_8);
    check_sqr(routines::bignum_sqr_4_8_alt);
    check_sqr(routines::bignum_sqr_6_12);
    check_sqr(routines::bignum_sqr_6_12_alt);
    check_sqr(routines::bignum_sqr_8_16);
    check_sqr(routines::bignum_sqr_8_16_alt);
}

#[test]
fn kmul_routines_return_the_full_product_whatever_the_scratch_space_holds() {
    for (x, y) in samples::<16>(4)
        .into_iter()
        .zip(samples::<16>(5).into_iter().rev())
    {
        let mut z = [u64::MAX; 32];
        routines::bignum_kmul_16_32(&mut z, &x, &y, &mut [x[0]; 32]);
        assert_eq!(number(&z), number(&x) * number(&y));
    }
    for (x, y) in samples::<32>(6)
        .into_iter()
        .zip(samples::<32>(7).into_iter().rev())
    {
        let mut z = [u64::MAX; 64];
        routines::bignum_kmul_32_64(&mut z, &x, &y, &mut [x[0]; 96]);
        assert_eq!(number(&z), number(&x) * number(&y));
    }
}

#[test]
fn ksqr_routines_return_the_full_square_whatever_the_scratch_space_holds() {
    for x in samples::<16>(8) {
        let mut z = [u64::MAX; 32];
        routines::bignum_ksqr_16_32(&mut z, &x, &mut [x[0]; 24]);
        assert_eq!(number(&z), number(&x).pow(2));
    }
    for x in samples::<32>(9) {
        let mut z = [u64::MAX; 64];
        routines::bignum_ksqr_32_64(&mut z, &x, &mut [x[0]; 72]);
        assert_eq!(number(&z), number(&x).pow(2));
    }
}
