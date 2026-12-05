//! Equivalence tests between the fixed-size multiplication routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]

use proptest::prelude::*;
use provasm_test_support::{number, words};

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use provasm_fastmul::aarch64::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use provasm_fastmul::x86_64::*;
    use provasm_fastmul::{Adx, x86_64 as fastmul};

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

fn mul<const N: usize, const M: usize>(
    routine: fn(&mut [u64; M], &[u64; N], &[u64; N]),
    x: &[u64; N],
    y: &[u64; N],
) -> bool {
    let mut z = [u64::MAX; M];
    routine(&mut z, x, y);
    number(&z) == number(x) * number(y)
}

fn sqr<const N: usize, const M: usize>(
    routine: fn(&mut [u64; M], &[u64; N]),
    x: &[u64; N],
) -> bool {
    let mut z = [u64::MAX; M];
    routine(&mut z, x);
    number(&z) == number(x).pow(2)
}

proptest! {
    #[test]
    fn mul_4_8(x in words(), y in words()) {
        prop_assert!(mul(routines::bignum_mul_4_8, &x, &y));
        prop_assert!(mul(routines::bignum_mul_4_8_alt, &x, &y));
    }

    #[test]
    fn mul_6_12(x in words(), y in words()) {
        prop_assert!(mul(routines::bignum_mul_6_12, &x, &y));
        prop_assert!(mul(routines::bignum_mul_6_12_alt, &x, &y));
    }

    #[test]
    fn mul_8_16(x in words(), y in words()) {
        prop_assert!(mul(routines::bignum_mul_8_16, &x, &y));
        prop_assert!(mul(routines::bignum_mul_8_16_alt, &x, &y));
    }

    #[test]
    fn sqr_4_8(x in words()) {
        prop_assert!(sqr(routines::bignum_sqr_4_8, &x));
        prop_assert!(sqr(routines::bignum_sqr_4_8_alt, &x));
    }

    #[test]
    fn sqr_6_12(x in words()) {
        prop_assert!(sqr(routines::bignum_sqr_6_12, &x));
        prop_assert!(sqr(routines::bignum_sqr_6_12_alt, &x));
    }

    #[test]
    fn sqr_8_16(x in words()) {
        prop_assert!(sqr(routines::bignum_sqr_8_16, &x));
        prop_assert!(sqr(routines::bignum_sqr_8_16_alt, &x));
    }

    #[test]
    fn kmul_16_32(x in words(), y in words(), scratch in any::<u64>()) {
        let mut z = [u64::MAX; 32];
        routines::bignum_kmul_16_32(&mut z, &x, &y, &mut [scratch; 32]);
        prop_assert_eq!(number(&z), number(&x) * number(&y));
    }

    #[test]
    fn kmul_32_64(x in words(), y in words(), scratch in any::<u64>()) {
        let mut z = [u64::MAX; 64];
        routines::bignum_kmul_32_64(&mut z, &x, &y, &mut [scratch; 96]);
        prop_assert_eq!(number(&z), number(&x) * number(&y));
    }

    #[test]
    fn ksqr_16_32(x in words(), scratch in any::<u64>()) {
        let mut z = [u64::MAX; 32];
        routines::bignum_ksqr_16_32(&mut z, &x, &mut [scratch; 24]);
        prop_assert_eq!(number(&z), number(&x).pow(2));
    }

    #[test]
    fn ksqr_32_64(x in words(), scratch in any::<u64>()) {
        let mut z = [u64::MAX; 64];
        routines::bignum_ksqr_32_64(&mut z, &x, &mut [scratch; 72]);
        prop_assert_eq!(number(&z), number(&x).pow(2));
    }
}
