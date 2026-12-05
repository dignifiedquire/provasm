//! Equivalence tests between the fixed-size multiplication routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]

use num_bigint::BigUint;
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

    pub(crate) fn cpu() -> Adx {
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

type Reduction = fn(&mut [u64], &[u64], u64) -> u64;

fn emontredc_8n(z: &mut [u64], m: &[u64], w: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    routines::cpu();
    let k = u64::try_from(m.len()).unwrap();
    assert!(k.is_multiple_of(8) && z.len() == 2 * m.len());
    // SAFETY: `z` holds `2 * k` words, `m` holds `k` words and `k` is a multiple of 8.
    unsafe { routines::raw::bignum_emontredc_8n(k, z.as_mut_ptr(), m.as_ptr(), w) }
}

#[cfg(target_arch = "aarch64")]
fn emontredc_8n_cdiff(z: &mut [u64], m: &[u64], w: u64) -> u64 {
    let k = u64::try_from(m.len()).unwrap();
    assert!(k.is_multiple_of(8) && k >= 16 && z.len() == 2 * m.len());
    let mut precalc = vec![u64::MAX; 3 * m.len() - 12];
    // SAFETY: `z` holds `2 * k` words, `m` holds `k` words, `k` is a multiple of 8 and at least
    // 16, and the buffer holds `12 * (k / 4 - 1)` words.
    unsafe {
        routines::raw::bignum_emontredc_8n_cdiff(
            k,
            z.as_mut_ptr(),
            m.as_ptr(),
            w,
            precalc.as_mut_ptr(),
        )
    }
}

fn negated_inverse(word: u64) -> u64 {
    let radix = BigUint::from(1u8) << 64;
    let inverse = BigUint::from(word).modinv(&radix).unwrap();
    (radix - inverse).to_u64_digits().first().copied().unwrap()
}

fn reduces(routine: Reduction, z: &[u64], m: &[u64]) -> bool {
    let radix = BigUint::from(1u8) << (64 * m.len());
    let mut reduced = z.to_vec();
    let carry = routine(
        &mut reduced,
        m,
        negated_inverse(m.first().copied().unwrap()),
    );
    let (quotient, high) = reduced.split_at(m.len());
    number(z) + number(quotient) * number(m) == &radix * (&radix * carry + number(high))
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
    fn emontredc_8n_of_8_and_16(z8 in words::<16>(), m8 in words::<8>(), z16 in words::<32>(), m16 in words::<16>()) {
        let (mut m8, mut m16) = (m8, m16);
        m8[0] |= 1;
        m16[0] |= 1;
        prop_assert!(reduces(emontredc_8n, &z8, &m8));
        prop_assert!(reduces(emontredc_8n, &z16, &m16));
        #[cfg(target_arch = "aarch64")]
        prop_assert!(reduces(emontredc_8n_cdiff, &z16, &m16));
    }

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
