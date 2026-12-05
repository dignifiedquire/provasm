//! Equivalence tests between the secp256k1 routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use std::sync::LazyLock;

use num_bigint::BigUint;
use proptest::prelude::*;
use provasm_test_support::{Curve, Point, below, number, pack, unpack, words};

const N: usize = 4;

type Words = [u64; N];
type Jacobian = [u64; 3 * N];
type Affine = [u64; 2 * N];
type Unary = fn(&mut Words, &Words);
type Binary = fn(&mut Words, &Words, &Words);
type Scale = fn(&mut Words, u64, &Words);

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use provasm_k256::aarch64::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use provasm_k256::x86_64::*;
    use provasm_k256::{Adx, x86_64 as k256};

    fn cpu() -> Adx {
        Adx::detect().unwrap()
    }

    macro_rules! with_cpu {
        ($($name:ident($($argument:ident: $ty:ty),*) $(-> $result:ty)?;)*) => {$(
            pub(crate) fn $name($($argument: $ty),*) $(-> $result)? {
                k256::$name($($argument,)* cpu())
            }
        )*};
    }

    with_cpu! {
        bignum_cmul_p256k1(z: &mut [u64; 4], c: u64, x: &[u64; 4]);
        bignum_montmul_p256k1(z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]);
        bignum_montsqr_p256k1(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_mul_p256k1(z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]);
        bignum_sqr_p256k1(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_tomont_p256k1(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_triple_p256k1(z: &mut [u64; 4], x: &[u64; 4]);
        secp256k1_jadd(p3: &mut [u64; 12], p1: &[u64; 12], p2: &[u64; 12]);
        secp256k1_jdouble(p3: &mut [u64; 12], p1: &[u64; 12]);
        secp256k1_jmixadd(p3: &mut [u64; 12], p1: &[u64; 12], p2: &[u64; 8]);
    }
}

static CURVE: LazyLock<Curve> = LazyLock::new(Curve::secp256k1);

fn radix() -> BigUint {
    BigUint::from(1u8) << 256
}

fn point_radix() -> BigUint {
    BigUint::from(1u8)
}

fn unary(routine: Unary, x: &Words) -> BigUint {
    let mut z = [u64::MAX; N];
    routine(&mut z, x);
    number(&z)
}

fn binary(routine: Binary, x: &Words, y: &Words) -> BigUint {
    let mut z = [u64::MAX; N];
    routine(&mut z, x, y);
    number(&z)
}

fn encode(point: &Point, z: u64) -> Jacobian {
    let [x, y, z] = CURVE.jacobian(point, &BigUint::from(z), &point_radix());
    pack(&[&x, &y, &z])
}

fn decode(words: &Jacobian) -> Point {
    let coordinates = unpack(words, 3);
    assert!(coordinates.iter().all(|coordinate| coordinate < &CURVE.p));
    CURVE.affine(&coordinates, &point_radix())
}

fn reduce<const K: usize>(x: &[u64; K]) -> [BigUint; 2] {
    let routines: [fn(&mut Words, &[u64; K]); 2] =
        [routines::bignum_mod_p256k1, routines::bignum_mod_n256k1];
    routines.map(|routine| {
        let mut z = [u64::MAX; N];
        routine(&mut z, x);
        number(&z)
    })
}

fn field() -> impl Strategy<Value = Words> {
    below(&CURVE.p)
}

fn point() -> impl Strategy<Value = Point> {
    let multiple = |scalar: Words| CURVE.multiply(&number(&scalar), &CURVE.generator());
    prop_oneof![
        1 => Just(None),
        1 => Just(CURVE.generator()),
        8 => words().prop_map(multiple),
    ]
}

proptest! {
    #[test]
    fn add(x in field(), y in field()) {
        let expected = (number(&x) + number(&y)) % &CURVE.p;
        prop_assert_eq!(binary(routines::bignum_add_p256k1, &x, &y), expected);
    }

    #[test]
    fn sub(x in field(), y in field()) {
        let expected = (number(&x) + &CURVE.p - number(&y)) % &CURVE.p;
        prop_assert_eq!(binary(routines::bignum_sub_p256k1, &x, &y), expected);
    }

    #[test]
    fn neg(x in field(), flag in prop_oneof![Just(0), any::<u64>()]) {
        let negative = (&CURVE.p - number(&x)) % &CURVE.p;
        prop_assert_eq!(unary(routines::bignum_neg_p256k1, &x), negative.clone());
        let mut z = [u64::MAX; N];
        routines::bignum_optneg_p256k1(&mut z, flag, &x);
        prop_assert_eq!(number(&z), if flag == 0 { number(&x) } else { negative });
    }

    #[test]
    fn double_and_half(x in field()) {
        let p = &CURVE.p;
        let half = CURVE.inverse(&BigUint::from(2u8));
        prop_assert_eq!(unary(routines::bignum_double_p256k1, &x), (number(&x) * 2u8) % p);
        prop_assert_eq!(unary(routines::bignum_half_p256k1, &x), (number(&x) * half) % p);
    }

    #[test]
    fn triple(x in words()) {
        let routines: [Unary; 2] = [routines::bignum_triple_p256k1, routines::bignum_triple_p256k1_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * 3u8) % &CURVE.p);
        }
    }

    #[test]
    fn cmul(x in field(), c in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()]) {
        let routines: [Scale; 2] = [routines::bignum_cmul_p256k1, routines::bignum_cmul_p256k1_alt];
        for routine in routines {
            let mut z = [u64::MAX; N];
            routine(&mut z, c, &x);
            prop_assert_eq!(number(&z), (number(&x) * c) % &CURVE.p);
        }
    }

    #[test]
    fn tomont(x in words()) {
        let routines: [Unary; 2] = [routines::bignum_tomont_p256k1, routines::bignum_tomont_p256k1_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * radix()) % &CURVE.p);
        }
    }

    #[test]
    fn demont(x in field(), any in words()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        prop_assert_eq!(unary(routines::bignum_demont_p256k1, &x), (number(&x) * &inverse) % p);
        prop_assert_eq!(unary(routines::bignum_deamont_p256k1, &any), (number(&any) * &inverse) % p);
    }

    #[test]
    fn montmul(x in field(), y in field()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let routines: [Binary; 2] = [routines::bignum_montmul_p256k1, routines::bignum_montmul_p256k1_alt];
        for routine in routines {
            let expected = (number(&x) * number(&y) * &inverse) % p;
            prop_assert_eq!(binary(routine, &x, &y), expected);
        }
    }

    #[test]
    fn montsqr(x in field()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let routines: [Unary; 2] = [routines::bignum_montsqr_p256k1, routines::bignum_montsqr_p256k1_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * number(&x) * &inverse) % p);
        }
    }

    #[test]
    fn mul(x in words(), y in words()) {
        let routines: [Binary; 2] = [routines::bignum_mul_p256k1, routines::bignum_mul_p256k1_alt];
        for routine in routines {
            prop_assert_eq!(binary(routine, &x, &y), (number(&x) * number(&y)) % &CURVE.p);
        }
    }

    #[test]
    fn sqr(x in words()) {
        let routines: [Unary; 2] = [routines::bignum_sqr_p256k1, routines::bignum_sqr_p256k1_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * number(&x)) % &CURVE.p);
        }
    }

    #[test]
    fn mod_p_and_mod_n(x in words(), short in words::<3>(), long in words::<9>()) {
        let (p, n) = (&CURVE.p, &CURVE.n);
        prop_assert_eq!(unary(routines::bignum_mod_p256k1_4, &x), number(&x) % p);
        prop_assert_eq!(unary(routines::bignum_mod_n256k1_4, &x), number(&x) % n);
        prop_assert_eq!(reduce(&x), [number(&x) % p, number(&x) % n]);
        prop_assert_eq!(reduce(&short), [number(&short) % p, number(&short) % n]);
        prop_assert_eq!(reduce(&long), [number(&long) % p, number(&long) % n]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn jdouble(point in point(), z in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian); 2] = [routines::secp256k1_jdouble, routines::secp256k1_jdouble_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&point, z));
            prop_assert_eq!(decode(&sum), CURVE.add(&point, &point));
        }
    }

    #[test]
    fn jadd(left in point(), right in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        prop_assume!(left != right || right.is_none());
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::secp256k1_jadd, routines::secp256k1_jadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z1), &encode(&right, z2));
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }

    #[test]
    fn jadd_of_opposite_points(point in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::secp256k1_jadd, routines::secp256k1_jadd_alt];
        let opposite = CURVE.negate(&point);
        prop_assume!(opposite != point || point.is_none());
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&point, z1), &encode(&opposite, z2));
            prop_assert_eq!(decode(&sum), None);
        }
    }

    #[test]
    fn jmixadd(left in point(), right in point(), z in 1..u64::MAX) {
        prop_assume!(left != right);
        let Some((x, y)) = &right else { return Ok(()) };
        let (p, radix) = (&CURVE.p, point_radix());
        let affine: Affine = pack(&[&((x * &radix) % p), &((y * &radix) % p)]);
        let routines: [fn(&mut Jacobian, &Jacobian, &Affine); 2] = [routines::secp256k1_jmixadd, routines::secp256k1_jmixadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z), &affine);
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }
}
