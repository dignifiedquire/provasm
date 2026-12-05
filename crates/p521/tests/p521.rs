//! Equivalence tests between the NIST P-521 routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use std::sync::LazyLock;

use num_bigint::BigUint;
use proptest::prelude::*;
use provasm_test_support::{Curve, Point, below, number, pack, unpack, words};

const N: usize = 9;

type Words = [u64; N];
type Jacobian = [u64; 3 * N];
type Affine = [u64; 2 * N];
type Unary = fn(&mut Words, &Words);
type Binary = fn(&mut Words, &Words, &Words);
type Scale = fn(&mut Words, u64, &Words);

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use provasm_p521::aarch64::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use provasm_p521::x86_64::*;
    use provasm_p521::{Adx, x86_64 as p521};

    fn cpu() -> Adx {
        Adx::detect().unwrap()
    }

    macro_rules! with_cpu {
        ($($name:ident($($argument:ident: $ty:ty),*) $(-> $result:ty)?;)*) => {$(
            pub(crate) fn $name($($argument: $ty),*) $(-> $result)? {
                p521::$name($($argument,)* cpu())
            }
        )*};
    }

    with_cpu! {
        bignum_cmul_p521(z: &mut [u64; 9], c: u64, x: &[u64; 9]);
        bignum_mod_n521_9(z: &mut [u64; 9], x: &[u64; 9]);
        bignum_montmul_p521(z: &mut [u64; 9], x: &[u64; 9], y: &[u64; 9]);
        bignum_montsqr_p521(z: &mut [u64; 9], x: &[u64; 9]);
        bignum_mul_p521(z: &mut [u64; 9], x: &[u64; 9], y: &[u64; 9]);
        bignum_sqr_p521(z: &mut [u64; 9], x: &[u64; 9]);
        bignum_triple_p521(z: &mut [u64; 9], x: &[u64; 9]);
        p521_jadd(p3: &mut [u64; 27], p1: &[u64; 27], p2: &[u64; 27]);
        p521_jdouble(p3: &mut [u64; 27], p1: &[u64; 27]);
        p521_jmixadd(p3: &mut [u64; 27], p1: &[u64; 27], p2: &[u64; 18]);
        p521_jscalarmul(res: &mut [u64; 27], scalar: &[u64; 9], point: &[u64; 27]);
    }
}

static CURVE: LazyLock<Curve> = LazyLock::new(Curve::p521);

fn radix() -> BigUint {
    BigUint::from(1u8) << 576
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

fn field() -> impl Strategy<Value = Words> {
    below(&CURVE.p)
}

fn scalar() -> impl Strategy<Value = Words> {
    let n = &CURVE.n;
    prop_oneof![
        6 => words(),
        1 => Just(pack(&[n])),
        1 => Just(pack(&[&(n - 1u8)])),
        1 => Just(pack(&[&(n + 1u8)])),
    ]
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
        prop_assert_eq!(binary(routines::bignum_add_p521, &x, &y), expected);
    }

    #[test]
    fn sub(x in field(), y in field()) {
        let expected = (number(&x) + &CURVE.p - number(&y)) % &CURVE.p;
        prop_assert_eq!(binary(routines::bignum_sub_p521, &x, &y), expected);
    }

    #[test]
    fn neg(x in field(), flag in prop_oneof![Just(0), any::<u64>()]) {
        let negative = (&CURVE.p - number(&x)) % &CURVE.p;
        prop_assert_eq!(unary(routines::bignum_neg_p521, &x), negative.clone());
        let mut z = [u64::MAX; N];
        routines::bignum_optneg_p521(&mut z, flag, &x);
        prop_assert_eq!(number(&z), if flag == 0 { number(&x) } else { negative });
    }

    #[test]
    fn double_and_half(x in field()) {
        let p = &CURVE.p;
        let half = CURVE.inverse(&BigUint::from(2u8));
        prop_assert_eq!(unary(routines::bignum_double_p521, &x), (number(&x) * 2u8) % p);
        prop_assert_eq!(unary(routines::bignum_half_p521, &x), (number(&x) * half) % p);
    }

    #[test]
    fn triple(x in field()) {
        let routines: [Unary; 2] = [routines::bignum_triple_p521, routines::bignum_triple_p521_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * 3u8) % &CURVE.p);
        }
    }

    #[test]
    fn cmul(x in field(), c in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()]) {
        let routines: [Scale; 2] = [routines::bignum_cmul_p521, routines::bignum_cmul_p521_alt];
        for routine in routines {
            let mut z = [u64::MAX; N];
            routine(&mut z, c, &x);
            prop_assert_eq!(number(&z), (number(&x) * c) % &CURVE.p);
        }
    }

    #[test]
    fn tomont(x in words()) {
        let routines: [Unary; 1] = [routines::bignum_tomont_p521];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * radix()) % &CURVE.p);
        }
    }

    #[test]
    fn demont(x in field(), any in words()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let exact: [Unary; 1] = [routines::bignum_demont_p521];
        let almost: [Unary; 1] = [routines::bignum_deamont_p521];
        for routine in exact {
            prop_assert_eq!(unary(routine, &x), (number(&x) * &inverse) % p);
        }
        for routine in almost {
            prop_assert_eq!(unary(routine, &any), (number(&any) * &inverse) % p);
        }
    }

    #[test]
    fn montmul(x in field(), y in field()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let routines: [Binary; 2] = [routines::bignum_montmul_p521, routines::bignum_montmul_p521_alt];
        for routine in routines {
            let expected = (number(&x) * number(&y) * &inverse) % p;
            prop_assert_eq!(binary(routine, &x, &y), expected);
        }
    }

    #[test]
    fn montsqr(x in field()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let routines: [Unary; 2] = [routines::bignum_montsqr_p521, routines::bignum_montsqr_p521_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * number(&x) * &inverse) % p);
        }
    }

    #[test]
    fn mul(x in field(), y in field()) {
        let routines: [Binary; 2] = [routines::bignum_mul_p521, routines::bignum_mul_p521_alt];
        for routine in routines {
            prop_assert_eq!(binary(routine, &x, &y), (number(&x) * number(&y)) % &CURVE.p);
        }
    }

    #[test]
    fn sqr(x in field()) {
        let routines: [Unary; 2] = [routines::bignum_sqr_p521, routines::bignum_sqr_p521_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * number(&x)) % &CURVE.p);
        }
    }

    #[test]
    fn inv(x in prop_oneof![8 => words(), 1 => Just([0; N]), 1 => Just(pack(&[&CURVE.p]))]) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(number(&x) % p));
        prop_assert_eq!(unary(routines::bignum_inv_p521, &x), inverse.clone());
    }

    #[test]
    fn mod_p_and_mod_n(x in words()) {
        prop_assert_eq!(unary(routines::bignum_mod_p521_9, &x), number(&x) % &CURVE.p);
        let routines: [Unary; 2] = [routines::bignum_mod_n521_9, routines::bignum_mod_n521_9_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), number(&x) % &CURVE.n);
        }
    }

    #[test]
    fn bytes(x in field()) {
        let mut bytes = [0xa5; 66];
        routines::bignum_tolebytes_p521(&mut bytes, &x);
        prop_assert_eq!(BigUint::from_bytes_le(&bytes), number(&x));
        let mut z = [u64::MAX; N];
        routines::bignum_fromlebytes_p521(&mut z, &bytes);
        prop_assert_eq!(z, x);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn jdouble(point in point(), z in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian); 2] = [routines::p521_jdouble, routines::p521_jdouble_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&point, z));
            prop_assert_eq!(decode(&sum), CURVE.add(&point, &point));
        }
    }

    #[test]
    fn jadd(left in point(), right in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        prop_assume!(left != right || right.is_none());
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::p521_jadd, routines::p521_jadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z1), &encode(&right, z2));
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }

    #[test]
    fn jadd_of_opposite_points(point in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::p521_jadd, routines::p521_jadd_alt];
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
        let routines: [fn(&mut Jacobian, &Jacobian, &Affine); 2] = [routines::p521_jmixadd, routines::p521_jmixadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z), &affine);
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }

    #[test]
    fn jscalarmul(scalar in scalar(), point in point(), z in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Words, &Jacobian); 2] = [routines::p521_jscalarmul, routines::p521_jscalarmul_alt];
        let expected = CURVE.multiply(&number(&scalar), &point);
        for routine in routines {
            let mut product = [u64::MAX; 3 * N];
            routine(&mut product, &scalar, &encode(&point, z));
            prop_assert_eq!(decode(&product), expected.clone());
        }
    }
}
