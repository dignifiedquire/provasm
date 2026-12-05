//! Equivalence tests between the NIST P-256 routines and `num_bigint::BigUint`.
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
type Tabulated = unsafe extern "C" fn(*mut u64, *const u64, u64, *const u64);
#[cfg(target_arch = "x86_64")]
type Tabulated = unsafe extern "sysv64" fn(*mut u64, *const u64, u64, *const u64);

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use provasm_p256::aarch64::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use provasm_p256::x86_64::*;
    use provasm_p256::{Adx, x86_64 as p256};

    pub(crate) fn cpu() -> Adx {
        Adx::detect().unwrap()
    }

    macro_rules! with_cpu {
        ($($name:ident($($argument:ident: $ty:ty),*) $(-> $result:ty)?;)*) => {$(
            pub(crate) fn $name($($argument: $ty),*) $(-> $result)? {
                p256::$name($($argument,)* cpu())
            }
        )*};
    }

    with_cpu! {
        bignum_cmul_p256(z: &mut [u64; 4], c: u64, x: &[u64; 4]);
        bignum_deamont_p256(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_demont_p256(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_montmul_p256(z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]);
        bignum_montsqr_p256(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_tomont_p256(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_triple_p256(z: &mut [u64; 4], x: &[u64; 4]);
        p256_montjadd(p3: &mut [u64; 12], p1: &[u64; 12], p2: &[u64; 12]);
        p256_montjdouble(p3: &mut [u64; 12], p1: &[u64; 12]);
        p256_montjmixadd(p3: &mut [u64; 12], p1: &[u64; 12], p2: &[u64; 8]);
        p256_montjscalarmul(res: &mut [u64; 12], scalar: &[u64; 4], point: &[u64; 12]);
        p256_scalarmul(res: &mut [u64; 8], scalar: &[u64; 4], point: &[u64; 8]);
    }

    pub(crate) fn bignum_mod_n256<const K: usize>(z: &mut [u64; 4], x: &[u64; K]) {
        p256::bignum_mod_n256(z, x, cpu());
    }

    pub(crate) fn bignum_mod_p256<const K: usize>(z: &mut [u64; 4], x: &[u64; K]) {
        p256::bignum_mod_p256(z, x, cpu());
    }
}

static CURVE: LazyLock<Curve> = LazyLock::new(Curve::p256);

fn radix() -> BigUint {
    BigUint::from(1u8) << 256
}

fn point_radix() -> BigUint {
    radix()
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

fn tabulate(point: &Point, blocksize: u64) -> Vec<u64> {
    let (p, radix) = (&CURVE.p, point_radix());
    let mut table = Vec::new();
    let mut base = point.clone();
    for _ in 0..=256 / blocksize {
        let mut multiple = base.clone();
        for _ in 0..1u64 << (blocksize - 1) {
            let (x, y) = multiple.as_ref().unwrap();
            table.extend(pack::<{ 2 * N }>(&[
                &((x * &radix) % p),
                &((y * &radix) % p),
            ]));
            multiple = CURVE.add(&multiple, &base);
        }
        base = CURVE.multiply(&(BigUint::from(1u8) << blocksize), &base);
    }
    table
}

fn reduce<const K: usize>(x: &[u64; K]) -> [BigUint; 2] {
    let by_p: [fn(&mut Words, &[u64; K]); 2] =
        [routines::bignum_mod_p256, routines::bignum_mod_p256_alt];
    let by_n: [fn(&mut Words, &[u64; K]); 2] =
        [routines::bignum_mod_n256, routines::bignum_mod_n256_alt];
    let run = |routines: [fn(&mut Words, &[u64; K]); 2]| {
        let [first, second] = routines.map(|routine| {
            let mut z = [u64::MAX; N];
            routine(&mut z, x);
            number(&z)
        });
        assert_eq!(first, second);
        first
    };
    [run(by_p), run(by_n)]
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
        prop_assert_eq!(binary(routines::bignum_add_p256, &x, &y), expected);
    }

    #[test]
    fn sub(x in field(), y in field()) {
        let expected = (number(&x) + &CURVE.p - number(&y)) % &CURVE.p;
        prop_assert_eq!(binary(routines::bignum_sub_p256, &x, &y), expected);
    }

    #[test]
    fn neg(x in field(), flag in prop_oneof![Just(0), any::<u64>()]) {
        let negative = (&CURVE.p - number(&x)) % &CURVE.p;
        prop_assert_eq!(unary(routines::bignum_neg_p256, &x), negative.clone());
        let mut z = [u64::MAX; N];
        routines::bignum_optneg_p256(&mut z, flag, &x);
        prop_assert_eq!(number(&z), if flag == 0 { number(&x) } else { negative });
    }

    #[test]
    fn double_and_half(x in field()) {
        let p = &CURVE.p;
        let half = CURVE.inverse(&BigUint::from(2u8));
        prop_assert_eq!(unary(routines::bignum_double_p256, &x), (number(&x) * 2u8) % p);
        prop_assert_eq!(unary(routines::bignum_half_p256, &x), (number(&x) * half) % p);
    }

    #[test]
    fn triple(x in field()) {
        let routines: [Unary; 2] = [routines::bignum_triple_p256, routines::bignum_triple_p256_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * 3u8) % &CURVE.p);
        }
    }

    #[test]
    fn cmul(x in field(), c in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()]) {
        let routines: [Scale; 2] = [routines::bignum_cmul_p256, routines::bignum_cmul_p256_alt];
        for routine in routines {
            let mut z = [u64::MAX; N];
            routine(&mut z, c, &x);
            prop_assert_eq!(number(&z), (number(&x) * c) % &CURVE.p);
        }
    }

    #[test]
    fn tomont(x in words()) {
        let routines: [Unary; 2] = [routines::bignum_tomont_p256, routines::bignum_tomont_p256_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * radix()) % &CURVE.p);
        }
    }

    #[test]
    fn demont(x in field(), any in words()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let exact: [Unary; 2] = [routines::bignum_demont_p256, routines::bignum_demont_p256_alt];
        let almost: [Unary; 2] = [routines::bignum_deamont_p256, routines::bignum_deamont_p256_alt];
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
        let routines: [Binary; 2] = [routines::bignum_montmul_p256, routines::bignum_montmul_p256_alt];
        for routine in routines {
            let expected = (number(&x) * number(&y) * &inverse) % p;
            prop_assert_eq!(binary(routine, &x, &y), expected);
        }
    }

    #[test]
    fn montsqr(x in field()) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(radix() % p));
        let routines: [Unary; 2] = [routines::bignum_montsqr_p256, routines::bignum_montsqr_p256_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), (number(&x) * number(&x) * &inverse) % p);
        }
    }

    #[test]
    fn inv(x in prop_oneof![8 => words(), 1 => Just([0; N]), 1 => Just(pack(&[&CURVE.p]))]) {
        let p = &CURVE.p;
        let inverse = CURVE.inverse(&(number(&x) % p));
        prop_assert_eq!(unary(routines::bignum_inv_p256, &x), inverse.clone());
        let expected = (inverse * radix() * radix()) % p;
        prop_assert_eq!(unary(routines::bignum_montinv_p256, &x), expected);
    }

    #[test]
    fn mod_p_and_mod_n(x in words(), short in words::<3>(), long in words::<9>()) {
        let (p, n) = (&CURVE.p, &CURVE.n);
        prop_assert_eq!(unary(routines::bignum_mod_p256_4, &x), number(&x) % p);
        prop_assert_eq!(unary(routines::bignum_mod_n256_4, &x), number(&x) % n);
        prop_assert_eq!(reduce(&x), [number(&x) % p, number(&x) % n]);
        prop_assert_eq!(reduce(&short), [number(&short) % p, number(&short) % n]);
        prop_assert_eq!(reduce(&long), [number(&long) % p, number(&long) % n]);
    }

    #[test]
    fn bytes(x in words()) {
        let a = number(&x);
        let mut little = [0xa5; 8 * N];
        routines::bignum_tolebytes_4(&mut little, &x);
        prop_assert_eq!(BigUint::from_bytes_le(&little), a.clone());
        let mut big = [0xa5; 8 * N];
        routines::bignum_tobebytes_4(&mut big, &x);
        prop_assert_eq!(BigUint::from_bytes_be(&big), a);
        let mut z = [u64::MAX; N];
        routines::bignum_fromlebytes_4(&mut z, &little);
        prop_assert_eq!(z, x);
        routines::bignum_frombebytes_4(&mut z, &big);
        prop_assert_eq!(z, x);
        routines::bignum_bigendian_4(&mut z, &x);
        prop_assert_eq!(number(&z), BigUint::from_bytes_le(&big));
        #[cfg(target_endian = "little")]
        {
            routines::bignum_littleendian_4(&mut z, &x);
            prop_assert_eq!(z, x);
        }
    }

    #[test]
    fn mux_and_nonzero(x in words(), y in words(), flag in prop_oneof![Just(0), any::<u64>()]) {
        let mut z = [u64::MAX; N];
        routines::bignum_mux_4(flag, &mut z, &x, &y);
        prop_assert_eq!(z, if flag == 0 { y } else { x });
        prop_assert_eq!(routines::bignum_nonzero_4(&x) != 0, x != [0; N]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn jdouble(point in point(), z in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian); 2] = [routines::p256_montjdouble, routines::p256_montjdouble_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&point, z));
            prop_assert_eq!(decode(&sum), CURVE.add(&point, &point));
        }
    }

    #[test]
    fn jadd(left in point(), right in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        prop_assume!(left != right || right.is_none());
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::p256_montjadd, routines::p256_montjadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z1), &encode(&right, z2));
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }

    #[test]
    fn jadd_of_opposite_points(point in point(), z1 in 1..u64::MAX, z2 in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Jacobian, &Jacobian); 2] = [routines::p256_montjadd, routines::p256_montjadd_alt];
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
        let routines: [fn(&mut Jacobian, &Jacobian, &Affine); 2] = [routines::p256_montjmixadd, routines::p256_montjmixadd_alt];
        for routine in routines {
            let mut sum = [u64::MAX; 3 * N];
            routine(&mut sum, &encode(&left, z), &affine);
            prop_assert_eq!(decode(&sum), CURVE.add(&left, &right));
        }
    }

    #[test]
    fn jscalarmul(scalar in scalar(), point in point(), z in 1..u64::MAX) {
        let routines: [fn(&mut Jacobian, &Words, &Jacobian); 2] = [routines::p256_montjscalarmul, routines::p256_montjscalarmul_alt];
        let expected = CURVE.multiply(&number(&scalar), &point);
        for routine in routines {
            let mut product = [u64::MAX; 3 * N];
            routine(&mut product, &scalar, &encode(&point, z));
            prop_assert_eq!(decode(&product), expected.clone());
        }
    }

    #[test]
    fn scalarmulbase(scalar in scalar(), point in point(), blocksize in 2u64..=6) {
        prop_assume!(point.is_some());
        #[cfg(target_arch = "x86_64")]
        routines::cpu();
        let routines: [Tabulated; 2] =
            [routines::raw::p256_scalarmulbase, routines::raw::p256_scalarmulbase_alt];
        let table = tabulate(&point, blocksize);
        let (ex, ey) = CURVE.multiply(&number(&scalar), &point).unwrap_or_default();
        for routine in routines {
            let mut product = [u64::MAX; 2 * N];
            // SAFETY: the table holds 2^(blocksize-1) points for each i with blocksize * i <= 256.
            unsafe { routine(product.as_mut_ptr(), scalar.as_ptr(), blocksize, table.as_ptr()) };
            prop_assert_eq!(unpack(&product, 2), [ex.clone(), ey.clone()]);
        }
    }

    #[test]
    fn scalarmul(scalar in scalar(), point in point()) {
        let Some((x, y)) = &point else { return Ok(()) };
        let routines: [fn(&mut Affine, &Words, &Affine); 2] = [routines::p256_scalarmul, routines::p256_scalarmul_alt];
        let (ex, ey) = CURVE.multiply(&number(&scalar), &point).unwrap_or_default();
        for routine in routines {
            let mut product = [u64::MAX; 2 * N];
            routine(&mut product, &scalar, &pack(&[x, y]));
            prop_assert_eq!(unpack(&product, 2), [ex.clone(), ey.clone()]);
        }
    }
}
