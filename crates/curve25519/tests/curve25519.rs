//! Equivalence tests between the Curve25519 routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use std::sync::LazyLock;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use curve25519_dalek::{EdwardsPoint, Scalar};
use num_bigint::BigUint;
use proptest::{prelude::*, sample::select};
use provasm_test_support::{below, number, pack, unpack, words};
use serde_json::Value;

type Words = [u64; 4];
type Unary = fn(&mut Words, &Words);
type Binary = fn(&mut Words, &Words, &Words);
type Root = fn(&mut Words, &Words) -> i64;
type Scale = fn(&mut Words, u64, &Words);
type MultiplyAdd = fn(&mut Words, &Words, &Words, &Words);
type Ratio = (BigUint, BigUint);
type LadderStep = fn(&mut [u64; 16], &[u64; 8], &[u64; 16], u64);
type Decode = fn(&mut [u64; 8], &[u8; 32]) -> u64;
type ExtendedAdd = fn(&mut [u64; 16], &[u64; 16], &[u64; 16]);
type MixedAdd = fn(&mut [u64; 16], &[u64; 16], &[u64; 12]);
type ExtendedDouble = fn(&mut [u64; 16], &[u64; 12]);
type ProjectiveDouble = fn(&mut [u64; 12], &[u64; 12]);
type DoubleMultiply = fn(&mut [u64; 8], &Words, &[u64; 8], &Words);

#[cfg(target_arch = "aarch64")]
mod routines {
    pub(crate) use provasm_curve25519::aarch64::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use provasm_curve25519::x86_64::*;
    use provasm_curve25519::{Adx, x86_64 as curve25519};

    fn cpu() -> Adx {
        Adx::detect().unwrap()
    }

    macro_rules! with_cpu {
        ($($name:ident($($argument:ident: $ty:ty),*) $(-> $result:ty)?;)*) => {$(
            pub(crate) fn $name($($argument: $ty),*) $(-> $result)? {
                curve25519::$name($($argument,)* cpu())
            }
        )*};
    }

    with_cpu! {
        bignum_cmul_p25519(z: &mut [u64; 4], c: u64, x: &[u64; 4]);
        bignum_invsqrt_p25519(z: &mut [u64; 4], x: &[u64; 4]) -> i64;
        bignum_madd_n25519(z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4], c: &[u64; 4]);
        bignum_mul_p25519(z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]);
        bignum_sqr_p25519(z: &mut [u64; 4], x: &[u64; 4]);
        bignum_sqrt_p25519(z: &mut [u64; 4], x: &[u64; 4]) -> i64;
        curve25519_ladderstep(rr: &mut [u64; 16], point: &[u64; 8], pp: &[u64; 16], b: u64);
        curve25519_pxscalarmul(res: &mut [u64; 8], scalar: &[u64; 4], point: &[u64; 4]);
        curve25519_x25519(res: &mut [u64; 4], scalar: &[u64; 4], point: &[u64; 4]);
        curve25519_x25519_byte(res: &mut [u8; 32], scalar: &[u8; 32], point: &[u8; 32]);
        curve25519_x25519base(res: &mut [u64; 4], scalar: &[u64; 4]);
        curve25519_x25519base_byte(res: &mut [u8; 32], scalar: &[u8; 32]);
        edwards25519_decode(z: &mut [u64; 8], c: &[u8; 32]) -> u64;
        edwards25519_epadd(p3: &mut [u64; 16], p1: &[u64; 16], p2: &[u64; 16]);
        edwards25519_epdouble(p3: &mut [u64; 16], p1: &[u64; 12]);
        edwards25519_pdouble(p3: &mut [u64; 12], p1: &[u64; 12]);
        edwards25519_pepadd(p3: &mut [u64; 16], p1: &[u64; 16], p2: &[u64; 12]);
        edwards25519_scalarmulbase(res: &mut [u64; 8], scalar: &[u64; 4]);
        edwards25519_scalarmuldouble(
            res: &mut [u64; 8],
            scalar: &[u64; 4],
            point: &[u64; 8],
            bscalar: &[u64; 4]
        );
    }
}

fn p() -> BigUint {
    (BigUint::from(1u8) << 255) - 19u8
}

fn n() -> BigUint {
    (BigUint::from(1u8) << 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493u128
}

fn bytes(number: &BigUint) -> [u8; 32] {
    let mut bytes = number.to_bytes_le();
    assert!(bytes.len() <= 32);
    bytes.resize(32, 0);
    bytes.try_into().unwrap()
}

fn tests(file: &Value) -> impl Iterator<Item = &Value> {
    let groups = file["testGroups"].as_array().unwrap().iter();
    groups.flat_map(|group| group["tests"].as_array().unwrap())
}

fn number_of_32_bytes(encoded: &[u8]) -> BigUint {
    assert_eq!(encoded.len(), 32);
    BigUint::from_bytes_le(encoded)
}

fn decode_hex(text: &Value) -> BigUint {
    number_of_32_bytes(&hex::decode(text.as_str().unwrap()).unwrap())
}

fn decode_base64(text: &Value) -> BigUint {
    number_of_32_bytes(&URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap())
}

fn unary(routine: Unary, x: &Words) -> BigUint {
    let mut z = [u64::MAX; 4];
    routine(&mut z, x);
    number(&z)
}

fn binary(routine: Binary, x: &Words, y: &Words) -> BigUint {
    let mut z = [u64::MAX; 4];
    routine(&mut z, x, y);
    number(&z)
}

fn reduce<const K: usize>(x: &[u64; K]) -> [BigUint; 2] {
    let mut z = [u64::MAX; 4];
    routines::bignum_mod_n25519(&mut z, x);
    let by_n = number(&z);
    routines::bignum_mod_m25519(&mut z, x);
    [by_n, number(&z)]
}

fn subtract(a: &BigUint, b: &BigUint) -> BigUint {
    (a + p() - b % p()) % p()
}

fn invert(a: &BigUint) -> BigUint {
    a.modpow(&(p() - 2u8), &p())
}

fn jacobi(a: &BigUint) -> i64 {
    let power = a.modpow(&((p() - 1u8) / 2u8), &p());
    if power == BigUint::ZERO {
        0
    } else if power == BigUint::from(1u8) {
        1
    } else {
        -1
    }
}

fn square_root(a: &BigUint) -> Option<BigUint> {
    let a = a % p();
    let root = a.modpow(&((p() + 3u8) / 8u8), &p());
    let unit = BigUint::from(2u8).modpow(&((p() - 1u8) / 4u8), &p());
    let other = &root * unit % p();
    [root, other]
        .into_iter()
        .find(|root| root * root % p() == a)
}

fn xz_double((x, z): &Ratio) -> Ratio {
    let aa = (x + z).pow(2) % p();
    let bb = subtract(x, z).pow(2) % p();
    let e = subtract(&aa, &bb);
    let z = &e * (&aa + &e * 121_665u32) % p();
    (aa * bb % p(), z)
}

fn xz_add(base: &BigUint, (xm, zm): &Ratio, (xn, zn): &Ratio) -> Ratio {
    let da = subtract(xn, zn) * (xm + zm) % p();
    let cb = (xn + zn) * subtract(xm, zm) % p();
    let x = (&da + &cb).pow(2) % p();
    (x, base * subtract(&da, &cb).pow(2) % p())
}

fn ladder_step(bit: bool, base: &BigUint, low: &Ratio, high: &Ratio) -> (Ratio, Ratio) {
    let sum = xz_add(base, low, high);
    if bit {
        (sum, xz_double(high))
    } else {
        (xz_double(low), sum)
    }
}

fn ladder(scalar: &BigUint, x: &BigUint) -> Ratio {
    let one = BigUint::from(1u8);
    let mut state = ((one.clone(), BigUint::ZERO), (x % p(), one));
    for bit in (0..256).rev() {
        state = ladder_step(scalar.bit(bit), &(x % p()), &state.0, &state.1);
    }
    state.0
}

fn is_same_ratio(a: &Ratio, b: &Ratio) -> bool {
    let is_zero = |value: &BigUint| value % p() == BigUint::ZERO;
    let is_cross_equal = &a.0 * &b.1 % p() == &b.0 * &a.1 % p();
    is_cross_equal && is_zero(&a.1) == is_zero(&b.1) && is_zero(&a.0) == is_zero(&b.0)
}

fn diffie_hellman(scalar: &BigUint, point: &BigUint) -> BigUint {
    let one = BigUint::from(1u8);
    let scalar = scalar % (&one << 254) / 8u8 * 8u8 + (&one << 254);
    let (x, z) = ladder(&scalar, &(point % (&one << 255)));
    x * invert(&z) % p()
}

fn x25519_results(scalar: &Words, point: &Words) -> [BigUint; 4] {
    let mut words = [[u64::MAX; 4]; 2];
    routines::curve25519_x25519(&mut words[0], scalar, point);
    routines::curve25519_x25519_alt(&mut words[1], scalar, point);
    let (scalar, point) = (bytes(&number(scalar)), bytes(&number(point)));
    let mut encoded = [[0xa5; 32]; 2];
    routines::curve25519_x25519_byte(&mut encoded[0], &scalar, &point);
    routines::curve25519_x25519_byte_alt(&mut encoded[1], &scalar, &point);
    [
        number(&words[0]),
        number(&words[1]),
        BigUint::from_bytes_le(&encoded[0]),
        BigUint::from_bytes_le(&encoded[1]),
    ]
}

fn x25519base_results(scalar: &Words) -> [BigUint; 4] {
    let mut words = [[u64::MAX; 4]; 2];
    routines::curve25519_x25519base(&mut words[0], scalar);
    routines::curve25519_x25519base_alt(&mut words[1], scalar);
    let scalar = bytes(&number(scalar));
    let mut encoded = [[0xa5; 32]; 2];
    routines::curve25519_x25519base_byte(&mut encoded[0], &scalar);
    routines::curve25519_x25519base_byte_alt(&mut encoded[1], &scalar);
    [
        number(&words[0]),
        number(&words[1]),
        BigUint::from_bytes_le(&encoded[0]),
        BigUint::from_bytes_le(&encoded[1]),
    ]
}

#[derive(Clone, Debug, PartialEq)]
struct Point {
    x: BigUint,
    y: BigUint,
}

impl Point {
    fn identity() -> Self {
        Self {
            x: BigUint::ZERO,
            y: BigUint::from(1u8),
        }
    }

    fn base() -> Self {
        Self::decode(&(BigUint::from(4u8) * invert(&BigUint::from(5u8)) % p())).unwrap()
    }

    fn decode(encoding: &BigUint) -> Option<Self> {
        let one = BigUint::from(1u8);
        let y = encoding % (&one << 255);
        let is_odd = encoding.bit(255);
        let yy = &y * &y % p();
        let ratio = subtract(&yy, &one) * invert(&((d() * &yy + &one) % p())) % p();
        let root = square_root(&ratio).filter(|_| y < p())?;
        let is_zero = root == BigUint::ZERO;
        let x = if root.bit(0) == is_odd || is_zero {
            root
        } else {
            p() - root
        };
        (!(is_zero && is_odd)).then_some(Self { x, y })
    }

    fn encode(&self) -> BigUint {
        (BigUint::from(self.x.bit(0)) << 255) + &self.y
    }

    fn projective(&self, z: &BigUint) -> [BigUint; 3] {
        [&self.x * z % p(), &self.y * z % p(), z.clone()]
    }

    fn extended(&self, z: &BigUint) -> [BigUint; 4] {
        let [x, y, z] = self.projective(z);
        [x, y, z.clone(), &self.x * &self.y * z % p()]
    }

    fn precomputed(&self) -> [BigUint; 3] {
        let product = &self.x * &self.y % p();
        [
            subtract(&self.y, &self.x),
            (&self.x + &self.y) % p(),
            product * d() * 2u8 % p(),
        ]
    }

    fn add(&self, other: &Self) -> Self {
        let one = BigUint::from(1u8);
        let [a, b] = [self, other].map(|point| point.projective(&one));
        affine(&add_projective(&a, &b))
    }

    fn multiply(&self, scalar: &BigUint) -> Self {
        let one = BigUint::from(1u8);
        let point = self.projective(&one);
        let mut sum = Self::identity().projective(&one);
        for bit in (0..scalar.bits()).rev() {
            sum = add_projective(&sum, &sum);
            if scalar.bit(bit) {
                sum = add_projective(&sum, &point);
            }
        }
        affine(&sum)
    }
}

fn d() -> BigUint {
    static D: LazyLock<BigUint> = LazyLock::new(|| {
        subtract(&BigUint::ZERO, &BigUint::from(121_665u32)) * invert(&BigUint::from(121_666u32))
            % p()
    });
    D.clone()
}

fn add_projective([x1, y1, z1]: &[BigUint; 3], [x2, y2, z2]: &[BigUint; 3]) -> [BigUint; 3] {
    let a = z1 * z2 % p();
    let b = &a * &a % p();
    let c = x1 * x2 % p();
    let dd = y1 * y2 % p();
    let e = d() * &c * &dd % p();
    let f = subtract(&b, &e);
    let g = (&b + &e) % p();
    let cross = subtract(&((x1 + y1) * (x2 + y2) % p()), &(&c + &dd));
    [
        &a * &f * cross % p(),
        &a * &g * (&dd + &c) % p(),
        f * g % p(),
    ]
}

fn affine([x, y, z]: &[BigUint; 3]) -> Point {
    let inverse = invert(z);
    Point {
        x: x * &inverse % p(),
        y: y * &inverse % p(),
    }
}

fn normalize(words: &[u64]) -> Point {
    let coordinates = unpack(words, words.len() / 4);
    assert!(coordinates.iter().all(|coordinate| *coordinate < p()));
    let [x, y, z] = [0, 1, 2].map(|at| coordinates[at].clone());
    assert_ne!(z, BigUint::ZERO);
    let point = affine(&[x, y, z.clone()]);
    if let Some(w) = coordinates.get(3) {
        assert_eq!(*w, &point.x * &point.y * z % p());
    }
    point
}

fn value() -> impl Strategy<Value = Words> {
    let one = BigUint::from(1u8);
    let m = n() * 8u8;
    let extremes = [
        BigUint::ZERO,
        one.clone(),
        p() - 1u8,
        p(),
        p() + 1u8,
        n() - 1u8,
        n(),
        n() + 1u8,
        &m - 1u8,
        m.clone(),
        m + 1u8,
        (&one << 255) - 1u8,
        &one << 255,
        (&one << 256) - 1u8,
    ];
    let extremes: Vec<Words> = extremes.iter().map(|extreme| pack(&[extreme])).collect();
    prop_oneof![
        5 => words(),
        2 => select(extremes),
    ]
}

fn field() -> impl Strategy<Value = Words> {
    prop_oneof![
        8 => below(&p()),
        1 => Just([0; 4]),
        1 => Just([1, 0, 0, 0]),
    ]
}

fn radicand() -> impl Strategy<Value = Words> {
    let square = |x: Words| pack(&[&(number(&x) * number(&x) % p())]);
    prop_oneof![value(), field().prop_map(square)]
}

fn denominator() -> impl Strategy<Value = BigUint> {
    prop_oneof![
        1 => Just(BigUint::from(1u8)),
        4 => below::<4>(&(p() - 1u8)).prop_map(|z| number(&z) + 1u8),
    ]
}

fn long<const K: usize>() -> impl Strategy<Value = [u64; K]> {
    prop_oneof![
        8 => words(),
        1 => Just([0; K]),
        1 => Just([u64::MAX; K]),
    ]
}

fn flag() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(1 << 63),
        Just(u64::MAX),
        any::<u64>()
    ]
}

fn point() -> impl Strategy<Value = Point> {
    let order_two = Point {
        x: BigUint::ZERO,
        y: p() - 1u8,
    };
    prop_oneof![
        1 => Just(Point::identity()),
        1 => Just(Point::base()),
        1 => Just(order_two),
        5 => words::<4>().prop_map(|scalar| Point::base().multiply(&number(&scalar))),
    ]
}

fn encoding() -> impl Strategy<Value = BigUint> {
    let sign = BigUint::from(1u8) << 255;
    let invalid = vec![p() + &sign, p() + 1u8 + &sign, &sign + 1u8];
    let flip = move |(point, is_flipped): (Point, bool)| {
        point.encode() ^ (BigUint::from(is_flipped) << 255)
    };
    prop_oneof![
        4 => value().prop_map(|encoding| number(&encoding)),
        4 => (point(), any::<bool>()).prop_map(flip),
        1 => select(invalid),
    ]
}

#[test]
fn x25519_computes_the_wycheproof_vectors() {
    let file: Value = serde_json::from_str(include_str!("vectors/x25519_test.json")).unwrap();
    let mut count = 0;
    for test in tests(&file) {
        let [scalar, point, shared] =
            ["private", "public", "shared"].map(|name| decode_hex(&test[name]));
        for result in x25519_results(&pack(&[&scalar]), &pack(&[&point])) {
            assert_eq!(result, shared, "{test}");
        }
        count += 1;
    }
    assert_eq!(count, 518);
}

#[test]
fn x25519base_computes_the_public_keys_of_the_wycheproof_private_keys() {
    let file: Value = serde_json::from_str(include_str!("vectors/x25519_jwk_test.json")).unwrap();
    let mut count = 0;
    for test in tests(&file) {
        let key = &test["private"];
        assert_eq!(key["crv"], "X25519");
        let [scalar, public] = ["d", "x"].map(|name| decode_base64(&key[name]));
        for result in x25519base_results(&pack(&[&scalar])) {
            assert_eq!(result, public, "{test}");
        }
        count += 1;
    }
    assert_eq!(count, 531);
}

#[test]
fn group_order_and_edwards_arithmetic_match_curve25519_dalek() {
    let largest = Scalar::ZERO - Scalar::ONE;
    assert_eq!(n(), BigUint::from_bytes_le(largest.as_bytes()) + 1u8);
    let base = EdwardsPoint::mul_base(&Scalar::ONE);
    assert_eq!(bytes(&Point::base().encode()), base.compress().to_bytes());
}

proptest! {
    #[test]
    fn add(x in field(), y in field()) {
        let expected = (number(&x) + number(&y)) % p();
        prop_assert_eq!(binary(routines::bignum_add_p25519, &x, &y), expected);
    }

    #[test]
    fn sub(x in field(), y in field()) {
        let expected = subtract(&number(&x), &number(&y));
        prop_assert_eq!(binary(routines::bignum_sub_p25519, &x, &y), expected);
    }

    #[test]
    fn double(x in field()) {
        prop_assert_eq!(unary(routines::bignum_double_p25519, &x), number(&x) * 2u8 % p());
    }

    #[test]
    fn neg(x in prop_oneof![8 => field(), 1 => Just(pack(&[&p()]))]) {
        prop_assert_eq!(unary(routines::bignum_neg_p25519, &x), (p() - number(&x)) % p());
    }

    #[test]
    fn optneg(x in field(), flag in flag()) {
        let mut z = [u64::MAX; 4];
        routines::bignum_optneg_p25519(&mut z, flag, &x);
        let negative = (p() - number(&x)) % p();
        prop_assert_eq!(number(&z), if flag == 0 { number(&x) } else { negative });
    }

    #[test]
    fn cmul(x in field(), c in prop_oneof![Just(0), Just(1), Just(u64::MAX), any::<u64>()]) {
        let routines: [Scale; 2] = [routines::bignum_cmul_p25519, routines::bignum_cmul_p25519_alt];
        for routine in routines {
            let mut z = [u64::MAX; 4];
            routine(&mut z, c, &x);
            prop_assert_eq!(number(&z), number(&x) * c % p());
        }
    }

    #[test]
    fn mul(x in value(), y in value()) {
        let routines: [Binary; 2] = [routines::bignum_mul_p25519, routines::bignum_mul_p25519_alt];
        for routine in routines {
            prop_assert_eq!(binary(routine, &x, &y), number(&x) * number(&y) % p());
        }
    }

    #[test]
    fn sqr(x in value()) {
        let routines: [Unary; 2] = [routines::bignum_sqr_p25519, routines::bignum_sqr_p25519_alt];
        for routine in routines {
            prop_assert_eq!(unary(routine, &x), number(&x) * number(&x) % p());
        }
    }

    #[test]
    fn inv(x in value()) {
        let inverse = unary(routines::bignum_inv_p25519, &x);
        prop_assert!(inverse < p());
        let expected = u8::from(number(&x) % p() != BigUint::ZERO);
        prop_assert_eq!(number(&x) * &inverse % p(), BigUint::from(expected));
        prop_assert!(expected == 1 || inverse == BigUint::ZERO);
    }

    #[test]
    fn sqrt(x in radicand()) {
        let routines: [Root; 2] = [routines::bignum_sqrt_p25519, routines::bignum_sqrt_p25519_alt];
        let a = number(&x);
        for routine in routines {
            let mut z = [u64::MAX; 4];
            let symbol = routine(&mut z, &x);
            let root = number(&z);
            prop_assert_eq!(symbol, jacobi(&a));
            prop_assert!(root < p() && !root.bit(0));
            if symbol >= 0 {
                prop_assert_eq!(&root * &root % p(), &a % p());
            }
        }
    }

    #[test]
    fn invsqrt(x in radicand()) {
        let routines: [Root; 2] =
            [routines::bignum_invsqrt_p25519, routines::bignum_invsqrt_p25519_alt];
        let a = number(&x);
        for routine in routines {
            let mut z = [u64::MAX; 4];
            let symbol = routine(&mut z, &x);
            let root = number(&z);
            prop_assert_eq!(symbol, jacobi(&a));
            prop_assert!(root < p() && !root.bit(0));
            if symbol == 1 {
                prop_assert_eq!(&a * &root * &root % p(), BigUint::from(1u8));
            }
        }
    }

    #[test]
    fn mod_p_and_mod_n_and_mod_m(x in value()) {
        let a = number(&x);
        prop_assert_eq!(unary(routines::bignum_mod_p25519_4, &x), &a % p());
        prop_assert_eq!(unary(routines::bignum_mod_n25519_4, &x), &a % n());
        prop_assert_eq!(unary(routines::bignum_mod_m25519_4, &x), &a % (n() * 8u8));
        prop_assert_eq!(reduce(&x), [&a % n(), &a % (n() * 8u8)]);
    }

    #[test]
    fn mod_n_and_mod_m_of_any_length(
        one in long::<1>(),
        four in long::<4>(),
        five in long::<5>(),
        nine in long::<9>(),
    ) {
        let expected = |x: &[u64]| [number(x) % n(), number(x) % (n() * 8u8)];
        prop_assert_eq!(reduce(&[]), expected(&[]));
        prop_assert_eq!(reduce(&one), expected(&one));
        prop_assert_eq!(reduce(&four), expected(&four));
        prop_assert_eq!(reduce(&five), expected(&five));
        prop_assert_eq!(reduce(&nine), expected(&nine));
    }

    #[test]
    fn madd(x in value(), y in value(), c in value()) {
        let routines: [MultiplyAdd; 2] =
            [routines::bignum_madd_n25519, routines::bignum_madd_n25519_alt];
        for routine in routines {
            let mut z = [u64::MAX; 4];
            routine(&mut z, &x, &y, &c);
            prop_assert_eq!(number(&z), (number(&x) * number(&y) + number(&c)) % n());
        }
    }

    #[test]
    fn ladderstep(
        x in field(),
        pp in [field(), field(), field(), field()],
        bit in prop_oneof![Just(0), Just(1), Just(1 << 40), any::<u64>()],
    ) {
        let routines: [LadderStep; 2] =
            [routines::curve25519_ladderstep, routines::curve25519_ladderstep_alt];
        let [xm, zm, xn, zn] = pp.map(|coordinate| number(&coordinate));
        let (x, one) = (number(&x), BigUint::from(1u8));
        let (low, high) = ((xm.clone(), zm.clone()), (xn.clone(), zn.clone()));
        let expected = ladder_step(bit != 0, &x, &low, &high);
        for routine in routines {
            let mut rr = [u64::MAX; 16];
            routine(&mut rr, &pack(&[&x, &one]), &pack(&[&xm, &zm, &xn, &zn]), bit);
            let found = unpack(&rr, 4);
            prop_assert!(found.iter().all(|coordinate| *coordinate < p()));
            prop_assert!(is_same_ratio(&(found[0].clone(), found[1].clone()), &expected.0));
            prop_assert!(is_same_ratio(&(found[2].clone(), found[3].clone()), &expected.1));
        }
    }

    #[test]
    fn encode(x in field(), y in field()) {
        let mut z = [0xa5; 32];
        routines::edwards25519_encode(&mut z, &pack(&[&number(&x), &number(&y)]));
        let expected = (BigUint::from(number(&x).bit(0)) << 255) + number(&y);
        prop_assert_eq!(BigUint::from_bytes_le(&z), expected);
    }

    #[test]
    fn decode(encoding in encoding()) {
        let routines: [Decode; 2] =
            [routines::edwards25519_decode, routines::edwards25519_decode_alt];
        let expected = Point::decode(&encoding);
        for routine in routines {
            let mut z = [u64::MAX; 8];
            let is_invalid = routine(&mut z, &bytes(&encoding));
            prop_assert_eq!(is_invalid, u64::from(expected.is_none()));
            if let Some(point) = &expected {
                prop_assert_eq!(unpack(&z, 2), [point.x.clone(), point.y.clone()]);
            }
        }
    }

    #[test]
    fn decode_of_a_point(point in point()) {
        let routines: [Decode; 2] =
            [routines::edwards25519_decode, routines::edwards25519_decode_alt];
        for routine in routines {
            let mut z = [u64::MAX; 8];
            prop_assert_eq!(routine(&mut z, &bytes(&point.encode())), 0);
            prop_assert_eq!(unpack(&z, 2), [point.x.clone(), point.y.clone()]);
        }
    }

    #[test]
    fn epadd(left in point(), right in point(), z1 in denominator(), z2 in denominator()) {
        let routines: [ExtendedAdd; 2] =
            [routines::edwards25519_epadd, routines::edwards25519_epadd_alt];
        let [a1, a2, a3, a4] = left.extended(&z1);
        let [b1, b2, b3, b4] = right.extended(&z2);
        for routine in routines {
            let mut sum = [u64::MAX; 16];
            routine(&mut sum, &pack(&[&a1, &a2, &a3, &a4]), &pack(&[&b1, &b2, &b3, &b4]));
            prop_assert_eq!(normalize(&sum), left.add(&right));
        }
    }

    #[test]
    fn pepadd(left in point(), right in point(), z in denominator()) {
        let routines: [MixedAdd; 2] =
            [routines::edwards25519_pepadd, routines::edwards25519_pepadd_alt];
        let [a1, a2, a3, a4] = left.extended(&z);
        let [b1, b2, b3] = right.precomputed();
        for routine in routines {
            let mut sum = [u64::MAX; 16];
            routine(&mut sum, &pack(&[&a1, &a2, &a3, &a4]), &pack(&[&b1, &b2, &b3]));
            prop_assert_eq!(normalize(&sum), left.add(&right));
        }
    }

    #[test]
    fn epdouble_and_pdouble(point in point(), z in denominator()) {
        let extended: [ExtendedDouble; 2] =
            [routines::edwards25519_epdouble, routines::edwards25519_epdouble_alt];
        let projective: [ProjectiveDouble; 2] =
            [routines::edwards25519_pdouble, routines::edwards25519_pdouble_alt];
        let [x, y, z] = point.projective(&z);
        let expected = point.add(&point);
        for routine in extended {
            let mut double = [u64::MAX; 16];
            routine(&mut double, &pack(&[&x, &y, &z]));
            prop_assert_eq!(normalize(&double), expected.clone());
        }
        for routine in projective {
            let mut double = [u64::MAX; 12];
            routine(&mut double, &pack(&[&x, &y, &z]));
            prop_assert_eq!(normalize(&double), expected.clone());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn pxscalarmul(scalar in value(), x in field()) {
        prop_assume!(x != [0; 4]);
        let routines: [fn(&mut [u64; 8], &Words, &Words); 2] =
            [routines::curve25519_pxscalarmul, routines::curve25519_pxscalarmul_alt];
        let expected = ladder(&number(&scalar), &number(&x));
        for routine in routines {
            let mut res = [u64::MAX; 8];
            routine(&mut res, &scalar, &x);
            let found = unpack(&res, 2);
            prop_assert!(found.iter().all(|coordinate| *coordinate < p()));
            prop_assert!(is_same_ratio(&(found[0].clone(), found[1].clone()), &expected));
        }
    }

    #[test]
    fn x25519(scalar in value(), point in value()) {
        let expected = diffie_hellman(&number(&scalar), &number(&point));
        for result in x25519_results(&scalar, &point) {
            prop_assert_eq!(result, expected.clone());
        }
    }

    #[test]
    fn x25519base(scalar in value()) {
        let expected = diffie_hellman(&number(&scalar), &BigUint::from(9u8));
        for result in x25519base_results(&scalar) {
            prop_assert_eq!(result, expected.clone());
        }
    }

    #[test]
    fn edwards_multiples_match_curve25519_dalek(scalar in value()) {
        let scalar = number(&scalar);
        let expected = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(bytes(&scalar)));
        let multiple = Point::base().multiply(&scalar);
        prop_assert_eq!(bytes(&multiple.encode()), expected.compress().to_bytes());
    }

    #[test]
    fn scalarmulbase(scalar in value()) {
        let routines: [fn(&mut [u64; 8], &Words); 2] =
            [routines::edwards25519_scalarmulbase, routines::edwards25519_scalarmulbase_alt];
        let expected = Point::base().multiply(&number(&scalar));
        for routine in routines {
            let mut res = [u64::MAX; 8];
            routine(&mut res, &scalar);
            prop_assert_eq!(unpack(&res, 2), [expected.x.clone(), expected.y.clone()]);
        }
    }

    #[test]
    fn scalarmuldouble(scalar in value(), point in point(), bscalar in value()) {
        let routines: [DoubleMultiply; 2] =
            [routines::edwards25519_scalarmuldouble, routines::edwards25519_scalarmuldouble_alt];
        let multiple = point.multiply(&number(&scalar));
        let expected = multiple.add(&Point::base().multiply(&number(&bscalar)));
        for routine in routines {
            let mut res = [u64::MAX; 8];
            routine(&mut res, &scalar, &pack(&[&point.x, &point.y]), &bscalar);
            prop_assert_eq!(unpack(&res, 2), [expected.x.clone(), expected.y.clone()]);
        }
    }
}
