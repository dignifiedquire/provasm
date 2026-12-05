//! Curve25519 routines against the specifications their theorems state.
#![cfg(feature = "curve25519")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use std::sync::LazyLock;

use num_bigint::BigUint;

type Words = [u64; 4];
type Unary = fn(&mut Words, &Words);
type Binary = fn(&mut Words, &Words, &Words);
type Root = fn(&mut Words, &Words) -> i64;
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
    pub(crate) use s2n_bignum::aarch64::curve25519::*;
}

#[cfg(target_arch = "x86_64")]
mod routines {
    pub(crate) use s2n_bignum::x86_64::curve25519::*;
    use s2n_bignum::{Adx, x86_64::curve25519};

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

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn p() -> BigUint {
    (BigUint::from(1u8) << 255) - 19u8
}

fn n() -> BigUint {
    (BigUint::from(1u8) << 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493u128
}

fn number(words: &[u64]) -> BigUint {
    let sum = |sum: BigUint, word: &u64| (sum << 64) + *word;
    words.iter().rev().fold(BigUint::ZERO, sum)
}

fn numbers(words: &[u64]) -> Vec<BigUint> {
    words.chunks(4).map(number).collect()
}

fn pack<const N: usize>(numbers: &[&BigUint]) -> [u64; N] {
    let digits: Vec<u64> = numbers
        .iter()
        .flat_map(|number| {
            let mut digits = number.to_u64_digits();
            assert!(digits.len() <= 4);
            digits.resize(4, 0);
            digits
        })
        .collect();
    digits.try_into().unwrap()
}

fn bytes(number: &BigUint) -> [u8; 32] {
    let mut bytes = number.to_bytes_le();
    assert!(bytes.len() <= 32);
    bytes.resize(32, 0);
    bytes.try_into().unwrap()
}

fn hex(text: &str) -> BigUint {
    let digits: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect();
    BigUint::from_bytes_le(&digits)
}

fn values(seed: u64) -> Vec<BigUint> {
    let one = BigUint::from(1u8);
    let mut values = vec![
        BigUint::ZERO,
        one.clone(),
        p() - 1u8,
        p(),
        p() + 1u8,
        n(),
        n() * 8u8,
        (&one << 255) - 1u8,
        &one << 255,
        (&one << 256) - 1u8,
    ];
    let mut random = Random(seed);
    values.extend((0..54).map(|_| number(&core::array::from_fn::<_, 4, _>(|_| random.next()))));
    values
}

fn reduced(seed: u64) -> Vec<BigUint> {
    values(seed).iter().map(|value| value % p()).collect()
}

fn pairs(seeds: (u64, u64), sample: fn(u64) -> Vec<BigUint>) -> Vec<(BigUint, BigUint)> {
    let (left, right) = (sample(seeds.0), sample(seeds.1));
    let pair = |x: &BigUint| {
        right
            .iter()
            .map(|y| (x.clone(), y.clone()))
            .collect::<Vec<_>>()
    };
    left.iter().flat_map(pair).collect()
}

fn rotated(seeds: (u64, u64), sample: fn(u64) -> Vec<BigUint>) -> Vec<(BigUint, BigUint)> {
    let (left, mut right) = (sample(seeds.0), sample(seeds.1));
    right.rotate_left(3);
    left.into_iter().zip(right).collect()
}

fn unary(routine: Unary, x: &BigUint) -> BigUint {
    let mut z = [0; 4];
    routine(&mut z, &pack(&[x]));
    number(&z)
}

fn binary(routine: Binary, x: &BigUint, y: &BigUint) -> BigUint {
    let mut z = [0; 4];
    routine(&mut z, &pack(&[x]), &pack(&[y]));
    number(&z)
}

fn sub(a: &BigUint, b: &BigUint) -> BigUint {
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

fn sqrt(a: &BigUint) -> Option<BigUint> {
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
    let bb = sub(x, z).pow(2) % p();
    let e = sub(&aa, &bb);
    let z = &e * (&aa + &e * 121_665u32) % p();
    (aa * bb % p(), z)
}

fn xz_add(base: &BigUint, (xm, zm): &Ratio, (xn, zn): &Ratio) -> Ratio {
    let da = sub(xn, zn) * (xm + zm) % p();
    let cb = (xn + zn) * sub(xm, zm) % p();
    let x = (&da + &cb).pow(2) % p();
    (x, base * sub(&da, &cb).pow(2) % p())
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

fn x25519(scalar: &BigUint, point: &BigUint) -> BigUint {
    let one = BigUint::from(1u8);
    let scalar = scalar % (&one << 254) / 8u8 * 8u8 + (&one << 254);
    let (x, z) = ladder(&scalar, &(point % (&one << 255)));
    x * invert(&z) % p()
}

fn x25519_results(scalar: &BigUint, point: &BigUint) -> [BigUint; 4] {
    let mut words = [[0; 4]; 2];
    routines::curve25519_x25519(&mut words[0], &pack(&[scalar]), &pack(&[point]));
    routines::curve25519_x25519_alt(&mut words[1], &pack(&[scalar]), &pack(&[point]));
    let mut encoded = [[0; 32]; 2];
    routines::curve25519_x25519_byte(&mut encoded[0], &bytes(scalar), &bytes(point));
    routines::curve25519_x25519_byte_alt(&mut encoded[1], &bytes(scalar), &bytes(point));
    [
        number(&words[0]),
        number(&words[1]),
        BigUint::from_bytes_le(&encoded[0]),
        BigUint::from_bytes_le(&encoded[1]),
    ]
}

fn x25519base_results(scalar: &BigUint) -> [BigUint; 4] {
    let mut words = [[0; 4]; 2];
    routines::curve25519_x25519base(&mut words[0], &pack(&[scalar]));
    routines::curve25519_x25519base_alt(&mut words[1], &pack(&[scalar]));
    let mut encoded = [[0; 32]; 2];
    routines::curve25519_x25519base_byte(&mut encoded[0], &bytes(scalar));
    routines::curve25519_x25519base_byte_alt(&mut encoded[1], &bytes(scalar));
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
        let ratio = sub(&yy, &one) * invert(&((d() * &yy + &one) % p())) % p();
        let root = sqrt(&ratio).filter(|_| y < p())?;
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
            sub(&self.y, &self.x),
            (&self.x + &self.y) % p(),
            product * d() * 2u8 % p(),
        ]
    }

    fn add(&self, other: &Self) -> Self {
        let one = BigUint::from(1u8);
        let [a, b] = [self, other].map(|point| point.projective(&one));
        affine(&add(&a, &b))
    }

    fn multiply(&self, scalar: &BigUint) -> Self {
        let one = BigUint::from(1u8);
        let point = self.projective(&one);
        let mut sum = Self::identity().projective(&one);
        for bit in (0..scalar.bits()).rev() {
            sum = add(&sum, &sum);
            if scalar.bit(bit) {
                sum = add(&sum, &point);
            }
        }
        affine(&sum)
    }
}

fn d() -> BigUint {
    static D: LazyLock<BigUint> = LazyLock::new(|| {
        sub(&BigUint::ZERO, &BigUint::from(121_665u32)) * invert(&BigUint::from(121_666u32)) % p()
    });
    D.clone()
}

fn add([x1, y1, z1]: &[BigUint; 3], [x2, y2, z2]: &[BigUint; 3]) -> [BigUint; 3] {
    let a = z1 * z2 % p();
    let b = &a * &a % p();
    let c = x1 * x2 % p();
    let dd = y1 * y2 % p();
    let e = d() * &c * &dd % p();
    let f = sub(&b, &e);
    let g = (&b + &e) % p();
    let cross = sub(&((x1 + y1) * (x2 + y2) % p()), &(&c + &dd));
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

fn points() -> Vec<Point> {
    let order_two = Point {
        x: BigUint::ZERO,
        y: p() - 1u8,
    };
    let mut points = vec![Point::identity(), Point::base(), order_two];
    points.extend(
        values(31)
            .iter()
            .skip(10)
            .take(5)
            .map(|k| Point::base().multiply(k)),
    );
    points
}

fn denominators() -> Vec<BigUint> {
    let mut denominators = vec![BigUint::from(1u8), p() - 1u8];
    denominators.extend(reduced(32).into_iter().skip(10).take(3));
    denominators
}

fn assert_projective(words: &[u64], expected: &Point) {
    let coordinates = numbers(words);
    assert!(coordinates.iter().all(|coordinate| *coordinate < p()));
    let z = &coordinates[2];
    assert_ne!(*z, BigUint::ZERO);
    assert_eq!(coordinates[0], &expected.x * z % p());
    assert_eq!(coordinates[1], &expected.y * z % p());
    if let Some(w) = coordinates.get(3) {
        assert_eq!(*w, &expected.x * &expected.y * z % p());
    }
}

#[test]
fn add_p25519_adds_reduced_values_modulo_p() {
    for (x, y) in pairs((1, 2), reduced) {
        let sum = binary(routines::bignum_add_p25519, &x, &y);
        assert_eq!(sum, (&x + &y) % p());
    }
}

#[test]
fn sub_p25519_subtracts_reduced_values_modulo_p() {
    for (x, y) in pairs((3, 4), reduced) {
        let difference = binary(routines::bignum_sub_p25519, &x, &y);
        assert_eq!(difference, sub(&x, &y));
    }
}

#[test]
fn double_p25519_doubles_reduced_values_modulo_p() {
    for x in reduced(5) {
        let double = unary(routines::bignum_double_p25519, &x);
        assert_eq!(double, &x * 2u8 % p());
    }
}

#[test]
fn neg_p25519_negates_values_up_to_p() {
    for x in reduced(6).into_iter().chain([p()]) {
        let negation = unary(routines::bignum_neg_p25519, &x);
        assert_eq!(negation, (p() - &x) % p());
    }
}

#[test]
fn optneg_p25519_negates_only_for_a_nonzero_flag() {
    for x in reduced(7) {
        for flag in [0, 1, 1 << 63, u64::MAX] {
            let mut z = [0; 4];
            routines::bignum_optneg_p25519(&mut z, flag, &pack(&[&x]));
            let expected = if flag == 0 {
                x.clone()
            } else {
                (p() - &x) % p()
            };
            assert_eq!(number(&z), expected);
        }
    }
}

#[test]
fn cmul_p25519_multiplies_a_reduced_value_by_a_word() {
    let variants: [fn(&mut Words, u64, &Words); 2] = [
        routines::bignum_cmul_p25519,
        routines::bignum_cmul_p25519_alt,
    ];
    let mut random = Random(8);
    for x in reduced(8) {
        for c in [0, 1, u64::MAX, random.next()] {
            for cmul in variants {
                let mut z = [0; 4];
                cmul(&mut z, c, &pack(&[&x]));
                assert_eq!(number(&z), &x * c % p());
            }
        }
    }
}

#[test]
fn mul_p25519_multiplies_any_values_modulo_p() {
    let variants: [Binary; 2] = [routines::bignum_mul_p25519, routines::bignum_mul_p25519_alt];
    for (x, y) in pairs((9, 10), values) {
        for mul in variants {
            assert_eq!(binary(mul, &x, &y), &x * &y % p());
        }
    }
}

#[test]
fn sqr_p25519_squares_any_value_modulo_p() {
    let variants: [Unary; 2] = [routines::bignum_sqr_p25519, routines::bignum_sqr_p25519_alt];
    for x in values(11) {
        for sqr in variants {
            assert_eq!(unary(sqr, &x), &x * &x % p());
        }
    }
}

#[test]
fn inv_p25519_inverts_and_maps_multiples_of_p_to_zero() {
    for x in values(12) {
        let inverse = unary(routines::bignum_inv_p25519, &x);
        assert!(inverse < p());
        let expected = u8::from(&x % p() != BigUint::ZERO);
        assert_eq!(&x * inverse % p(), BigUint::from(expected));
    }
}

#[test]
fn sqrt_p25519_returns_the_even_root_and_the_jacobi_symbol() {
    let variants: [Root; 2] = [
        routines::bignum_sqrt_p25519,
        routines::bignum_sqrt_p25519_alt,
    ];
    let squares = reduced(13).into_iter().map(|x| &x * &x % p());
    for x in values(14).into_iter().chain(squares) {
        for sqrt in variants {
            let mut z = [0; 4];
            let symbol = sqrt(&mut z, &pack(&[&x]));
            let root = number(&z);
            assert_eq!(symbol, jacobi(&x));
            assert!(root < p() && !root.bit(0));
            if symbol >= 0 {
                assert_eq!(&root * &root % p(), &x % p());
            }
        }
    }
}

#[test]
fn invsqrt_p25519_returns_the_even_inverse_root_and_the_jacobi_symbol() {
    let variants: [Root; 2] = [
        routines::bignum_invsqrt_p25519,
        routines::bignum_invsqrt_p25519_alt,
    ];
    let squares = reduced(15).into_iter().map(|x| &x * &x % p());
    for x in values(16).into_iter().chain(squares) {
        for invsqrt in variants {
            let mut z = [0; 4];
            let symbol = invsqrt(&mut z, &pack(&[&x]));
            let root = number(&z);
            assert_eq!(symbol, jacobi(&x));
            assert!(root < p() && !root.bit(0));
            if symbol == 1 {
                assert_eq!(&x * &root * &root % p(), BigUint::from(1u8));
            }
        }
    }
}

#[test]
fn mod_routines_reduce_four_words_modulo_their_modulus() {
    let cases: [(Unary, BigUint); 3] = [
        (routines::bignum_mod_p25519_4, p()),
        (routines::bignum_mod_n25519_4, n()),
        (routines::bignum_mod_m25519_4, n() * 8u8),
    ];
    for (reduce, modulus) in cases {
        let near = [&modulus - 1u8, modulus.clone(), &modulus + 1u8];
        for x in values(17).into_iter().chain(near) {
            assert_eq!(unary(reduce, &x), &x % &modulus);
        }
    }
}

fn check_mod_any_length<const K: usize>() {
    let mut random = Random(35);
    let mut inputs = vec![[0; K], [u64::MAX; K]];
    inputs.extend((0..30).map(|_| core::array::from_fn(|_| random.next())));
    for x in inputs {
        let mut z = [u64::MAX; 4];
        routines::bignum_mod_n25519(&mut z, &x);
        assert_eq!(number(&z), number(&x) % n());
        routines::bignum_mod_m25519(&mut z, &x);
        assert_eq!(number(&z), number(&x) % (n() * 8u8));
    }
}

#[test]
fn mod_routines_reduce_a_number_of_any_length() {
    check_mod_any_length::<0>();
    check_mod_any_length::<1>();
    check_mod_any_length::<4>();
    check_mod_any_length::<5>();
    check_mod_any_length::<9>();
}

#[test]
fn madd_n25519_multiplies_and_adds_modulo_the_group_order() {
    let variants: [fn(&mut Words, &Words, &Words, &Words); 2] = [
        routines::bignum_madd_n25519,
        routines::bignum_madd_n25519_alt,
    ];
    let addends = values(20);
    for (case, (x, y)) in pairs((18, 19), values).into_iter().enumerate() {
        let c = &addends[case % addends.len()];
        for madd in variants {
            let mut z = [0; 4];
            madd(&mut z, &pack(&[&x]), &pack(&[&y]), &pack(&[c]));
            assert_eq!(number(&z), (&x * &y + c) % n());
        }
    }
}

#[test]
fn ladderstep_adds_and_doubles_on_the_side_the_bit_selects() {
    let variants: [LadderStep; 2] = [
        routines::curve25519_ladderstep,
        routines::curve25519_ladderstep_alt,
    ];
    let one = BigUint::from(1u8);
    let coordinates = reduced(21);
    for case in 0..coordinates.len() - 4 {
        let [x, xm, zm, xn, zn] = core::array::from_fn(|i| coordinates[case + i].clone());
        for bit in [0, 1, 1 << 40] {
            let (low, high) = ((xm.clone(), zm.clone()), (xn.clone(), zn.clone()));
            let expected = ladder_step(bit != 0, &x, &low, &high);
            for step in variants {
                let mut rr = [0; 16];
                step(
                    &mut rr,
                    &pack(&[&x, &one]),
                    &pack(&[&xm, &zm, &xn, &zn]),
                    bit,
                );
                let found = numbers(&rr);
                assert!(found.iter().all(|coordinate| *coordinate < p()));
                assert!(is_same_ratio(
                    &(found[0].clone(), found[1].clone()),
                    &expected.0
                ));
                assert!(is_same_ratio(
                    &(found[2].clone(), found[3].clone()),
                    &expected.1
                ));
            }
        }
    }
}

#[test]
fn pxscalarmul_returns_the_projective_coordinate_of_the_multiple() {
    let variants: [fn(&mut [u64; 8], &Words, &Words); 2] = [
        routines::curve25519_pxscalarmul,
        routines::curve25519_pxscalarmul_alt,
    ];
    let cases = rotated((22, 23), values);
    for (scalar, x) in cases.into_iter().map(|(scalar, x)| (scalar, x % p())) {
        if x == BigUint::ZERO {
            continue;
        }
        let expected = ladder(&scalar, &x);
        for pxscalarmul in variants {
            let mut res = [0; 8];
            pxscalarmul(&mut res, &pack(&[&scalar]), &pack(&[&x]));
            let found = numbers(&res);
            assert!(found.iter().all(|coordinate| *coordinate < p()));
            assert!(is_same_ratio(
                &(found[0].clone(), found[1].clone()),
                &expected
            ));
        }
    }
}

#[test]
fn x25519_computes_the_vectors_of_rfc_7748() {
    let vectors = [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ];
    for (scalar, point, shared) in vectors {
        for result in x25519_results(&hex(scalar), &hex(point)) {
            assert_eq!(result, hex(shared));
        }
    }
    let secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    for result in x25519base_results(&secret) {
        assert_eq!(result, public);
    }
}

#[test]
fn x25519_clamps_the_scalar_and_masks_the_coordinate() {
    for (scalar, point) in rotated((24, 25), values) {
        let expected = x25519(&scalar, &point);
        for result in x25519_results(&scalar, &point) {
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn x25519base_is_x25519_on_the_coordinate_nine() {
    for scalar in values(26) {
        let expected = x25519(&scalar, &BigUint::from(9u8));
        for result in x25519base_results(&scalar) {
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn decode_accepts_exactly_the_canonical_encodings_of_points() {
    let variants: [Decode; 2] = [
        routines::edwards25519_decode,
        routines::edwards25519_decode_alt,
    ];
    let sign = BigUint::from(1u8) << 255;
    let mut encodings = values(27);
    encodings.extend(points().iter().map(Point::encode));
    encodings.extend(points().iter().map(|point| point.encode() ^ &sign));
    encodings.extend([p() + &sign, p() + 1u8 + &sign, &sign + 1u8]);
    let mut accepted = 0;
    for encoding in encodings {
        let expected = Point::decode(&encoding);
        accepted += usize::from(expected.is_some());
        for decode in variants {
            let mut z = [0; 8];
            let is_invalid = decode(&mut z, &bytes(&encoding));
            assert_eq!(is_invalid, u64::from(expected.is_none()));
            if let Some(point) = &expected {
                assert_eq!(numbers(&z), [point.x.clone(), point.y.clone()]);
            }
        }
    }
    assert!(accepted > 16);
}

#[test]
fn encode_packs_the_parity_of_x_above_y() {
    for (x, y) in rotated((28, 29), reduced) {
        let mut z = [0; 32];
        routines::edwards25519_encode(&mut z, &pack(&[&x, &y]));
        let expected = (BigUint::from(x.bit(0)) << 255) + &y;
        assert_eq!(BigUint::from_bytes_le(&z), expected);
    }
}

#[test]
fn epadd_adds_points_in_extended_coordinates() {
    let variants: [ExtendedAdd; 2] = [
        routines::edwards25519_epadd,
        routines::edwards25519_epadd_alt,
    ];
    let (points, denominators) = (points(), denominators());
    for (case, a) in points.iter().enumerate() {
        for b in &points {
            let z = &denominators[case % denominators.len()];
            let [a1, a2, a3, a4] = a.extended(z);
            let [b1, b2, b3, b4] = b.extended(&denominators[1]);
            for epadd in variants {
                let mut sum = [0; 16];
                epadd(
                    &mut sum,
                    &pack(&[&a1, &a2, &a3, &a4]),
                    &pack(&[&b1, &b2, &b3, &b4]),
                );
                assert_projective(&sum, &a.add(b));
            }
        }
    }
}

#[test]
fn pepadd_adds_a_precomputed_point_to_an_extended_one() {
    let variants: [MixedAdd; 2] = [
        routines::edwards25519_pepadd,
        routines::edwards25519_pepadd_alt,
    ];
    let (points, denominators) = (points(), denominators());
    for (case, a) in points.iter().enumerate() {
        for b in &points {
            let [a1, a2, a3, a4] = a.extended(&denominators[case % denominators.len()]);
            let [b1, b2, b3] = b.precomputed();
            for pepadd in variants {
                let mut sum = [0; 16];
                pepadd(
                    &mut sum,
                    &pack(&[&a1, &a2, &a3, &a4]),
                    &pack(&[&b1, &b2, &b3]),
                );
                assert_projective(&sum, &a.add(b));
            }
        }
    }
}

#[test]
fn epdouble_and_pdouble_double_a_projective_point() {
    let extended: [ExtendedDouble; 2] = [
        routines::edwards25519_epdouble,
        routines::edwards25519_epdouble_alt,
    ];
    let projective: [ProjectiveDouble; 2] = [
        routines::edwards25519_pdouble,
        routines::edwards25519_pdouble_alt,
    ];
    for point in points() {
        for z in denominators() {
            let [x, y, z] = point.projective(&z);
            let expected = point.add(&point);
            for epdouble in extended {
                let mut double = [0; 16];
                epdouble(&mut double, &pack(&[&x, &y, &z]));
                assert_projective(&double, &expected);
            }
            for pdouble in projective {
                let mut double = [0; 12];
                pdouble(&mut double, &pack(&[&x, &y, &z]));
                assert_projective(&double, &expected);
            }
        }
    }
}

#[test]
fn scalarmulbase_multiplies_the_base_point_by_any_scalar() {
    let variants: [fn(&mut [u64; 8], &Words); 2] = [
        routines::edwards25519_scalarmulbase,
        routines::edwards25519_scalarmulbase_alt,
    ];
    for scalar in values(30) {
        let expected = Point::base().multiply(&scalar);
        for scalarmulbase in variants {
            let mut res = [0; 8];
            scalarmulbase(&mut res, &pack(&[&scalar]));
            assert_eq!(numbers(&res), [expected.x.clone(), expected.y.clone()]);
        }
    }
}

#[test]
fn scalarmuldouble_adds_multiples_of_a_point_and_of_the_base_point() {
    let variants: [DoubleMultiply; 2] = [
        routines::edwards25519_scalarmuldouble,
        routines::edwards25519_scalarmuldouble_alt,
    ];
    let points = points();
    for (case, (n, m)) in rotated((33, 34), values).into_iter().enumerate() {
        let point = &points[case % points.len()];
        let expected = point.multiply(&n).add(&Point::base().multiply(&m));
        for scalarmuldouble in variants {
            let mut res = [0; 8];
            let xy = pack(&[&point.x, &point.y]);
            scalarmuldouble(&mut res, &pack(&[&n]), &xy, &pack(&[&m]));
            assert_eq!(numbers(&res), [expected.x.clone(), expected.y.clone()]);
        }
    }
}
