//! Property tests of the ML-KEM routines against the specifications their theorems state.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use core::{fmt::Debug, ops::RangeInclusive};

use proptest::{collection::vec, prelude::*};
use provasm_ml_kem::Aligned32;

const Q: i64 = 3329;

type Polynomial = Aligned32<[i16; 256]>;
type Vector<const N: usize> = Aligned32<[i16; N]>;
type Basemul<const N: usize, const M: usize> =
    fn(&mut Polynomial, &Vector<N>, &Vector<N>, &Vector<M>);

#[cfg(target_arch = "aarch64")]
mod routines {
    use provasm_ml_kem::{Aligned32, aarch64 as mlkem};

    use super::Polynomial;

    pub(crate) const INTT_OUTPUT_BOUND: u16 = 26_624;

    pub(crate) fn ntt_exponent(k: usize) -> (usize, usize) {
        (k % 2, super::bitmap(&[6, 5, 4, 3, 2, 1, 0], k / 2))
    }

    pub(crate) fn packed_position(i: usize) -> usize {
        i
    }

    pub(crate) fn ntt(a: &mut Polynomial) {
        mlkem::mlkem_ntt(&mut a.0);
    }

    pub(crate) fn intt(a: &mut Polynomial) {
        mlkem::mlkem_intt(&mut a.0);
    }

    pub(crate) fn reduce(a: &mut Polynomial) {
        mlkem::mlkem_reduce(&mut a.0);
    }

    pub(crate) fn tomont(a: &mut Polynomial) {
        mlkem::mlkem_tomont(&mut a.0);
    }

    pub(crate) fn mulcache_compute(x: &mut Aligned32<[i16; 128]>, a: &Polynomial) {
        mlkem::mlkem_mulcache_compute(&mut x.0, &a.0);
    }

    pub(crate) fn tobytes(r: &mut [u8; 384], a: &Polynomial) {
        mlkem::mlkem_tobytes(r, &a.0);
    }

    pub(crate) fn rej_uniform<const N: usize>(r: &mut [i16; 256], buf: &[u8; N]) -> u64 {
        mlkem::mlkem_rej_uniform_variable_time(r, buf)
    }

    pub(crate) fn basemul_k2(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 512]>,
        b: &Aligned32<[i16; 512]>,
        bt: &Aligned32<[i16; 256]>,
    ) {
        mlkem::mlkem_basemul_k2(&mut r.0, &a.0, &b.0, &bt.0);
    }

    pub(crate) fn basemul_k3(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 768]>,
        b: &Aligned32<[i16; 768]>,
        bt: &Aligned32<[i16; 384]>,
    ) {
        mlkem::mlkem_basemul_k3(&mut r.0, &a.0, &b.0, &bt.0);
    }

    pub(crate) fn basemul_k4(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 1024]>,
        b: &Aligned32<[i16; 1024]>,
        bt: &Aligned32<[i16; 512]>,
    ) {
        mlkem::mlkem_basemul_k4(&mut r.0, &a.0, &b.0, &bt.0);
    }
}

#[cfg(target_arch = "x86_64")]
mod routines {
    use provasm_ml_kem::{Aligned32, Avx2, x86_64 as mlkem};

    use super::Polynomial;

    pub(crate) const INTT_OUTPUT_BOUND: u16 = 26_631;

    fn cpu() -> Avx2 {
        Avx2::detect().unwrap()
    }

    pub(crate) fn ntt_exponent(k: usize) -> (usize, usize) {
        let position = 16 * (k / 32) + k % 16;
        (k / 16 % 2, super::bitmap(&[6, 3, 2, 1, 0, 5, 4], position))
    }

    pub(crate) fn packed_position(i: usize) -> usize {
        i / 128 * 128 + 16 * (i % 8) + i % 128 / 8
    }

    pub(crate) fn unpacked_position(i: usize) -> usize {
        i / 128 * 128 + 8 * (i % 16) + i % 128 / 16
    }

    pub(crate) fn ntt(a: &mut Polynomial) {
        let _ = cpu();
        let table = mlkem::tables::QDATA_FULL.0.as_ptr();
        // SAFETY: the polynomial is aligned and within the input bound, the table is the
        // crate's, and the CPU has the extension.
        unsafe { mlkem::raw::mlkem_ntt_x86(a.0.as_mut_ptr(), table) };
    }

    pub(crate) fn intt(a: &mut Polynomial) {
        mlkem::mlkem_intt_x86(a, cpu());
    }

    pub(crate) fn reduce(a: &mut Polynomial) {
        mlkem::mlkem_reduce(a, cpu());
    }

    pub(crate) fn tomont(a: &mut Polynomial) {
        mlkem::mlkem_tomont(a, cpu());
    }

    pub(crate) fn mulcache_compute(x: &mut Aligned32<[i16; 128]>, a: &Polynomial) {
        mlkem::mlkem_mulcache_compute_x86(x, a, cpu());
    }

    pub(crate) fn tobytes(r: &mut [u8; 384], a: &Polynomial) {
        mlkem::mlkem_tobytes(r, a, cpu());
    }

    pub(crate) fn rej_uniform<const N: usize>(r: &mut [i16; 256], buf: &[u8; N]) -> u64 {
        mlkem::mlkem_rej_uniform_variable_time(r, buf, cpu())
    }

    pub(crate) fn frombytes(r: &mut Polynomial, a: &[u8; 384]) {
        mlkem::mlkem_frombytes(r, a, cpu());
    }

    pub(crate) fn unpack(a: &mut Polynomial) {
        mlkem::mlkem_unpack(a, cpu());
    }

    pub(crate) fn basemul_k2(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 512]>,
        b: &Aligned32<[i16; 512]>,
        bt: &Aligned32<[i16; 256]>,
    ) {
        mlkem::mlkem_basemul_k2(r, a, b, bt, cpu());
    }

    pub(crate) fn basemul_k3(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 768]>,
        b: &Aligned32<[i16; 768]>,
        bt: &Aligned32<[i16; 384]>,
    ) {
        mlkem::mlkem_basemul_k3(r, a, b, bt, cpu());
    }

    pub(crate) fn basemul_k4(
        r: &mut Polynomial,
        a: &Aligned32<[i16; 1024]>,
        b: &Aligned32<[i16; 1024]>,
        bt: &Aligned32<[i16; 512]>,
    ) {
        mlkem::mlkem_basemul_k4(r, a, b, bt, cpu());
    }
}

fn bitmap(sources: &[u32], n: usize) -> usize {
    let bits = sources.iter().zip(0..);
    bits.map(|(from, to)| (n >> from & 1) << to).sum()
}

fn power(base: i64, mut exponent: usize) -> i64 {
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

fn fields(bytes: &[u8]) -> Vec<u16> {
    let (chunks, _) = bytes.as_chunks::<3>();
    let pairs = chunks.iter().flat_map(|chunk| {
        let [b0, b1, b2] = chunk.map(u16::from);
        [b0 | (b1 & 0xf) << 8, b1 >> 4 | b2 << 4]
    });
    pairs.collect()
}

fn product(a: &Polynomial, b: &Polynomial) -> [i64; 256] {
    let mut c = [0; 256];
    for (i, x) in a.0.iter().enumerate() {
        for (j, y) in b.0.iter().enumerate() {
            let term = i64::from(*x) * i64::from(*y);
            let sign = if i + j < 256 { 1 } else { -1 };
            c[(i + j) % 256] = (c[(i + j) % 256] + sign * term).rem_euclid(Q);
        }
    }
    c
}

fn accepted(bytes: &[u8]) -> Vec<i16> {
    let candidates = fields(bytes).into_iter().filter(|field| *field < 3329);
    candidates
        .take(256)
        .map(|field| i16::try_from(field).unwrap())
        .collect()
}

fn sampled<const N: usize>(bytes: &[u8; N]) -> Vec<i16> {
    let mut r = [0; 256];
    let count = usize::try_from(routines::rej_uniform(&mut r, bytes)).unwrap();
    r.get(..count).unwrap().to_vec()
}

fn dot(rank: usize, a: &[Polynomial], b: &[Polynomial]) -> [i64; 256] {
    let mut expected = [0; 256];
    for (x, y) in a.iter().zip(b).take(rank) {
        for (sum, term) in expected.iter_mut().zip(product(x, y)) {
            *sum = (*sum + term) % Q;
        }
    }
    expected
}

fn multiply<const N: usize, const M: usize>(
    routine: Basemul<N, M>,
    a: &[Polynomial],
    b: &[Polynomial],
) -> [i64; 256] {
    let rank = N / 256;
    let (mut a_hat, mut b_hat) = (a.to_vec(), b.to_vec());
    let mut caches = Vec::new();
    for (x, y) in a_hat.iter_mut().zip(&mut b_hat).take(rank) {
        routines::ntt(x);
        routines::reduce(x);
        routines::ntt(y);
        let mut cache = Aligned32([0; 128]);
        routines::mulcache_compute(&mut cache, y);
        caches.push(cache);
    }
    let a_hat = Aligned32(core::array::from_fn(|i| a_hat[i / 256].0[i % 256]));
    let b_hat = Aligned32(core::array::from_fn(|i| b_hat[i / 256].0[i % 256]));
    let caches = Aligned32(core::array::from_fn(|i| caches[i / 128].0[i % 128]));
    let mut r = Aligned32([0; 256]);
    routine(&mut r, &a_hat, &b_hat, &caches);
    routines::intt(&mut r);
    r.0.map(|value| i64::from(value).rem_euclid(Q))
}

fn array<T: Debug, const N: usize>(
    element: impl Strategy<Value = T>,
) -> impl Strategy<Value = [T; N]> {
    vec(element, N).prop_map(|values| <[T; N]>::try_from(values).unwrap())
}

fn polynomial(range: RangeInclusive<i16>) -> impl Strategy<Value = Polynomial> {
    let extreme = prop_oneof![Just(*range.start()), Just(*range.end()), Just(0)];
    let coefficient = prop_oneof![8 => range, 1 => extreme.clone()];
    let coefficients = prop_oneof![
        1 => extreme.prop_map(|value| [value; 256]),
        4 => array(coefficient),
    ];
    coefficients.prop_map(Aligned32)
}

fn vector() -> impl Strategy<Value = [Polynomial; 4]> {
    array(polynomial(-3328..=3328))
}

fn bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    prop_oneof![
        1 => Just([0x00; N]),
        1 => Just([0xff; N]),
        2 => array(prop_oneof![Just(0xff), any::<u8>()]),
        6 => array(any::<u8>()),
    ]
}

fn every_value() -> impl Iterator<Item = Polynomial> {
    (i16::MIN..=i16::MAX)
        .step_by(256)
        .map(|start| Aligned32(core::array::from_fn(|i| start + i16::try_from(i).unwrap())))
}

#[test]
fn reduce_of_every_16_bit_value() {
    for input in every_value() {
        let mut output = input;
        routines::reduce(&mut output);
        for (reduced, value) in output.0.iter().zip(input.0) {
            assert_eq!(i64::from(*reduced), i64::from(value).rem_euclid(Q));
        }
    }
}

#[test]
fn tomont_of_every_16_bit_value() {
    for input in every_value() {
        let mut output = input;
        routines::tomont(&mut output);
        for (scaled, value) in output.0.iter().zip(input.0) {
            assert!(i64::from(scaled.unsigned_abs()) < Q);
            assert_eq!(
                i64::from(*scaled).rem_euclid(Q),
                (i64::from(value) << 16).rem_euclid(Q)
            );
        }
    }
}

proptest! {
    #[test]
    fn reduce(input in polynomial(i16::MIN..=i16::MAX)) {
        let mut output = input;
        routines::reduce(&mut output);
        for (reduced, value) in output.0.iter().zip(input.0) {
            prop_assert_eq!(i64::from(*reduced), i64::from(value).rem_euclid(Q));
        }
    }

    #[test]
    fn tomont(input in polynomial(i16::MIN..=i16::MAX)) {
        let mut output = input;
        routines::tomont(&mut output);
        for (scaled, value) in output.0.iter().zip(input.0) {
            prop_assert!(i64::from(scaled.unsigned_abs()) < Q);
            prop_assert_eq!(
                i64::from(*scaled).rem_euclid(Q),
                (i64::from(value) << 16).rem_euclid(Q)
            );
        }
    }

    #[test]
    fn intt(input in polynomial(-8191..=8191)) {
        let mut a = input;
        routines::ntt(&mut a);
        routines::intt(&mut a);
        for (output, value) in a.0.iter().zip(input.0) {
            prop_assert!(output.unsigned_abs() <= routines::INTT_OUTPUT_BOUND);
            prop_assert_eq!(
                i64::from(*output).rem_euclid(Q),
                (i64::from(value) << 16).rem_euclid(Q)
            );
        }
    }

    #[test]
    fn tobytes(input in polynomial(0..=3328)) {
        let mut bytes = [0; 384];
        routines::tobytes(&mut bytes, &input);
        for (i, field) in fields(&bytes).into_iter().enumerate() {
            let coefficient = input.0[routines::packed_position(i)];
            prop_assert_eq!(i64::from(field), i64::from(coefficient));
        }
    }

    #[test]
    fn rej_uniform(short in bytes::<24>(), block in bytes::<504>(), long in bytes::<1008>()) {
        prop_assert_eq!(sampled(&short), accepted(&short));
        prop_assert_eq!(sampled(&block), accepted(&block));
        prop_assert_eq!(sampled(&long), accepted(&long));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn frombytes(bytes in bytes::<384>()) {
        let mut r = Aligned32([0; 256]);
        routines::frombytes(&mut r, &bytes);
        let fields = fields(&bytes);
        for (i, coefficient) in r.0.iter().enumerate() {
            let field = fields[routines::unpacked_position(i)];
            prop_assert_eq!(i64::from(*coefficient), i64::from(field));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn unpack(input in polynomial(i16::MIN..=i16::MAX)) {
        let mut output = input;
        routines::unpack(&mut output);
        for (i, value) in output.0.iter().enumerate() {
            prop_assert_eq!(*value, input.0[routines::unpacked_position(i)]);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn ntt(input in polynomial(-8191..=8191)) {
        let mut a = input;
        routines::ntt(&mut a);
        for (k, output) in a.0.iter().enumerate() {
            let (parity, index) = routines::ntt_exponent(k);
            let coefficients = input.0.iter().skip(parity).step_by(2);
            let expected = coefficients.zip(0..).fold(0, |sum, (value, j)| {
                (sum + i64::from(*value) * power(17, (2 * index + 1) * j)).rem_euclid(Q)
            });
            prop_assert!(output.unsigned_abs() <= 23_594);
            prop_assert_eq!(i64::from(*output).rem_euclid(Q), expected);
        }
    }

    #[test]
    fn basemul(a in vector(), b in vector()) {
        prop_assert_eq!(multiply(routines::basemul_k2, &a, &b), dot(2, &a, &b));
        prop_assert_eq!(multiply(routines::basemul_k3, &a, &b), dot(3, &a, &b));
        prop_assert_eq!(multiply(routines::basemul_k4, &a, &b), dot(4, &a, &b));
    }
}
