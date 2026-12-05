//! Property tests of the ML-DSA routines against the specifications their theorems state.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use proptest::{collection::vec, prelude::*};
use provasm_ml_dsa::Aligned32;

const Q: i64 = 8_380_417;
const NTT_BOUND: i64 = 75_423_752;
const RADIX: i64 = (1 << 32) % Q;

type Polynomial = Aligned32<[i32; 256]>;
type Vector<const N: usize> = Aligned32<[i32; N]>;

#[cfg(target_arch = "aarch64")]
mod routines {
    use provasm_ml_dsa::{Aligned32, aarch64 as mldsa};

    use super::Polynomial;

    pub(crate) const NTT_OUTPUT_BOUND: u32 = 75_423_752;
    pub(crate) const NTT_ORDER: [u32; 8] = [7, 6, 5, 4, 3, 2, 1, 0];

    pub(crate) fn ntt(a: &mut Polynomial) {
        mldsa::mldsa_ntt_arm(&mut a.0);
    }

    pub(crate) fn intt(a: &mut Polynomial) {
        mldsa::mldsa_intt_arm(&mut a.0);
    }

    pub(crate) fn caddq(a: &mut Polynomial) {
        mldsa::mldsa_caddq(&mut a.0);
    }

    pub(crate) fn chknorm(a: &Polynomial, bound: u64) -> u64 {
        mldsa::mldsa_chknorm(&a.0, bound)
    }

    pub(crate) fn decompose_32(a1: &mut Polynomial, a0: &mut Polynomial) {
        mldsa::mldsa_decompose_32(&mut a1.0, &mut a0.0);
    }

    pub(crate) fn decompose_88(a1: &mut Polynomial, a0: &mut Polynomial) {
        mldsa::mldsa_decompose_88(&mut a1.0, &mut a0.0);
    }

    pub(crate) fn use_hint_32(a: &Polynomial, h: &Polynomial) -> Polynomial {
        let mut b = Aligned32([0; 256]);
        mldsa::mldsa_poly_use_hint_32(&mut b.0, &a.0, &h.0);
        b
    }

    pub(crate) fn use_hint_88(a: &Polynomial, h: &Polynomial) -> Polynomial {
        let mut b = Aligned32([0; 256]);
        mldsa::mldsa_poly_use_hint_88(&mut b.0, &a.0, &h.0);
        b
    }

    pub(crate) fn pointwise(r: &mut Polynomial, a: &Polynomial, b: &Polynomial) {
        mldsa::mldsa_pointwise(&mut r.0, &a.0, &b.0);
    }

    pub(crate) fn pointwise_acc_l4(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1024]>,
        b: &Aligned32<[i32; 1024]>,
    ) {
        mldsa::mldsa_pointwise_acc_l4(&mut r.0, &a.0, &b.0);
    }

    pub(crate) fn pointwise_acc_l5(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1280]>,
        b: &Aligned32<[i32; 1280]>,
    ) {
        mldsa::mldsa_pointwise_acc_l5(&mut r.0, &a.0, &b.0);
    }

    pub(crate) fn pointwise_acc_l7(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1792]>,
        b: &Aligned32<[i32; 1792]>,
    ) {
        mldsa::mldsa_pointwise_acc_l7(&mut r.0, &a.0, &b.0);
    }

    pub(crate) fn polyz_unpack_17(r: &mut Polynomial, b: &[u8; 576]) {
        mldsa::mldsa_polyz_unpack_17_arm(&mut r.0, b);
    }

    pub(crate) fn polyz_unpack_19(r: &mut Polynomial, b: &[u8; 640]) {
        mldsa::mldsa_polyz_unpack_19_arm(&mut r.0, b);
    }

    pub(crate) fn rej_uniform(r: &mut [i32; 256], buf: &[u8; 840]) -> u64 {
        mldsa::mldsa_rej_uniform_variable_time(r, buf)
    }

    pub(crate) fn rej_uniform_eta2(r: &mut [i32; 256], buf: &[u8; 136]) -> u64 {
        mldsa::mldsa_rej_uniform_eta2_variable_time(r, buf)
    }

    pub(crate) fn rej_uniform_eta4(r: &mut [i32; 256], buf: &[u8; 272]) -> u64 {
        mldsa::mldsa_rej_uniform_eta4_variable_time(r, buf)
    }
}

#[cfg(target_arch = "x86_64")]
mod routines {
    use provasm_ml_dsa::{Aligned32, Avx2, x86_64 as mldsa};

    use super::Polynomial;

    pub(crate) const NTT_OUTPUT_BOUND: u32 = 42_035_261;
    pub(crate) const NTT_ORDER: [u32; 8] = [7, 6, 2, 1, 0, 5, 4, 3];

    fn cpu() -> Avx2 {
        Avx2::detect().unwrap()
    }

    pub(crate) fn ntt(a: &mut Polynomial) {
        let _ = cpu();
        let table = mldsa::tables::MLDSA_COMPLETE_QDATA.0.as_ptr();
        // SAFETY: the polynomial is aligned and within the input bound, the table is the
        // crate's, and the CPU has the extension.
        unsafe { mldsa::raw::mldsa_ntt(a.0.as_mut_ptr(), table) };
    }

    pub(crate) fn intt(a: &mut Polynomial) {
        let _ = cpu();
        let table = mldsa::tables::MLDSA_COMPLETE_QDATA.0.as_ptr();
        // SAFETY: the polynomial is aligned and within the input bound, the table is the
        // crate's, and the CPU has the extension.
        unsafe { mldsa::raw::mldsa_intt(a.0.as_mut_ptr(), table) };
    }

    pub(crate) fn caddq(a: &mut Polynomial) {
        mldsa::mldsa_caddq(a, cpu());
    }

    pub(crate) fn chknorm(a: &Polynomial, bound: u64) -> u64 {
        mldsa::mldsa_chknorm(&a.0, bound, cpu())
    }

    pub(crate) fn decompose_32(a1: &mut Polynomial, a0: &mut Polynomial) {
        mldsa::mldsa_decompose_32(a1, a0, cpu());
    }

    pub(crate) fn decompose_88(a1: &mut Polynomial, a0: &mut Polynomial) {
        mldsa::mldsa_decompose_88(a1, a0, cpu());
    }

    pub(crate) fn use_hint_32(a: &Polynomial, h: &Polynomial) -> Polynomial {
        let mut b = *a;
        mldsa::mldsa_poly_use_hint_32(&mut b, h, cpu());
        b
    }

    pub(crate) fn use_hint_88(a: &Polynomial, h: &Polynomial) -> Polynomial {
        let mut b = *a;
        mldsa::mldsa_poly_use_hint_88(&mut b, h, cpu());
        b
    }

    pub(crate) fn pointwise(r: &mut Polynomial, a: &Polynomial, b: &Polynomial) {
        mldsa::mldsa_pointwise_x86(r, a, b, cpu());
    }

    pub(crate) fn pointwise_acc_l4(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1024]>,
        b: &Aligned32<[i32; 1024]>,
    ) {
        mldsa::mldsa_pointwise_acc_l4_x86(r, a, b, cpu());
    }

    pub(crate) fn pointwise_acc_l5(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1280]>,
        b: &Aligned32<[i32; 1280]>,
    ) {
        mldsa::mldsa_pointwise_acc_l5_x86(r, a, b, cpu());
    }

    pub(crate) fn pointwise_acc_l7(
        r: &mut Polynomial,
        a: &Aligned32<[i32; 1792]>,
        b: &Aligned32<[i32; 1792]>,
    ) {
        mldsa::mldsa_pointwise_acc_l7_x86(r, a, b, cpu());
    }

    pub(crate) fn polyz_unpack_17(r: &mut Polynomial, b: &[u8; 576]) {
        mldsa::mldsa_polyz_unpack_17_x86(r, b, cpu());
    }

    pub(crate) fn polyz_unpack_19(r: &mut Polynomial, b: &[u8; 640]) {
        mldsa::mldsa_polyz_unpack_19_x86(r, b, cpu());
    }

    pub(crate) fn reduce(a: &mut Polynomial) {
        let _ = cpu();
        // SAFETY: the polynomial is aligned and within the input bound, and the CPU has the
        // extension.
        unsafe { mldsa::raw::mldsa_reduce(a.0.as_mut_ptr()) };
    }

    pub(crate) fn nttunpack(a: &mut Polynomial) {
        mldsa::mldsa_nttunpack(a, cpu());
    }

    pub(crate) fn rej_uniform(r: &mut [i32; 256], buf: &[u8; 840]) -> u64 {
        u64::from(mldsa::mldsa_rej_uniform_variable_time_x86(r, buf, cpu()))
    }

    pub(crate) fn rej_uniform_eta2(r: &mut [i32; 256], buf: &[u8; 136]) -> u64 {
        mldsa::mldsa_rej_uniform_eta2_variable_time_x86(r, buf, cpu())
    }

    pub(crate) fn rej_uniform_eta4(r: &mut [i32; 256], buf: &[u8; 272]) -> u64 {
        mldsa::mldsa_rej_uniform_eta4_variable_time_x86(r, buf, cpu())
    }
}

fn vector<const N: usize>(low: i64, high: i64) -> impl Strategy<Value = Vector<N>> {
    let coefficient = prop_oneof![
        8 => low..=high,
        1 => Just(low),
        1 => Just(0),
        1 => Just(high),
    ];
    prop_oneof![
        1 => Just([low; N]),
        1 => Just([0; N]),
        1 => Just([high; N]),
        13 => vec(coefficient, N).prop_map(|values| <[i64; N]>::try_from(values).unwrap()),
    ]
    .prop_map(|values| Aligned32(values.map(|value| i32::try_from(value).unwrap())))
}

fn polynomial(low: i64, high: i64) -> impl Strategy<Value = Polynomial> {
    vector(low, high)
}

fn buffer<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    let byte = prop_oneof![Just(0xff), any::<u8>()];
    prop_oneof![
        1 => Just([0x00; N]),
        1 => Just([0xff; N]),
        4 => vec(byte, N).prop_map(|bytes| <[u8; N]>::try_from(bytes).unwrap()),
        10 => vec(any::<u8>(), N).prop_map(|bytes| <[u8; N]>::try_from(bytes).unwrap()),
    ]
}

fn field_elements() -> impl Iterator<Item = Polynomial> {
    (0..Q).step_by(256).map(|start| {
        Aligned32(core::array::from_fn(|i| {
            let value = start + i64::try_from(i).unwrap();
            i32::try_from(if value < Q { value } else { 0 }).unwrap()
        }))
    })
}

fn scale(values: &[i32], factor: i64) -> Vec<i64> {
    let residue = |value: &i32| (i64::from(*value) * factor).rem_euclid(Q);
    values.iter().map(residue).collect()
}

fn largest(values: &[i32]) -> u32 {
    values
        .iter()
        .map(|value| value.unsigned_abs())
        .max()
        .unwrap()
}

fn center(value: i32) -> i32 {
    let residue = i64::from(value).rem_euclid(Q);
    let centered = if residue > Q / 2 {
        residue - Q
    } else {
        residue
    };
    i32::try_from(centered).unwrap()
}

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

fn transform(input: &Polynomial) -> Vec<i64> {
    let evaluate = |k: u64| {
        let bits = routines::NTT_ORDER.iter().zip(0..);
        let index: u64 = bits.map(|(from, to)| (k >> from & 1) << to).sum();
        input.0.iter().zip(0u64..).fold(0, |sum, (value, j)| {
            (sum + i64::from(*value) * power(1753, (2 * index + 1) * j)).rem_euclid(Q)
        })
    };
    (0..256).map(evaluate).collect()
}

fn decompose(r: i64, alpha: i64) -> (i64, i64) {
    let residue = r % alpha;
    let r0 = if residue * 2 <= alpha {
        residue
    } else {
        residue - alpha
    };
    if r - r0 == Q - 1 {
        (0, r0 - 1)
    } else {
        ((r - r0) / alpha, r0)
    }
}

fn use_hint(hint: i64, r: i64, alpha: i64) -> i64 {
    let count = (Q - 1) / alpha;
    let (r1, r0) = decompose(r, alpha);
    match (hint, r0 > 0) {
        (1, true) => (r1 + 1) % count,
        (1, false) => (r1 + count - 1) % count,
        _ => r1,
    }
}

fn fields(bytes: &[u8], width: usize) -> Vec<u32> {
    let bits: Vec<bool> = bytes
        .iter()
        .flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 == 1))
        .collect();
    bits.chunks_exact(width)
        .map(|field| {
            field
                .iter()
                .rev()
                .fold(0, |value, bit| value << 1 | u32::from(*bit))
        })
        .collect()
}

fn inner_product(a: &[i32], b: &[i32]) -> Vec<i64> {
    let product = |(x, y): (&i32, &i32)| i64::from(*x) * i64::from(*y);
    let sum = |i| {
        a.iter()
            .zip(b)
            .skip(i)
            .step_by(256)
            .map(product)
            .sum::<i64>()
    };
    (0..256).map(|i| sum(i).rem_euclid(Q)).collect()
}

fn accumulate<const N: usize>(
    routine: fn(&mut Polynomial, &Vector<N>, &Vector<N>),
    a: &Vector<N>,
    b: &Vector<N>,
) -> Polynomial {
    let mut r = Aligned32([0; 256]);
    routine(&mut r, a, b);
    r
}

fn unpack<const N: usize>(routine: fn(&mut Polynomial, &[u8; N]), bytes: &[u8; N]) -> Vec<i32> {
    let mut r = Aligned32([0; 256]);
    routine(&mut r, bytes);
    r.0.to_vec()
}

fn subtract_from_gamma1(bytes: &[u8], width: usize) -> Vec<i32> {
    let gamma1 = 1i64 << (width - 1);
    let difference = |field| i32::try_from(gamma1 - i64::from(field)).unwrap();
    fields(bytes, width).into_iter().map(difference).collect()
}

fn sample<const N: usize>(
    routine: fn(&mut [i32; 256], &[u8; N]) -> u64,
    bytes: &[u8; N],
) -> Vec<i32> {
    let mut r = [0; 256];
    let count = usize::try_from(routine(&mut r, bytes)).unwrap();
    r.get(..count).unwrap().to_vec()
}

fn accept(bytes: &[u8], width: usize, accept: fn(u32) -> Option<i32>) -> Vec<i32> {
    let candidates = fields(bytes, width).into_iter().filter_map(accept);
    candidates.take(256).collect()
}

fn uniform(field: u32) -> Option<i32> {
    let value = i32::try_from(field & 0x7f_ffff).unwrap();
    (i64::from(value) < Q).then_some(value)
}

fn eta2(nibble: u32) -> Option<i32> {
    (nibble < 15).then(|| 2 - i32::try_from(nibble % 5).unwrap())
}

fn eta4(nibble: u32) -> Option<i32> {
    (nibble < 9).then(|| 4 - i32::try_from(nibble).unwrap())
}

fn check_decompose(alpha: i64, routine: fn(&mut Polynomial, &mut Polynomial)) {
    for input in field_elements() {
        let (mut a1, mut a0) = (Aligned32([0; 256]), input);
        routine(&mut a1, &mut a0);
        for ((high, low), r) in a1.0.iter().zip(a0.0).zip(input.0) {
            let expected = decompose(i64::from(r), alpha);
            assert_eq!((i64::from(*high), i64::from(low)), expected);
        }
    }
}

fn check_use_hint(alpha: i64, routine: fn(&Polynomial, &Polynomial) -> Polynomial) {
    for input in field_elements() {
        for hint in [0, 1] {
            let output = routine(&input, &Aligned32([hint; 256]));
            for (high, r) in output.0.iter().zip(input.0) {
                let expected = use_hint(i64::from(hint), i64::from(r), alpha);
                assert_eq!(i64::from(*high), expected);
            }
        }
    }
}

#[test]
fn chknorm_of_a_single_peak() {
    for position in 0..256 {
        for peak in [-(i32::MAX - 1), -1, 1, i32::MAX - 1] {
            let a = Aligned32(core::array::from_fn(
                |i| {
                    if i == position { peak } else { 0 }
                },
            ));
            let bound = u64::from(peak.unsigned_abs());
            assert_eq!(routines::chknorm(&a, bound), 1);
            assert_eq!(routines::chknorm(&a, bound + 1), 0);
        }
    }
}

#[test]
fn decompose_32() {
    check_decompose(523_776, routines::decompose_32);
}

#[test]
fn decompose_88() {
    check_decompose(190_464, routines::decompose_88);
}

#[test]
fn use_hint_32() {
    check_use_hint(523_776, routines::use_hint_32);
}

#[test]
fn use_hint_88() {
    check_use_hint(190_464, routines::use_hint_88);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn nttunpack() {
    let input: Polynomial = Aligned32(core::array::from_fn(|i| {
        i32::try_from(i).unwrap() * 8_000_003 + 1
    }));
    let mut output = input;
    routines::nttunpack(&mut output);
    for (i, value) in output.0.iter().enumerate() {
        let (block, lane, offset) = (i / 64, i % 8, i % 64 / 8);
        assert_eq!(*value, input.0[64 * block + 8 * lane + offset]);
    }
}

proptest! {
    #[test]
    fn caddq(input in polynomial(-(Q - 1), Q - 1)) {
        let mut output = input;
        routines::caddq(&mut output);
        prop_assert_eq!(output.0.map(i64::from).to_vec(), scale(&input.0, 1));
    }

    #[test]
    fn ntt_bound(mut a in polynomial(-(Q - 1), Q - 1)) {
        routines::ntt(&mut a);
        prop_assert!(largest(&a.0) <= routines::NTT_OUTPUT_BOUND);
    }

    #[test]
    fn intt(input in polynomial(-(Q - 1), Q - 1)) {
        let mut a = input;
        routines::ntt(&mut a);
        a.0 = a.0.map(center);
        routines::intt(&mut a);
        prop_assert!(i64::from(largest(&a.0)) < Q);
        prop_assert_eq!(scale(&a.0, 1), scale(&input.0, RADIX));
    }

    #[test]
    fn chknorm(a in polynomial(-(Q - 1), Q - 1)) {
        let bound = u64::from(largest(&a.0));
        prop_assert_eq!(routines::chknorm(&a, bound), 1);
        prop_assert_eq!(routines::chknorm(&a, bound + 1), 0);
    }

    #[test]
    fn pointwise(a in polynomial(-NTT_BOUND, NTT_BOUND), b in polynomial(-NTT_BOUND, NTT_BOUND)) {
        let mut r = Aligned32([0; 256]);
        routines::pointwise(&mut r, &a, &b);
        prop_assert!(i64::from(largest(&r.0)) < Q);
        prop_assert_eq!(scale(&r.0, RADIX), inner_product(&a.0, &b.0));
    }

    #[test]
    fn polyz_unpack(short in buffer(), long in buffer()) {
        let expected = subtract_from_gamma1(&short, 18);
        prop_assert_eq!(unpack(routines::polyz_unpack_17, &short), expected);
        let expected = subtract_from_gamma1(&long, 20);
        prop_assert_eq!(unpack(routines::polyz_unpack_19, &long), expected);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn reduce(input in polynomial(-i64::from(i32::MAX), 0x7fbf_ffff)) {
        let mut output = input;
        routines::reduce(&mut output);
        prop_assert!(output.0.iter().all(|value| (-6_283_009..=6_283_008).contains(value)));
        prop_assert_eq!(scale(&output.0, 1), scale(&input.0, 1));
    }

    #[test]
    fn rej_uniform(bytes in buffer()) {
        prop_assert_eq!(sample(routines::rej_uniform, &bytes), accept(&bytes, 24, uniform));
    }

    #[test]
    fn rej_uniform_eta(short in buffer(), long in buffer()) {
        prop_assert_eq!(sample(routines::rej_uniform_eta2, &short), accept(&short, 4, eta2));
        prop_assert_eq!(sample(routines::rej_uniform_eta4, &long), accept(&long, 4, eta4));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn ntt(input in polynomial(-(Q - 1), Q - 1)) {
        let mut a = input;
        routines::ntt(&mut a);
        prop_assert_eq!(scale(&a.0, 1), transform(&input));
    }

    #[test]
    fn pointwise_acc_l4(a in vector(-(Q - 1), Q - 1), b in vector(-NTT_BOUND, NTT_BOUND)) {
        let r = accumulate(routines::pointwise_acc_l4, &a, &b);
        prop_assert!(i64::from(largest(&r.0)) < Q);
        prop_assert_eq!(scale(&r.0, RADIX), inner_product(&a.0, &b.0));
    }

    #[test]
    fn pointwise_acc_l5(a in vector(-(Q - 1), Q - 1), b in vector(-NTT_BOUND, NTT_BOUND)) {
        let r = accumulate(routines::pointwise_acc_l5, &a, &b);
        prop_assert!(i64::from(largest(&r.0)) < Q);
        prop_assert_eq!(scale(&r.0, RADIX), inner_product(&a.0, &b.0));
    }

    #[test]
    fn pointwise_acc_l7(a in vector(-(Q - 1), Q - 1), b in vector(-NTT_BOUND, NTT_BOUND)) {
        let r = accumulate(routines::pointwise_acc_l7, &a, &b);
        prop_assert!(i64::from(largest(&r.0)) < Q);
        prop_assert_eq!(scale(&r.0, RADIX), inner_product(&a.0, &b.0));
    }
}
