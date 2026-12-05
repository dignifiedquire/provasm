//! ML-DSA routines against the specifications their theorems state.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use provasm_ml_dsa::Aligned32;

const Q: i64 = 8_380_417;
const NTT_BOUND: i64 = 75_423_752;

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
        mldsa::mldsa_ntt(a, cpu());
    }

    pub(crate) fn intt(a: &mut Polynomial) {
        mldsa::mldsa_intt(a, cpu());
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
        mldsa::mldsa_reduce(a, cpu());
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

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn samples<const N: usize>(bound: i64, seed: u64) -> impl Iterator<Item = Aligned32<[i32; N]>> {
    let mut random = Random(seed);
    (0..64).map(move |case| {
        Aligned32(core::array::from_fn(|_| {
            let span = 2 * bound.unsigned_abs() + 1;
            let value = match case {
                0 => -bound,
                1 => bound,
                2 => 0,
                _ => i64::try_from(random.next() % span).unwrap() - bound,
            };
            i32::try_from(value).unwrap()
        }))
    })
}

fn buffers<const N: usize>(seed: u64) -> impl Iterator<Item = [u8; N]> {
    let mut random = Random(seed);
    (0..64).map(move |case| {
        core::array::from_fn(|_| {
            let [byte, choice, ..] = random.next().to_le_bytes();
            match case {
                0 => 0x00,
                1 => 0xff,
                2..16 if choice < 128 => 0xff,
                _ => byte,
            }
        })
    })
}

fn field_elements() -> impl Iterator<Item = Polynomial> {
    (0..Q).step_by(256).map(|start| {
        Aligned32(core::array::from_fn(|i| {
            let value = start + i64::try_from(i).unwrap();
            i32::try_from(if value < Q { value } else { 0 }).unwrap()
        }))
    })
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

fn check_pointwise_acc<const N: usize>(routine: fn(&mut Polynomial, &Vector<N>, &Vector<N>)) {
    let radix = (1i64 << 32) % Q;
    for (a, b) in samples::<N>(Q - 1, 1).zip(samples::<N>(NTT_BOUND, 2)) {
        let mut r = Aligned32([0; 256]);
        routine(&mut r, &a, &b);
        for (i, output) in r.0.iter().enumerate() {
            let products = a.0.iter().zip(b.0).skip(i).step_by(256);
            let sum: i64 = products.map(|(x, y)| i64::from(*x) * i64::from(y)).sum();
            assert!(i64::from(output.unsigned_abs()) < Q);
            assert_eq!(
                (i64::from(*output) * radix).rem_euclid(Q),
                sum.rem_euclid(Q)
            );
        }
    }
}

fn check_polyz_unpack<const N: usize>(width: usize, routine: fn(&mut Polynomial, &[u8; N])) {
    for bytes in buffers::<N>(3) {
        let mut r = Aligned32([0; 256]);
        routine(&mut r, &bytes);
        let expected = fields(&bytes, width)
            .into_iter()
            .map(|field| (1i64 << (width - 1)) - i64::from(field));
        assert!(r.0.iter().map(|value| i64::from(*value)).eq(expected));
    }
}

#[test]
fn caddq_maps_every_tested_residue_to_its_canonical_value() {
    for input in samples::<256>(Q - 1, 1) {
        let mut output = input;
        routines::caddq(&mut output);
        for (reduced, value) in output.0.iter().zip(input.0) {
            assert_eq!(i64::from(*reduced), i64::from(value).rem_euclid(Q));
        }
    }
}

#[test]
fn ntt_output_stays_within_the_proved_bound() {
    for mut a in samples::<256>(Q - 1, 1) {
        routines::ntt(&mut a);
        let mut values = a.0.iter();
        assert!(values.all(|value| value.unsigned_abs() <= routines::NTT_OUTPUT_BOUND));
    }
}

#[test]
fn inverse_of_the_transform_returns_the_input_times_the_montgomery_radix() {
    let radix = (1i64 << 32) % Q;
    for input in samples::<256>(Q - 1, 1) {
        let mut a = input;
        routines::ntt(&mut a);
        a.0 = a.0.map(center);
        routines::intt(&mut a);
        for (output, value) in a.0.iter().zip(input.0) {
            assert!(i64::from(output.unsigned_abs()) < Q);
            assert_eq!(
                i64::from(*output).rem_euclid(Q),
                (i64::from(value) * radix).rem_euclid(Q)
            );
        }
    }
}

#[test]
fn ntt_matches_the_definition_in_the_proof() {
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
    for input in samples::<256>(Q - 1, 1).take(8) {
        let mut a = input;
        routines::ntt(&mut a);
        for (output, k) in a.0.iter().zip(0u64..) {
            let bits = routines::NTT_ORDER.iter().zip(0..);
            let index: u64 = bits.map(|(from, to)| (k >> from & 1) << to).sum();
            let expected = input.0.iter().zip(0u64..).fold(0, |sum, (value, j)| {
                (sum + i64::from(*value) * power(1753, (2 * index + 1) * j)).rem_euclid(Q)
            });
            assert_eq!(i64::from(*output).rem_euclid(Q), expected);
        }
    }
}

#[test]
fn chknorm_reports_a_coefficient_at_the_bound_and_none_below_it() {
    for a in samples::<256>(Q - 1, 1) {
        let largest = a.0.iter().map(|value| value.unsigned_abs()).max().unwrap();
        assert_eq!(routines::chknorm(&a, u64::from(largest)), 1);
        assert_eq!(routines::chknorm(&a, u64::from(largest) + 1), 0);
    }
}

#[test]
fn chknorm_sees_a_single_large_coefficient_at_every_position() {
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
fn decompose_32_matches_fips204_for_every_field_element() {
    check_decompose(523_776, routines::decompose_32);
}

#[test]
fn decompose_88_matches_fips204_for_every_field_element() {
    check_decompose(190_464, routines::decompose_88);
}

#[test]
fn use_hint_32_matches_fips204_for_every_field_element_and_hint() {
    check_use_hint(523_776, routines::use_hint_32);
}

#[test]
fn use_hint_88_matches_fips204_for_every_field_element_and_hint() {
    check_use_hint(190_464, routines::use_hint_88);
}

#[test]
fn pointwise_returns_the_montgomery_product_of_each_coefficient_pair() {
    let radix = (1i64 << 32) % Q;
    for (a, b) in samples::<256>(NTT_BOUND, 1).zip(samples::<256>(NTT_BOUND, 2)) {
        let mut r = Aligned32([0; 256]);
        routines::pointwise(&mut r, &a, &b);
        for ((output, x), y) in r.0.iter().zip(a.0).zip(b.0) {
            assert!(i64::from(output.unsigned_abs()) < Q);
            assert_eq!(
                (i64::from(*output) * radix).rem_euclid(Q),
                (i64::from(x) * i64::from(y)).rem_euclid(Q)
            );
        }
    }
}

#[test]
fn pointwise_acc_l4_returns_the_montgomery_inner_product() {
    check_pointwise_acc(routines::pointwise_acc_l4);
}

#[test]
fn pointwise_acc_l5_returns_the_montgomery_inner_product() {
    check_pointwise_acc(routines::pointwise_acc_l5);
}

#[test]
fn pointwise_acc_l7_returns_the_montgomery_inner_product() {
    check_pointwise_acc(routines::pointwise_acc_l7);
}

#[test]
fn polyz_unpack_17_subtracts_each_18_bit_field_from_gamma1() {
    check_polyz_unpack(18, routines::polyz_unpack_17);
}

#[test]
fn polyz_unpack_19_subtracts_each_20_bit_field_from_gamma1() {
    check_polyz_unpack(20, routines::polyz_unpack_19);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn reduce_keeps_the_residue_and_lands_in_the_proved_range() {
    for input in samples::<256>(i64::from(i32::MAX), 1) {
        let input = Aligned32(input.0.map(|value| value.min(0x7fbf_ffff)));
        let mut output = input;
        routines::reduce(&mut output);
        for (reduced, value) in output.0.iter().zip(input.0) {
            assert!((-6_283_009..=6_283_008).contains(reduced));
            assert_eq!(
                i64::from(*reduced).rem_euclid(Q),
                i64::from(value).rem_euclid(Q)
            );
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn nttunpack_moves_each_coefficient_to_the_position_in_the_proof() {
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

fn check_sampler<const N: usize>(
    routine: fn(&mut [i32; 256], &[u8; N]) -> u64,
    width: usize,
    accept: fn(u32) -> Option<i32>,
) {
    for bytes in buffers::<N>(4) {
        let mut r = [0; 256];
        let count = usize::try_from(routine(&mut r, &bytes)).unwrap();
        let candidates = fields(&bytes, width).into_iter().filter_map(accept);
        let expected: Vec<i32> = candidates.take(256).collect();
        assert_eq!(r.get(..count), Some(expected.as_slice()));
    }
}

#[test]
fn rej_uniform_keeps_the_first_256_values_below_the_modulus() {
    check_sampler(routines::rej_uniform, 24, |field| {
        let value = i32::try_from(field & 0x7f_ffff).unwrap();
        (i64::from(value) < Q).then_some(value)
    });
}

#[test]
fn rej_uniform_eta2_maps_each_accepted_nibble_as_fips204_does() {
    check_sampler(routines::rej_uniform_eta2, 4, |nibble| {
        (nibble < 15).then(|| 2 - i32::try_from(nibble % 5).unwrap())
    });
}

#[test]
fn rej_uniform_eta4_maps_each_accepted_nibble_as_fips204_does() {
    check_sampler(routines::rej_uniform_eta4, 4, |nibble| {
        (nibble < 9).then(|| 4 - i32::try_from(nibble).unwrap())
    });
}
