//! ML-KEM routines against the specifications their theorems state.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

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

    pub(crate) fn rej_uniform(r: &mut [i16; 256], buf: &[u8; 504]) -> u64 {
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
        mlkem::mlkem_ntt_x86(a, cpu());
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

    pub(crate) fn rej_uniform(r: &mut [i16; 256], buf: &[u8; 504]) -> u64 {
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

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn samples(bound: i64, seed: u64) -> impl Iterator<Item = Polynomial> {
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
            i16::try_from(value).unwrap()
        }))
    })
}

fn words() -> impl Iterator<Item = Polynomial> {
    (i16::MIN..=i16::MAX)
        .step_by(256)
        .map(|start| Aligned32(core::array::from_fn(|i| start + i16::try_from(i).unwrap())))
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

fn check_basemul<const N: usize, const M: usize>(routine: Basemul<N, M>) {
    let rank = N / 256;
    let left: Vec<Polynomial> = samples(Q - 1, 1).collect();
    let right: Vec<Polynomial> = samples(Q - 1, 2).skip(1).collect();
    for (a, b) in left.chunks_exact(rank).zip(right.chunks_exact(rank)) {
        let (a, b) = (a.to_vec(), b.to_vec());
        let mut expected = [0; 256];
        for (x, y) in a.iter().zip(&b) {
            for (sum, term) in expected.iter_mut().zip(product(x, y)) {
                *sum = (*sum + term) % Q;
            }
        }
        let (mut a_hat, mut b_hat) = (a, b);
        let mut caches = Vec::new();
        for (x, y) in a_hat.iter_mut().zip(&mut b_hat) {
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
        let residues = r.0.map(|value| i64::from(value).rem_euclid(Q));
        assert_eq!(residues, expected);
    }
}

#[test]
fn reduce_returns_the_canonical_residue_of_every_value() {
    for input in words() {
        let mut output = input;
        routines::reduce(&mut output);
        for (reduced, value) in output.0.iter().zip(input.0) {
            assert_eq!(i64::from(*reduced), i64::from(value).rem_euclid(Q));
        }
    }
}

#[test]
fn tomont_multiplies_every_value_by_the_montgomery_radix() {
    for input in words() {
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

#[test]
fn ntt_matches_the_definition_in_the_proof() {
    for input in samples(8191, 1).take(16) {
        let mut a = input;
        routines::ntt(&mut a);
        for (k, output) in a.0.iter().enumerate() {
            let (parity, index) = routines::ntt_exponent(k);
            let coefficients = input.0.iter().skip(parity).step_by(2);
            let expected = coefficients.zip(0..).fold(0, |sum, (value, j)| {
                (sum + i64::from(*value) * power(17, (2 * index + 1) * j)).rem_euclid(Q)
            });
            assert!(output.unsigned_abs() <= 23_594);
            assert_eq!(i64::from(*output).rem_euclid(Q), expected);
        }
    }
}

#[test]
fn inverse_of_the_transform_returns_the_input_times_the_montgomery_radix() {
    for input in samples(8191, 1) {
        let mut a = input;
        routines::ntt(&mut a);
        routines::intt(&mut a);
        for (output, value) in a.0.iter().zip(input.0) {
            assert!(output.unsigned_abs() <= routines::INTT_OUTPUT_BOUND);
            assert_eq!(
                i64::from(*output).rem_euclid(Q),
                (i64::from(value) << 16).rem_euclid(Q)
            );
        }
    }
}

#[test]
fn basemul_k2_multiplies_two_vectors_of_polynomials() {
    check_basemul(routines::basemul_k2);
}

#[test]
fn basemul_k3_multiplies_two_vectors_of_polynomials() {
    check_basemul(routines::basemul_k3);
}

#[test]
fn basemul_k4_multiplies_two_vectors_of_polynomials() {
    check_basemul(routines::basemul_k4);
}

#[test]
fn tobytes_packs_each_coefficient_into_12_bits() {
    for input in samples(Q - 1, 1) {
        let input = Aligned32(input.0.map(|value| value.rem_euclid(3329)));
        let mut bytes = [0; 384];
        routines::tobytes(&mut bytes, &input);
        for (i, field) in fields(&bytes).into_iter().enumerate() {
            let coefficient = input.0[routines::packed_position(i)];
            assert_eq!(i64::from(field), i64::from(coefficient));
        }
    }
}

#[test]
fn rej_uniform_keeps_the_first_256_fields_below_the_modulus() {
    let mut random = Random(6);
    for case in 0..64 {
        let bytes = core::array::from_fn(|_| {
            let [byte, choice, ..] = random.next().to_le_bytes();
            match case {
                0 => 0x00,
                1 => 0xff,
                2..16 if choice < 128 => 0xff,
                _ => byte,
            }
        });
        let mut r = [0; 256];
        let count = usize::try_from(routines::rej_uniform(&mut r, &bytes)).unwrap();
        let candidates = fields(&bytes).into_iter().filter(|field| *field < 3329);
        let expected: Vec<i16> = candidates
            .take(256)
            .map(|field| i16::try_from(field).unwrap())
            .collect();
        assert_eq!(r.get(..count), Some(expected.as_slice()));
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn frombytes_unpacks_each_12_bit_field_to_the_position_in_the_proof() {
    let mut random = Random(5);
    for _ in 0..64 {
        let bytes = core::array::from_fn(|_| random.next().to_le_bytes()[0]);
        let mut r = Aligned32([0; 256]);
        routines::frombytes(&mut r, &bytes);
        let fields = fields(&bytes);
        for (i, coefficient) in r.0.iter().enumerate() {
            let field = fields[routines::unpacked_position(i)];
            assert_eq!(i64::from(*coefficient), i64::from(field));
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn unpack_moves_each_coefficient_to_the_position_in_the_proof() {
    let input: Polynomial = Aligned32(core::array::from_fn(|i| {
        i16::try_from(i).unwrap() * 127 + 1
    }));
    let mut output = input;
    routines::unpack(&mut output);
    for (i, value) in output.0.iter().enumerate() {
        assert_eq!(*value, input.0[routines::unpacked_position(i)]);
    }
}
