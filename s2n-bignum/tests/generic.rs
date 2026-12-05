//! Word and variable-length routines against the specifications their theorems state.
#![cfg(feature = "generic")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use num_bigint::BigUint;
#[cfg(target_arch = "aarch64")]
use s2n_bignum::aarch64::generic as routines;
#[cfg(target_arch = "x86_64")]
use s2n_bignum::x86_64::generic as routines;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn words(seed: u64) -> Vec<u64> {
    let mut random = Random(seed);
    let mut words = vec![0, 1, 2, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) + 1];
    words.extend((0..64).map(|bit| 1 << bit));
    words.extend((0..256).map(|_| random.next()));
    words.extend((0..256).map(|shift| random.next() >> (shift % 64)));
    words
}

#[test]
fn bit_routines_agree_with_the_integer_methods() {
    for a in words(1) {
        assert_eq!(routines::word_bytereverse(a), a.swap_bytes());
        assert_eq!(routines::word_clz(a), u64::from(a.leading_zeros()));
        assert_eq!(routines::word_ctz(a), u64::from(a.trailing_zeros()));
        assert_eq!(routines::word_popcount(a), u64::from(a.count_ones()));
    }
}

#[test]
fn max_and_min_order_two_words_as_unsigned() {
    for a in words(2) {
        for b in words(3).into_iter().step_by(7) {
            assert_eq!(routines::word_max(a, b), a.max(b));
            assert_eq!(routines::word_min(a, b), a.min(b));
        }
    }
}

#[test]
fn negmodinv_returns_the_negated_inverse_of_an_odd_word() {
    for a in words(4).into_iter().map(|a| a | 1) {
        let inverse = routines::word_negmodinv(a);
        assert_eq!(a.wrapping_mul(inverse).wrapping_add(1), 0);
    }
}

#[test]
fn recip_brackets_the_reciprocal_of_a_word_with_the_top_bit_set() {
    for a in words(5).into_iter().map(|a| a | (1 << 63)) {
        let quotient = (1u128 << 64) + u128::from(routines::word_recip(a));
        let product = quotient.checked_mul(u128::from(a));
        assert!(product.is_some());
        assert!(
            product
                .and_then(|product| product.checked_add(u128::from(a)))
                .is_none()
        );
    }
}

fn number(words: &[u64]) -> BigUint {
    let sum = |sum: BigUint, word: &u64| (sum << 64) + *word;
    words.iter().rev().fold(BigUint::ZERO, sum)
}

fn radix(words: usize) -> BigUint {
    BigUint::from(1u8) << (64 * words)
}

fn inverse(value: &BigUint, modulus: &BigUint) -> BigUint {
    value.modinv(modulus).unwrap_or_default()
}

fn arrays<const N: usize>(seed: u64) -> Vec<[u64; N]> {
    let mut random = Random(seed);
    let mut arrays = vec![[0; N], [u64::MAX; N]];
    arrays.push(core::array::from_fn(|i| u64::from(i == 0)));
    arrays.push(core::array::from_fn(|i| u64::from(i + 1 == N) << 63));
    arrays.push(core::array::from_fn(
        |i| if i == 0 { random.next() } else { 0 },
    ));
    arrays.extend((0..19).map(|_| core::array::from_fn(|_| random.next())));
    arrays
}

fn pairs<const M: usize, const N: usize>(seed: u64) -> Vec<([u64; M], [u64; N])> {
    let mut right = arrays::<N>(seed + 1);
    right.rotate_left(3);
    let mut pairs: Vec<_> = arrays::<M>(seed).into_iter().zip(right).collect();
    pairs.extend(arrays::<M>(seed + 2).into_iter().zip(arrays::<N>(seed + 3)));
    pairs
}

fn odd<const K: usize>(seed: u64) -> Vec<[u64; K]> {
    let mut moduli = arrays::<K>(seed);
    for modulus in &mut moduli {
        modulus[0] |= 1;
    }
    moduli
}

fn reduced<const K: usize>(value: &[u64; K], modulus: &[u64; K]) -> [u64; K] {
    let digits = (number(value) % number(modulus)).to_u64_digits();
    core::array::from_fn(|i| digits.get(i).copied().unwrap_or(0))
}

fn check_add_and_sub<const P: usize, const M: usize, const N: usize>() {
    for (x, y) in pairs::<M, N>(10) {
        let (a, b) = (number(&x), number(&y));
        let low = |value: &BigUint| value % radix(P);
        let mut z = [u64::MAX; P];
        let carry = routines::bignum_add(&mut z, &x, &y);
        assert_eq!(number(&z), low(&(&a + &b)));
        assert_eq!(radix(P) * carry + number(&z), low(&a) + low(&b));
        let borrow = routines::bignum_sub(&mut z, &x, &y);
        assert_eq!(number(&z), low(&(low(&a) + radix(P) - low(&b))));
        assert_eq!(radix(P) * borrow + low(&a), number(&z) + low(&b));
    }
}

#[test]
fn add_and_sub_truncate_to_the_result_length_and_return_the_carry() {
    check_add_and_sub::<4, 4, 4>();
    check_add_and_sub::<2, 4, 3>();
    check_add_and_sub::<5, 1, 3>();
    check_add_and_sub::<0, 2, 2>();
    check_add_and_sub::<3, 0, 3>();
}

fn check_comparisons<const M: usize, const N: usize>() {
    let mut cases = pairs::<M, N>(20);
    cases.extend(arrays::<M>(21).into_iter().map(|x| {
        let y = core::array::from_fn(|i| x.get(i).copied().unwrap_or(0));
        (x, y)
    }));
    for (x, y) in cases {
        let (a, b) = (number(&x), number(&y));
        assert_eq!(routines::bignum_eq(&x, &y), u64::from(a == b));
        assert_eq!(routines::bignum_ge(&x, &y), u64::from(a >= b));
        assert_eq!(routines::bignum_gt(&x, &y), u64::from(a > b));
        assert_eq!(routines::bignum_le(&x, &y), u64::from(a <= b));
        assert_eq!(routines::bignum_lt(&x, &y), u64::from(a < b));
    }
}

#[test]
fn comparisons_order_numbers_of_any_two_lengths() {
    check_comparisons::<4, 4>();
    check_comparisons::<2, 5>();
    check_comparisons::<5, 2>();
    check_comparisons::<0, 3>();
}

fn check_measures<const K: usize>() {
    let bits = u64::try_from(64 * K).unwrap();
    for x in arrays::<K>(30) {
        let a = number(&x);
        let is_zero = a == BigUint::ZERO;
        let trailing = a.trailing_zeros().unwrap_or(bits);
        assert_eq!(routines::bignum_bitsize(&x), a.bits());
        assert_eq!(routines::bignum_clz(&x), bits - a.bits());
        assert_eq!(routines::bignum_cld(&x), (bits - a.bits()) / 64);
        assert_eq!(routines::bignum_ctz(&x), trailing);
        assert_eq!(routines::bignum_ctd(&x), trailing / 64);
        assert_eq!(routines::bignum_digitsize(&x), a.bits().div_ceil(64));
        assert_eq!(routines::bignum_even(&x), u64::from(!a.bit(0)));
        assert_eq!(routines::bignum_odd(&x), u64::from(a.bit(0)));
        assert_eq!(routines::bignum_iszero(&x), u64::from(is_zero));
        assert_eq!(routines::bignum_nonzero(&x), u64::from(!is_zero));
    }
}

#[test]
fn measures_count_bits_and_digits_of_a_number() {
    check_measures::<1>();
    check_measures::<4>();
    check_measures::<7>();
    check_measures::<0>();
}

#[test]
fn bitfield_and_digit_read_any_position_including_those_past_the_end() {
    for x in arrays::<3>(40) {
        let a = number(&x);
        for n in (0..260).step_by(7).chain([u64::MAX]) {
            assert_eq!(
                routines::bignum_digit(&x, n),
                x.get(usize::try_from(n).unwrap_or(usize::MAX))
                    .copied()
                    .unwrap_or(0)
            );
            for l in [0, 1, 13, 63, 64, 65, u64::MAX] {
                let field = (&a >> n.min(1 << 20)) % (BigUint::from(1u8) << l.min(64));
                assert_eq!(BigUint::from(routines::bignum_bitfield(&x, n, l)), field);
            }
        }
    }
}

fn check_word_division<const K: usize, const N: usize>() {
    let divisors = words(50).into_iter().filter(|m| *m != 0).step_by(40);
    for (x, m) in arrays::<N>(51).into_iter().cycle().zip(divisors) {
        let a = number(&x);
        let mut z = [u64::MAX; K];
        let remainder = routines::bignum_cdiv(&mut z, &x, m);
        assert_eq!(number(&z), &a / m % radix(K));
        assert_eq!(BigUint::from(remainder), &a % m);
        assert_eq!(BigUint::from(routines::bignum_cmod(&x, m)), &a % m);
        let mut multiple = [0; N];
        let _ = routines::bignum_cmul(&mut multiple, m, &z);
        routines::bignum_cdiv_exact(&mut z, &multiple, m);
        if number(&multiple) % m == BigUint::ZERO {
            assert_eq!(number(&z), number(&multiple) / m % radix(K));
        }
    }
}

#[test]
fn word_division_returns_quotient_and_remainder() {
    check_word_division::<4, 4>();
    check_word_division::<2, 5>();
    check_word_division::<6, 3>();
}

fn check_word_multiplication<const K: usize, const N: usize>() {
    let factors = words(60).into_iter().step_by(37);
    for ((d, x), c) in pairs::<K, N>(61).into_iter().cycle().zip(factors) {
        let (before, a) = (number(&d), number(&x));
        let product = &a * c;
        let mut z = [u64::MAX; K];
        let high = routines::bignum_cmul(&mut z, c, &x);
        assert_eq!(number(&z), &product % radix(K));
        if K == N {
            assert_eq!(BigUint::from(high), &product / radix(K));
        }
        let mut z = d;
        let high = routines::bignum_cmadd(&mut z, c, &x);
        assert_eq!(number(&z), (&before + &product) % radix(K));
        if N <= K {
            assert_eq!(BigUint::from(high), (&before + &product) / radix(K));
        }
        let mut z = d;
        let borrow = routines::bignum_cmnegadd(&mut z, c, &x);
        let wrapped = (&before + radix(K) * radix(N + 1) - &product) % radix(K);
        assert_eq!(number(&z), wrapped);
        if N <= K {
            assert_eq!(number(&z) + &product, before + radix(K) * borrow);
        }
    }
}

#[test]
fn word_multiplication_adds_or_subtracts_the_product_and_returns_the_high_word() {
    check_word_multiplication::<4, 4>();
    check_word_multiplication::<5, 2>();
    check_word_multiplication::<2, 5>();
}

fn check_products<const K: usize, const M: usize, const N: usize>() {
    for ((x, y), c) in pairs::<M, N>(70)
        .into_iter()
        .zip(arrays::<K>(71).into_iter().cycle())
    {
        let (a, b) = (number(&x), number(&y));
        let mut z = [u64::MAX; K];
        routines::bignum_mul(&mut z, &x, &y);
        assert_eq!(number(&z), &a * &b % radix(K));
        routines::bignum_sqr(&mut z, &x);
        assert_eq!(number(&z), &a * &a % radix(K));
        let mut z = c;
        let carry = routines::bignum_madd(&mut z, &x, &y);
        let sum = &a * &b + number(&c);
        assert_eq!(number(&z), &sum % radix(K));
        if M + N <= K {
            assert_eq!(radix(K) * carry + number(&z), sum);
        }
    }
}

#[test]
fn products_truncate_to_the_result_length() {
    check_products::<8, 4, 4>();
    check_products::<4, 4, 4>();
    check_products::<9, 3, 5>();
    check_products::<2, 3, 1>();
}

fn check_decimal_steps<const K: usize>() {
    for (x, d) in arrays::<K>(80).into_iter().zip(words(81)) {
        let n = number(&x);
        let mut z = x;
        let remainder = routines::bignum_divmod10(&mut z);
        assert_eq!(number(&z), &n / 10u8);
        assert_eq!(BigUint::from(remainder), &n % 10u8);
        let mut z = x;
        let high = routines::bignum_muladd10(&mut z, d);
        let sum = &n * 10u8 + d;
        assert_eq!(number(&z), &sum % radix(K));
        assert_eq!(BigUint::from(high), sum / radix(K));
    }
}

#[test]
fn decimal_steps_divide_by_ten_and_multiply_by_ten_with_a_digit() {
    check_decimal_steps::<1>();
    check_decimal_steps::<5>();
}

fn check_modular_arithmetic<const K: usize>() {
    let moduli = odd::<K>(90)
        .into_iter()
        .chain(arrays::<K>(91))
        .filter(|m| number(m) != BigUint::ZERO);
    for (m, (x, y)) in moduli.zip(pairs::<K, K>(92)) {
        let n = number(&m);
        let (x, y) = (reduced(&x, &m), reduced(&y, &m));
        let (a, b) = (number(&x), number(&y));
        let mut z = [u64::MAX; K];
        routines::bignum_modadd(&mut z, &x, &y, &m);
        assert_eq!(number(&z), (&a + &b) % &n);
        routines::bignum_modsub(&mut z, &x, &y, &m);
        assert_eq!(number(&z), (&a + &n - &b) % &n);
        routines::bignum_moddouble(&mut z, &x, &m);
        assert_eq!(number(&z), &a * 2u8 % &n);
        for (flag, value) in [(0, &x), (1, &x), (u64::MAX, &x), (1, &m)] {
            let a = number(value);
            routines::bignum_modoptneg(&mut z, flag, value, &m);
            let is_kept = flag == 0 || a == BigUint::ZERO;
            assert_eq!(number(&z), if is_kept { a } else { &n - a });
        }
    }
}

#[test]
fn modular_arithmetic_works_on_reduced_values_for_any_nonzero_modulus() {
    check_modular_arithmetic::<1>();
    check_modular_arithmetic::<4>();
    check_modular_arithmetic::<6>();
}

fn check_montgomery<const K: usize>() {
    for (m, (x, y)) in odd::<K>(100).into_iter().zip(pairs::<K, K>(101)) {
        let n = number(&m);
        let (a, b) = (number(&x), number(&y));
        let unit = inverse(&radix(K), &n);
        let mut z = [u64::MAX; K];
        routines::bignum_amontmul(&mut z, &x, &y, &m);
        assert_eq!(number(&z) % &n, &unit * &a * &b % &n);
        routines::bignum_amontsqr(&mut z, &x, &m);
        assert_eq!(number(&z) % &n, &unit * &a * &a % &n);
        routines::bignum_demont(&mut z, &x, &m);
        assert_eq!(number(&z), &unit * &a % &n);
        let (x, y) = (reduced(&x, &m), reduced(&y, &m));
        let (a, b) = (number(&x), number(&y));
        routines::bignum_montmul(&mut z, &x, &y, &m);
        assert_eq!(number(&z), &unit * &a * &b % &n);
        routines::bignum_montsqr(&mut z, &x, &m);
        assert_eq!(number(&z), &unit * &a * &a % &n);
        let mut t = [u64::MAX; K];
        routines::bignum_amontifier(&mut z, &m, &mut t);
        assert_eq!(number(&z) % &n, radix(2 * K) % &n);
        routines::bignum_montifier(&mut z, &m, &mut t);
        assert_eq!(number(&z), radix(2 * K) % &n);
        routines::bignum_modifier(&mut z, &m, &mut t);
        assert_eq!(number(&z), radix(K) % &n);
        routines::bignum_negmodinv(&mut z, &m);
        assert_eq!((&n * number(&z) + 1u8) % radix(K), BigUint::ZERO);
    }
}

#[test]
fn montgomery_routines_agree_with_arithmetic_modulo_an_odd_number() {
    check_montgomery::<1>();
    check_montgomery::<4>();
    check_montgomery::<7>();
}

fn check_exponentiation_and_inversion<const K: usize, const T: usize>() {
    for (m, (x, y)) in odd::<K>(110).into_iter().zip(pairs::<K, K>(111)) {
        let n = number(&m);
        let (a, e) = (number(&x), number(&y));
        let mut z = [u64::MAX; K];
        let mut t = [u64::MAX; T];
        routines::bignum_modexp(&mut z, &x, &y, &m, &mut t);
        assert_eq!(number(&z), a.modpow(&e, &n));
        routines::bignum_modinv(&mut z, &x, &m, &mut t);
        if let Some(expected) = a.modinv(&n).filter(|_| n != BigUint::from(1u8)) {
            assert_eq!(number(&z), expected);
        }
    }
}

#[test]
fn modexp_and_modinv_agree_with_arithmetic_modulo_an_odd_number() {
    check_exponentiation_and_inversion::<1, 3>();
    check_exponentiation_and_inversion::<4, 12>();
}

fn check_selection<const K: usize, const XS: usize>() {
    for (x, y) in pairs::<K, K>(120) {
        for flag in [0, 1, 1 << 63] {
            let mut z = [u64::MAX; K];
            routines::bignum_mux(flag, &mut z, &x, &y);
            assert_eq!(z, if flag == 0 { y } else { x });
        }
    }
    for table in arrays::<XS>(121) {
        for i in 0..16 {
            let mut z = [u64::MAX; K];
            routines::bignum_mux16(&mut z, &table, i);
            let row = usize::try_from(i).unwrap() * K;
            assert_eq!(z.as_slice(), &table[row..row + K]);
        }
    }
}

#[test]
fn mux_selects_by_flag_and_mux16_selects_a_row() {
    check_selection::<1, 16>();
    check_selection::<3, 48>();
}

fn check_optional_arithmetic<const K: usize>() {
    for (x, y) in pairs::<K, K>(130) {
        let (a, b) = (number(&x), number(&y));
        for flag in [0, 1, u64::MAX, 1 << 63] {
            let is_set = flag != 0;
            let term = if is_set { b.clone() } else { BigUint::ZERO };
            let mut z = [u64::MAX; K];
            let carry = routines::bignum_optadd(&mut z, &x, flag, &y);
            assert_eq!(radix(K) * carry + number(&z), &a + &term);
            let borrow = routines::bignum_optsub(&mut z, &x, flag, &y);
            assert_eq!(number(&z) + &term, radix(K) * borrow + &a);
            assert_eq!(borrow, u64::from(is_set && a < b));
            let negated = routines::bignum_optneg(&mut z, flag, &x);
            let is_negated = is_set && a != BigUint::ZERO;
            assert_eq!(
                number(&z),
                if is_negated { radix(K) - &a } else { a.clone() }
            );
            assert_eq!(negated, u64::from(is_negated));
            let carry = routines::bignum_optsubadd(&mut z, &x, flag, &y);
            if flag >> 63 == 1 {
                assert_eq!(number(&z) + &b, radix(K) * carry + &a);
            } else {
                assert_eq!(radix(K) * carry + number(&z), &a + &term);
            }
        }
    }
}

#[test]
fn optional_arithmetic_acts_only_for_a_nonzero_flag() {
    check_optional_arithmetic::<1>();
    check_optional_arithmetic::<4>();
}

fn check_shifts<const K: usize, const N: usize>() {
    for (x, c) in arrays::<N>(140)
        .into_iter()
        .zip((0..200).step_by(9).chain([u64::MAX]))
    {
        let a = number(&x);
        let shift = c % 64;
        let mut z = [u64::MAX; K];
        let high = routines::bignum_shl_small(&mut z, &x, c);
        assert_eq!(number(&z), (&a << shift) % radix(K));
        if K == N {
            assert_eq!(BigUint::from(high), (&a << shift) / radix(K));
        }
        let low = routines::bignum_shr_small(&mut z, &x, c);
        assert_eq!(number(&z), (&a >> shift) % radix(K));
        assert_eq!(BigUint::from(low), &a % (BigUint::from(1u8) << shift));
    }
}

#[test]
fn small_shifts_use_the_count_modulo_64() {
    check_shifts::<4, 4>();
    check_shifts::<2, 5>();
    check_shifts::<5, 2>();
}

fn check_constants<const K: usize>() {
    let bits = u64::try_from(64 * K).unwrap();
    for n in words(150) {
        let mut z = [u64::MAX; K];
        routines::bignum_of_word(&mut z, n);
        assert_eq!(number(&z), BigUint::from(n) % radix(K));
        routines::bignum_pow2(&mut z, n);
        let power = if n < bits {
            BigUint::from(1u8) << n
        } else {
            BigUint::ZERO
        };
        assert_eq!(number(&z), power);
    }
    for x in arrays::<K>(151) {
        let n = number(&x);
        let mut z = x;
        let shift = routines::bignum_normalize(&mut z);
        assert_eq!(shift, bits - n.bits());
        assert_eq!(number(&z), n << shift);
    }
}

#[test]
fn constants_and_normalize_fill_the_whole_result() {
    check_constants::<1>();
    check_constants::<3>();
    check_constants::<0>();
}
