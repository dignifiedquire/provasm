//! Equivalence tests between the word and variable-length routines and `num_bigint::BigUint`.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use num_bigint::BigUint;
use proptest::{array::uniform16, collection::vec, prelude::*, sample::select};
#[cfg(target_arch = "aarch64")]
use provasm_bigint::aarch64 as routines;
#[cfg(target_arch = "x86_64")]
use provasm_bigint::x86_64 as routines;
use provasm_test_support::{number, pack, words};

type Outcome = Result<(), TestCaseError>;
type Pair<const M: usize, const N: usize> = ([u64; M], [u64; N]);
type Operands<const K: usize> = ([u64; K], Pair<K, K>, Pair<K, K>);

fn radix(words: usize) -> BigUint {
    BigUint::from(1u8) << (64 * words)
}

fn bits(words: usize) -> u64 {
    u64::try_from(64 * words).unwrap()
}

fn inverse(value: &BigUint, modulus: &BigUint) -> BigUint {
    value.modinv(modulus).unwrap_or_default()
}

fn word() -> impl Strategy<Value = u64> {
    let extremes = vec![0, 1, 2, u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) + 1];
    prop_oneof![
        4 => any::<u64>(),
        2 => (any::<u64>(), 0..64u32).prop_map(|(word, shift)| word >> shift),
        2 => (0..64u32).prop_map(|bit| 1 << bit),
        2 => select(extremes),
    ]
}

fn flag() -> impl Strategy<Value = u64> {
    prop_oneof![
        2 => Just(0),
        1 => Just(1),
        1 => Just(1 << 63),
        1 => Just(u64::MAX),
        2 => any::<u64>(),
    ]
}

fn count() -> impl Strategy<Value = u64> {
    prop_oneof![6 => 0..260u64, 1 => Just(u64::MAX), 2 => word()]
}

fn array<const N: usize>() -> BoxedStrategy<[u64; N]> {
    let low = |word| core::array::from_fn(|i| if i == 0 { word } else { 0 });
    let top = core::array::from_fn(|i| u64::from(i + 1 == N) << 63);
    prop_oneof![
        8 => words(),
        2 => vec(word(), N).prop_map(|words| core::array::from_fn(|i| words.get(i).copied().unwrap_or(0))),
        1 => Just([0; N]),
        1 => Just([u64::MAX; N]),
        1 => Just(top),
        1 => word().prop_map(low),
    ]
    .boxed()
}

fn pair<const M: usize, const N: usize>() -> BoxedStrategy<Pair<M, N>> {
    let resize = |x: [u64; M]| (x, core::array::from_fn(|i| x.get(i).copied().unwrap_or(0)));
    prop_oneof![
        4 => (array(), array()),
        1 => array().prop_map(resize),
    ]
    .boxed()
}

fn odd<const K: usize>() -> impl Strategy<Value = [u64; K]> {
    array().prop_map(|mut modulus: [u64; K]| {
        if let Some(low) = modulus.first_mut() {
            *low |= 1;
        }
        modulus
    })
}

fn nonzero<const K: usize>() -> impl Strategy<Value = [u64; K]> {
    prop_oneof![
        odd(),
        array().prop_filter("zero", |modulus| modulus != &[0; K])
    ]
}

fn residue<const K: usize>(modulus: &[u64; K]) -> impl Strategy<Value = [u64; K]> + use<K> {
    let n = number(modulus);
    let top = pack(&[&(&n - 1u8)]);
    prop_oneof![
        8 => array().prop_map(move |x: [u64; K]| pack(&[&(number(&x) % &n)])),
        1 => Just(top),
    ]
}

fn operands<const K: usize>(
    modulus: impl Strategy<Value = [u64; K]> + 'static,
) -> BoxedStrategy<Operands<K>> {
    modulus
        .prop_flat_map(|m| (Just(m), pair(), (residue(&m), residue(&m))))
        .boxed()
}

fn check_add_and_sub<const P: usize, const M: usize, const N: usize>(
    (x, y): &Pair<M, N>,
) -> Outcome {
    let (a, b) = (number(x), number(y));
    let low = |value: &BigUint| value % radix(P);
    let mut z = [u64::MAX; P];
    let carry = routines::bignum_add(&mut z, x, y);
    prop_assert_eq!(number(&z), low(&(&a + &b)));
    prop_assert_eq!(radix(P) * carry + number(&z), low(&a) + low(&b));
    let borrow = routines::bignum_sub(&mut z, x, y);
    prop_assert_eq!(number(&z), low(&(low(&a) + radix(P) - low(&b))));
    prop_assert_eq!(radix(P) * borrow + low(&a), number(&z) + low(&b));
    Ok(())
}

fn check_comparisons<const M: usize, const N: usize>((x, y): &Pair<M, N>) -> Outcome {
    let (a, b) = (number(x), number(y));
    prop_assert_eq!(routines::bignum_eq(x, y), u64::from(a == b));
    prop_assert_eq!(routines::bignum_ge(x, y), u64::from(a >= b));
    prop_assert_eq!(routines::bignum_gt(x, y), u64::from(a > b));
    prop_assert_eq!(routines::bignum_le(x, y), u64::from(a <= b));
    prop_assert_eq!(routines::bignum_lt(x, y), u64::from(a < b));
    Ok(())
}

fn check_sizes<const K: usize>(x: &[u64; K]) -> Outcome {
    let bits = bits(K);
    let a = number(x);
    let trailing = a.trailing_zeros().unwrap_or(bits);
    prop_assert_eq!(routines::bignum_bitsize(x), a.bits());
    prop_assert_eq!(routines::bignum_clz(x), bits - a.bits());
    prop_assert_eq!(routines::bignum_cld(x), (bits - a.bits()) / 64);
    prop_assert_eq!(routines::bignum_ctz(x), trailing);
    prop_assert_eq!(routines::bignum_ctd(x), trailing / 64);
    prop_assert_eq!(routines::bignum_digitsize(x), a.bits().div_ceil(64));
    Ok(())
}

fn check_parity_and_zero<const K: usize>(x: &[u64; K]) -> Outcome {
    let a = number(x);
    let is_zero = a == BigUint::ZERO;
    prop_assert_eq!(routines::bignum_even(x), u64::from(!a.bit(0)));
    prop_assert_eq!(routines::bignum_odd(x), u64::from(a.bit(0)));
    prop_assert_eq!(routines::bignum_iszero(x), u64::from(is_zero));
    prop_assert_eq!(routines::bignum_nonzero(x), u64::from(!is_zero));
    Ok(())
}

fn check_cdiv_and_cmod<const K: usize, const N: usize>(x: &[u64; N], m: u64) -> Outcome {
    let a = number(x);
    let mut z = [u64::MAX; K];
    let remainder = routines::bignum_cdiv(&mut z, x, m);
    prop_assert_eq!(number(&z), &a / m % radix(K));
    prop_assert_eq!(BigUint::from(remainder), &a % m);
    prop_assert_eq!(BigUint::from(routines::bignum_cmod(x, m)), &a % m);
    let mut multiple = [0; N];
    let _ = routines::bignum_cmul(&mut multiple, m, &z);
    routines::bignum_cdiv_exact(&mut z, &multiple, m);
    if number(&multiple) % m == BigUint::ZERO {
        prop_assert_eq!(number(&z), number(&multiple) / m % radix(K));
    }
    Ok(())
}

fn check_cmul<const K: usize, const N: usize>((d, x): &Pair<K, N>, c: u64) -> Outcome {
    let (before, a) = (number(d), number(x));
    let product = &a * c;
    let mut z = [u64::MAX; K];
    let high = routines::bignum_cmul(&mut z, c, x);
    prop_assert_eq!(number(&z), &product % radix(K));
    if K == N {
        prop_assert_eq!(BigUint::from(high), &product / radix(K));
    }
    let mut z = *d;
    let high = routines::bignum_cmadd(&mut z, c, x);
    prop_assert_eq!(number(&z), (&before + &product) % radix(K));
    if N <= K {
        prop_assert_eq!(BigUint::from(high), (&before + &product) / radix(K));
    }
    let mut z = *d;
    let borrow = routines::bignum_cmnegadd(&mut z, c, x);
    let wrapped = (&before + radix(K) * radix(N + 1) - &product) % radix(K);
    prop_assert_eq!(number(&z), wrapped);
    if N <= K {
        prop_assert_eq!(number(&z) + &product, before + radix(K) * borrow);
    }
    Ok(())
}

fn check_mul<const K: usize, const M: usize, const N: usize>(
    (x, y): &Pair<M, N>,
    c: &[u64; K],
) -> Outcome {
    let (a, b) = (number(x), number(y));
    let mut z = [u64::MAX; K];
    routines::bignum_mul(&mut z, x, y);
    prop_assert_eq!(number(&z), &a * &b % radix(K));
    routines::bignum_sqr(&mut z, x);
    prop_assert_eq!(number(&z), &a * &a % radix(K));
    let mut z = *c;
    let carry = routines::bignum_madd(&mut z, x, y);
    let sum = &a * &b + number(c);
    prop_assert_eq!(number(&z), &sum % radix(K));
    if M + N <= K {
        prop_assert_eq!(radix(K) * carry + number(&z), sum);
    }
    Ok(())
}

fn check_divmod10_and_muladd10<const K: usize>(x: &[u64; K], d: u64) -> Outcome {
    let n = number(x);
    let mut z = *x;
    let remainder = routines::bignum_divmod10(&mut z);
    prop_assert_eq!(number(&z), &n / 10u8);
    prop_assert_eq!(BigUint::from(remainder), &n % 10u8);
    let mut z = *x;
    let high = routines::bignum_muladd10(&mut z, d);
    let sum = &n * 10u8 + d;
    prop_assert_eq!(number(&z), &sum % radix(K));
    prop_assert_eq!(BigUint::from(high), sum / radix(K));
    Ok(())
}

fn check_modadd_and_modsub<const K: usize>((m, _, (x, y)): &Operands<K>) -> Outcome {
    let n = number(m);
    let (a, b) = (number(x), number(y));
    let mut z = [u64::MAX; K];
    let k = u64::try_from(K).map_err(|error| TestCaseError::fail(error.to_string()))?;
    // SAFETY: the four arrays hold `k` words each, and the operands are below the modulus.
    unsafe { routines::raw::bignum_modadd(k, z.as_mut_ptr(), x.as_ptr(), y.as_ptr(), m.as_ptr()) };
    prop_assert_eq!(number(&z), (&a + &b) % &n);
    // SAFETY: the four arrays hold `k` words each, and the operands are below the modulus.
    unsafe { routines::raw::bignum_modsub(k, z.as_mut_ptr(), x.as_ptr(), y.as_ptr(), m.as_ptr()) };
    prop_assert_eq!(number(&z), (&a + &n - &b) % &n);
    routines::bignum_moddouble(&mut z, x, m);
    prop_assert_eq!(number(&z), &a * 2u8 % &n);
    Ok(())
}

fn check_modoptneg<const K: usize>((m, _, (x, _)): &Operands<K>, flag: u64) -> Outcome {
    let n = number(m);
    for (flag, value) in [(flag, x), (1, m)] {
        let a = number(value);
        let mut z = [u64::MAX; K];
        routines::bignum_modoptneg(&mut z, flag, value, m);
        let is_kept = flag == 0 || a == BigUint::ZERO;
        prop_assert_eq!(number(&z), if is_kept { a } else { &n - a });
    }
    Ok(())
}

fn check_montmul<const K: usize>((m, (x, y), (reduced_x, reduced_y)): &Operands<K>) -> Outcome {
    let n = number(m);
    let unit = inverse(&radix(K), &n);
    let mut z = [u64::MAX; K];
    routines::bignum_amontmul(&mut z, x, y, m);
    prop_assert_eq!(number(&z) % &n, &unit * number(x) * number(y) % &n);
    routines::bignum_montmul(&mut z, reduced_x, reduced_y, m);
    let expected = &unit * number(reduced_x) * number(reduced_y) % &n;
    prop_assert_eq!(number(&z), expected);
    Ok(())
}

fn check_montsqr<const K: usize>((m, (x, _), (reduced, _)): &Operands<K>) -> Outcome {
    let n = number(m);
    let unit = inverse(&radix(K), &n);
    let mut z = [u64::MAX; K];
    routines::bignum_amontsqr(&mut z, x, m);
    prop_assert_eq!(number(&z) % &n, &unit * number(x) * number(x) % &n);
    routines::bignum_montsqr(&mut z, reduced, m);
    let expected = &unit * number(reduced) * number(reduced) % &n;
    prop_assert_eq!(number(&z), expected);
    Ok(())
}

fn check_demont<const K: usize>((m, (x, _), _): &Operands<K>) -> Outcome {
    let n = number(m);
    let mut z = [u64::MAX; K];
    routines::bignum_demont(&mut z, x, m);
    prop_assert_eq!(number(&z), inverse(&radix(K), &n) * number(x) % &n);
    Ok(())
}

fn check_montifier<const K: usize>(m: &[u64; K]) -> Outcome {
    let n = number(m);
    let mut z = [u64::MAX; K];
    let mut t = [u64::MAX; K];
    routines::bignum_amontifier(&mut z, m, &mut t);
    prop_assert_eq!(number(&z) % &n, radix(2 * K) % &n);
    routines::bignum_montifier(&mut z, m, &mut t);
    prop_assert_eq!(number(&z), radix(2 * K) % &n);
    routines::bignum_modifier(&mut z, m, &mut t);
    prop_assert_eq!(number(&z), radix(K) % &n);
    Ok(())
}

fn length(words: usize) -> Result<u64, TestCaseError> {
    u64::try_from(words).map_err(|error| TestCaseError::fail(error.to_string()))
}

fn gcd(x: &BigUint, y: &BigUint) -> BigUint {
    let (mut a, mut b) = (x.clone(), y.clone());
    while b != BigUint::ZERO {
        (a, b) = (b.clone(), a % b);
    }
    a
}

fn check_copy<const K: usize, const N: usize>(x: &[u64; N]) -> Outcome {
    let mut z = [u64::MAX; K];
    // SAFETY: `z` holds `K` words and `x` holds `N` words.
    unsafe { routines::raw::bignum_copy(length(K)?, z.as_mut_ptr(), length(N)?, x.as_ptr()) };
    prop_assert_eq!(number(&z), number(x) % radix(K));
    Ok(())
}

fn check_coprime<const M: usize, const N: usize>((x, y): &Pair<M, N>) -> Outcome {
    let mut t = vec![u64::MAX; 2 * M.max(N)];
    let (m, n) = (length(M)?, length(N)?);
    // SAFETY: `x` holds `m` words, `y` holds `n` words and `t` holds twice the larger count.
    let coprime =
        unsafe { routines::raw::bignum_coprime(m, x.as_ptr(), n, y.as_ptr(), t.as_mut_ptr()) };
    let expected = gcd(&number(x), &number(y)) == BigUint::from(1u8);
    prop_assert_eq!(coprime, u64::from(expected));
    Ok(())
}

fn check_montredc<const K: usize>((m, (x, y), (a, b)): &Operands<K>) -> Outcome {
    let n = number(m);
    let k = length(K)?;
    let product = number(a) * number(b);
    let mut wide = product.to_u64_digits();
    wide.resize(2 * K, 0);
    let mut z = [u64::MAX; K];
    // SAFETY: `z` and `m` hold `k` words, `wide` holds `2 * k` words and the modulus is odd.
    unsafe {
        routines::raw::bignum_montredc(k, z.as_mut_ptr(), 2 * k, wide.as_ptr(), m.as_ptr(), k);
    };
    prop_assert_eq!(number(&z), inverse(&radix(K), &n) * product % &n);

    let wide = [x.as_slice(), y.as_slice()].concat();
    for digits in [0, K, K + 1] {
        let p = length(digits)?;
        let kept = number(&wide) % radix(digits + K);
        let mut z = [u64::MAX; K];
        // SAFETY: `z` and `m` hold `k` words, `wide` holds `2 * k` words and the modulus is odd.
        unsafe {
            routines::raw::bignum_amontredc(k, z.as_mut_ptr(), 2 * k, wide.as_ptr(), m.as_ptr(), p);
        };
        prop_assert_eq!(number(&z) % &n, inverse(&radix(digits), &n) * kept % &n);
    }
    Ok(())
}

fn check_emontredc<const K: usize>((m, (x, y), _): &Operands<K>) -> Outcome {
    let mut z = [x.as_slice(), y.as_slice()].concat();
    let initial = number(&z);
    let w = routines::word_negmodinv(m.first().copied().unwrap_or(1));
    // SAFETY: `z` holds `2 * K` words, `m` holds `K` words and `m * w + 1` is a multiple of 2^64.
    let carry =
        unsafe { routines::raw::bignum_emontredc(length(K)?, z.as_mut_ptr(), m.as_ptr(), w) };
    let (quotient, high) = z.split_at(K);
    let reduced = radix(K) * carry + number(high);
    prop_assert_eq!(initial + number(quotient) * number(m), radix(K) * reduced);
    Ok(())
}

fn divstep59(d: i64, f: u64, g: u64) -> (i64, [i64; 4]) {
    let (mut d, mut f, mut g) = (
        i128::from(d),
        i128::from(f.cast_signed()),
        i128::from(g.cast_signed()),
    );
    let mut matrix = [1i128, 0, 0, 1];
    for _ in 0..59 {
        let [m11, m12, m21, m22] = matrix;
        let parity = g.rem_euclid(2);
        if d >= 0 && parity == 1 {
            (d, f, g) = (2 - d, g, (g - f).div_euclid(2));
            matrix = [2 * m21, 2 * m22, m21 - m11, m22 - m12];
        } else {
            (d, g) = (2 + d, (g + parity * f).div_euclid(2));
            matrix = [2 * m11, 2 * m12, parity * m11 + m21, parity * m12 + m22];
        }
    }
    (
        i64::try_from(d).unwrap(),
        matrix.map(|entry| i64::try_from(entry).unwrap()),
    )
}

fn check_negmodinv<const K: usize>(m: &[u64; K]) -> Outcome {
    let mut z = [u64::MAX; K];
    routines::bignum_negmodinv(&mut z, m);
    let sum = (number(m) * number(&z) + 1u8) % radix(K);
    prop_assert_eq!(sum, BigUint::ZERO);
    Ok(())
}

fn check_modexp_and_modinv<const K: usize>((m, (x, y), _): &Operands<K>) -> Outcome {
    let n = number(m);
    let (a, e) = (number(x), number(y));
    let mut z = [u64::MAX; K];
    let mut t = [[u64::MAX; K]; 3];
    routines::bignum_modexp(&mut z, x, y, m, &mut t);
    prop_assert_eq!(number(&z), a.modpow(&e, &n));
    routines::bignum_modinv(&mut z, x, m, &mut t);
    if let Some(expected) = a.modinv(&n).filter(|_| n != BigUint::from(1u8)) {
        prop_assert_eq!(number(&z), expected);
    }
    Ok(())
}

fn check_mux<const K: usize>((x, y): &Pair<K, K>, flag: u64) -> Outcome {
    let mut z = [u64::MAX; K];
    routines::bignum_mux(flag, &mut z, x, y);
    prop_assert_eq!(&z, if flag == 0 { y } else { x });
    Ok(())
}

fn check_mux16<const K: usize>(table: &[[u64; K]; 16]) -> Outcome {
    for (i, row) in (0..).zip(table) {
        let mut z = [u64::MAX; K];
        routines::bignum_mux16(&mut z, table, i);
        prop_assert_eq!(&z, row);
    }
    Ok(())
}

fn check_copy_row<const K: usize>(table: &[[u64; K]; 16]) -> Outcome {
    let width = u64::try_from(K).map_err(|error| TestCaseError::fail(error.to_string()))?;
    let rows = table.as_flattened().as_ptr();
    for (i, row) in (0..).zip(table) {
        let mut z = [u64::MAX; K];
        // SAFETY: the table holds 16 rows of `width` words, `z` holds `width` words and `i < 16`.
        unsafe { routines::raw::bignum_copy_row_from_table(z.as_mut_ptr(), rows, 16, width, i) };
        prop_assert_eq!(&z, row);
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn check_copy_row_of_fixed_width(
    t8: &[[u64; 8]; 16],
    t16: &[[u64; 16]; 16],
    t32: &[[u64; 32]; 16],
) -> Outcome {
    for (i, ((r8, r16), r32)) in (0..).zip(t8.iter().zip(t16).zip(t32)) {
        let (mut z8, mut z16, mut z32) = ([u64::MAX; 8], [u64::MAX; 16], [u64::MAX; 32]);
        // SAFETY: each table holds 16 rows of the width of its output, and `i < 16`.
        unsafe {
            routines::raw::bignum_copy_row_from_table_8n(
                z8.as_mut_ptr(),
                t8.as_flattened().as_ptr(),
                16,
                8,
                i,
            );
            routines::raw::bignum_copy_row_from_table_16(
                z16.as_mut_ptr(),
                t16.as_flattened().as_ptr(),
                16,
                i,
            );
            routines::raw::bignum_copy_row_from_table_32(
                z32.as_mut_ptr(),
                t32.as_flattened().as_ptr(),
                16,
                i,
            );
        }
        prop_assert_eq!(&z8, r8);
        prop_assert_eq!(&z16, r16);
        prop_assert_eq!(&z32, r32);
    }
    Ok(())
}

fn check_optadd_and_optsub<const K: usize>((x, y): &Pair<K, K>, flag: u64) -> Outcome {
    let (a, b) = (number(x), number(y));
    let is_set = flag != 0;
    let term = if is_set { b.clone() } else { BigUint::ZERO };
    let mut z = [u64::MAX; K];
    let carry = routines::bignum_optadd(&mut z, x, flag, y);
    prop_assert_eq!(radix(K) * carry + number(&z), &a + &term);
    let borrow = routines::bignum_optsub(&mut z, x, flag, y);
    prop_assert_eq!(number(&z) + &term, radix(K) * borrow + &a);
    prop_assert_eq!(borrow, u64::from(is_set && a < b));
    let carry = routines::bignum_optsubadd(&mut z, x, flag, y);
    if flag >> 63 == 1 {
        prop_assert_eq!(number(&z) + &b, radix(K) * carry + &a);
    } else {
        prop_assert_eq!(radix(K) * carry + number(&z), &a + &term);
    }
    Ok(())
}

fn check_optneg<const K: usize>(x: &[u64; K], flag: u64) -> Outcome {
    let a = number(x);
    let is_negated = flag != 0 && a != BigUint::ZERO;
    let mut z = [u64::MAX; K];
    let negated = routines::bignum_optneg(&mut z, flag, x);
    prop_assert_eq!(number(&z), if is_negated { radix(K) - &a } else { a });
    prop_assert_eq!(negated, u64::from(is_negated));
    Ok(())
}

fn check_shl_and_shr<const K: usize, const N: usize>(x: &[u64; N], c: u64) -> Outcome {
    let a = number(x);
    let shift = c % 64;
    let mut z = [u64::MAX; K];
    let high = routines::bignum_shl_small(&mut z, x, c);
    prop_assert_eq!(number(&z), (&a << shift) % radix(K));
    if K == N {
        prop_assert_eq!(BigUint::from(high), (&a << shift) / radix(K));
    }
    let low = routines::bignum_shr_small(&mut z, x, c);
    prop_assert_eq!(number(&z), (&a >> shift) % radix(K));
    prop_assert_eq!(BigUint::from(low), &a % (BigUint::from(1u8) << shift));
    Ok(())
}

fn check_of_word_and_pow2<const K: usize>(n: u64) -> Outcome {
    let bits = bits(K);
    let mut z = [u64::MAX; K];
    routines::bignum_of_word(&mut z, n);
    prop_assert_eq!(number(&z), BigUint::from(n) % radix(K));
    routines::bignum_pow2(&mut z, n);
    let power = if n < bits {
        BigUint::from(1u8) << n
    } else {
        BigUint::ZERO
    };
    prop_assert_eq!(number(&z), power);
    Ok(())
}

fn check_normalize<const K: usize>(x: &[u64; K]) -> Outcome {
    let bits = bits(K);
    let n = number(x);
    let mut z = *x;
    let shift = routines::bignum_normalize(&mut z);
    prop_assert_eq!(shift, bits - n.bits());
    prop_assert_eq!(number(&z), n << shift);
    Ok(())
}

proptest! {
    #[test]
    fn word_bits(a in word()) {
        prop_assert_eq!(routines::word_bytereverse(a), a.swap_bytes());
        prop_assert_eq!(routines::word_clz(a), u64::from(a.leading_zeros()));
        prop_assert_eq!(routines::word_ctz(a), u64::from(a.trailing_zeros()));
        prop_assert_eq!(routines::word_popcount(a), u64::from(a.count_ones()));
    }

    #[test]
    fn word_max_and_min(a in word(), b in word()) {
        prop_assert_eq!(routines::word_max(a, b), a.max(b));
        prop_assert_eq!(routines::word_min(a, b), a.min(b));
        prop_assert_eq!(routines::word_max(a, a), a);
        prop_assert_eq!(routines::word_min(a, a), a);
    }

    #[test]
    fn word_negmodinv(a in word().prop_map(|a| a | 1)) {
        let inverse = routines::word_negmodinv(a);
        prop_assert_eq!(a.wrapping_mul(inverse).wrapping_add(1), 0);
    }

    #[test]
    fn word_recip(a in word().prop_map(|a| a | (1 << 63))) {
        let quotient = (1u128 << 64) + u128::from(routines::word_recip(a));
        let product = quotient.checked_mul(u128::from(a));
        prop_assert!(product.is_some());
        let next = product.and_then(|product| product.checked_add(u128::from(a)));
        prop_assert!(next.is_none());
    }

    #[test]
    fn add_and_sub(p444 in pair(), p243 in pair(), p513 in pair(), p022 in pair(), p303 in pair()) {
        check_add_and_sub::<4, 4, 4>(&p444)?;
        check_add_and_sub::<2, 4, 3>(&p243)?;
        check_add_and_sub::<5, 1, 3>(&p513)?;
        check_add_and_sub::<0, 2, 2>(&p022)?;
        check_add_and_sub::<3, 0, 3>(&p303)?;
    }

    #[test]
    fn comparisons(p44 in pair(), p25 in pair(), p52 in pair(), p03 in pair()) {
        check_comparisons::<4, 4>(&p44)?;
        check_comparisons::<2, 5>(&p25)?;
        check_comparisons::<5, 2>(&p52)?;
        check_comparisons::<0, 3>(&p03)?;
    }

    #[test]
    fn sizes(x1 in array(), x4 in array(), x7 in array(), x0 in array()) {
        check_sizes::<1>(&x1)?;
        check_sizes::<4>(&x4)?;
        check_sizes::<7>(&x7)?;
        check_sizes::<0>(&x0)?;
    }

    #[test]
    fn parity_and_zero(x1 in array(), x4 in array(), x7 in array(), x0 in array()) {
        check_parity_and_zero::<1>(&x1)?;
        check_parity_and_zero::<4>(&x4)?;
        check_parity_and_zero::<7>(&x7)?;
        check_parity_and_zero::<0>(&x0)?;
    }

    #[test]
    fn digit(x in array::<3>(), n in count()) {
        let index = usize::try_from(n).unwrap_or(usize::MAX);
        let expected = x.get(index).copied().unwrap_or(0);
        prop_assert_eq!(routines::bignum_digit(&x, n), expected);
    }

    #[test]
    fn bitfield(
        x in array::<3>(),
        n in count(),
        l in prop_oneof![4 => 0..=65u64, 1 => Just(u64::MAX), 1 => word()],
    ) {
        let field = (number(&x) >> n.min(1 << 20)) % (BigUint::from(1u8) << l.min(64));
        prop_assert_eq!(BigUint::from(routines::bignum_bitfield(&x, n, l)), field);
    }

    #[test]
    fn cdiv_and_cmod(
        x4 in array(),
        x5 in array(),
        x3 in array(),
        m in word().prop_map(|m| m.max(1)),
    ) {
        check_cdiv_and_cmod::<4, 4>(&x4, m)?;
        check_cdiv_and_cmod::<2, 5>(&x5, m)?;
        check_cdiv_and_cmod::<6, 3>(&x3, m)?;
    }

    #[test]
    fn cmul(p44 in pair(), p52 in pair(), p25 in pair(), c in word()) {
        check_cmul::<4, 4>(&p44, c)?;
        check_cmul::<5, 2>(&p52, c)?;
        check_cmul::<2, 5>(&p25, c)?;
    }

    #[test]
    fn mul_and_sqr(
        (p44, c8, c4) in (pair(), array(), array()),
        (p35, c9) in (pair(), array()),
        (p31, c2) in (pair(), array()),
    ) {
        check_mul::<8, 4, 4>(&p44, &c8)?;
        check_mul::<4, 4, 4>(&p44, &c4)?;
        check_mul::<9, 3, 5>(&p35, &c9)?;
        check_mul::<2, 3, 1>(&p31, &c2)?;
    }

    #[test]
    fn divmod10_and_muladd10(x1 in array(), x5 in array(), d in word()) {
        check_divmod10_and_muladd10::<1>(&x1, d)?;
        check_divmod10_and_muladd10::<5>(&x5, d)?;
    }

    #[test]
    fn modadd_and_modsub(
        o1 in operands(nonzero()),
        o4 in operands(nonzero()),
        o6 in operands(nonzero()),
    ) {
        check_modadd_and_modsub::<1>(&o1)?;
        check_modadd_and_modsub::<4>(&o4)?;
        check_modadd_and_modsub::<6>(&o6)?;
    }

    #[test]
    fn modoptneg(
        o1 in operands(nonzero()),
        o4 in operands(nonzero()),
        o6 in operands(nonzero()),
        flag in flag(),
    ) {
        check_modoptneg::<1>(&o1, flag)?;
        check_modoptneg::<4>(&o4, flag)?;
        check_modoptneg::<6>(&o6, flag)?;
    }

    #[test]
    fn montmul(o1 in operands(odd()), o4 in operands(odd()), o7 in operands(odd())) {
        check_montmul::<1>(&o1)?;
        check_montmul::<4>(&o4)?;
        check_montmul::<7>(&o7)?;
    }

    #[test]
    fn montsqr(o1 in operands(odd()), o4 in operands(odd()), o7 in operands(odd())) {
        check_montsqr::<1>(&o1)?;
        check_montsqr::<4>(&o4)?;
        check_montsqr::<7>(&o7)?;
    }

    #[test]
    fn demont(o1 in operands(odd()), o4 in operands(odd()), o7 in operands(odd())) {
        check_demont::<1>(&o1)?;
        check_demont::<4>(&o4)?;
        check_demont::<7>(&o7)?;
    }

    #[test]
    fn montifier(m1 in odd(), m4 in odd(), m7 in odd()) {
        check_montifier::<1>(&m1)?;
        check_montifier::<4>(&m4)?;
        check_montifier::<7>(&m7)?;
    }

    #[test]
    fn copy(x2 in array(), x3 in array(), x4 in array()) {
        check_copy::<4, 2>(&x2)?;
        check_copy::<3, 3>(&x3)?;
        check_copy::<2, 4>(&x4)?;
    }

    #[test]
    fn coprime(p1 in pair(), p23 in pair(), (a, b, c) in (word(), word(), word())) {
        check_coprime::<1, 1>(&p1)?;
        check_coprime::<2, 3>(&p23)?;
        let scaled = |value: u64| pack(&[&(BigUint::from(value) * c)]);
        check_coprime::<2, 2>(&(scaled(a), scaled(b)))?;
    }

    #[test]
    fn montredc(o1 in operands(odd()), o4 in operands(odd()), o7 in operands(odd())) {
        check_montredc::<1>(&o1)?;
        check_montredc::<4>(&o4)?;
        check_montredc::<7>(&o7)?;
    }

    #[test]
    fn emontredc(o1 in operands(odd()), o4 in operands(odd()), o7 in operands(odd())) {
        check_emontredc::<1>(&o1)?;
        check_emontredc::<4>(&o4)?;
        check_emontredc::<7>(&o7)?;
    }

    #[test]
    fn word_divstep59(
        d in prop_oneof![any::<i64>().prop_map(|d| d >> 2 | 1), (-64..64i64).prop_map(|d| d | 1)],
        f in word().prop_map(|f| f | 1),
        g in word(),
    ) {
        let mut matrix = [i64::MAX; 4];
        // SAFETY: the matrix holds four words.
        let delta = unsafe { routines::raw::word_divstep59(matrix.as_mut_ptr(), d, f, g) };
        prop_assert_eq!((delta, matrix), divstep59(d, f, g));
    }

    #[test]
    fn negmodinv(m1 in odd(), m4 in odd(), m7 in odd()) {
        check_negmodinv::<1>(&m1)?;
        check_negmodinv::<4>(&m4)?;
        check_negmodinv::<7>(&m7)?;
    }

    #[test]
    fn modexp_and_modinv(o1 in operands(odd()), o4 in operands(odd())) {
        check_modexp_and_modinv::<1>(&o1)?;
        check_modexp_and_modinv::<4>(&o4)?;
    }

    #[test]
    fn mux(p1 in pair(), p3 in pair(), flag in flag()) {
        check_mux::<1>(&p1, flag)?;
        check_mux::<3>(&p3, flag)?;
    }

    #[test]
    fn mux16(t1 in uniform16(array()), t3 in uniform16(array())) {
        check_mux16::<1>(&t1)?;
        check_mux16::<3>(&t3)?;
    }

    #[test]
    fn copy_row_from_table(t1 in uniform16(array()), t3 in uniform16(array()), t12 in uniform16(array())) {
        check_copy_row::<1>(&t1)?;
        check_copy_row::<3>(&t3)?;
        check_copy_row::<12>(&t12)?;
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn copy_row_from_table_of_fixed_width(
        t8 in uniform16(array()),
        t16 in uniform16(array()),
        t32 in uniform16(array()),
    ) {
        check_copy_row_of_fixed_width(&t8, &t16, &t32)?;
    }

    #[test]
    fn optadd_and_optsub(p1 in pair(), p4 in pair(), flag in flag()) {
        check_optadd_and_optsub::<1>(&p1, flag)?;
        check_optadd_and_optsub::<4>(&p4, flag)?;
    }

    #[test]
    fn optneg(x1 in array(), x4 in array(), flag in flag()) {
        check_optneg::<1>(&x1, flag)?;
        check_optneg::<4>(&x4, flag)?;
    }

    #[test]
    fn shl_and_shr(x4 in array(), x5 in array(), x2 in array(), c in count()) {
        check_shl_and_shr::<4, 4>(&x4, c)?;
        check_shl_and_shr::<2, 5>(&x5, c)?;
        check_shl_and_shr::<5, 2>(&x2, c)?;
    }

    #[test]
    fn of_word_and_pow2(n in prop_oneof![word(), count()]) {
        check_of_word_and_pow2::<1>(n)?;
        check_of_word_and_pow2::<3>(n)?;
        check_of_word_and_pow2::<0>(n)?;
    }

    #[test]
    fn normalize(x1 in array(), x3 in array(), x0 in array()) {
        check_normalize::<1>(&x1)?;
        check_normalize::<3>(&x3)?;
        check_normalize::<0>(&x0)?;
    }
}
