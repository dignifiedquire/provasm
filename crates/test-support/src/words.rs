//! Numbers as arrays of 64-bit words, least significant first.

use num_bigint::BigUint;
use proptest::{array::uniform, prelude::*};

/// Returns the number `words` holds.
#[must_use]
pub fn number(words: &[u64]) -> BigUint {
    let sum = |sum: BigUint, word: &u64| (sum << 64) + *word;
    words.iter().rev().fold(BigUint::ZERO, sum)
}

/// Returns `numbers` side by side, each in an equal share of the `N` words.
///
/// # Panics
///
/// If a number does not fit its share.
#[must_use]
pub fn pack<const N: usize>(numbers: &[&BigUint]) -> [u64; N] {
    let share = N.checked_div(numbers.len()).unwrap_or_default();
    let digits = numbers.iter().flat_map(|number| {
        let mut digits = number.to_u64_digits();
        assert!(
            digits.len() <= share,
            "{number} needs more than {share} words"
        );
        digits.resize(share, 0);
        digits
    });
    let digits: Vec<u64> = digits.collect();
    core::array::from_fn(|i| digits.get(i).copied().unwrap_or_default())
}

/// Returns the `count` numbers `words` holds side by side.
#[must_use]
pub fn unpack(words: &[u64], count: usize) -> Vec<BigUint> {
    let share = words.len().checked_div(count).unwrap_or_default().max(1);
    words.chunks(share).map(number).collect()
}

/// Returns arrays of `N` words, with the extreme words more likely than by chance.
pub fn words<const N: usize>() -> impl Strategy<Value = [u64; N]> {
    let word = prop_oneof![
        8 => any::<u64>(),
        1 => Just(0),
        1 => Just(1),
        1 => Just(u64::MAX),
    ];
    uniform(word)
}

/// Returns numbers below `modulus`, with those next to its ends more likely than by chance.
pub fn below<const N: usize>(modulus: &BigUint) -> impl Strategy<Value = [u64; N]> + use<N> {
    let top = modulus - 1u8;
    let modulus = modulus.clone();
    prop_oneof![
        8 => words::<N>().prop_map(move |words| pack(&[&(number(&words) % &modulus)])),
        1 => Just(pack(&[&top])),
        1 => Just(pack(&[&(&top - 1u8)])),
    ]
}
