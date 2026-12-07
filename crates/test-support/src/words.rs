//! Numbers as arrays of 64-bit words, least significant first.

use num_bigint::BigUint;
use proptest::{collection::vec, prelude::*};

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
    // A vector keeps the value tree of a long array off the stack of the test thread.
    let mixed = vec(word, N)
        .prop_map(|words| core::array::from_fn(|i| words.get(i).copied().unwrap_or_default()));
    // A whole array of one extreme word does not come up word by word.
    prop_oneof![
        14 => mixed,
        1 => Just([0; N]),
        1 => Just([u64::MAX; N]),
    ]
}

/// Returns numbers below `modulus`, with those next to its ends more likely than by chance.
pub fn below<const N: usize>(modulus: &BigUint) -> impl Strategy<Value = [u64; N]> + use<N> {
    let less = |number: &BigUint| {
        let is_zero = *number == BigUint::ZERO;
        if is_zero { BigUint::ZERO } else { number - 1u8 }
    };
    let top = less(modulus);
    let next = less(&top);
    let modulus = modulus.clone();
    let one = BigUint::from(u8::from(modulus > BigUint::from(1u8)));
    prop_oneof![
        8 => words::<N>().prop_map(move |words| pack(&[&(number(&words) % &modulus)])),
        1 => Just(pack(&[&top])),
        1 => Just(pack(&[&next])),
        1 => Just([0; N]),
        1 => Just(pack(&[&one])),
    ]
}
