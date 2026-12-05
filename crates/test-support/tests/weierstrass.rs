//! Equivalence tests between the reference curves and the `p256`, `p384`, `p521`, `k256` and `sm2` crates.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "reference arithmetic on public test values"
)]

use num_bigint::BigUint;
use primeorder::{
    PrimeCurveParams,
    elliptic_curve::{
        CurveArithmetic, FieldBytes,
        ff::{Field, PrimeField},
        group::{Curve as _, Group},
        hazmat::FieldArithmetic,
        point::AffineCoordinates,
    },
};
use proptest::prelude::*;
use provasm_test_support::{Curve, Point, number, words};

fn value(repr: impl AsRef<[u8]>) -> BigUint {
    BigUint::from_bytes_be(repr.as_ref())
}

fn field_size<C: FieldArithmetic>() -> BigUint {
    value((-C::FieldElement::ONE).to_repr()) + 1u8
}

fn order<C: CurveArithmetic>() -> BigUint {
    value((-C::Scalar::ONE).to_repr()) + 1u8
}

fn scalar<C: CurveArithmetic>(number: &BigUint) -> C::Scalar {
    let mut repr = FieldBytes::<C>::default();
    let digits = number.to_bytes_be();
    let start = repr.len().checked_sub(digits.len()).unwrap();
    repr[start..].copy_from_slice(&digits);
    C::Scalar::from_repr(repr).into_option().unwrap()
}

fn multiple_of_generator<C: CurveArithmetic>(number: &BigUint) -> Point {
    let point = C::ProjectivePoint::generator() * scalar::<C>(number);
    let is_identity: bool = point.is_identity().into();
    let affine = point.to_affine();
    (!is_identity).then(|| (value(affine.x()), value(affine.y())))
}

fn check_parameters<C: FieldArithmetic>(curve: &Curve) {
    assert_eq!(curve.p, field_size::<C>());
    assert_eq!(curve.n, order::<C>());
    let one = BigUint::from(1u8);
    assert_eq!(curve.generator(), multiple_of_generator::<C>(&one));
    assert_eq!(multiple_of_generator::<C>(&BigUint::ZERO), None);
}

fn check_equation<C: PrimeCurveParams>(curve: &Curve) {
    assert_eq!(curve.a, value(C::EQUATION_A.to_repr()));
    assert_eq!(curve.b, value(C::EQUATION_B.to_repr()));
    let (x, y) = C::GENERATOR;
    assert_eq!(curve.g, (value(x.to_repr()), value(y.to_repr())));
}

fn check_multiple<C: CurveArithmetic>(curve: &Curve, scalar: &[u64]) -> Result<(), TestCaseError> {
    let scalar = number(scalar) % &curve.n;
    let expected = multiple_of_generator::<C>(&scalar);
    prop_assert!(curve.contains(&expected));
    prop_assert_eq!(curve.multiply(&scalar, &curve.generator()), expected);
    Ok(())
}

#[test]
fn p256_has_the_parameters_of_the_p256_crate() {
    check_parameters::<p256::NistP256>(&Curve::p256());
    check_equation::<p256::NistP256>(&Curve::p256());
}

#[test]
fn p384_has_the_parameters_of_the_p384_crate() {
    check_parameters::<p384::NistP384>(&Curve::p384());
    check_equation::<p384::NistP384>(&Curve::p384());
}

#[test]
fn p521_has_the_parameters_of_the_p521_crate() {
    check_parameters::<p521::NistP521>(&Curve::p521());
    check_equation::<p521::NistP521>(&Curve::p521());
}

#[test]
fn secp256k1_has_the_parameters_of_the_k256_crate() {
    check_parameters::<k256::Secp256k1>(&Curve::secp256k1());
}

#[test]
fn sm2_has_the_parameters_of_the_sm2_crate() {
    check_parameters::<sm2::Sm2>(&Curve::sm2());
    check_equation::<sm2::Sm2>(&Curve::sm2());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn p256_multiples_match_the_p256_crate(scalar in words::<4>()) {
        check_multiple::<p256::NistP256>(&Curve::p256(), &scalar)?;
    }

    #[test]
    fn p384_multiples_match_the_p384_crate(scalar in words::<6>()) {
        check_multiple::<p384::NistP384>(&Curve::p384(), &scalar)?;
    }

    #[test]
    fn p521_multiples_match_the_p521_crate(scalar in words::<9>()) {
        check_multiple::<p521::NistP521>(&Curve::p521(), &scalar)?;
    }

    #[test]
    fn secp256k1_multiples_match_the_k256_crate(scalar in words::<4>()) {
        check_multiple::<k256::Secp256k1>(&Curve::secp256k1(), &scalar)?;
    }

    #[test]
    fn sm2_multiples_match_the_sm2_crate(scalar in words::<4>()) {
        check_multiple::<sm2::Sm2>(&Curve::sm2(), &scalar)?;
    }
}
