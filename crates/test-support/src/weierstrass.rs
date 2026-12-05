//! Curves `y^2 = x^3 + ax + b` over a prime field, in affine coordinates.

use num_bigint::BigUint;

/// A point of a curve, `None` for the point at infinity.
pub type Point = Option<(BigUint, BigUint)>;

/// A curve `y^2 = x^3 + ax + b` with a generator of prime order.
#[derive(Clone, Debug)]
pub struct Curve {
    /// The size of the field.
    pub p: BigUint,
    /// The order of the generator.
    pub n: BigUint,
    /// The coefficient of `x` in the equation.
    pub a: BigUint,
    /// The constant term of the equation.
    pub b: BigUint,
    /// The generator.
    pub g: (BigUint, BigUint),
}

fn hex(digits: &str) -> BigUint {
    BigUint::parse_bytes(digits.as_bytes(), 16).unwrap_or_default()
}

impl Curve {
    fn new(p: BigUint, a: Option<u8>, n: &str, b: &str, g: (&str, &str)) -> Self {
        let a = a.map_or_else(|| &p - 3u8, BigUint::from);
        let (n, b, g) = (hex(n), hex(b), (hex(g.0), hex(g.1)));
        Self { p, n, a, b, g }
    }

    /// Returns NIST P-256.
    #[must_use]
    pub fn p256() -> Self {
        let p = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let n = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
        let b = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
        let gx = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        let gy = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        Self::new(p, None, n, b, (gx, gy))
    }

    /// Returns NIST P-384.
    #[must_use]
    pub fn p384() -> Self {
        let p = hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        );
        let n = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
        let b = "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef";
        let gx = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
        let gy = "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
        Self::new(p, None, n, b, (gx, gy))
    }

    /// Returns NIST P-521.
    #[must_use]
    pub fn p521() -> Self {
        let p = (BigUint::from(1u8) << 521) - 1u8;
        let n = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
        let b = "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00";
        let gx = "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
        let gy = "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";
        Self::new(p, None, n, b, (gx, gy))
    }

    /// Returns secp256k1.
    #[must_use]
    pub fn secp256k1() -> Self {
        let p = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        let n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
        let b = "7";
        let gx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let gy = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        Self::new(p, Some(0), n, b, (gx, gy))
    }

    /// Returns SM2.
    #[must_use]
    pub fn sm2() -> Self {
        let p = hex("fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff");
        let n = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123";
        let b = "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93";
        let gx = "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7";
        let gy = "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0";
        Self::new(p, None, n, b, (gx, gy))
    }

    /// Returns the inverse of `x` modulo `p`, or zero for a multiple of `p`.
    #[must_use]
    pub fn inverse(&self, x: &BigUint) -> BigUint {
        x.modpow(&(&self.p - 2u8), &self.p)
    }

    /// Returns the generator.
    #[must_use]
    pub fn generator(&self) -> Point {
        Some(self.g.clone())
    }

    /// Returns whether `point` meets the equation of the curve.
    #[must_use]
    pub fn contains(&self, point: &Point) -> bool {
        let Some((x, y)) = point else { return true };
        let p = &self.p;
        let right = x * x * x + &self.a * x + &self.b;
        x < p && y < p && (y * y) % p == right % p
    }

    /// Returns the negative of `point`.
    #[must_use]
    pub fn negate(&self, point: &Point) -> Point {
        let (x, y) = point.as_ref()?;
        Some((x.clone(), (&self.p - y) % &self.p))
    }

    /// Returns the sum of `left` and `right`.
    #[must_use]
    pub fn add(&self, left: &Point, right: &Point) -> Point {
        let p = &self.p;
        let (Some((x1, y1)), Some((x2, y2))) = (left, right) else {
            return left.clone().or_else(|| right.clone());
        };
        let slope = if x1 == x2 {
            if ((y1 + y2) % p) == BigUint::ZERO {
                return None;
            }
            (x1 * x1 * 3u8 + &self.a) * self.inverse(&(y1 * 2u8))
        } else {
            (y2 + p - y1) * self.inverse(&(x2 + p - x1))
        };
        let slope = slope % p;
        let x3 = (&slope * &slope + p * 2u8 - x1 - x2) % p;
        let y3 = (slope * (x1 + p - &x3) + p - y1) % p;
        Some((x3, y3))
    }

    /// Returns `point` added to itself `scalar` times.
    #[must_use]
    pub fn multiply(&self, scalar: &BigUint, point: &Point) -> Point {
        let mut sum = None;
        for bit in (0..scalar.bits()).rev() {
            sum = self.add(&sum, &sum);
            if scalar.bit(bit) {
                sum = self.add(&sum, point);
            }
        }
        sum
    }

    /// Returns Jacobian coordinates of `point` with the third one `z`, each times `radix`.
    ///
    /// The point at infinity has a third coordinate of zero, whatever `z` is.
    #[must_use]
    pub fn jacobian(&self, point: &Point, z: &BigUint, radix: &BigUint) -> [BigUint; 3] {
        let p = &self.p;
        let scaled = |value: BigUint| (value * radix) % p;
        match point {
            Some((x, y)) => [scaled(x * z * z), scaled(y * z * z * z), scaled(z.clone())],
            None => [scaled(z.clone()), scaled(z + 1u8), BigUint::ZERO],
        }
    }

    /// Returns the point with the Jacobian `coordinates`, each times `radix`.
    #[must_use]
    pub fn affine(&self, coordinates: &[BigUint], radix: &BigUint) -> Point {
        let p = &self.p;
        let [x, y, z] = coordinates else { return None };
        let plain = |value: &BigUint| (value * self.inverse(radix)) % p;
        let inverse = self.inverse(&plain(z));
        if inverse == BigUint::ZERO {
            return None;
        }
        let square = (&inverse * &inverse) % p;
        let x = (plain(x) * &square) % p;
        let y = (plain(y) * square * inverse) % p;
        Some((x, y))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_on_each_curve_and_has_the_stated_order() {
        for curve in [
            Curve::p256(),
            Curve::p384(),
            Curve::p521(),
            Curve::secp256k1(),
            Curve::sm2(),
        ] {
            let g = curve.generator();
            assert!(g.is_some() && curve.contains(&g));
            assert_eq!(curve.multiply(&curve.n, &g), None);
            assert_eq!(curve.multiply(&(&curve.n + 1u8), &g), g);
        }
    }

    #[test]
    fn jacobian_coordinates_decode_to_the_point_for_any_third_coordinate() {
        let curve = Curve::p256();
        let radix = BigUint::from(1u8) << 256;
        let point = curve.multiply(&BigUint::from(7u8), &curve.generator());
        for z in [1u8, 2, 99] {
            let coordinates = curve.jacobian(&point, &BigUint::from(z), &radix);
            assert_eq!(curve.affine(&coordinates, &radix), point);
            let infinity = curve.jacobian(&None, &BigUint::from(z), &radix);
            assert_eq!(curve.affine(&infinity, &radix), None);
        }
        assert_ne!(curve.add(&point, &point), point);
        assert_eq!(curve.add(&point, &curve.negate(&point)), None);
    }
}
