//! The example of the README of the repository.

use provasm_ml_dsa::Aligned32;

fn main() {
    let mut polynomial = Aligned32([-1_i32; 256]);

    #[cfg(target_arch = "aarch64")]
    provasm_ml_dsa::aarch64::mldsa_caddq(&mut polynomial.0);

    #[cfg(target_arch = "x86_64")]
    if let Some(cpu) = provasm_ml_dsa::Avx2::detect() {
        provasm_ml_dsa::x86_64::mldsa_caddq(&mut polynomial, cpu);
    }

    assert_eq!(polynomial.0[0], 8_380_416);
}
