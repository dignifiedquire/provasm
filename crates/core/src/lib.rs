//! Types shared by the provasm crates.
#![no_std]

mod aligned;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod cpu;

pub use aligned::Aligned32;
#[cfg(target_arch = "x86_64")]
pub use cpu::{Adx, AesNi, AesNiAvx, AesNiAvxMovbe, Avx2, VaesAvx2, VaesAvx512};
#[cfg(target_arch = "aarch64")]
pub use cpu::{Aes, Sha3};
