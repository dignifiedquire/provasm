//! Types shared by the provasm crates.
#![no_std]

mod aligned;
mod cpu;

pub use aligned::Aligned32;
#[cfg(target_arch = "x86_64")]
pub use cpu::{Adx, Avx2};
#[cfg(target_arch = "aarch64")]
pub use cpu::{Aes, Sha3};
