//! Formally verified assembly routines from s2n-bignum.
#![no_std]

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
mod aligned;
mod cpu;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

pub use aligned::Aligned;
#[cfg(target_arch = "aarch64")]
pub use cpu::Sha3;
#[cfg(target_arch = "x86_64")]
pub use cpu::{Adx, Avx2};
