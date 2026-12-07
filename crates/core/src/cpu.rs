//! Tokens showing that the CPU has an extension.

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_arch = "aarch64")]
use self::aarch64::{AES, PMULL, SHA3, read};
#[cfg(target_arch = "x86_64")]
use self::x86_64::{
    ADX, AES, AVX, AVX2, AVX512BW, AVX512F, AVX512VL, BMI2, MOVBE, PCLMULQDQ, POPCNT, SSE41, SSSE3,
    VAES, VPCLMULQDQ, read,
};

/// Marks a value of [`FEATURES`] as read from the CPU.
const READ: u32 = 1 << 31;

/// The features of the CPU, or 0 until they are read.
static FEATURES: AtomicU32 = AtomicU32::new(0);

/// Returns the features of the CPU, reading them on the first call.
fn features() -> u32 {
    match FEATURES.load(Ordering::Relaxed) {
        0 => {
            let features = read() | READ;
            FEATURES.store(features, Ordering::Relaxed);
            features
        }
        features => features,
    }
}

/// Returns whether the CPU has every feature of `needed`, or `true` if the build enables them.
fn has(needed: u32, is_enabled: bool) -> bool {
    is_enabled || features() & needed == needed
}

/// Shows that the CPU has ADX and BMI2.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct Adx(());

#[cfg(target_arch = "x86_64")]
impl Adx {
    const FEATURES: u32 = ADX | BMI2;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(target_feature = "adx", target_feature = "bmi2"));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has AVX2, BMI2, POPCNT, SSE4.1 and SSSE3.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct Avx2(());

#[cfg(target_arch = "x86_64")]
impl Avx2 {
    const FEATURES: u32 = AVX2 | BMI2 | POPCNT | SSE41 | SSSE3;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "avx2",
            target_feature = "bmi2",
            target_feature = "popcnt",
            target_feature = "sse4.1",
            target_feature = "ssse3"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Zeroes the upper halves of the vector registers, so later SSE code runs at full speed.
    #[inline]
    pub fn zero_upper(self) {
        // SAFETY: the token shows that the CPU has AVX.
        unsafe { core::arch::x86_64::_mm256_zeroupper() }
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has AES-NI, PCLMULQDQ, SSSE3 and SSE4.1.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct AesNi(());

#[cfg(target_arch = "x86_64")]
impl AesNi {
    const FEATURES: u32 = AES | PCLMULQDQ | SSE41 | SSSE3;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1",
            target_feature = "ssse3"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has AES-NI, PCLMULQDQ, AVX, SSSE3 and SSE4.1.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct AesNiAvx(());

#[cfg(target_arch = "x86_64")]
impl AesNiAvx {
    const FEATURES: u32 = AES | AVX | PCLMULQDQ | SSE41 | SSSE3;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "aes",
            target_feature = "avx",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1",
            target_feature = "ssse3"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has AES-NI, PCLMULQDQ, AVX, MOVBE, SSSE3 and SSE4.1.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct AesNiAvxMovbe(());

#[cfg(target_arch = "x86_64")]
impl AesNiAvxMovbe {
    const FEATURES: u32 = AES | AVX | MOVBE | PCLMULQDQ | SSE41 | SSSE3;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "aes",
            target_feature = "avx",
            target_feature = "movbe",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1",
            target_feature = "ssse3"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has VAES, VPCLMULQDQ, AVX2, AES-NI and PCLMULQDQ.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct VaesAvx2(());

#[cfg(target_arch = "x86_64")]
impl VaesAvx2 {
    const FEATURES: u32 = VAES | VPCLMULQDQ | AVX2 | AES | PCLMULQDQ;

    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "vaes",
            target_feature = "vpclmulqdq",
            target_feature = "avx2",
            target_feature = "aes",
            target_feature = "pclmulqdq"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has VAES, VPCLMULQDQ, AVX512BW, AVX512VL, BMI2, AVX2, AES-NI and PCLMULQDQ.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct VaesAvx512(());

#[cfg(target_arch = "x86_64")]
impl VaesAvx512 {
    const FEATURES: u32 =
        VAES | VPCLMULQDQ | AVX512F | AVX512BW | AVX512VL | BMI2 | AVX2 | AES | PCLMULQDQ;

    /// Returns the token if the CPU has every extension it covers.
    ///
    /// Returns `None` on Apple platforms unless the build enables the extensions.
    #[must_use]
    pub fn detect() -> Option<Self> {
        let is_enabled = cfg!(all(
            target_feature = "vaes",
            target_feature = "vpclmulqdq",
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx512vl",
            target_feature = "bmi2",
            target_feature = "avx2",
            target_feature = "aes",
            target_feature = "pclmulqdq"
        ));
        has(Self::FEATURES, is_enabled).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have every extension the token covers.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has the SHA3 extension.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug)]
pub struct Sha3(());

#[cfg(target_arch = "aarch64")]
impl Sha3 {
    const FEATURES: u32 = SHA3;

    /// Returns the token if the CPU has the SHA3 extension.
    #[must_use]
    pub fn detect() -> Option<Self> {
        has(Self::FEATURES, cfg!(target_feature = "sha3")).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have the SHA3 extension.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}

/// Shows that the CPU has the AES and PMULL instructions.
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug)]
pub struct Aes(());

#[cfg(target_arch = "aarch64")]
impl Aes {
    const FEATURES: u32 = AES | PMULL;

    /// Returns the token if the CPU has the AES and PMULL instructions.
    #[must_use]
    pub fn detect() -> Option<Self> {
        has(Self::FEATURES, cfg!(target_feature = "aes")).then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have the AES and PMULL instructions.
    #[must_use]
    pub const unsafe fn new_unchecked() -> Self {
        Self(())
    }
}
