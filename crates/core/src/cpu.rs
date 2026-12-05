//! Tokens showing that the CPU has an extension.

#[cfg(target_arch = "x86_64")]
cpufeatures::new!(adx, "adx", "bmi2");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(avx2, "avx2", "bmi2", "popcnt", "sse4.1", "ssse3");
#[cfg(target_arch = "aarch64")]
cpufeatures::new!(aes, "aes");
#[cfg(target_arch = "aarch64")]
cpufeatures::new!(sha3, "sha3");

/// Shows that the CPU has ADX and BMI2.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct Adx(());

#[cfg(target_arch = "x86_64")]
impl Adx {
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        adx::get().then_some(Self(()))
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
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        avx2::get().then_some(Self(()))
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
    /// Returns the token if the CPU has the SHA3 extension.
    #[must_use]
    pub fn detect() -> Option<Self> {
        sha3::get().then_some(Self(()))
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
    /// Returns the token if the CPU has the AES and PMULL instructions.
    #[must_use]
    pub fn detect() -> Option<Self> {
        aes::get().then_some(Self(()))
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
