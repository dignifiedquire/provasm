//! Tokens showing that the CPU has an extension.

#[cfg(target_arch = "x86_64")]
cpufeatures::new!(avx2, "avx2");
#[cfg(target_arch = "aarch64")]
cpufeatures::new!(sha3, "sha3");

/// Shows that the CPU has AVX2.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct Avx2(());

#[cfg(target_arch = "x86_64")]
impl Avx2 {
    /// Returns the token if the CPU has AVX2.
    #[must_use]
    pub fn detect() -> Option<Self> {
        avx2::get().then_some(Self(()))
    }

    /// Returns the token without looking at the CPU.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX2.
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
