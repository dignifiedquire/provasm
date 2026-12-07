//! Tokens showing that the CPU has an extension.

#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(target_arch = "x86_64")]
cpufeatures::new!(adx, "adx", "bmi2");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(avx2, "avx2", "bmi2", "popcnt", "sse4.1", "ssse3");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(aes_ni, "aes", "pclmulqdq", "sse4.1", "ssse3");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(aes_ni_avx, "aes", "avx", "pclmulqdq", "sse4.1", "ssse3");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(aes_ni_avx2, "aes", "avx2", "pclmulqdq");
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(
    aes_ni_avx512,
    "aes",
    "avx2",
    "avx512bw",
    "avx512f",
    "avx512vl",
    "bmi2",
    "pclmulqdq"
);
#[cfg(all(
    target_arch = "aarch64",
    not(any(windows, target_os = "linux", target_os = "android"))
))]
cpufeatures::new!(aes, "aes");
#[cfg(all(
    target_arch = "aarch64",
    not(any(windows, target_os = "linux", target_os = "android"))
))]
cpufeatures::new!(sha3, "sha3");

/// Returns whether the kernel reports every hardware capability of `mask`.
// `cpufeatures` accepts a CPU having any one of the capabilities it groups under a name.
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
fn has_capabilities(mask: libc::c_ulong) -> bool {
    // SAFETY: the function takes a number and reads no memory of the caller.
    let capabilities = unsafe { libc::getauxval(libc::AT_HWCAP) };
    capabilities & mask == mask
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod aes {
    pub(super) fn get() -> bool {
        super::has_capabilities(libc::HWCAP_AES | libc::HWCAP_PMULL)
    }
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod sha3 {
    pub(super) fn get() -> bool {
        super::has_capabilities(libc::HWCAP_SHA3)
    }
}

// `cpufeatures` cannot ask Windows on `aarch64` and reports only what the build enables.
#[cfg(all(target_arch = "aarch64", windows))]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn IsProcessorFeaturePresent(feature: u32) -> i32;
}

/// Returns whether Windows reports the processor feature of the given number.
#[cfg(all(target_arch = "aarch64", windows))]
fn has_feature(feature: u32) -> bool {
    // SAFETY: the function takes a number and reads no memory of the caller.
    unsafe { IsProcessorFeaturePresent(feature) != 0 }
}

#[cfg(all(target_arch = "aarch64", windows))]
mod aes {
    /// `PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE`: AES, PMULL, SHA-1 and SHA-2.
    const CRYPTO: u32 = 30;

    pub(super) fn get() -> bool {
        super::has_feature(CRYPTO)
    }
}

#[cfg(all(target_arch = "aarch64", windows))]
mod sha3 {
    /// `PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE`.
    const SHA3: u32 = 64;

    pub(super) fn get() -> bool {
        super::has_feature(SHA3)
    }
}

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

/// The bit of MOVBE in the register ECX of CPUID leaf 1.
#[cfg(target_arch = "x86_64")]
const MOVBE: u32 = 1 << 22;
/// The bits of VAES and VPCLMULQDQ in the register ECX of CPUID leaf 7.
#[cfg(target_arch = "x86_64")]
const VAES_AND_VPCLMULQDQ: u32 = (1 << 9) | (1 << 10);

/// Returns whether CPUID reports VAES and VPCLMULQDQ.
#[cfg(target_arch = "x86_64")]
fn has_vaes() -> bool {
    cpuid_ecx(7) & VAES_AND_VPCLMULQDQ == VAES_AND_VPCLMULQDQ
}

/// Returns the register ECX of the CPUID leaf `leaf`, subleaf 0.
#[cfg(target_arch = "x86_64")]
fn cpuid_ecx(leaf: u32) -> u32 {
    // `cpufeatures` has no MOVBE, and reports VAES and VPCLMULQDQ only where the operating
    // system enables the 512-bit registers.
    #[allow(unused_unsafe, reason = "the function is safe in later Rust versions")]
    // SAFETY: every `x86_64` CPU has the CPUID instruction.
    let result = unsafe { core::arch::x86_64::__cpuid_count(leaf, 0) };
    result.ecx
}

/// Runs `probe` on the first call and returns its answer from `state` on later ones.
#[cfg(target_arch = "x86_64")]
fn cached(state: &AtomicU8, probe: fn() -> bool) -> bool {
    const ABSENT: u8 = 1;
    const PRESENT: u8 = 2;
    match state.load(Ordering::Relaxed) {
        0 => {
            let is_present = probe();
            let known = if is_present { PRESENT } else { ABSENT };
            state.store(known, Ordering::Relaxed);
            is_present
        }
        known => known == PRESENT,
    }
}

/// Shows that the CPU has AES-NI, PCLMULQDQ, SSSE3 and SSE4.1.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
pub struct AesNi(());

#[cfg(target_arch = "x86_64")]
impl AesNi {
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        aes_ni::get().then_some(Self(()))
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
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        aes_ni_avx::get().then_some(Self(()))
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
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        static STATE: AtomicU8 = AtomicU8::new(0);
        let probe = || aes_ni_avx::get() && cpuid_ecx(1) & MOVBE == MOVBE;
        cached(&STATE, probe).then_some(Self(()))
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
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        static STATE: AtomicU8 = AtomicU8::new(0);
        let probe = || aes_ni_avx2::get() && has_vaes();
        cached(&STATE, probe).then_some(Self(()))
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
    /// Returns the token if the CPU has every extension it covers.
    #[must_use]
    pub fn detect() -> Option<Self> {
        static STATE: AtomicU8 = AtomicU8::new(0);
        let probe = || aes_ni_avx512::get() && has_vaes();
        cached(&STATE, probe).then_some(Self(()))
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
