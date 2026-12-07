//! The features of an `x86_64` CPU, as CPUID and XCR0 report them.

use core::arch::x86_64::{__cpuid, __cpuid_count, _XCR_XFEATURE_ENABLED_MASK, _xgetbv};

pub(super) const PCLMULQDQ: u32 = 1 << 0;
pub(super) const SSSE3: u32 = 1 << 1;
pub(super) const SSE41: u32 = 1 << 2;
pub(super) const MOVBE: u32 = 1 << 3;
pub(super) const POPCNT: u32 = 1 << 4;
pub(super) const AES: u32 = 1 << 5;
pub(super) const AVX: u32 = 1 << 6;
pub(super) const BMI2: u32 = 1 << 7;
pub(super) const ADX: u32 = 1 << 8;
pub(super) const AVX2: u32 = 1 << 9;
pub(super) const VAES: u32 = 1 << 10;
pub(super) const VPCLMULQDQ: u32 = 1 << 11;
pub(super) const AVX512F: u32 = 1 << 12;
pub(super) const AVX512BW: u32 = 1 << 13;
pub(super) const AVX512VL: u32 = 1 << 14;

/// The bits of XCR0 showing that the OS saves the SSE and AVX registers.
const AVX_STATE: u64 = 0b110;
/// The bits of XCR0 showing that the OS saves the AVX-512 registers.
const AVX512_STATE: u64 = 0b1110_0000;
/// The bit of ECX in CPUID leaf 1 showing that the OS has enabled XGETBV.
const OSXSAVE: u32 = 1 << 27;

/// The values CPUID and XGETBV report.
#[derive(Clone, Copy, Debug)]
struct Registers {
    /// ECX of CPUID leaf 1.
    leaf1_ecx: u32,
    /// EBX of CPUID leaf 7, subleaf 0.
    leaf7_ebx: u32,
    /// ECX of CPUID leaf 7, subleaf 0.
    leaf7_ecx: u32,
    /// XCR0, or 0 if the OS has not enabled XGETBV.
    xcr0: u64,
}

impl Registers {
    /// Reads the registers from the CPU.
    fn read() -> Self {
        #[allow(unused_unsafe, reason = "the function is safe in later Rust versions")]
        // SAFETY: every `x86_64` CPU has the CPUID instruction.
        let (highest_leaf, leaf1) = unsafe { (__cpuid(0).eax, __cpuid(1)) };
        // An Intel CPU answers a leaf above the highest with the values of the highest.
        let (leaf7_ebx, leaf7_ecx) = if highest_leaf >= 7 {
            #[allow(unused_unsafe, reason = "the function is safe in later Rust versions")]
            // SAFETY: every `x86_64` CPU has the CPUID instruction.
            let leaf7 = unsafe { __cpuid_count(7, 0) };
            (leaf7.ebx, leaf7.ecx)
        } else {
            (0, 0)
        };
        let xcr0 = if leaf1.ecx & OSXSAVE == 0 {
            0
        } else {
            // SAFETY: OSXSAVE shows that the CPU has XGETBV and that the OS has enabled it.
            unsafe { _xgetbv(_XCR_XFEATURE_ENABLED_MASK) }
        };
        Self {
            leaf1_ecx: leaf1.ecx,
            leaf7_ebx,
            leaf7_ecx,
            xcr0,
        }
    }

    /// Returns the features the registers report.
    fn features(self) -> u32 {
        let has = |register: u32, bit: u32| register & (1 << bit) != 0;
        let Self {
            leaf1_ecx: ecx1,
            leaf7_ebx: ebx7,
            leaf7_ecx: ecx7,
            xcr0,
        } = self;
        let is_avx = xcr0 & AVX_STATE == AVX_STATE && has(ecx1, 28);
        // Darwin sets the AVX-512 bits of XCR0 only once a thread uses AVX-512, and older
        // kernels corrupt the mask registers, so AVX-512 counts as absent there.
        let is_avx512 =
            is_avx && xcr0 & AVX512_STATE == AVX512_STATE && !cfg!(target_vendor = "apple");
        [
            (PCLMULQDQ, has(ecx1, 1)),
            (SSSE3, has(ecx1, 9)),
            (SSE41, has(ecx1, 19)),
            (MOVBE, has(ecx1, 22)),
            (POPCNT, has(ecx1, 23)),
            (AES, has(ecx1, 25)),
            (AVX, is_avx),
            (BMI2, has(ebx7, 8)),
            (ADX, has(ebx7, 19)),
            (AVX2, is_avx && has(ebx7, 5)),
            (VAES, is_avx && has(ecx7, 9)),
            (VPCLMULQDQ, is_avx && has(ecx7, 10)),
            (AVX512F, is_avx512 && has(ebx7, 16)),
            (AVX512BW, is_avx512 && has(ebx7, 30)),
            (AVX512VL, is_avx512 && has(ebx7, 31)),
        ]
        .into_iter()
        .filter(|&(_, is_present)| is_present)
        .fold(0, |features, (feature, _)| features | feature)
    }
}

/// Returns the features of the CPU.
#[cold]
pub(super) fn read() -> u32 {
    // CPUID faults in an SGX enclave, and a freestanding target may not have enabled the
    // vector registers.
    if cfg!(any(
        target_env = "sgx",
        target_os = "none",
        target_os = "uefi"
    )) {
        return 0;
    }
    Registers::read().features()
}

#[cfg(test)]
mod tests {
    use super::{AVX_STATE, AVX512_STATE, Registers};
    use crate::cpu::{Adx, AesNi, AesNiAvx, AesNiAvxMovbe, Avx2, VaesAvx2, VaesAvx512};

    const ICE_LAKE: Registers = Registers {
        leaf1_ecx: 1 << 1 | 1 << 9 | 1 << 19 | 1 << 22 | 1 << 23 | 1 << 25 | 1 << 28,
        leaf7_ebx: 1 << 5 | 1 << 8 | 1 << 16 | 1 << 19 | 1 << 30 | 1 << 31,
        leaf7_ecx: 1 << 9 | 1 << 10,
        xcr0: 1 | AVX_STATE | AVX512_STATE,
    };

    fn gives(registers: Registers, token: u32) -> bool {
        registers.features() & token == token
    }

    #[test]
    fn a_cpu_reporting_every_extension_gets_every_token_below_avx512() {
        let tokens = [
            Adx::FEATURES,
            Avx2::FEATURES,
            AesNi::FEATURES,
            AesNiAvx::FEATURES,
            AesNiAvxMovbe::FEATURES,
            VaesAvx2::FEATURES,
        ];
        assert!(tokens.into_iter().all(|token| gives(ICE_LAKE, token)));
    }

    #[test]
    fn avx512_counts_as_absent_on_darwin_only() {
        let is_darwin = cfg!(target_vendor = "apple");
        assert_eq!(gives(ICE_LAKE, VaesAvx512::FEATURES), !is_darwin);
    }

    #[test]
    fn vaes_needs_only_the_avx_state() {
        let registers = Registers {
            xcr0: 1 | AVX_STATE,
            ..ICE_LAKE
        };
        assert!(gives(registers, VaesAvx2::FEATURES));
        assert!(!gives(registers, VaesAvx512::FEATURES));
    }

    #[test]
    fn avx_extensions_need_the_os_to_save_their_registers() {
        let registers = Registers {
            xcr0: 0b11,
            ..ICE_LAKE
        };
        let avx = [
            Avx2::FEATURES,
            AesNiAvx::FEATURES,
            AesNiAvxMovbe::FEATURES,
            VaesAvx2::FEATURES,
        ];
        assert!(avx.into_iter().all(|token| !gives(registers, token)));
        assert!(gives(registers, AesNi::FEATURES) && gives(registers, Adx::FEATURES));
    }

    #[test]
    fn skylake_pentium_reporting_bmi2_gets_no_token_needing_it() {
        let registers = Registers {
            leaf1_ecx: 1 << 1 | 1 << 9 | 1 << 19 | 1 << 22 | 1 << 23 | 1 << 25,
            leaf7_ebx: 1 << 3 | 1 << 8,
            leaf7_ecx: 0,
            xcr0: 0b11,
        };
        assert!(!gives(registers, Adx::FEATURES));
        assert!(!gives(registers, Avx2::FEATURES));
    }
}
