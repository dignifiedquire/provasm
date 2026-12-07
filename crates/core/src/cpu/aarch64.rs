//! The features of an `aarch64` CPU, as the operating system reports them.

#[cfg(target_vendor = "apple")]
use core::ffi::CStr;

pub(super) const AES: u32 = 1 << 0;
pub(super) const PMULL: u32 = 1 << 1;
pub(super) const SHA3: u32 = 1 << 2;

/// The bit of each feature in `AT_HWCAP`, the same on Linux and FreeBSD.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
const HWCAP: [(u32, libc::c_ulong); 3] = [(AES, 1 << 3), (PMULL, 1 << 4), (SHA3, 1 << 17)];
/// The size of `AT_HWCAP` in bytes.
#[cfg(target_os = "freebsd")]
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    reason = "a `c_ulong` is 8 bytes"
)]
const HWCAP_SIZE: libc::c_int = size_of::<libc::c_ulong>() as libc::c_int;
/// The name of each feature in `sysctl`.
#[cfg(target_vendor = "apple")]
const SYSCTL: [(u32, &CStr); 3] = [
    (AES, c"hw.optional.arm.FEAT_AES"),
    (PMULL, c"hw.optional.arm.FEAT_PMULL"),
    (SHA3, c"hw.optional.arm.FEAT_SHA3"),
];
/// The number of each feature for `IsProcessorFeaturePresent`: 30 is
/// `PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE` and 64 `PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE`.
#[cfg(windows)]
const PROCESSOR_FEATURES: [(u32, u32); 3] = [(AES, 30), (PMULL, 30), (SHA3, 64)];

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn IsProcessorFeaturePresent(feature: u32) -> i32;
}

/// Returns the features in the hardware capabilities `hwcap`.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
fn from_hwcap(hwcap: libc::c_ulong) -> u32 {
    HWCAP
        .into_iter()
        .filter(|&(_, bit)| hwcap & bit != 0)
        .fold(0, |features, (feature, _)| features | feature)
}

/// Returns the features of the CPU.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[cold]
pub(super) fn read() -> u32 {
    // SAFETY: the function takes a number and reads no memory of the caller.
    from_hwcap(unsafe { libc::getauxval(libc::AT_HWCAP) })
}

/// Returns the features of the CPU.
#[cfg(target_os = "freebsd")]
#[cold]
pub(super) fn read() -> u32 {
    let mut hwcap: libc::c_ulong = 0;
    // SAFETY: `hwcap` is valid for writes of `HWCAP_SIZE` bytes.
    let result = unsafe { libc::elf_aux_info(libc::AT_HWCAP, (&raw mut hwcap).cast(), HWCAP_SIZE) };
    if result == 0 { from_hwcap(hwcap) } else { 0 }
}

/// Returns the features of the CPU.
#[cfg(target_vendor = "apple")]
#[cold]
pub(super) fn read() -> u32 {
    let is_present = |name: &CStr| {
        let mut value: u32 = 0;
        let mut size = size_of::<u32>();
        // SAFETY: `name` ends in NUL, `value` is valid for writes of `size` bytes, and no new
        // value is passed.
        let result = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&raw mut value).cast(),
                &raw mut size,
                core::ptr::null_mut(),
                0,
            )
        };
        result == 0 && value != 0
    };
    SYSCTL
        .into_iter()
        .filter(|&(_, name)| is_present(name))
        .fold(0, |features, (feature, _)| features | feature)
}

/// Returns the features of the CPU.
#[cfg(windows)]
#[cold]
pub(super) fn read() -> u32 {
    // SAFETY: the function takes a number and reads no memory of the caller.
    let is_present = |feature| unsafe { IsProcessorFeaturePresent(feature) != 0 };
    PROCESSOR_FEATURES
        .into_iter()
        .filter(|&(_, feature)| is_present(feature))
        .fold(0, |features, (feature, _)| features | feature)
}

/// Returns no features, because the OS has no way to report them.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple",
    windows
)))]
pub(super) fn read() -> u32 {
    0
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_os = "freebsd")
))]
mod tests {
    use super::from_hwcap;
    use crate::cpu::Aes;

    fn gives(hwcap: libc::c_ulong) -> bool {
        from_hwcap(hwcap) & Aes::FEATURES == Aes::FEATURES
    }

    #[test]
    fn aes_token_needs_both_aes_and_pmull() {
        assert!(!gives(1 << 3));
        assert!(!gives(1 << 4));
        assert!(gives(1 << 3 | 1 << 4));
    }
}
