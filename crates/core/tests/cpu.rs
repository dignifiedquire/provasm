//! Comparison of the tokens with the feature detection of the standard library.

#[cfg(target_arch = "x86_64")]
#[test]
fn tokens_agree_with_the_standard_library() {
    use std::arch::is_x86_feature_detected as has;

    use provasm_core::{Adx, AesNi, AesNiAvx, AesNiAvxMovbe, Avx2, VaesAvx2, VaesAvx512};

    let sse = has!("sse4.1") && has!("ssse3");
    let aes_ni = has!("aes") && has!("pclmulqdq");
    let vaes = has!("vaes") && has!("vpclmulqdq") && has!("avx2") && aes_ni;
    let avx512 = has!("avx512f") && has!("avx512bw") && has!("avx512vl") && has!("bmi2");
    let is_darwin = cfg!(target_vendor = "apple");
    assert_eq!(Adx::detect().is_some(), has!("adx") && has!("bmi2"));
    assert_eq!(
        Avx2::detect().is_some(),
        has!("avx2") && has!("bmi2") && has!("popcnt") && sse
    );
    assert_eq!(AesNi::detect().is_some(), aes_ni && sse);
    assert_eq!(AesNiAvx::detect().is_some(), aes_ni && sse && has!("avx"));
    assert_eq!(
        AesNiAvxMovbe::detect().is_some(),
        aes_ni && sse && has!("avx") && has!("movbe")
    );
    assert_eq!(VaesAvx2::detect().is_some(), vaes);
    assert_eq!(VaesAvx512::detect().is_some(), vaes && avx512 && !is_darwin);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn tokens_agree_with_the_standard_library() {
    use std::arch::is_aarch64_feature_detected as has;

    use provasm_core::{Aes, Sha3};

    assert_eq!(Aes::detect().is_some(), has!("aes") && has!("pmull"));
    assert_eq!(Sha3::detect().is_some(), has!("sha3"));
}
