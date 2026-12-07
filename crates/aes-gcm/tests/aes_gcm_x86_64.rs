//! The `x86_64` AES-GCM routines against the Wycheproof and NIST vectors and the `aes-gcm` crate.
#![cfg(target_arch = "x86_64")]
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(
    clippy::integer_division_remainder_used,
    reason = "arithmetic on public test values"
)]

use core::{array, ptr};
use std::collections::HashMap;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{
    AesGcm, KeyInit,
    aead::{
        Aead, Payload,
        array::ArraySize,
        consts::{U1, U8, U12, U13, U16, U17, U32, U33},
    },
};
use proptest::{collection::vec, prelude::*, sample::select};
use provasm_aes_gcm::x86_64::{raw, unproved};
use provasm_core::{AesNi, AesNiAvx, AesNiAvxMovbe, VaesAvx2, VaesAvx512};
use serde_json::Value;

const BLOCK: usize = 16;
const FILLER: u8 = 0xa5;
const LENGTHS: [usize; 44] = [
    0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 97, 127, 128, 129,
    143, 144, 145, 191, 192, 193, 255, 256, 257, 287, 288, 289, 383, 384, 385, 511, 512, 513, 1025,
];

type Precompute = unsafe extern "sysv64" fn(*mut u8);
type AadUpdate = unsafe extern "sysv64" fn(*const u8, *mut u8, *const u8, i32);
type Update = unsafe extern "sysv64" fn(*const u8, *const u32, *mut u8, *const u8, *mut u8, i32);
type EncFinal = unsafe extern "sysv64" fn(*const u8, *const u32, *mut u8, u64, u64);
type DecFinal =
    unsafe extern "sysv64" fn(*const u8, *const u32, *const u8, u64, u64, *const u8, i32) -> bool;
type KeySetup = unsafe extern "sysv64" fn(*mut u8, *mut u8) -> u64;
type ValeGcm = unsafe extern "sysv64" fn(
    *mut u8,
    u64,
    u64,
    *mut u8,
    *mut u8,
    *mut u8,
    *mut u8,
    *mut u8,
    *mut u8,
    u64,
    *mut u8,
    *mut u8,
    u64,
    *mut u8,
    u64,
    *mut u8,
    *mut u8,
) -> u64;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Direction {
    Encrypt,
    Decrypt,
}

#[cfg(unix)]
mod pages {
    use core::{ffi::c_void, ptr};

    pub(super) fn size() -> usize {
        // SAFETY: `sysconf` reads a system constant.
        usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap()
    }

    pub(super) fn map(size: usize) -> *mut u8 {
        // SAFETY: an anonymous private mapping at an address the system chooses.
        let map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(map, libc::MAP_FAILED);
        map.cast()
    }

    pub(super) unsafe fn forbid(page: *mut u8, size: usize) {
        // SAFETY: the caller passes whole pages of a mapping made by `map`.
        let result = unsafe { libc::mprotect(page.cast::<c_void>(), size, libc::PROT_NONE) };
        assert_eq!(result, 0);
    }

    pub(super) unsafe fn unmap(map: *mut u8, size: usize) {
        // SAFETY: the caller passes a mapping made by `map` and its size.
        unsafe { libc::munmap(map.cast::<c_void>(), size) };
    }
}

#[cfg(windows)]
mod pages {
    use core::{ffi::c_void, ptr};

    const MEM_COMMIT_AND_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
    }

    pub(super) fn size() -> usize {
        4096
    }

    pub(super) fn map(size: usize) -> *mut u8 {
        // SAFETY: a new private region at an address the system chooses.
        let map = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                size,
                MEM_COMMIT_AND_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!map.is_null());
        map.cast()
    }

    pub(super) unsafe fn forbid(page: *mut u8, size: usize) {
        let mut old = 0;
        // SAFETY: the caller passes whole pages of a region made by `map`.
        let result = unsafe { VirtualProtect(page.cast(), size, PAGE_NOACCESS, &raw mut old) };
        assert_ne!(result, 0);
    }

    pub(super) unsafe fn unmap(map: *mut u8, _size: usize) {
        // SAFETY: the caller passes a region made by `map`.
        unsafe { VirtualFree(map.cast(), 0, MEM_RELEASE) };
    }
}

struct Guarded {
    map: *mut u8,
    size: usize,
    start: *mut u8,
    len: usize,
}

impl Guarded {
    fn new(data: &[u8]) -> Self {
        let page = pages::size();
        let size = data.len().div_ceil(page) * page + page;
        let map = pages::map(size);
        // SAFETY: the last page lies in the mapping, and the data ends where it starts.
        let start = unsafe {
            let guard = map.add(size - page);
            pages::forbid(guard, page);
            let start = guard.sub(data.len());
            ptr::copy_nonoverlapping(data.as_ptr(), start, data.len());
            start
        };
        Self {
            map,
            size,
            start,
            len: data.len(),
        }
    }

    fn to_vec(&self) -> Vec<u8> {
        // SAFETY: `start` is valid for `len` bytes of the mapping this value owns.
        unsafe { core::slice::from_raw_parts(self.start, self.len) }.to_vec()
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        // SAFETY: the mapping is the one `new` made, and no pointer into it outlives this value.
        unsafe { pages::unmap(self.map, self.size) };
    }
}

const SKIP: &str = "PROVASM_ALLOW_SKIP";

fn skip(routines: &str, extensions: &str) {
    assert!(
        std::env::var_os(SKIP).is_some(),
        "{routines} cannot run: the CPU lacks {extensions}. Set {SKIP} to skip them."
    );
    eprintln!("skipped: {routines}: the CPU lacks {extensions}");
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        a = (a << 1) ^ if a & 0x80 == 0 { 0 } else { 0x1b };
        b >>= 1;
    }
    product
}

fn sbox(x: u8) -> u8 {
    let inverse = (0..254).fold(1, |power, _| gf_mul(power, x));
    (0..5).fold(0x63, |sum, shift| sum ^ inverse.rotate_left(shift))
}

fn round_keys(key: &[u8]) -> Vec<u8> {
    let mut words: Vec<[u8; 4]> = key.as_chunks().0.to_vec();
    let nk = words.len();
    let mut rcon = 1;
    for i in nk..4 * (nk + 7) {
        let mut word = words[i - 1];
        if i % nk == 0 {
            word.rotate_left(1);
            word = word.map(sbox);
            word[0] ^= rcon;
            rcon = gf_mul(rcon, 2);
        } else if nk == 8 && i % nk == 4 {
            word = word.map(sbox);
        }
        words.push(array::from_fn(|j| words[i - nk][j] ^ word[j]));
    }
    words.concat()
}

fn seal_with<C, N>(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8>
where
    N: ArraySize,
    AesGcm<C, N>: KeyInit + Aead,
{
    let cipher = AesGcm::<C, N>::new_from_slice(key).unwrap();
    let nonce = nonce.try_into().unwrap();
    cipher.encrypt(nonce, Payload { msg, aad }).unwrap()
}

fn seal_sized<N: ArraySize>(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8>
where
    AesGcm<Aes128, N>: KeyInit + Aead,
    AesGcm<Aes192, N>: KeyInit + Aead,
    AesGcm<Aes256, N>: KeyInit + Aead,
{
    match key.len() {
        16 => seal_with::<Aes128, N>(key, nonce, aad, msg),
        24 => seal_with::<Aes192, N>(key, nonce, aad, msg),
        _ => seal_with::<Aes256, N>(key, nonce, aad, msg),
    }
}

fn expected(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> (Vec<u8>, [u8; BLOCK]) {
    let mut sealed = match nonce.len() {
        1 => seal_sized::<U1>(key, nonce, aad, msg),
        8 => seal_sized::<U8>(key, nonce, aad, msg),
        12 => seal_sized::<U12>(key, nonce, aad, msg),
        13 => seal_sized::<U13>(key, nonce, aad, msg),
        16 => seal_sized::<U16>(key, nonce, aad, msg),
        17 => seal_sized::<U17>(key, nonce, aad, msg),
        32 => seal_sized::<U32>(key, nonce, aad, msg),
        33 => seal_sized::<U33>(key, nonce, aad, msg),
        other => panic!("no reference for a nonce of {other} bytes"),
    };
    let tag = sealed.split_off(msg.len());
    (sealed, tag.try_into().unwrap())
}

struct Variant {
    routines: &'static str,
    extensions: &'static str,
    is_available: fn() -> bool,
    key_size: usize,
    precompute: Precompute,
    aad_update: AadUpdate,
    enc_update: Update,
    dec_update: Update,
    enc_final: EncFinal,
    dec_final: DecFinal,
}

const AESNI: Variant = Variant {
    routines: "aes_gcm_*_aesni",
    extensions: "AES-NI, PCLMULQDQ, SSSE3 or SSE4.1",
    is_available: || AesNi::detect().is_some(),
    key_size: 480,
    precompute: unproved::aes_gcm_precompute_aesni,
    aad_update: unproved::aes_gcm_aad_update_aesni,
    enc_update: unproved::aes_gcm_enc_update_aesni,
    dec_update: unproved::aes_gcm_dec_update_aesni,
    enc_final: unproved::aes_gcm_enc_final_aesni,
    dec_final: unproved::aes_gcm_dec_final_aesni,
};

const AESNI_AVX: Variant = Variant {
    routines: "aes_gcm_*_aesni_avx",
    extensions: "AES-NI, PCLMULQDQ or AVX",
    is_available: || AesNiAvx::detect().is_some(),
    key_size: 480,
    precompute: unproved::aes_gcm_precompute_aesni_avx,
    aad_update: unproved::aes_gcm_aad_update_aesni_avx,
    enc_update: unproved::aes_gcm_enc_update_aesni_avx,
    dec_update: unproved::aes_gcm_dec_update_aesni_avx,
    enc_final: unproved::aes_gcm_enc_final_aesni_avx,
    dec_final: unproved::aes_gcm_dec_final_aesni_avx,
};

const VAES_AVX2: Variant = Variant {
    routines: "aes_gcm_*_vaes_avx2",
    extensions: "VAES, VPCLMULQDQ or AVX2",
    is_available: || VaesAvx2::detect().is_some(),
    key_size: 480,
    precompute: unproved::aes_gcm_precompute_vaes_avx2,
    aad_update: unproved::aes_gcm_aad_update_vaes_avx2,
    enc_update: unproved::aes_gcm_enc_update_vaes_avx2,
    dec_update: unproved::aes_gcm_dec_update_vaes_avx2,
    enc_final: unproved::aes_gcm_enc_final_vaes_avx2,
    dec_final: unproved::aes_gcm_dec_final_vaes_avx2,
};

const VAES_AVX512: Variant = Variant {
    routines: "aes_gcm_*_vaes_avx512",
    extensions: "VAES, VPCLMULQDQ, AVX512BW, AVX512VL or BMI2",
    is_available: || VaesAvx512::detect().is_some(),
    key_size: 624,
    precompute: unproved::aes_gcm_precompute_vaes_avx512,
    aad_update: unproved::aes_gcm_aad_update_vaes_avx512,
    enc_update: unproved::aes_gcm_enc_update_vaes_avx512,
    dec_update: unproved::aes_gcm_dec_update_vaes_avx512,
    enc_final: unproved::aes_gcm_enc_final_vaes_avx512,
    dec_final: unproved::aes_gcm_dec_final_vaes_avx512,
};

#[repr(C, align(64))]
struct KeyStructure([u8; 640]);

#[derive(Clone, Debug)]
struct Plan {
    aad_blocks: Vec<usize>,
    data_blocks: Vec<usize>,
    is_in_place: bool,
}

impl Plan {
    fn whole() -> Self {
        Self {
            aad_blocks: Vec::new(),
            data_blocks: Vec::new(),
            is_in_place: false,
        }
    }
}

fn segments(len: usize, blocks: &[usize]) -> Vec<(usize, usize)> {
    let mut segments = Vec::new();
    let mut start = 0;
    for count in blocks {
        let end = start + count * BLOCK;
        if end >= len {
            break;
        }
        segments.push((start, end));
        start = end;
    }
    segments.push((start, len));
    segments
}

fn length(len: usize) -> i32 {
    i32::try_from(len).unwrap()
}

impl Variant {
    fn key(&self, key: &[u8]) -> Box<KeyStructure> {
        let mut structure = Box::new(KeyStructure([FILLER; 640]));
        let expanded = round_keys(key);
        structure.0[..4].copy_from_slice(&u32::try_from(key.len()).unwrap().to_ne_bytes());
        structure.0[16..16 + expanded.len()].copy_from_slice(&expanded);
        // SAFETY: The CPU has the extensions of the variant. The structure has 640 bytes at a
        // 64-byte boundary, and holds the key length and the round keys.
        unsafe { (self.precompute)(structure.0.as_mut_ptr()) };
        assert!(
            structure.0[self.key_size..]
                .iter()
                .all(|byte| *byte == FILLER)
        );
        structure
    }

    fn update(
        &self,
        direction: Direction,
        structure: &KeyStructure,
        nonce: [u8; 12],
        aad: &[u8],
        input: &[u8],
        plan: &Plan,
    ) -> (Vec<u8>, [u32; 4], [u8; BLOCK]) {
        let key = structure.0.as_ptr();
        let mut ghash_acc = [0; BLOCK];
        let aad = Guarded::new(aad);
        for (start, end) in segments(aad.len, &plan.aad_blocks) {
            // SAFETY: The CPU has the extensions of the variant, and `key` is a structure the
            // precompute routine filled. The segment lies in the mapping of `aad`.
            unsafe {
                (self.aad_update)(
                    key,
                    ghash_acc.as_mut_ptr(),
                    aad.start.add(start),
                    length(end - start),
                );
            }
        }
        let word = |at: usize| u32::from_be_bytes(nonce[at..at + 4].try_into().unwrap());
        let mut le_ctr = [2, word(8), word(4), word(0)];
        let source = Guarded::new(input);
        let target = Guarded::new(&vec![FILLER; input.len()]);
        let routine = match direction {
            Direction::Encrypt => self.enc_update,
            Direction::Decrypt => self.dec_update,
        };
        let destination = if plan.is_in_place {
            source.start
        } else {
            target.start
        };
        for (start, end) in segments(input.len(), &plan.data_blocks) {
            // SAFETY: As above. The segment lies in the mappings of the source and of the
            // destination. The two are one buffer or two distinct ones.
            unsafe {
                routine(
                    key,
                    le_ctr.as_ptr(),
                    ghash_acc.as_mut_ptr(),
                    source.start.add(start),
                    destination.add(start),
                    length(end - start),
                );
            }
            le_ctr[0] = le_ctr[0].wrapping_add(u32::try_from((end - start) / BLOCK).unwrap());
        }
        let output = if plan.is_in_place { source } else { target };
        (output.to_vec(), le_ctr, ghash_acc)
    }

    fn seal(
        &self,
        structure: &KeyStructure,
        nonce: [u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        plan: &Plan,
    ) -> (Vec<u8>, [u8; BLOCK]) {
        let (ciphertext, le_ctr, mut ghash_acc) =
            self.update(Direction::Encrypt, structure, nonce, aad, plaintext, plan);
        // SAFETY: The CPU has the extensions of the variant, `le_ctr` has four words and
        // `ghash_acc` 16 bytes.
        unsafe {
            (self.enc_final)(
                structure.0.as_ptr(),
                le_ctr.as_ptr(),
                ghash_acc.as_mut_ptr(),
                u64::try_from(aad.len()).unwrap(),
                u64::try_from(plaintext.len()).unwrap(),
            );
        }
        (ciphertext, ghash_acc)
    }

    fn open(
        &self,
        structure: &KeyStructure,
        nonce: [u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        plan: &Plan,
    ) -> (Vec<u8>, bool) {
        let (plaintext, le_ctr, ghash_acc) =
            self.update(Direction::Decrypt, structure, nonce, aad, ciphertext, plan);
        let mut expected = [FILLER; BLOCK];
        expected[..tag.len()].copy_from_slice(tag);
        let expected = Guarded::new(&expected);
        // SAFETY: As in `seal`. `expected` has 16 bytes, and its first `tag.len()`, 4 to
        // 16, are the tag.
        let is_valid = unsafe {
            (self.dec_final)(
                structure.0.as_ptr(),
                le_ctr.as_ptr(),
                ghash_acc.as_ptr(),
                u64::try_from(aad.len()).unwrap(),
                u64::try_from(ciphertext.len()).unwrap(),
                expected.start,
                length(tag.len()),
            )
        };
        (plaintext, is_valid)
    }

    fn check(
        &self,
        key: &[u8],
        nonce: [u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        tag_len: usize,
        plan: &Plan,
    ) -> Result<(), TestCaseError> {
        let (ciphertext, tag) = expected(key, &nonce, aad, plaintext);
        let structure = self.key(key);
        let sealed = self.seal(&structure, nonce, aad, plaintext, plan);
        prop_assert_eq!(&sealed, &(ciphertext.clone(), tag));
        let tag = &tag[..tag_len];
        let opened = self.open(&structure, nonce, aad, &ciphertext, tag, plan);
        prop_assert_eq!(opened, (plaintext.to_vec(), true));
        let mut modified = tag.to_vec();
        modified[tag_len - 1] ^= 0x80;
        let (_, is_valid) = self.open(&structure, nonce, aad, &ciphertext, &modified, plan);
        prop_assert!(!is_valid);
        if let Some(last) = aad.len().checked_sub(1) {
            let mut modified = aad.to_vec();
            modified[last] ^= 1;
            let (_, is_valid) = self.open(&structure, nonce, &modified, &ciphertext, tag, plan);
            prop_assert!(!is_valid);
        }
        Ok(())
    }

    fn wycheproof(&self, key_bits: u64) -> (usize, usize) {
        let (mut valid, mut invalid) = (0, 0);
        for (group, test) in wycheproof_tests(key_bits) {
            if group["ivSize"] != 96 {
                continue;
            }
            let [key, iv, aad, msg, ct, tag] =
                ["key", "iv", "aad", "msg", "ct", "tag"].map(|name| field(&test, name));
            let nonce = iv.try_into().unwrap();
            let structure = self.key(&key);
            let plan = Plan::whole();
            let sealed = self.seal(&structure, nonce, &aad, &msg, &plan);
            let opened = self.open(&structure, nonce, &aad, &ct, &tag, &plan);
            match test["result"].as_str().unwrap() {
                "valid" => {
                    assert_eq!((sealed.0, &sealed.1[..]), (ct, &tag[..]), "{test}");
                    assert_eq!(opened, (msg, true), "{test}");
                    valid += 1;
                }
                "invalid" => {
                    assert!(!opened.1, "{test}");
                    invalid += 1;
                }
                result => panic!("unexpected result {result}"),
            }
        }
        (valid, invalid)
    }

    fn nist(&self, file: &str) -> (usize, usize) {
        let (mut accepted, mut rejected) = (0, 0);
        for record in records(file) {
            if record["IVlen"] != "96" {
                continue;
            }
            let bytes = |name| hex::decode(record[name]).unwrap();
            let [key, iv, aad, ct, tag] = ["Key", "IV", "AAD", "CT", "Tag"].map(bytes);
            let nonce = iv.try_into().unwrap();
            let structure = self.key(&key);
            let plan = Plan::whole();
            let (output, is_valid) = self.open(&structure, nonce, &aad, &ct, &tag, &plan);
            if record.contains_key("FAIL") {
                assert!(!is_valid, "{record:?}");
                rejected += 1;
                continue;
            }
            let pt = bytes("PT");
            assert_eq!((&output, is_valid), (&pt, true), "{record:?}");
            let (output, computed) = self.seal(&structure, nonce, &aad, &pt, &plan);
            assert_eq!(
                (output, &computed[..tag.len()]),
                (ct, &tag[..]),
                "{record:?}"
            );
            accepted += 1;
        }
        (accepted, rejected)
    }
}

fn field(test: &Value, name: &str) -> Vec<u8> {
    hex::decode(test[name].as_str().unwrap()).unwrap()
}

fn wycheproof_tests(key_bits: u64) -> Vec<(Value, Value)> {
    let file: Value = serde_json::from_str(include_str!("vectors/aes_gcm_test.json")).unwrap();
    let mut tests = Vec::new();
    for group in file["testGroups"].as_array().unwrap() {
        assert_eq!(group["tagSize"], 128);
        if group["keySize"] != key_bits {
            continue;
        }
        for test in group["tests"].as_array().unwrap() {
            tests.push((group.clone(), test.clone()));
        }
    }
    tests
}

fn records(file: &str) -> Vec<HashMap<&str, &str>> {
    let mut group = HashMap::new();
    let mut records: Vec<HashMap<&str, &str>> = Vec::new();
    for line in file.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let (name, value) = header.strip_suffix(']').unwrap().split_once(" = ").unwrap();
            group.insert(name, value);
        } else if line == "FAIL" {
            records.last_mut().unwrap().insert(line, "");
        } else {
            let (name, value) = line.split_once(" =").unwrap();
            if name == "Count" {
                records.push(group.clone());
            }
            records.last_mut().unwrap().insert(name, value.trim());
        }
    }
    records
}

struct Vale {
    bits: usize,
    key_expansion: KeySetup,
    keyhash_init: KeySetup,
    encrypt: ValeGcm,
    decrypt: ValeGcm,
}

const VALE128: Vale = Vale {
    bits: 128,
    key_expansion: raw::aes128_key_expansion,
    keyhash_init: raw::aes128_keyhash_init,
    encrypt: raw::gcm128_encrypt_opt,
    decrypt: raw::gcm128_decrypt_opt,
};

const VALE256: Vale = Vale {
    bits: 256,
    key_expansion: raw::aes256_key_expansion,
    keyhash_init: raw::aes256_keyhash_init,
    encrypt: raw::gcm256_encrypt_opt,
    decrypt: raw::gcm256_decrypt_opt,
};

struct ValeKey {
    round_keys: [u8; 240],
    hkeys: [u8; 128],
}

#[derive(Clone, Copy)]
struct Message<'a> {
    nonce: &'a [u8],
    aad: &'a [u8],
    data: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
struct Split {
    sixes: usize,
    is_in_place: bool,
    shares_j0: bool,
    filler: u8,
}

impl Split {
    fn evercrypt(len: usize) -> Self {
        let sixes = len / (6 * BLOCK) * 6;
        Self {
            sixes: if sixes >= 18 { sixes } else { 0 },
            is_in_place: false,
            shares_j0: true,
            filler: 0,
        }
    }
}

fn has_vale_cpu() -> bool {
    let is_available = AesNiAvxMovbe::detect().is_some();
    if !is_available {
        skip("the Vale routines", "AES-NI, PCLMULQDQ, AVX or MOVBE");
    }
    is_available
}

fn padded(tail: &[u8], filler: u8) -> [u8; BLOCK] {
    let mut block = [filler; BLOCK];
    block[..tail.len()].copy_from_slice(tail);
    block
}

impl Vale {
    fn of(key: &[u8]) -> &'static Self {
        match key.len() {
            16 => &VALE128,
            _ => &VALE256,
        }
    }

    fn key(&self, key: &[u8]) -> ValeKey {
        assert_eq!(key.len() * 8, self.bits);
        let input = Guarded::new(key);
        let mut expanded = ValeKey {
            round_keys: [FILLER; 240],
            hkeys: [FILLER; 128],
        };
        let size = if self.bits == 128 { 176 } else { 240 };
        // SAFETY: The CPU has the extensions of the Vale routines. The key has 16 or 32 bytes,
        // the round keys have room for 240 bytes and the table for 128, and none overlaps.
        unsafe {
            let _ = (self.key_expansion)(input.start, expanded.round_keys.as_mut_ptr());
            let _ = (self.keyhash_init)(
                expanded.round_keys.as_mut_ptr(),
                expanded.hkeys.as_mut_ptr(),
            );
        }
        assert_eq!(expanded.round_keys[..size], round_keys(key));
        assert!(expanded.round_keys[size..].iter().all(|b| *b == FILLER));
        expanded
    }

    fn crypt(
        &self,
        direction: Direction,
        key: &mut ValeKey,
        message: Message<'_>,
        tag: &mut [u8; BLOCK],
        split: Split,
    ) -> (Vec<u8>, u64) {
        let Message {
            nonce,
            aad,
            data: input,
        } = message;
        let count = |len: usize| u64::try_from(len).unwrap();
        let (iv, iv_tail) = nonce.split_at(nonce.len() / BLOCK * BLOCK);
        let iv = Guarded::new(iv);
        let mut iv_extra = padded(iv_tail, split.filler);
        let mut j0 = [0; BLOCK];
        let j0_b = if split.shares_j0 {
            iv_extra.as_mut_ptr()
        } else {
            j0.as_mut_ptr()
        };
        // SAFETY: The CPU has the extensions of the Vale routines. `iv` holds the whole blocks
        // of the nonce and `iv_extra` its remaining bytes in a 16-byte block. The table is the
        // one `keyhash_init` wrote, and `j0_b` is `iv_extra` or a distinct 16-byte block.
        unsafe {
            let _ = raw::compute_iv_stdcall(
                iv.start,
                count(nonce.len()),
                count(nonce.len() / BLOCK),
                j0_b,
                iv_extra.as_mut_ptr(),
                key.hkeys.as_mut_ptr(),
            );
        }
        let (auth, auth_tail) = aad.split_at(aad.len() / BLOCK * BLOCK);
        let auth = Guarded::new(auth);
        let mut abytes = padded(auth_tail, split.filler);
        let whole = input.len() / BLOCK * BLOCK;
        let (blocks, tail) = input.split_at(whole);
        let mut inout = padded(tail, split.filler);
        let first = split.sixes * BLOCK;
        let source = Guarded::new(blocks);
        let target = Guarded::new(&vec![FILLER; whole]);
        let destination = if split.is_in_place {
            source.start
        } else {
            target.start
        };
        let mut scratch = [0; 144];
        let routine = match direction {
            Direction::Encrypt => self.encrypt,
            Direction::Decrypt => self.decrypt,
        };
        // SAFETY: The CPU has the extensions of the Vale routines. The round keys, the table
        // and the counter block come from the routines above. The first `split.sixes` blocks
        // and the remaining whole blocks lie in the mappings of the source and the
        // destination. The two are one buffer or two distinct ones. The tail, the tail of the
        // additional data, the scratch space and the tag are distinct local buffers of 16,
        // 16, 144 and 16 bytes.
        let result = unsafe {
            routine(
                auth.start,
                count(aad.len()),
                count(aad.len() / BLOCK),
                key.round_keys.as_mut_ptr(),
                j0_b,
                key.hkeys.as_mut_ptr(),
                abytes.as_mut_ptr(),
                source.start,
                destination,
                count(split.sixes),
                source.start.add(first),
                destination.add(first),
                count(whole / BLOCK - split.sixes),
                inout.as_mut_ptr(),
                count(input.len()),
                scratch.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        let output = if split.is_in_place { source } else { target };
        let mut output = output.to_vec();
        output.extend(&inout[..tail.len()]);
        (output, result)
    }

    fn seal(
        &self,
        key: &mut ValeKey,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        split: Split,
    ) -> (Vec<u8>, [u8; BLOCK]) {
        let mut tag = [0; BLOCK];
        let message = Message {
            nonce,
            aad,
            data: plaintext,
        };
        let (ciphertext, _) = self.crypt(Direction::Encrypt, key, message, &mut tag, split);
        (ciphertext, tag)
    }

    fn open(
        &self,
        key: &mut ValeKey,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: [u8; BLOCK],
        split: Split,
    ) -> (Vec<u8>, bool) {
        let mut expected = tag;
        let message = Message {
            nonce,
            aad,
            data: ciphertext,
        };
        let (plaintext, result) =
            self.crypt(Direction::Decrypt, key, message, &mut expected, split);
        assert_eq!(expected, tag);
        (plaintext, result == 0)
    }

    fn wycheproof(&self) -> (usize, usize) {
        let (mut valid, mut invalid) = (0, 0);
        for (group, test) in wycheproof_tests(u64::try_from(self.bits).unwrap()) {
            if group["ivSize"] == 0 {
                continue;
            }
            let [key, iv, aad, msg, ct, tag] =
                ["key", "iv", "aad", "msg", "ct", "tag"].map(|name| field(&test, name));
            let tag: [u8; BLOCK] = tag.try_into().unwrap();
            let mut expanded = self.key(&key);
            let split = Split::evercrypt(msg.len());
            let sealed = self.seal(&mut expanded, &iv, &aad, &msg, split);
            let opened = self.open(&mut expanded, &iv, &aad, &ct, tag, split);
            match test["result"].as_str().unwrap() {
                "valid" => {
                    assert_eq!(sealed, (ct, tag), "{test}");
                    assert_eq!(opened, (msg, true), "{test}");
                    valid += 1;
                }
                "invalid" => {
                    assert!(!opened.1, "{test}");
                    invalid += 1;
                }
                result => panic!("unexpected result {result}"),
            }
        }
        (valid, invalid)
    }

    fn nist(&self, file: &str) -> (usize, usize, usize) {
        let (mut accepted, mut rejected, mut skipped) = (0, 0, 0);
        for record in records(file) {
            let bytes = |name| hex::decode(record[name]).unwrap();
            let [key, iv, aad, ct, tag] = ["Key", "IV", "AAD", "CT", "Tag"].map(bytes);
            let mut expanded = self.key(&key);
            let split = Split::evercrypt(ct.len());
            let full: Result<[u8; BLOCK], _> = tag.clone().try_into();
            if record.contains_key("FAIL") {
                let Ok(tag) = full else {
                    skipped += 1;
                    continue;
                };
                let (_, is_valid) = self.open(&mut expanded, &iv, &aad, &ct, tag, split);
                assert!(!is_valid, "{record:?}");
                rejected += 1;
                continue;
            }
            let pt = bytes("PT");
            let (output, computed) = self.seal(&mut expanded, &iv, &aad, &pt, split);
            assert_eq!(
                (output, &computed[..tag.len()]),
                (ct.clone(), &tag[..]),
                "{record:?}"
            );
            let opened = self.open(&mut expanded, &iv, &aad, &ct, computed, split);
            assert_eq!(opened, (pt, true), "{record:?}");
            accepted += 1;
        }
        (accepted, rejected, skipped)
    }
}

fn data() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => select(LENGTHS.to_vec()),
        1 => 0..1100usize,
    ]
    .prop_flat_map(|len| vec(any::<u8>(), len))
}

fn key() -> impl Strategy<Value = Vec<u8>> {
    select(vec![16usize, 24, 32]).prop_flat_map(|len| vec(any::<u8>(), len))
}

fn plan() -> impl Strategy<Value = Plan> {
    (vec(0..20usize, 0..4), vec(0..20usize, 0..4), any::<bool>()).prop_map(
        |(aad_blocks, data_blocks, is_in_place)| Plan {
            aad_blocks,
            data_blocks,
            is_in_place,
        },
    )
}

fn split(len: usize) -> impl Strategy<Value = Split> {
    let groups = len / (6 * BLOCK);
    let sixes = if groups >= 3 {
        prop_oneof![Just(0), (3..=groups).prop_map(|groups| groups * 6)].boxed()
    } else {
        Just(0).boxed()
    };
    (sixes, any::<bool>(), any::<bool>(), any::<u8>()).prop_map(
        |(sixes, is_in_place, shares_j0, filler)| Split {
            sixes,
            is_in_place,
            shares_j0,
            filler,
        },
    )
}

macro_rules! linux_tests {
    ($module:ident, $variant:expr) => {
        mod $module {
            use super::*;

            fn variant() -> Option<&'static Variant> {
                let variant: &'static Variant = &$variant;
                let is_available = (variant.is_available)();
                if !is_available {
                    skip(variant.routines, variant.extensions);
                }
                is_available.then_some(variant)
            }

            #[test]
            fn computes_the_wycheproof_vectors() {
                let Some(variant) = variant() else { return };
                assert_eq!(variant.wycheproof(128), (40, 27));
                assert_eq!(variant.wycheproof(192), (37, 27));
                assert_eq!(variant.wycheproof(256), (39, 27));
            }

            #[test]
            fn computes_the_nist_vectors_for_aes128() {
                let Some(variant) = variant() else { return };
                let file = include_str!("vectors/nist/gcmDecrypt128.rsp");
                assert_eq!(variant.nist(file), (1262, 1363));
            }

            #[test]
            fn computes_the_nist_vectors_for_aes256() {
                let Some(variant) = variant() else { return };
                let file = include_str!("vectors/nist/gcmDecrypt256.rsp");
                assert_eq!(variant.nist(file), (1308, 1317));
            }

            proptest! {
                #[test]
                fn agrees_with_the_aes_gcm_crate(
                    key in key(),
                    nonce in any::<[u8; 12]>(),
                    aad in data(),
                    plaintext in data(),
                    tag_len in 4..=16usize,
                    plan in plan(),
                ) {
                    let Some(variant) = variant() else { return Ok(()) };
                    variant.check(&key, nonce, &aad, &plaintext, tag_len, &plan)?;
                }
            }
        }
    };
}

#[test]
fn variants_this_cpu_runs_are_listed() {
    let variants = [&AESNI, &AESNI_AVX, &VAES_AVX2, &VAES_AVX512];
    for variant in variants {
        let state = if (variant.is_available)() {
            "runs"
        } else {
            "cannot run"
        };
        println!("{}: {state}", variant.routines);
    }
    let state = if AesNiAvxMovbe::detect().is_some() {
        "run"
    } else {
        "cannot run"
    };
    println!("the Vale routines: {state}");
}

linux_tests!(aesni, AESNI);
linux_tests!(aesni_avx, AESNI_AVX);
linux_tests!(vaes_avx2, VAES_AVX2);
linux_tests!(vaes_avx512, VAES_AVX512);

#[test]
fn vale_gcm128_computes_the_wycheproof_vectors() {
    if has_vale_cpu() {
        assert_eq!(VALE128.wycheproof(), (79, 27));
    }
}

#[test]
fn vale_gcm256_computes_the_wycheproof_vectors() {
    if has_vale_cpu() {
        assert_eq!(VALE256.wycheproof(), (76, 27));
    }
}

#[test]
fn vale_gcm128_computes_the_nist_vectors() {
    if has_vale_cpu() {
        let file = include_str!("vectors/nist/gcmDecrypt128.rsp");
        assert_eq!(VALE128.nist(file), (3864, 590, 3421));
    }
}

#[test]
fn vale_gcm256_computes_the_nist_vectors() {
    if has_vale_cpu() {
        let file = include_str!("vectors/nist/gcmDecrypt256.rsp");
        assert_eq!(VALE256.nist(file), (3956, 566, 3353));
    }
}

proptest! {
    #[test]
    fn vale_agrees_with_the_aes_gcm_crate(
        key in select(vec![16usize, 32]).prop_flat_map(|len| vec(any::<u8>(), len)),
        nonce in select(vec![1usize, 8, 12, 13, 16, 17, 32, 33])
            .prop_flat_map(|len| vec(any::<u8>(), len)),
        aad in data(),
        (plaintext, split) in data().prop_flat_map(|data| {
            let split = split(data.len());
            (Just(data), split)
        }),
    ) {
        if !has_vale_cpu() {
            return Ok(());
        }
        let (ciphertext, tag) = expected(&key, &nonce, &aad, &plaintext);
        let vale = Vale::of(&key);
        let mut expanded = vale.key(&key);
        let sealed = vale.seal(&mut expanded, &nonce, &aad, &plaintext, split);
        prop_assert_eq!(&sealed, &(ciphertext.clone(), tag));
        let opened = vale.open(&mut expanded, &nonce, &aad, &ciphertext, tag, split);
        prop_assert_eq!(opened, (plaintext, true));
        let mut modified = tag;
        modified[15] ^= 1;
        let (_, is_valid) = vale.open(&mut expanded, &nonce, &aad, &ciphertext, modified, split);
        prop_assert!(!is_valid);
    }
}
