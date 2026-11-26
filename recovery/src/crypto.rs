//! OS-backed Cryptography (Windows CNG `bcrypt.dll`), zeroizing secret key wrapper,
//! constant-time tag verification, and OS CSPRNG helpers.
//!
//! On Windows, SHA-256, HMAC-SHA256, and CSPRNG delegate directly to Microsoft's
//! Windows Cryptography API: Next Generation (`bcrypt.dll`) rather than custom
//! hand-rolled primitives, eliminating custom crypto implementation risk while
//! adding zero third-party crate dependencies.

use std::{
    fmt,
    hint::black_box,
    ptr,
    sync::atomic::{compiler_fence, Ordering},
};

/// Returns the active cryptographic backend identifier.
pub fn crypto_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "Windows CNG (bcrypt.dll)"
    }
    #[cfg(not(windows))]
    {
        "Fallback non-Windows test stub"
    }
}

/// Overwrite sensitive memory with zeros using volatile writes + compiler fence
/// so the optimizer cannot elide key clearing.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe {
            ptr::write_volatile(b as *mut u8, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// 256-bit secret key material with redacted `Debug` formatting and automatic
/// volatile zeroization on `Drop`. Intentionally does NOT implement `Serialize`
/// or `Display` to prevent accidental plaintext key leakage into logs or reports.
#[derive(Clone)]
pub struct SecretKey32 {
    bytes: [u8; 32],
}

impl SecretKey32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        Some(Self { bytes })
    }

    pub fn generate() -> std::io::Result<Self> {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes)?;
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derive a domain-separated 256-bit subkey via OS-backed HMAC-SHA256.
    pub fn derive_subkey(&self, domain: &[u8]) -> Self {
        Self {
            bytes: hmac_sha256(&self.bytes, domain),
        }
    }

    /// Compute a non-secret verification fingerprint of this key (`SHA-256("PCDX_KEY_FP_V1:" || key)`).
    /// Safe to store in metadata for key-mismatch detection without revealing key bytes.
    pub fn fingerprint_sha256_hex(&self) -> String {
        let mut buf = [0u8; 47];
        buf[..15].copy_from_slice(b"PCDX_KEY_FP_V1:");
        buf[15..].copy_from_slice(&self.bytes);
        let fp = sha256_hex(&buf);
        zeroize_bytes(&mut buf);
        fp
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

impl PartialEq for SecretKey32 {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SecretKey32 {}

#[cfg(windows)]
mod cng {
    use std::ffi::c_void;

    const BCRYPT_ALG_HANDLE_HMAC_FLAG: u32 = 0x0000_0008;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    const SHA256_ALG_W: &[u16] = &[
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut *mut c_void,
            psz_alg_id: *const u16,
            psz_implementation: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
        fn BCryptCreateHash(
            h_algorithm: *mut c_void,
            ph_hash: *mut *mut c_void,
            pb_hash_object: *mut u8,
            cb_hash_object: u32,
            pb_secret: *const u8,
            cb_secret: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptHashData(
            h_hash: *mut c_void,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptFinishHash(
            h_hash: *mut c_void,
            pb_output: *mut u8,
            cb_output: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptDestroyHash(h_hash: *mut c_void) -> i32;
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    struct AlgGuard(*mut c_void);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    BCryptCloseAlgorithmProvider(self.0, 0);
                }
            }
        }
    }

    struct HashGuard(*mut c_void);
    impl Drop for HashGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    BCryptDestroyHash(self.0);
                }
            }
        }
    }

    fn run_cng_sha256(key: Option<&[u8]>, data: &[u8]) -> Result<[u8; 32], i32> {
        let mut alg: *mut c_void = std::ptr::null_mut();
        let flags = if key.is_some() {
            BCRYPT_ALG_HANDLE_HMAC_FLAG
        } else {
            0
        };
        let st = unsafe {
            BCryptOpenAlgorithmProvider(&mut alg, SHA256_ALG_W.as_ptr(), std::ptr::null(), flags)
        };
        if st != 0 {
            return Err(st);
        }
        let _alg_guard = AlgGuard(alg);

        // Provide a valid non-null pointer even when secret length is 0.
        let empty = [0u8; 1];
        let (sec_ptr, sec_len) = match key {
            Some([]) => (empty.as_ptr(), 0u32),
            Some(k) => {
                let len = u32::try_from(k.len()).map_err(|_| -1073741811i32)?;
                (k.as_ptr(), len)
            }
            None => (std::ptr::null(), 0u32),
        };

        let mut hash: *mut c_void = std::ptr::null_mut();
        // Passing pb_hash_object = null / cb_hash_object = 0 lets Windows 10/11 CNG manage
        // the hash object allocation safely inside bcrypt.dll.
        let st = unsafe {
            BCryptCreateHash(alg, &mut hash, std::ptr::null_mut(), 0, sec_ptr, sec_len, 0)
        };
        if st != 0 {
            return Err(st);
        }
        let _hash_guard = HashGuard(hash);

        // Stream chunks safely even for inputs larger than u32::MAX (bounded chunking).
        const CHUNK: usize = 64 * 1024 * 1024;
        for chunk in data.chunks(CHUNK) {
            let st = unsafe { BCryptHashData(hash, chunk.as_ptr(), chunk.len() as u32, 0) };
            if st != 0 {
                return Err(st);
            }
        }

        let mut out = [0u8; 32];
        let st = unsafe { BCryptFinishHash(hash, out.as_mut_ptr(), 32, 0) };
        if st != 0 {
            return Err(st);
        }
        Ok(out)
    }

    pub fn sha256(data: &[u8]) -> [u8; 32] {
        run_cng_sha256(None, data).expect("Windows CNG SHA-256 failed unexpectedly")
    }

    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        run_cng_sha256(Some(key), data).expect("Windows CNG HMAC-SHA256 failed unexpectedly")
    }

    pub fn fill_random(dest: &mut [u8]) -> std::io::Result<()> {
        let len = u32::try_from(dest.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "buffer too large")
        })?;
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                dest.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(std::io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{:08X}",
                status as u32
            )));
        }
        Ok(())
    }
}

/// Compute SHA-256 using Windows CNG (`bcrypt.dll`) on Windows.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    #[cfg(windows)]
    {
        cng::sha256(data)
    }
    #[cfg(not(windows))]
    {
        let _ = data;
        panic!("PCDX recovery cryptography requires Windows CNG");
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// Compute HMAC-SHA256 using Windows CNG (`bcrypt.dll`) on Windows.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    #[cfg(windows)]
    {
        cng::hmac_sha256(key, data)
    }
    #[cfg(not(windows))]
    {
        let _ = (key, data);
        panic!("PCDX recovery cryptography requires Windows CNG");
    }
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    to_hex(&hmac_sha256(key, data))
}

/// Constant-time slice equality hardened with `black_box` to deter compiler short-circuiting.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x) ^ black_box(y);
    }
    black_box(diff) == 0
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Fill `dest` with OS cryptographically secure random bytes (`BCryptGenRandom` on Windows).
pub fn fill_random(dest: &mut [u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        cng::fill_random(dest)
    }
    #[cfg(not(windows))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")?;
        f.read_exact(dest)
    }
}

pub fn generate_key_32() -> std::io::Result<SecretKey32> {
    SecretKey32::generate()
}

pub fn generate_nonce_hex() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    Ok(to_hex(&bytes))
}
