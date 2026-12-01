//! Production DPAPI Machine-Specific Key Protection Foundation (Phase 3B).
//!
//! Security & lifecycle invariants:
//! 1. Restrictive administrator-controlled storage (verified via `StorageAclChecker`:
//!    privileged owner, zero non-admin allow permissions, `SE_DACL_PROTECTED`, zero reparse points).
//! 2. Zero plaintext key material in logs, CLI arguments, error messages, or exported reports
//!    (wrapped in zeroizing `SecretKey32` with redacted `Debug`).
//! 3. **NO SILENT REGENERATION:** If an existing recovery key file is missing, unreadable,
//!    corrupted, or fails DPAPI decryption / fingerprint verification, `KeyStore` FAILS CLOSED
//!    and preserves all existing recovery journals, seals, and snapshots untouched.
//! 4. Host safety: Host unit/integration tests use isolated fixtures with `MockDpapiProvider`
//!    and `MockStorageAclChecker`; real `WindowsDpapiProvider` (`crypt32!CryptProtectData`
//!    with `CRYPTPROTECT_LOCAL_MACHINE`) is exercised only in an approved disposable Windows VM.

use crate::{
    crypto::{
        constant_time_eq, fill_random, from_hex, sha256_hex, to_hex, zeroize_bytes, SecretKey32,
    },
    restore_point::BilingualError,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub const KEY_FILE_NAME: &str = "recovery-key.v1.dpapi";
pub const HOST_CANARY_VISUAL_ANIMATION_RESOURCE: &str = "visual.animation";
pub const HOST_CANARY_APPROVAL_PHRASE: &str = "APPROVE-HOST-VISUAL-ANIMATION-ONLY";
pub const HOST_CANARY_ENV_VAR: &str = "PCDX_HOST_CANARY_VISUAL_ANIMATION";
pub const HOST_CANARY_ENV_VALUE: &str = "YES_SINGLE_LOW_RISK_TEST";
const KEY_RECORD_VERSION: u8 = 1;
const DPAPI_SCOPE_LOCAL_MACHINE: &str = "LocalMachine";
const DPAPI_ENTROPY: &[u8] = b"PCDX-V7-RECOVERY-KEY-ENTROPY-V1";
const DPAPI_DESCRIPTION: &str = "PC Detective X V7 Authenticated Recovery Key";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum KeyStoreError {
    InsecureStorageAcl(BilingualError),
    AlreadyInitialized(BilingualError),
    KeyMissingMustNotRegenerate(BilingualError),
    CorruptedKeyRecord(BilingualError),
    DpapiProtectFailed(BilingualError),
    DpapiUnprotectFailed(BilingualError),
    KeyFingerprintMismatch(BilingualError),
    IoFailure(BilingualError),
}

impl KeyStoreError {
    pub fn bilingual(&self) -> &BilingualError {
        match self {
            Self::InsecureStorageAcl(m)
            | Self::AlreadyInitialized(m)
            | Self::KeyMissingMustNotRegenerate(m)
            | Self::CorruptedKeyRecord(m)
            | Self::DpapiProtectFailed(m)
            | Self::DpapiUnprotectFailed(m)
            | Self::KeyFingerprintMismatch(m)
            | Self::IoFailure(m) => m,
        }
    }
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = self.bilingual();
        write!(f, "{} / {}", msg.en, msg.ar)
    }
}

impl std::error::Error for KeyStoreError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageAclReport {
    pub non_admin_access_acl_present: bool,
    pub path: PathBuf,
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
    pub dacl_protected_from_inheritance: bool,
    pub has_reparse_point_in_path: bool,
}

impl StorageAclReport {
    pub fn is_restrictive_admin_only(&self) -> bool {
        self.owner_is_privileged
            && !self.non_admin_access_acl_present
            && !self.non_admin_write_acl_present
            && self.dacl_protected_from_inheritance
            && !self.has_reparse_point_in_path
    }
}

pub trait StorageAclChecker {
    fn create_key_file(&self, path: &Path) -> std::io::Result<std::fs::File> {
        OpenOptions::new().write(true).create_new(true).open(path)
    }
    fn inspect_storage_acl(&self, path: &Path) -> Result<StorageAclReport, KeyStoreError>;
}

pub trait DpapiProvider {
    fn protect_machine(
        &self,
        plaintext: &[u8],
        entropy: &[u8],
        description: &str,
    ) -> Result<Vec<u8>, KeyStoreError>;

    fn unprotect_machine(
        &self,
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedKeyRecord {
    version: u8,
    store_id: String,
    dpapi_scope: String,
    key_fingerprint_sha256: String,
    protected_blob_hex: String,
    record_sha256: String,
}

fn compute_record_digest(
    version: u8,
    store_id: &str,
    dpapi_scope: &str,
    key_fingerprint_sha256: &str,
    protected_blob_hex: &str,
) -> String {
    let preimage = format!(
        "PCDX_KEY_RECORD_V1:{version}|{store_id}|{dpapi_scope}|{key_fingerprint_sha256}|{protected_blob_hex}"
    );
    sha256_hex(preimage.as_bytes())
}

fn verify_acl_or_fail(path: &Path, acl: &dyn StorageAclChecker) -> Result<(), KeyStoreError> {
    let report = acl.inspect_storage_acl(path)?;
    if !report.is_restrictive_admin_only() {
        return Err(KeyStoreError::InsecureStorageAcl(BilingualError::new(
            format!(
                "Recovery key storage '{}' failed restrictive administrator ACL/reparse verification (owner_priv={}, non_admin_write={}, non_admin_access={}, dacl_protected={}, reparse={}).",
                path.display(),
                report.owner_is_privileged,
                report.non_admin_write_acl_present,
                report.non_admin_access_acl_present,
                report.dacl_protected_from_inheritance,
                report.has_reparse_point_in_path
            ),
            format!(
                "فشل التحقق من صلاحيات ACL المحصورة بالمسؤولين ومنع الروابط الرمزية لمخزن مفتاح الاسترداد «{}».",
                path.display()
            ),
        )));
    }
    Ok(())
}

/// Atomic file write + flush + replace helper for sealed key metadata.
fn write_file_atomic(
    target: &Path,
    store_id: &str,
    bytes: &[u8],
    acl: &dyn StorageAclChecker,
) -> Result<(), KeyStoreError> {
    let tmp = target.with_extension(format!("dpapi.{store_id}.tmp"));
    {
        let mut f = acl.create_key_file(&tmp).map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("Failed to create temporary key file: {e}"),
                format!("تعذّر إنشاء ملف المفتاح المؤقت: {e}"),
            ))
        })?;
        f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("Failed to flush sealed recovery key: {e}"),
                format!("تعذّر حفظ مفتاح الاسترداد المشفّر على القرص: {e}"),
            ))
        })?;
    }
    publish_new_file(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        KeyStoreError::IoFailure(BilingualError::new(
            format!("Failed to atomically place sealed recovery key: {e}"),
            format!("تعذّر استبدال ملف مفتاح الاسترداد بشكل ذري: {e}"),
        ))
    })?;
    Ok(())
}

#[cfg(not(windows))]
fn publish_new_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::hard_link(src, dst)?;
    fs::remove_file(src)
}

#[cfg(windows)]
fn publish_new_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    move_file(src, dst, false)
}

#[cfg(windows)]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    move_file(src, dst, true)
}

#[cfg(windows)]
fn move_file(src: &Path, dst: &Path, replace: bool) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_w: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_WRITE_THROUGH
                | if replace {
                    MOVEFILE_REPLACE_EXISTING
                } else {
                    0
                },
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn atomic_replace_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

#[derive(Debug)]
pub struct LoadedRecoveryKey {
    pub key: SecretKey32,
    pub store_id: String,
}

/// Manages lifecycle of the DPAPI-protected per-machine recovery HMAC key.
/// Never silently regenerates a missing or corrupted key when recovery data exists.
pub struct KeyStore;

impl KeyStore {
    /// Initialize a brand-new sealed recovery key inside an administrator-controlled directory.
    /// Fails closed if a key file, journal, seal, or engine lock already exists to guarantee
    /// existing recovery data is NEVER orphaned or silently regenerated.
    pub fn initialize_new(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
    ) -> Result<LoadedRecoveryKey, KeyStoreError> {
        verify_acl_or_fail(dir, acl)?;
        let key_path = dir.join(KEY_FILE_NAME);
        for guard in [
            KEY_FILE_NAME,
            "recovery-store.v2.meta",
            "recovery-journal.v2",
            "recovery-head.v2.seal",
            "recovery-engine.lock",
        ] {
            if dir.join(guard).exists() {
                return Err(KeyStoreError::AlreadyInitialized(BilingualError::new(
                    format!(
                        "Recovery directory already contains '{guard}'; refusing to generate or overwrite recovery key."
                    ),
                    format!(
                        "مجلد الاسترداد يحتوي بالفعل على «{guard}»؛ تم رفض توليد أو استبدال مفتاح الاسترداد حفاظاً على البيانات الحالية."
                    ),
                )));
            }
        }

        let key = SecretKey32::generate().map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("OS CSPRNG key generation failed: {e}"),
                format!("فشل توليد مفتاح التشفير عبر مولّد النظام الآمن: {e}"),
            ))
        })?;
        let mut store_id_bytes = [0u8; 16];
        fill_random(&mut store_id_bytes).map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("OS CSPRNG store_id generation failed: {e}"),
                format!("فشل توليد معرّف مخزن الاسترداد: {e}"),
            ))
        })?;
        let store_id = to_hex(&store_id_bytes);
        let key_fp = key.fingerprint_sha256_hex();

        let protected_blob =
            dpapi.protect_machine(key.as_bytes(), DPAPI_ENTROPY, DPAPI_DESCRIPTION)?;
        if protected_blob.is_empty() {
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                "DPAPI returned an empty protected blob.",
                "أعاد DPAPI كتلة مشفّرة فارغة.",
            )));
        }
        let protected_blob_hex = to_hex(&protected_blob);
        let record_sha256 = compute_record_digest(
            KEY_RECORD_VERSION,
            &store_id,
            DPAPI_SCOPE_LOCAL_MACHINE,
            &key_fp,
            &protected_blob_hex,
        );
        let record = SealedKeyRecord {
            version: KEY_RECORD_VERSION,
            store_id: store_id.clone(),
            dpapi_scope: DPAPI_SCOPE_LOCAL_MACHINE.into(),
            key_fingerprint_sha256: key_fp,
            protected_blob_hex,
            record_sha256,
        };
        let encoded = serde_json::to_vec_pretty(&record).map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("Failed to serialize sealed key metadata: {e}"),
                format!("تعذّر تسلسل بيانات المفتاح المشفّر: {e}"),
            ))
        })?;
        write_file_atomic(&key_path, &store_id, &encoded, acl)?;

        // Read back and verify round-trip unseal before declaring initialization complete.
        let verified = Self::load_existing(dir, dpapi, acl)?;
        if verified.key != key || verified.store_id != store_id {
            return Err(KeyStoreError::KeyFingerprintMismatch(BilingualError::new(
                "Sealed key round-trip verification failed.",
                "فشل التحقق من مطابقة المفتاح بعد حفظه وتشفيره.",
            )));
        }
        Ok(verified)
    }

    /// Load and authenticate an existing DPAPI-sealed recovery key.
    /// NEVER regenerates a key if missing, corrupted, or unreadable; preserves all existing files.
    pub fn load_existing(
        dir: &Path,
        dpapi: &dyn DpapiProvider,
        acl: &dyn StorageAclChecker,
    ) -> Result<LoadedRecoveryKey, KeyStoreError> {
        verify_acl_or_fail(dir, acl)?;
        let key_path = dir.join(KEY_FILE_NAME);
        if !key_path.exists() {
            return Err(KeyStoreError::KeyMissingMustNotRegenerate(
                BilingualError::new(
                    "Recovery key file is missing; refusing silent regeneration to preserve existing recovery data.",
                    "ملف مفتاح الاسترداد مفقود؛ تم رفض إعادة التوليد الصامت حفاظاً على بيانات الاسترداد القائمة.",
                ),
            ));
        }
        verify_acl_or_fail(&key_path, acl)?;

        let raw = fs::read(&key_path).map_err(|e| {
            KeyStoreError::IoFailure(BilingualError::new(
                format!("Failed to read sealed recovery key file: {e}"),
                format!("تعذّرت قراءة ملف مفتاح الاسترداد المشفّر: {e}"),
            ))
        })?;
        if raw.len() > 64 * 1024 {
            return Err(KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Sealed recovery key file exceeds safe size limit.",
                "يتجاوز حجم ملف مفتاح الاسترداد الحد الآمن.",
            )));
        }
        let rec: SealedKeyRecord = serde_json::from_slice(&raw).map_err(|_| {
            KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Sealed recovery key record is malformed or corrupted; refusing silent regeneration.",
                "سجل مفتاح الاسترداد تالف أو غير صالح؛ تم رفض إعادة التوليد الصامت.",
            ))
        })?;
        if rec.version != KEY_RECORD_VERSION
            || rec.dpapi_scope != DPAPI_SCOPE_LOCAL_MACHINE
            || rec.store_id.len() != 32
            || !rec.store_id.bytes().all(|b| b.is_ascii_hexdigit())
            || rec.key_fingerprint_sha256.len() != 64
        {
            return Err(KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Sealed recovery key metadata failed structural validation.",
                "فشل التحقق البنيوي من بيانات مفتاح الاسترداد المشفّر.",
            )));
        }
        let expected_digest = compute_record_digest(
            rec.version,
            &rec.store_id,
            &rec.dpapi_scope,
            &rec.key_fingerprint_sha256,
            &rec.protected_blob_hex,
        );
        if !constant_time_eq(
            expected_digest.to_ascii_lowercase().as_bytes(),
            rec.record_sha256.to_ascii_lowercase().as_bytes(),
        ) {
            return Err(KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Sealed recovery key file digest mismatch (tampering or corruption detected).",
                "عدم تطابق بصمة ملف مفتاح الاسترداد (تم رصد تلف أو تلاعب).",
            )));
        }
        let ciphertext = from_hex(&rec.protected_blob_hex).ok_or_else(|| {
            KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Sealed recovery key blob is not valid hexadecimal.",
                "البيانات المشفّرة لمفتاح الاسترداد ليست بصيغة ست عشرية صالحة.",
            ))
        })?;

        let mut plaintext = dpapi.unprotect_machine(&ciphertext, DPAPI_ENTROPY)?;
        let maybe_key = SecretKey32::from_slice(&plaintext);
        zeroize_bytes(&mut plaintext);

        let key = maybe_key.ok_or_else(|| {
            KeyStoreError::CorruptedKeyRecord(BilingualError::new(
                "Unsealed recovery key has unexpected length.",
                "طول مفتاح الاسترداد بعد فك التشفير غير صحيح.",
            ))
        })?;

        let actual_fp = key.fingerprint_sha256_hex();
        if !constant_time_eq(
            actual_fp.to_ascii_lowercase().as_bytes(),
            rec.key_fingerprint_sha256.to_ascii_lowercase().as_bytes(),
        ) {
            return Err(KeyStoreError::KeyFingerprintMismatch(BilingualError::new(
                "Unsealed recovery key does not match stored key fingerprint.",
                "مفتاح الاسترداد بعد فك التشفير لا يطابق البصمة المحفوظة.",
            )));
        }

        Ok(LoadedRecoveryKey {
            key,
            store_id: rec.store_id,
        })
    }
}

/// OS-verified SMBIOS/firmware hardware evidence read from `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
/// Used to ensure VM-only authorization can NEVER rely solely on caller-controlled CLI flags or env vars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareVmEvidence {
    pub system_manufacturer: String,
    pub system_product_name: String,
    pub bios_vendor: String,
    pub is_verified_hypervisor_vm: bool,
}

/// Pure classifier for SMBIOS hardware strings to distinguish known hypervisor VMs from bare-metal hosts.
pub fn is_known_hypervisor_signature(manufacturer: &str, product: &str, bios_vendor: &str) -> bool {
    let combined = format!("{manufacturer} {product} {bios_vendor}").to_ascii_lowercase();
    let hypervisor_tokens = [
        "vmware",
        "virtualbox",
        "innotek",
        "qemu",
        "kvm",
        "bochs",
        "parallels",
        "xen",
        "hyper-v",
    ];
    if hypervisor_tokens.iter().any(|t| combined.contains(t)) {
        return true;
    }
    manufacturer.to_ascii_lowercase().contains("microsoft")
        && product.to_ascii_lowercase().contains("virtual machine")
}

/// Read-only OS hardware VM detection from kernel-populated `HKLM\HARDWARE\DESCRIPTION\System\BIOS`.
/// Fails closed (`is_verified_hypervisor_vm = false`) if unavailable or on bare-metal physical hardware.
#[cfg(windows)]
pub fn detect_disposable_vm_hardware_readonly() -> HardwareVmEvidence {
    let manufacturer = win32_smbios::read_bios_reg_sz("SystemManufacturer").unwrap_or_default();
    let product = win32_smbios::read_bios_reg_sz("SystemProductName").unwrap_or_default();
    let bios_vendor = win32_smbios::read_bios_reg_sz("BIOSVendor").unwrap_or_default();
    let is_vm = is_known_hypervisor_signature(&manufacturer, &product, &bios_vendor);
    HardwareVmEvidence {
        system_manufacturer: manufacturer,
        system_product_name: product,
        bios_vendor,
        is_verified_hypervisor_vm: is_vm,
    }
}

#[cfg(not(windows))]
pub fn detect_disposable_vm_hardware_readonly() -> HardwareVmEvidence {
    HardwareVmEvidence {
        system_manufacturer: String::new(),
        system_product_name: String::new(),
        bios_vendor: String::new(),
        is_verified_hypervisor_vm: false,
    }
}

#[cfg(windows)]
mod win32_smbios {
    const HKEY_LOCAL_MACHINE: isize = -2147483646; // 0x80000002
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    pub fn read_bios_reg_sz(value_name: &str) -> Option<String> {
        let subkey: Vec<u16> = "HARDWARE\\DESCRIPTION\\System\\BIOS"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let val_w: Vec<u16> = value_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: isize = 0;
        let open_rc =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open_rc != 0 || hkey == 0 {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut cb_data: u32 = 0;
        let size_rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut cb_data,
            )
        };
        if size_rc != 0 || reg_type != REG_SZ || cb_data == 0 || cb_data > 4096 {
            unsafe {
                RegCloseKey(hkey);
            }
            return None;
        }
        let mut buf = vec![0u16; (cb_data as usize).div_ceil(2)];
        let mut actual_bytes = (buf.len() * 2) as u32;
        let read_rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_bytes,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if read_rc != 0 || reg_type != REG_SZ {
            return None;
        }
        let units = (actual_bytes as usize) / 2;
        let slice = &buf[..units.min(buf.len())];
        let trimmed = slice
            .iter()
            .copied()
            .take_while(|&c| c != 0)
            .collect::<Vec<u16>>();
        Some(String::from_utf16_lossy(&trimmed).trim().to_string())
    }
}

/// Real Windows DPAPI `CRYPTPROTECT_LOCAL_MACHINE` provider (`crypt32.dll`).
/// Never invoked by host unit tests; intended for approved disposable VM and production execution.
pub struct WindowsDpapiProvider {
    allow_live_dpapi: bool,
}

impl WindowsDpapiProvider {
    /// Safe host default: structurally refuses live DPAPI calls on the development host.
    pub fn disabled_on_host() -> Self {
        Self {
            allow_live_dpapi: false,
        }
    }

    /// Explicit opt-in for approved disposable Windows VM / production protected worker.
    pub fn with_explicit_vm_or_production_opt_in() -> Self {
        Self {
            allow_live_dpapi: true,
        }
    }

    /// Disposable-VM-only DPAPI opt-in that independently verifies OS SMBIOS hardware identity
    /// (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`) so caller-controlled CLI flags or env vars alone
    /// can NEVER unlock live DPAPI operations on a bare-metal physical host.
    pub fn for_verified_disposable_vm() -> Result<(Self, HardwareVmEvidence), KeyStoreError> {
        let hw = detect_disposable_vm_hardware_readonly();
        if !hw.is_verified_hypervisor_vm {
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                format!(
                    "BLOCKED: OS hardware SMBIOS check detected bare-metal/non-VM host (manufacturer='{}', product='{}', bios='{}'). Caller flags/env vars cannot override physical-host protection.",
                    hw.system_manufacturer, hw.system_product_name, hw.bios_vendor
                ),
                format!(
                    "ممنوع: أثبت فحص عتاد النظام (SMBIOS) أن الجهاز مضيف حقيقي وليس آلة افتراضية (الشركة='{}'، الطراز='{}'). لا يمكن للرايات أو متغيرات البيئة تجاوز حماية المضيف.",
                    hw.system_manufacturer, hw.system_product_name
                ),
            )));
        }
        Ok((
            Self {
                allow_live_dpapi: true,
            },
            hw,
        ))
    }

    /// Narrowly scoped DPAPI opt-in strictly for the explicitly approved low-risk host canary
    /// (`visual.animation` ONLY). Leaves `for_verified_disposable_vm()` and all VM-only guards
    /// completely intact and untouched.
    pub fn for_explicitly_approved_host_canary(
        resource_id: &str,
        approval_phrase: &str,
        env_token: &str,
    ) -> Result<Self, KeyStoreError> {
        if resource_id != HOST_CANARY_VISUAL_ANIMATION_RESOURCE {
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                format!(
                    "BLOCKED: Host canary DPAPI scope permits ONLY '{}', refused '{resource_id}'.",
                    HOST_CANARY_VISUAL_ANIMATION_RESOURCE
                ),
                format!(
                    "ممنوع: نطاق DPAPI لاختبار المضيف المحدود يسمح بـ '{}' فقط، وتم رفض '{resource_id}'.",
                    HOST_CANARY_VISUAL_ANIMATION_RESOURCE
                ),
            )));
        }
        if approval_phrase != HOST_CANARY_APPROVAL_PHRASE || env_token != HOST_CANARY_ENV_VALUE {
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                "BLOCKED: Host canary DPAPI operation requires exact explicit approval phrase and environment token.",
                "ممنوع: تتطلب عملية DPAPI لاختبار المضيف المحدود عبارة الموافقة ورمز التفويض الدقيقين.",
            )));
        }
        Ok(Self {
            allow_live_dpapi: true,
        })
    }
}

#[cfg(windows)]
mod win32_dpapi {
    use super::KeyStoreError;
    use crate::{crypto::zeroize_bytes, restore_point::BilingualError};
    use std::ffi::c_void;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x04;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    pub fn protect(
        plaintext: &[u8],
        entropy: &[u8],
        description: &str,
    ) -> Result<Vec<u8>, KeyStoreError> {
        let mut pt_copy = plaintext.to_vec();
        let mut ent_copy = entropy.to_vec();
        let desc_w: Vec<u16> = description
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let in_blob = DataBlob {
            cb_data: u32::try_from(pt_copy.len()).unwrap_or(0),
            pb_data: pt_copy.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: u32::try_from(ent_copy.len()).unwrap_or(0),
            pb_data: ent_copy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                desc_w.as_ptr(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zeroize_bytes(&mut pt_copy);
        if ok == 0 || out_blob.pb_data.is_null() {
            let err = unsafe { GetLastError() };
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                format!("Windows DPAPI CryptProtectData failed (win32={err})."),
                format!("فشل تشفير المفتاح عبر Windows DPAPI (رمز الخطأ {err})."),
            )));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            LocalFree(out_blob.pb_data.cast::<c_void>());
            vec
        };
        Ok(result)
    }

    pub fn unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let mut ct_copy = ciphertext.to_vec();
        let mut ent_copy = entropy.to_vec();
        let in_blob = DataBlob {
            cb_data: u32::try_from(ct_copy.len()).unwrap_or(0),
            pb_data: ct_copy.as_mut_ptr(),
        };
        let ent_blob = DataBlob {
            cb_data: u32::try_from(ent_copy.len()).unwrap_or(0),
            pb_data: ent_copy.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &ent_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            let err = unsafe { GetLastError() };
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                format!("Windows DPAPI CryptUnprotectData failed (win32={err}); refusing key regeneration."),
                format!("فشل فك تشفير المفتاح عبر Windows DPAPI (رمز الخطأ {err})؛ تم رفض إعادة توليد المفتاح."),
            )));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            zeroize_bytes(slice);
            LocalFree(out_blob.pb_data.cast::<c_void>());
            vec
        };
        Ok(result)
    }
}

impl DpapiProvider for WindowsDpapiProvider {
    fn protect_machine(
        &self,
        plaintext: &[u8],
        entropy: &[u8],
        description: &str,
    ) -> Result<Vec<u8>, KeyStoreError> {
        if !self.allow_live_dpapi {
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                "Live Windows DPAPI calls are disabled in host read-only/simulation mode.",
                "استدعاءات Windows DPAPI الحية معطّلة على الجهاز المضيف في وضع المحاكاة.",
            )));
        }
        #[cfg(windows)]
        {
            win32_dpapi::protect(plaintext, entropy, description)
        }
        #[cfg(not(windows))]
        {
            let _ = (plaintext, entropy, description);
            Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                "Windows DPAPI is only available on Windows.",
                "خدمة Windows DPAPI متاحة على نظام ويندوز فقط.",
            )))
        }
    }

    fn unprotect_machine(
        &self,
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        if !self.allow_live_dpapi {
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                "Live Windows DPAPI calls are disabled in host read-only/simulation mode.",
                "استدعاءات Windows DPAPI الحية معطّلة على الجهاز المضيف في وضع المحاكاة.",
            )));
        }
        #[cfg(windows)]
        {
            win32_dpapi::unprotect(ciphertext, entropy)
        }
        #[cfg(not(windows))]
        {
            let _ = (ciphertext, entropy);
            Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                "Windows DPAPI is only available on Windows.",
                "خدمة Windows DPAPI متاحة على نظام ويندوز فقط.",
            )))
        }
    }
}

/// Real read-only Windows storage ACL & inheritance checker (`advapi32!GetNamedSecurityInfoW`).
pub struct WindowsStorageAclChecker;

#[cfg(windows)]
mod win32_storage_acl {
    use super::{KeyStoreError, StorageAclReport};
    use crate::restore_point::BilingualError;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, path::Path};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const SE_DACL_PROTECTED: u16 = 0x1000;

    const WRITE_MASK: u32 = 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x1000_0000
        | 0x4000_0000;

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileAttributesW(lp_file_name: *const u16) -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *mut c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
    }

    // Set the protected ACL at CREATE_NEW, before writing any machine-scoped DPAPI data.
    pub fn create_private_key_file(path: &Path) -> std::io::Result<std::fs::File> {
        use std::{io, os::windows::io::FromRawHandle, ptr};
        #[repr(C)]
        struct Attributes {
            length: u32,
            descriptor: *mut c_void,
            inherit: i32,
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text: *const u16,
                revision: u32,
                sd: *mut *mut c_void,
                size: *mut u32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(
                name: *const u16,
                access: u32,
                sharing: u32,
                attributes: *const Attributes,
                disposition: u32,
                flags: u32,
                template: isize,
            ) -> isize;
        }
        let sddl: Vec<_> = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)\0".encode_utf16().collect();
        let mut sd = ptr::null_mut();
        let name = wide_z(path);
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let attr = Attributes {
                length: std::mem::size_of::<Attributes>() as u32,
                descriptor: sd,
                inherit: 0,
            };
            let raw = CreateFileW(name.as_ptr(), 0x40000000, 0, &attr, 1, 0x80, 0);
            let file = if raw == -1 {
                Err(io::Error::last_os_error())
            } else {
                Ok(std::fs::File::from_raw_handle(raw as *mut c_void))
            };
            LocalFree(sd);
            file
        }
    }

    fn wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn sid_to_string(sid: *mut c_void) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut ptr) == 0 || ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr.cast::<c_void>());
        Some(s)
    }

    fn is_privileged_sid(sid: &str) -> bool {
        matches!(
            sid,
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
    }

    fn has_reparse_in_ancestors(path: &Path) -> bool {
        let mut cur = Some(path);
        while let Some(p) = cur {
            let w = wide_z(p);
            let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
            if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
            cur = p.parent();
        }
        false
    }

    fn non_admin_grants(dacl: *mut c_void) -> (bool, bool) {
        let mut non_admin_write = false;
        let mut non_admin_access = false;
        if dacl.is_null() {
            non_admin_write = true;
        } else {
            let mut info = AclSizeInformation {
                ace_count: 0,
                acl_bytes_in_use: 0,
                acl_bytes_free: 0,
            };
            let ok = unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut AclSizeInformation).cast::<c_void>(),
                    std::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            };
            if ok == 0 {
                non_admin_write = true;
            } else {
                for i in 0..info.ace_count {
                    let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                    if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                        non_admin_write = true;
                        break;
                    }
                    let hdr = unsafe { &*(ace_ptr.cast::<AceHeader>()) };
                    if hdr.ace_type == ACCESS_ALLOWED_ACE_TYPE {
                        let ace = unsafe { &*(ace_ptr.cast::<AccessAllowedAce>()) };
                        if ace.mask != 0 {
                            let sid_ptr =
                                (&ace.sid_start as *const u32).cast_mut().cast::<c_void>();
                            let sid_str = unsafe { sid_to_string(sid_ptr) }.unwrap_or_default();
                            if !is_privileged_sid(&sid_str) {
                                non_admin_access = true;
                                non_admin_write |= ace.mask & WRITE_MASK != 0;
                            }
                        }
                    } else if hdr.ace_type != ACCESS_DENIED_ACE_TYPE
                        && hdr.ace_type != ACCESS_DENIED_CALLBACK_ACE_TYPE
                    {
                        // Fail closed on unexpected/callback/object allow ACE types.
                        non_admin_write = true;
                        break;
                    }
                }
            }
        }
        (non_admin_write, non_admin_access || non_admin_write)
    }

    pub fn inspect(path: &Path) -> Result<StorageAclReport, KeyStoreError> {
        let w = wide_z(path);
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(KeyStoreError::InsecureStorageAcl(BilingualError::new(
                format!("GetNamedSecurityInfoW failed on storage path (win32={rc})."),
                format!("فشل فحص صلاحيات ACL لمسار التخزين (رمز الخطأ {rc})."),
            )));
        }
        let owner = unsafe { sid_to_string(owner_sid) }.unwrap_or_default();
        let owner_is_privileged = is_privileged_sid(&owner);

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        let ctrl_ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) };
        let dacl_protected = ctrl_ok != 0 && (control & SE_DACL_PROTECTED) != 0;

        let (non_admin_write, non_admin_access) = non_admin_grants(dacl);
        if !sd.is_null() {
            unsafe {
                LocalFree(sd);
            }
        }
        Ok(StorageAclReport {
            path: path.to_path_buf(),
            owner_is_privileged,
            non_admin_write_acl_present: non_admin_write,
            non_admin_access_acl_present: non_admin_access,
            dacl_protected_from_inheritance: dacl_protected,
            has_reparse_point_in_path: has_reparse_in_ancestors(path),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn native_acl_distinguishes_read_grants_from_writes() {
            #[link(name = "advapi32")]
            extern "system" {
                fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text: *const u16,
                    rev: u32,
                    sd: *mut *mut c_void,
                    size: *mut u32,
                ) -> i32;
                fn GetSecurityDescriptorDacl(
                    sd: *mut c_void,
                    present: *mut i32,
                    acl: *mut *mut c_void,
                    defaulted: *mut i32,
                ) -> i32;
            }
            for (text, expected) in [
                ("D:P(A;;FA;;;SY)(A;;FA;;;BA)", (false, false)),
                ("D:P(A;;FR;;;BU)", (false, true)),
                ("D:P(A;;FW;;;BU)", (true, true)),
            ] {
                let wide: Vec<_> = text.encode_utf16().chain(Some(0)).collect();
                let mut sd = std::ptr::null_mut();
                let mut acl = std::ptr::null_mut();
                let (mut present, mut defaulted) = (0, 0);
                unsafe {
                    assert_ne!(
                        ConvertStringSecurityDescriptorToSecurityDescriptorW(
                            wide.as_ptr(),
                            1,
                            &mut sd,
                            std::ptr::null_mut()
                        ),
                        0
                    );
                    assert_ne!(
                        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted),
                        0
                    );
                    assert_ne!(present, 0);
                    let got = non_admin_grants(acl);
                    LocalFree(sd);
                    assert_eq!(got, expected);
                }
            }
            assert_eq!(non_admin_grants(std::ptr::null_mut()), (true, true));
        }
    }
}

impl StorageAclChecker for WindowsStorageAclChecker {
    #[cfg(windows)]
    fn create_key_file(&self, path: &Path) -> std::io::Result<std::fs::File> {
        win32_storage_acl::create_private_key_file(path)
    }
    fn inspect_storage_acl(&self, path: &Path) -> Result<StorageAclReport, KeyStoreError> {
        #[cfg(windows)]
        {
            win32_storage_acl::inspect(path)
        }
        #[cfg(not(windows))]
        {
            Ok(StorageAclReport {
                path: path.to_path_buf(),
                owner_is_privileged: false,
                non_admin_write_acl_present: true,
                non_admin_access_acl_present: true,
                dacl_protected_from_inheritance: false,
                has_reparse_point_in_path: false,
            })
        }
    }
}

/// Deterministic mock DPAPI provider for isolated host testing (zero OS writes).
#[derive(Debug, Clone)]
pub struct MockDpapiProvider {
    machine_secret: [u8; 32],
    pub fail_protect: bool,
    pub fail_unprotect: bool,
}

impl MockDpapiProvider {
    pub fn for_machine(machine_seed: &[u8]) -> Self {
        Self {
            machine_secret: crate::crypto::sha256(machine_seed),
            fail_protect: false,
            fail_unprotect: false,
        }
    }

    fn keystream(&self, entropy: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter: u32 = 0;
        while out.len() < len {
            let mut input = Vec::with_capacity(entropy.len() + 16);
            input.extend_from_slice(b"MOCK_DPAPI_KS:");
            input.extend_from_slice(&counter.to_le_bytes());
            input.extend_from_slice(entropy);
            let block = crate::crypto::hmac_sha256(&self.machine_secret, &input);
            out.extend_from_slice(&block);
            counter += 1;
        }
        out.truncate(len);
        out
    }

    fn tag(&self, entropy: &[u8], cipher: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(entropy.len() + cipher.len() + 16);
        input.extend_from_slice(b"MOCK_DPAPI_MAC:");
        input.extend_from_slice(entropy);
        input.push(b'|');
        input.extend_from_slice(cipher);
        crate::crypto::hmac_sha256(&self.machine_secret, &input)
    }
}

impl DpapiProvider for MockDpapiProvider {
    fn protect_machine(
        &self,
        plaintext: &[u8],
        entropy: &[u8],
        _description: &str,
    ) -> Result<Vec<u8>, KeyStoreError> {
        if self.fail_protect {
            return Err(KeyStoreError::DpapiProtectFailed(BilingualError::new(
                "Simulated DPAPI protect failure.",
                "فشل تشفير DPAPI في المحاكاة.",
            )));
        }
        let ks = self.keystream(entropy, plaintext.len());
        let cipher: Vec<u8> = plaintext.iter().zip(&ks).map(|(p, k)| p ^ k).collect();
        let mac = self.tag(entropy, &cipher);
        let mut blob = Vec::with_capacity(32 + cipher.len());
        blob.extend_from_slice(&mac);
        blob.extend_from_slice(&cipher);
        Ok(blob)
    }

    fn unprotect_machine(
        &self,
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        if self.fail_unprotect {
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                "Simulated DPAPI unprotect failure.",
                "فشل فك تشفير DPAPI في المحاكاة.",
            )));
        }
        if ciphertext.len() < 32 {
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                "Truncated DPAPI blob.",
                "بيانات DPAPI المشفّرة مبتورة.",
            )));
        }
        let (mac, cipher) = ciphertext.split_at(32);
        let expected = self.tag(entropy, cipher);
        if !constant_time_eq(mac, &expected) {
            return Err(KeyStoreError::DpapiUnprotectFailed(BilingualError::new(
                "DPAPI machine authentication failed (wrong machine key or tampered blob).",
                "فشل التحقق من هوية الجهاز في DPAPI (مفتاح جهاز مختلف أو تلاعب بالبيانات).",
            )));
        }
        let ks = self.keystream(entropy, cipher.len());
        Ok(cipher.iter().zip(&ks).map(|(c, k)| c ^ k).collect())
    }
}

/// Deterministic mock ACL checker for isolated host testing.
#[derive(Debug, Clone)]
pub struct MockStorageAclChecker {
    pub owner_is_privileged: bool,
    pub non_admin_write_acl_present: bool,
    pub dacl_protected_from_inheritance: bool,
    pub has_reparse_point_in_path: bool,
}

impl MockStorageAclChecker {
    pub fn admin_only_protected() -> Self {
        Self {
            owner_is_privileged: true,
            non_admin_write_acl_present: false,
            dacl_protected_from_inheritance: true,
            has_reparse_point_in_path: false,
        }
    }
}

impl StorageAclChecker for MockStorageAclChecker {
    fn inspect_storage_acl(&self, path: &Path) -> Result<StorageAclReport, KeyStoreError> {
        Ok(StorageAclReport {
            path: path.to_path_buf(),
            owner_is_privileged: self.owner_is_privileged,
            non_admin_write_acl_present: self.non_admin_write_acl_present,
            non_admin_access_acl_present: self.non_admin_write_acl_present,
            dacl_protected_from_inheritance: self.dacl_protected_from_inheritance,
            has_reparse_point_in_path: self.has_reparse_point_in_path,
        })
    }
}

#[cfg(test)]
mod vm_hardware_gate_tests {
    use super::*;

    #[test]
    fn non_admin_read_is_rejected_even_without_write_permission() {
        let path = Path::new("fixture");
        let mut report = MockStorageAclChecker::admin_only_protected()
            .inspect_storage_acl(path)
            .unwrap();
        assert!(report.is_restrictive_admin_only());
        report.non_admin_access_acl_present = true;
        assert!(!report.non_admin_write_acl_present);
        assert!(!report.is_restrictive_admin_only());
    }

    #[test]
    fn hypervisor_signature_classifier_distinguishes_vms_from_bare_metal() {
        assert!(is_known_hypervisor_signature(
            "VMware, Inc.",
            "VMware20,1",
            "VMware, Inc."
        ));
        assert!(is_known_hypervisor_signature(
            "Microsoft Corporation",
            "Virtual Machine",
            "Microsoft Corporation"
        ));
        assert!(is_known_hypervisor_signature(
            "innotek GmbH",
            "VirtualBox",
            "innotek GmbH"
        ));
        assert!(is_known_hypervisor_signature(
            "QEMU",
            "Standard PC",
            "SeaBIOS"
        ));
        assert!(!is_known_hypervisor_signature(
            "ASUS",
            "System Product Name",
            "American Megatrends Inc."
        ));
        assert!(!is_known_hypervisor_signature(
            "Microsoft Corporation",
            "Surface Laptop 6",
            "Microsoft Corporation"
        ));
    }

    #[test]
    fn bare_metal_host_cannot_unlock_disposable_vm_dpapi() {
        let hw = detect_disposable_vm_hardware_readonly();
        if !hw.is_verified_hypervisor_vm {
            assert!(matches!(
                WindowsDpapiProvider::for_verified_disposable_vm(),
                Err(KeyStoreError::DpapiUnprotectFailed(_))
            ));
        }
    }
}
