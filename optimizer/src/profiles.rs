//! PC DETECTIVE X V7.0 (Phase 4B) — Gaming Profiles & Safe Data-Only Export/Import Engine.
//!
//! Security & reliability invariants:
//! - Strictly data-only versioned JSON profiles (`#[serde(deny_unknown_fields)]`).
//! - Never executes imported content; rejects arbitrary commands, scripts, executable payloads,
//!   arbitrary registry paths, unsupported schema/catalog versions, duplicate keys/entries,
//!   malformed JSON, and oversized files.
//! - Never exports personal identifiers (hostname, username, SID), credentials, DPAPI keys,
//!   or protected recovery journals.
//! - Never automatically applies any profile; loading a profile only populates a `Selection`
//!   for explicit `Dry Run` preview (`crate::preview`).
//! - Never silently overwrites an existing profile during import.
//! - Uses versioned local storage (`optimizer_profiles.v1.json`) with atomic write-through
//!   replacement and non-destructive `.corrupt` backup recovery.

use crate::{
    adapters::has_executable_adapter,
    catalog::{Catalog, Category, Class, Definition, VERSION as CATALOG_VERSION},
    preview,
    scan::{observe, supported, Scan, Status},
    Preview, Selection,
};
use pcdx_recovery::{
    crypto::sha256_hex, keystore::atomic_replace_file, restore_point::BilingualError, ResourceId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub const PROFILE_FORMAT_ID: &str = "pcdx-optimizer-profile";
pub const PROFILE_SCHEMA_VERSION: u16 = 1;
pub const PROFILE_STORE_SCHEMA_VERSION: u16 = 1;
pub const PROFILE_STORE_FILE_NAME: &str = "optimizer_profiles.v1.json";

/// Maximum accepted JSON size for an exported/imported single profile (128 KiB).
pub const MAX_EXPORT_BYTES: usize = 128 * 1024;
/// Maximum accepted JSON size for the local versioned profile library store (2 MiB).
pub const MAX_STORE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of profiles stored in the library.
pub const MAX_PROFILES: usize = 128;
/// Maximum tweak entries per profile (accommodates the full expanded catalog cleanly).
pub const MAX_ENTRIES_PER_PROFILE: usize = 256;
pub const MAX_NAME_LEN: usize = 80;
pub const MAX_DESCRIPTION_LEN: usize = 400;
pub const MAX_COMPAT_NOTE_LEN: usize = 240;
pub const MAX_EDITION_LEN: usize = 64;

pub const HONEST_EXPORT_DISCLAIMER: &str =
    "Data-only PC Detective X V7 profile for review and Dry Run preview only. Never auto-applied; does not guarantee higher FPS, lower latency, or better performance.";

static PROFILE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileOrigin {
    ExamplePreset,
    Custom,
    BaselineSnapshot,
    Imported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTweakEntry {
    pub id: String,
    pub desired: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileCompatibilityMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_windows_build: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_windows_build: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_edition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizerProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub origin: ProfileOrigin,
    #[serde(default)]
    pub read_only_baseline: bool,
    pub schema_version: u16,
    pub catalog_version: u16,
    pub created_at_utc: String,
    pub updated_at_utc: String,
    pub entries: Vec<ProfileTweakEntry>,
    #[serde(default)]
    pub compatibility: ProfileCompatibilityMeta,
}

impl OptimizerProfile {
    /// Convert stored entries into a `Selection` map for the existing Dry Run preview engine.
    /// Never modifies Windows settings or triggers execution.
    pub fn to_selection(&self) -> Selection {
        let mut sel = Selection::new();
        for e in &self.entries {
            sel.insert(e.id.clone(), e.desired);
        }
        sel
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

/// Strictly data-only, versioned export/import JSON schema.
///
/// Structurally excludes any personal identifiers, hostnames, usernames, SIDs, credentials,
/// recovery keys, protected recovery journals, commands, scripts, or registry paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedProfileDocument {
    pub format: String,
    pub schema_version: u16,
    pub catalog_version: u16,
    pub profile_name: String,
    pub description: String,
    pub origin: ProfileOrigin,
    #[serde(default)]
    pub compatibility: ProfileCompatibilityMeta,
    pub entries: Vec<ProfileTweakEntry>,
    pub disclaimer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ProfileError {
    InvalidName(BilingualError),
    InvalidDescription(BilingualError),
    NameAlreadyExists(BilingualError),
    ProfileNotFound(BilingualError),
    BaselineReadOnly(BilingualError),
    ProfileLimitReached(BilingualError),
    OversizedInput(BilingualError),
    MalformedJson(BilingualError),
    DuplicateJsonKey(BilingualError),
    UnsupportedFormat(BilingualError),
    UnsupportedSchemaVersion(BilingualError),
    UnsupportedCatalogVersion(BilingualError),
    ForbiddenContent(BilingualError),
    DuplicateEntry(BilingualError),
    UnknownCatalogEntry(BilingualError),
    InvalidEntryId(BilingualError),
    TooManyEntries(BilingualError),
    IoFailure(BilingualError),
}

impl ProfileError {
    pub fn bilingual(&self) -> &BilingualError {
        match self {
            Self::InvalidName(m)
            | Self::InvalidDescription(m)
            | Self::NameAlreadyExists(m)
            | Self::ProfileNotFound(m)
            | Self::BaselineReadOnly(m)
            | Self::ProfileLimitReached(m)
            | Self::OversizedInput(m)
            | Self::MalformedJson(m)
            | Self::DuplicateJsonKey(m)
            | Self::UnsupportedFormat(m)
            | Self::UnsupportedSchemaVersion(m)
            | Self::UnsupportedCatalogVersion(m)
            | Self::ForbiddenContent(m)
            | Self::DuplicateEntry(m)
            | Self::UnknownCatalogEntry(m)
            | Self::InvalidEntryId(m)
            | Self::TooManyEntries(m)
            | Self::IoFailure(m) => m,
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.bilingual();
        write!(f, "{} / {}", m.en, m.ar)
    }
}

impl std::error::Error for ProfileError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryCompatibilityStatus {
    SupportedWithWorkerChecks,
    EligibleSimulationReady,
    EligibleAdapterUnavailable,
    ConditionalPreviewOnly,
    ProtectedBlocked,
    InformationalReadOnly,
    UnavailableOnDevice,
    UnsupportedOnWindowsBuild,
    PolicyControlled,
    AccessDenied,
    UnknownState,
    UnknownCatalogId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryCompatibilityFinding {
    pub id: String,
    pub desired: bool,
    pub name_en: String,
    pub name_ar: String,
    pub category: Option<Category>,
    pub class: Option<Class>,
    pub observed_status: Option<Status>,
    pub status: EntryCompatibilityStatus,
    pub explanation_en: String,
    pub explanation_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileCompatibilityReport {
    pub total_entries: usize,
    pub eligible_ready_count: usize,
    pub conditional_count: usize,
    pub protected_count: usize,
    pub informational_count: usize,
    pub unavailable_or_unsupported_count: usize,
    pub policy_or_access_count: usize,
    pub unknown_catalog_count: usize,
    pub build_mismatch_warning: Option<BilingualError>,
    pub findings: Vec<EntryCompatibilityFinding>,
    pub preview_issue_count: usize,
    pub preview_planned_count: usize,
    pub preview_readiness: crate::ExecutionReadiness,
}

impl ProfileCompatibilityReport {
    pub fn has_protected_entries(&self) -> bool {
        self.protected_count > 0
    }

    pub fn has_incompatible_or_unavailable(&self) -> bool {
        self.unavailable_or_unsupported_count > 0
            || self.policy_or_access_count > 0
            || self.unknown_catalog_count > 0
            || self.build_mismatch_warning.is_some()
    }

    pub fn has_any_warnings(&self) -> bool {
        self.protected_count > 0
            || self.informational_count > 0
            || self.conditional_count > 0
            || self.has_incompatible_or_unavailable()
            || self.preview_issue_count > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileDiffOnly {
    pub id: String,
    pub desired: bool,
    pub name_en: String,
    pub name_ar: String,
    pub category: Option<Category>,
    pub class: Option<Class>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileDiffValueChange {
    pub id: String,
    pub desired_a: bool,
    pub desired_b: bool,
    pub name_en: String,
    pub name_ar: String,
    pub category: Option<Category>,
    pub class: Option<Class>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileComparison {
    pub profile_a_id: String,
    pub profile_a_name: String,
    pub profile_b_id: String,
    pub profile_b_name: String,
    pub only_in_a: Vec<ProfileDiffOnly>,
    pub only_in_b: Vec<ProfileDiffOnly>,
    pub different_values: Vec<ProfileDiffValueChange>,
    pub identical_count: usize,
}

/// Reviewed import package awaiting explicit user confirmation before entering the library.
/// Never auto-applies and never silently overwrites an existing profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportReview {
    pub document: ExportedProfileDocument,
    pub compatibility: ProfileCompatibilityReport,
    pub name_collision: bool,
    pub suggested_unique_name: String,
    pub content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreLoadWarning {
    pub corrupt_backup_path: Option<PathBuf>,
    pub message: BilingualError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileStoreFile {
    schema_version: u16,
    catalog_version: u16,
    #[serde(default)]
    examples_seeded: bool,
    profiles: Vec<OptimizerProfile>,
}

/// Managed in-memory profile library with deterministic search, comparison, baseline capture,
/// and safe export/import operations.
#[derive(Debug, Clone, Default)]
pub struct ProfileLibrary {
    pub profiles: Vec<OptimizerProfile>,
    pub examples_seeded: bool,
}

impl ProfileLibrary {
    pub fn with_default_examples(now_utc: &str) -> Self {
        Self {
            profiles: default_example_profiles(now_utc),
            examples_seeded: true,
        }
    }

    pub fn get(&self, profile_id: &str) -> Option<&OptimizerProfile> {
        self.profiles.iter().find(|p| p.id == profile_id)
    }

    pub fn get_mut(&mut self, profile_id: &str) -> Option<&mut OptimizerProfile> {
        self.profiles.iter_mut().find(|p| p.id == profile_id)
    }

    pub fn name_exists(&self, candidate: &str, ignore_id: Option<&str>) -> bool {
        let norm = candidate.trim().to_lowercase();
        self.profiles
            .iter()
            .any(|p| ignore_id != Some(p.id.as_str()) && p.name.trim().to_lowercase() == norm)
    }

    pub fn suggest_unique_name(&self, base: &str) -> String {
        let clean = base.trim();
        let clean = if clean.is_empty() {
            "Imported Profile"
        } else {
            clean
        };
        if !self.name_exists(clean, None) {
            return clean.to_string();
        }
        for n in 2..=999 {
            let suffix = format!(" ({n})");
            let max_base = MAX_NAME_LEN.saturating_sub(suffix.len());
            let mut truncated: String = clean.chars().take(max_base).collect();
            truncated.push_str(&suffix);
            if !self.name_exists(&truncated, None) {
                return truncated;
            }
        }
        format!("Profile-{}", unique_short_id(clean, "fallback"))
    }

    /// Search profiles across name, description, and tweak IDs (Arabic & English case-insensitive).
    pub fn search<'a>(&'a self, query: &str) -> Vec<&'a OptimizerProfile> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.profiles.iter().collect();
        }
        self.profiles
            .iter()
            .filter(|p| {
                p.name.to_lowercase().contains(&q)
                    || p.description.to_lowercase().contains(&q)
                    || p.entries.iter().any(|e| e.id.to_lowercase().contains(&q))
            })
            .collect()
    }

    /// Create a new custom profile from the given tweak selection.
    pub fn create_custom(
        &mut self,
        name: &str,
        description: &str,
        selection: &Selection,
        catalog: &Catalog,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        self.ensure_capacity()?;
        let clean_name = validate_name(name)?;
        let clean_desc = validate_description(description)?;
        if self.name_exists(&clean_name, None) {
            return Err(ProfileError::NameAlreadyExists(BilingualError::new(
                format!("A profile named '{clean_name}' already exists."),
                format!("يوجد ملف إعدادات بالاسم «{clean_name}» بالفعل."),
            )));
        }
        let entries = selection_to_validated_entries(selection, catalog)?;
        let id = self.next_unique_id("custom", &clean_name, now_utc);
        let profile = OptimizerProfile {
            id,
            name: clean_name,
            description: clean_desc,
            origin: ProfileOrigin::Custom,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: now_utc.to_string(),
            updated_at_utc: now_utc.to_string(),
            entries,
            compatibility: ProfileCompatibilityMeta::default(),
        };
        self.profiles.push(profile.clone());
        Ok(profile)
    }

    /// Rename and/or update the description of an existing profile.
    pub fn rename(
        &mut self,
        profile_id: &str,
        new_name: &str,
        new_description: &str,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        let clean_name = validate_name(new_name)?;
        let clean_desc = validate_description(new_description)?;
        if self.name_exists(&clean_name, Some(profile_id)) {
            return Err(ProfileError::NameAlreadyExists(BilingualError::new(
                format!("Another profile named '{clean_name}' already exists."),
                format!("يوجد ملف إعدادات آخر بالاسم «{clean_name}» بالفعل."),
            )));
        }
        let Some(p) = self.get_mut(profile_id) else {
            return Err(not_found_err(profile_id));
        };
        p.name = clean_name;
        p.description = clean_desc;
        p.updated_at_utc = now_utc.to_string();
        Ok(p.clone())
    }

    /// Save updated individual tweak states into an editable profile (rejects mutating read-only baselines).
    pub fn update_entries(
        &mut self,
        profile_id: &str,
        selection: &Selection,
        catalog: &Catalog,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        let entries = selection_to_validated_entries(selection, catalog)?;
        let Some(p) = self.get_mut(profile_id) else {
            return Err(not_found_err(profile_id));
        };
        if p.read_only_baseline {
            return Err(ProfileError::BaselineReadOnly(BilingualError::new(
                "Observed baseline profiles are read-only. Duplicate the baseline to create an editable copy.",
                "ملف خط الأساس المرصود مخصص للقراءة فقط. انسخه لإنشاء نسخة مخصصة قابلة للتعديل.",
            )));
        }
        p.entries = entries;
        p.updated_at_utc = now_utc.to_string();
        Ok(p.clone())
    }

    /// Duplicate an existing profile into an editable custom copy with a distinct name and ID.
    pub fn duplicate(
        &mut self,
        profile_id: &str,
        desired_name: Option<&str>,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        self.ensure_capacity()?;
        let Some(src) = self.get(profile_id).cloned() else {
            return Err(not_found_err(profile_id));
        };
        let target_name = match desired_name {
            Some(raw) => {
                let cleaned = validate_name(raw)?;
                if self.name_exists(&cleaned, None) {
                    return Err(ProfileError::NameAlreadyExists(BilingualError::new(
                        format!("A profile named '{cleaned}' already exists."),
                        format!("يوجد ملف إعدادات بالاسم «{cleaned}» بالفعل."),
                    )));
                }
                cleaned
            }
            None => self.suggest_unique_name(&format!("{} Copy", src.name)),
        };
        let id = self.next_unique_id("custom", &target_name, now_utc);
        let copy = OptimizerProfile {
            id,
            name: target_name,
            description: src.description,
            origin: ProfileOrigin::Custom,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: now_utc.to_string(),
            updated_at_utc: now_utc.to_string(),
            entries: src.entries,
            compatibility: src.compatibility,
        };
        self.profiles.push(copy.clone());
        Ok(copy)
    }

    /// Delete a profile by ID.
    pub fn delete(&mut self, profile_id: &str) -> Result<OptimizerProfile, ProfileError> {
        let Some(pos) = self.profiles.iter().position(|p| p.id == profile_id) else {
            return Err(not_found_err(profile_id));
        };
        Ok(self.profiles.remove(pos))
    }

    /// Capture currently observed supported modifiable settings from a read-only `Scan`
    /// as a read-only baseline profile (zero Windows writes, zero PII).
    pub fn capture_baseline_from_scan(
        &mut self,
        name: Option<&str>,
        description: Option<&str>,
        catalog: &Catalog,
        scan: &Scan,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        self.ensure_capacity()?;
        let chosen_name = match name {
            Some(raw) if !raw.trim().is_empty() => {
                let cleaned = validate_name(raw)?;
                if self.name_exists(&cleaned, None) {
                    return Err(ProfileError::NameAlreadyExists(BilingualError::new(
                        format!("A profile named '{cleaned}' already exists."),
                        format!("يوجد ملف إعدادات بالاسم «{cleaned}» بالفعل."),
                    )));
                }
                cleaned
            }
            _ => self.suggest_unique_name(&format!(
                "Observed Baseline {}",
                now_utc.get(..10).unwrap_or("Snapshot")
            )),
        };
        let desc = match description {
            Some(raw) if !raw.trim().is_empty() => validate_description(raw)?,
            _ => "Read-only baseline snapshot of observed supported Windows settings captured without any modifications (zero PII)."
                .to_string(),
        };

        let mut entries = Vec::new();
        for def in catalog.values() {
            if !matches!(def.class, Class::Eligible | Class::Conditional) {
                continue;
            }
            if !supported(def, scan) {
                continue;
            }
            let obs = observe(def, scan);
            if obs.status != Status::Known {
                continue;
            }
            if let Some(current) = obs.toggle() {
                entries.push(ProfileTweakEntry {
                    id: def.id.clone(),
                    desired: current,
                });
            }
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));

        let observed_build = scan
            .get("os")
            .and_then(|o| o.rows.first())
            .and_then(|r| r.key.parse::<u32>().ok());
        let compatibility = ProfileCompatibilityMeta {
            min_windows_build: observed_build,
            max_windows_build: None,
            target_edition: Some("Windows 10/11 Client".to_string()),
            note: Some("Captured read-only baseline of supported binary settings.".to_string()),
        };

        let id = self.next_unique_id("baseline", &chosen_name, now_utc);
        let profile = OptimizerProfile {
            id,
            name: chosen_name,
            description: desc,
            origin: ProfileOrigin::BaselineSnapshot,
            read_only_baseline: true,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: now_utc.to_string(),
            updated_at_utc: now_utc.to_string(),
            entries,
            compatibility,
        };
        self.profiles.push(profile.clone());
        Ok(profile)
    }

    /// Commit an explicitly reviewed import into the library.
    /// NEVER silently overwrites an existing profile and NEVER auto-applies tweaks.
    pub fn commit_reviewed_import(
        &mut self,
        review: &ImportReview,
        chosen_name: Option<&str>,
        strip_protected_and_informational: bool,
        catalog: &Catalog,
        now_utc: &str,
    ) -> Result<OptimizerProfile, ProfileError> {
        self.ensure_capacity()?;
        let final_name = validate_name(chosen_name.unwrap_or(&review.document.profile_name))?;
        if self.name_exists(&final_name, None) {
            return Err(ProfileError::NameAlreadyExists(BilingualError::new(
                format!(
                    "Cannot import: a profile named '{final_name}' already exists. Rename the imported profile instead of overwriting."
                ),
                format!(
                    "تعذّر الاستيراد: يوجد ملف بالاسم «{final_name}» بالفعل. اختر اسماً جديداً بدلاً من الاستبدال الصامت."
                ),
            )));
        }

        let mut entries = Vec::with_capacity(review.document.entries.len());
        for entry in &review.document.entries {
            let Some(def) = catalog.get(&entry.id) else {
                return Err(ProfileError::UnknownCatalogEntry(BilingualError::new(
                    format!("Unknown tweak identifier '{}'.", entry.id),
                    format!("معرّف التحسين غير معروف في الفهرس: «{}».", entry.id),
                )));
            };
            if strip_protected_and_informational
                && matches!(def.class, Class::Protected | Class::Informational)
            {
                continue;
            }
            entries.push(entry.clone());
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));

        let id = self.next_unique_id("imported", &final_name, now_utc);
        let profile = OptimizerProfile {
            id,
            name: final_name,
            description: review.document.description.clone(),
            origin: ProfileOrigin::Imported,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: now_utc.to_string(),
            updated_at_utc: now_utc.to_string(),
            entries,
            compatibility: review.document.compatibility.clone(),
        };
        self.profiles.push(profile.clone());
        Ok(profile)
    }

    fn ensure_capacity(&self) -> Result<(), ProfileError> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(ProfileError::ProfileLimitReached(BilingualError::new(
                format!("Profile limit ({MAX_PROFILES}) reached. Delete unused profiles first."),
                format!("تم بلوغ الحد الأقصى لملفات الإعدادات ({MAX_PROFILES}). احذف ملفاً غير مستخدم أولاً."),
            )));
        }
        Ok(())
    }

    fn next_unique_id(&self, prefix: &str, seed_name: &str, now_utc: &str) -> String {
        for attempt in 0..1000u32 {
            let tag = unique_short_id(
                seed_name,
                &format!("{now_utc}:{attempt}:{}", self.profiles.len()),
            );
            let id = format!("{prefix}.{tag}");
            if !self.profiles.iter().any(|p| p.id == id) {
                return id;
            }
        }
        format!(
            "{prefix}.{}",
            PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }
}

/// Optional editable example profiles (Competitive Gaming, Streaming & Gaming, Daily Use).
/// Never auto-applied and never claiming guaranteed performance gains.
pub fn default_example_profiles(now_utc: &str) -> Vec<OptimizerProfile> {
    let ts = now_utc.to_string();
    vec![
        OptimizerProfile {
            id: "example.competitive-gaming".to_string(),
            name: "Competitive Gaming (Example)".to_string(),
            description: "Optional editable example profile for Dry Run review focusing on reduced visual/background distractions. Does not guarantee higher FPS or lower latency; never auto-applied."
                .to_string(),
            origin: ProfileOrigin::ExamplePreset,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: ts.clone(),
            updated_at_utc: ts.clone(),
            entries: vec![
                ProfileTweakEntry {
                    id: "power.balanced".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "power.performance".to_string(),
                    desired: true,
                },
                ProfileTweakEntry {
                    id: "reg.appcaptureenabled".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "reg.gamedvr-enabled".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "task.dmclient".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "visual.animation".to_string(),
                    desired: false,
                },
            ],
            compatibility: ProfileCompatibilityMeta {
                min_windows_build: Some(19045),
                max_windows_build: None,
                target_edition: Some("Windows 10/11 Client".to_string()),
                note: Some("Example preset: review compatibility and Dry Run issues before any future use.".to_string()),
            },
        },
        OptimizerProfile {
            id: "example.streaming-gaming".to_string(),
            name: "Streaming & Gaming (Example)".to_string(),
            description: "Optional editable example profile pairing Balanced power with disabled optional prompts for Dry Run review. Does not guarantee better performance; never auto-applied."
                .to_string(),
            origin: ProfileOrigin::ExamplePreset,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: ts.clone(),
            updated_at_utc: ts.clone(),
            entries: vec![
                ProfileTweakEntry {
                    id: "power.balanced".to_string(),
                    desired: true,
                },
                ProfileTweakEntry {
                    id: "privacy.advertising".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "reg.gamedvr-enabled".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "visual.animation".to_string(),
                    desired: false,
                },
            ],
            compatibility: ProfileCompatibilityMeta {
                min_windows_build: Some(19045),
                max_windows_build: None,
                target_edition: Some("Windows 10/11 Client".to_string()),
                note: Some("Example preset: keeps Balanced power plan while testing optional visual/capture settings.".to_string()),
            },
        },
        OptimizerProfile {
            id: "example.daily-use".to_string(),
            name: "Daily Use (Example)".to_string(),
            description: "Optional editable example profile keeping standard window animations and Balanced power for everyday review. Does not guarantee performance changes; never auto-applied."
                .to_string(),
            origin: ProfileOrigin::ExamplePreset,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: ts.clone(),
            updated_at_utc: ts.clone(),
            entries: vec![
                ProfileTweakEntry {
                    id: "power.balanced".to_string(),
                    desired: true,
                },
                ProfileTweakEntry {
                    id: "privacy.advertising".to_string(),
                    desired: false,
                },
                ProfileTweakEntry {
                    id: "visual.animation".to_string(),
                    desired: true,
                },
            ],
            compatibility: ProfileCompatibilityMeta {
                min_windows_build: Some(19045),
                max_windows_build: None,
                target_edition: Some("Windows 10/11 Client".to_string()),
                note: Some("Example preset: conservative everyday desktop reference for preview only.".to_string()),
            },
        },
        OptimizerProfile {
            id: "example.safe-to-turn-off".to_string(),
            name: "Safe to Turn Off (Unnecessary Clutter)".to_string(),
            description: "Curated zero-regret preset disabling Windows ads, pop-up tips, Bing Start search, Widgets, Copilot clutter, and telemetry nags without touching games, Defender, Xbox, or Windows Updates. Does not guarantee higher FPS; never auto-applied."
                .to_string(),
            origin: ProfileOrigin::ExamplePreset,
            read_only_baseline: false,
            schema_version: PROFILE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            created_at_utc: ts.clone(),
            updated_at_utc: ts,
            entries: vec![
                ProfileTweakEntry { id: "background.widgets".to_string(), desired: false },
                ProfileTweakEntry { id: "gaming.gamebar-tips".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.advertising".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.app-launch-tracking".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.bing-search".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.consumer-features".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.copilot-button".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.explorer-ads".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.feedback-frequency".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.lockscreen-tips".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.settings-suggestions".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.start-suggestions".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.tailored-experiences".to_string(), desired: false },
                ProfileTweakEntry { id: "privacy.welcome-experience".to_string(), desired: false },
                ProfileTweakEntry { id: "task.consolidator".to_string(), desired: false },
                ProfileTweakEntry { id: "task.dmclient".to_string(), desired: false },
                ProfileTweakEntry { id: "task.queuereporting".to_string(), desired: false },
            ],
            compatibility: ProfileCompatibilityMeta {
                min_windows_build: Some(19045),
                max_windows_build: None,
                target_edition: Some("Windows 10/11 Client".to_string()),
                note: Some("Safe zero-regret clutter cleanup — 100% reversible via Recovery.".to_string()),
            },
        },
    ]
}

/// Compare two profiles side-by-side against the catalog.
pub fn compare_profiles(
    a: &OptimizerProfile,
    b: &OptimizerProfile,
    catalog: &Catalog,
) -> ProfileComparison {
    let map_a: BTreeMap<&str, bool> = a
        .entries
        .iter()
        .map(|e| (e.id.as_str(), e.desired))
        .collect();
    let map_b: BTreeMap<&str, bool> = b
        .entries
        .iter()
        .map(|e| (e.id.as_str(), e.desired))
        .collect();
    let all_ids: BTreeSet<&str> = map_a.keys().chain(map_b.keys()).copied().collect();

    let mut only_in_a = Vec::new();
    let mut only_in_b = Vec::new();
    let mut different_values = Vec::new();
    let mut identical_count = 0usize;

    for id in all_ids {
        let def = catalog.get(id);
        let (name_en, name_ar, category, class) = def_labels(id, def);
        match (map_a.get(id).copied(), map_b.get(id).copied()) {
            (Some(va), None) => only_in_a.push(ProfileDiffOnly {
                id: id.to_string(),
                desired: va,
                name_en,
                name_ar,
                category,
                class,
            }),
            (None, Some(vb)) => only_in_b.push(ProfileDiffOnly {
                id: id.to_string(),
                desired: vb,
                name_en,
                name_ar,
                category,
                class,
            }),
            (Some(va), Some(vb)) if va != vb => different_values.push(ProfileDiffValueChange {
                id: id.to_string(),
                desired_a: va,
                desired_b: vb,
                name_en,
                name_ar,
                category,
                class,
            }),
            (Some(_), Some(_)) => identical_count += 1,
            (None, None) => {}
        }
    }

    ProfileComparison {
        profile_a_id: a.id.clone(),
        profile_a_name: a.name.clone(),
        profile_b_id: b.id.clone(),
        profile_b_name: b.name.clone(),
        only_in_a,
        only_in_b,
        different_values,
        identical_count,
    }
}

/// Analyze a profile against the compiled catalog, current read-only scan, and Dry Run preview engine.
pub fn analyze_compatibility(
    entries: &[ProfileTweakEntry],
    compatibility: &ProfileCompatibilityMeta,
    catalog: &Catalog,
    scan: Option<&Scan>,
) -> ProfileCompatibilityReport {
    let empty_scan = Scan::new();
    let scan_ref = scan.unwrap_or(&empty_scan);

    let mut sel = Selection::new();
    for e in entries {
        sel.insert(e.id.clone(), e.desired);
    }
    let dry_run: Preview = preview(catalog, scan_ref, &sel);

    let mut report = ProfileCompatibilityReport {
        total_entries: entries.len(),
        eligible_ready_count: 0,
        conditional_count: 0,
        protected_count: 0,
        informational_count: 0,
        unavailable_or_unsupported_count: 0,
        policy_or_access_count: 0,
        unknown_catalog_count: 0,
        build_mismatch_warning: None,
        findings: Vec::with_capacity(entries.len()),
        preview_issue_count: dry_run.issues.len(),
        preview_planned_count: dry_run.items.len(),
        preview_readiness: dry_run.readiness,
    };

    if let Some(obs_build) = scan_ref
        .get("os")
        .and_then(|o| o.rows.first())
        .and_then(|r| r.key.parse::<u32>().ok())
    {
        if let Some(min_b) = compatibility.min_windows_build {
            if obs_build < min_b {
                report.build_mismatch_warning = Some(BilingualError::new(
                    format!("Profile targets Windows build >= {min_b}, but this device is running build {obs_build}."),
                    format!("يستهدف هذا الملف إصدار ويندوز {min_b} أو أحدث، بينما يعمل الجهاز على البناء {obs_build}."),
                ));
            }
        }
        if let Some(max_b) = compatibility.max_windows_build {
            if obs_build > max_b {
                report.build_mismatch_warning = Some(BilingualError::new(
                    format!("Profile targets Windows build <= {max_b}, but this device is running build {obs_build}."),
                    format!("يستهدف هذا الملف إصدار ويندوز {max_b} أو أقدم، بينما يعمل الجهاز على البناء {obs_build}."),
                ));
            }
        }
    }

    for entry in entries {
        let Some(def) = catalog.get(&entry.id) else {
            report.unknown_catalog_count += 1;
            report.findings.push(EntryCompatibilityFinding {
                id: entry.id.clone(),
                desired: entry.desired,
                name_en: entry.id.clone(),
                name_ar: entry.id.clone(),
                category: None,
                class: None,
                observed_status: None,
                status: EntryCompatibilityStatus::UnknownCatalogId,
                explanation_en:
                    "Not found in the compiled catalog; blocked from preview and execution."
                        .to_string(),
                explanation_ar: "غير موجود في فهرس التحسينات المعتمد؛ محجوب من المعاينة والتنفيذ."
                    .to_string(),
            });
            continue;
        };

        let obs = observe(def, scan_ref);
        let (status, exp_en, exp_ar) = match def.class {
            Class::Protected => {
                report.protected_count += 1;
                (
                    EntryCompatibilityStatus::ProtectedBlocked,
                    "Protected Windows security/stability setting — permanently locked and blocked in Dry Run."
                        .to_string(),
                    "إعداد أمان أو استقرار محمي في ويندوز — مقفل بشكل دائم ومحجوب في المعاينة الجافة."
                        .to_string(),
                )
            }
            Class::Informational => {
                report.informational_count += 1;
                (
                    EntryCompatibilityStatus::InformationalReadOnly,
                    "Informational read-only setting — displayed for awareness and never modified."
                        .to_string(),
                    "إعداد معلوماتي للقراءة فقط — يُعرض للتوضيح ولا يُعدّل أبداً.".to_string(),
                )
            }
            Class::Conditional | Class::Eligible => match obs.status {
                Status::Unsupported => {
                    report.unavailable_or_unsupported_count += 1;
                    (
                        EntryCompatibilityStatus::UnsupportedOnWindowsBuild,
                        "Unsupported on the currently detected Windows build or hardware."
                            .to_string(),
                        "غير مدعوم على إصدار ويندوز أو العتاد المرصود حالياً.".to_string(),
                    )
                }
                Status::Unavailable => {
                    report.unavailable_or_unsupported_count += 1;
                    (
                        EntryCompatibilityStatus::UnavailableOnDevice,
                        "Target resource or hardware capability was not detected on this device."
                            .to_string(),
                        "المورد أو قدرة العتاد المطلوبة غير متاحة على هذا الجهاز.".to_string(),
                    )
                }
                Status::PolicyControlled => {
                    report.policy_or_access_count += 1;
                    (
                        EntryCompatibilityStatus::PolicyControlled,
                        "Controlled by Windows Group Policy / MDM; blocked from user overrides."
                            .to_string(),
                        "خاضع لسياسة المجموعة أو إدارة الجهاز؛ محجوب عن التعديل المباشر."
                            .to_string(),
                    )
                }
                Status::AccessDenied => {
                    report.policy_or_access_count += 1;
                    (
                        EntryCompatibilityStatus::AccessDenied,
                        "Windows denied read access to inspect this setting under standard user rights."
                            .to_string(),
                        "رفض ويندوز قراءة هذا الإعداد بصلاحيات المستخدم القياسي.".to_string(),
                    )
                }
                Status::Unknown => {
                    if scan.is_none() {
                        if crate::adapters::has_production_adapter(&def.id) {
                            if def.class == Class::Conditional {
                                report.conditional_count += 1;
                            } else {
                                report.eligible_ready_count += 1;
                            }
                            (
                                EntryCompatibilityStatus::SupportedWithWorkerChecks,
                                "Reversible Windows setting — refresh system state to verify live compatibility before applying."
                                    .to_string(),
                                "إعداد ويندوز قابل للاسترداد — حدّث حالة النظام للتحقق من التوافق الفعلي قبل التطبيق."
                                    .to_string(),
                            )
                        } else if def.class == Class::Conditional {
                            report.conditional_count += 1;
                            (
                                EntryCompatibilityStatus::ConditionalPreviewOnly,
                                "Conditional setting without a production write adapter (preview-only)."
                                    .to_string(),
                                "إعداد مشروط دون محوّل تطبيق فعلي (للمعاينة فقط)."
                                    .to_string(),
                            )
                        } else if has_executable_adapter(&def.id) {
                            report.eligible_ready_count += 1;
                            (
                                EntryCompatibilityStatus::EligibleSimulationReady,
                                "Eligible setting — run read-only scan to verify live state."
                                    .to_string(),
                                "إعداد مؤهل — شغّل الفحص للقراءة فقط للتحقق من الحالة الحالية."
                                    .to_string(),
                            )
                        } else {
                            report.unavailable_or_unsupported_count += 1;
                            (
                                EntryCompatibilityStatus::EligibleAdapterUnavailable,
                                "No verified executable adapter available for this setting."
                                    .to_string(),
                                "لا يتوفر محوّل تنفيذ موثّق لهذا الإعداد.".to_string(),
                            )
                        }
                    } else {
                        report.unavailable_or_unsupported_count += 1;
                        (
                            EntryCompatibilityStatus::UnknownState,
                            "Current Windows state could not be determined safely.".to_string(),
                            "تعذّر تحديد الحالة الحالية في ويندوز بأمان.".to_string(),
                        )
                    }
                }
                Status::Known => {
                    if crate::adapters::has_production_adapter(&def.id) {
                        if def.class == Class::Conditional {
                            report.conditional_count += 1;
                        } else {
                            report.eligible_ready_count += 1;
                        }
                        (EntryCompatibilityStatus::SupportedWithWorkerChecks,
                         "A reversible Windows adapter is available. Review the target, device requirements and recovery checks before applying.".into(),
                         "يتوفر مسار قابل للتراجع في ويندوز. راجع الهدف ومتطلبات الجهاز والاسترداد قبل التطبيق.".into())
                    } else if def.class == Class::Conditional {
                        report.conditional_count += 1;
                        (
                            EntryCompatibilityStatus::ConditionalPreviewOnly,
                            "Conditional setting without a production write adapter (inspectable in preview only)."
                                .to_string(),
                            "إعداد مشروط دون محوّل تطبيق فعلي (متاح للمعاينة فقط)."
                                .to_string(),
                        )
                    } else if has_executable_adapter(&def.id) {
                        report.eligible_ready_count += 1;
                        (
                            EntryCompatibilityStatus::EligibleSimulationReady,
                            "Eligible for isolated simulation preview.".to_string(),
                            "مؤهل لمعاينة المحاكاة المعزولة.".to_string(),
                        )
                    } else {
                        report.unavailable_or_unsupported_count += 1;
                        (
                            EntryCompatibilityStatus::EligibleAdapterUnavailable,
                            "No verified executable adapter available for this setting."
                                .to_string(),
                            "لا يتوفر محوّل تنفيذ موثّق لهذا الإعداد.".to_string(),
                        )
                    }
                }
            },
        };

        report.findings.push(EntryCompatibilityFinding {
            id: entry.id.clone(),
            desired: entry.desired,
            name_en: def.name.en.clone(),
            name_ar: def.name.ar.clone(),
            category: Some(def.category),
            class: Some(def.class),
            observed_status: Some(obs.status),
            status,
            explanation_en: exp_en,
            explanation_ar: exp_ar,
        });
    }

    report
}

/// Export a profile into the strictly data-only versioned JSON format.
/// Guarantees zero PII, zero credentials, zero recovery keys, and zero protected journals.
pub fn export_profile_json(
    profile: &OptimizerProfile,
    catalog: &Catalog,
) -> Result<String, ProfileError> {
    let clean_name = validate_name(&profile.name)?;
    let clean_desc = validate_description(&profile.description)?;
    validate_compatibility_meta(&profile.compatibility)?;
    let mut entries = validate_entries(&profile.entries, catalog)?;
    entries.sort_by(|a, b| a.id.cmp(&b.id));

    let doc = ExportedProfileDocument {
        format: PROFILE_FORMAT_ID.to_string(),
        schema_version: PROFILE_SCHEMA_VERSION,
        catalog_version: CATALOG_VERSION,
        profile_name: clean_name,
        description: clean_desc,
        origin: profile.origin,
        compatibility: profile.compatibility.clone(),
        entries,
        disclaimer: HONEST_EXPORT_DISCLAIMER.to_string(),
    };
    let json = serde_json::to_string_pretty(&doc).map_err(|e| {
        ProfileError::MalformedJson(BilingualError::new(
            format!("Failed to serialize profile export JSON: {e}"),
            format!("تعذّر تسلسل ملف التصدير بصيغة JSON: {e}"),
        ))
    })?;
    if json.len() > MAX_EXPORT_BYTES {
        return Err(ProfileError::OversizedInput(BilingualError::new(
            format!("Exported JSON exceeds the {MAX_EXPORT_BYTES}-byte safety limit."),
            format!("يتجاوز ملف التصدير حد الأمان البالغ {MAX_EXPORT_BYTES} بايت."),
        )));
    }
    Ok(json)
}

/// Export a profile atomically to a local `.json` file path.
pub fn export_profile_to_path(
    profile: &OptimizerProfile,
    catalog: &Catalog,
    dest: &Path,
) -> Result<String, ProfileError> {
    let json = export_profile_json(profile, catalog)?;
    write_file_atomic(dest, json.as_bytes())?;
    Ok(json)
}

/// Parse, strictly validate, and compatibility-check an imported JSON profile payload.
/// Produces an `ImportReview` that MUST be explicitly confirmed by the user before entering the library.
/// Never executes any content and never touches Windows.
pub fn parse_and_validate_import_json(
    raw_bytes: &[u8],
    catalog: &Catalog,
    scan: Option<&Scan>,
    library: &ProfileLibrary,
) -> Result<ImportReview, ProfileError> {
    if raw_bytes.is_empty() {
        return Err(ProfileError::MalformedJson(BilingualError::new(
            "Imported profile payload is empty.",
            "محتوى ملف الاستيراد فارغ.",
        )));
    }
    if raw_bytes.len() > MAX_EXPORT_BYTES {
        return Err(ProfileError::OversizedInput(BilingualError::new(
            format!(
                "Imported file size ({} bytes) exceeds the {MAX_EXPORT_BYTES}-byte safety limit.",
                raw_bytes.len()
            ),
            format!(
                "حجم الملف المستورد ({} بايت) يتجاوز حد الأمان البالغ {MAX_EXPORT_BYTES} بايت.",
                raw_bytes.len()
            ),
        )));
    }
    if raw_bytes.starts_with(b"MZ")
        || raw_bytes.starts_with(b"\x7fELF")
        || raw_bytes.starts_with(b"PK\x03\x04")
        || raw_bytes.contains(&0u8)
    {
        return Err(ProfileError::ForbiddenContent(BilingualError::new(
            "Rejected binary or executable payload; only data-only UTF-8 JSON profiles are allowed.",
            "تم رفض حمولة ثنائية أو تنفيذية؛ يُسمح فقط بملفات JSON نصية تحتوي على بيانات.",
        )));
    }
    let raw_str = std::str::from_utf8(raw_bytes).map_err(|_| {
        ProfileError::MalformedJson(BilingualError::new(
            "Imported file is not valid UTF-8 JSON.",
            "الملف المستورد ليس نص UTF-8 JSON صالحاً.",
        ))
    })?;
    let trimmed = raw_str.trim_start_matches('\u{FEFF}').trim();

    // 1. Reject duplicate JSON keys in any object before serde_json can silently last-write-win.
    reject_duplicate_json_keys(trimmed)?;

    // 2. Inspect generic JSON tree to produce crisp security rejections for forbidden keys/versions.
    let raw_val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
        ProfileError::MalformedJson(BilingualError::new(
            format!("Malformed profile JSON: {e}"),
            format!("بنية JSON غير صالحة في ملف الاستيراد: {e}"),
        ))
    })?;
    let Some(root_obj) = raw_val.as_object() else {
        return Err(ProfileError::MalformedJson(BilingualError::new(
            "Profile JSON root must be an object.",
            "يجب أن يكون جذر ملف JSON كائناً (Object).",
        )));
    };
    scan_value_for_forbidden_keys(&raw_val)?;

    // Check format & version explicitly so error categories are always exact even if schema changed.
    match root_obj.get("format").and_then(|v| v.as_str()) {
        Some(PROFILE_FORMAT_ID) => {}
        Some(other) => {
            return Err(ProfileError::UnsupportedFormat(BilingualError::new(
                format!("Unsupported profile format '{other}' (expected '{PROFILE_FORMAT_ID}')."),
                format!("صيغة الملف غير مدعومة «{other}» (المتوقع «{PROFILE_FORMAT_ID}»)."),
            )));
        }
        None => {
            return Err(ProfileError::UnsupportedFormat(BilingualError::new(
                "Missing required 'format' field in profile JSON.",
                "حقل الصيغة 'format' مفقود في ملف الاستيراد.",
            )));
        }
    }
    match root_obj.get("schema_version").and_then(|v| v.as_u64()) {
        Some(v) if v == u64::from(PROFILE_SCHEMA_VERSION) => {}
        Some(other) => {
            return Err(ProfileError::UnsupportedSchemaVersion(BilingualError::new(
                format!(
                    "Unsupported profile schema_version {other} (this version supports schema_version {PROFILE_SCHEMA_VERSION})."
                ),
                format!(
                    "إصدار مخطط الملف {other} غير مدعوم (الإصدار المدعوم هو {PROFILE_SCHEMA_VERSION})."
                ),
            )));
        }
        None => {
            return Err(ProfileError::UnsupportedSchemaVersion(BilingualError::new(
                "Missing or invalid 'schema_version' field.",
                "حقل 'schema_version' مفقود أو غير صالح.",
            )));
        }
    }
    match root_obj.get("catalog_version").and_then(|v| v.as_u64()) {
        Some(v) if v == u64::from(CATALOG_VERSION) => {}
        Some(other) => {
            return Err(ProfileError::UnsupportedCatalogVersion(
                BilingualError::new(
                    format!(
                        "Unsupported catalog_version {other} (compiled catalog version is {CATALOG_VERSION})."
                    ),
                    format!(
                        "إصدار فهرس التحسينات {other} غير مدعوم (الإصدار المعتمد هو {CATALOG_VERSION})."
                    ),
                ),
            ));
        }
        None => {
            return Err(ProfileError::UnsupportedCatalogVersion(
                BilingualError::new(
                    "Missing or invalid 'catalog_version' field.",
                    "حقل 'catalog_version' مفقود أو غير صالح.",
                ),
            ));
        }
    }

    // 3. Strictly deserialize with `#[serde(deny_unknown_fields)]`.
    let mut doc: ExportedProfileDocument = serde_json::from_str(trimmed).map_err(|e| {
        ProfileError::MalformedJson(BilingualError::new(
            format!("Profile JSON failed strict schema validation: {e}"),
            format!("فشل ملف الاستيراد في التحقق الصارم من المخطط: {e}"),
        ))
    })?;

    doc.profile_name = validate_name(&doc.profile_name)?;
    doc.description = validate_description(&doc.description)?;
    reject_forbidden_text(&doc.disclaimer, "disclaimer")?;
    validate_compatibility_meta(&doc.compatibility)?;
    doc.entries = validate_entries(&doc.entries, catalog)?;
    doc.entries.sort_by(|a, b| a.id.cmp(&b.id));

    let compatibility = analyze_compatibility(&doc.entries, &doc.compatibility, catalog, scan);
    let name_collision = library.name_exists(&doc.profile_name, None);
    let suggested_unique_name = library.suggest_unique_name(&doc.profile_name);
    let content_sha256 = sha256_hex(trimmed.as_bytes());

    Ok(ImportReview {
        document: doc,
        compatibility,
        name_collision,
        suggested_unique_name,
        content_sha256,
    })
}

/// Read an import file from disk with size bounds before parsing (never executes).
pub fn parse_and_validate_import_file(
    path: &Path,
    catalog: &Catalog,
    scan: Option<&Scan>,
    library: &ProfileLibrary,
) -> Result<ImportReview, ProfileError> {
    let meta = fs::metadata(path).map_err(|e| {
        ProfileError::IoFailure(BilingualError::new(
            format!("Failed to inspect import file '{}': {e}", path.display()),
            format!("تعذّر فحص ملف الاستيراد «{}»: {e}", path.display()),
        ))
    })?;
    if meta.len() > MAX_EXPORT_BYTES as u64 {
        return Err(ProfileError::OversizedInput(BilingualError::new(
            format!(
                "Import file size ({} bytes) exceeds the {MAX_EXPORT_BYTES}-byte safety limit.",
                meta.len()
            ),
            format!(
                "حجم ملف الاستيراد ({} بايت) يتجاوز حد الأمان البالغ {MAX_EXPORT_BYTES} بايت.",
                meta.len()
            ),
        )));
    }
    let bytes = fs::read(path).map_err(|e| {
        ProfileError::IoFailure(BilingualError::new(
            format!("Failed to read import file '{}': {e}", path.display()),
            format!("تعذّر قراءة ملف الاستيراد «{}»: {e}", path.display()),
        ))
    })?;
    parse_and_validate_import_json(&bytes, catalog, scan, library)
}

/// Versioned local profile store with atomic writes and non-destructive corruption recovery.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    dir: PathBuf,
}

impl ProfileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn file_path(&self) -> PathBuf {
        self.dir.join(PROFILE_STORE_FILE_NAME)
    }

    /// Load profiles from versioned local storage.
    ///
    /// - Fresh install (no file): returns optional editable example profiles cleanly.
    /// - Existing valid file: preserves all user profiles across upgrades untouched.
    /// - Corrupted / oversized / incompatible file: backs up the corrupt file to
    ///   `optimizer_profiles.v1.json.corrupt.<ts>` and returns a clean library + bilingual warning.
    pub fn load(
        &self,
        catalog: &Catalog,
        now_utc: &str,
    ) -> (ProfileLibrary, Option<StoreLoadWarning>) {
        let path = self.file_path();
        if !path.exists() {
            return (ProfileLibrary::with_default_examples(now_utc), None);
        }

        let load_res = self.try_load_existing(&path, catalog);
        match load_res {
            Ok(lib) => (lib, None),
            Err(err) => {
                let backup_path = self.quarantine_corrupt_file(&path);
                let msg = BilingualError::new(
                    format!(
                        "Stored profiles file was corrupted or unreadable ({}) and has been preserved as a backup. Loaded default example profiles safely.",
                        err.bilingual().en
                    ),
                    format!(
                        "تعذّرت قراءة ملف ملفات الإعدادات المحفوظ بسبب تلف أو عدم توافق ({}) وتم حفظ نسخة احتياطية منه. تم تحميل الملفات الافتراضية بأمان.",
                        err.bilingual().ar
                    ),
                );
                (
                    ProfileLibrary::with_default_examples(now_utc),
                    Some(StoreLoadWarning {
                        corrupt_backup_path: backup_path,
                        message: msg,
                    }),
                )
            }
        }
    }

    /// Atomically persist the profile library (`tmp -> sync_all -> MoveFileExW write-through`).
    pub fn save(&self, library: &ProfileLibrary) -> Result<(), ProfileError> {
        fs::create_dir_all(&self.dir).map_err(|e| {
            ProfileError::IoFailure(BilingualError::new(
                format!("Failed to create profile storage directory: {e}"),
                format!("تعذّر إنشاء مجلد حفظ ملفات الإعدادات: {e}"),
            ))
        })?;
        let payload = ProfileStoreFile {
            schema_version: PROFILE_STORE_SCHEMA_VERSION,
            catalog_version: CATALOG_VERSION,
            examples_seeded: library.examples_seeded,
            profiles: library.profiles.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| {
            ProfileError::MalformedJson(BilingualError::new(
                format!("Failed to serialize profile library: {e}"),
                format!("تعذّر تسلسل مكتبة ملفات الإعدادات: {e}"),
            ))
        })?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(ProfileError::OversizedInput(BilingualError::new(
                format!("Profile library exceeds maximum storage size ({MAX_STORE_BYTES} bytes)."),
                format!("تتجاوز مكتبة ملفات الإعدادات الحد الأقصى للتخزين ({MAX_STORE_BYTES} بايت)."),
            )));
        }
        write_file_atomic(&self.file_path(), &bytes)
    }

    fn try_load_existing(
        &self,
        path: &Path,
        catalog: &Catalog,
    ) -> Result<ProfileLibrary, ProfileError> {
        let meta = fs::metadata(path).map_err(|e| {
            ProfileError::IoFailure(BilingualError::new(
                format!("Failed to read profile store metadata: {e}"),
                format!("تعذّرت قراءة بيانات ملف التخزين: {e}"),
            ))
        })?;
        if meta.len() > MAX_STORE_BYTES as u64 {
            return Err(ProfileError::OversizedInput(BilingualError::new(
                format!("Profile store file exceeds {MAX_STORE_BYTES}-byte limit."),
                format!("يتجاوز ملف تخزين الملفات حد {MAX_STORE_BYTES} بايت."),
            )));
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            ProfileError::IoFailure(BilingualError::new(
                format!("Failed to read profile store: {e}"),
                format!("تعذّرت قراءة ملف تخزين الملفات: {e}"),
            ))
        })?;
        let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
        let store: ProfileStoreFile = serde_json::from_str(trimmed).map_err(|e| {
            ProfileError::MalformedJson(BilingualError::new(
                format!("Invalid JSON in profile store: {e}"),
                format!("بنية JSON تالفة في ملف التخزين: {e}"),
            ))
        })?;
        if store.schema_version != PROFILE_STORE_SCHEMA_VERSION {
            return Err(ProfileError::UnsupportedSchemaVersion(BilingualError::new(
                format!(
                    "Unsupported profile store schema_version {}.",
                    store.schema_version
                ),
                format!("إصدار مخطط التخزين {} غير مدعوم.", store.schema_version),
            )));
        }
        if store.profiles.len() > MAX_PROFILES {
            return Err(ProfileError::ProfileLimitReached(BilingualError::new(
                format!("Stored profile count exceeds {MAX_PROFILES}."),
                format!("عدد الملفات المحفوظة يتجاوز {MAX_PROFILES}."),
            )));
        }
        // Validate every loaded profile's entries remain well-formed while preserving user upgrades.
        let mut seen_ids = BTreeSet::new();
        for p in &store.profiles {
            if p.id.trim().is_empty() || !seen_ids.insert(p.id.clone()) {
                return Err(ProfileError::DuplicateEntry(BilingualError::new(
                    format!("Duplicate or empty stored profile id '{}'.", p.id),
                    format!("معرّف ملف مكرر أو فارغ في المخزن: «{}».", p.id),
                )));
            }
            validate_name(&p.name)?;
            validate_description(&p.description)?;
            validate_compatibility_meta(&p.compatibility)?;
            // Preserve stored entries if valid ResourceIds (unknown future catalog IDs are surfaced
            // by analyze_compatibility rather than silently wiping user profiles across upgrades!).
            let mut seen_entry_ids = BTreeSet::new();
            for e in &p.entries {
                ResourceId::new(&e.id).map_err(|_| {
                    ProfileError::InvalidEntryId(BilingualError::new(
                        format!(
                            "Invalid tweak id '{}' in stored profile '{}'.",
                            e.id, p.name
                        ),
                        format!("معرّف تحسين غير صالح «{}» في الملف «{}».", e.id, p.name),
                    ))
                })?;
                if !seen_entry_ids.insert(e.id.as_str()) {
                    return Err(ProfileError::DuplicateEntry(BilingualError::new(
                        format!("Duplicate entry '{}' in stored profile '{}'.", e.id, p.name),
                        format!("إدخال مكرر «{}» في الملف «{}».", e.id, p.name),
                    )));
                }
            }
            let _ = catalog; // Future catalog diffs remain intact and visible in CompatibilityReport.
        }
        Ok(ProfileLibrary {
            profiles: store.profiles,
            examples_seeded: store.examples_seeded,
        })
    }

    fn quarantine_corrupt_file(&self, path: &Path) -> Option<PathBuf> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup = self
            .dir
            .join(format!("{PROFILE_STORE_FILE_NAME}.corrupt.{stamp}.{seq}"));
        if fs::rename(path, &backup).is_ok() {
            return Some(backup);
        }
        if fs::copy(path, &backup).is_ok() {
            let _ = fs::remove_file(path);
            return Some(backup);
        }
        None
    }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), ProfileError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ProfileError::IoFailure(BilingualError::new(
                format!("Failed to create parent directory: {e}"),
                format!("تعذّر إنشاء المجلد الأب: {e}"),
            ))
        })?;
    }
    let seq = PROFILE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = target.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| {
                ProfileError::IoFailure(BilingualError::new(
                    format!("Failed to create temporary profile file: {e}"),
                    format!("تعذّر إنشاء الملف المؤقت للحفظ: {e}"),
                ))
            })?;
        f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
            ProfileError::IoFailure(BilingualError::new(
                format!("Failed to flush temporary profile file: {e}"),
                format!("تعذّر تفريغ بيانات الملف المؤقت على القرص: {e}"),
            ))
        })?;
    }
    atomic_replace_file(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ProfileError::IoFailure(BilingualError::new(
            format!("Failed to atomically replace profile file: {e}"),
            format!("تعذّر استبدال ملف الإعدادات بشكل ذري: {e}"),
        ))
    })?;
    Ok(())
}

fn not_found_err(profile_id: &str) -> ProfileError {
    ProfileError::ProfileNotFound(BilingualError::new(
        format!("Profile '{profile_id}' was not found."),
        format!("لم يتم العثور على ملف الإعدادات «{profile_id}»."),
    ))
}

fn unique_short_id(name: &str, salt: &str) -> String {
    let hex = sha256_hex(format!("PCDX_PROFILE_ID:{name}|{salt}").as_bytes());
    hex.chars()
        .take(12)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn def_labels(
    id: &str,
    def: Option<&Definition>,
) -> (String, String, Option<Category>, Option<Class>) {
    match def {
        Some(d) => (
            d.name.en.clone(),
            d.name.ar.clone(),
            Some(d.category),
            Some(d.class),
        ),
        None => (id.to_string(), id.to_string(), None, None),
    }
}

fn validate_name(raw: &str) -> Result<String, ProfileError> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err(ProfileError::InvalidName(BilingualError::new(
            "Profile name cannot be empty.",
            "لا يمكن أن يكون اسم ملف الإعدادات فارغاً.",
        )));
    }
    if clean.chars().count() > MAX_NAME_LEN {
        return Err(ProfileError::InvalidName(BilingualError::new(
            format!("Profile name exceeds {MAX_NAME_LEN} characters."),
            format!("يتجاوز اسم ملف الإعدادات الحد الأقصى ({MAX_NAME_LEN} حرفاً)."),
        )));
    }
    if clean.chars().any(|c| c.is_control()) {
        return Err(ProfileError::InvalidName(BilingualError::new(
            "Profile name contains invalid control characters.",
            "يحتوي اسم الملف على محارف تحكم غير صالحة.",
        )));
    }
    reject_forbidden_text(clean, "profile_name")?;
    Ok(clean.to_string())
}

fn validate_description(raw: &str) -> Result<String, ProfileError> {
    let clean = raw.trim();
    if clean.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(ProfileError::InvalidDescription(BilingualError::new(
            format!("Profile description exceeds {MAX_DESCRIPTION_LEN} characters."),
            format!("يتجاوز وصف ملف الإعدادات الحد الأقصى ({MAX_DESCRIPTION_LEN} حرفاً)."),
        )));
    }
    if clean.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ProfileError::InvalidDescription(BilingualError::new(
            "Profile description contains invalid control characters.",
            "يحتوي وصف الملف على محارف تحكم غير صالحة.",
        )));
    }
    reject_forbidden_text(clean, "description")?;
    Ok(clean.to_string())
}

fn validate_compatibility_meta(meta: &ProfileCompatibilityMeta) -> Result<(), ProfileError> {
    if let (Some(min_b), Some(max_b)) = (meta.min_windows_build, meta.max_windows_build) {
        if min_b > max_b {
            return Err(ProfileError::MalformedJson(BilingualError::new(
                "compatibility.min_windows_build cannot exceed max_windows_build.",
                "لا يمكن أن يكون الحد الأدنى لإصدار ويندوز أكبر من الحد الأقصى.",
            )));
        }
    }
    if let Some(ref ed) = meta.target_edition {
        if ed.chars().count() > MAX_EDITION_LEN || ed.chars().any(|c| c.is_control()) {
            return Err(ProfileError::MalformedJson(BilingualError::new(
                "compatibility.target_edition is invalid or too long.",
                "حقل compatibility.target_edition غير صالح أو طويل جداً.",
            )));
        }
        reject_forbidden_text(ed, "compatibility.target_edition")?;
    }
    if let Some(ref note) = meta.note {
        if note.chars().count() > MAX_COMPAT_NOTE_LEN || note.chars().any(|c| c.is_control()) {
            return Err(ProfileError::MalformedJson(BilingualError::new(
                "compatibility.note is invalid or too long.",
                "حقل compatibility.note غير صالح أو طويل جداً.",
            )));
        }
        reject_forbidden_text(note, "compatibility.note")?;
    }
    Ok(())
}

fn selection_to_validated_entries(
    selection: &Selection,
    catalog: &Catalog,
) -> Result<Vec<ProfileTweakEntry>, ProfileError> {
    let entries: Vec<ProfileTweakEntry> = selection
        .iter()
        .map(|(id, desired)| ProfileTweakEntry {
            id: id.clone(),
            desired: *desired,
        })
        .collect();
    validate_entries(&entries, catalog)
}

fn validate_entries(
    entries: &[ProfileTweakEntry],
    catalog: &Catalog,
) -> Result<Vec<ProfileTweakEntry>, ProfileError> {
    if entries.len() > MAX_ENTRIES_PER_PROFILE {
        return Err(ProfileError::TooManyEntries(BilingualError::new(
            format!("Profile exceeds maximum entry count ({MAX_ENTRIES_PER_PROFILE})."),
            format!("يتجاوز الملف الحد الأقصى لعدد الإدخالات ({MAX_ENTRIES_PER_PROFILE})."),
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        reject_forbidden_text(&e.id, "entry.id")?;
        if ResourceId::new(&e.id).is_err() {
            return Err(ProfileError::InvalidEntryId(BilingualError::new(
                format!(
                    "Invalid tweak identifier '{}'. Arbitrary registry paths, commands, or special characters are rejected.",
                    e.id
                ),
                format!(
                    "معرّف تحسين غير صالح «{}». يتم رفض مسارات السجل العشوائية والأوامر والمحارف الخاصة.",
                    e.id
                ),
            )));
        }
        if !seen.insert(e.id.clone()) {
            return Err(ProfileError::DuplicateEntry(BilingualError::new(
                format!("Duplicate tweak identifier '{}' in profile.", e.id),
                format!("معرّف تحسين مكرر «{}» داخل الملف.", e.id),
            )));
        }
        if !catalog.contains_key(&e.id) {
            return Err(ProfileError::UnknownCatalogEntry(BilingualError::new(
                format!(
                    "Tweak identifier '{}' is not in the compiled catalog.",
                    e.id
                ),
                format!(
                    "معرّف التحسين «{}» غير موجود في فهرس التحسينات المعتمد.",
                    e.id
                ),
            )));
        }
        out.push(e.clone());
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

const FORBIDDEN_JSON_KEYS: &[&str] = &[
    "command",
    "commands",
    "cmd",
    "script",
    "scripts",
    "powershell",
    "ps1",
    "shell",
    "exec",
    "execute",
    "executable",
    "payload",
    "binary",
    "bat",
    "reg_path",
    "registry_path",
    "registry",
    "hklm",
    "hkcu",
    "run",
    "args",
    "arguments",
    "recovery_key",
    "dpapi",
    "journal",
    "password",
    "token",
    "secret",
];

fn scan_value_for_forbidden_keys(val: &serde_json::Value) -> Result<(), ProfileError> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_JSON_KEYS.contains(&lower.as_str()) {
                    return Err(ProfileError::ForbiddenContent(BilingualError::new(
                        format!("Rejected forbidden field '{k}'. Commands, scripts, executable payloads, registry paths, and secrets are never allowed in profiles."),
                        format!("تم رفض الحقل المحظور «{k}». يُحظر تماماً تضمين الأوامر أو السكربتات أو الحمولات التنفيذية أو مسارات السجل أو المفاتيح."),
                    )));
                }
                scan_value_for_forbidden_keys(v)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                scan_value_for_forbidden_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

const FORBIDDEN_TEXT_PATTERNS: &[&str] = &[
    "hklm:\\",
    "hkcu:\\",
    "hkcr:\\",
    "hkey_local_machine",
    "hkey_current_user",
    "hkey_classes_root",
    "powershell",
    "pwsh",
    "cmd.exe",
    "cmd /c",
    "invoke-expression",
    "iex(",
    "reg add ",
    "reg delete ",
    "reg.exe",
    "sc.exe",
    "schtasks",
    "certutil",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "<script",
    "set-itemproperty",
    "new-itemproperty",
    "remove-itemproperty",
];

fn reject_forbidden_text(text: &str, field: &str) -> Result<(), ProfileError> {
    let lower = text.to_ascii_lowercase();
    for pat in FORBIDDEN_TEXT_PATTERNS {
        if lower.contains(pat) {
            return Err(ProfileError::ForbiddenContent(BilingualError::new(
                format!("Rejected forbidden command, script, or registry-path content ('{pat}') in field '{field}'."),
                format!("تم رفض محتوى محظور يشبه أمراً أو سكربت أو مسار سجل («{pat}») في الحقل «{field}»."),
            )));
        }
    }
    Ok(())
}

/// Deterministic, zero-dependency recursive-descent JSON key checker that rejects duplicate keys
/// inside any JSON object before `serde_json` deserializes the payload.
fn reject_duplicate_json_keys(input: &str) -> Result<(), ProfileError> {
    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }
    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                    _ => break,
                }
            }
        }
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }
        fn parse_value(&mut self) -> Result<(), ProfileError> {
            self.skip_ws();
            if self.depth > 32 {
                return Err(ProfileError::MalformedJson(BilingualError::new(
                    "JSON nesting depth exceeds safety limit.",
                    "يتجاوز عمق تداخل JSON حد الأمان المسموح.",
                )));
            }
            match self.peek() {
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'"') => {
                    let _ = self.parse_string()?;
                    Ok(())
                }
                Some(b't') => self.expect_literal(b"true"),
                Some(b'f') => self.expect_literal(b"false"),
                Some(b'n') => self.expect_literal(b"null"),
                Some(b'-' | b'0'..=b'9') => self.parse_number(),
                _ => Err(ProfileError::MalformedJson(BilingualError::new(
                    "Unexpected token while validating JSON structure.",
                    "رمز غير متوقع أثناء التحقق من بنية JSON.",
                ))),
            }
        }
        fn parse_object(&mut self) -> Result<(), ProfileError> {
            self.pos += 1; // '{'
            self.depth += 1;
            self.skip_ws();
            let mut keys = BTreeSet::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(());
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                if !keys.insert(key.clone()) {
                    return Err(ProfileError::DuplicateJsonKey(BilingualError::new(
                        format!("Duplicate JSON object key '{key}' is forbidden."),
                        format!("يُحظر تكرار مفتاح JSON «{key}» داخل الكائن نفسه."),
                    )));
                }
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(ProfileError::MalformedJson(BilingualError::new(
                        "Expected ':' after JSON object key.",
                        "مطلوب ':' بعد مفتاح كائن JSON.",
                    )));
                }
                self.pos += 1;
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(ProfileError::MalformedJson(BilingualError::new(
                            "Expected ',' or '}' in JSON object.",
                            "مطلوب ',' أو '}' داخل كائن JSON.",
                        )));
                    }
                }
            }
        }
        fn parse_array(&mut self) -> Result<(), ProfileError> {
            self.pos += 1; // '['
            self.depth += 1;
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(());
            }
            loop {
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(ProfileError::MalformedJson(BilingualError::new(
                            "Expected ',' or ']' in JSON array.",
                            "مطلوب ',' أو ']' داخل مصفوفة JSON.",
                        )));
                    }
                }
            }
        }
        fn parse_string(&mut self) -> Result<String, ProfileError> {
            if self.peek() != Some(b'"') {
                return Err(ProfileError::MalformedJson(BilingualError::new(
                    "Expected JSON string.",
                    "مطلوب سلسلة نصية JSON.",
                )));
            }
            let start = self.pos;
            self.pos += 1;
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b'\\' => {
                        self.pos += 2;
                    }
                    b'"' => {
                        self.pos += 1;
                        let slice =
                            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
                                ProfileError::MalformedJson(BilingualError::new(
                                    "Invalid UTF-8 inside JSON string.",
                                    "ترميز UTF-8 غير صالح داخل النص.",
                                ))
                            })?;
                        return serde_json::from_str::<String>(slice).map_err(|_| {
                            ProfileError::MalformedJson(BilingualError::new(
                                "Invalid escaped JSON string.",
                                "نص JSON مهرب غير صالح.",
                            ))
                        });
                    }
                    _ => self.pos += 1,
                }
            }
            Err(ProfileError::MalformedJson(BilingualError::new(
                "Unterminated JSON string.",
                "سلسلة نصية غير مغلقة في JSON.",
            )))
        }
        fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ProfileError> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(ProfileError::MalformedJson(BilingualError::new(
                    "Invalid JSON literal.",
                    "قيمة JSON غير صالحة.",
                )))
            }
        }
        fn parse_number(&mut self) -> Result<(), ProfileError> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.peek() == Some(b'.') {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if self.pos == start {
                return Err(ProfileError::MalformedJson(BilingualError::new(
                    "Invalid JSON number.",
                    "رقم JSON غير صالح.",
                )));
            }
            Ok(())
        }
    }

    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(ProfileError::MalformedJson(BilingualError::new(
            "Trailing non-JSON data found after profile object.",
            "توجد بيانات زائدة غير صالحة بعد كائن JSON.",
        )));
    }
    Ok(())
}
