//! Safe, read-only, non-blocking GitHub Releases update checker and verified in-app self-updater
//! for PC Detective V7.
//!
//! Security & privacy guarantees:
//! - Strictly read-only HTTPS GET to `https://api.github.com/repos/{owner}/{repo}/releases?per_page=10`
//!   (supports both pre-releases like `rc1`/`rc2` and full releases).
//! - Explicit in-app self-update downloads ONLY from verified `https://github.com/{owner}/{repo}/releases/download/...`
//!   assets (allowlisted HTTPS GitHub CDN redirects only), verifies exact Windows CNG `SHA-256`
//!   against the release checksum BEFORE launching, checks the Gaming Safety Gate, exits cleanly,
//!   and auto-relaunches non-elevated after installation completes.
//! - Strictly blocked in Safe Mode and in headless test mode (zero sockets opened).

use crate::settings::Language;
use crossbeam_channel::{bounded, Receiver, TryRecvError};
use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const APP_RELEASE_VERSION: &str = "7.0.0-rc1";
pub const APP_BUILD_LABEL: &str = "R6.5.3";
pub const DEFAULT_GITHUB_UPDATES_REPO: &str = "itsALONE/pc-detective";

const MAX_INSTALLER_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_CHECKSUM_DOWNLOAD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub release_name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub notes_summary: Option<String>,
    pub prerelease: bool,
    pub installer_asset_name: Option<String>,
    pub installer_download_url: Option<String>,
    pub checksum_asset_url: Option<String>,
    pub expected_sha256: Option<String>,
}

impl ReleaseInfo {
    /// Returns `true` when this release carries a verified installer download URL and a verifiable
    /// SHA-256 checksum source (`.sha256`/`SHA256SUMS.txt` asset or embedded 64-hex hash).
    pub fn can_self_update(&self) -> bool {
        self.installer_asset_name.is_some()
            && self.installer_download_url.is_some()
            && (self.checksum_asset_url.is_some() || self.expected_sha256.is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SelfUpdateStatus {
    #[default]
    Idle,
    Working {
        stage_en: String,
        stage_ar: String,
    },
    Launching {
        version_tag: String,
    },
    Failed {
        message_en: String,
        message_ar: String,
    },
}

impl SelfUpdateStatus {
    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Working { .. } | Self::Launching { .. })
    }

    pub fn message(&self, lang: Language) -> Option<String> {
        match self {
            Self::Idle => None,
            Self::Working { stage_en, stage_ar } => Some(match lang {
                Language::English => stage_en.clone(),
                Language::Arabic => stage_ar.clone(),
            }),
            Self::Launching { version_tag } => Some(match lang {
                Language::English => format!(
                    "Verified {version_tag} checksum. Closing PC Detective to install the update and relaunch automatically…"
                ),
                Language::Arabic => format!(
                    "تم التحقق من بصمة الإصدار {}. يجري إغلاق PC Detective لتثبيت التحديث وإعادة تشغيله تلقائياً…",
                    crate::ui::i18n::isolate_ltr(version_tag)
                ),
            }),
            Self::Failed {
                message_en,
                message_ar,
            } => Some(match lang {
                Language::English => message_en.clone(),
                Language::Arabic => message_ar.clone(),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateErrorKind {
    OfflineOrUnreachable,
    NoPublishedReleaseYet,
    RateLimited,
    InvalidResponse,
    InvalidRepositoryConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    BlockedBySafeMode,
    UpToDate {
        checked_tag: String,
        release_url: String,
    },
    UpdateAvailable(ReleaseInfo),
    OfflineOrError {
        kind: UpdateErrorKind,
        detail: String,
    },
}

impl UpdateStatus {
    pub fn available_release(&self) -> Option<&ReleaseInfo> {
        match self {
            UpdateStatus::UpdateAvailable(info) => Some(info),
            _ => None,
        }
    }

    pub fn has_update(&self) -> bool {
        matches!(self, UpdateStatus::UpdateAvailable(_))
    }

    pub fn summary_text(&self, lang: Language) -> String {
        match self {
            UpdateStatus::Idle => match lang {
                Language::English => "Not checked yet this session.".to_owned(),
                Language::Arabic => "لم يتم فحص التحديثات في هذه الجلسة بعد.".to_owned(),
            },
            UpdateStatus::Checking => match lang {
                Language::English => "Checking GitHub Releases…".to_owned(),
                Language::Arabic => "جارٍ فحص إصدارات GitHub…".to_owned(),
            },
            UpdateStatus::BlockedBySafeMode => match lang {
                Language::English => {
                    "Update checks are paused while Safe Mode is active (strict offline read-only mode)."
                        .to_owned()
                }
                Language::Arabic => {
                    "فحص التحديثات متوقف مؤقتاً أثناء تفعيل الوضع الآمن (قراءة محلية بدون اتصال)."
                        .to_owned()
                }
            },
            UpdateStatus::UpToDate { checked_tag, .. } => match lang {
                Language::English => {
                    format!("You are up to date (latest GitHub release: {checked_tag}).")
                }
                Language::Arabic => format!(
                    "لديك أحدث إصدار بالفعل — أحدث إصدار على GitHub: {}",
                    crate::ui::i18n::isolate_ltr(checked_tag)
                ),
            },
            UpdateStatus::UpdateAvailable(info) => match lang {
                Language::English => {
                    format!(
                        "New version available: {} (current: {} / {}).",
                        info.tag_name, APP_RELEASE_VERSION, APP_BUILD_LABEL
                    )
                }
                Language::Arabic => {
                    let ver_new = crate::ui::i18n::isolate_ltr(&info.tag_name);
                    let ver_cur = crate::ui::i18n::isolate_ltr(&format!(
                        "{APP_RELEASE_VERSION} / {APP_BUILD_LABEL}"
                    ));
                    format!("يتوفر إصدار جديد: {ver_new} — الإصدار الحالي: {ver_cur}")
                }
            },
            UpdateStatus::OfflineOrError { kind, .. } => match (kind, lang) {
                (UpdateErrorKind::OfflineOrUnreachable, Language::English) => {
                    "Unable to reach GitHub Releases right now (offline or connection timed out). The app continues normally."
                        .to_owned()
                }
                (UpdateErrorKind::OfflineOrUnreachable, Language::Arabic) => {
                    "تعذّر الاتصال بـ GitHub حالياً (لا يوجد إنترنت أو انتهت مهلة الاتصال). يستمر التطبيق بالعمل بشكل طبيعي."
                        .to_owned()
                }
                (UpdateErrorKind::NoPublishedReleaseYet, Language::English) => {
                    "No public GitHub release has been published for this repository yet."
                        .to_owned()
                }
                (UpdateErrorKind::NoPublishedReleaseYet, Language::Arabic) => {
                    "لم يُنشر إصدار عام على GitHub لهذا المستودع بعد.".to_owned()
                }
                (UpdateErrorKind::RateLimited, Language::English) => {
                    "GitHub API rate limit reached temporarily — please try again later."
                        .to_owned()
                }
                (UpdateErrorKind::RateLimited, Language::Arabic) => {
                    "تم بلوغ حد طلبات GitHub مؤقتاً — يرجى المحاولة لاحقاً.".to_owned()
                }
                (UpdateErrorKind::InvalidResponse, Language::English) => {
                    "Received an unexpected response from GitHub Releases; skipped safely."
                        .to_owned()
                }
                (UpdateErrorKind::InvalidResponse, Language::Arabic) => {
                    "تم استلام استجابة غير متوقعة من GitHub؛ تم تجاهلها بأمان.".to_owned()
                }
                (UpdateErrorKind::InvalidRepositoryConfig, Language::English) => {
                    "Invalid GitHub repository slug configuration.".to_owned()
                }
                (UpdateErrorKind::InvalidRepositoryConfig, Language::Arabic) => {
                    "إعداد اسم مستودع GitHub غير صالح.".to_owned()
                }
            },
        }
    }
}

/// Validates a GitHub `owner/repo` slug strictly (alphanumeric, `_`, `.`, `-`; no path traversal).
pub fn validate_github_repo_slug(slug: &str) -> Option<(String, String)> {
    let trimmed = slug.trim();
    let mut parts = trimmed.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && !p.contains("..")
            && !p.starts_with('.')
            && !p.ends_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if valid_part(owner) && valid_part(repo) {
        Some((owner.to_owned(), repo.to_owned()))
    } else {
        None
    }
}

/// Strictly validates that a release URL points to `https://github.com/...` with no credentials.
pub fn validate_github_release_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if parsed.host_str() != Some("github.com") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if !parsed.path().starts_with('/') || parsed.path().contains("..") {
        return None;
    }
    Some(parsed.to_string())
}

/// Strictly validates a GitHub Release asset download URL against the configured `{owner}/{repo}`
/// (`https://github.com/{owner}/{repo}/releases/download/...`), rejecting credentials and traversal.
pub fn validate_github_asset_download_url(raw_url: &str, repo_slug: &str) -> Option<String> {
    let (owner, repo) = validate_github_repo_slug(repo_slug)?;
    let verified = validate_github_release_url(raw_url)?;
    let parsed = url::Url::parse(&verified).ok()?;
    let expected_prefix = format!(
        "/{}/{}/releases/download/",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    );
    if !parsed
        .path()
        .to_ascii_lowercase()
        .starts_with(&expected_prefix)
    {
        return None;
    }
    Some(verified)
}

/// Validates an allowlisted HTTPS redirect target for GitHub API or GitHub Release CDN downloads.
fn validate_allowlisted_https_redirect(raw_url: &str, allow_cdn: bool) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let allowed = if allow_cdn {
        matches!(
            host.as_str(),
            "github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
                | "github-releases.githubusercontent.com"
        )
    } else {
        host == "api.github.com"
    };
    if !allowed || parsed.path().contains("..") {
        return None;
    }
    Some(parsed.to_string())
}

fn sanitize_single_exe_filename(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || trimmed.contains("..")
    {
        return None;
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a 64-character SHA-256 hex digest matching `asset_name` from a `.sha256` file,
/// `SHA256SUMS.txt`, or release notes body (`<64hex>  <asset_name>` or standalone `<64hex>`).
pub fn parse_sha256_for_asset(text: &str, asset_name: &str) -> Option<String> {
    let want_lower = asset_name.trim().to_ascii_lowercase();
    let mut standalone_candidates = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed
            .split(|c: char| c.is_whitespace() || matches!(c, '`' | '*' | '(' | ')' | ',' | ';'))
            .filter(|t| !t.is_empty())
            .collect();
        let hex_tok = tokens.iter().copied().find(|t| is_valid_sha256_hex(t));
        let Some(hex) = hex_tok else {
            continue;
        };
        if !want_lower.is_empty() && trimmed.to_ascii_lowercase().contains(&want_lower) {
            return Some(hex.to_ascii_lowercase());
        }
        if tokens.len() <= 2 {
            standalone_candidates.push(hex.to_ascii_lowercase());
        }
    }
    if standalone_candidates.len() == 1 {
        return standalone_candidates.into_iter().next();
    }
    None
}

/// Builds a detached non-elevated PowerShell updater script that waits for the current
/// `pc-detective-x.exe` PID to exit, runs the SHA-256-verified Inno Setup installer, and
/// automatically relaunches `pc-detective-x.exe` upon exit code 0 before cleaning up temp files.
pub fn build_self_update_launcher_script(
    current_pid: u32,
    installer_path: &Path,
    relaunch_exe: &Path,
    temp_dir: &Path,
) -> String {
    let esc = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let inst = esc(installer_path);
    let exe = esc(relaunch_exe);
    let dir = esc(temp_dir);
    format!(
        r#"$ErrorActionPreference = 'SilentlyContinue'
$targetPid = {current_pid}
for ($i = 0; $i -lt 80; $i++) {{
    if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 250
}}
try {{
    $proc = Start-Process -FilePath '{inst}' -ArgumentList '/SP-','/SILENT','/CLOSEAPPLICATIONS','/NORESTART' -Wait -PassThru
    if ($proc -and $proc.ExitCode -eq 0 -and (Test-Path -LiteralPath '{exe}' -PathType Leaf)) {{
        Start-Process -FilePath '{exe}'
    }}
}} finally {{
    Start-Sleep -Seconds 1
    Remove-Item -LiteralPath '{dir}' -Recurse -Force -ErrorAction SilentlyContinue
}}
"#
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrePart {
    Num(u64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<PrePart>,
}

fn parse_release_version(raw: &str) -> Option<ParsedVersion> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('+')
        .next()
        .unwrap_or("")
        .trim();
    if cleaned.is_empty() {
        return None;
    }
    let (core, pre_opt) = match cleaned.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (cleaned, None),
    };
    let mut nums = core.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = nums.next().unwrap_or("0").parse::<u64>().ok()?;
    if nums.next().is_some() {
        return None;
    }

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_opt {
        for seg in pre.split(['.', '-']).filter(|s| !s.is_empty()) {
            // Split alphanumeric prerelease chunks like "rc1" -> ["rc", 1] so rc10 > rc2.
            let mut cur_digits = String::new();
            let mut cur_alpha = String::new();
            let flush = |alpha: &mut String, digits: &mut String, out: &mut Vec<PrePart>| {
                if !alpha.is_empty() {
                    out.push(PrePart::Text(alpha.to_ascii_lowercase()));
                    alpha.clear();
                }
                if !digits.is_empty() {
                    if let Ok(n) = digits.parse::<u64>() {
                        out.push(PrePart::Num(n));
                    }
                    digits.clear();
                }
            };
            for ch in seg.chars() {
                if ch.is_ascii_digit() {
                    if !cur_alpha.is_empty() {
                        prerelease.push(PrePart::Text(cur_alpha.to_ascii_lowercase()));
                        cur_alpha.clear();
                    }
                    cur_digits.push(ch);
                } else {
                    if !cur_digits.is_empty() {
                        if let Ok(n) = cur_digits.parse::<u64>() {
                            prerelease.push(PrePart::Num(n));
                        }
                        cur_digits.clear();
                    }
                    cur_alpha.push(ch);
                }
            }
            flush(&mut cur_alpha, &mut cur_digits, &mut prerelease);
        }
    }

    Some(ParsedVersion {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Compares two semantic / RC release version tags (e.g. `7.0.0-rc1` < `7.0.0-rc2` < `7.0.0` < `v7.1.0`).
pub fn compare_release_versions(a: &str, b: &str) -> Option<Ordering> {
    let va = parse_release_version(a)?;
    let vb = parse_release_version(b)?;
    let core_ord = (va.major, va.minor, va.patch).cmp(&(vb.major, vb.minor, vb.patch));
    if core_ord != Ordering::Equal {
        return Some(core_ord);
    }
    match (va.prerelease.is_empty(), vb.prerelease.is_empty()) {
        (true, true) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Greater), // final release > pre-release
        (false, true) => Some(Ordering::Less),    // pre-release < final release
        (false, false) => {
            for (pa, pb) in va.prerelease.iter().zip(vb.prerelease.iter()) {
                let ord = match (pa, pb) {
                    (PrePart::Num(x), PrePart::Num(y)) => x.cmp(y),
                    (PrePart::Text(x), PrePart::Text(y)) => x.cmp(y),
                    (PrePart::Num(_), PrePart::Text(_)) => Ordering::Less,
                    (PrePart::Text(_), PrePart::Num(_)) => Ordering::Greater,
                };
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            Some(va.prerelease.len().cmp(&vb.prerelease.len()))
        }
    }
}

/// Returns `true` strictly when `candidate_tag` is newer than `current_version`.
pub fn is_newer_release(current_version: &str, candidate_tag: &str) -> bool {
    compare_release_versions(candidate_tag, current_version) == Some(Ordering::Greater)
}

/// Parses a GitHub `/releases/latest` JSON payload into a validated `ReleaseInfo`.
pub fn parse_github_latest_release_json(
    json: &serde_json::Value,
    fallback_repo_slug: &str,
) -> Result<ReleaseInfo, UpdateErrorKind> {
    if json.get("draft").and_then(|v| v.as_bool()) == Some(true) {
        return Err(UpdateErrorKind::NoPublishedReleaseYet);
    }
    let tag_name = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or(UpdateErrorKind::InvalidResponse)?
        .to_owned();

    let release_name = json
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .chars()
        .take(120)
        .collect::<String>();

    let html_url = match json.get("html_url").and_then(|v| v.as_str()) {
        Some(raw) => validate_github_release_url(raw).ok_or(UpdateErrorKind::InvalidResponse)?,
        None => {
            let (owner, repo) = validate_github_repo_slug(fallback_repo_slug)
                .ok_or(UpdateErrorKind::InvalidRepositoryConfig)?;
            format!("https://github.com/{owner}/{repo}/releases/latest")
        }
    };

    let published_at = json
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect());

    let notes_summary = json
        .get("body")
        .and_then(|v| v.as_str())
        .map(|raw| {
            raw.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.chars().count() > 220 {
                format!("{}…", s.chars().take(219).collect::<String>())
            } else {
                s
            }
        });

    let prerelease = json
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let raw_body = json.get("body").and_then(|v| v.as_str()).unwrap_or("");
    let mut installer_asset_name: Option<String> = None;
    let mut installer_download_url: Option<String> = None;
    let mut checksum_asset_url: Option<String> = None;
    if let Some(assets) = json.get("assets").and_then(|v| v.as_array()) {
        for asset in assets {
            let Some(name) = asset.get("name").and_then(|v| v.as_str()).map(str::trim) else {
                continue;
            };
            let Some(url_raw) = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
            else {
                continue;
            };
            let Some(valid_url) = validate_github_asset_download_url(url_raw, fallback_repo_slug)
            else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if installer_asset_name.is_none()
                && lower.ends_with(".exe")
                && (lower.contains("setup") || lower.starts_with("pcdetective"))
            {
                if let Some(safe_name) = sanitize_single_exe_filename(name) {
                    installer_asset_name = Some(safe_name);
                    installer_download_url = Some(valid_url.clone());
                }
            }
            if lower.ends_with("-setup.exe.sha256")
                || lower.ends_with(".exe.sha256")
                || (checksum_asset_url.is_none()
                    && (lower == "sha256sums.txt" || lower.ends_with(".sha256")))
            {
                checksum_asset_url = Some(valid_url);
            }
        }
    }
    let expected_sha256 = installer_asset_name
        .as_deref()
        .and_then(|name| parse_sha256_for_asset(raw_body, name));

    Ok(ReleaseInfo {
        tag_name,
        release_name,
        html_url,
        published_at,
        notes_summary,
        prerelease,
        installer_asset_name,
        installer_download_url,
        checksum_asset_url,
        expected_sha256,
    })
}

/// Parses a GitHub `/releases` JSON array (supporting BOTH pre-releases like `rc1`/`rc2` and
/// stable releases) and selects the highest semantic/RC published non-draft release.
pub fn parse_github_releases_list_json(
    json: &serde_json::Value,
    fallback_repo_slug: &str,
) -> Result<ReleaseInfo, UpdateErrorKind> {
    if json.is_object() {
        return parse_github_latest_release_json(json, fallback_repo_slug);
    }
    let Some(items) = json.as_array() else {
        return Err(UpdateErrorKind::InvalidResponse);
    };
    let mut best: Option<ReleaseInfo> = None;
    for item in items {
        if item.get("draft").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let Ok(info) = parse_github_latest_release_json(item, fallback_repo_slug) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some(cur) => {
                compare_release_versions(&info.tag_name, &cur.tag_name) == Some(Ordering::Greater)
            }
        };
        if replace {
            best = Some(info);
        }
    }
    best.ok_or(UpdateErrorKind::NoPublishedReleaseYet)
}

fn github_get_with_allowlisted_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    user_agent: &str,
    accept: &str,
    max_redirects: usize,
    allow_cdn: bool,
) -> Result<ureq::Response, (UpdateErrorKind, String)> {
    let mut current_url = initial_url.to_owned();
    for hop in 0..=max_redirects {
        let mut req = agent
            .get(&current_url)
            .set("Accept", accept)
            .set("User-Agent", user_agent);
        if !allow_cdn {
            req = req.set("X-GitHub-Api-Version", "2022-11-28");
        }
        match req.call() {
            Ok(r) => {
                let status = r.status();
                if status == 200 {
                    return Ok(r);
                }
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if hop >= max_redirects {
                        return Err((
                            UpdateErrorKind::InvalidResponse,
                            format!("Too many redirects (HTTP {status})"),
                        ));
                    }
                    let Some(loc) = r.header("Location") else {
                        return Err((
                            UpdateErrorKind::InvalidResponse,
                            format!("Redirect HTTP {status} missing Location header"),
                        ));
                    };
                    let Some(next_url) = validate_allowlisted_https_redirect(loc, allow_cdn) else {
                        return Err((
                            UpdateErrorKind::InvalidResponse,
                            "Blocked unverified redirect host".to_owned(),
                        ));
                    };
                    current_url = next_url;
                    continue;
                }
                return Err((
                    UpdateErrorKind::InvalidResponse,
                    format!("Unexpected HTTP status {status}"),
                ));
            }
            Err(ureq::Error::Status(404, _)) => {
                return Err((
                    UpdateErrorKind::NoPublishedReleaseYet,
                    "HTTP 404".to_owned(),
                ));
            }
            Err(ureq::Error::Status(403 | 429, _)) => {
                return Err((
                    UpdateErrorKind::RateLimited,
                    "GitHub API rate limit".to_owned(),
                ));
            }
            Err(e) => {
                return Err((UpdateErrorKind::OfflineOrUnreachable, e.to_string()));
            }
        }
    }
    Err((
        UpdateErrorKind::InvalidResponse,
        "Redirect loop aborted".to_owned(),
    ))
}

fn fetch_latest_release_blocking(repo_slug: &str, current_version: &str) -> UpdateStatus {
    let Some((owner, repo)) = validate_github_repo_slug(repo_slug) else {
        return UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::InvalidRepositoryConfig,
            detail: "Invalid repository slug".to_owned(),
        };
    };
    let endpoint = format!("https://api.github.com/repos/{owner}/{repo}/releases?per_page=10");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout(Duration::from_secs(6))
        .redirects(0)
        .build();
    let ua = format!("PC-Detective/{current_version}");

    let r = match github_get_with_allowlisted_redirects(
        &agent,
        &endpoint,
        &ua,
        "application/vnd.github+json",
        2,
        false,
    ) {
        Ok(resp) => resp,
        Err((kind, detail)) => return UpdateStatus::OfflineOrError { kind, detail },
    };

    match r.into_json::<serde_json::Value>() {
        Ok(json) => match parse_github_releases_list_json(&json, repo_slug) {
            Ok(info) => {
                if is_newer_release(current_version, &info.tag_name) {
                    UpdateStatus::UpdateAvailable(info)
                } else {
                    UpdateStatus::UpToDate {
                        checked_tag: info.tag_name,
                        release_url: info.html_url,
                    }
                }
            }
            Err(kind) => UpdateStatus::OfflineOrError {
                kind,
                detail: "Failed to validate release payload".to_owned(),
            },
        },
        Err(e) => UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::InvalidResponse,
            detail: e.to_string(),
        },
    }
}

fn read_response_bounded(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut reader = resp.into_reader().take((max_bytes as u64) + 1);
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| format!("Download read failed: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "Downloaded file exceeded safety limit ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

fn run_self_update_blocking(
    info: ReleaseInfo,
    repo_slug: String,
    relaunch_exe: PathBuf,
    current_pid: u32,
    tx: crossbeam_channel::Sender<SelfUpdateStatus>,
) {
    let fail = |en: &str, ar: &str| {
        let _ = tx.send(SelfUpdateStatus::Failed {
            message_en: en.to_owned(),
            message_ar: ar.to_owned(),
        });
    };

    let Some(asset_name) = info
        .installer_asset_name
        .as_deref()
        .and_then(sanitize_single_exe_filename)
    else {
        fail(
            "This release does not publish a verified Setup.exe installer asset. Open the GitHub release page to update manually.",
            "لا يحتوي هذا الإصدار على ملف تثبيت Setup.exe موثّق. افتح صفحة الإصدار على GitHub للتحديث يدوياً.",
        );
        return;
    };
    let Some(installer_url) = info
        .installer_download_url
        .as_deref()
        .and_then(|u| validate_github_asset_download_url(u, &repo_slug))
    else {
        fail(
            "Blocked unverified installer download URL outside the configured GitHub repository.",
            "تم حظر رابط تنزيل غير موثّق خارج مستودع GitHub المعتمد.",
        );
        return;
    };

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout_read(Duration::from_secs(90))
        .redirects(0)
        .build();
    let ua = format!("PC-Detective/{APP_RELEASE_VERSION}");

    let _ = tx.send(SelfUpdateStatus::Working {
        stage_en: format!("Fetching verified SHA-256 checksum for {}…", info.tag_name),
        stage_ar: format!(
            "جارٍ جلب بصمة SHA-256 الموثّقة للإصدار {}…",
            crate::ui::i18n::isolate_ltr(&info.tag_name)
        ),
    });

    let expected_sha = if let Some(cs_url_raw) = info.checksum_asset_url.as_deref() {
        let Some(cs_url) = validate_github_asset_download_url(cs_url_raw, &repo_slug) else {
            fail(
                "Blocked unverified checksum asset URL.",
                "تم حظر رابط ملف البصمة غير الموثّق.",
            );
            return;
        };
        match github_get_with_allowlisted_redirects(
            &agent,
            &cs_url,
            &ua,
            "application/octet-stream",
            3,
            true,
        ) {
            Ok(resp) => match read_response_bounded(resp, MAX_CHECKSUM_DOWNLOAD_BYTES) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    parse_sha256_for_asset(&text, &asset_name)
                        .or_else(|| info.expected_sha256.clone())
                }
                Err(_) => info.expected_sha256.clone(),
            },
            Err(_) => info.expected_sha256.clone(),
        }
    } else {
        info.expected_sha256.clone()
    };

    let Some(expected_sha) = expected_sha.filter(|h| is_valid_sha256_hex(h)) else {
        fail(
            "Release SHA-256 checksum could not be verified — update aborted safely.",
            "تعذّر التحقق من بصمة SHA-256 للإصدار — تم إلغاء التحديث حفاظاً على الأمان.",
        );
        return;
    };

    let _ = tx.send(SelfUpdateStatus::Working {
        stage_en: format!("Downloading {asset_name} from GitHub…"),
        stage_ar: format!(
            "جارٍ تنزيل {} من GitHub…",
            crate::ui::i18n::isolate_ltr(&asset_name)
        ),
    });

    let installer_bytes = match github_get_with_allowlisted_redirects(
        &agent,
        &installer_url,
        &ua,
        "application/octet-stream",
        3,
        true,
    ) {
        Ok(resp) => match read_response_bounded(resp, MAX_INSTALLER_DOWNLOAD_BYTES) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                fail(
                    "Downloaded installer file was empty.",
                    "ملف المثبّت المُنزّل فارغ.",
                );
                return;
            }
            Err(e) => {
                fail(
                    &format!("Installer download failed: {e}"),
                    "فشل تنزيل ملف التحديث من GitHub.",
                );
                return;
            }
        },
        Err(_) => {
            fail(
                "Could not download installer from GitHub Releases.",
                "تعذّر تنزيل المثبّت من إصدارات GitHub.",
            );
            return;
        }
    };

    let _ = tx.send(SelfUpdateStatus::Working {
        stage_en: "Verifying Windows CNG SHA-256 checksum…".to_owned(),
        stage_ar: "جارٍ مطابقة بصمة SHA-256 قبل التشغيل…".to_owned(),
    });

    let actual_sha = pcdx_recovery::crypto::sha256_hex(&installer_bytes).to_ascii_lowercase();
    let expected_lower = expected_sha.to_ascii_lowercase();
    if !pcdx_recovery::crypto::constant_time_eq(actual_sha.as_bytes(), expected_lower.as_bytes()) {
        fail(
            "SHA-256 checksum mismatch detected — downloaded file was discarded without executing.",
            "عدم تطابق بصمة SHA-256 — تم حذف الملف المُنزّل فوراً دون تشغيله.",
        );
        return;
    }

    let temp_dir = std::env::temp_dir().join(format!(
        "pcdx-self-update-{}-{}",
        current_pid,
        chrono::Utc::now().timestamp_millis()
    ));
    if std::fs::create_dir_all(&temp_dir).is_err() {
        fail(
            "Failed to create temporary update directory.",
            "تعذّر إنشاء مجلد التحديث المؤقت.",
        );
        return;
    }
    let installer_path = temp_dir.join(&asset_name);
    if std::fs::write(&installer_path, &installer_bytes).is_err() {
        let _ = std::fs::remove_dir_all(&temp_dir);
        fail(
            "Failed to save verified installer to temporary folder.",
            "تعذّر حفظ المثبّت الموثّق في المجلد المؤقت.",
        );
        return;
    }
    let launcher_path = temp_dir.join("pcdx_apply_update.ps1");
    let script =
        build_self_update_launcher_script(current_pid, &installer_path, &relaunch_exe, &temp_dir);
    if std::fs::write(&launcher_path, script).is_err() {
        let _ = std::fs::remove_dir_all(&temp_dir);
        fail(
            "Failed to prepare update relaunch script.",
            "تعذّر تجهيز نص تشغيل التحديث وإعادة الإطلاق.",
        );
        return;
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let ps_exe = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        match std::process::Command::new(ps_exe)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&launcher_path)
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
        {
            Ok(_) => {
                let _ = tx.send(SelfUpdateStatus::Launching {
                    version_tag: info.tag_name,
                });
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&temp_dir);
                fail(
                    &format!("Failed to launch verified updater: {e}"),
                    "تعذّر تشغيل المثبّت الموثّق.",
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = std::fs::remove_dir_all(&temp_dir);
        fail(
            "In-app self-update is supported on Windows.",
            "التحديث التلقائي داخل التطبيق مدعوم على ويندوز فقط.",
        );
    }
}

/// Safely opens a verified `https://github.com/...` release page in the user's default browser.
/// Strictly blocked in Safe Mode and headless test mode.
pub fn open_verified_release_url(
    raw_url: &str,
    safe_mode: bool,
    headless_test_mode: bool,
    lang: Language,
) -> Result<(), String> {
    if safe_mode {
        return Err(match lang {
            Language::English => {
                "Opening external links is blocked while Safe Mode is active.".to_owned()
            }
            Language::Arabic => "فتح الروابط الخارجية محظور أثناء تفعيل الوضع الآمن.".to_owned(),
        });
    }
    if headless_test_mode {
        return Err(match lang {
            Language::English => "External browser launch is disabled in test mode.".to_owned(),
            Language::Arabic => "فتح المتصفح الخارجي معطّل في وضع الاختبار.".to_owned(),
        });
    }
    let Some(verified_url) = validate_github_release_url(raw_url) else {
        return Err(match lang {
            Language::English => "Blocked untrusted non-GitHub release URL.".to_owned(),
            Language::Arabic => "تم حظر رابط غير موثوق خارج github.com.".to_owned(),
        });
    };

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let explorer = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("explorer.exe");
        std::process::Command::new(explorer)
            .arg(&verified_url)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open browser: {e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = verified_url;
        Err("Opening GitHub links is supported on Windows.".to_owned())
    }
}

/// Non-blocking controller embedded inside `PcDetectiveApp` for GitHub Release update checks
/// and verified in-app self-update downloads.
#[derive(Default)]
pub struct UpdateCheckerController {
    pub status: UpdateStatus,
    pub last_checked_utc: Option<String>,
    pub open_link_feedback: Option<(String, bool)>,
    pub self_update: SelfUpdateStatus,
    pending_rx: Option<Receiver<UpdateStatus>>,
    self_update_rx: Option<Receiver<SelfUpdateStatus>>,
    startup_check_dispatched: bool,
    ready_to_exit_for_update: bool,
}

impl UpdateCheckerController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_checking(&self) -> bool {
        self.pending_rx.is_some() || matches!(self.status, UpdateStatus::Checking)
    }

    pub fn is_updating(&self) -> bool {
        self.self_update_rx.is_some() || self.self_update.is_busy()
    }

    pub fn has_update(&self) -> bool {
        self.status.has_update()
    }

    pub fn available_release(&self) -> Option<&ReleaseInfo> {
        self.status.available_release()
    }

    pub fn take_ready_to_exit_for_update(&mut self) -> bool {
        std::mem::take(&mut self.ready_to_exit_for_update)
    }

    /// Synchronizes controller state whenever Safe Mode is toggled at runtime so in-flight
    /// checks and stale Update Available pills never remain active in Safe Mode.
    pub fn sync_safe_mode(&mut self, safe_mode: bool) {
        if safe_mode {
            self.pending_rx = None;
            self.self_update_rx = None;
            self.ready_to_exit_for_update = false;
            self.self_update = SelfUpdateStatus::Idle;
            self.status = UpdateStatus::BlockedBySafeMode;
        } else if matches!(self.status, UpdateStatus::BlockedBySafeMode) {
            self.status = UpdateStatus::Idle;
        }
    }

    /// Triggers at most one non-blocking startup check when permitted.
    pub fn maybe_start_auto_check(
        &mut self,
        repo_slug: &str,
        auto_check_enabled: bool,
        safe_mode: bool,
        headless_test_mode: bool,
        suppress_network_preview: bool,
    ) {
        if self.startup_check_dispatched {
            return;
        }
        self.startup_check_dispatched = true;

        if let Ok(demo_tag) = std::env::var("PCDX_DEMO_UPDATE_AVAILABLE") {
            let trimmed = demo_tag.trim();
            if !trimmed.is_empty() {
                let (owner, repo) = validate_github_repo_slug(repo_slug)
                    .unwrap_or_else(|| ("itsALONE".to_owned(), "pc-detective".to_owned()));
                let asset = format!("PCDetectiveX-{}-Setup.exe", trimmed.trim_start_matches('v'));
                self.status = UpdateStatus::UpdateAvailable(ReleaseInfo {
                    tag_name: trimmed.to_owned(),
                    release_name: format!("PC Detective {trimmed}"),
                    html_url: format!("https://github.com/{owner}/{repo}/releases/tag/{trimmed}"),
                    published_at: Some("2026-12-07T08:00:00Z".to_owned()),
                    notes_summary: Some(
                        "Includes UI polish, everyday Optimizer explanations, and RTL layout refinements."
                            .to_owned(),
                    ),
                    prerelease: trimmed.contains('-'),
                    installer_asset_name: Some(asset.clone()),
                    installer_download_url: Some(format!(
                        "https://github.com/{owner}/{repo}/releases/download/{trimmed}/{asset}"
                    )),
                    checksum_asset_url: Some(format!(
                        "https://github.com/{owner}/{repo}/releases/download/{trimmed}/{asset}.sha256"
                    )),
                    expected_sha256: None,
                });
                self.last_checked_utc = Some("2026-12-07T09:00:00Z".to_owned());
                return;
            }
        }

        if safe_mode {
            self.status = UpdateStatus::BlockedBySafeMode;
            return;
        }
        if !auto_check_enabled || headless_test_mode || suppress_network_preview {
            return;
        }
        self.trigger_check(repo_slug, safe_mode, headless_test_mode);
    }

    /// Starts a verified, non-blocking in-app self-update download + SHA-256 check + relaunch.
    /// Strictly refuses in Safe Mode, headless test mode, or while an active game/anti-cheat runs.
    pub fn start_self_update(
        &mut self,
        repo_slug: &str,
        safe_mode: bool,
        headless_test_mode: bool,
        game_active: bool,
    ) {
        if self.is_updating() {
            return;
        }
        if safe_mode {
            self.self_update = SelfUpdateStatus::Failed {
                message_en: "In-app updates are blocked while Safe Mode is active.".to_owned(),
                message_ar: "التحديث داخل التطبيق محظور أثناء تفعيل الوضع الآمن.".to_owned(),
            };
            return;
        }
        if headless_test_mode {
            self.self_update = SelfUpdateStatus::Failed {
                message_en: "In-app self-update is disabled in test mode.".to_owned(),
                message_ar: "التحديث التلقائي معطّل في وضع الاختبار.".to_owned(),
            };
            return;
        }
        if game_active {
            self.self_update = SelfUpdateStatus::Failed {
                message_en:
                    "Close active games before installing an update (Gaming Safety Gate active)."
                        .to_owned(),
                message_ar: "أغلق الألعاب النشطة أولاً قبل تثبيت التحديث (بوابة أمان اللعب مفعّلة)."
                    .to_owned(),
            };
            return;
        }
        let Some(info) = self.available_release().cloned() else {
            return;
        };
        if !info.can_self_update() {
            self.self_update = SelfUpdateStatus::Failed {
                message_en: "This release has no verified Setup.exe + SHA-256 checksum asset yet. Use Open GitHub Release Page instead.".to_owned(),
                message_ar: "لا يرفق هذا الإصدار ملف Setup.exe وبصمة SHA-256 بعد. استخدم «فتح صفحة الإصدار على GitHub».".to_owned(),
            };
            return;
        }
        let Ok(current_exe) = std::env::current_exe() else {
            self.self_update = SelfUpdateStatus::Failed {
                message_en: "Unable to resolve current application executable path.".to_owned(),
                message_ar: "تعذّر تحديد مسار البرنامج التنفيذي الحالي.".to_owned(),
            };
            return;
        };
        let (tx, rx) = bounded(8);
        self.self_update = SelfUpdateStatus::Working {
            stage_en: "Starting verified update download…".to_owned(),
            stage_ar: "جارٍ بدء تنزيل التحديث الموثّق…".to_owned(),
        };
        self.self_update_rx = Some(rx);
        let repo = repo_slug.trim().to_owned();
        let pid = std::process::id();
        std::thread::spawn(move || {
            run_self_update_blocking(info, repo, current_exe, pid, tx);
        });
    }

    /// Starts a manual or automatic non-blocking check against GitHub Releases.
    pub fn trigger_check(&mut self, repo_slug: &str, safe_mode: bool, headless_test_mode: bool) {
        self.open_link_feedback = None;
        if safe_mode {
            self.pending_rx = None;
            self.status = UpdateStatus::BlockedBySafeMode;
            return;
        }
        if headless_test_mode {
            self.pending_rx = None;
            self.status = UpdateStatus::OfflineOrError {
                kind: UpdateErrorKind::OfflineOrUnreachable,
                detail: "Network update checks are disabled in headless test mode.".to_owned(),
            };
            return;
        }
        if self.pending_rx.is_some() {
            return;
        }
        let repo = repo_slug.trim().to_owned();
        let (tx, rx) = bounded(1);
        self.status = UpdateStatus::Checking;
        self.pending_rx = Some(rx);
        std::thread::spawn(move || {
            let result = fetch_latest_release_blocking(&repo, APP_RELEASE_VERSION);
            let _ = tx.send(result);
        });
    }

    /// Polls any in-flight check or self-update without blocking the UI thread.
    /// Returns `true` if a background update operation is still running.
    pub fn poll(&mut self) -> bool {
        let mut active = false;
        if let Some(ref rx) = self.pending_rx {
            match rx.try_recv() {
                Ok(next_status) => {
                    self.status = next_status;
                    self.last_checked_utc = Some(chrono::Utc::now().to_rfc3339());
                    self.pending_rx = None;
                }
                Err(TryRecvError::Empty) => {
                    active = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.status = UpdateStatus::OfflineOrError {
                        kind: UpdateErrorKind::OfflineOrUnreachable,
                        detail: "Update check worker exited unexpectedly".to_owned(),
                    };
                    self.pending_rx = None;
                }
            }
        }
        let mut clear_self_rx = false;
        if let Some(ref rx) = self.self_update_rx {
            loop {
                match rx.try_recv() {
                    Ok(st) => {
                        let done = matches!(
                            st,
                            SelfUpdateStatus::Launching { .. } | SelfUpdateStatus::Failed { .. }
                        );
                        if matches!(st, SelfUpdateStatus::Launching { .. }) {
                            self.ready_to_exit_for_update = true;
                        }
                        self.self_update = st;
                        if done {
                            clear_self_rx = true;
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => {
                        active = true;
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        if self.self_update.is_busy() {
                            self.self_update = SelfUpdateStatus::Failed {
                                message_en: "Update worker exited unexpectedly.".to_owned(),
                                message_ar: "توقّف عامل التحديث بشكل غير متوقع.".to_owned(),
                            };
                        }
                        clear_self_rx = true;
                        break;
                    }
                }
            }
        }
        if clear_self_rx {
            self.self_update_rx = None;
        }
        active
    }

    /// Deterministic test/preview setter (zero network).
    pub fn set_status_for_test(&mut self, status: UpdateStatus) {
        self.pending_rx = None;
        self.startup_check_dispatched = true;
        self.status = status;
    }
}
