//! Safe, read-only, non-blocking GitHub Releases update checker for PC Detective X V7.
//!
//! Security & privacy guarantees:
//! - Strictly read-only HTTPS GET to `https://api.github.com/repos/{owner}/{repo}/releases/latest`.
//! - Zero auto-downloads, zero silent installers, zero telemetry uploads, zero credentials sent.
//! - Strictly blocked in Safe Mode and in headless test mode (zero sockets opened).
//! - Redirects disabled (`redirects(0)`) and release links strictly validated as `https://github.com/...`.

use crate::settings::Language;
use crossbeam_channel::{bounded, Receiver, TryRecvError};
use std::cmp::Ordering;
use std::time::Duration;

pub const APP_RELEASE_VERSION: &str = "7.0.0-rc1";
pub const APP_BUILD_LABEL: &str = "R6.5.3";
pub const DEFAULT_GITHUB_UPDATES_REPO: &str = "pc-detective-x/pc-detective-x";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub release_name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub notes_summary: Option<String>,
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

    Ok(ReleaseInfo {
        tag_name,
        release_name,
        html_url,
        published_at,
        notes_summary,
    })
}

fn fetch_latest_release_blocking(repo_slug: &str, current_version: &str) -> UpdateStatus {
    let Some((owner, repo)) = validate_github_repo_slug(repo_slug) else {
        return UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::InvalidRepositoryConfig,
            detail: "Invalid repository slug".to_owned(),
        };
    };
    let endpoint = format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout(Duration::from_secs(5))
        .redirects(0)
        .build();

    let resp = agent
        .get(&endpoint)
        .set("Accept", "application/vnd.github+json")
        .set("User-Agent", &format!("PC-Detective-X/{current_version}"))
        .set("X-GitHub-Api-Version", "2022-11-28")
        .call();

    match resp {
        Ok(r) => match r.into_json::<serde_json::Value>() {
            Ok(json) => match parse_github_latest_release_json(&json, repo_slug) {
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
        },
        Err(ureq::Error::Status(404, _)) => UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::NoPublishedReleaseYet,
            detail: "HTTP 404".to_owned(),
        },
        Err(ureq::Error::Status(403 | 429, _)) => UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::RateLimited,
            detail: "GitHub API rate limit".to_owned(),
        },
        Err(e) => UpdateStatus::OfflineOrError {
            kind: UpdateErrorKind::OfflineOrUnreachable,
            detail: e.to_string(),
        },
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
        std::process::Command::new("explorer.exe")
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

/// Non-blocking controller embedded inside `PcDetectiveApp` for GitHub Release update checks.
#[derive(Default)]
pub struct UpdateCheckerController {
    pub status: UpdateStatus,
    pub last_checked_utc: Option<String>,
    pub open_link_feedback: Option<(String, bool)>,
    pending_rx: Option<Receiver<UpdateStatus>>,
    startup_check_dispatched: bool,
}

impl UpdateCheckerController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_checking(&self) -> bool {
        self.pending_rx.is_some() || matches!(self.status, UpdateStatus::Checking)
    }

    pub fn has_update(&self) -> bool {
        self.status.has_update()
    }

    pub fn available_release(&self) -> Option<&ReleaseInfo> {
        self.status.available_release()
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
                    .unwrap_or_else(|| ("pc-detective-x".to_owned(), "pc-detective-x".to_owned()));
                self.status = UpdateStatus::UpdateAvailable(ReleaseInfo {
                    tag_name: trimmed.to_owned(),
                    release_name: format!("PC Detective {trimmed}"),
                    html_url: format!("https://github.com/{owner}/{repo}/releases/tag/{trimmed}"),
                    published_at: Some("2026-12-07T08:00:00Z".to_owned()),
                    notes_summary: Some(
                        "Includes UI polish, everyday Optimizer explanations, and RTL layout refinements."
                            .to_owned(),
                    ),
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

    /// Polls any in-flight check without blocking the UI thread. Returns `true` if still checking.
    pub fn poll(&mut self) -> bool {
        let Some(ref rx) = self.pending_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(next_status) => {
                self.status = next_status;
                self.last_checked_utc = Some(chrono::Utc::now().to_rfc3339());
                self.pending_rx = None;
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => {
                self.status = UpdateStatus::OfflineOrError {
                    kind: UpdateErrorKind::OfflineOrUnreachable,
                    detail: "Update check worker exited unexpectedly".to_owned(),
                };
                self.pending_rx = None;
                false
            }
        }
    }

    /// Deterministic test/preview setter (zero network).
    pub fn set_status_for_test(&mut self, status: UpdateStatus) {
        self.pending_rx = None;
        self.startup_check_dispatched = true;
        self.status = status;
    }
}
