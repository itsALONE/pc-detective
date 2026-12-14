use crate::diagnostics::game_perf::{
    attach_disk_latency_to_correlated, build_game_session_summary, AnalysisScope,
    FrameCaptureStatus, FrameCaptureUnavailableReason, FrameStatsSummary,
};
use crate::diagnostics::stutter_evidence::{episode_feedback_key, UserStutterFeedbackEntry};
use crate::settings::{AppSettings, Language, UiViewMode};
use crate::storage::game_sessions::{
    compare_saved_sessions, compute_v614_spikes_view_read_only,
    compute_v614_stutter_view_read_only, ComparisonDeltaTone, ComparisonMetricRow,
    ComparisonScopeMode, ComparisonWarningLevel, GameSessionStore, RetentionPolicy,
    SavedGameSessionRecord, SavedSessionDetailLevel, SavedSessionStatus, SavedSessionSummary,
    SessionComparisonResult, SessionTriggerKind,
};
use crate::ui::i18n::tr_logical;
use crate::ui::locale_catalog::TextKey;
use crate::ui::rtl;
use crate::ui::screens_game::{
    crash_tone, format_duration_hms, pacing_regime_tone, render_before_during_after_card,
    render_crash_classification_card_inner, render_hardware_only_session_charts_with_frames,
    render_hero_fps_kpis, render_incident_timeline_card, render_live_frame_plots,
    render_session_summary_card, render_stutter_diagnosis_summary_card,
    render_stutter_episodes_table_and_inspector, simple_stutter_status_label,
    stutter_classification_tone, CachedSavedStutterView, EpisodeExplorerUiStateMut,
    GameDetectiveState, GameSubPage, LiveFramePlotCfg, SpikeExplorerUiStateMut,
};
use crate::ui::theme::{
    card_frame, responsive_cols, status_strip_frame, subcard_frame, ButtonVariant, Palette,
    SeverityTone,
};
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::WindowsSystemEvent;
use chrono::{DateTime, Local};
use egui::{Color32, ScrollArea, Ui};

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

const MAX_CONCURRENT_SESSION_LOADERS: usize = 2;
const MAX_DECODED_SESSION_CACHE: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsyncSessionLoadStatus {
    Loading,
    Failed { error_en: String, error_ar: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedComparisonKey {
    pub session_a_id: String,
    pub session_b_id: String,
    pub scope_a: ComparisonScopeMode,
    pub scope_b: ComparisonScopeMode,
    pub ptr_a: usize,
    pub ptr_b: usize,
}

#[derive(Debug, Clone)]
pub struct CachedSessionComparison {
    pub key: CachedComparisonKey,
    pub result: Arc<SessionComparisonResult>,
}

struct PendingLoadJob {
    root_dir: PathBuf,
    session_id: String,
    pinned_override: Option<(bool, Option<i64>)>,
}

struct AsyncSessionLoadResult {
    session_id: String,
    outcome: Result<Arc<SavedGameSessionRecord>, crate::storage::game_sessions::SessionLoadFailure>,
}

struct WorkerSlotGuard(Arc<AtomicUsize>);
impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded non-blocking session loader + small `Arc` cache so comparison, history browsing,
/// swaps, and corrupted/missing archive handling never block the UI thread or spin at 60Hz.
pub struct SavedSessionAsyncLoader {
    tx: Sender<AsyncSessionLoadResult>,
    rx: Receiver<AsyncSessionLoadResult>,
    in_flight: HashSet<String>,
    pending_queue: VecDeque<PendingLoadJob>,
    active_workers: Arc<AtomicUsize>,
    slot_status: HashMap<String, AsyncSessionLoadStatus>,
    decoded_cache: VecDeque<(String, Arc<SavedGameSessionRecord>)>,
    pub pending_open_session_id: Option<String>,
}

impl Default for SavedSessionAsyncLoader {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            in_flight: HashSet::new(),
            pending_queue: VecDeque::new(),
            active_workers: Arc::new(AtomicUsize::new(0)),
            slot_status: HashMap::new(),
            decoded_cache: VecDeque::new(),
            pending_open_session_id: None,
        }
    }
}

impl SavedSessionAsyncLoader {
    pub fn get_cached(&self, session_id: &str) -> Option<Arc<SavedGameSessionRecord>> {
        self.decoded_cache
            .iter()
            .rev()
            .find(|(id, _)| id == session_id)
            .map(|(_, rec)| Arc::clone(rec))
    }

    pub fn insert_cached(&mut self, record: Arc<SavedGameSessionRecord>) {
        let id = record.summary.session_id.clone();
        self.slot_status.remove(&id);
        self.decoded_cache.retain(|(existing, _)| existing != &id);
        if self.decoded_cache.len() >= MAX_DECODED_SESSION_CACHE {
            self.decoded_cache.pop_front();
        }
        self.decoded_cache.push_back((id, record));
    }

    pub fn evict_cached(&mut self, session_id: &str) {
        self.decoded_cache
            .retain(|(existing, _)| existing != session_id);
    }

    pub fn clear_all_cached(&mut self) {
        self.decoded_cache.clear();
    }

    pub fn status_for(&self, session_id: &str) -> Option<&AsyncSessionLoadStatus> {
        self.slot_status.get(session_id)
    }

    pub fn is_loading_any(&self) -> bool {
        !self.in_flight.is_empty()
    }

    pub fn clear_failure(&mut self, session_id: &str) {
        if matches!(
            self.slot_status.get(session_id),
            Some(AsyncSessionLoadStatus::Failed { .. })
        ) {
            self.slot_status.remove(session_id);
        }
    }

    pub fn request_load(
        &mut self,
        root_dir: &Path,
        session_id: &str,
        pinned_override: Option<(bool, Option<i64>)>,
    ) {
        if self.get_cached(session_id).is_some() || self.in_flight.contains(session_id) {
            return;
        }
        if matches!(
            self.slot_status.get(session_id),
            Some(AsyncSessionLoadStatus::Failed { .. })
        ) {
            // Do not re-read failed/damaged `.pcdxs` archives at 60Hz; wait for explicit Retry.
            return;
        }
        self.in_flight.insert(session_id.to_owned());
        self.slot_status
            .insert(session_id.to_owned(), AsyncSessionLoadStatus::Loading);
        self.pending_queue.push_back(PendingLoadJob {
            root_dir: root_dir.to_path_buf(),
            session_id: session_id.to_owned(),
            pinned_override,
        });
        self.pump_queue();
    }

    fn pump_queue(&mut self) {
        while self.active_workers.load(Ordering::Acquire) < MAX_CONCURRENT_SESSION_LOADERS {
            let Some(job) = self.pending_queue.pop_front() else {
                break;
            };
            self.active_workers.fetch_add(1, Ordering::AcqRel);
            let workers = Arc::clone(&self.active_workers);
            let tx = self.tx.clone();
            let sid = job.session_id.clone();
            let root = job.root_dir;
            let pinned = job.pinned_override;
            let spawn_res = std::thread::Builder::new()
                .name("pcdx-session-loader".to_owned())
                .spawn(move || {
                    let _guard = WorkerSlotGuard(workers);
                    let outcome =
                        GameSessionStore::load_session_from_dir(&root, &sid, pinned).map(Arc::new);
                    let _ = tx.send(AsyncSessionLoadResult {
                        session_id: sid,
                        outcome,
                    });
                });
            if let Err(e) = spawn_res {
                self.active_workers.fetch_sub(1, Ordering::AcqRel);
                self.in_flight.remove(&job.session_id);
                self.slot_status.insert(
                    job.session_id,
                    AsyncSessionLoadStatus::Failed {
                        error_en: format!("Unable to start session loader thread: {e}"),
                        error_ar: format!("تعذر تشغيل خيط تحميل الجلسة: {e}"),
                    },
                );
            }
        }
    }

    /// Drains finished background decodes, binds any matching Compare A/B slots, and returns
    /// an archive record ready to open if the user clicked Open Session.
    pub fn poll(
        &mut self,
        compare_a_id: Option<&str>,
        compare_b_id: Option<&str>,
        compare_loaded_a: &mut Option<Arc<SavedGameSessionRecord>>,
        compare_loaded_b: &mut Option<Arc<SavedGameSessionRecord>>,
        action_banner: &mut Option<(String, bool)>,
        lang: Language,
    ) -> Option<Arc<SavedGameSessionRecord>> {
        let mut ready_to_open: Option<Arc<SavedGameSessionRecord>> = None;
        while let Ok(msg) = self.rx.try_recv() {
            self.in_flight.remove(&msg.session_id);
            match msg.outcome {
                Ok(rec) => {
                    self.insert_cached(Arc::clone(&rec));
                    if compare_a_id == Some(msg.session_id.as_str()) {
                        *compare_loaded_a = Some(Arc::clone(&rec));
                    }
                    if compare_b_id == Some(msg.session_id.as_str()) {
                        *compare_loaded_b = Some(Arc::clone(&rec));
                    }
                    if self.pending_open_session_id.as_deref() == Some(msg.session_id.as_str()) {
                        self.pending_open_session_id = None;
                        ready_to_open = Some(rec);
                    }
                }
                Err(failure) => {
                    let error_en = failure.localized_message(Language::English);
                    let error_ar = failure.localized_message(Language::Arabic);
                    if self.pending_open_session_id.as_deref() == Some(msg.session_id.as_str()) {
                        self.pending_open_session_id = None;
                        *action_banner = Some((failure.localized_message(lang), false));
                    }
                    self.slot_status.insert(
                        msg.session_id,
                        AsyncSessionLoadStatus::Failed { error_en, error_ar },
                    );
                }
            }
        }
        self.pump_queue();
        ready_to_open
    }
}

pub(crate) fn format_local_datetime_short(unix_ms: i64) -> String {
    DateTime::from_timestamp_millis(unix_ms)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "Unknown".to_owned())
}

pub(crate) fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", (bytes as f64) / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", (bytes as f64) / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn status_tone(status: SavedSessionStatus) -> SeverityTone {
    match status {
        SavedSessionStatus::Recording => SeverityTone::Info,
        SavedSessionStatus::Completed => SeverityTone::Ok,
        SavedSessionStatus::Interrupted => SeverityTone::Warn,
    }
}

/// Top mode banner clearly distinguishing LIVE SESSION vs SAVED SESSION (Read-Only Historical Archive),
/// plus persistent storage quota warnings whenever persistent saving halted due to full storage.
pub(crate) fn render_session_mode_banner(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    session_store: Option<&mut GameSessionStore>,
    settings: &AppSettings,
    now_ms: i64,
) {
    let lang = settings.language;
    let store_ref = session_store.as_deref();

    if let Some(warn_msg) = store_ref
        .and_then(|s| s.storage_halt_warning(lang))
        .map(ToOwned::to_owned)
    {
        status_strip_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(lang, "Storage Quota Full", "اكتملت سعة التخزين"),
                    );
                    rtl::label_colored(ui, lang, &warn_msg, Palette::ACCENT_AMBER);
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Manage Saved Sessions", "إدارة الجلسات المحفوظة"),
                        None,
                    )
                    .clicked()
                    {
                        state.viewed_saved_session = None;
                        state.active_subpage = GameSubPage::SessionHistory;
                    }
                });
            });
        });
        ui.add_space(6.0);
    }

    let Some(record_arc) = state.viewed_saved_session.clone() else {
        return;
    };

    let s = record_arc.summary.clone();
    let live_running = state.live_capture_handle.is_some()
        || state
            .active_session
            .as_ref()
            .is_some_and(|sess| sess.is_active);
    let mut request_return_live = false;
    let mut request_go_history = false;
    let mut request_compare = false;
    let mut toggle_pin: Option<bool> = None;

    let simple_view = !settings.view_mode.is_advanced();
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let friendly = crate::ui::app_names::resolve_friendly_app_name(
                s.exe_path.as_deref(),
                &s.game_name,
            );
            if simple_view {
                let total_secs = s.duration_ms / 1000;
                let short_dur = if total_secs >= 3600 {
                    format!("{}h {}m", total_secs / 3600, (total_secs % 3600) / 60)
                } else if total_secs >= 60 {
                    format!("{}m", total_secs / 60)
                } else {
                    format!("{total_secs}s")
                };
                let title_line = if lang == Language::Arabic {
                    format!(
                        "لعبة مسجلة: {} · \u{2066}{short_dur}\u{2069}",
                        friendly.display_name
                    )
                } else {
                    format!("Recorded Game: {} · {short_dur}", friendly.display_name)
                };
                rtl::row_wrapped(ui, lang, |ui| {
                    crate::ui::icons::draw_process_icon(
                        ui,
                        s.exe_path.as_deref(),
                        &s.game_name,
                        true,
                        20.0,
                    );
                    rtl::strong(ui, lang, &title_line, Palette::ACCENT_CYAN);
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(lang, "Recorded Archive", "أرشيف مسجل"),
                    );
                    if rtl::btn_primary(
                        ui,
                        lang,
                        tr_logical(lang, "Back to Live", "العودة للمباشر"),
                        Some(tr_logical(
                            lang,
                            "Return to live FPS and game monitoring",
                            "العودة إلى المراقبة المباشرة للفريمات",
                        )),
                    )
                    .clicked()
                    {
                        request_return_live = true;
                    }
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Saved Sessions", "الجلسات المحفوظة"),
                        None,
                    )
                    .clicked()
                    {
                        request_go_history = true;
                    }
                });
            } else {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(
                            lang,
                            "SAVED SESSION (READ-ONLY ARCHIVE)",
                            "جلسة محفوظة (أرشيف للقراءة فقط)",
                        ),
                    );
                    crate::ui::icons::draw_process_icon(
                        ui,
                        s.exe_path.as_deref(),
                        &s.game_name,
                        true,
                        20.0,
                    );
                    crate::ui::app_names::render_friendly_name_inline(
                        ui,
                        lang,
                        &friendly,
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(ui, lang, status_tone(s.status), s.status.label(lang));
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        &format_local_datetime_short(s.started_at_unix_ms),
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Neutral,
                        &format_duration_hms(s.duration_ms),
                    );
                    if s.pinned {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(lang, "Pinned", "مثبتة"),
                        );
                    }
                    if live_running {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Ok,
                            tr_logical(
                                lang,
                                "Live capture running in background",
                                "المراقبة الحية مستمرة بالخلفية",
                            ),
                        );
                    }
                });

                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_primary(
                        ui,
                        lang,
                        tr_logical(lang, "Return to Live Session", "العودة للجلسة الحية"),
                        Some(tr_logical(
                            lang,
                            "Close read-only historical viewer and return to active live view",
                            "إغلاق عرض الأرشيف والعودة لوضع الجلسة الحية",
                        )),
                    )
                    .clicked()
                    {
                        request_return_live = true;
                    }
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Saved Sessions", "الجلسات المحفوظة"),
                        None,
                    )
                    .clicked()
                    {
                        request_go_history = true;
                    }
                    if session_store.is_some() {
                        let pin_lbl = if s.pinned {
                            tr_logical(lang, "Unpin Session", "إلغاء التثبيت")
                        } else {
                            tr_logical(lang, "Pin (Keep)", "تثبيت (حفظ دائم)")
                        };
                        if rtl::btn_secondary(ui, lang, pin_lbl, None).clicked() {
                            toggle_pin = Some(!s.pinned);
                        }
                    }
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Compare This Session", "مقارنة هذه الجلسة"),
                        None,
                    )
                    .clicked()
                    {
                        request_compare = true;
                    }
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Historical archive is read-only and never merges with running processes.",
                            "سجل الأرشيف للقراءة فقط ولا يختلط أبداً مع العمليات قيد التشغيل.",
                        ),
                        Palette::TEXT_MUTED,
                    );
                });
            }
        });
    });
    ui.add_space(8.0);

    if let Some(new_pin) = toggle_pin {
        if let Some(store) = session_store {
            if let Ok(actual) = store.set_pinned(&s.session_id, new_pin, now_ms) {
                if let Some(ref mut cur) = state.viewed_saved_session {
                    if cur.summary.session_id == s.session_id {
                        {
                            let mut_rec = Arc::make_mut(cur);
                            mut_rec.summary.pinned = actual;
                            mut_rec.summary.pinned_at_unix_ms =
                                if actual { Some(now_ms) } else { None };
                        }
                        state.session_async_loader.insert_cached(Arc::clone(cur));
                    }
                }
            }
        }
    }
    if request_return_live {
        state.viewed_saved_session = None;
    } else if request_go_history {
        state.active_subpage = GameSubPage::SessionHistory;
    } else if request_compare {
        state
            .session_async_loader
            .insert_cached(Arc::clone(&record_arc));
        state.compare_session_a_id = Some(s.session_id.clone());
        state.compare_loaded_a = Some(Arc::clone(&record_arc));
        if state.compare_session_b_id.as_deref() == Some(s.session_id.as_str()) {
            state.compare_session_b_id = None;
            state.compare_loaded_b = None;
        }
        state.compare_result_cache = None;
        state.active_subpage = GameSubPage::CompareSessions;
    }
}

/// Ensures both Compare A and B slots point to valid existing summaries (when >= 2 exist),
/// resets stale compare caches, preloads both via the bounded async loader, and navigates cleanly.
fn enter_compare_view_safely(
    state: &mut GameDetectiveState,
    summaries: &[SavedSessionSummary],
    root_dir: &Path,
) {
    if summaries.len() >= 2 {
        if state
            .compare_session_a_id
            .as_ref()
            .is_none_or(|id| !summaries.iter().any(|s| &s.session_id == id))
        {
            state.compare_session_a_id = summaries
                .iter()
                .find(|s| Some(s.session_id.as_str()) != state.compare_session_b_id.as_deref())
                .or_else(|| summaries.get(1))
                .or_else(|| summaries.first())
                .map(|s| s.session_id.clone());
            state.compare_loaded_a = None;
        }
        if state
            .compare_session_b_id
            .as_ref()
            .is_none_or(|id| !summaries.iter().any(|s| &s.session_id == id))
        {
            state.compare_session_b_id = summaries
                .iter()
                .find(|s| Some(s.session_id.as_str()) != state.compare_session_a_id.as_deref())
                .or_else(|| summaries.first())
                .map(|s| s.session_id.clone());
            state.compare_loaded_b = None;
        }

        if let Some(id_a) = state.compare_session_a_id.clone() {
            let pinned_a = summaries
                .iter()
                .find(|s| s.session_id == id_a)
                .map(|s| (s.pinned, s.pinned_at_unix_ms));
            state.session_async_loader.clear_failure(&id_a);
            ensure_compare_slot_ready(
                &id_a,
                &mut state.compare_loaded_a,
                state.compare_loaded_b.as_ref(),
                state.viewed_saved_session.as_ref(),
                &mut state.session_async_loader,
                root_dir,
                pinned_a,
            );
        }
        if let Some(id_b) = state.compare_session_b_id.clone() {
            let pinned_b = summaries
                .iter()
                .find(|s| s.session_id == id_b)
                .map(|s| (s.pinned, s.pinned_at_unix_ms));
            state.session_async_loader.clear_failure(&id_b);
            ensure_compare_slot_ready(
                &id_b,
                &mut state.compare_loaded_b,
                state.compare_loaded_a.as_ref(),
                state.viewed_saved_session.as_ref(),
                &mut state.session_async_loader,
                root_dir,
                pinned_b,
            );
        }
    }
    state.compare_result_cache = None;
    state.active_subpage = GameSubPage::CompareSessions;
}

pub(crate) fn render_subpage_session_history(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    session_store: Option<&mut GameSessionStore>,
    settings: &AppSettings,
    now_ms: i64,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;
    let policy = RetentionPolicy::from_settings(settings);

    let Some(store) = session_store else {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "Saved Game Sessions", "سجل جلسات الألعاب المحفوظة"),
                    Palette::ACCENT_CYAN,
                );
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Info,
                    tr_logical(
                        lang,
                        "Session History Not Connected",
                        "مخزن الجلسات غير متصل",
                    ),
                    tr_logical(
                        lang,
                        "Persistent game history storage is unavailable in this preview context.",
                        "مخزن الجلسات المحفوظة غير متاح في وضع العرض هذا.",
                    ),
                );
            });
        });
        return;
    };

    if let Some(ready_open) = state.session_async_loader.poll(
        state.compare_session_a_id.as_deref(),
        state.compare_session_b_id.as_deref(),
        &mut state.compare_loaded_a,
        &mut state.compare_loaded_b,
        &mut state.history_action_banner,
        lang,
    ) {
        state.history_action_banner = None;
        state.open_saved_session_record(ready_open);
        return;
    }
    if let Some(ref pending_id) = state.session_async_loader.pending_open_session_id {
        if matches!(
            state.session_async_loader.status_for(pending_id),
            Some(AsyncSessionLoadStatus::Loading)
        ) {
            ui.ctx().request_repaint_after(Duration::from_millis(20));
        }
    }

    let stats = store.storage_stats(policy);
    let max_mib = (stats.max_storage_bytes as f64) / (1024.0 * 1024.0);
    let used_mib = (stats.total_bytes as f64) / (1024.0 * 1024.0);

    // 1. Storage Summary & Controls Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Saved Game Sessions & Retention",
                        "الجلسات المحفوظة وسياسة الاحتفاظ",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    if used_mib > max_mib * 0.9 {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Info
                    },
                    &format!("{used_mib:.2} / {max_mib:.0} MiB"),
                );
                rtl::pill(
                    ui,
                    lang,
                    if stats.total_sessions >= stats.max_sessions {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Info
                    },
                    &if lang == Language::Arabic {
                        format!("{}/{} جلسات", stats.total_sessions, stats.max_sessions)
                    } else {
                        format!("{}/{} sessions", stats.total_sessions, stats.max_sessions)
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    &if lang == Language::Arabic {
                        format!("{} مثبتة", stats.pinned_sessions)
                    } else {
                        format!("{} pinned", stats.pinned_sessions)
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    if policy.auto_cleanup {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Warn
                    },
                    &if lang == Language::Arabic {
                        format!(
                            "تنظيف تلقائي: {} ({} ساعة)",
                            if policy.auto_cleanup {
                                "مفعل"
                            } else {
                                "معطل"
                            },
                            policy.retention_hours
                        )
                    } else {
                        format!(
                            "Auto-cleanup: {} ({}h)",
                            if policy.auto_cleanup { "On" } else { "Off" },
                            policy.retention_hours
                        )
                    },
                );
            });

            if view_mode.is_advanced() {
                ui.add_space(3.0);
                rtl::small(
                    ui,
                    lang,
                    &format!(
                        "{}: {}",
                        tr_logical(lang, "Storage directory", "مجلد التخزين"),
                        stats.storage_dir.display()
                    ),
                    Palette::TEXT_MUTED,
                );
            }

            if let Some(ref cleanup) = stats.last_cleanup {
                ui.add_space(3.0);
                rtl::small(
                    ui,
                    lang,
                    &cleanup.localized_summary(lang),
                    Palette::TEXT_SECONDARY,
                );
            }

            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Search:", "بحث:"),
                    Palette::TEXT_SECONDARY,
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.history_search_query)
                        .id(egui::Id::new("pcdx_search_game_history"))
                        .desired_width(210.0)
                        .hint_text(rtl::visual_str(
                            lang,
                            tr_logical(lang, "Filter by game name...", "تصفية باسم اللعبة..."),
                        )),
                );
                if !state.history_search_query.is_empty()
                    && rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        "×",
                        false,
                        true,
                        Some(tr_logical(lang, "Clear search", "مسح البحث")),
                        None,
                        Some(28.0),
                    )
                    .clicked()
                {
                    state.history_search_query.clear();
                }
                rtl::checkbox(
                    ui,
                    lang,
                    &mut state.history_filter_pinned_only,
                    tr_logical(lang, "Pinned Only", "المثبتة فقط"),
                );
                let hdr_cmp_clicked = ui
                    .push_id("hist_hdr_open_compare", |ui| {
                        rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Open Compare View", "فتح مقارنة الجلسات"),
                            Some(tr_logical(
                                lang,
                                "Compare any two saved game sessions side-by-side",
                                "مقارنة أي جلستين محفوظتين جنباً إلى جنب",
                            )),
                        )
                    })
                    .inner
                    .clicked();
                if hdr_cmp_clicked {
                    let all_sums = store.list_summaries().to_vec();
                    enter_compare_view_safely(state, &all_sums, store.root_dir());
                }
                if ui
                    .push_id("hist_hdr_open_before_after", |ui| {
                        rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Open in Before & After",
                                "فتح في مقارنة قبل وبعد",
                            ),
                            Some(tr_logical(
                                lang,
                                "Open Optimizer -> Before & After to compare recorded gameplay sessions before and after optimizations",
                                "فتح المحسّن ← قبل وبعد لمقارنة جلسات اللعب المسجّلة قبل التحسين وبعده",
                            )),
                        )
                    })
                    .inner
                    .clicked()
                {
                    state.open_optimizer_benchmark_requested = true;
                }
            });
        });
    });

    // 2. Action Feedback or Corrupted Files Notice
    let mut dismiss_banner = false;
    if let Some((ref msg, is_ok)) = state.history_action_banner {
        ui.add_space(6.0);
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label_colored(
                        ui,
                        lang,
                        msg,
                        if is_ok {
                            Palette::ACCENT_EMERALD
                        } else {
                            Palette::ACCENT_ROSE
                        },
                    );
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Dismiss", "إخفاء"),
                        false,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        dismiss_banner = true;
                    }
                });
            });
        });
    }
    if dismiss_banner {
        state.history_action_banner = None;
    }

    let corrupt_list: Vec<_> = store.corrupted_notices().to_vec();
    if !corrupt_list.is_empty() {
        ui.add_space(6.0);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Corrupted or Incompatible Session Files Isolated",
                        "ملفات جلسات تالفة أو غير متوافقة معزولة بأمان",
                    ),
                    Palette::ACCENT_AMBER,
                );
                for notice in &corrupt_list {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            if notice.schema_mismatch {
                                SeverityTone::Warn
                            } else {
                                SeverityTone::Critical
                            },
                            &notice.file_name,
                        );
                        rtl::small(ui, lang, &notice.reason, Palette::TEXT_SECONDARY);
                        if rtl::btn_destructive(
                            ui,
                            lang,
                            tr_logical(lang, "Remove Damaged File", "حذف الملف التالف"),
                            None,
                        )
                        .clicked()
                        {
                            let _ = store.delete_corrupted_file(&notice.file_name);
                        }
                    });
                }
            });
        });
    }

    ui.add_space(8.0);

    // 3. Saved Sessions List
    let query = state.history_search_query.trim().to_ascii_lowercase();
    let summaries: Vec<SavedSessionSummary> = store
        .list_summaries()
        .iter()
        .filter(|e| !state.history_filter_pinned_only || e.pinned)
        .filter(|e| {
            query.is_empty()
                || e.game_name.to_ascii_lowercase().contains(&query)
                || e.capture_source_label.to_ascii_lowercase().contains(&query)
        })
        .cloned()
        .collect();

    let total_store_count = store.list_summaries().len();
    if summaries.is_empty() {
        if total_store_count > 0 {
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::empty_state(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(
                            lang,
                            "No Matching Sessions Found",
                            "لا توجد جلسات مطابقة للتصفية",
                        ),
                        tr_logical(
                            lang,
                            "Your search text or Pinned filter hid all saved sessions. Clear the filter to view all sessions again.",
                            "أخفت عبارة البحث أو تصفية الجلسات المثبّتة جميع الجلسات المحفوظة. امسح التصفية لإظهارها مجدداً.",
                        ),
                    );
                    ui.add_space(6.0);
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Clear Filter", "مسح التصفية"),
                        None,
                    )
                    .clicked()
                    {
                        state.history_search_query.clear();
                        state.history_filter_pinned_only = false;
                    }
                });
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Neutral,
                tr_logical(lang, "No Saved Game Sessions Yet", "لا توجد جلسات لعب محفوظة بعد"),
                tr_logical(
                    lang,
                    "Track a running game and capture FPS or hardware telemetry; sessions are saved locally when completed or stopped.",
                    "تتبع لعبة قيد التشغيل والتقط الفريمات أو قياسات العتاد؛ تُحفظ الجلسات محلياً عند الإيقاف أو انتهاء اللعب.",
                ),
            );
        }
        return;
    }
    let mut open_id: Option<String> = None;
    let mut toggle_pin: Option<(String, bool)> = None;
    let mut delete_confirmed_id: Option<String> = None;
    let mut export_id: Option<String> = None;
    let mut select_compare_a_id: Option<(String, bool, Option<i64>)> = None;
    let mut select_compare_b_id: Option<(String, bool, Option<i64>)> = None;
    let mut go_compare_from_row_id: Option<String> = None;

    ScrollArea::vertical()
        .id_salt("v610_session_history_list")
        .max_height(520.0)
        .show(ui, |ui| {
            for s in &summaries {
                let is_active_recording = s.status == SavedSessionStatus::Recording
                    && state.active_persist_session_id.as_deref() == Some(s.session_id.as_str());
                let is_viewed = state
                    .viewed_saved_session
                    .as_ref()
                    .is_some_and(|v| v.summary.session_id == s.session_id);

                ui.push_id(("hist_session_card", &s.session_id), |ui| {
                    subcard_frame(is_viewed).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            // Row 1: Game Identity & Badges
                            rtl::row_wrapped(ui, lang, |ui| {
                                let friendly = crate::ui::app_names::resolve_friendly_app_name(
                                    s.exe_path.as_deref(),
                                    &s.game_name,
                                );
                                crate::ui::icons::draw_process_icon(
                                    ui,
                                    s.exe_path.as_deref(),
                                    &s.game_name,
                                    true,
                                    22.0,
                                );
                                crate::ui::app_names::render_friendly_name_inline(
                                    ui,
                                    lang,
                                    &friendly,
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::pill(ui, lang, status_tone(s.status), s.status.label(lang));
                                if s.pinned {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Info,
                                        tr_logical(lang, "Pinned", "مثبتة"),
                                    );
                                }
                                if s.has_confirmed_crash_or_hang {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Critical,
                                        tr_logical(lang, "Crash / Hang Logged", "تم رصد عطل/تجمد"),
                                    );
                                }
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Info,
                                    s.primary_scope.label(lang),
                                );
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Neutral,
                                    s.data_origin.label(lang),
                                );
                                if s.trigger_kind.is_smart_auto() {
                                    let trig_tone = match s.trigger_kind {
                                        SessionTriggerKind::SmartAutoAnomaly
                                        | SessionTriggerKind::SmartAutoCrashOrHang => {
                                            SeverityTone::Warn
                                        }
                                        SessionTriggerKind::SmartAutoNormal => SeverityTone::Info,
                                        SessionTriggerKind::ManualUser => SeverityTone::Neutral,
                                    };
                                    rtl::pill(ui, lang, trig_tone, s.trigger_kind.label(lang));
                                }
                                if s.detail_level == SavedSessionDetailLevel::LightweightSummary {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Neutral,
                                        s.detail_level.label(lang),
                                    );
                                }
                                rtl::small(
                                    ui,
                                    lang,
                                    &format_local_datetime_short(s.started_at_unix_ms),
                                    Palette::TEXT_MUTED,
                                );
                            });

                            ui.add_space(4.0);

                            if let Some(context) = &s.optimizer_context {
                                let mut parts: Vec<String> = Vec::new();
                                if let Some(plan) = context
                                    .power_plan
                                    .as_deref()
                                    .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
                                {
                                    parts.push(format!(
                                        "{}: {plan}",
                                        tr_logical(lang, "Power plan", "خطة الطاقة")
                                    ));
                                }
                                if !context.tracked_transaction_ids.is_empty() {
                                    let ids = context
                                        .tracked_transaction_ids
                                        .iter()
                                        .map(u64::to_string)
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    parts.push(format!(
                                        "{}: {ids}",
                                        tr_logical(
                                            lang,
                                            "Optimizer transactions",
                                            "معاملات التحسين"
                                        )
                                    ));
                                }
                                if !parts.is_empty() {
                                    rtl::small(
                                        ui,
                                        lang,
                                        &parts.join(" · "),
                                        Palette::TEXT_SECONDARY,
                                    );
                                }
                            }
                            // Row 2: Core KPIs (use NBSP in Arabic RTL so numbers/units never split across lines,
                            // while preserving exact ASCII space formatting for English KPIs)
                            let unit_sp = if lang == Language::Arabic { "\u{00A0}" } else { " " };
                            let avg_txt = s
                                .avg_fps
                                .map(|v| format!("{v:.1}{unit_sp}FPS"))
                                .unwrap_or_else(|| "N/A".to_owned());
                            let low1_txt = s
                                .canonical_1_pct_low_fps()
                                .map(|v| format!("{v:.1}{unit_sp}FPS"))
                                .unwrap_or_else(|| "N/A".to_owned());
                            let worst_txt = s
                                .worst_frame_time_ms
                                .map(|v| format!("{v:.1}{unit_sp}ms"))
                                .unwrap_or_else(|| "N/A".to_owned());
                            let dur_txt = format_duration_hms(s.duration_ms);
                            let sz_txt = if lang == Language::Arabic {
                                format_bytes_human(s.file_size_bytes).replace(' ', "\u{00A0}")
                            } else {
                                format_bytes_human(s.file_size_bytes)
                            };
                            let cadence_extra = s.total_episode_count.saturating_sub(s.stutter_count);
                            let stutter_txt = match (cadence_extra, lang) {
                                (0, _) => format!("{}", s.stutter_count),
                                (n, Language::Arabic) => {
                                    format!(
                                        "{} (\u{2066}+{n}\u{2069}\u{00A0}تحول\u{00A0}وتيرة)",
                                        s.stutter_count
                                    )
                                }
                                (n, Language::English) => format!("{} (+{n} cadence)", s.stutter_count),
                            };
                            let excl_s = s.total_excluded_time_s();
                            let excl_note = if excl_s > 0.05 {
                                if lang == Language::Arabic {
                                    format!(" | مستبعد:\u{00A0}{excl_s:.1}\u{00A0}ث")
                                } else {
                                    format!(" | Excl: {excl_s:.1} s")
                                }
                            } else {
                                String::new()
                            };

                            let summary_line = if lang == Language::Arabic {
                                format!(
                                    "المدة:\u{00A0}{dur_txt}{excl_note} | متوسط:\u{00A0}{avg_txt} | 1%\u{00A0}المنخفض:\u{00A0}{low1_txt} | التقطيع:\u{00A0}{stutter_txt} | أسوأ\u{00A0}إطار:\u{00A0}{worst_txt} | الحجم:\u{00A0}{sz_txt}",
                                )
                            } else {
                                format!(
                                    "Duration: {dur_txt}{excl_note} | Avg: {avg_txt} | 1% Low: {low1_txt} | Stutters: {stutter_txt} | Worst: {worst_txt} | Size: {sz_txt}",
                                )
                            };
                            rtl::label_colored(ui, lang, &summary_line, Palette::TEXT_SECONDARY);

                            if !s.top_background_culprits.is_empty() {
                                ui.add_space(3.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    let top_c = &s.top_background_culprits[0];
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Warn,
                                        top_c.kind.badge_label(lang),
                                    );
                                    let extra = s.top_background_culprits.len().saturating_sub(1);
                                    let culprit_line = if extra > 0 {
                                        if lang == Language::Arabic {
                                            format!("{} (\u{2066}+{extra}\u{2069} آخر)", top_c.summary(lang))
                                        } else {
                                            format!("{} (+{extra} more)", top_c.summary(lang))
                                        }
                                    } else {
                                        top_c.summary(lang).to_owned()
                                    };
                                    rtl::small(ui, lang, &culprit_line, Palette::ACCENT_AMBER);
                                });
                            }

                            if view_mode.is_advanced() {
                                let gpu_txt = s
                                    .telemetry_agg
                                    .gpu_util_avg_pct
                                    .map(|g| format!("GPU {g:.0}%"))
                                    .unwrap_or_else(|| {
                                        tr_logical(lang, "GPU N/A", "الرسوميات غير متاحة").to_owned()
                                    });
                                let gpu_t_txt = s
                                    .telemetry_agg
                                    .gpu_temp_max_c
                                    .map(|t| format!(" {t}°C"))
                                    .unwrap_or_default();
                                let ram_txt = s
                                    .telemetry_agg
                                    .ram_used_peak_mb
                                    .map(|r| {
                                        if lang == Language::Arabic {
                                            format!("ذروة الذاكرة {r}\u{00A0}MB")
                                        } else {
                                            format!("RAM peak {r} MB")
                                        }
                                    })
                                    .unwrap_or_else(|| {
                                        tr_logical(lang, "RAM N/A", "الذاكرة غير متاحة").to_owned()
                                    });
                                let adv_line = if lang == Language::Arabic {
                                    format!(
                                        "المعرف PID {} | {} | {}/{} إطار (استبعاد خلفية: {}) | {gpu_txt}{gpu_t_txt} | {ram_txt}",
                                        s.pid,
                                        s.primary_scope.label(lang),
                                        s.focused_frame_count,
                                        s.full_frame_count,
                                        s.excluded_background_count
                                    )
                                } else {
                                    format!(
                                        "PID {} | {} | {}/{} frames (bg excl: {}) | {gpu_txt}{gpu_t_txt} | {ram_txt}",
                                        s.pid,
                                        s.primary_scope.label(lang),
                                        s.focused_frame_count,
                                        s.full_frame_count,
                                        s.excluded_background_count
                                    )
                                };
                                rtl::small(ui, lang, &adv_line, Palette::TEXT_MUTED);
                            }

                            ui.add_space(6.0);

                            // Row 3a: Primary Session Controls (stable IDs per session & action)
                            ui.push_id(("hist_row_primary", &s.session_id), |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "open"), |ui| {
                                            rtl::btn_primary(
                                                ui,
                                                lang,
                                                tr_logical(lang, "Open Session", "فتح الجلسة"),
                                                Some(tr_logical(
                                                    lang,
                                                    "Inspect FPS charts, stutters, Before/During/After telemetry, and crash evidence (read-only)",
                                                    "استعراض رسوم FPS والتقطيع وقياسات العتاد والأعطال للجلسة (للقراءة فقط)",
                                                )),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        open_id = Some(s.session_id.clone());
                                    }

                                    let pin_lbl = if s.pinned {
                                        tr_logical(lang, "Unpin", "إلغاء التثبيت")
                                    } else {
                                        tr_logical(lang, "Pin", "تثبيت")
                                    };
                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "pin"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                pin_lbl,
                                                s.pinned,
                                                true,
                                                None,
                                                None,
                                                Some(82.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        toggle_pin = Some((s.session_id.clone(), !s.pinned));
                                    }

                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "export"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                tr_logical(lang, "Export", "تصدير"),
                                                false,
                                                true,
                                                None,
                                                None,
                                                Some(82.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        export_id = Some(s.session_id.clone());
                                    }

                                    if state.history_confirm_delete_id.as_deref()
                                        == Some(s.session_id.as_str())
                                    {
                                        let warn_lbl = if s.pinned {
                                            tr_logical(
                                                lang,
                                                "Pinned! Confirm Permanent Delete",
                                                "مثبتة! تأكيد الحذف النهائي",
                                            )
                                        } else {
                                            tr_logical(lang, "Confirm Delete", "تأكيد الحذف")
                                        };
                                        if ui
                                            .push_id(("hist_btn", &s.session_id, "confirm_del"), |ui| {
                                                rtl::btn_destructive(ui, lang, warn_lbl, None)
                                            })
                                            .inner
                                            .clicked()
                                        {
                                            delete_confirmed_id = Some(s.session_id.clone());
                                        }
                                        if ui
                                            .push_id(("hist_btn", &s.session_id, "cancel_del"), |ui| {
                                                rtl::btn_secondary(
                                                    ui,
                                                    lang,
                                                    tr_logical(lang, "Cancel", "إلغاء"),
                                                    None,
                                                )
                                            })
                                            .inner
                                            .clicked()
                                        {
                                            state.history_confirm_delete_id = None;
                                        }
                                    } else if ui
                                        .push_id(("hist_btn", &s.session_id, "delete"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Destructive,
                                                tr_logical(lang, "Delete", "حذف"),
                                                false,
                                                !is_active_recording,
                                                None,
                                                Some(tr_logical(
                                                    lang,
                                                    "Cannot delete an actively recording session",
                                                    "لا يمكن حذف جلسة قيد التسجيل حالياً",
                                                )),
                                                Some(76.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        state.history_confirm_delete_id = Some(s.session_id.clone());
                                    }
                                });
                            });

                            ui.add_space(4.0);

                            // Row 3b: Comparison Selection Bar (explicit bordered toggles + Show Compare with fixed layout)
                            let is_a =
                                state.compare_session_a_id.as_deref() == Some(s.session_id.as_str());
                            let is_b =
                                state.compare_session_b_id.as_deref() == Some(s.session_id.as_str());
                            let both_selected = state.compare_session_a_id.is_some()
                                && state.compare_session_b_id.is_some();
                            let can_compare = total_store_count >= 2;
                            ui.push_id(("hist_row_compare", &s.session_id), |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    let cmp_a_lbl = if is_a {
                                        tr_logical(lang, "Compare A ✓", "مقارنة أ ✓")
                                    } else {
                                        tr_logical(lang, "Compare A", "مقارنة أ")
                                    };
                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "cmp_a"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                cmp_a_lbl,
                                                is_a,
                                                true,
                                                Some(tr_logical(
                                                    lang,
                                                    "Assign this session as Baseline A",
                                                    "تعيين هذه الجلسة كمرجع للمقارنة (أ)",
                                                )),
                                                None,
                                                Some(96.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        select_compare_a_id = Some((
                                            s.session_id.clone(),
                                            s.pinned,
                                            s.pinned_at_unix_ms,
                                        ));
                                    }

                                    let cmp_b_lbl = if is_b {
                                        tr_logical(lang, "Compare B ✓", "مقارنة ب ✓")
                                    } else {
                                        tr_logical(lang, "Compare B", "مقارنة ب")
                                    };
                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "cmp_b"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                cmp_b_lbl,
                                                is_b,
                                                true,
                                                Some(tr_logical(
                                                    lang,
                                                    "Assign this session as Candidate B",
                                                    "تعيين هذه الجلسة كطرف للمقارنة (ب)",
                                                )),
                                                None,
                                                Some(96.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        select_compare_b_id = Some((
                                            s.session_id.clone(),
                                            s.pinned,
                                            s.pinned_at_unix_ms,
                                        ));
                                    }

                                    let show_variant = if can_compare && both_selected && (is_a || is_b)
                                    {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    };
                                    if ui
                                        .push_id(("hist_btn", &s.session_id, "show_cmp"), |ui| {
                                            rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                show_variant,
                                                tr_logical(lang, "Show Compare", "عرض المقارنة"),
                                                false,
                                                can_compare,
                                                Some(tr_logical(
                                                    lang,
                                                    "Open Side-by-Side Comparison with selected A / B sessions",
                                                    "فتح شاشة المقارنة جنباً إلى جنب للجلستين المحددتين أ / ب",
                                                )),
                                                Some(tr_logical(
                                                    lang,
                                                    "Record at least two saved sessions to compare",
                                                    "يلزم وجود جلستين محفوظتين على الأقل للمقارنة",
                                                )),
                                                Some(108.0),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        go_compare_from_row_id = Some(s.session_id.clone());
                                    }
                                });
                            });
                        });
                    });
                });
                ui.add_space(6.0);
            }
        });

    // Apply deferred compare slot selection & navigation strictly after scroll pass completes cleanly
    if let Some((sid_a, pinned, pinned_at)) = select_compare_a_id {
        if state.compare_session_b_id.as_deref() == Some(sid_a.as_str()) {
            state.compare_session_b_id = None;
            state.compare_loaded_b = None;
        }
        state.compare_session_a_id = Some(sid_a.clone());
        state.compare_result_cache = None;
        state.session_async_loader.clear_failure(&sid_a);
        ensure_compare_slot_ready(
            &sid_a,
            &mut state.compare_loaded_a,
            state.compare_loaded_b.as_ref(),
            state.viewed_saved_session.as_ref(),
            &mut state.session_async_loader,
            store.root_dir(),
            Some((pinned, pinned_at)),
        );
    }
    if let Some((sid_b, pinned, pinned_at)) = select_compare_b_id {
        if state.compare_session_a_id.as_deref() == Some(sid_b.as_str()) {
            state.compare_session_a_id = None;
            state.compare_loaded_a = None;
        }
        state.compare_session_b_id = Some(sid_b.clone());
        state.compare_result_cache = None;
        state.session_async_loader.clear_failure(&sid_b);
        ensure_compare_slot_ready(
            &sid_b,
            &mut state.compare_loaded_b,
            state.compare_loaded_a.as_ref(),
            state.viewed_saved_session.as_ref(),
            &mut state.session_async_loader,
            store.root_dir(),
            Some((pinned, pinned_at)),
        );
    }
    if let Some(row_sid) = go_compare_from_row_id {
        if state.compare_session_a_id.is_none()
            && state.compare_session_b_id.as_deref() != Some(row_sid.as_str())
        {
            state.compare_session_a_id = Some(row_sid.clone());
            state.compare_loaded_a = None;
        } else if state.compare_session_b_id.is_none()
            && state.compare_session_a_id.as_deref() != Some(row_sid.as_str())
        {
            state.compare_session_b_id = Some(row_sid.clone());
            state.compare_loaded_b = None;
        }
        let all_sums = store.list_summaries().to_vec();
        enter_compare_view_safely(state, &all_sums, store.root_dir());
    }

    // Handle row actions cleanly after scroll pass
    if let Some(id) = open_id {
        if let Some(cached_arc) = find_loaded_session_arc(
            &id,
            state.viewed_saved_session.as_ref(),
            state.compare_loaded_a.as_ref(),
            state.compare_loaded_b.as_ref(),
            &state.session_async_loader,
        ) {
            state.history_action_banner = None;
            state.open_saved_session_record(cached_arc);
        } else {
            let pinned_meta = store
                .list_summaries()
                .iter()
                .find(|s| s.session_id == id)
                .map(|s| (s.pinned, s.pinned_at_unix_ms));
            state.session_async_loader.clear_failure(&id);
            state.session_async_loader.pending_open_session_id = Some(id.clone());
            state
                .session_async_loader
                .request_load(store.root_dir(), &id, pinned_meta);
            state.history_action_banner = Some((
                tr_logical(
                    lang,
                    "Loading saved session in background...",
                    "جاري تحميل الجلسة المحفوظة في الخلفية...",
                )
                .to_owned(),
                true,
            ));
            ui.ctx().request_repaint_after(Duration::from_millis(20));
        }
    }
    if let Some((id, pin_val)) = toggle_pin {
        match store.set_pinned(&id, pin_val, now_ms) {
            Ok(_) => {
                if let Some(ref mut v) = state.viewed_saved_session {
                    if v.summary.session_id == id {
                        let m = Arc::make_mut(v);
                        m.summary.pinned = pin_val;
                        m.summary.pinned_at_unix_ms = if pin_val { Some(now_ms) } else { None };
                    }
                }
                if let Some(ref mut a) = state.compare_loaded_a {
                    if a.summary.session_id == id {
                        Arc::make_mut(a).summary.pinned = pin_val;
                    }
                }
                if let Some(ref mut b) = state.compare_loaded_b {
                    if b.summary.session_id == id {
                        Arc::make_mut(b).summary.pinned = pin_val;
                    }
                }
                state.session_async_loader.evict_cached(&id);
                state.history_action_banner = Some((
                    if pin_val {
                        tr_logical(
                            lang,
                            "Session pinned and protected from auto-cleanup.",
                            "تم تثبيت الجلسة وحمايتها من الحذف التلقائي.",
                        )
                    } else {
                        tr_logical(lang, "Session unpinned.", "تم إلغاء تثبيت الجلسة.")
                    }
                    .to_owned(),
                    true,
                ));
            }
            Err(e) => {
                state.history_action_banner = Some((e.localized_message(lang), false));
            }
        }
    }
    if let Some(id) = export_id {
        if let Some(cached_arc) = find_loaded_session_arc(
            &id,
            state.viewed_saved_session.as_ref(),
            state.compare_loaded_a.as_ref(),
            state.compare_loaded_b.as_ref(),
            &state.session_async_loader,
        ) {
            state.export_saved_session_request = Some((*cached_arc).clone());
            state.history_action_banner = Some((
                tr_logical(
                    lang,
                    "Generating report from saved session...",
                    "جاري إنشاء التقرير من الجلسة المحفوظة...",
                )
                .to_owned(),
                true,
            ));
        } else {
            match store.load_session(&id) {
                Ok(rec) => {
                    state.export_saved_session_request = Some(rec);
                    state.history_action_banner = Some((
                        tr_logical(
                            lang,
                            "Generating report from saved session...",
                            "جاري إنشاء التقرير من الجلسة المحفوظة...",
                        )
                        .to_owned(),
                        true,
                    ));
                }
                Err(err) => {
                    state.history_action_banner = Some((err.localized_message(lang), false));
                }
            }
        }
    }
    if let Some(id) = delete_confirmed_id {
        state.history_confirm_delete_id = None;
        let active_id = state.active_persist_session_id.as_deref();
        match store.delete_session(&id, active_id) {
            Ok(_) => {
                state.session_async_loader.evict_cached(&id);
                if state
                    .viewed_saved_session
                    .as_ref()
                    .is_some_and(|v| v.summary.session_id == id)
                {
                    state.viewed_saved_session = None;
                }
                if state.history_selected_id.as_deref() == Some(id.as_str()) {
                    state.history_selected_id = None;
                }
                if state.compare_session_a_id.as_deref() == Some(id.as_str()) {
                    state.compare_session_a_id = None;
                    state.compare_loaded_a = None;
                    state.compare_result_cache = None;
                }
                if state.compare_session_b_id.as_deref() == Some(id.as_str()) {
                    state.compare_session_b_id = None;
                    state.compare_loaded_b = None;
                    state.compare_result_cache = None;
                }
                if state
                    .compare_result_cache
                    .as_ref()
                    .is_some_and(|c| c.key.session_a_id == id || c.key.session_b_id == id)
                {
                    state.compare_result_cache = None;
                }
                state.history_action_banner = Some((
                    tr_logical(lang, "Saved session deleted.", "تم حذف الجلسة المحفوظة.")
                        .to_owned(),
                    true,
                ));
            }
            Err(e) => {
                state.history_action_banner = Some((e.localized_message(lang), false));
            }
        }
    }
}

fn find_loaded_session_arc(
    session_id: &str,
    viewed_saved: Option<&Arc<SavedGameSessionRecord>>,
    compare_a: Option<&Arc<SavedGameSessionRecord>>,
    compare_b: Option<&Arc<SavedGameSessionRecord>>,
    loader: &SavedSessionAsyncLoader,
) -> Option<Arc<SavedGameSessionRecord>> {
    if let Some(r) = viewed_saved.filter(|r| r.summary.session_id == session_id) {
        return Some(Arc::clone(r));
    }
    if let Some(r) = compare_a.filter(|r| r.summary.session_id == session_id) {
        return Some(Arc::clone(r));
    }
    if let Some(r) = compare_b.filter(|r| r.summary.session_id == session_id) {
        return Some(Arc::clone(r));
    }
    loader.get_cached(session_id)
}

#[allow(clippy::too_many_arguments)]
fn ensure_compare_slot_ready(
    session_id: &str,
    slot_loaded: &mut Option<Arc<SavedGameSessionRecord>>,
    other_loaded: Option<&Arc<SavedGameSessionRecord>>,
    viewed_saved: Option<&Arc<SavedGameSessionRecord>>,
    loader: &mut SavedSessionAsyncLoader,
    root_dir: &Path,
    pinned_override: Option<(bool, Option<i64>)>,
) {
    if slot_loaded
        .as_ref()
        .is_some_and(|r| r.summary.session_id == session_id)
    {
        return;
    }
    if let Some(resolved) =
        find_loaded_session_arc(session_id, viewed_saved, None, other_loaded, loader)
    {
        *slot_loaded = Some(resolved);
        return;
    }
    *slot_loaded = None;
    loader.request_load(root_dir, session_id, pinned_override);
}

#[allow(clippy::too_many_arguments)]
fn render_compare_slot_pending_or_error(
    ui: &mut Ui,
    lang: Language,
    slot_title_en: &str,
    slot_title_ar: &str,
    session_id: &str,
    loader: &mut SavedSessionAsyncLoader,
    root_dir: &Path,
    pinned_override: Option<(bool, Option<i64>)>,
) {
    match loader.status_for(session_id).cloned() {
        Some(AsyncSessionLoadStatus::Failed { error_en, error_ar }) => {
            let err_msg = if lang == Language::Arabic {
                &error_ar
            } else {
                &error_en
            };
            let title = if lang == Language::Arabic {
                format!("تعذر تحميل {slot_title_ar}")
            } else {
                format!("Failed Loading {slot_title_en}")
            };
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::empty_state(ui, lang, SeverityTone::Critical, &title, err_msg);
                    ui.add_space(6.0);
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Retry Load", "إعادة المحاولة"),
                        None,
                    )
                    .clicked()
                    {
                        loader.clear_failure(session_id);
                        loader.request_load(root_dir, session_id, pinned_override);
                    }
                });
            });
        }
        _ => {
            ui.ctx().request_repaint_after(Duration::from_millis(20));
            let title = if lang == Language::Arabic {
                format!("جاري تحميل {slot_title_ar} في الخلفية...")
            } else {
                format!("Loading {slot_title_en} in background...")
            };
            let body = tr_logical(
                lang,
                "Reading and verifying session archive safely without blocking the interface.",
                "جاري قراءة ملف الجلسة والتحقق منه بأمان دون تجميد الواجهة.",
            );
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::empty_state(ui, lang, SeverityTone::Info, &title, body);
                });
            });
        }
    }
}

pub(crate) fn render_subpage_compare_sessions(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    session_store: Option<&mut GameSessionStore>,
    settings: &AppSettings,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;

    if let Some(ready_open) = state.session_async_loader.poll(
        state.compare_session_a_id.as_deref(),
        state.compare_session_b_id.as_deref(),
        &mut state.compare_loaded_a,
        &mut state.compare_loaded_b,
        &mut state.history_action_banner,
        lang,
    ) {
        state.session_async_loader.insert_cached(ready_open);
    }

    let Some(store) = session_store else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Info,
            tr_logical(
                lang,
                "Session Comparison Unavailable",
                "مقارنة الجلسات غير متاحة",
            ),
            tr_logical(
                lang,
                "Persistent session store is not attached in this view.",
                "مخزن الجلسات غير متصل في وضع العرض هذا.",
            ),
        );
        return;
    };

    let summaries: Vec<SavedSessionSummary> = store.list_summaries().to_vec();
    if summaries.len() < 2 {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "Compare Saved Sessions", "مقارنة الجلسات المحفوظة"),
                    Palette::ACCENT_CYAN,
                );
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    tr_logical(
                        lang,
                        "Need at Least Two Saved Sessions",
                        "يلزم وجود جلستين محفوظتين على الأقل",
                    ),
                    tr_logical(
                        lang,
                        "Record at least two sessions to compare FPS, 1% lows, stutter rates, and hardware telemetry side-by-side.",
                        "سجّل جلستين على الأقل لمقارنة FPS و1% المنخفض ومعدل التقطيع وقياسات العتاد جنباً إلى جنب.",
                    ),
                );
            });
        });
        return;
    }

    // Default A = second latest, B = latest if unset or missing (never use unchecked indexing)
    if state
        .compare_session_a_id
        .as_ref()
        .is_none_or(|id| !summaries.iter().any(|s| &s.session_id == id))
    {
        let fallback_a = summaries
            .iter()
            .find(|s| Some(s.session_id.as_str()) != state.compare_session_b_id.as_deref())
            .or_else(|| summaries.get(1))
            .or_else(|| summaries.first())
            .map(|s| s.session_id.clone());
        state.compare_session_a_id = fallback_a;
        state.compare_loaded_a = None;
        state.compare_result_cache = None;
    }
    if state
        .compare_session_b_id
        .as_ref()
        .is_none_or(|id| !summaries.iter().any(|s| &s.session_id == id))
    {
        let fallback_b = summaries
            .iter()
            .find(|s| Some(s.session_id.as_str()) != state.compare_session_a_id.as_deref())
            .or_else(|| summaries.first())
            .map(|s| s.session_id.clone());
        state.compare_session_b_id = fallback_b;
        state.compare_loaded_b = None;
        state.compare_result_cache = None;
    }

    let fmt_opt = |s: &SavedSessionSummary| -> String {
        let fps = s
            .avg_fps
            .map(|v| format!("{v:.0} FPS"))
            .unwrap_or_else(|| "HW Only".to_owned());
        format!(
            "{} — {} ({fps})",
            s.game_name,
            format_local_datetime_short(s.started_at_unix_ms)
        )
    };

    // Selector Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Side-by-Side Session Comparison",
                        "مقارنة أداء الجلسات جنباً إلى جنب",
                    ),
                    Palette::ACCENT_CYAN,
                );
                if ui
                    .push_id("cmp_btn_swap_ab", |ui| {
                        rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Swap A / B", "تبديل أ / ب"),
                            None,
                        )
                    })
                    .inner
                    .clicked()
                {
                    std::mem::swap(
                        &mut state.compare_session_a_id,
                        &mut state.compare_session_b_id,
                    );
                    std::mem::swap(&mut state.compare_loaded_a, &mut state.compare_loaded_b);
                    std::mem::swap(&mut state.compare_scope_a, &mut state.compare_scope_b);
                    state.compare_result_cache = None;
                }
                if ui
                    .push_id("cmp_btn_back_history", |ui| {
                        rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Back to Saved Sessions", "العودة لقائمة الجلسات"),
                            None,
                        )
                    })
                    .inner
                    .clicked()
                {
                    state.active_subpage = GameSubPage::SessionHistory;
                }
                if ui
                    .push_id("cmp_btn_open_optimizer_ba", |ui| {
                        rtl::btn_primary(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Open in Optimizer Before & After",
                                "فتح في قبل وبعد (المحسّن)",
                            ),
                            Some(tr_logical(
                                lang,
                                "Send Session A (Before) and Session B (After) into Optimizer -> Before & After for statistical multi-run comparison",
                                "إرسال الجلسة أ (قبل) والجلسة ب (بعد) إلى المحسّن ← قبل وبعد للتحليل الإحصائي",
                            )),
                        )
                    })
                    .inner
                    .clicked()
                {
                    state.open_optimizer_benchmark_requested = true;
                }
            });

            ui.add_space(6.0);
            let cols = responsive_cols(ui, 300.0, 2);
            ui.columns(cols, |cols_ui| {
                // Baseline A
                subcard_frame(false).show(&mut cols_ui[0], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Session A (Baseline)", "الجلسة أ (المرجع)"),
                            Palette::ACCENT_CYAN,
                        );
                        let cur_a = state.compare_session_a_id.clone().unwrap_or_default();
                        let cur_label = summaries
                            .iter()
                            .find(|s| s.session_id == cur_a)
                            .map(fmt_opt)
                            .unwrap_or(cur_a.clone());
                        let combo_a_w = if ui.available_width().is_finite() {
                            ui.available_width().clamp(140.0, 360.0)
                        } else {
                            260.0
                        };
                        egui::ComboBox::from_id_salt("v610_cmp_combo_a")
                            .width(combo_a_w)
                            .selected_text(rtl::rich(lang, &cur_label))
                            .show_ui(ui, |ui| {
                                for s in &summaries {
                                    let lbl = fmt_opt(s);
                                    if ui
                                        .push_id(("cmp_combo_a", &s.session_id), |ui| {
                                            ui.selectable_label(
                                                state.compare_session_a_id.as_deref()
                                                    == Some(s.session_id.as_str()),
                                                rtl::rich(lang, &lbl),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        state.compare_session_a_id = Some(s.session_id.clone());
                                        state.compare_loaded_a = None;
                                        state.compare_result_cache = None;
                                        state.session_async_loader.clear_failure(&s.session_id);
                                    }
                                }
                            });
                        render_scope_choice_row(ui, lang, "A", &mut state.compare_scope_a);
                    });
                });

                // Candidate B
                let c_idx = 1 % cols;
                subcard_frame(false).show(&mut cols_ui[c_idx], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Session B (Comparison)", "الجلسة ب (المقارنة)"),
                            Palette::ACCENT_EMERALD,
                        );
                        let cur_b = state.compare_session_b_id.clone().unwrap_or_default();
                        let cur_label = summaries
                            .iter()
                            .find(|s| s.session_id == cur_b)
                            .map(fmt_opt)
                            .unwrap_or(cur_b.clone());
                        let combo_b_w = if ui.available_width().is_finite() {
                            ui.available_width().clamp(140.0, 360.0)
                        } else {
                            260.0
                        };
                        egui::ComboBox::from_id_salt("v610_cmp_combo_b")
                            .width(combo_b_w)
                            .selected_text(rtl::rich(lang, &cur_label))
                            .show_ui(ui, |ui| {
                                for s in &summaries {
                                    let lbl = fmt_opt(s);
                                    if ui
                                        .push_id(("cmp_combo_b", &s.session_id), |ui| {
                                            ui.selectable_label(
                                                state.compare_session_b_id.as_deref()
                                                    == Some(s.session_id.as_str()),
                                                rtl::rich(lang, &lbl),
                                            )
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        state.compare_session_b_id = Some(s.session_id.clone());
                                        state.compare_loaded_b = None;
                                        state.compare_result_cache = None;
                                        state.session_async_loader.clear_failure(&s.session_id);
                                    }
                                }
                            });
                        render_scope_choice_row(ui, lang, "B", &mut state.compare_scope_b);
                    });
                });
            });
        });
    });

    // Resolve A & B cleanly from cache/viewer or trigger bounded background load (NEVER block UI or spin-retry)
    let id_a_opt = state.compare_session_a_id.clone();
    let id_b_opt = state.compare_session_b_id.clone();
    let pinned_a = id_a_opt.as_deref().and_then(|id| {
        summaries
            .iter()
            .find(|s| s.session_id == id)
            .map(|s| (s.pinned, s.pinned_at_unix_ms))
    });
    let pinned_b = id_b_opt.as_deref().and_then(|id| {
        summaries
            .iter()
            .find(|s| s.session_id == id)
            .map(|s| (s.pinned, s.pinned_at_unix_ms))
    });

    if let Some(ref id_a) = id_a_opt {
        ensure_compare_slot_ready(
            id_a,
            &mut state.compare_loaded_a,
            state.compare_loaded_b.as_ref(),
            state.viewed_saved_session.as_ref(),
            &mut state.session_async_loader,
            store.root_dir(),
            pinned_a,
        );
    }
    if let Some(ref id_b) = id_b_opt {
        ensure_compare_slot_ready(
            id_b,
            &mut state.compare_loaded_b,
            state.compare_loaded_a.as_ref(),
            state.viewed_saved_session.as_ref(),
            &mut state.session_async_loader,
            store.root_dir(),
            pinned_b,
        );
    }

    let a_ready = state.compare_loaded_a.is_some();
    let b_ready = state.compare_loaded_b.is_some();
    if !a_ready || !b_ready {
        ui.add_space(8.0);
        let status_cols = responsive_cols(ui, 300.0, 2);
        ui.columns(status_cols, |cols_ui| {
            if let (Some(id_a), false) = (id_a_opt.as_deref(), a_ready) {
                render_compare_slot_pending_or_error(
                    &mut cols_ui[0],
                    lang,
                    "Session A",
                    "الجلسة أ",
                    id_a,
                    &mut state.session_async_loader,
                    store.root_dir(),
                    pinned_a,
                );
            } else {
                card_frame().show(&mut cols_ui[0], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::empty_state(
                            ui,
                            lang,
                            if a_ready {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Info
                            },
                            tr_logical(lang, "Session A Status", "حالة الجلسة أ"),
                            if a_ready {
                                tr_logical(
                                    lang,
                                    "Baseline A ready for comparison.",
                                    "الجلسة أ جاهزة للمقارنة.",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "Select a valid Session A above.",
                                    "اختر جلسة صالحة للخانة أ أعلاه.",
                                )
                            },
                        );
                    });
                });
            }

            let col_b = 1 % status_cols;
            if let (Some(id_b), false) = (id_b_opt.as_deref(), b_ready) {
                render_compare_slot_pending_or_error(
                    &mut cols_ui[col_b],
                    lang,
                    "Session B",
                    "الجلسة ب",
                    id_b,
                    &mut state.session_async_loader,
                    store.root_dir(),
                    pinned_b,
                );
            } else {
                card_frame().show(&mut cols_ui[col_b], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::empty_state(
                            ui,
                            lang,
                            if b_ready {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Info
                            },
                            tr_logical(lang, "Session B Status", "حالة الجلسة ب"),
                            if b_ready {
                                tr_logical(
                                    lang,
                                    "Candidate B ready for comparison.",
                                    "الجلسة ب جاهزة للمقارنة.",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "Select a valid Session B above.",
                                    "اختر جلسة صالحة للخانة ب أعلاه.",
                                )
                            },
                        );
                    });
                });
            }
        });
        return;
    }

    let (Some(rec_a), Some(rec_b)) = (
        state.compare_loaded_a.as_ref(),
        state.compare_loaded_b.as_ref(),
    ) else {
        return;
    };

    let cache_key = CachedComparisonKey {
        session_a_id: rec_a.summary.session_id.clone(),
        session_b_id: rec_b.summary.session_id.clone(),
        scope_a: state.compare_scope_a,
        scope_b: state.compare_scope_b,
        ptr_a: Arc::as_ptr(rec_a) as usize,
        ptr_b: Arc::as_ptr(rec_b) as usize,
    };
    let result: Arc<SessionComparisonResult> = match state.compare_result_cache.as_ref() {
        Some(cached) if cached.key == cache_key => Arc::clone(&cached.result),
        _ => {
            let computed = Arc::new(compare_saved_sessions(
                rec_a,
                rec_b,
                state.compare_scope_a,
                state.compare_scope_b,
            ));
            state.compare_result_cache = Some(CachedSessionComparison {
                key: cache_key,
                result: Arc::clone(&computed),
            });
            computed
        }
    };

    ui.add_space(8.0);

    // Condition Warnings Card (scopes, background exclusion, sample count, sensors)
    if !result.warnings.is_empty() {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Comparison Conditions & Limitations",
                        "شروط المقارنة والقيود المنهجية",
                    ),
                    Palette::ACCENT_AMBER,
                );
                for w in &result.warnings {
                    let msg = if lang == Language::Arabic {
                        &w.message_ar
                    } else {
                        &w.message_en
                    };
                    let tone = match w.level {
                        ComparisonWarningLevel::Warn => SeverityTone::Warn,
                        ComparisonWarningLevel::Info => SeverityTone::Info,
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            tone,
                            match w.level {
                                ComparisonWarningLevel::Warn => {
                                    tr_logical(lang, "Warning", "تحذير")
                                }
                                ComparisonWarningLevel::Info => tr_logical(lang, "Context", "سياق"),
                            },
                        );
                        let rem_w = (ui.available_width() - 8.0).max(180.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(rem_w, 0.0),
                            egui::Layout::top_down(rtl::text_align(lang)),
                            |ui| {
                                rtl::label(ui, lang, msg);
                            },
                        );
                    });
                }
            });
        });
        ui.add_space(8.0);
    }

    // Conclusion & Human-Readable Intelligence Panel (Phase 3)
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let verdict_tone = match result.overall_tone {
                ComparisonDeltaTone::Improved => SeverityTone::Ok,
                ComparisonDeltaTone::Info => SeverityTone::Info,
                ComparisonDeltaTone::AmberWarning => SeverityTone::Warn,
                ComparisonDeltaTone::CriticalRegression => SeverityTone::Critical,
                ComparisonDeltaTone::Neutral => SeverityTone::Neutral,
            };
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Session Comparison Verdict",
                        "النتيجة التشخيصية للمقارنة",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    if result.scopes_compatible {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Warn
                    },
                    if result.scopes_compatible {
                        result
                            .resolved_scope_a
                            .map(|s| s.label(lang))
                            .unwrap_or("Matched")
                    } else {
                        tr_logical(lang, "Scope Mismatch", "تباين النطاق")
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    verdict_tone,
                    if lang == Language::Arabic {
                        match result.overall_tone {
                            ComparisonDeltaTone::Improved => "تحسّن الأداء",
                            ComparisonDeltaTone::CriticalRegression => "تراجع مؤكد",
                            ComparisonDeltaTone::AmberWarning => "مقارنة محدودة / تباين",
                            ComparisonDeltaTone::Info => "معلوماتي",
                            ComparisonDeltaTone::Neutral => "متكافئ / بدون تراجع",
                        }
                    } else {
                        match result.overall_tone {
                            ComparisonDeltaTone::Improved => "Improved Pacing",
                            ComparisonDeltaTone::CriticalRegression => "Regression Supported",
                            ComparisonDeltaTone::AmberWarning => "Mixed / Duration Caveat",
                            ComparisonDeltaTone::Info => "Informational",
                            ComparisonDeltaTone::Neutral => "Balanced / No Regression",
                        }
                    },
                );
            });
            ui.add_space(4.0);
            rtl::strong(
                ui,
                lang,
                if lang == Language::Arabic {
                    &result.conclusion_ar
                } else {
                    &result.conclusion_en
                },
                Palette::TEXT_LUMINOUS,
            );
            ui.add_space(5.0);
            let verdict_color = match result.overall_tone {
                ComparisonDeltaTone::Improved => Palette::ACCENT_EMERALD,
                ComparisonDeltaTone::CriticalRegression => Palette::ACCENT_ROSE,
                ComparisonDeltaTone::AmberWarning => Palette::ACCENT_AMBER,
                ComparisonDeltaTone::Info => Palette::ACCENT_CYAN,
                ComparisonDeltaTone::Neutral => Palette::TEXT_SECONDARY,
            };
            let reg_txt = if lang == Language::Arabic {
                &result.regression_verdict_ar
            } else {
                &result.regression_verdict_en
            };
            rtl::label_colored(ui, lang, reg_txt, verdict_color);
            ui.add_space(4.0);

            let bullets: [(&String, Color32); 4] = if lang == Language::Arabic {
                [
                    (&result.avg_fps_summary_ar, Palette::TEXT_PRIMARY),
                    (&result.low_1_summary_ar, Palette::TEXT_PRIMARY),
                    (&result.stutter_summary_ar, Palette::TEXT_PRIMARY),
                    (
                        &result.duration_limit_summary_ar,
                        if result.durations_differ_markedly {
                            Palette::ACCENT_AMBER
                        } else {
                            Palette::TEXT_SECONDARY
                        },
                    ),
                ]
            } else {
                [
                    (&result.avg_fps_summary_en, Palette::TEXT_PRIMARY),
                    (&result.low_1_summary_en, Palette::TEXT_PRIMARY),
                    (&result.stutter_summary_en, Palette::TEXT_PRIMARY),
                    (
                        &result.duration_limit_summary_en,
                        if result.durations_differ_markedly {
                            Palette::ACCENT_AMBER
                        } else {
                            Palette::TEXT_SECONDARY
                        },
                    ),
                ]
            };
            for (line, col) in bullets {
                rtl::small(ui, lang, &format!("• {line}"), col);
            }
            ui.add_space(3.0);
            rtl::small(
                ui,
                lang,
                if lang == Language::Arabic {
                    &result.causation_disclaimer_ar
                } else {
                    &result.causation_disclaimer_en
                },
                Palette::TEXT_MUTED,
            );
        });
    });

    ui.add_space(8.0);

    // Side-by-Side Metric Table Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Metric Breakdown (Session A vs Session B)",
                    "تفاصيل المقاييس (الجلسة أ مقابل الجلسة ب)",
                ),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);
            let show_all = view_mode.is_advanced();
            rtl::ltr_grid_scope(ui, |ui| {
                egui::Grid::new("v610_compare_grid")
                    .striped(true)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Metric", "المقياس"),
                            Palette::TEXT_SECONDARY,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Session A", "الجلسة أ"),
                            Palette::ACCENT_CYAN,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Session B", "الجلسة ب"),
                            Palette::ACCENT_EMERALD,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Delta (B - A)", "الفرق (ب - أ)"),
                            Palette::TEXT_SECONDARY,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "% Change", "نسبة التغير"),
                            Palette::TEXT_SECONDARY,
                        );
                        ui.end_row();

                        for row in result
                            .metrics
                            .iter()
                            .filter(|r| show_all || r.show_in_simple_view)
                        {
                            render_comparison_grid_row(ui, lang, row);
                        }
                    });
            });
        });
    });
}

fn render_scope_choice_row(ui: &mut Ui, lang: Language, tag: &str, mode: &mut ComparisonScopeMode) {
    ui.add_space(4.0);
    ui.push_id(("cmp_scope_row", tag), |ui| {
        rtl::row_wrapped(ui, lang, |ui| {
            rtl::small(
                ui,
                lang,
                tr_logical(lang, "Scope:", "النطاق:"),
                Palette::TEXT_MUTED,
            );
            if rtl::selectable_id(
                ui,
                ("cmp_scope_opt", tag, 0usize),
                lang,
                *mode == ComparisonScopeMode::AutoMatchBest,
                tr_logical(lang, "Auto Match", "تطابق تلقائي"),
            )
            .clicked()
            {
                *mode = ComparisonScopeMode::AutoMatchBest;
            }
            for (idx, scope) in [
                AnalysisScope::FocusedGameplay,
                AnalysisScope::GameplayOnly,
                AnalysisScope::FullSession,
            ]
            .into_iter()
            .enumerate()
            {
                if rtl::selectable_id(
                    ui,
                    ("cmp_scope_opt", tag, idx + 1),
                    lang,
                    *mode == ComparisonScopeMode::Exact(scope),
                    scope.label(lang),
                )
                .clicked()
                {
                    *mode = ComparisonScopeMode::Exact(scope);
                }
            }
        });
    });
}

fn render_comparison_grid_row(ui: &mut Ui, lang: Language, row: &ComparisonMetricRow) {
    let lbl = if lang == Language::Arabic {
        row.label_ar
    } else {
        row.label_en
    };
    rtl::label(ui, lang, lbl);
    rtl::label_colored(ui, lang, &row.value_a_display, Palette::TEXT_PRIMARY);
    rtl::label_colored(ui, lang, &row.value_b_display, Palette::TEXT_PRIMARY);

    if !row.comparable {
        let reason = if lang == Language::Arabic {
            row.incompatibility_ar
                .as_deref()
                .unwrap_or("غير قابل للمقارنة")
        } else {
            row.incompatibility_en
                .as_deref()
                .unwrap_or("Not comparable")
        };
        rtl::small(
            ui,
            lang,
            tr_logical(lang, "Not comparable", "غير قابل للمقارنة"),
            Palette::ACCENT_AMBER,
        );
        rtl::small(ui, lang, reason, Palette::TEXT_MUTED);
        ui.end_row();
        return;
    }

    let delta_str = row
        .abs_delta
        .map(|d| {
            if row.unit == "ms" || row.unit == "/min" {
                format!("{d:+.2} {}", row.unit)
            } else if row.unit == "FPS" || row.unit == "°C" {
                format!("{d:+.1} {}", row.unit)
            } else {
                format!("{d:+.0} {}", row.unit)
            }
        })
        .unwrap_or_else(|| "N/A".to_owned());

    let pct_str = row
        .pct_delta
        .map(|p| format!("{p:+.1}%"))
        .unwrap_or_else(|| "—".to_owned());

    let color = match row.delta_tone {
        ComparisonDeltaTone::Improved => Palette::ACCENT_EMERALD,
        ComparisonDeltaTone::Info => Palette::ACCENT_CYAN,
        ComparisonDeltaTone::AmberWarning => Palette::ACCENT_AMBER,
        ComparisonDeltaTone::CriticalRegression => Palette::ACCENT_ROSE,
        ComparisonDeltaTone::Neutral => Palette::TEXT_SECONDARY,
    };

    rtl::label_colored(ui, lang, &delta_str, color);
    rtl::label_colored(ui, lang, &pct_str, color);
    ui.end_row();
}

/// Renders Saved Archive Read-Only view for Subpages 2..6 without touching active live capture data.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_saved_session_subpage_view(
    ui: &mut Ui,
    subpage: GameSubPage,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    events: &[WindowsSystemEvent],
    disk_samples: &[DiskLatencySample],
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    settings: &AppSettings,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;

    match subpage {
        GameSubPage::LiveFpsMonitor => {
            render_saved_fps_monitor(ui, state, record, lang, view_mode);
        }
        GameSubPage::GameplayAndStutters => {
            render_saved_gameplay_and_stutters(
                ui,
                state,
                record,
                events,
                disk_samples,
                saved_feedback,
                lang,
                view_mode,
            );
        }
        GameSubPage::HardwareCorrelation => {
            render_saved_hardware_correlation(ui, state, record, lang, view_mode);
        }
        GameSubPage::CrashAndFreezeAnalysis => {
            render_saved_crash_and_freeze(ui, state, record, lang, view_mode);
        }
        GameSubPage::SessionSummaryAndReports => {
            render_saved_summary_and_reports(ui, state, record, lang, view_mode);
        }
        GameSubPage::GameSelection | GameSubPage::SessionHistory | GameSubPage::CompareSessions => {
        }
    }
}

fn select_saved_summary(
    record: &SavedGameSessionRecord,
    requested: AnalysisScope,
) -> Option<(AnalysisScope, &FrameStatsSummary)> {
    match requested {
        AnalysisScope::FocusedGameplay => record
            .focused_summary
            .as_ref()
            .filter(|s| s.frame_count > 0)
            .map(|s| (AnalysisScope::FocusedGameplay, s))
            .or_else(|| {
                record
                    .full_summary
                    .as_ref()
                    .filter(|s| s.frame_count > 0)
                    .map(|s| (AnalysisScope::FullSession, s))
            }),
        AnalysisScope::GameplayOnly => record
            .gameplay_summary
            .as_ref()
            .filter(|s| s.frame_count > 0)
            .map(|s| (AnalysisScope::GameplayOnly, s))
            .or_else(|| {
                record
                    .focused_summary
                    .as_ref()
                    .filter(|s| s.frame_count > 0)
                    .map(|s| (AnalysisScope::FocusedGameplay, s))
            })
            .or_else(|| {
                record
                    .full_summary
                    .as_ref()
                    .filter(|s| s.frame_count > 0)
                    .map(|s| (AnalysisScope::FullSession, s))
            }),
        AnalysisScope::FullSession | AnalysisScope::CompareBoth => record
            .full_summary
            .as_ref()
            .filter(|s| s.frame_count > 0)
            .map(|s| (AnalysisScope::FullSession, s)),
    }
}

fn render_saved_fps_monitor(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    lang: Language,
    view_mode: UiViewMode,
) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let simple_view = !view_mode.is_advanced();
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    if simple_view {
                        tr_logical(lang, "Recorded FPS History", "سجل الفريمات المسجل")
                    } else {
                        tr_logical(
                            lang,
                            "Saved Session FPS & Frame-Time History (Read-Only)",
                            "سجل معدل الإطارات وزمن الإطار للجلسة المحفوظة (للقراءة فقط)",
                        )
                    },
                    Palette::ACCENT_CYAN,
                );
                if !simple_view {
                    rtl::pill(ui, lang, SeverityTone::Info, &record.summary.capture_source_label);
                }
            });
            if !simple_view {
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::small(ui, lang, tr_logical(lang, "Scope:", "النطاق:"), Palette::TEXT_MUTED);
                    for scope in [
                        AnalysisScope::FocusedGameplay,
                        AnalysisScope::GameplayOnly,
                        AnalysisScope::FullSession,
                    ] {
                        let available = record.resolved_scope_exact(scope).is_some();
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            scope.label(lang),
                            state.saved_viewer_scope == scope,
                            available,
                            None,
                            Some(tr_logical(
                                lang,
                                "Scope unavailable in this saved session",
                                "هذا النطاق غير متوفر في الجلسة المحفوظة",
                            )),
                        )
                        .clicked()
                        {
                            state.saved_viewer_scope = scope;
                            state.saved_viewer_spike_idx = None;
                            state.saved_viewer_episode_idx = None;
                            state.saved_viewer_episode_id = None;
                        }
                    }
                });
            }
            ui.add_space(6.0);

            if let Some((eff_scope, active_sum)) = select_saved_summary(record, state.saved_viewer_scope) {
                if eff_scope != state.saved_viewer_scope {
                    let fb_msg = if lang == Language::Arabic {
                        format!(
                            "النطاق المطلوب ({}) غير متاح لهذه الجلسة؛ يتم عرض ({}) بوضوح دون خلط البيانات.",
                            state.saved_viewer_scope.label(lang),
                            eff_scope.label(lang)
                        )
                    } else {
                        format!(
                            "Requested scope ({}) unavailable in this session; displaying ({}) explicitly without mixing scopes.",
                            state.saved_viewer_scope.label(lang),
                            eff_scope.label(lang)
                        )
                    };
                    rtl::small(ui, lang, &fb_msg, Palette::ACCENT_AMBER);
                    ui.add_space(4.0);
                }
                let focused_ref = record.focused_summary.as_ref().unwrap_or(active_sum);
                let dur_hms = format_duration_hms(record.summary.duration_ms);
                let mut open_stutters_subpage = render_hero_fps_kpis(
                    ui,
                    lang,
                    view_mode,
                    active_sum,
                    focused_ref,
                    eff_scope,
                    None,
                    record.summary.has_dropped_column,
                    Some(&dur_hms),
                    false,
                    true,
                );
                if active_sum.confirmed_focused_stutter_count > 0 {
                    let diag_summary = if let Some(cached) = state
                        .saved_stutter_cache
                        .as_ref()
                        .filter(|c| c.session_id == record.summary.session_id && c.scope == eff_scope)
                    {
                        cached.summary.clone()
                    } else {
                        let (eps, dsum) =
                            compute_v614_stutter_view_read_only(record, eff_scope, active_sum);
                        state.saved_stutter_cache = Some(CachedSavedStutterView {
                            session_id: record.summary.session_id.clone(),
                            scope: eff_scope,
                            episodes: eps,
                            summary: dsum.clone(),
                        });
                        dsum
                    };
                    ui.add_space(6.0);
                    if crate::ui::screens_game::render_inline_top_stutter_causes_strip(
                        ui,
                        lang,
                        Some(&diag_summary),
                        active_sum.confirmed_focused_stutter_count,
                    ) {
                        open_stutters_subpage = true;
                    }
                }
                if open_stutters_subpage {
                    state.active_subpage = GameSubPage::GameplayAndStutters;
                }
                ui.add_space(6.0);
                let hw_agg = crate::diagnostics::game_perf::GameTelemetryAggregates::from_telemetry_frames(
                    &record.telemetry_frames,
                );
                let plain_diag = crate::diagnostics::game_perf::build_plain_game_diagnosis(
                    &crate::diagnostics::game_perf::GameDiagnosticInput {
                        game_name: &record.summary.game_name,
                        is_archived: true,
                        frame_sum: Some(active_sum),
                        focused_sum: record.focused_summary.as_ref(),
                        scope_used: eff_scope,
                        hw: &hw_agg,
                        crash_diagnosis: Some(&record.diagnosis),
                    },
                );
                crate::ui::screens_game::render_plain_diagnostic_card(
                    ui,
                    lang,
                    view_mode,
                    &plain_diag,
                    Some(if simple_view {
                        ("Recorded Session Interpretation", "ملخص الجلسة المسجلة")
                    } else {
                        (
                            "Recorded Session Interpretation (Read-Only Archive)",
                            "التفسير التشخيصي للجلسة المسجلة (أرشيف للقراءة فقط)",
                        )
                    }),
                );
                ui.add_space(8.0);
                if !record.plot_samples.is_empty() {
                    let plot_salt = 0x5A7E_u64
                        ^ (record.summary.started_at_unix_ms as u64)
                        ^ (eff_scope as u64);
                    let link_id = egui::Id::new(("saved_fps_plots", plot_salt));
                    let noop = |_p: &mut egui_plot::PlotUi| {};
                    render_live_frame_plots(
                        ui,
                        &LiveFramePlotCfg {
                            samples: &record.plot_samples,
                            spike_thresh_ms: active_sum.effective_spike_threshold_ms,
                            anchor_ms: record.capture_anchor_unix_ms,
                            time_window: state.saved_viewer_time_window,
                            analysis_scope: eff_scope,
                            sync_bounds: None,
                            link_id,
                            plot_salt,
                            lang,
                            is_archived: true,
                        },
                        &noop,
                    );
                } else if record.summary.detail_level
                    == SavedSessionDetailLevel::LightweightSummary
                {
                    rtl::empty_state(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(
                            lang,
                            "Lightweight Smart Auto Summary (Clean Run)",
                            "ملخص تلقائي ذكي خفيف (تشغيل سليم)",
                        ),
                        tr_logical(
                            lang,
                            "All FPS KPIs, 1% lows, hardware telemetry averages, and comparison data were preserved without storing bulky frame-by-frame plot arrays because no anomalies or crashes were detected.",
                            "تم حفظ جميع مؤشرات الفريمات و 1% المنخفض ومتوسطات العتاد وبيانات المقارنة دون تخزين مصفوفات الإطارات الثقيلة لعدم رصد أي خلل أو انهيار.",
                        ),
                    );
                }
            } else {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    tr_logical(
                        lang,
                        "Hardware-Only Session (No FPS Frame Samples)",
                        "جلسة قياس عتاد فقط (لا توجد إطارات FPS)",
                    ),
                    tr_logical(
                        lang,
                        "This session recorded hardware telemetry and crash evidence without PresentMon FPS capture.",
                        "سجلت هذه الجلسة قياسات العتاد والأعطال دون تشغيل قياس إطارات PresentMon.",
                    ),
                );
            }

            if !simple_view && !record.methodology_notes.is_empty() {
                ui.add_space(6.0);
                for note in &record.methodology_notes {
                    rtl::small(ui, lang, note, Palette::TEXT_MUTED);
                }
            }
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_saved_gameplay_and_stutters(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    events: &[WindowsSystemEvent],
    disk_samples: &[DiskLatencySample],
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    lang: Language,
    view_mode: UiViewMode,
) {
    let Some((eff_scope, active_sum)) = select_saved_summary(record, state.saved_viewer_scope)
    else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Neutral,
            tr_logical(lang, "No Stutter Data Saved", "لا توجد بيانات تقطيع محفوظة"),
            tr_logical(
                lang,
                "This archived session does not contain FPS frame samples.",
                "لا تحتوي هذه الجلسة المؤرشفة على عينات إطارات.",
            ),
        );
        return;
    };

    let cached_hit = state
        .saved_stutter_cache
        .as_ref()
        .filter(|c| c.session_id == record.summary.session_id && c.scope == eff_scope)
        .map(|c| (c.episodes.clone(), c.summary.clone()));
    let (mut matched_episodes, diag_summary) = if let Some((eps, dsum)) = cached_hit {
        (eps, dsum)
    } else {
        let (eps, dsum) = compute_v614_stutter_view_read_only(record, eff_scope, active_sum);
        state.saved_stutter_cache = Some(CachedSavedStutterView {
            session_id: record.summary.session_id.clone(),
            scope: eff_scope,
            episodes: eps.clone(),
            summary: dsum.clone(),
        });
        (eps, dsum)
    };
    let mut correlated_spikes =
        compute_v614_spikes_view_read_only(record, active_sum, disk_samples);
    if !disk_samples.is_empty() {
        attach_disk_latency_to_correlated(
            &mut matched_episodes,
            &mut correlated_spikes,
            disk_samples,
        );
    }

    let simple_view = !view_mode.is_advanced();

    if !simple_view {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Saved Session Stutters & Pacing Analysis",
                            "تحليل التقطيع والوتيرة للجلسة المحفوظة",
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        pacing_regime_tone(active_sum.pacing_regime),
                        active_sum.pacing_regime.label(lang),
                    );
                    rtl::pill(
                        ui,
                        lang,
                        stutter_classification_tone(active_sum.overall_stutter_classification),
                        active_sum.overall_stutter_classification.label(lang),
                    );
                });
                ui.add_space(4.0);
                rtl::label(
                    ui,
                    lang,
                    &active_sum.plain_stutter_narrative(
                        eff_scope != AnalysisScope::FullSession,
                        &matched_episodes,
                        lang,
                    ),
                );
                ui.add_space(2.0);
                rtl::small(
                    ui,
                    lang,
                    &format!(
                        "{} | {}: {:.1} ms",
                        eff_scope.label(lang),
                        tr_logical(lang, "Adaptive Threshold", "عتبة التقطيع التكيفية"),
                        active_sum.effective_spike_threshold_ms
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
        ui.add_space(8.0);
    } else {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(lang, "Recorded Stutters", "التقطيع في الجلسة المسجلة"),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        stutter_classification_tone(active_sum.overall_stutter_classification),
                        simple_stutter_status_label(
                            active_sum.overall_stutter_classification,
                            lang,
                        ),
                    );
                });
            });
        });
        ui.add_space(8.0);
    }

    render_stutter_diagnosis_summary_card(ui, &diag_summary, lang, simple_view);

    ui.add_space(8.0);
    let mut ui_mut = EpisodeExplorerUiStateMut {
        selected_idx: &mut state.saved_viewer_episode_idx,
        selected_id: &mut state.saved_viewer_episode_id,
        sort: &mut state.saved_viewer_sort,
        filter: &mut state.saved_viewer_filter,
        expanded: &mut state.saved_viewer_expanded,
        show_all: &mut state.saved_viewer_show_all,
        inspector_collapsed: &mut state.saved_viewer_inspector_collapsed,
    };
    render_stutter_episodes_table_and_inspector(
        ui,
        active_sum,
        &matched_episodes,
        record.capture_anchor_unix_ms,
        &mut ui_mut,
        lang,
        simple_view,
    );

    if !simple_view {
        let manual_status_txt = match record.gameplay_summary.as_ref() {
            Some(mg) if mg.frame_count > 0 && mg.avg_fps.is_finite() => {
                if lang == Language::Arabic {
                    format!(
                        "المقطع اليدوي المسجل: {:.1} FPS ({} إطار · {:.1} ث)",
                        mg.avg_fps, mg.frame_count, mg.duration_s
                    )
                } else {
                    format!(
                        "Manual Gameplay Segment: {:.1} FPS ({} frames · {:.1}s)",
                        mg.avg_fps, mg.frame_count, mg.duration_s
                    )
                }
            }
            Some(_) => tr_logical(
                lang,
                "Manual Gameplay Segment: N/A — Zero valid frames",
                "المقطع اليدوي: غير متاح — صفر إطارات صالحة",
            )
            .to_owned(),
            None => tr_logical(
                lang,
                "Manual Gameplay Segment: N/A — Manual gameplay segment not recorded",
                "المقطع اليدوي: غير متاح — لم يُسجّل مقطع لعب يدوي",
            )
            .to_owned(),
        };
        ui.add_space(4.0);
        rtl::small(ui, lang, &manual_status_txt, Palette::TEXT_MUTED);

        if let Some(ep) = state
            .saved_viewer_episode_idx
            .and_then(|idx| active_sum.stutter_episodes.get(idx))
            .or_else(|| {
                state.saved_viewer_episode_id.and_then(|id| {
                    active_sum
                        .stutter_episodes
                        .iter()
                        .find(|e| e.episode_id == id)
                })
            })
        {
            ui.add_space(6.0);
            let ep_key = episode_feedback_key(ep.episode_id, ep.start_time_s);
            crate::ui::spike_explorer::render_user_feedback_strip(
                ui,
                &ep_key,
                &format!("User-Reported Experience — Episode #{}", ep.episode_id),
                &format!("تقييم المستخدم — النوبة #{}", ep.episode_id),
                Some(record.summary.session_id.as_str()),
                saved_feedback,
                &mut state.pending_feedback_writes,
                lang,
            );
        }

        ui.add_space(8.0);
        let mut sp_ui = SpikeExplorerUiStateMut {
            selected_idx: &mut state.saved_viewer_spike_idx,
            sort: &mut state.saved_spike_sort,
            filter: &mut state.saved_spike_filter,
            expanded: &mut state.saved_spike_table_expanded,
            inspector_collapsed: &mut state.saved_spike_inspector_collapsed,
            pending_feedback: &mut state.pending_feedback_writes,
        };
        crate::ui::spike_explorer::render_frame_time_spike_explorer(
            ui,
            active_sum,
            &correlated_spikes,
            &matched_episodes,
            &record.telemetry_frames,
            disk_samples,
            &record.plot_samples,
            events,
            &record.session.identity,
            record.gameplay_segment.as_ref(),
            record.capture_anchor_unix_ms,
            false,
            true,
            Some(record.summary.session_id.as_str()),
            saved_feedback,
            &mut sp_ui,
            lang,
        );
    }
}

fn render_saved_hardware_correlation(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    lang: Language,
    view_mode: UiViewMode,
) {
    let selected_spike_ts = state.saved_viewer_spike_idx.and_then(|idx| {
        if let Some((_, active_sum)) = select_saved_summary(record, state.saved_viewer_scope) {
            let scoped_spikes = compute_v614_spikes_view_read_only(record, active_sum, &[]);
            scoped_spikes
                .get(idx)
                .and_then(|c| c.estimated_unix_ms)
                .or_else(|| {
                    record
                        .correlated_spikes
                        .get(idx)
                        .and_then(|c| c.estimated_unix_ms)
                })
        } else {
            record
                .correlated_spikes
                .get(idx)
                .and_then(|c| c.estimated_unix_ms)
        }
    });

    let frame_override = if !record.plot_samples.is_empty() {
        let thresh = select_saved_summary(record, state.saved_viewer_scope)
            .map(|(_, s)| s.effective_spike_threshold_ms)
            .unwrap_or(33.34);
        Some((record.plot_samples.as_slice(), thresh))
    } else {
        None
    };

    render_hardware_only_session_charts_with_frames(
        ui,
        &mut state.saved_viewer_time_window,
        &record.session,
        &record.diagnosis,
        record.capture_anchor_unix_ms,
        lang,
        view_mode,
        &record.telemetry_frames,
        selected_spike_ts,
        frame_override,
    );
}

fn render_saved_crash_and_freeze(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    lang: Language,
    view_mode: UiViewMode,
) {
    render_crash_classification_card_inner(ui, &record.session, &record.diagnosis, None, lang);
    ui.add_space(8.0);
    if let Some(ref inspector) = record.diagnosis.inspector {
        render_before_during_after_card(
            ui,
            inspector,
            lang,
            &record.telemetry_frames,
            record.diagnosis.has_confirmed_incident,
            false,
            &mut state.saved_viewer_spike_idx,
            &mut None,
        );
    }
    if !record.diagnosis.timeline.is_empty()
        && (view_mode.is_advanced() || record.diagnosis.has_confirmed_incident)
    {
        ui.add_space(8.0);
        render_incident_timeline_card(ui, &record.diagnosis.timeline, lang);
    }
    let _ = crash_tone(record.diagnosis.category);
}

fn render_saved_summary_and_reports(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    record: &SavedGameSessionRecord,
    lang: Language,
    view_mode: UiViewMode,
) {
    let synthetic_fc = if let Some(ref full) = record.full_summary {
        FrameCaptureStatus::Available {
            source_name: record.summary.capture_source_label.clone(),
            samples: record.plot_samples.clone(),
            summary: Box::new(full.clone()),
            has_dropped_column: record.summary.has_dropped_column,
        }
    } else {
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::CaptureNotEnabled)
    };
    let end_ms = record
        .summary
        .ended_at_unix_ms
        .unwrap_or(record.summary.last_updated_unix_ms);
    let sess_summary = build_game_session_summary(
        &record.session,
        &record.telemetry_frames,
        &record.diagnosis,
        &synthetic_fc,
        end_ms,
    );

    render_session_summary_card(
        ui,
        &sess_summary,
        record.full_summary.as_ref(),
        record.focused_summary.as_ref(),
        &record.diagnosis,
        view_mode,
        lang,
    );

    ui.add_space(8.0);
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Export Historical Session Report",
                        "تصدير تقرير الجلسة المحفوظة",
                    ),
                    Palette::ACCENT_CYAN,
                );
                if rtl::btn_primary(
                    ui,
                    lang,
                    TextKey::GameBtnExportGameReport.logical(lang),
                    Some(tr_logical(
                        lang,
                        "Export JSON and HTML diagnostic report from this archived session",
                        "إنشاء تقرير JSON و HTML من هذه الجلسة المؤرشفة",
                    )),
                )
                .clicked()
                {
                    state.export_saved_session_request = Some(record.clone());
                }
            });
            if let Some((ref banner, is_ok)) = state.export_status_banner {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    banner,
                    if is_ok {
                        Palette::ACCENT_EMERALD
                    } else {
                        Palette::ACCENT_ROSE
                    },
                );
            }
        });
    });
}
