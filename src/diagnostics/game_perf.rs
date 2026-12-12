use crate::collectors::{ProcessTelemetry, TelemetryFrame, TrackedGameIdentity};
use crate::diagnostics::EvidenceStatus;
use crate::settings::Language;
use crate::windows::classify::{self, EventKind};
use crate::windows::{SensorAvailability, WindowsEventQueryMetadata, WindowsSystemEvent};
use chrono::{Local, TimeZone};
use crossbeam_channel::{bounded, Receiver};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameTimeWindow {
    ThirtySec,
    OneMin,
    FiveMin,
    FifteenMin,
    EntireSession,
}

impl GameTimeWindow {
    pub const ALL: [GameTimeWindow; 5] = [
        GameTimeWindow::ThirtySec,
        GameTimeWindow::OneMin,
        GameTimeWindow::FiveMin,
        GameTimeWindow::FifteenMin,
        GameTimeWindow::EntireSession,
    ];

    pub fn duration_ms(self) -> Option<i64> {
        match self {
            GameTimeWindow::ThirtySec => Some(30_000),
            GameTimeWindow::OneMin => Some(60_000),
            GameTimeWindow::FiveMin => Some(300_000),
            GameTimeWindow::FifteenMin => Some(900_000),
            GameTimeWindow::EntireSession => None,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (GameTimeWindow::ThirtySec, Language::English) => "30s",
            (GameTimeWindow::ThirtySec, Language::Arabic) => "30ث",
            (GameTimeWindow::OneMin, Language::English) => "1m",
            (GameTimeWindow::OneMin, Language::Arabic) => "1د",
            (GameTimeWindow::FiveMin, Language::English) => "5m",
            (GameTimeWindow::FiveMin, Language::Arabic) => "5د",
            (GameTimeWindow::FifteenMin, Language::English) => "15m",
            (GameTimeWindow::FifteenMin, Language::Arabic) => "15د",
            (GameTimeWindow::EntireSession, Language::English) => "Session",
            (GameTimeWindow::EntireSession, Language::Arabic) => "الجلسة",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GameFocusState {
    #[default]
    Unknown,
    Foreground,
    Background,
    TransitionCooldown,
}

impl GameFocusState {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (GameFocusState::Unknown, Language::English) => "Unknown focus",
            (GameFocusState::Unknown, Language::Arabic) => "حالة تركيز غير معروفة",
            (GameFocusState::Foreground, Language::English) => "Foreground (Focused)",
            (GameFocusState::Foreground, Language::Arabic) => "في المقدمة (نشط)",
            (GameFocusState::Background, Language::English) => "Background (Unfocused)",
            (GameFocusState::Background, Language::Arabic) => "في الخلفية (غير نشط)",
            (GameFocusState::TransitionCooldown, Language::English) => {
                "Focus transition (Alt+Tab cooldown)"
            }
            (GameFocusState::TransitionCooldown, Language::Arabic) => {
                "انتقال التركيز (فترة تهدئة Alt+Tab)"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameSample {
    pub time_s: f64,
    pub frame_time_ms: f64,
    pub fps: f64,
    pub display_latency_ms: Option<f64>,
    pub gpu_active_ms: Option<f64>,
    /// Verified per-frame present drop ONLY when the capture source has an explicit `Dropped` column.
    pub dropped: Option<bool>,
    pub application: String,
    pub process_id: Option<u32>,
    pub present_mode: Option<String>,
    /// Swap-chain identifier from `SwapChainAddress` when reported by PresentMon.
    #[serde(default)]
    pub swap_chain_address: Option<String>,
    /// Display-to-display duration (`MsBetweenDisplayChange`) when reported by PresentMon.
    #[serde(default)]
    pub displayed_time_ms: Option<f64>,
    /// Desktop focus state attributed to this frame sample via read-only foreground window tracking.
    #[serde(default)]
    pub focus_state: GameFocusState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameSpikeEvent {
    pub time_s: f64,
    pub frame_time_ms: f64,
    pub baseline_ms: f64,
    pub verified_dropped: Option<bool>,
    #[serde(default)]
    pub focus_state: GameFocusState,
}

/// Returns `true` when `spike` occurred during unfocused `Background` or `TransitionCooldown`,
/// or overlaps a non-gameplay episode (`BackgroundFpsCap`, `FocusTransitionHitch`, `StableLowFpsPacing`, etc.).
pub fn is_non_gameplay_spike(spike: &FrameSpikeEvent, episodes: &[StutterEpisode]) -> bool {
    if matches!(
        spike.focus_state,
        GameFocusState::Background | GameFocusState::TransitionCooldown
    ) {
        return true;
    }
    episodes.iter().any(|ep| {
        !ep.classification.is_confirmed_gameplay_stutter()
            && spike.time_s >= ep.start_time_s - 0.1
            && spike.time_s <= ep.end_time_s + 0.1
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FrameTimeHistogram {
    pub under_8_ms: usize,
    pub ms_8_to_16_7: usize,
    pub ms_16_7_to_33_3: usize,
    pub ms_33_3_to_50: usize,
    pub over_50_ms: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FrameSpikeThresholds {
    /// Minimum absolute frame time (ms) required before flagging a spike (default 33.34 ms).
    pub min_spike_ms: f64,
    /// Relative multiplier against median frame time (default 2.0x).
    pub baseline_multiplier: f64,
    /// Minimum delta above median frame time (ms) to avoid flagging high-FPS jitter (default 12.0 ms).
    pub min_delta_ms: f64,
}

impl Default for FrameSpikeThresholds {
    fn default() -> Self {
        Self {
            min_spike_ms: 33.34,
            baseline_multiplier: 2.0,
            min_delta_ms: 12.0,
        }
    }
}

impl From<&crate::settings::AppSettings> for FrameSpikeThresholds {
    fn from(settings: &crate::settings::AppSettings) -> Self {
        let (min_spike_ms, baseline_multiplier, min_delta_ms) =
            settings.sanitized_frame_spike_thresholds();
        Self {
            min_spike_ms,
            baseline_multiplier,
            min_delta_ms,
        }
    }
}

/// User-selectable scope for game frame analysis (Focused Gameplay, Manual Gameplay Segment, Full Session, or Compare All Scopes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AnalysisScope {
    #[default]
    FocusedGameplay,
    GameplayOnly,
    FullSession,
    CompareBoth,
}

impl AnalysisScope {
    pub const ALL: [AnalysisScope; 4] = [
        AnalysisScope::FocusedGameplay,
        AnalysisScope::GameplayOnly,
        AnalysisScope::FullSession,
        AnalysisScope::CompareBoth,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AnalysisScope::FocusedGameplay, Language::English) => "Focused Gameplay Only",
            (AnalysisScope::FocusedGameplay, Language::Arabic) => "اللعب النشط (في المقدمة) فقط",
            (AnalysisScope::GameplayOnly, Language::English) => "Manual Gameplay Segment",
            (AnalysisScope::GameplayOnly, Language::Arabic) => "مقطع اللعب المحدد يدوياً",
            (AnalysisScope::FullSession, Language::English) => "Full Session",
            (AnalysisScope::FullSession, Language::Arabic) => "الجلسة الكاملة",
            (AnalysisScope::CompareBoth, Language::English) => "Compare All Scopes",
            (AnalysisScope::CompareBoth, Language::Arabic) => "مقارنة جميع النطاقات",
        }
    }
}

/// Minimum realistic rendered gameplay frame time (ms). Frames shorter than 0.85 ms (~1,176 FPS)
/// occur from uncapped menus/splash screens or duplicate PresentMon packets and must not corrupt
/// `Max FPS` (e.g., `6743 FPS`) or collapse the rolling stutter baseline.
pub const MIN_REALISTIC_GAMEPLAY_FRAME_TIME_MS: f64 = 0.85;
/// Lower bound for numerically valid frame times (ms) accepted into statistics (`0.01 ms` = 100,000 FPS)
/// so extreme subnormal values like `1e-308` cannot overflow `1000.0 / ft` to `f64::INFINITY`.
pub const MIN_VALID_FRAME_TIME_MS: f64 = 0.01;
/// Upper bound for numerically valid frame times (ms) (`60 s`) so corrupted `1e308` samples cannot
/// overflow cumulative sums or produce `NaN` / `Infinity` durations.
pub const MAX_VALID_FRAME_TIME_MS: f64 = 60_000.0;
/// Extreme isolated frame-time stall threshold (ms) indicative of loading screens, shader-cache
/// freezes, or scene transitions (e.g. `1235.5 ms`) rather than active gameplay micro-stutters.
pub const LOADING_SCREEN_FREEZE_MS: f64 = 500.0;

/// Returns `true` when `ft_ms` is finite and within numerically valid frame-time bounds (`0.01..=60,000 ms`).
#[inline]
pub fn is_valid_frame_time_ms(ft_ms: f64) -> bool {
    ft_ms.is_finite() && (MIN_VALID_FRAME_TIME_MS..=MAX_VALID_FRAME_TIME_MS).contains(&ft_ms)
}

/// Converts a relative frame offset in seconds to signed milliseconds without `i64` overflow or `NaN` UB.
#[inline]
pub fn seconds_to_ms_saturated(seconds: f64) -> i64 {
    if !seconds.is_finite() {
        return 0;
    }
    let ms = (seconds * 1000.0).round();
    if !ms.is_finite() {
        return 0;
    }
    ms.clamp(-86_400_000_000.0, 86_400_000_000.0) as i64
}

/// Adds a relative offset in seconds to a Unix millisecond anchor using saturating arithmetic.
#[inline]
pub fn anchor_plus_seconds_ms(anchor_ms: i64, seconds: f64) -> i64 {
    anchor_ms.saturating_add(seconds_to_ms_saturated(seconds))
}

/// Returns `true` when `ft_ms` is an unrealistically short sub-millisecond uncapped-menu or
/// duplicate-present burst (`< 0.85 ms`, i.e., `> ~1176 FPS`).
#[inline]
pub fn is_uncapped_menu_burst_frame(ft_ms: f64) -> bool {
    ft_ms.is_finite() && ft_ms > 0.0 && ft_ms < MIN_REALISTIC_GAMEPLAY_FRAME_TIME_MS
}

/// Returns `true` when `ft_ms` is an extreme loading-screen / scene-transition stall (`>= 500 ms`).
#[inline]
pub fn is_loading_screen_freeze_frame(ft_ms: f64) -> bool {
    ft_ms.is_finite() && ft_ms >= LOADING_SCREEN_FREEZE_MS
}

/// Default cooldown window (seconds) excluded at the start of a gameplay segment so alt-tab / focus
/// transition jitter does not pollute real gameplay metrics.
pub const DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S: f64 = 3.0;
/// Pre-transition buffer (seconds) before a detected focus transition so frames slowing down just
/// as Alt+Tab / window switching begins are attributed to the transition rather than gameplay.
pub const DEFAULT_FOCUS_PRE_TRANSITION_BUFFER_S: f64 = 0.5;
/// Default cooldown window (seconds) after regaining focus before counting focused gameplay frames.
pub const DEFAULT_FOCUS_TRANSITION_COOLDOWN_S: f64 = 3.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FocusTransitionEvent {
    pub timestamp_unix_ms: i64,
    pub relative_time_s: Option<f64>,
    pub from_state: GameFocusState,
    pub to_state: GameFocusState,
    pub foreground_pid: Option<u32>,
}

mod serde_focus_bound_start {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        if v.is_finite() {
            s.serialize_some(v)
        } else {
            s.serialize_none()
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.unwrap_or(f64::NEG_INFINITY))
    }
}

mod serde_focus_bound_end {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
        if v.is_finite() {
            s.serialize_some(v)
        } else {
            s.serialize_none()
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        Ok(Option::<f64>::deserialize(d)?.unwrap_or(f64::INFINITY))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FocusInterval {
    #[serde(with = "serde_focus_bound_start")]
    pub start_time_s: f64,
    #[serde(with = "serde_focus_bound_end")]
    pub end_time_s: f64,
    pub state: GameFocusState,
}

/// Tracks read-only Win32 foreground window state transitions for a specific `TrackedGameIdentity`,
/// respecting PID reuse and aligning focus intervals to capture timestamps.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FocusTimeline {
    pub tracked_identity: Option<TrackedGameIdentity>,
    pub current_state: GameFocusState,
    pub last_raw_state: GameFocusState,
    pub last_foreground_pid: Option<u32>,
    pub last_poll_unix_ms: Option<i64>,
    pub last_transition_unix_ms: Option<i64>,
    pub capture_anchor_unix_ms: Option<i64>,
    pub transitions: Vec<FocusTransitionEvent>,
    pub intervals: Vec<FocusInterval>,
    pub cooldown_s: f64,
    pub pre_transition_buffer_s: f64,
}

impl FocusTimeline {
    const MAX_TRANSITIONS: usize = 512;
    const MAX_INTERVALS: usize = 512;

    pub fn new_for_identity(identity: TrackedGameIdentity, cooldown_s: f64) -> Self {
        let mut tl = Self::default();
        tl.reset_for_identity(Some(identity), cooldown_s);
        tl
    }

    pub fn reset_for_identity(&mut self, identity: Option<TrackedGameIdentity>, cooldown_s: f64) {
        self.tracked_identity = identity;
        self.current_state = GameFocusState::Unknown;
        self.last_raw_state = GameFocusState::Unknown;
        self.last_foreground_pid = None;
        self.last_poll_unix_ms = None;
        self.last_transition_unix_ms = None;
        self.capture_anchor_unix_ms = None;
        self.transitions.clear();
        self.intervals.clear();
        self.cooldown_s = Self::sanitize_cooldown(cooldown_s);
        self.pre_transition_buffer_s = DEFAULT_FOCUS_PRE_TRANSITION_BUFFER_S;
    }

    pub fn set_cooldown_s(&mut self, cooldown_s: f64) {
        self.cooldown_s = Self::sanitize_cooldown(cooldown_s);
        if self.pre_transition_buffer_s <= 0.0 {
            self.pre_transition_buffer_s = DEFAULT_FOCUS_PRE_TRANSITION_BUFFER_S;
        }
    }

    fn sanitize_cooldown(cooldown_s: f64) -> f64 {
        if cooldown_s.is_finite() {
            cooldown_s.clamp(0.2, 10.0)
        } else {
            DEFAULT_FOCUS_TRANSITION_COOLDOWN_S
        }
    }

    pub fn set_capture_anchor_unix_ms(&mut self, anchor_ms: i64) {
        if self.capture_anchor_unix_ms == Some(anchor_ms) {
            return;
        }
        self.capture_anchor_unix_ms = Some(anchor_ms);
        for tr in &mut self.transitions {
            tr.relative_time_s = Some((tr.timestamp_unix_ms - anchor_ms) as f64 / 1000.0);
        }
        // Rebuild intervals from transitions + last_raw_state when anchor updates
        self.rebuild_intervals_from_transitions();
    }

    fn rebuild_intervals_from_transitions(&mut self) {
        let Some(_anchor) = self.capture_anchor_unix_ms else {
            return;
        };
        if self.transitions.is_empty() {
            if matches!(
                self.last_raw_state,
                GameFocusState::Foreground | GameFocusState::Background
            ) {
                self.intervals.clear();
                self.intervals.push(FocusInterval {
                    start_time_s: f64::NEG_INFINITY,
                    end_time_s: f64::INFINITY,
                    state: self.last_raw_state,
                });
            }
            return;
        }
        self.intervals.clear();
        for (i, tr) in self.transitions.iter().enumerate() {
            let Some(t_rel) = tr.relative_time_s else {
                continue;
            };
            if i == 0 {
                self.intervals.push(FocusInterval {
                    start_time_s: f64::NEG_INFINITY,
                    end_time_s: t_rel,
                    state: tr.from_state,
                });
            }
            if let Some(last) = self.intervals.last_mut() {
                if !last.end_time_s.is_finite() {
                    last.end_time_s = t_rel;
                }
            }
            if self.intervals.len() < Self::MAX_INTERVALS {
                self.intervals.push(FocusInterval {
                    start_time_s: t_rel,
                    end_time_s: f64::INFINITY,
                    state: tr.to_state,
                });
            }
        }
    }

    /// Returns true once focus tracking is actively anchored to a tracked game session.
    pub fn has_verified_focus_tracking(&self) -> bool {
        self.tracked_identity.is_some()
            || !self.intervals.is_empty()
            || !self.transitions.is_empty()
    }

    /// Observes a Win32 foreground PID reading for `identity`, handling PID reuse, UAC/lock-screen
    /// `Unknown` windows, and transition cooldowns conservatively.
    pub fn observe_foreground_pid(
        &mut self,
        identity: &TrackedGameIdentity,
        identity_verified_alive: bool,
        foreground_pid: Option<u32>,
        now_unix_ms: i64,
        capture_anchor_unix_ms: Option<i64>,
    ) -> GameFocusState {
        if self.tracked_identity.as_ref() != Some(identity) {
            let cd = if self.cooldown_s > 0.0 {
                self.cooldown_s
            } else {
                DEFAULT_FOCUS_TRANSITION_COOLDOWN_S
            };
            self.reset_for_identity(Some(identity.clone()), cd);
        }
        if let Some(anchor) = capture_anchor_unix_ms {
            self.set_capture_anchor_unix_ms(anchor);
        }
        self.last_poll_unix_ms = Some(now_unix_ms);
        self.last_foreground_pid = foreground_pid;

        let raw_state = if !identity_verified_alive {
            GameFocusState::Unknown
        } else {
            match foreground_pid {
                Some(fg) if fg == identity.pid => GameFocusState::Foreground,
                Some(_) => GameFocusState::Background,
                None => GameFocusState::Unknown,
            }
        };

        let cooldown_ms = (Self::sanitize_cooldown(self.cooldown_s) * 1000.0).round() as i64;
        let anchor = self.capture_anchor_unix_ms;
        let rel_s = anchor.map(|a| (now_unix_ms - a) as f64 / 1000.0);

        if self.intervals.is_empty() && raw_state != GameFocusState::Unknown {
            self.last_raw_state = raw_state;
            self.intervals.push(FocusInterval {
                start_time_s: f64::NEG_INFINITY,
                end_time_s: f64::INFINITY,
                state: raw_state,
            });
        } else if raw_state != self.last_raw_state {
            let prev = self.last_raw_state;
            self.last_raw_state = raw_state;
            // Enter transition cooldown on any state change involving real focus windows
            // (including returning from lock-screen / UAC Unknown or switching to Background).
            if raw_state != GameFocusState::Unknown {
                self.last_transition_unix_ms = Some(now_unix_ms);
            }
            if prev != GameFocusState::Unknown || !self.intervals.is_empty() {
                if self.transitions.len() >= Self::MAX_TRANSITIONS {
                    self.transitions.remove(0);
                }
                self.transitions.push(FocusTransitionEvent {
                    timestamp_unix_ms: now_unix_ms,
                    relative_time_s: rel_s,
                    from_state: prev,
                    to_state: raw_state,
                    foreground_pid,
                });
            }
            if let Some(t_rel) = rel_s {
                if let Some(last) = self.intervals.last_mut() {
                    last.end_time_s = t_rel;
                }
                if self.intervals.len() >= Self::MAX_INTERVALS {
                    self.intervals.remove(0);
                }
                self.intervals.push(FocusInterval {
                    start_time_s: t_rel,
                    end_time_s: f64::INFINITY,
                    state: raw_state,
                });
            }
        }

        let effective = if raw_state == GameFocusState::Unknown {
            GameFocusState::Unknown
        } else if let Some(tr_ms) = self.last_transition_unix_ms {
            let after_window = if raw_state == GameFocusState::Foreground {
                cooldown_ms
            } else {
                cooldown_ms.min(650)
            };
            if now_unix_ms >= tr_ms && (now_unix_ms - tr_ms) <= after_window {
                GameFocusState::TransitionCooldown
            } else {
                raw_state
            }
        } else {
            raw_state
        };

        self.current_state = effective;
        effective
    }

    /// Records a relative focus transition (seconds since capture start) deterministically.
    pub fn record_relative_transition(
        &mut self,
        time_s: f64,
        to_state: GameFocusState,
        foreground_pid: Option<u32>,
    ) {
        if self.pre_transition_buffer_s <= 0.0 {
            self.pre_transition_buffer_s = DEFAULT_FOCUS_PRE_TRANSITION_BUFFER_S;
        }
        if self.cooldown_s <= 0.0 {
            self.cooldown_s = DEFAULT_FOCUS_TRANSITION_COOLDOWN_S;
        }
        let prev = self.last_raw_state;
        if prev == GameFocusState::Unknown {
            self.last_raw_state = to_state;
            self.current_state = to_state;
            if let Some(last) = self.intervals.last_mut() {
                last.end_time_s = time_s;
            }
            if self.intervals.len() < Self::MAX_INTERVALS {
                self.intervals.push(FocusInterval {
                    start_time_s: time_s,
                    end_time_s: f64::INFINITY,
                    state: to_state,
                });
            }
            return;
        }
        if to_state != prev {
            self.last_raw_state = to_state;
            self.current_state = to_state;
            let anchor = self.capture_anchor_unix_ms.unwrap_or(0);
            if self.transitions.len() < Self::MAX_TRANSITIONS {
                self.transitions.push(FocusTransitionEvent {
                    timestamp_unix_ms: anchor_plus_seconds_ms(anchor, time_s),
                    relative_time_s: Some(time_s),
                    from_state: prev,
                    to_state,
                    foreground_pid,
                });
            }
            if let Some(last) = self.intervals.last_mut() {
                last.end_time_s = time_s;
            }
            if self.intervals.len() < Self::MAX_INTERVALS {
                self.intervals.push(FocusInterval {
                    start_time_s: time_s,
                    end_time_s: f64::INFINITY,
                    state: to_state,
                });
            }
        }
    }

    /// Classifies a sample at relative time `time_s` (seconds from capture start).
    pub fn classify_sample_time(&self, time_s: f64) -> GameFocusState {
        self.classify_sample_time_with_duration(time_s, 0.0)
    }

    /// Classifies a sample starting at `time_s` and spanning `frame_time_ms` ms so a long
    /// stall occurring right as Alt+Tab / window focus change begins is attributed to
    /// `TransitionCooldown` even when the stall duration exceeds `pre_transition_buffer_s`.
    pub fn classify_sample_time_with_duration(
        &self,
        time_s: f64,
        frame_time_ms: f64,
    ) -> GameFocusState {
        let pre_buf = if self.pre_transition_buffer_s > 0.0 {
            self.pre_transition_buffer_s
        } else {
            DEFAULT_FOCUS_PRE_TRANSITION_BUFFER_S
        };
        let post_cd = Self::sanitize_cooldown(if self.cooldown_s > 0.0 {
            self.cooldown_s
        } else {
            DEFAULT_FOCUS_TRANSITION_COOLDOWN_S
        });
        let span_s = if frame_time_ms.is_finite() && frame_time_ms > 0.0 {
            (frame_time_ms / 1000.0).min(5.0)
        } else {
            0.0
        };
        let end_s = time_s + span_s;

        for tr in &self.transitions {
            let Some(tr_s) = tr.relative_time_s else {
                continue;
            };
            let after_cd = match tr.to_state {
                GameFocusState::Foreground => post_cd,
                GameFocusState::Background => post_cd.min(0.65),
                _ => post_cd,
            };
            let win_start = tr_s - pre_buf;
            let win_end = tr_s + after_cd;
            if end_s >= win_start && time_s <= win_end {
                return GameFocusState::TransitionCooldown;
            }
        }

        for interval in &self.intervals {
            if time_s >= interval.start_time_s && time_s < interval.end_time_s {
                return interval.state;
            }
        }

        self.current_state
    }

    /// Annotates `samples` in place whenever this timeline holds verified focus state or transitions.
    pub fn annotate_samples(&self, samples: &mut [FrameSample]) {
        if self.transitions.is_empty()
            && self.intervals.is_empty()
            && self.current_state == GameFocusState::Unknown
        {
            return;
        }
        for s in samples {
            let st = self.classify_sample_time_with_duration(s.time_s, s.frame_time_ms);
            if st != GameFocusState::Unknown || !self.intervals.is_empty() {
                s.focus_state = st;
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FocusFilterResult {
    pub kept_samples: Vec<FrameSample>,
    pub transition_frames_excluded: usize,
    pub excluded_transition_time_s: f64,
    pub background_frames_excluded: usize,
    pub excluded_background_time_s: f64,
    pub unknown_focus_frames: usize,
    pub excluded_unknown_time_s: f64,
    pub loading_frames_excluded: usize,
    pub excluded_loading_time_s: f64,
    pub uncapped_menu_frames_excluded: usize,
}

/// Filters `samples` to Focused Gameplay by excluding Background and TransitionCooldown frames
/// (plus Unknown frames whenever active focus tracking is present, uncapped menu/duplicate burst
/// frames `< 0.85 ms`, and contextual loading-screen hangs: `>= 2,000 ms` pauses or `>= 500 ms`
/// freezes clustered with other loading stalls, uncapped menu bursts, or swap-chain transitions,
/// while preserving genuine standalone mid-gameplay hitches and offline CSV fallback).
pub fn filter_focused_gameplay_samples(
    samples: &[FrameSample],
    timeline: Option<&FocusTimeline>,
    manual_window: Option<&GameplaySegmentWindow>,
) -> FocusFilterResult {
    let mut out = FocusFilterResult::default();
    let use_manual = manual_window.filter(|w| w.active);
    let has_active_tracking = timeline.is_some_and(|tl| tl.has_verified_focus_tracking());

    // Pre-collect timestamps of loading-screen context markers (other >=500ms freezes or <0.85ms
    // uncapped menu bursts) so genuine multi-pause loading screens and menu->load transitions are
    // filtered cleanly without hiding an isolated mid-gameplay freeze (e.g., 1204.5 ms in a match).
    const LOADING_CLUSTER_WINDOW_S: f64 = 5.0;
    const HARD_LOADING_FREEZE_MS: f64 = 2000.0;
    let mut menu_burst_times: Vec<f64> = Vec::new();
    let mut freeze_times: Vec<(usize, f64)> = Vec::new();
    for (idx, s) in samples.iter().enumerate() {
        if is_uncapped_menu_burst_frame(s.frame_time_ms) {
            menu_burst_times.push(s.time_s);
        } else if is_loading_screen_freeze_frame(s.frame_time_ms) {
            freeze_times.push((idx, s.time_s));
        }
    }
    let is_contextual_loading_freeze = |idx: usize, s: &FrameSample| -> bool {
        if !is_loading_screen_freeze_frame(s.frame_time_ms) {
            return false;
        }
        if s.frame_time_ms >= HARD_LOADING_FREEZE_MS {
            return true;
        }
        let t = s.time_s;
        if menu_burst_times
            .iter()
            .any(|&mt| (mt - t).abs() <= LOADING_CLUSTER_WINDOW_S)
        {
            return true;
        }
        if freeze_times
            .iter()
            .any(|&(fi, ft)| fi != idx && (ft - t).abs() <= LOADING_CLUSTER_WINDOW_S)
        {
            return true;
        }
        false
    };

    for (idx, s) in samples.iter().enumerate() {
        let dt_s = if s.frame_time_ms.is_finite() && s.frame_time_ms > 0.0 {
            s.frame_time_ms / 1000.0
        } else {
            0.0
        };
        if let Some(w) = use_manual {
            if s.time_s < w.start_time_s {
                continue;
            }
            if let Some(end_s) = w.end_time_s {
                if s.time_s > end_s {
                    continue;
                }
            }
            if s.time_s < w.effective_start_s() {
                out.transition_frames_excluded += 1;
                out.excluded_transition_time_s += dt_s;
                continue;
            }
        }

        let resolved_state = match s.focus_state {
            GameFocusState::Unknown => timeline
                .map(|tl| tl.classify_sample_time_with_duration(s.time_s, s.frame_time_ms))
                .unwrap_or(GameFocusState::Unknown),
            explicit => {
                // Re-check timeline transitions and background intervals so late-detected
                // focus-loss frames and the post-Alt+Tab grace window are ALWAYS excluded.
                if let Some(tl) = timeline {
                    let classified =
                        tl.classify_sample_time_with_duration(s.time_s, s.frame_time_ms);
                    if matches!(
                        classified,
                        GameFocusState::TransitionCooldown | GameFocusState::Background
                    ) {
                        classified
                    } else {
                        explicit
                    }
                } else {
                    explicit
                }
            }
        };

        match resolved_state {
            GameFocusState::TransitionCooldown => {
                out.transition_frames_excluded += 1;
                out.excluded_transition_time_s += dt_s;
            }
            GameFocusState::Background => {
                out.background_frames_excluded += 1;
                out.excluded_background_time_s += dt_s;
            }
            GameFocusState::Foreground => {
                if is_uncapped_menu_burst_frame(s.frame_time_ms) {
                    out.uncapped_menu_frames_excluded += 1;
                } else if is_contextual_loading_freeze(idx, s) {
                    out.loading_frames_excluded += 1;
                    out.excluded_loading_time_s += dt_s;
                } else {
                    let mut cloned = s.clone();
                    cloned.focus_state = GameFocusState::Foreground;
                    out.kept_samples.push(cloned);
                }
            }
            GameFocusState::Unknown => {
                out.unknown_focus_frames += 1;
                if has_active_tracking {
                    out.excluded_unknown_time_s += dt_s;
                } else if is_uncapped_menu_burst_frame(s.frame_time_ms) {
                    out.uncapped_menu_frames_excluded += 1;
                } else if is_contextual_loading_freeze(idx, s) {
                    out.loading_frames_excluded += 1;
                    out.excluded_loading_time_s += dt_s;
                } else {
                    out.kept_samples.push(s.clone());
                }
            }
        }
    }
    out
}

/// Filters `samples` to a manual gameplay segment window and returns `(kept, transition_frames, excluded_transition_time_s)`.
pub fn filter_gameplay_segment_samples_with_duration(
    samples: &[FrameSample],
    window: &GameplaySegmentWindow,
) -> (Vec<FrameSample>, usize, f64) {
    let cooldown_end = window.effective_start_s();
    let mut kept = Vec::new();
    let mut transition_excluded = 0usize;
    let mut excluded_s = 0.0_f64;
    for s in samples {
        if s.time_s < window.start_time_s {
            continue;
        }
        if let Some(end_s) = window.end_time_s {
            if s.time_s > end_s {
                continue;
            }
        }
        if s.time_s < cooldown_end
            || matches!(
                s.focus_state,
                GameFocusState::Background | GameFocusState::TransitionCooldown
            )
            || is_uncapped_menu_burst_frame(s.frame_time_ms)
            || is_loading_screen_freeze_frame(s.frame_time_ms)
        {
            transition_excluded += 1;
            if s.frame_time_ms.is_finite() && s.frame_time_ms > 0.0 {
                excluded_s += s.frame_time_ms / 1000.0;
            }
            continue;
        }
        kept.push(s.clone());
    }
    (kept, transition_excluded, excluded_s)
}

/// Marked gameplay window within a capture stream (`start_time_s` .. `end_time_s`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GameplaySegmentWindow {
    pub start_time_s: f64,
    pub end_time_s: Option<f64>,
    pub transition_cooldown_s: f64,
    pub active: bool,
}

impl Default for GameplaySegmentWindow {
    fn default() -> Self {
        Self {
            start_time_s: 0.0,
            end_time_s: None,
            transition_cooldown_s: DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
            active: false,
        }
    }
}

impl GameplaySegmentWindow {
    pub fn effective_start_s(&self) -> f64 {
        self.start_time_s + self.transition_cooldown_s.max(0.0)
    }

    pub fn contains_time(&self, time_s: f64) -> bool {
        time_s >= self.effective_start_s() && self.end_time_s.is_none_or(|end_s| time_s <= end_s)
    }
}

/// Filters `samples` to a gameplay window while counting transition frames excluded during the
/// opening `transition_cooldown_s` grace period.
pub fn filter_gameplay_segment_samples(
    samples: &[FrameSample],
    window: &GameplaySegmentWindow,
) -> (Vec<FrameSample>, usize) {
    let cooldown_end = window.effective_start_s();
    let mut kept = Vec::new();
    let mut transition_excluded = 0usize;
    for s in samples {
        if s.time_s < window.start_time_s {
            continue;
        }
        if let Some(end_s) = window.end_time_s {
            if s.time_s > end_s {
                continue;
            }
        }
        if s.time_s < cooldown_end {
            transition_excluded += 1;
            continue;
        }
        kept.push(s.clone());
    }
    (kept, transition_excluded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FramePacingRegime {
    #[default]
    InsufficientData,
    SmoothHighRefresh,
    StableLowFpsCapOrLobby,
    VariableFramerate,
    StutterImpacted,
}

impl FramePacingRegime {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (FramePacingRegime::InsufficientData, Language::English) => "Insufficient data",
            (FramePacingRegime::InsufficientData, Language::Arabic) => "بيانات غير كافية",
            (FramePacingRegime::SmoothHighRefresh, Language::English) => "Smooth pacing",
            (FramePacingRegime::SmoothHighRefresh, Language::Arabic) => "وتيرة إطارات سلسة",
            (FramePacingRegime::StableLowFpsCapOrLobby, Language::English) => {
                "Steady FPS cap / lobby"
            }
            (FramePacingRegime::StableLowFpsCapOrLobby, Language::Arabic) => {
                "معدل إطارات مستقر / قائمة انتظار"
            }
            (FramePacingRegime::VariableFramerate, Language::English) => "Variable framerate",
            (FramePacingRegime::VariableFramerate, Language::Arabic) => "معدل إطارات متغير",
            (FramePacingRegime::StutterImpacted, Language::English) => "Stutter-impacted",
            (FramePacingRegime::StutterImpacted, Language::Arabic) => "متأثر بالتقطيع والعثرات",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StutterEpisodeKind {
    SingleSevereHitch,
    FrameTimeCluster,
    SustainedFpsDrop,
}

impl StutterEpisodeKind {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterEpisodeKind::SingleSevereHitch, Language::English) => "Single severe hitch",
            (StutterEpisodeKind::SingleSevereHitch, Language::Arabic) => "تعثر مفاجئ شديد",
            (StutterEpisodeKind::FrameTimeCluster, Language::English) => {
                "Frame-time stutter cluster"
            }
            (StutterEpisodeKind::FrameTimeCluster, Language::Arabic) => "عنقود تقطيع في زمن الإطار",
            (StutterEpisodeKind::SustainedFpsDrop, Language::English) => "Sustained FPS drop",
            (StutterEpisodeKind::SustainedFpsDrop, Language::Arabic) => {
                "هبوط مستمر في معدل الإطارات"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum StutterSeverity {
    Moderate,
    High,
    Severe,
}

impl StutterSeverity {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterSeverity::Moderate, Language::English) => "Moderate",
            (StutterSeverity::Moderate, Language::Arabic) => "متوسط",
            (StutterSeverity::High, Language::English) => "High",
            (StutterSeverity::High, Language::Arabic) => "مرتفع",
            (StutterSeverity::Severe, Language::English) => "Severe",
            (StutterSeverity::Severe, Language::Arabic) => "شديد",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StutterClassification {
    ConfirmedFocusedGameplayStutter,
    FocusTransitionHitch,
    BackgroundFpsCap,
    StableLowFpsPacing,
    LoadingOrSceneTransition,
    SustainedFpsDegradation,
    #[default]
    InsufficientEvidence,
}

impl StutterClassification {
    pub const ALL: [StutterClassification; 7] = [
        StutterClassification::ConfirmedFocusedGameplayStutter,
        StutterClassification::FocusTransitionHitch,
        StutterClassification::BackgroundFpsCap,
        StutterClassification::StableLowFpsPacing,
        StutterClassification::LoadingOrSceneTransition,
        StutterClassification::SustainedFpsDegradation,
        StutterClassification::InsufficientEvidence,
    ];

    pub fn is_confirmed_gameplay_stutter(self) -> bool {
        matches!(
            self,
            StutterClassification::ConfirmedFocusedGameplayStutter
                | StutterClassification::SustainedFpsDegradation
        )
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterClassification::ConfirmedFocusedGameplayStutter, Language::English) => {
                "Confirmed frame-time abnormality during focused gameplay"
            }
            (StutterClassification::ConfirmedFocusedGameplayStutter, Language::Arabic) => {
                "اضطراب مؤكد في زمن الإطار أثناء اللعب في المقدمة"
            }
            (StutterClassification::FocusTransitionHitch, Language::English) => {
                "Focus-transition hitch (Alt+Tab / window switch)"
            }
            (StutterClassification::FocusTransitionHitch, Language::Arabic) => {
                "توقف عابر أثناء تبديل النافذة (Alt+Tab)"
            }
            (StutterClassification::BackgroundFpsCap, Language::English) => {
                "Background FPS cap / unfocused throttling"
            }
            (StutterClassification::BackgroundFpsCap, Language::Arabic) => {
                "تقييد إطارات الخلفية (اللعبة غير نشطة)"
            }
            (StutterClassification::StableLowFpsPacing, Language::English) => {
                "Stable low-FPS pacing (menu / lobby / cap)"
            }
            (StutterClassification::StableLowFpsPacing, Language::Arabic) => {
                "وتيرة إطارات منخفضة مستقرة (قائمة / سقف ثابت)"
            }
            (StutterClassification::LoadingOrSceneTransition, Language::English) => {
                "Loading screen / scene transition freeze"
            }
            (StutterClassification::LoadingOrSceneTransition, Language::Arabic) => {
                "تجمّد شاشة تحميل / انتقال مشهد"
            }
            (StutterClassification::SustainedFpsDegradation, Language::English) => {
                "Sustained FPS degradation during focused gameplay"
            }
            (StutterClassification::SustainedFpsDegradation, Language::Arabic) => {
                "هبوط مستمر في معدل الإطارات أثناء اللعب"
            }
            (StutterClassification::InsufficientEvidence, Language::English) => {
                "Insufficient evidence"
            }
            (StutterClassification::InsufficientEvidence, Language::Arabic) => "أدلة غير كافية",
        }
    }

    pub fn explanation(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterClassification::ConfirmedFocusedGameplayStutter, Language::English) => {
                "Frame-time spike or cluster occurred while the game window held foreground focus (outside focus-transition cooldown)."
            }
            (StutterClassification::ConfirmedFocusedGameplayStutter, Language::Arabic) => {
                "حدثت قفزة أو عنقود تقطيع في زمن الإطار أثناء وجود نافذة اللعبة في المقدمة وخارج فترة التهدئة."
            }
            (StutterClassification::FocusTransitionHitch, Language::English) => {
                "Occurred during a window focus change (Alt+Tab) or cooldown window — excluded from Focused Gameplay and not treated as an in-game stutter or hardware fault."
            }
            (StutterClassification::FocusTransitionHitch, Language::Arabic) => {
                "حدث أثناء تبديل تركيز النافذة (Alt+Tab) أو فترة التهدئة — تم استبعاده من اللعب النشط ولا يُعد تقطيعاً داخل اللعب أو عطلاً عتادياً."
            }
            (StutterClassification::BackgroundFpsCap, Language::English) => {
                "Observed while the game window was in the background (likely intentional background FPS cap or OS throttling) — excluded from Focused Gameplay."
            }
            (StutterClassification::BackgroundFpsCap, Language::Arabic) => {
                "رُصد أثناء وجود نافذة اللعبة في الخلفية (غالباً سقف إطارات الخلفية أو تقليص النظام) — مستبعد من اللعب النشط."
            }
            (StutterClassification::StableLowFpsPacing, Language::English) => {
                "Consistent low-FPS frame cadence (e.g. 30/60 FPS menu, lobby, or intentional cap) without erratic hitching."
            }
            (StutterClassification::StableLowFpsPacing, Language::Arabic) => {
                "وتيرة إطارات منخفضة لكنها منتظمة ومستقرة (مثل قائمة أو سقف 30/60 FPS) دون تقطيع متذبذب."
            }
            (StutterClassification::LoadingOrSceneTransition, Language::English) => {
                "Isolated multi-hundred-millisecond freeze (>= 500 ms) typical of a loading screen, level stream, or scene switch — excluded from active gameplay stutter counts."
            }
            (StutterClassification::LoadingOrSceneTransition, Language::Arabic) => {
                "تجمّد معزول طويل (>= 500 مللي ثانية) معتاد أثناء شاشات التحميل أو تبديل المشاهد — مستبعد من عدّاد تقطيع اللعب الفعلي."
            }
            (StutterClassification::SustainedFpsDegradation, Language::English) => {
                "Prolonged FPS drop against the rolling focused gameplay baseline over multiple consecutive frames."
            }
            (StutterClassification::SustainedFpsDegradation, Language::Arabic) => {
                "هبوط ممتد في معدل الإطارات مقارنة بخط الأساس المتحرك أثناء اللعب النشط لعدة إطارات متتالية."
            }
            (StutterClassification::InsufficientEvidence, Language::English) => {
                "Insufficient frame or focus evidence to confirm an in-game stutter."
            }
            (StutterClassification::InsufficientEvidence, Language::Arabic) => {
                "لا توجد أدلة إطارات أو تركيز كافية لتأكيد وجود تقطيع فعلي داخل اللعب."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StutterEpisode {
    pub episode_id: usize,
    pub start_time_s: f64,
    pub end_time_s: f64,
    pub duration_ms: f64,
    pub local_baseline_ms: f64,
    pub local_baseline_fps: f64,
    pub peak_frame_time_ms: f64,
    pub min_fps_during_episode: f64,
    pub slow_frame_count: usize,
    pub verified_dropped_frames: usize,
    pub kind: StutterEpisodeKind,
    pub severity: StutterSeverity,
    pub drop_ratio_pct: f64,
    #[serde(default)]
    pub focus_state: GameFocusState,
    #[serde(default)]
    pub classification: StutterClassification,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FrameStatsSummary {
    pub frame_count: usize,
    pub duration_s: f64,
    pub avg_fps: f64,
    /// Mean frame duration across analyzed frames in milliseconds (`1000.0 / avg_fps`).
    #[serde(default)]
    pub avg_frame_time_ms: f64,
    /// Trailing ~1s measured FPS when enough recent capture samples exist (`>= 5` total frames, `>= 2` trailing frames).
    #[serde(default)]
    pub current_fps: Option<f64>,
    pub min_fps: f64,
    pub max_fps: f64,
    pub median_frame_time_ms: f64,
    pub p95_frame_time_ms: f64,
    #[serde(default)]
    pub p99_frame_time_ms: f64,
    /// Slowest frame time observed (`max_frame_time_ms`).
    #[serde(default)]
    pub worst_frame_time_ms: f64,
    /// 1% Low FPS (`1000 / P99 frame time`), computed only when `frame_count >= 30`.
    pub low_1_pct_fps: Option<f64>,
    /// Mean FPS of the slowest 1% frame tail (`N_slowest / sum(ft_slowest_ms) * 1000`), when `frame_count >= 30`.
    #[serde(default)]
    pub tail_1_pct_avg_fps: Option<f64>,
    /// 0.1% Low FPS (`1000 / P99.9 frame time`), computed only when `frame_count >= 200`.
    pub low_0_1_pct_fps: Option<f64>,
    /// Mean FPS of the slowest 0.1% frame tail (`N_slowest / sum(ft_slowest_ms) * 1000`), when `frame_count >= 200`.
    #[serde(default)]
    pub tail_0_1_pct_avg_fps: Option<f64>,
    /// Effective displayed FPS when `Dropped` column is present (`displayed_frames / duration_s`).
    #[serde(default)]
    pub displayed_avg_fps: Option<f64>,
    #[serde(default)]
    pub effective_spike_threshold_ms: f64,
    pub slow_frames_over_16_7ms: usize,
    pub slow_frames_over_33_3ms: usize,
    #[serde(default)]
    pub slow_frames_over_50ms: usize,
    pub stutter_spike_count: usize,
    /// True when `stutter_spike_count` exceeded the retained `spikes` memory cap (1,200);
    /// `stutter_spike_count` always reflects the true total, while `spikes` holds the worst 1,200.
    #[serde(default)]
    pub stutter_spikes_capped: bool,
    /// Clustered adaptive stutter episodes (true session total; prevents slow lobbies from causing false stutters).
    #[serde(default)]
    pub stutter_episode_count: usize,
    /// True when `stutter_episode_count` exceeded the retained `stutter_episodes` memory cap (400);
    /// `stutter_episode_count` and `confirmed_focused_stutter_count` always hold the true totals.
    #[serde(default)]
    pub stutter_episodes_capped: bool,
    #[serde(default)]
    pub stutter_episodes: Vec<StutterEpisode>,
    #[serde(default)]
    pub confirmed_focused_stutter_count: usize,
    #[serde(default)]
    pub focus_transition_hitch_count: usize,
    #[serde(default)]
    pub background_cap_episode_count: usize,
    #[serde(default)]
    pub loading_transition_episode_count: usize,
    #[serde(default)]
    pub overall_stutter_classification: StutterClassification,
    #[serde(default)]
    pub pacing_regime: FramePacingRegime,
    #[serde(default)]
    pub transition_frames_excluded: usize,
    #[serde(default)]
    pub excluded_transition_time_s: f64,
    #[serde(default)]
    pub background_frames_excluded: usize,
    #[serde(default)]
    pub excluded_background_time_s: f64,
    #[serde(default)]
    pub unknown_focus_frames_excluded: usize,
    #[serde(default)]
    pub excluded_unknown_time_s: f64,
    /// Extreme loading-screen / scene-transition freeze frames (`>= 500 ms`) excluded from Focused Gameplay.
    #[serde(default)]
    pub loading_frames_excluded: usize,
    #[serde(default)]
    pub excluded_loading_time_s: f64,
    /// Sub-millisecond uncapped menu / duplicate-present burst frames (`< 0.85 ms`) excluded from Focused Gameplay.
    #[serde(default)]
    pub uncapped_menu_frames_excluded: usize,
    /// `Some(count)` ONLY when the capture source actually contains a `Dropped` column.
    pub verified_display_drop_count: Option<usize>,
    #[serde(default)]
    pub distinct_swap_chains: usize,
    #[serde(default)]
    pub secondary_swapchain_frames_filtered: usize,
    #[serde(default)]
    pub primary_swap_chain: Option<String>,
    pub histogram: FrameTimeHistogram,
    pub spikes: Vec<FrameSpikeEvent>,
}

impl FrameStatsSummary {
    /// Unified canonical **1% Low FPS** (`>= 30` analyzed frames): weighted harmonic mean FPS of the
    /// slowest 1% of frames (`tail_1_pct_avg_fps`), falling back to `low_1_pct_fps` only if loaded
    /// from legacy containers lacking tail averages. Used identically across Live FPS, Open Session,
    /// Saved Sessions cards, Session Comparison, and exported Reports.
    pub fn canonical_1_pct_low_fps(&self) -> Option<f64> {
        if self.frame_count < 30 {
            return None;
        }
        self.tail_1_pct_avg_fps
            .or(self.low_1_pct_fps)
            .filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Unified canonical **0.1% Low FPS** (`>= 200` analyzed frames): weighted harmonic mean FPS of the
    /// slowest 0.1% of frames (`tail_0_1_pct_avg_fps`), falling back to `low_0_1_pct_fps` only when
    /// tail averages are absent.
    pub fn canonical_0_1_pct_low_fps(&self) -> Option<f64> {
        if self.frame_count < 200 {
            return None;
        }
        self.tail_0_1_pct_avg_fps
            .or(self.low_0_1_pct_fps)
            .filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Instantaneous FPS corresponding to the 99th-percentile frame-time boundary (`1000 / P99 ms`),
    /// distinct from canonical slowest-1% tail average FPS.
    pub fn p99_threshold_fps(&self) -> Option<f64> {
        if self.frame_count < 30 {
            return None;
        }
        self.low_1_pct_fps
            .or_else(|| (self.p99_frame_time_ms > 0.0).then(|| 1000.0 / self.p99_frame_time_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Instantaneous FPS corresponding to the 99.9th-percentile frame-time boundary (`1000 / P99.9 ms`).
    pub fn p99_9_threshold_fps(&self) -> Option<f64> {
        if self.frame_count < 200 {
            return None;
        }
        self.low_0_1_pct_fps.filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Combined background + Alt+Tab transition cooldown duration (seconds) excluded from scope.
    pub fn total_excluded_time_s(&self) -> f64 {
        let s = self.excluded_background_time_s + self.excluded_transition_time_s;
        if s.is_finite() && s > 0.0 {
            s
        } else {
            0.0
        }
    }

    /// Combined background + Alt+Tab transition frame count excluded from scope.
    pub fn total_excluded_frames(&self) -> usize {
        self.background_frames_excluded + self.transition_frames_excluded
    }

    /// Confirmed gameplay stutter count (focused or sustained degradation; excludes Alt+Tab
    /// transition hitches, background FPS caps, and steady low-FPS lobby/menu cadence shifts).
    pub fn confirmed_gameplay_stutter_count(&self) -> usize {
        self.confirmed_focused_stutter_count
    }

    /// Number of recorded episodes categorized as steady lower-FPS pacing shifts rather than
    /// erratic stutters.
    pub fn stable_low_fps_shift_count(&self) -> usize {
        self.stutter_episodes
            .iter()
            .filter(|e| e.classification == StutterClassification::StableLowFpsPacing)
            .count()
    }

    /// Total non-gameplay-stutter episodes (Alt+Tab transition hitches, background caps,
    /// steady low-FPS shifts, or insufficient-evidence entries) included in `stutter_episodes`.
    pub fn non_gameplay_episode_count(&self) -> usize {
        self.stutter_episode_count
            .saturating_sub(self.confirmed_focused_stutter_count)
    }

    /// Unified single-line stutter summary label so Hero cards, Focus breakdown strips,
    /// comparison tables, session summaries, and reports always display consistent counts.
    pub fn format_stutter_count_label(&self, scope: AnalysisScope, lang: Language) -> String {
        let confirmed = self.confirmed_focused_stutter_count;
        let total = self.stutter_episode_count;
        let non_gp = total.saturating_sub(confirmed);
        let ar_confirmed_only = |n: usize| -> String {
            match n {
                0 => "0 نوبات مؤكدة".to_owned(),
                1 => "نوبة واحدة مؤكدة".to_owned(),
                2 => "نوبتان مؤكدتان".to_owned(),
                3..=10 => format!("{n} نوبات مؤكدة"),
                _ => format!("{n} نوبة مؤكدة"),
            }
        };
        let cap_note_en = if self.stutter_episodes_capped {
            format!(" (top {} detailed)", self.stutter_episodes.len())
        } else {
            String::new()
        };
        let cap_note_ar = if self.stutter_episodes_capped {
            format!(" (تفاصيل أشد {})", self.stutter_episodes.len())
        } else {
            String::new()
        };
        match (scope, non_gp, lang) {
            (AnalysisScope::FocusedGameplay, 0, Language::Arabic)
            | (AnalysisScope::GameplayOnly, 0, Language::Arabic) => {
                format!("{}{cap_note_ar}", ar_confirmed_only(confirmed))
            }
            (AnalysisScope::FocusedGameplay, 0, Language::English)
            | (AnalysisScope::GameplayOnly, 0, Language::English) => {
                format!("{confirmed} confirmed{cap_note_en}")
            }
            (AnalysisScope::FocusedGameplay, n, Language::Arabic)
            | (AnalysisScope::GameplayOnly, n, Language::Arabic) => {
                format!("{confirmed} مؤكدة{cap_note_ar} (\u{2066}+{n}\u{2069} تحميل/وتيرة)")
            }
            (AnalysisScope::FocusedGameplay, n, Language::English)
            | (AnalysisScope::GameplayOnly, n, Language::English) => {
                format!("{confirmed} confirmed{cap_note_en} (+{n} loading/cadence)")
            }
            (_, 0, Language::Arabic) => format!("{}{cap_note_ar}", ar_confirmed_only(confirmed)),
            (_, 0, Language::English) => format!("{confirmed} confirmed{cap_note_en}"),
            (_, n, Language::Arabic) => {
                format!(
                    "{confirmed} أثناء اللعب{cap_note_ar} (\u{2066}+{n}\u{2069} خلفية/انتقال، الإجمالي {total})"
                )
            }
            (_, n, Language::English) => {
                format!("{confirmed} gameplay{cap_note_en} (+{n} bg/transition, {total} total)")
            }
        }
    }

    /// Plain-language narrative summarizing stutter behavior and hardware correlation for ordinary
    /// users, strictly bounded by what focus + telemetry evidence actually supports.
    pub fn plain_stutter_narrative(
        &self,
        is_focused_scope: bool,
        correlated_episodes: &[CorrelatedStutterEpisode],
        lang: Language,
    ) -> String {
        let confirmed = self.confirmed_focused_stutter_count;
        let alt_tab = self.focus_transition_hitch_count;
        let bg_cap = self.background_cap_episode_count;
        let gpu_high = correlated_episodes
            .iter()
            .filter(|c| {
                c.episode.classification.is_confirmed_gameplay_stutter()
                    && c.cause_candidate == StutterCauseCandidate::GpuSaturationCandidate
            })
            .count();
        let cpu_high = correlated_episodes
            .iter()
            .filter(|c| {
                c.episode.classification.is_confirmed_gameplay_stutter()
                    && c.cause_candidate == StutterCauseCandidate::CpuProcessingPressureCandidate
            })
            .count();
        let mem_pressure = correlated_episodes
            .iter()
            .filter(|c| {
                c.episode.classification.is_confirmed_gameplay_stutter()
                    && matches!(
                        c.cause_candidate,
                        StutterCauseCandidate::PhysicalRamPressure
                            | StutterCauseCandidate::VramPressure
                    )
            })
            .count();
        let disk_io = correlated_episodes
            .iter()
            .filter(|c| {
                c.episode.classification.is_confirmed_gameplay_stutter()
                    && c.cause_candidate == StutterCauseCandidate::StorageIoActivity
            })
            .count();

        if self.frame_count < 10 {
            return match lang {
                Language::Arabic => "لم يُجمع عدد كافٍ من الإطارات بعد لتقييم سلاسة اللعب (يلزم 10 إطارات على الأقل).".to_owned(),
                Language::English => "Not enough frames have been captured yet to evaluate stutter behavior (at least 10 frames needed).".to_owned(),
            };
        }

        if confirmed == 0 {
            let mut base = match (is_focused_scope, self.pacing_regime, lang) {
                (true, FramePacingRegime::StableLowFpsCapOrLobby, Language::Arabic) => {
                    "لم يُرصد أي تقطيع مفاجئ أثناء وجود نافذة اللعبة في المقدمة. الوتيرة مستقرة عند سقف إطارات منخفض (مثل قائمة أو تحديد سرعة الإطارات).".to_owned()
                }
                (true, FramePacingRegime::StableLowFpsCapOrLobby, Language::English) => {
                    "No frame-time stutters were detected while the game window was focused. Frame pacing remained steady at a lower FPS cap.".to_owned()
                }
                (true, _, Language::Arabic) => format!(
                    "لم تُرصد أي نوبات تقطيع مؤكدة أثناء وجود نافذة اللعبة في المقدمة (متوسط {:.1} FPS، أدنى 1%: {}).",
                    self.avg_fps,
                    self.canonical_1_pct_low_fps()
                        .map(|v| format!("{v:.1} FPS"))
                        .unwrap_or_else(|| "غير متاح".to_owned())
                ),
                (true, _, Language::English) => format!(
                    "No confirmed frame-time stutters were observed while the game window was focused (Avg {:.1} FPS).",
                    self.avg_fps
                ),
                (false, _, Language::Arabic) => {
                    "لم تُرصد نوبات تقطيع مؤكدة داخل اللعب في هذا النطاق.".to_owned()
                }
                (false, _, Language::English) => {
                    "No confirmed in-game stutter episodes were observed in this scope.".to_owned()
                }
            };
            let excl_s = self.excluded_transition_time_s + self.excluded_background_time_s;
            let bg_ep_s: f64 = self
                .stutter_episodes
                .iter()
                .filter(|e| !e.classification.is_confirmed_gameplay_stutter())
                .map(|e| e.duration_ms.max(0.0) / 1000.0)
                .sum();
            if excl_s > 0.05 {
                let extra = if lang == Language::Arabic {
                    format!(
                        " تم استبعاد {:.1} ثانية من وقت الخلفية وتبديل النوافذ (Alt+Tab) تلقائياً حتى لا تشوّه النتيجة.",
                        excl_s
                    )
                } else {
                    format!(
                        " {:.1}s of background or Alt+Tab transition time was excluded so window switching does not skew your gameplay metrics.",
                        excl_s
                    )
                };
                base.push_str(&extra);
            } else if bg_ep_s > 0.05 || alt_tab > 0 || bg_cap > 0 {
                let non_gp_cnt = self.non_gameplay_episode_count();
                let extra = if lang == Language::Arabic {
                    format!(
                        " النوبات المرصودة ({non_gp_cnt} نوبة، {bg_ep_s:.1} ث) وقعت أثناء الخلفية أو تبديل النوافذ (Alt+Tab) ولا تُعد تقطيعاً أثناء اللعب الفعلي."
                    )
                } else {
                    format!(
                        " The {non_gp_cnt} observed episode(s) ({bg_ep_s:.1}s) occurred during unfocused background throttling or Alt+Tab transitions and are not active gameplay stutters."
                    )
                };
                base.push_str(&extra);
            }
            return base;
        }

        let worst_confirmed_ms = self
            .stutter_episodes
            .iter()
            .filter(|e| e.classification.is_confirmed_gameplay_stutter())
            .map(|e| e.peak_frame_time_ms)
            .fold(0.0_f64, f64::max);

        let mut parts = Vec::new();
        if lang == Language::Arabic {
            parts.push(if is_focused_scope {
                format!(
                    "رُصدت {} نوبة اضطراب في زمن الإطار أثناء وجود نافذة اللعبة في المقدمة (أسوأ إطار: {:.1} ms).",
                    confirmed,
                    if worst_confirmed_ms > 0.0 {
                        worst_confirmed_ms
                    } else {
                        self.worst_frame_time_ms
                    }
                )
            } else {
                format!(
                    "رُصدت {} نوبة تقطيع مؤكدة أثناء اللعب ضمن هذا النطاق (أسوأ إطار: {:.1} ms).",
                    confirmed, self.worst_frame_time_ms
                )
            });
            let therm_high = correlated_episodes
                .iter()
                .filter(|c| {
                    c.episode.classification.is_confirmed_gameplay_stutter()
                        && c.evidence.as_ref().is_some_and(|e| {
                            e.primary_category
                                == super::stutter_evidence::DiagnosticCandidateCategory::ThermalOrPowerLimitation
                        })
                })
                .count();
            let bg_high = correlated_episodes
                .iter()
                .filter(|c| {
                    c.episode.classification.is_confirmed_gameplay_stutter()
                        && c.evidence.as_ref().is_some_and(|e| {
                            e.primary_category
                                == super::stutter_evidence::DiagnosticCandidateCategory::BackgroundWorkloadInterference
                        })
                })
                .count();
            let mut corr_notes = Vec::new();
            if therm_high > 0 {
                corr_notes.push(format!(
                    "{therm_high} تزامنت مع مؤشر حراري أو سحب طاقة مرتفع"
                ));
            }
            if gpu_high > 0 {
                corr_notes.push(format!(
                    "{gpu_high} تزامنت مع ضغط مرتفع على البطاقة الرسومية (GPU)"
                ));
            }
            if cpu_high > 0 {
                corr_notes.push(format!(
                    "{cpu_high} تزامنت مع ارتفاع حمل المعالج أو تشبع خيط (CPU)"
                ));
            }
            if mem_pressure > 0 {
                corr_notes.push(format!(
                    "{mem_pressure} تزامنت مع ضغط مؤكد في الذاكرة RAM/Commit أو VRAM"
                ));
            }
            if disk_io > 0 {
                corr_notes.push(format!(
                    "{disk_io} تزامنت مع نشاط قراءة/كتابة مرتفع على القرص"
                ));
            }
            if bg_high > 0 {
                corr_notes.push(format!("{bg_high} تزامنت مع نشاط تطبيق ثقيل في الخلفية"));
            }
            if !corr_notes.is_empty() {
                parts.push(format!("{}.", corr_notes.join("، و")));
            } else {
                parts.push(super::stutter_evidence::UNDETERMINED_ANOMALY_AR.to_owned());
            }
            if self.excluded_transition_time_s + self.excluded_background_time_s > 0.05 {
                parts.push(format!(
                    "استُبعد {:.1} ثانية من فترات الخلفية وتبديل النوافذ (Alt+Tab) حتى لا تُحسب خطأً كتقطيع.",
                    self.excluded_transition_time_s + self.excluded_background_time_s
                ));
            }
            parts.push("ملاحظة أمان تشخيصية: تشير البيانات المتاحة إلى تزامن زمني فقط ولا تثبت وجود عطل في العتاد، كما أن تتبع التركيز يميّز كون النافذة في المقدمة ولا يميّز بمفرده بين اللعب الفعلي والقوائم داخل اللعبة.".to_owned());
        } else {
            parts.push(if is_focused_scope {
                format!(
                    "{} frame-time {} observed while the game window was focused (worst frame: {:.1} ms).",
                    confirmed,
                    if confirmed == 1 { "abnormality was" } else { "abnormalities were" },
                    if worst_confirmed_ms > 0.0 {
                        worst_confirmed_ms
                    } else {
                        self.worst_frame_time_ms
                    }
                )
            } else {
                format!(
                    "{} confirmed gameplay {} observed in this scope (worst frame: {:.1} ms).",
                    confirmed,
                    if confirmed == 1 { "stutter was" } else { "stutters were" },
                    self.worst_frame_time_ms
                )
            });
            let therm_high = correlated_episodes
                .iter()
                .filter(|c| {
                    c.episode.classification.is_confirmed_gameplay_stutter()
                        && c.evidence.as_ref().is_some_and(|e| {
                            e.primary_category
                                == super::stutter_evidence::DiagnosticCandidateCategory::ThermalOrPowerLimitation
                        })
                })
                .count();
            let bg_high = correlated_episodes
                .iter()
                .filter(|c| {
                    c.episode.classification.is_confirmed_gameplay_stutter()
                        && c.evidence.as_ref().is_some_and(|e| {
                            e.primary_category
                                == super::stutter_evidence::DiagnosticCandidateCategory::BackgroundWorkloadInterference
                        })
                })
                .count();
            let mut corr_notes = Vec::new();
            if therm_high > 0 {
                corr_notes.push(format!("{therm_high} coincided with thermal/power signals"));
            }
            if gpu_high > 0 {
                corr_notes.push(format!(
                    "{gpu_high} coincided with high GPU rendering pressure"
                ));
            }
            if cpu_high > 0 {
                corr_notes.push(format!(
                    "{cpu_high} coincided with CPU or single-thread saturation"
                ));
            }
            if mem_pressure > 0 {
                corr_notes.push(format!(
                    "{mem_pressure} coincided with corroborated RAM/commit or VRAM pressure"
                ));
            }
            if disk_io > 0 {
                corr_notes.push(format!(
                    "{disk_io} coincided with storage read/write activity"
                ));
            }
            if bg_high > 0 {
                corr_notes.push(format!(
                    "{bg_high} coincided with concurrent heavy background workload"
                ));
            }
            if !corr_notes.is_empty() {
                parts.push(format!("{}.", corr_notes.join("; ")));
            } else {
                parts.push(super::stutter_evidence::UNDETERMINED_ANOMALY_EN.to_owned());
            }
            if self.excluded_transition_time_s + self.excluded_background_time_s > 0.05 {
                parts.push(format!(
                    "{:.1}s of unfocused background and Alt+Tab transition time was excluded from focused gameplay metrics.",
                    self.excluded_transition_time_s + self.excluded_background_time_s
                ));
            }
            parts.push("Diagnostic note: Available telemetry shows timing correlation only and does not prove a hardware fault. Window focus tracks foreground window state only, not whether you were in a match vs. an in-game menu.".to_owned());
        }
        parts.join(" ")
    }

    /// Documents the statistical definition used for 1% Low, 0.1% Low, Average FPS, and Current FPS.
    pub fn low_fps_methodology_note(lang: Language) -> &'static str {
        match lang {
            Language::English => {
                "Math (Unified Across Views): Avg FPS = N / sum(frame_time_s); Current FPS = trailing ~1s weighted window (>=2 tail frames); 1% Low FPS = slowest 1% tail average FPS (ceil(N/100) / sum(slowest_1%_ft_s), >=30 frames) with P99 boundary shown alongside (1000/P99 ms); 0.1% Low FPS = slowest 0.1% tail average FPS (ceil(N/1000) / sum(slowest_0.1%_ft_s), >=200 frames). Adaptive rolling baseline prevents steady 30 FPS lobbies from triggering false stutters; secondary swap chains are isolated."
            }
            Language::Arabic => {
                "المنهجية الحسابية الموحدة: متوسط FPS = عدد الإطارات / مجموع أزمنة الإطارات؛ FPS الحالي = نافذة آخر ثانية مرجحة بالزمن؛ أدنى 1% FPS = متوسط أبطأ 1% من الإطارات (عدد ذيل 1% / مجموع أزمنتها بالثواني، >= 30 إطاراً) مع عرض حد P99 المرجعي بجانبه (1000/P99 ms)؛ أدنى 0.1% FPS = متوسط أبطأ 0.1% من الإطارات (>= 200 إطار). يعتمد كاشف التقطيع خط أساس متحركاً لتجنب إنذارات القوائم الثابتة مع عزل سلاسل العرض الثانوية."
            }
        }
    }
}

/// Prevents double-counting concurrent overlay/secondary swap chains on the same process ID,
/// while supporting clean failover if the primary swap chain becomes inactive for > 1.0 second.
#[derive(Debug, Clone, Default)]
pub struct SwapChainFilterState {
    pub primary_swap_chain: Option<String>,
    last_primary_time_s: f64,
    last_failover_time_s: Option<f64>,
    distinct_chains: HashSet<String>,
    pending_switch_chain: Option<String>,
    pending_switch_count: usize,
    pub secondary_frames_filtered: usize,
}

impl SwapChainFilterState {
    pub fn distinct_count(&self) -> usize {
        self.distinct_chains.len()
    }

    /// Returns `true` within 2.0 seconds after a primary swap-chain recreation / failover
    /// (e.g. fullscreen/borderless switch or loading-screen swap-chain handoff).
    pub fn in_failover_cooldown(&self, time_s: f64) -> bool {
        self.last_failover_time_s
            .is_some_and(|t0| time_s >= t0 && (time_s - t0) <= 2.0)
    }

    pub fn accept(&mut self, swap_chain: Option<&str>, time_s: f64) -> bool {
        let Some(addr) = swap_chain.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        if self.distinct_chains.len() < 64 && !self.distinct_chains.contains(addr) {
            self.distinct_chains.insert(addr.to_owned());
        }
        match &self.primary_swap_chain {
            None => {
                self.primary_swap_chain = Some(addr.to_owned());
                self.last_primary_time_s = time_s;
                true
            }
            Some(primary) if primary == addr => {
                self.last_primary_time_s = self.last_primary_time_s.max(time_s);
                self.pending_switch_chain = None;
                self.pending_switch_count = 0;
                true
            }
            Some(_) => {
                if (time_s - self.last_primary_time_s) > 1.0 {
                    if self.pending_switch_chain.as_deref() == Some(addr) {
                        self.pending_switch_count += 1;
                    } else {
                        self.pending_switch_chain = Some(addr.to_owned());
                        self.pending_switch_count = 1;
                    }
                    if self.pending_switch_count >= 3 {
                        self.primary_swap_chain = Some(addr.to_owned());
                        self.last_primary_time_s = time_s;
                        self.last_failover_time_s = Some(time_s);
                        self.pending_switch_chain = None;
                        self.pending_switch_count = 0;
                        true
                    } else {
                        self.secondary_frames_filtered += 1;
                        false
                    }
                } else {
                    self.secondary_frames_filtered += 1;
                    false
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameCaptureUnavailableReason {
    CaptureNotEnabled,
    BlockedBySafeMode,
    FileNotFound(String),
    ParseError(String),
    NoMatchingFrames { target_process: String },
}

impl FrameCaptureUnavailableReason {
    pub fn localized_message(&self, lang: Language) -> String {
        match (self, lang) {
            (FrameCaptureUnavailableReason::CaptureNotEnabled, Language::English) => {
                "FPS data unavailable — capture not enabled".to_owned()
            }
            (FrameCaptureUnavailableReason::CaptureNotEnabled, Language::Arabic) => {
                "بيانات الإطارات (FPS) غير متاحة — الالتقاط غير مفعل".to_owned()
            }
            (FrameCaptureUnavailableReason::BlockedBySafeMode, Language::English) => {
                "FPS data unavailable — external PresentMon import disabled in Safe Mode".to_owned()
            }
            (FrameCaptureUnavailableReason::BlockedBySafeMode, Language::Arabic) => {
                "بيانات الإطارات (FPS) غير متاحة — استيراد PresentMon الخارجي معطل في الوضع الآمن"
                    .to_owned()
            }
            (FrameCaptureUnavailableReason::FileNotFound(p), Language::English) => {
                format!("FPS data unavailable — PresentMon CSV file not found: {p}")
            }
            (FrameCaptureUnavailableReason::FileNotFound(p), Language::Arabic) => {
                format!(
                    "بيانات الإطارات (FPS) غير متاحة — لم يتم العثور على ملف PresentMon CSV: {p}"
                )
            }
            (FrameCaptureUnavailableReason::ParseError(err), Language::English) => {
                format!("FPS data unavailable — invalid frame capture CSV: {err}")
            }
            (FrameCaptureUnavailableReason::ParseError(err), Language::Arabic) => {
                format!("بيانات الإطارات (FPS) غير متاحة — تعذر قراءة ملف الإطارات CSV: {err}")
            }
            (
                FrameCaptureUnavailableReason::NoMatchingFrames { target_process },
                Language::English,
            ) => {
                format!("FPS data unavailable — capture contains no frames for {target_process}")
            }
            (
                FrameCaptureUnavailableReason::NoMatchingFrames { target_process },
                Language::Arabic,
            ) => {
                format!("بيانات الإطارات (FPS) غير متاحة — لا توجد إطارات مطابقة للعملية {target_process} في الملف")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FrameCaptureStatus {
    Available {
        source_name: String,
        samples: Vec<FrameSample>,
        summary: Box<FrameStatsSummary>,
        has_dropped_column: bool,
    },
    Unavailable(FrameCaptureUnavailableReason),
}

pub trait FrameCaptureProvider {
    fn source_label(&self) -> &str;
    fn acquire_frames(
        &self,
        capture_enabled: bool,
        safe_mode: bool,
        filter_process: Option<&TrackedGameIdentity>,
    ) -> FrameCaptureStatus;
}

pub const MAX_PRESENTMON_CSV_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_PRESENTMON_CSV_ROWS: usize = 250_000;

#[derive(Debug, Clone, Default)]
struct PresentMonCsvColumns {
    idx_app: Option<usize>,
    idx_pid: Option<usize>,
    idx_swap: Option<usize>,
    idx_time_s: Option<usize>,
    idx_time_ms: Option<usize>,
    idx_ft_ms: Option<usize>,
    idx_disp_ms: Option<usize>,
    idx_displayed_time: Option<usize>,
    idx_gpu_ms: Option<usize>,
    idx_dropped: Option<usize>,
    idx_displayed: Option<usize>,
    idx_mode: Option<usize>,
}

impl PresentMonCsvColumns {
    fn from_header_line(header_line: &str) -> Self {
        let headers: Vec<String> = split_csv_row(header_line)
            .into_iter()
            .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
            .collect();
        let col = |names: &[&str]| -> Option<usize> {
            names
                .iter()
                .find_map(|cand| headers.iter().position(|h| h == cand))
        };
        Self {
            idx_app: col(&["application", "processname", "process"]),
            idx_pid: col(&["processid", "pid"]),
            idx_swap: col(&["swapchainaddress", "swapchain"]),
            idx_time_s: col(&[
                "timeinseconds",
                "cpustarttimeinseconds",
                "cpustarttime",
                "time",
            ]),
            idx_time_ms: col(&["cpustarttimeinms", "timeinms"]),
            idx_ft_ms: col(&["msbetweenpresents", "frametime", "msbetweenappstart"]),
            idx_disp_ms: col(&[
                "displaylatency",
                "msbetweendisplaychange",
                "msuntildisplayed",
            ]),
            idx_displayed_time: col(&["displayedtime"]),
            idx_gpu_ms: col(&["gpubusy", "msgpuactive", "msgputime", "gputime"]),
            idx_dropped: col(&["dropped"]),
            idx_displayed: col(&["displayed"]),
            idx_mode: col(&["presentmode"]),
        }
    }

    fn has_drop_indicator(&self) -> bool {
        self.idx_dropped.is_some()
            || self.idx_displayed.is_some()
            || self.idx_displayed_time.is_some()
    }

    fn parse_dropped<'a, F>(&self, get: &F) -> Option<bool>
    where
        F: Fn(Option<usize>) -> Option<&'a str>,
    {
        get(self.idx_dropped)
            .and_then(|d| {
                if d == "1" || d.eq_ignore_ascii_case("true") {
                    Some(true)
                } else if d == "0" || d.eq_ignore_ascii_case("false") {
                    Some(false)
                } else {
                    None
                }
            })
            .or_else(|| {
                get(self.idx_displayed).and_then(|d| {
                    if d == "0" || d.eq_ignore_ascii_case("false") {
                        Some(true)
                    } else if d == "1" || d.eq_ignore_ascii_case("true") {
                        Some(false)
                    } else {
                        None
                    }
                })
            })
            .or_else(|| {
                get(self.idx_displayed_time).and_then(|raw| {
                    if raw.eq_ignore_ascii_case("na") || raw.eq_ignore_ascii_case("n/a") {
                        Some(true)
                    } else if let Ok(v) = raw.parse::<f64>() {
                        if v.is_finite() {
                            Some(v <= 0.0)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            })
    }
}

/// Optional read-only PresentMon CSV reader (never installs tools, hooks, or ETW collectors).
pub struct PresentMonFrameCapture {
    pub csv_path: std::path::PathBuf,
}

impl PresentMonFrameCapture {
    pub fn default_import_path() -> std::path::PathBuf {
        crate::settings::app_data_directory()
            .join("imports")
            .join("presentmon.csv")
    }

    pub fn from_path(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            csv_path: path.into(),
        }
    }

    pub fn parse_csv_str(
        csv_text: &str,
        source_name: &str,
        filter_process: Option<&TrackedGameIdentity>,
    ) -> FrameCaptureStatus {
        Self::parse_csv_str_with_thresholds(
            csv_text,
            source_name,
            filter_process,
            FrameSpikeThresholds::default(),
        )
    }

    pub fn parse_csv_str_with_thresholds(
        csv_text: &str,
        source_name: &str,
        filter_process: Option<&TrackedGameIdentity>,
        thresholds: FrameSpikeThresholds,
    ) -> FrameCaptureStatus {
        let mut lines = csv_text
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.trim().is_empty());

        let Some(header_line) = lines.next() else {
            return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                "empty CSV file".into(),
            ));
        };

        let cols = PresentMonCsvColumns::from_header_line(header_line);
        if cols.idx_ft_ms.is_none() {
            return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                "missing MsBetweenPresents / FrameTime column".into(),
            ));
        }

        let mut raw_samples: Vec<FrameSample> = Vec::new();
        let mut elapsed_accum_s = 0.0_f64;
        let mut parsed_any_row = false;
        let mut first_time_offset_s: Option<f64> = None;
        let mut prev_rel_time_s: Option<f64> = None;
        let mut row_count = 0usize;
        let mut swap_filter = SwapChainFilterState::default();

        for line in lines {
            row_count += 1;
            if row_count > MAX_PRESENTMON_CSV_ROWS {
                return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                    format!("CSV exceeds maximum {MAX_PRESENTMON_CSV_ROWS} rows safety limit"),
                ));
            }
            let fields = split_csv_row(line);
            if fields.is_empty() {
                continue;
            }
            let get = |idx: Option<usize>| -> Option<&str> {
                idx.and_then(|i| fields.get(i))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
            };

            let Some(ft_str) = get(cols.idx_ft_ms) else {
                continue;
            };
            let Ok(ft_ms) = ft_str.parse::<f64>() else {
                continue;
            };
            if !is_valid_frame_time_ms(ft_ms) {
                continue;
            }

            parsed_any_row = true;
            let application = get(cols.idx_app).unwrap_or("Unknown").to_owned();
            let process_id = get(cols.idx_pid).and_then(|v| v.parse::<u32>().ok());

            if let Some(target) = filter_process {
                if !matches_target_process(target, &application, process_id) {
                    continue;
                }
            }

            let validate_ts_rel = |t_s: f64,
                                   first_off: &mut Option<f64>,
                                   col_name: &str|
             -> Result<f64, FrameCaptureUnavailableReason> {
                if !t_s.is_finite() || t_s < 0.0 {
                    return Err(FrameCaptureUnavailableReason::ParseError(format!(
                        "negative or non-finite timestamp in {col_name} column"
                    )));
                }
                let base = *first_off.get_or_insert(t_s);
                Ok(t_s - base)
            };

            let (raw_time_s, ts_col_name) = if let Some(raw_ts_str) = get(cols.idx_time_s) {
                let Ok(t) = raw_ts_str.parse::<f64>() else {
                    return FrameCaptureStatus::Unavailable(
                        FrameCaptureUnavailableReason::ParseError(
                            "invalid timestamp value in TimeInSeconds/CPUStartTime column".into(),
                        ),
                    );
                };
                match validate_ts_rel(t, &mut first_time_offset_s, "TimeInSeconds/CPUStartTime") {
                    Ok(v) => (v, Some("TimeInSeconds/CPUStartTime")),
                    Err(e) => return FrameCaptureStatus::Unavailable(e),
                }
            } else if let Some(raw_ms_str) = get(cols.idx_time_ms) {
                let Ok(tms) = raw_ms_str.parse::<f64>() else {
                    return FrameCaptureStatus::Unavailable(
                        FrameCaptureUnavailableReason::ParseError(
                            "invalid timestamp value in CPUStartTimeInMs/TimeInMs column".into(),
                        ),
                    );
                };
                match validate_ts_rel(
                    tms / 1000.0,
                    &mut first_time_offset_s,
                    "CPUStartTimeInMs/TimeInMs",
                ) {
                    Ok(v) => (v, Some("CPUStartTimeInMs/TimeInMs")),
                    Err(e) => return FrameCaptureStatus::Unavailable(e),
                }
            } else {
                (elapsed_accum_s, None)
            };

            let swap_chain = get(cols.idx_swap).map(str::to_owned);
            if !swap_filter.accept(swap_chain.as_deref(), raw_time_s) {
                continue;
            }

            if let Some(col_name) = ts_col_name {
                if let Some(prev) = prev_rel_time_s {
                    if raw_time_s + 0.01 < prev {
                        return FrameCaptureStatus::Unavailable(
                            FrameCaptureUnavailableReason::ParseError(format!(
                                "non-monotonic timestamp jump in {col_name} column"
                            )),
                        );
                    }
                }
                prev_rel_time_s = Some(raw_time_s);
            }
            let raw_time_s = raw_time_s.max(0.0);
            elapsed_accum_s += ft_ms / 1000.0;

            let dropped = cols.parse_dropped(&get);
            let displayed_time_ms = get(cols.idx_disp_ms)
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0);

            raw_samples.push(FrameSample {
                time_s: raw_time_s,
                frame_time_ms: ft_ms,
                fps: 1000.0 / ft_ms,
                display_latency_ms: displayed_time_ms,
                gpu_active_ms: get(cols.idx_gpu_ms)
                    .and_then(|v| v.parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v >= 0.0),
                dropped,
                application,
                process_id,
                present_mode: get(cols.idx_mode).map(|s| s.to_owned()),
                swap_chain_address: swap_chain,
                displayed_time_ms,
                focus_state: GameFocusState::Unknown,
            });
        }

        if raw_samples.is_empty() {
            if let Some(target) = filter_process {
                if parsed_any_row {
                    return FrameCaptureStatus::Unavailable(
                        FrameCaptureUnavailableReason::NoMatchingFrames {
                            target_process: target.name.clone(),
                        },
                    );
                }
            }
            return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                "no valid frame timing rows found".into(),
            ));
        }

        let has_dropped_column =
            cols.has_drop_indicator() && raw_samples.iter().any(|s| s.dropped.is_some());
        let mut summary =
            summarize_frames_with_thresholds(&raw_samples, has_dropped_column, thresholds);
        summary.distinct_swap_chains = swap_filter
            .distinct_count()
            .max(summary.distinct_swap_chains);
        summary.secondary_swapchain_frames_filtered = swap_filter.secondary_frames_filtered;
        if summary.primary_swap_chain.is_none() {
            summary.primary_swap_chain = swap_filter.primary_swap_chain;
        }

        FrameCaptureStatus::Available {
            source_name: source_name.to_owned(),
            samples: raw_samples,
            summary: Box::new(summary),
            has_dropped_column,
        }
    }

    pub fn acquire_frames_with_thresholds(
        &self,
        capture_enabled: bool,
        safe_mode: bool,
        filter_process: Option<&TrackedGameIdentity>,
        thresholds: FrameSpikeThresholds,
    ) -> FrameCaptureStatus {
        if safe_mode {
            return FrameCaptureStatus::Unavailable(
                FrameCaptureUnavailableReason::BlockedBySafeMode,
            );
        }
        if !capture_enabled {
            return FrameCaptureStatus::Unavailable(
                FrameCaptureUnavailableReason::CaptureNotEnabled,
            );
        }
        let meta = match std::fs::metadata(&self.csv_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return FrameCaptureStatus::Unavailable(
                    FrameCaptureUnavailableReason::FileNotFound(
                        self.csv_path.to_string_lossy().into_owned(),
                    ),
                );
            }
            Err(e) => {
                return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                    e.to_string(),
                ));
            }
        };
        if meta.len() > MAX_PRESENTMON_CSV_BYTES {
            return FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                format!(
                    "CSV size ({:.1} MiB) exceeds 32 MiB limit",
                    meta.len() as f64 / (1024.0 * 1024.0)
                ),
            ));
        }
        match std::fs::read_to_string(&self.csv_path) {
            Ok(text) => Self::parse_csv_str_with_thresholds(
                &text,
                &self.csv_path.to_string_lossy(),
                filter_process,
                thresholds,
            ),
            Err(e) => FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(
                e.to_string(),
            )),
        }
    }
}

impl FrameCaptureProvider for PresentMonFrameCapture {
    fn source_label(&self) -> &str {
        "PresentMon CSV (Read-Only Import)"
    }

    fn acquire_frames(
        &self,
        capture_enabled: bool,
        safe_mode: bool,
        filter_process: Option<&TrackedGameIdentity>,
    ) -> FrameCaptureStatus {
        self.acquire_frames_with_thresholds(
            capture_enabled,
            safe_mode,
            filter_process,
            FrameSpikeThresholds::default(),
        )
    }
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in line.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn matches_target_process(target: &TrackedGameIdentity, app: &str, pid: Option<u32>) -> bool {
    if let Some(row_pid) = pid {
        if target.pid != 0 && row_pid == target.pid {
            return true;
        }
    }
    let norm = |s: &str| -> String {
        let base = s.trim().rsplit(['\\', '/']).next().unwrap_or(s.trim());
        base.strip_suffix(".exe")
            .or_else(|| base.strip_suffix(".EXE"))
            .unwrap_or(base)
            .to_ascii_lowercase()
    };
    !norm(&target.name).is_empty() && norm(&target.name) == norm(app)
}

fn percentile_rank(len: usize, p: f64) -> usize {
    if len <= 1 {
        return 0;
    }
    (((len - 1) as f64) * p.clamp(0.0, 1.0)).round() as usize
}

fn tail_sample_count(len: usize, denominator: usize, min_frames: usize) -> Option<usize> {
    if len < min_frames || denominator == 0 {
        return None;
    }
    Some(len.div_ceil(denominator).max(1).min(len))
}

fn percentile_sorted(sorted_asc: &[f64], p: f64) -> f64 {
    if sorted_asc.is_empty() {
        return 0.0;
    }
    let idx = percentile_rank(sorted_asc.len(), p);
    sorted_asc[idx.min(sorted_asc.len() - 1)]
}

pub fn summarize_frames(samples: &[FrameSample], has_dropped_column: bool) -> FrameStatsSummary {
    summarize_frames_with_thresholds(samples, has_dropped_column, FrameSpikeThresholds::default())
}

pub fn summarize_frames_with_thresholds(
    samples: &[FrameSample],
    has_dropped_column: bool,
    thresholds: FrameSpikeThresholds,
) -> FrameStatsSummary {
    let valid_samples: Vec<&FrameSample> = samples
        .iter()
        .filter(|s| is_valid_frame_time_ms(s.frame_time_ms))
        .collect();
    let n = valid_samples.len();
    if n == 0 {
        let safe_min_spike = if thresholds.min_spike_ms.is_finite() {
            thresholds.min_spike_ms.clamp(8.0, 500.0)
        } else {
            33.34
        };
        return FrameStatsSummary {
            effective_spike_threshold_ms: safe_min_spike,
            verified_display_drop_count: if has_dropped_column { Some(0) } else { None },
            pacing_regime: FramePacingRegime::InsufficientData,
            ..Default::default()
        };
    }

    let total_ft_ms: f64 = valid_samples.iter().map(|s| s.frame_time_ms).sum();
    let duration_s = total_ft_ms / 1000.0;
    let avg_frame_time_ms = total_ft_ms / (n as f64);
    let avg_fps = if total_ft_ms > 0.0 {
        (n as f64) / duration_s
    } else {
        0.0
    };

    // Compute Current Measured FPS from the trailing ~1s slice when >= 5 total frames exist
    // so short/tiny synthetic captures never pretend a steady instantaneous rate.
    let current_fps = if n >= 5 {
        let mut tail_ms = 0.0_f64;
        let mut tail_count = 0usize;
        for s in valid_samples.iter().rev() {
            tail_ms += s.frame_time_ms;
            tail_count += 1;
            if tail_ms >= 1000.0 && tail_count >= 2 {
                break;
            }
            if tail_count >= 2000 {
                break;
            }
        }
        if tail_ms > 0.0 && tail_count >= 2 {
            Some((tail_count as f64) * 1000.0 / tail_ms)
        } else {
            None
        }
    } else {
        None
    };

    let mut sorted_ft: Vec<f64> = valid_samples.iter().map(|s| s.frame_time_ms).collect();
    sorted_ft.sort_by(|a, b| a.total_cmp(b));

    let min_ft = sorted_ft
        .iter()
        .copied()
        .find(|&ft| !is_uncapped_menu_burst_frame(ft))
        .unwrap_or(sorted_ft[0]);
    let max_ft = sorted_ft[sorted_ft.len() - 1];
    let median_ft = percentile_sorted(&sorted_ft, 0.50);
    let p95_ft = percentile_sorted(&sorted_ft, 0.95);
    let p99_ft = percentile_sorted(&sorted_ft, 0.99);
    let p999_ft = percentile_sorted(&sorted_ft, 0.999);

    let low_1_pct_fps = if n >= 30 && p99_ft > 0.0 {
        Some(1000.0 / p99_ft)
    } else {
        None
    };
    let tail_1_pct_avg_fps = tail_mean_fps_sorted(&sorted_ft, 100, 30);
    let low_0_1_pct_fps = if n >= 200 && p999_ft > 0.0 {
        Some(1000.0 / p999_ft)
    } else {
        None
    };
    let tail_0_1_pct_avg_fps = tail_mean_fps_sorted(&sorted_ft, 1000, 200);

    let spike_threshold_ms = sanitized_fixed_spike_threshold(median_ft, thresholds);

    let mut histogram = FrameTimeHistogram::default();
    let mut slow_16 = 0usize;
    let mut slow_33 = 0usize;
    let mut slow_50 = 0usize;
    let mut spikes = Vec::new();
    let mut dropped_count = 0usize;
    let mut distinct_chains: HashSet<&str> = HashSet::new();
    let mut primary_chain: Option<String> = None;
    let mut uncapped_menu_count = 0usize;
    let mut loading_freeze_count = 0usize;
    let mut loading_freeze_time_s = 0.0_f64;
    let mut spike_tracker = AdaptiveStutterTracker::default();

    for &s in &valid_samples {
        let ft = s.frame_time_ms;
        if is_uncapped_menu_burst_frame(ft) {
            uncapped_menu_count += 1;
        } else if is_loading_screen_freeze_frame(ft) {
            loading_freeze_count += 1;
            loading_freeze_time_s += ft / 1000.0;
        }
        if ft < 8.0 {
            histogram.under_8_ms += 1;
        } else if ft <= 16.7 {
            histogram.ms_8_to_16_7 += 1;
        } else if ft <= 33.34 {
            histogram.ms_16_7_to_33_3 += 1;
        } else if ft <= 50.0 {
            histogram.ms_33_3_to_50 += 1;
        } else {
            histogram.over_50_ms += 1;
        }

        if ft > 16.7 {
            slow_16 += 1;
        }
        if ft > 33.34 {
            slow_33 += 1;
        }
        if ft > 50.0 {
            slow_50 += 1;
        }
        if s.dropped == Some(true) {
            dropped_count += 1;
        }
        if let Some(sc) = s.swap_chain_address.as_deref() {
            if primary_chain.is_none() {
                primary_chain = Some(sc.to_owned());
            }
            if distinct_chains.len() < 64 {
                distinct_chains.insert(sc);
            }
        }
        let rolling_baseline = spike_tracker.local_baseline_ms().unwrap_or(median_ft);
        let adaptive_spike_thresh = sanitized_fixed_spike_threshold(rolling_baseline, thresholds);
        spike_tracker.feed(s, thresholds);
        if !is_uncapped_menu_burst_frame(ft)
            && !is_loading_screen_freeze_frame(ft)
            && ft >= adaptive_spike_thresh
        {
            spikes.push(FrameSpikeEvent {
                time_s: s.time_s,
                frame_time_ms: ft,
                baseline_ms: rolling_baseline,
                verified_dropped: s.dropped,
                focus_state: s.focus_state,
            });
        }
    }

    spike_tracker.finish();
    let stutter_episode_count = spike_tracker.total_episode_count;
    let confirmed_focused_stutter_count = spike_tracker.total_confirmed_focused_count;
    let focus_transition_hitch_count = spike_tracker.total_focus_transition_count;
    let background_cap_episode_count = spike_tracker.total_background_cap_count;
    let loading_transition_episode_count = spike_tracker.total_loading_transition_count;
    let stutter_episodes = spike_tracker.completed_episodes;
    let stutter_episodes_capped = stutter_episode_count > stutter_episodes.len();
    let pacing_regime = classify_frame_pacing_regime(n, median_ft, p95_ft, &stutter_episodes);
    let overall_stutter_classification =
        classify_overall_stutter(n, pacing_regime, &stutter_episodes);

    let displayed_avg_fps = if has_dropped_column && duration_s > 0.0 {
        Some((n.saturating_sub(dropped_count) as f64) / duration_s)
    } else {
        None
    };

    let total_spike_count = spikes.len();
    let stutter_spikes_capped = total_spike_count > StreamingFrameAggregator::MAX_SPIKES;
    if stutter_spikes_capped {
        spikes.sort_by(|a, b| b.frame_time_ms.total_cmp(&a.frame_time_ms));
        spikes.truncate(StreamingFrameAggregator::MAX_SPIKES);
        spikes.sort_by(|a, b| a.time_s.total_cmp(&b.time_s));
    }

    FrameStatsSummary {
        frame_count: n,
        duration_s,
        avg_fps,
        avg_frame_time_ms,
        current_fps,
        min_fps: if max_ft > 0.0 { 1000.0 / max_ft } else { 0.0 },
        max_fps: if min_ft > 0.0 { 1000.0 / min_ft } else { 0.0 },
        median_frame_time_ms: median_ft,
        p95_frame_time_ms: p95_ft,
        p99_frame_time_ms: p99_ft,
        worst_frame_time_ms: max_ft,
        low_1_pct_fps,
        tail_1_pct_avg_fps,
        low_0_1_pct_fps,
        tail_0_1_pct_avg_fps,
        displayed_avg_fps,
        effective_spike_threshold_ms: spike_threshold_ms,
        slow_frames_over_16_7ms: slow_16,
        slow_frames_over_33_3ms: slow_33,
        slow_frames_over_50ms: slow_50,
        stutter_spike_count: total_spike_count,
        stutter_spikes_capped,
        stutter_episode_count,
        stutter_episodes_capped,
        stutter_episodes,
        confirmed_focused_stutter_count,
        focus_transition_hitch_count,
        background_cap_episode_count,
        loading_transition_episode_count,
        overall_stutter_classification,
        pacing_regime,
        transition_frames_excluded: 0,
        excluded_transition_time_s: 0.0,
        background_frames_excluded: 0,
        excluded_background_time_s: 0.0,
        unknown_focus_frames_excluded: 0,
        excluded_unknown_time_s: 0.0,
        loading_frames_excluded: loading_freeze_count,
        excluded_loading_time_s: loading_freeze_time_s,
        uncapped_menu_frames_excluded: uncapped_menu_count,
        verified_display_drop_count: if has_dropped_column {
            Some(dropped_count)
        } else {
            None
        },
        distinct_swap_chains: distinct_chains.len(),
        secondary_swapchain_frames_filtered: 0,
        primary_swap_chain: primary_chain,
        histogram,
        spikes,
    }
}

fn tail_mean_fps_sorted(sorted_ft: &[f64], denominator: usize, min_frames: usize) -> Option<f64> {
    let n = sorted_ft.len();
    let k = tail_sample_count(n, denominator, min_frames)?;
    let tail_sum_ms: f64 = sorted_ft[n - k..].iter().sum();
    if tail_sum_ms > 0.0 {
        Some((k as f64) * 1000.0 / tail_sum_ms)
    } else {
        None
    }
}

/// Computes the sanitized effective frametime spike cutoff (ms) from `median_ft` and user
/// spike thresholds (shared by offline summaries, streaming aggregators, and Smart Auto anomaly checks).
pub fn sanitize_spike_threshold_ms(median_ft: f64, thresholds: FrameSpikeThresholds) -> f64 {
    let base_median = if median_ft.is_finite() && median_ft > 0.0 {
        median_ft
    } else {
        16.67
    };
    let min_spike = if thresholds.min_spike_ms.is_finite() {
        thresholds.min_spike_ms.clamp(8.0, 500.0)
    } else {
        33.34
    };
    let mult = if thresholds.baseline_multiplier.is_finite() {
        thresholds.baseline_multiplier.clamp(1.2, 10.0)
    } else {
        2.0
    };
    let delta = if thresholds.min_delta_ms.is_finite() {
        thresholds.min_delta_ms.clamp(2.0, 250.0)
    } else {
        12.0
    };
    (base_median * mult).max(min_spike).max(base_median + delta)
}

fn sanitized_fixed_spike_threshold(median_ft: f64, thresholds: FrameSpikeThresholds) -> f64 {
    sanitize_spike_threshold_ms(median_ft, thresholds)
}

pub fn classify_overall_stutter(
    frame_count: usize,
    pacing_regime: FramePacingRegime,
    episodes: &[StutterEpisode],
) -> StutterClassification {
    if frame_count < 10 {
        return StutterClassification::InsufficientEvidence;
    }
    let confirmed_count = episodes
        .iter()
        .filter(|e| e.classification.is_confirmed_gameplay_stutter())
        .count();
    if confirmed_count > 0 {
        let sustained_count = episodes
            .iter()
            .filter(|e| e.classification == StutterClassification::SustainedFpsDegradation)
            .count();
        if sustained_count == confirmed_count {
            return StutterClassification::SustainedFpsDegradation;
        }
        return StutterClassification::ConfirmedFocusedGameplayStutter;
    }
    if episodes
        .iter()
        .any(|e| e.classification == StutterClassification::FocusTransitionHitch)
    {
        return StutterClassification::FocusTransitionHitch;
    }
    if episodes
        .iter()
        .any(|e| e.classification == StutterClassification::BackgroundFpsCap)
    {
        return StutterClassification::BackgroundFpsCap;
    }
    if pacing_regime == FramePacingRegime::StableLowFpsCapOrLobby
        || episodes
            .iter()
            .any(|e| e.classification == StutterClassification::StableLowFpsPacing)
    {
        return StutterClassification::StableLowFpsPacing;
    }
    StutterClassification::InsufficientEvidence
}

pub fn classify_frame_pacing_regime(
    frame_count: usize,
    median_ft_ms: f64,
    p95_ft_ms: f64,
    episodes: &[StutterEpisode],
) -> FramePacingRegime {
    if frame_count < 10 || median_ft_ms <= 0.0 {
        return FramePacingRegime::InsufficientData;
    }
    if episodes
        .iter()
        .any(|e| e.classification.is_confirmed_gameplay_stutter())
    {
        return FramePacingRegime::StutterImpacted;
    }
    let ratio = p95_ft_ms / median_ft_ms.max(0.1);
    if median_ft_ms >= 25.0 && ratio <= 1.35 {
        FramePacingRegime::StableLowFpsCapOrLobby
    } else if ratio <= 1.40 {
        FramePacingRegime::SmoothHighRefresh
    } else {
        FramePacingRegime::VariableFramerate
    }
}

#[derive(Debug, Clone)]
struct OpenEpisodeCluster {
    start_time_s: f64,
    last_time_s: f64,
    duration_ms: f64,
    local_baseline_ms: f64,
    peak_frame_time_ms: f64,
    slow_frame_count: usize,
    verified_dropped_frames: usize,
    focus_state: GameFocusState,
    classification_override: Option<StutterClassification>,
}

/// Rolling-baseline adaptive stutter detector that avoids false positives in steady 30 FPS
/// lobbies and background/Alt+Tab transitions while detecting severe single hitches,
/// clustered slow frames, and 200->60 FPS drops during focused gameplay.
#[derive(Debug, Clone, Default)]
struct AdaptiveStutterTracker {
    baseline_window: VecDeque<f64>,
    shifted_cadence_window: VecDeque<f64>,
    open_cluster: Option<OpenEpisodeCluster>,
    completed_episodes: Vec<StutterEpisode>,
    next_episode_id: usize,
    total_episode_count: usize,
    total_confirmed_focused_count: usize,
    total_focus_transition_count: usize,
    total_background_cap_count: usize,
    total_loading_transition_count: usize,
}

impl AdaptiveStutterTracker {
    const BASELINE_CAP: usize = 45;
    const SHIFT_ADAPT_LEN: usize = 30;
    const CLUSTER_GAP_S: f64 = 0.25;
    const MAX_STORED_EPISODES: usize = 400;

    fn local_baseline_ms(&self) -> Option<f64> {
        if self.baseline_window.is_empty() {
            return None;
        }
        let mut buf: Vec<f64> = self.baseline_window.iter().copied().collect();
        buf.sort_by(|a, b| a.total_cmp(b));
        Some(percentile_sorted(&buf, 0.50))
    }

    fn push_baseline(&mut self, ft: f64) {
        if self.baseline_window.len() >= Self::BASELINE_CAP {
            self.baseline_window.pop_front();
        }
        self.baseline_window.push_back(ft);
        self.shifted_cadence_window.clear();
    }

    fn is_anomalous(ft: f64, baseline: f64, thresholds: FrameSpikeThresholds) -> bool {
        let user_mult = if thresholds.baseline_multiplier.is_finite() {
            thresholds.baseline_multiplier.clamp(1.2, 10.0)
        } else {
            2.0
        };
        if baseline < 12.0 {
            let ratio_thresh = (baseline * user_mult.min(1.85)).max(baseline + 8.0);
            ft >= ratio_thresh && ft >= 14.5
        } else if baseline < 25.0 {
            let abs_floor = if thresholds.min_spike_ms.is_finite() {
                thresholds.min_spike_ms.clamp(22.0, 28.0)
            } else {
                28.0
            };
            let ratio_thresh = (baseline * user_mult.min(1.90)).max(baseline + 10.0);
            ft >= ratio_thresh && ft >= abs_floor
        } else {
            let abs_floor = if thresholds.min_spike_ms.is_finite() {
                thresholds.min_spike_ms.max(55.0)
            } else {
                55.0
            };
            let delta = if thresholds.min_delta_ms.is_finite() {
                thresholds.min_delta_ms.max(15.0)
            } else {
                15.0
            };
            let ratio_thresh = (baseline * user_mult.max(1.85)).max(baseline + delta);
            ft >= ratio_thresh && ft >= abs_floor
        }
    }

    fn same_focus_bucket(a: GameFocusState, b: GameFocusState) -> bool {
        matches!(
            (a, b),
            (
                GameFocusState::TransitionCooldown,
                GameFocusState::TransitionCooldown
            ) | (GameFocusState::Background, GameFocusState::Background)
                | (
                    GameFocusState::Foreground | GameFocusState::Unknown,
                    GameFocusState::Foreground | GameFocusState::Unknown
                )
        )
    }

    fn feed(&mut self, sample: &FrameSample, thresholds: FrameSpikeThresholds) {
        let ft = sample.frame_time_ms;
        if !is_valid_frame_time_ms(ft)
            || !sample.time_s.is_finite()
            || is_uncapped_menu_burst_frame(ft)
        {
            return;
        }

        // Flush an open cluster if focus bucket changed or inter-frame gap exceeded CLUSTER_GAP_S
        // (continuous Background frames stay grouped into one BackgroundFpsCap period).
        if let Some(open) = &self.open_cluster {
            let focus_changed = !Self::same_focus_bucket(open.focus_state, sample.focus_state);
            let gap_exceeded = sample.focus_state != GameFocusState::Background
                && (sample.time_s - open.last_time_s) > Self::CLUSTER_GAP_S;
            if focus_changed || gap_exceeded {
                if let Some(closed) = self.open_cluster.take() {
                    self.finalize_cluster(closed);
                }
            }
        }

        // TransitionCooldown frames: protect foreground baseline and classify anomalous hitches
        // explicitly as FocusTransitionHitch (never as ConfirmedFocusedGameplayStutter).
        if sample.focus_state == GameFocusState::TransitionCooldown {
            let ref_baseline = self.local_baseline_ms().unwrap_or(8.0);
            if ft >= 25.0 || Self::is_anomalous(ft, ref_baseline, thresholds) {
                let dropped = usize::from(sample.dropped == Some(true));
                if let Some(open) = &mut self.open_cluster {
                    open.last_time_s = sample.time_s;
                    open.duration_ms += ft;
                    open.peak_frame_time_ms = open.peak_frame_time_ms.max(ft);
                    open.slow_frame_count += 1;
                    open.verified_dropped_frames += dropped;
                } else {
                    self.open_cluster = Some(OpenEpisodeCluster {
                        start_time_s: sample.time_s,
                        last_time_s: sample.time_s,
                        duration_ms: ft,
                        local_baseline_ms: ref_baseline,
                        peak_frame_time_ms: ft,
                        slow_frame_count: 1,
                        verified_dropped_frames: dropped,
                        focus_state: GameFocusState::TransitionCooldown,
                        classification_override: Some(StutterClassification::FocusTransitionHitch),
                    });
                }
            } else if let Some(closed) = self.open_cluster.take() {
                self.finalize_cluster(closed);
            }
            return;
        }

        // Background frames: protect foreground baseline and group unfocused FPS throttling into
        // BackgroundFpsCap instead of polluting gameplay stutters.
        if sample.focus_state == GameFocusState::Background {
            let ref_baseline = self.local_baseline_ms().unwrap_or(16.7);
            if ft >= 25.0 || Self::is_anomalous(ft, ref_baseline, thresholds) {
                let dropped = usize::from(sample.dropped == Some(true));
                if let Some(open) = &mut self.open_cluster {
                    open.last_time_s = sample.time_s;
                    open.duration_ms += ft;
                    open.peak_frame_time_ms = open.peak_frame_time_ms.max(ft);
                    open.slow_frame_count += 1;
                    open.verified_dropped_frames += dropped;
                } else {
                    self.open_cluster = Some(OpenEpisodeCluster {
                        start_time_s: sample.time_s,
                        last_time_s: sample.time_s,
                        duration_ms: ft,
                        local_baseline_ms: ref_baseline,
                        peak_frame_time_ms: ft,
                        slow_frame_count: 1,
                        verified_dropped_frames: dropped,
                        focus_state: GameFocusState::Background,
                        classification_override: Some(StutterClassification::BackgroundFpsCap),
                    });
                }
            }
            return;
        }

        let Some(baseline) = self.local_baseline_ms() else {
            self.push_baseline(ft);
            return;
        };

        if Self::is_anomalous(ft, baseline, thresholds) {
            let dropped = usize::from(sample.dropped == Some(true));
            if let Some(open) = &mut self.open_cluster {
                open.last_time_s = sample.time_s;
                open.duration_ms += ft;
                open.peak_frame_time_ms = open.peak_frame_time_ms.max(ft);
                open.slow_frame_count += 1;
                open.verified_dropped_frames += dropped;
            } else {
                self.open_cluster = Some(OpenEpisodeCluster {
                    start_time_s: sample.time_s,
                    last_time_s: sample.time_s,
                    duration_ms: ft,
                    local_baseline_ms: baseline,
                    peak_frame_time_ms: ft,
                    slow_frame_count: 1,
                    verified_dropped_frames: dropped,
                    focus_state: sample.focus_state,
                    classification_override: None,
                });
            }

            // If the workload permanently transitions to a lower steady cadence (e.g. entering a
            // 30 FPS menu or 60 FPS zone), smoothly adopt the new baseline without generating
            // perpetual stutter episodes.
            if self.shifted_cadence_window.len() >= Self::SHIFT_ADAPT_LEN {
                self.shifted_cadence_window.pop_front();
            }
            self.shifted_cadence_window.push_back(ft);
            if self.shifted_cadence_window.len() == Self::SHIFT_ADAPT_LEN {
                let mut sorted: Vec<f64> = self.shifted_cadence_window.iter().copied().collect();
                sorted.sort_by(|a, b| a.total_cmp(b));
                let new_med = percentile_sorted(&sorted, 0.50);
                let new_p95 = percentile_sorted(&sorted, 0.95);
                if new_med > 0.0 && (new_p95 / new_med) <= 1.30 {
                    if let Some(mut closed) = self.open_cluster.take() {
                        if new_med >= 25.0 && closed.classification_override.is_none() {
                            closed.classification_override =
                                Some(StutterClassification::StableLowFpsPacing);
                        }
                        self.finalize_cluster(closed);
                    }
                    self.baseline_window.clear();
                    for val in self.shifted_cadence_window.drain(..) {
                        self.baseline_window.push_back(val);
                    }
                }
            }
        } else {
            if let Some(closed) = self.open_cluster.take() {
                self.finalize_cluster(closed);
            }
            self.push_baseline(ft);
        }
    }

    fn finish(&mut self) {
        if let Some(closed) = self.open_cluster.take() {
            self.finalize_cluster(closed);
        }
    }

    fn finalize_cluster(&mut self, cluster: OpenEpisodeCluster) {
        let is_significant = match cluster.focus_state {
            GameFocusState::TransitionCooldown => {
                cluster.peak_frame_time_ms >= 25.0 || cluster.slow_frame_count >= 2
            }
            GameFocusState::Background => cluster.peak_frame_time_ms >= 25.0,
            GameFocusState::Foreground | GameFocusState::Unknown => {
                cluster.peak_frame_time_ms >= 25.0
                    || cluster.slow_frame_count >= 3
                    || (cluster.slow_frame_count >= 2 && cluster.peak_frame_time_ms >= 22.0)
            }
        };
        if !is_significant {
            return;
        }

        let baseline_fps = if cluster.local_baseline_ms > 0.0 {
            1000.0 / cluster.local_baseline_ms
        } else {
            0.0
        };
        let min_fps = if cluster.peak_frame_time_ms > 0.0 {
            1000.0 / cluster.peak_frame_time_ms
        } else {
            0.0
        };
        let drop_ratio_pct =
            if baseline_fps.is_finite() && baseline_fps > 0.0 && min_fps.is_finite() {
                ((baseline_fps - min_fps) / baseline_fps * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };

        let kind = if cluster.slow_frame_count == 1 {
            StutterEpisodeKind::SingleSevereHitch
        } else if cluster.slow_frame_count >= 4 || cluster.duration_ms >= 150.0 {
            StutterEpisodeKind::SustainedFpsDrop
        } else {
            StutterEpisodeKind::FrameTimeCluster
        };

        let severity = if cluster.peak_frame_time_ms >= 66.7
            || drop_ratio_pct >= 65.0
            || cluster.duration_ms >= 200.0
        {
            StutterSeverity::Severe
        } else if cluster.peak_frame_time_ms >= 35.0
            || drop_ratio_pct >= 45.0
            || cluster.slow_frame_count >= 4
        {
            StutterSeverity::High
        } else {
            StutterSeverity::Moderate
        };

        let classification = if let Some(ov) = cluster.classification_override {
            ov
        } else {
            match cluster.focus_state {
                GameFocusState::TransitionCooldown => StutterClassification::FocusTransitionHitch,
                GameFocusState::Background => StutterClassification::BackgroundFpsCap,
                GameFocusState::Foreground | GameFocusState::Unknown => {
                    if is_loading_screen_freeze_frame(cluster.peak_frame_time_ms)
                        && cluster.slow_frame_count <= 2
                        && cluster.local_baseline_ms <= 35.0
                    {
                        StutterClassification::LoadingOrSceneTransition
                    } else if kind == StutterEpisodeKind::SustainedFpsDrop
                        && cluster.slow_frame_count >= 5
                    {
                        StutterClassification::SustainedFpsDegradation
                    } else {
                        StutterClassification::ConfirmedFocusedGameplayStutter
                    }
                }
            }
        };

        self.next_episode_id += 1;
        self.total_episode_count += 1;
        if classification.is_confirmed_gameplay_stutter() {
            self.total_confirmed_focused_count += 1;
        } else {
            match classification {
                StutterClassification::FocusTransitionHitch => {
                    self.total_focus_transition_count += 1;
                }
                StutterClassification::BackgroundFpsCap => {
                    self.total_background_cap_count += 1;
                }
                StutterClassification::LoadingOrSceneTransition => {
                    self.total_loading_transition_count += 1;
                }
                _ => {}
            }
        }
        let ep = StutterEpisode {
            episode_id: self.next_episode_id,
            start_time_s: cluster.start_time_s,
            end_time_s: cluster.last_time_s.max(cluster.start_time_s),
            duration_ms: cluster.duration_ms,
            local_baseline_ms: cluster.local_baseline_ms,
            local_baseline_fps: baseline_fps,
            peak_frame_time_ms: cluster.peak_frame_time_ms,
            min_fps_during_episode: min_fps,
            slow_frame_count: cluster.slow_frame_time_count(),
            verified_dropped_frames: cluster.verified_dropped_frames,
            kind,
            severity,
            drop_ratio_pct,
            focus_state: cluster.focus_state,
            classification,
        };

        if self.completed_episodes.len() < Self::MAX_STORED_EPISODES {
            self.completed_episodes.push(ep);
        } else if let Some((idx, lowest)) =
            self.completed_episodes
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.severity
                        .cmp(&b.severity)
                        .then_with(|| a.peak_frame_time_ms.total_cmp(&b.peak_frame_time_ms))
                })
        {
            if ep.severity > lowest.severity
                || (ep.severity == lowest.severity
                    && ep.peak_frame_time_ms > lowest.peak_frame_time_ms)
            {
                self.completed_episodes[idx] = ep;
                self.completed_episodes
                    .sort_by(|a, b| a.start_time_s.total_cmp(&b.start_time_s));
            }
        }
    }
}

impl OpenEpisodeCluster {
    fn slow_frame_time_count(&self) -> usize {
        self.slow_frame_count
    }
}

/// Detects clustered stutter episodes from a sequence of frame samples using a rolling local baseline.
pub fn analyze_adaptive_stutter_episodes(
    samples: &[FrameSample],
    thresholds: FrameSpikeThresholds,
) -> Vec<StutterEpisode> {
    let mut tracker = AdaptiveStutterTracker::default();
    for s in samples {
        tracker.feed(s, thresholds);
    }
    tracker.finish();
    tracker.completed_episodes
}

/// Bounded streaming frame aggregator retaining full-session statistics (Avg/1%/0.1%/P95/P99/Worst/
/// Stutter Episodes) even when per-frame ring buffers evict old frames beyond 36,000 samples.
#[derive(Debug, Clone, Default)]
pub struct StreamingFrameAggregator {
    frame_count: usize,
    total_ft_ms: f64,
    min_ft_ms: f64,
    realistic_min_ft_ms: Option<f64>,
    max_ft_ms: f64,
    histogram: FrameTimeHistogram,
    slow_frames_over_16_7ms: usize,
    slow_frames_over_33_3ms: usize,
    slow_frames_over_50ms: usize,
    has_dropped_column: bool,
    verified_display_drop_count: usize,
    distinct_chains: HashSet<String>,
    primary_swap_chain: Option<String>,
    secondary_swapchain_frames_filtered: usize,
    transition_frames_excluded: usize,
    excluded_transition_time_s: f64,
    background_frames_excluded: usize,
    excluded_background_time_s: f64,
    unknown_focus_frames_excluded: usize,
    excluded_unknown_time_s: f64,
    loading_frames_excluded: usize,
    excluded_loading_time_s: f64,
    uncapped_menu_frames_excluded: usize,
    trailing_frames: VecDeque<(f64, f64)>,
    bin_counts: Vec<u32>,
    bin_sums_ms: Vec<f64>,
    cached_median_ft_ms: f64,
    frames_since_median_refresh: u32,
    tracker: AdaptiveStutterTracker,
    spikes: Vec<FrameSpikeEvent>,
    total_spike_count: usize,
}

impl StreamingFrameAggregator {
    const FINE_BINS: usize = 2000; // 0..100 ms @ 0.05 ms resolution
    const MED_BINS: usize = 900; // 100..1000 ms @ 1.0 ms resolution
    const COARSE_BINS: usize = 901; // 1000..10000+ ms @ 10.0 ms resolution
    const TOTAL_BINS: usize = Self::FINE_BINS + Self::MED_BINS + Self::COARSE_BINS;
    const MAX_TRAILING: usize = 2000;
    const MAX_SPIKES: usize = 1200;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    pub fn record_secondary_filtered(&mut self, count: usize) {
        self.secondary_swapchain_frames_filtered += count;
    }

    pub fn increment_transition_excluded(&mut self, count: usize) {
        self.transition_frames_excluded += count;
    }

    pub fn record_transition_excluded(&mut self, count: usize, duration_s: f64) {
        self.transition_frames_excluded += count;
        if duration_s.is_finite() && duration_s > 0.0 {
            self.excluded_transition_time_s += duration_s;
        }
    }

    pub fn record_background_excluded(&mut self, count: usize, duration_s: f64) {
        self.background_frames_excluded += count;
        if duration_s.is_finite() && duration_s > 0.0 {
            self.excluded_background_time_s += duration_s;
        }
    }

    pub fn record_unknown_excluded(&mut self, count: usize, duration_s: f64) {
        self.unknown_focus_frames_excluded += count;
        if duration_s.is_finite() && duration_s > 0.0 {
            self.excluded_unknown_time_s += duration_s;
        }
    }

    pub fn record_loading_excluded(&mut self, count: usize, duration_s: f64) {
        self.loading_frames_excluded += count;
        if duration_s.is_finite() && duration_s > 0.0 {
            self.excluded_loading_time_s += duration_s;
        }
    }

    pub fn record_uncapped_menu_excluded(&mut self, count: usize) {
        self.uncapped_menu_frames_excluded += count;
    }

    fn ensure_bins(&mut self) {
        if self.bin_counts.is_empty() {
            self.bin_counts = vec![0; Self::TOTAL_BINS];
            self.bin_sums_ms = vec![0.0; Self::TOTAL_BINS];
        }
    }

    fn bin_index(ft_ms: f64) -> usize {
        if ft_ms < 100.0 {
            ((ft_ms / 0.05).floor() as isize).clamp(0, (Self::FINE_BINS - 1) as isize) as usize
        } else if ft_ms < 1000.0 {
            Self::FINE_BINS
                + (((ft_ms - 100.0) / 1.0).floor() as isize).clamp(0, (Self::MED_BINS - 1) as isize)
                    as usize
        } else {
            Self::FINE_BINS
                + Self::MED_BINS
                + (((ft_ms - 1000.0) / 10.0).floor() as isize)
                    .clamp(0, (Self::COARSE_BINS - 1) as isize) as usize
        }
    }

    fn bin_bounds(idx: usize) -> (f64, f64) {
        if idx < Self::FINE_BINS {
            let lo = (idx as f64) * 0.05;
            (lo, lo + 0.05)
        } else if idx < Self::FINE_BINS + Self::MED_BINS {
            let off = idx - Self::FINE_BINS;
            let lo = 100.0 + (off as f64);
            (lo, lo + 1.0)
        } else {
            let off = idx - Self::FINE_BINS - Self::MED_BINS;
            let lo = 1000.0 + (off as f64) * 10.0;
            (lo, lo + 10.0)
        }
    }

    pub fn push(
        &mut self,
        sample: &FrameSample,
        has_dropped_column: bool,
        thresholds: FrameSpikeThresholds,
    ) {
        let ft = sample.frame_time_ms;
        if !is_valid_frame_time_ms(ft) {
            return;
        }
        self.ensure_bins();
        if has_dropped_column || sample.dropped.is_some() {
            self.has_dropped_column = true;
        }
        if self.frame_count == 0 {
            self.min_ft_ms = ft;
            self.max_ft_ms = ft;
        } else {
            self.min_ft_ms = self.min_ft_ms.min(ft);
            self.max_ft_ms = self.max_ft_ms.max(ft);
        }
        if is_uncapped_menu_burst_frame(ft) {
            self.uncapped_menu_frames_excluded += 1;
        } else {
            self.realistic_min_ft_ms =
                Some(self.realistic_min_ft_ms.map_or(ft, |prev| prev.min(ft)));
        }
        self.frame_count += 1;
        self.total_ft_ms += ft;

        let idx = Self::bin_index(ft);
        self.bin_counts[idx] = self.bin_counts[idx].saturating_add(1);
        self.bin_sums_ms[idx] += ft;

        if ft < 8.0 {
            self.histogram.under_8_ms += 1;
        } else if ft <= 16.7 {
            self.histogram.ms_8_to_16_7 += 1;
        } else if ft <= 33.34 {
            self.histogram.ms_16_7_to_33_3 += 1;
        } else if ft <= 50.0 {
            self.histogram.ms_33_3_to_50 += 1;
        } else {
            self.histogram.over_50_ms += 1;
        }

        if ft > 16.7 {
            self.slow_frames_over_16_7ms += 1;
        }
        if ft > 33.34 {
            self.slow_frames_over_33_3ms += 1;
        }
        if ft > 50.0 {
            self.slow_frames_over_50ms += 1;
        }
        if sample.dropped == Some(true) {
            self.verified_display_drop_count += 1;
        }
        if let Some(sc) = sample.swap_chain_address.as_deref() {
            if self.primary_swap_chain.is_none() {
                self.primary_swap_chain = Some(sc.to_owned());
            }
            if self.distinct_chains.len() < 64 {
                self.distinct_chains.insert(sc.to_owned());
            }
        }
        if self.trailing_frames.len() >= Self::MAX_TRAILING {
            self.trailing_frames.pop_front();
        }
        self.trailing_frames.push_back((sample.time_s, ft));

        // Capture rolling baseline BEFORE feeding so isolated spike detection compares against
        // the current local gameplay/menu cadence (avoiding 30 FPS menus flooding 1,200 fake spikes).
        let rolling_before = self.tracker.local_baseline_ms();
        self.tracker.feed(sample, thresholds);

        // Refresh cumulative P50 fallback every 64 frames after initial warmup.
        if self.frame_count <= 128 || self.frames_since_median_refresh >= 64 {
            self.cached_median_ft_ms = self.percentile(0.50);
            self.frames_since_median_refresh = 0;
        } else {
            self.frames_since_median_refresh = self.frames_since_median_refresh.saturating_add(1);
        }
        let local_med = rolling_before.unwrap_or(self.cached_median_ft_ms);
        let spike_thresh = sanitized_fixed_spike_threshold(local_med, thresholds);
        if !is_uncapped_menu_burst_frame(ft)
            && !is_loading_screen_freeze_frame(ft)
            && ft >= spike_thresh
        {
            self.total_spike_count += 1;
            let ev = FrameSpikeEvent {
                time_s: sample.time_s,
                frame_time_ms: ft,
                baseline_ms: local_med,
                verified_dropped: sample.dropped,
                focus_state: sample.focus_state,
            };
            if self.spikes.len() < Self::MAX_SPIKES {
                self.spikes.push(ev);
            } else if let Some((min_idx, min_ev)) = self
                .spikes
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| a.frame_time_ms.total_cmp(&b.frame_time_ms))
            {
                if ft > min_ev.frame_time_ms {
                    self.spikes.remove(min_idx);
                    self.spikes.push(ev);
                }
            }
        }
    }

    fn percentile(&self, q: f64) -> f64 {
        if self.frame_count == 0 || self.bin_counts.is_empty() {
            return 0.0;
        }
        let target_rank = percentile_rank(self.frame_count, q);
        let mut seen = 0usize;
        for (idx, &cnt) in self.bin_counts.iter().enumerate() {
            let c = cnt as usize;
            if c == 0 {
                continue;
            }
            if seen + c > target_rank {
                let mean = self.bin_sums_ms[idx] / (c as f64);
                if c == 1 || mean > Self::bin_bounds(idx).1 {
                    return mean;
                }
                let in_bin = target_rank - seen;
                let frac = (in_bin as f64 + 0.5) / (c as f64);
                let (lo, hi) = Self::bin_bounds(idx);
                return (lo + frac * (hi - lo)).clamp(lo, hi);
            }
            seen += c;
        }
        self.max_ft_ms
    }

    fn tail_mean_fps(&self, denominator: usize, min_frames: usize) -> Option<f64> {
        let n = self.frame_count;
        if self.bin_counts.is_empty() {
            return None;
        }
        let k = tail_sample_count(n, denominator, min_frames)?;
        let mut needed = k;
        let mut tail_sum_ms = 0.0_f64;
        for idx in (0..Self::TOTAL_BINS).rev() {
            let c = self.bin_counts[idx] as usize;
            if c == 0 {
                continue;
            }
            if c <= needed {
                tail_sum_ms += self.bin_sums_ms[idx];
                needed -= c;
                if needed == 0 {
                    break;
                }
            } else {
                let avg_bin = self.bin_sums_ms[idx] / (c as f64);
                tail_sum_ms += avg_bin * (needed as f64);
                break;
            }
        }
        if tail_sum_ms > 0.0 {
            Some((k as f64) * 1000.0 / tail_sum_ms)
        } else {
            None
        }
    }

    pub fn summary(&self, thresholds: FrameSpikeThresholds) -> FrameStatsSummary {
        let n = self.frame_count;
        if n == 0 {
            let safe_min_spike = if thresholds.min_spike_ms.is_finite() {
                thresholds.min_spike_ms.clamp(8.0, 500.0)
            } else {
                33.34
            };
            return FrameStatsSummary {
                effective_spike_threshold_ms: safe_min_spike,
                verified_display_drop_count: if self.has_dropped_column {
                    Some(0)
                } else {
                    None
                },
                secondary_swapchain_frames_filtered: self.secondary_swapchain_frames_filtered,
                transition_frames_excluded: self.transition_frames_excluded,
                excluded_transition_time_s: self.excluded_transition_time_s,
                background_frames_excluded: self.background_frames_excluded,
                excluded_background_time_s: self.excluded_background_time_s,
                unknown_focus_frames_excluded: self.unknown_focus_frames_excluded,
                excluded_unknown_time_s: self.excluded_unknown_time_s,
                loading_frames_excluded: self.loading_frames_excluded,
                excluded_loading_time_s: self.excluded_loading_time_s,
                uncapped_menu_frames_excluded: self.uncapped_menu_frames_excluded,
                overall_stutter_classification: StutterClassification::InsufficientEvidence,
                pacing_regime: FramePacingRegime::InsufficientData,
                ..Default::default()
            };
        }

        let duration_s = self.total_ft_ms / 1000.0;
        let avg_frame_time_ms = self.total_ft_ms / (n as f64);
        let avg_fps = if duration_s > 0.0 {
            (n as f64) / duration_s
        } else {
            0.0
        };

        let current_fps = if n >= 5 {
            let mut tail_ms = 0.0_f64;
            let mut tail_count = 0usize;
            for &(_, ft) in self.trailing_frames.iter().rev() {
                tail_ms += ft;
                tail_count += 1;
                if tail_ms >= 1000.0 && tail_count >= 2 {
                    break;
                }
                if tail_count >= Self::MAX_TRAILING {
                    break;
                }
            }
            if tail_ms > 0.0 && tail_count >= 2 {
                Some((tail_count as f64) * 1000.0 / tail_ms)
            } else {
                None
            }
        } else {
            None
        };

        let median_ft = self.percentile(0.50);
        let p95_ft = self.percentile(0.95);
        let p99_ft = self.percentile(0.99);
        let p999_ft = self.percentile(0.999);

        let low_1_pct_fps = if n >= 30 && p99_ft > 0.0 {
            Some(1000.0 / p99_ft)
        } else {
            None
        };
        let tail_1_pct_avg_fps = self.tail_mean_fps(100, 30);
        let low_0_1_pct_fps = if n >= 200 && p999_ft > 0.0 {
            Some(1000.0 / p999_ft)
        } else {
            None
        };
        let tail_0_1_pct_avg_fps = self.tail_mean_fps(1000, 200);

        let mut tracker_clone = self.tracker.clone();
        tracker_clone.finish();
        let total_episode_count = tracker_clone.total_episode_count;
        let confirmed_focused_stutter_count = tracker_clone.total_confirmed_focused_count;
        let focus_transition_hitch_count = tracker_clone.total_focus_transition_count;
        let background_cap_episode_count = tracker_clone.total_background_cap_count;
        let loading_transition_episode_count = tracker_clone.total_loading_transition_count;
        let episodes = tracker_clone.completed_episodes;
        let stutter_episodes_capped = total_episode_count > episodes.len();
        let pacing_regime = classify_frame_pacing_regime(n, median_ft, p95_ft, &episodes);
        let overall_stutter_classification = classify_overall_stutter(n, pacing_regime, &episodes);
        let displayed_avg_fps = if self.has_dropped_column && duration_s > 0.0 {
            Some((n.saturating_sub(self.verified_display_drop_count) as f64) / duration_s)
        } else {
            None
        };
        let eff_min_ft = self.realistic_min_ft_ms.unwrap_or(self.min_ft_ms);

        FrameStatsSummary {
            frame_count: n,
            duration_s,
            avg_fps,
            avg_frame_time_ms,
            current_fps,
            min_fps: if self.max_ft_ms > 0.0 {
                1000.0 / self.max_ft_ms
            } else {
                0.0
            },
            max_fps: if eff_min_ft > 0.0 {
                1000.0 / eff_min_ft
            } else {
                0.0
            },
            median_frame_time_ms: median_ft,
            p95_frame_time_ms: p95_ft,
            p99_frame_time_ms: p99_ft,
            worst_frame_time_ms: self.max_ft_ms,
            low_1_pct_fps,
            tail_1_pct_avg_fps,
            low_0_1_pct_fps,
            tail_0_1_pct_avg_fps,
            displayed_avg_fps,
            effective_spike_threshold_ms: sanitized_fixed_spike_threshold(median_ft, thresholds),
            slow_frames_over_16_7ms: self.slow_frames_over_16_7ms,
            slow_frames_over_33_3ms: self.slow_frames_over_33_3ms,
            slow_frames_over_50ms: self.slow_frames_over_50ms,
            stutter_spike_count: self.total_spike_count,
            stutter_spikes_capped: self.total_spike_count > self.spikes.len(),
            stutter_episode_count: total_episode_count,
            stutter_episodes_capped,
            stutter_episodes: episodes,
            confirmed_focused_stutter_count,
            focus_transition_hitch_count,
            background_cap_episode_count,
            loading_transition_episode_count,
            overall_stutter_classification,
            pacing_regime,
            transition_frames_excluded: self.transition_frames_excluded,
            excluded_transition_time_s: self.excluded_transition_time_s,
            background_frames_excluded: self.background_frames_excluded,
            excluded_background_time_s: self.excluded_background_time_s,
            unknown_focus_frames_excluded: self.unknown_focus_frames_excluded,
            excluded_unknown_time_s: self.excluded_unknown_time_s,
            loading_frames_excluded: self.loading_frames_excluded,
            excluded_loading_time_s: self.excluded_loading_time_s,
            uncapped_menu_frames_excluded: self.uncapped_menu_frames_excluded,
            verified_display_drop_count: if self.has_dropped_column {
                Some(self.verified_display_drop_count)
            } else {
                None
            },
            distinct_swap_chains: self.distinct_chains.len(),
            secondary_swapchain_frames_filtered: self.secondary_swapchain_frames_filtered,
            primary_swap_chain: self.primary_swap_chain.clone(),
            histogram: self.histogram.clone(),
            spikes: self.spikes.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpikeCorrelationStatus {
    MatchedTelemetry,
    NoTelemetryInWindow,
    TimestampUnaligned,
}

/// Conservative telemetry-correlated spike classification (never claims definitive root cause from utilization alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StutterCauseCandidate {
    GpuSaturationCandidate,
    CpuProcessingPressureCandidate,
    PhysicalRamPressure,
    VramPressure,
    StorageIoActivity,
    MixedPressure,
    #[default]
    InsufficientEvidence,
}

impl StutterCauseCandidate {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterCauseCandidate::GpuSaturationCandidate, Language::English) => {
                "GPU saturation candidate"
            }
            (StutterCauseCandidate::GpuSaturationCandidate, Language::Arabic) => {
                "مرشح تشبع البطاقة الرسومية (GPU)"
            }
            (StutterCauseCandidate::CpuProcessingPressureCandidate, Language::English) => {
                "CPU processing pressure candidate"
            }
            (StutterCauseCandidate::CpuProcessingPressureCandidate, Language::Arabic) => {
                "مرشح ضغط معالجة المعالج (CPU)"
            }
            (StutterCauseCandidate::PhysicalRamPressure, Language::English) => {
                "Physical RAM pressure"
            }
            (StutterCauseCandidate::PhysicalRamPressure, Language::Arabic) => {
                "ضغط الذاكرة العشوائية (RAM)"
            }
            (StutterCauseCandidate::VramPressure, Language::English) => "VRAM pressure",
            (StutterCauseCandidate::VramPressure, Language::Arabic) => {
                "ضغط ذاكرة البطاقة الرسومية (VRAM)"
            }
            (StutterCauseCandidate::StorageIoActivity, Language::English) => "Storage I/O activity",
            (StutterCauseCandidate::StorageIoActivity, Language::Arabic) => {
                "نشاط إدخال/إخراج التخزين (Storage I/O)"
            }
            (StutterCauseCandidate::MixedPressure, Language::English) => "Mixed pressure",
            (StutterCauseCandidate::MixedPressure, Language::Arabic) => "ضغط مشترك متعدد المصادر",
            (StutterCauseCandidate::InsufficientEvidence, Language::English) => {
                "Insufficient evidence"
            }
            (StutterCauseCandidate::InsufficientEvidence, Language::Arabic) => "أدلة غير كافية",
        }
    }

    pub fn disclaimer_note(self, lang: Language) -> &'static str {
        match (self, lang) {
            (StutterCauseCandidate::InsufficientEvidence, Language::English) => {
                "No concurrent sensor pressure threshold crossed or telemetry unaligned; frame spike alone does not establish hardware cause."
            }
            (StutterCauseCandidate::InsufficientEvidence, Language::Arabic) => {
                "لم يتجاوز أي حساس حد الضغط بالتزامن مع القفزة أو أن التوقيت غير محاذى؛ قفزة الإطار وحدها لا تثبت سبباً عتادياً."
            }
            (_, Language::English) => {
                "Temporal correlation candidate alongside frame spike — not definitive proof of root cause."
            }
            (_, Language::Arabic) => {
                "مؤشر ارتباط زمني متزامن مع قفزة الإطار — وليس دليلاً قطعياً على السبب الجذري."
            }
        }
    }
}

pub fn classify_spike_cause_candidate(
    status: SpikeCorrelationStatus,
    metrics: Option<&TelemetrySliceMetrics>,
) -> StutterCauseCandidate {
    if status != SpikeCorrelationStatus::MatchedTelemetry {
        return StutterCauseCandidate::InsufficientEvidence;
    }
    let Some(m) = metrics else {
        return StutterCauseCandidate::InsufficientEvidence;
    };
    if m.max_nearest_distance_ms.is_some_and(|d| d > 3_500) {
        return StutterCauseCandidate::InsufficientEvidence;
    }

    let gpu_pressure =
        m.gpu_util_pct.is_some_and(|u| u >= 92.0) || m.gpu_temp_c.is_some_and(|t| t >= 85.0);
    let cpu_pressure =
        m.cpu_avg_pct >= 88.0 || m.cpu_max_pct >= 94.0 || m.game_cpu_pct.is_some_and(|c| c >= 75.0);
    let ram_pressure = m.ram_pct >= 88.0 || m.commit_pct.is_some_and(|c| c >= 92.0);
    let vram_pressure = match (m.vram_used_mb, m.vram_total_mb) {
        (Some(used), Some(total)) if total > 0 => (used as f64 / total as f64) * 100.0 >= 88.0,
        _ => false,
    };
    let storage_io = m.disk_avg_response_ms.is_some_and(|ms| ms >= 20.0)
        || m.disk_queue_length.is_some_and(|q| q >= 4.0)
        || (m.disk_read_mbps + m.disk_write_mbps) >= 50.0;

    let active_flags = [
        (gpu_pressure, StutterCauseCandidate::GpuSaturationCandidate),
        (
            cpu_pressure,
            StutterCauseCandidate::CpuProcessingPressureCandidate,
        ),
        (ram_pressure, StutterCauseCandidate::PhysicalRamPressure),
        (vram_pressure, StutterCauseCandidate::VramPressure),
        (storage_io, StutterCauseCandidate::StorageIoActivity),
    ];
    let mut matched: Option<StutterCauseCandidate> = None;
    let mut count = 0usize;
    for (active, kind) in active_flags {
        if active {
            count += 1;
            if matched.is_none() {
                matched = Some(kind);
            }
        }
    }
    match count {
        0 => StutterCauseCandidate::InsufficientEvidence,
        1 => matched.unwrap_or(StutterCauseCandidate::InsufficientEvidence),
        _ => StutterCauseCandidate::MixedPressure,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedFrameSpike {
    pub spike: FrameSpikeEvent,
    pub estimated_unix_ms: Option<i64>,
    pub status: SpikeCorrelationStatus,
    pub metrics: Option<TelemetrySliceMetrics>,
    #[serde(default)]
    pub cause_candidate: StutterCauseCandidate,
}

/// Correlates PresentMon frame-time spikes against measured hardware telemetry ONLY when a
/// validated capture start timestamp (`capture_start_unix_ms`) aligns CSV seconds to system Unix ms.
/// Missing telemetry or unaligned captures never synthesize fake hardware readings.
pub fn correlate_spikes_with_telemetry(
    spikes: &[FrameSpikeEvent],
    frames: &[TelemetryFrame],
    capture_start_unix_ms: Option<i64>,
    identity: &TrackedGameIdentity,
) -> Vec<CorrelatedFrameSpike> {
    // When > 1,200 spikes exist, correlate the 1,200 most severe spikes (re-sorted chronologically)
    // instead of silently truncating to the first 1,200 early-session entries.
    let selected: Vec<&FrameSpikeEvent> = if spikes.len() <= 1200 {
        spikes.iter().collect()
    } else {
        let mut by_severity: Vec<&FrameSpikeEvent> = spikes.iter().collect();
        by_severity.sort_by(|a, b| b.frame_time_ms.total_cmp(&a.frame_time_ms));
        by_severity.truncate(1200);
        by_severity.sort_by(|a, b| a.time_s.total_cmp(&b.time_s));
        by_severity
    };
    selected
        .into_iter()
        .map(|spike| {
            let Some(anchor_ms) = capture_start_unix_ms else {
                return CorrelatedFrameSpike {
                    spike: spike.clone(),
                    estimated_unix_ms: None,
                    status: SpikeCorrelationStatus::TimestampUnaligned,
                    metrics: None,
                    cause_candidate: StutterCauseCandidate::InsufficientEvidence,
                };
            };
            let ts_ms = anchor_plus_seconds_ms(anchor_ms, spike.time_s);
            let mut nearby: Vec<&TelemetryFrame> = frames
                .iter()
                .filter(|f| f.timestamp_unix_ms.abs_diff(ts_ms) <= 2_500)
                .collect();
            if nearby.is_empty() {
                if let Some(nearest) = frames
                    .iter()
                    .filter(|f| f.timestamp_unix_ms.abs_diff(ts_ms) <= 5_000)
                    .min_by_key(|f| f.timestamp_unix_ms.abs_diff(ts_ms))
                {
                    nearby.push(nearest);
                }
            }
            if let Some(slice) = summarize_telemetry_slice(&nearby, identity) {
                let candidate = if matches!(
                    spike.focus_state,
                    GameFocusState::Background | GameFocusState::TransitionCooldown
                ) {
                    StutterCauseCandidate::InsufficientEvidence
                } else {
                    classify_spike_cause_candidate(
                        SpikeCorrelationStatus::MatchedTelemetry,
                        Some(&slice),
                    )
                };
                CorrelatedFrameSpike {
                    spike: spike.clone(),
                    estimated_unix_ms: Some(ts_ms),
                    status: SpikeCorrelationStatus::MatchedTelemetry,
                    metrics: Some(slice),
                    cause_candidate: candidate,
                }
            } else {
                CorrelatedFrameSpike {
                    spike: spike.clone(),
                    estimated_unix_ms: Some(ts_ms),
                    status: SpikeCorrelationStatus::NoTelemetryInWindow,
                    metrics: None,
                    cause_candidate: StutterCauseCandidate::InsufficientEvidence,
                }
            }
        })
        .collect()
}

/// Telemetry correlation bundle for a clustered stutter episode with Before / During / After slices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedStutterEpisode {
    pub episode: StutterEpisode,
    pub estimated_unix_ms: Option<i64>,
    pub status: SpikeCorrelationStatus,
    pub before_status: TelemetryWindowStatus,
    pub during_status: TelemetryWindowStatus,
    pub after_status: TelemetryWindowStatus,
    pub before: Option<TelemetrySliceMetrics>,
    pub during: Option<TelemetrySliceMetrics>,
    pub after: Option<TelemetrySliceMetrics>,
    pub cause_candidate: StutterCauseCandidate,
    #[serde(default)]
    pub evidence: Option<super::stutter_evidence::EpisodeDiagnosticEvidence>,
}

/// Correlates clustered adaptive stutter episodes against BlackBox/live hardware telemetry
/// across Before (`-5s..-0.5s`), During (`start-1.5s..end+1.5s`), and After (`+0.5s..+5s`) windows.
pub fn correlate_episodes_with_telemetry(
    episodes: &[StutterEpisode],
    frames: &[TelemetryFrame],
    capture_start_unix_ms: Option<i64>,
    identity: &TrackedGameIdentity,
) -> Vec<CorrelatedStutterEpisode> {
    correlate_episodes_with_telemetry_and_events(
        episodes,
        frames,
        &[],
        capture_start_unix_ms,
        identity,
        false,
    )
}

/// V6.14 evidence-aware episode correlation including synchronized Windows system fault events,
/// nearest-fallback staleness distance tracking, and non-fabricated historical archive bounds.
pub fn correlate_episodes_with_telemetry_and_events(
    episodes: &[StutterEpisode],
    frames: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    capture_start_unix_ms: Option<i64>,
    identity: &TrackedGameIdentity,
    is_historical_limited: bool,
) -> Vec<CorrelatedStutterEpisode> {
    episodes
        .iter()
        .take(1200)
        .map(|ep| {
            let Some(anchor_ms) = capture_start_unix_ms else {
                let ev = super::stutter_evidence::evaluate_episode_evidence(
                    ep,
                    SpikeCorrelationStatus::TimestampUnaligned,
                    TelemetryWindowStatus::NoSamplesYet,
                    TelemetryWindowStatus::NoSamplesYet,
                    TelemetryWindowStatus::NoSamplesYet,
                    None,
                    None,
                    None,
                    None,
                    events,
                    is_historical_limited,
                );
                return CorrelatedStutterEpisode {
                    episode: ep.clone(),
                    estimated_unix_ms: None,
                    status: SpikeCorrelationStatus::TimestampUnaligned,
                    before_status: TelemetryWindowStatus::NoSamplesYet,
                    during_status: TelemetryWindowStatus::NoSamplesYet,
                    after_status: TelemetryWindowStatus::NoSamplesYet,
                    before: None,
                    during: None,
                    after: None,
                    cause_candidate: ev.primary_category.to_legacy_cause_candidate(),
                    evidence: Some(ev),
                };
            };

            let start_ms = anchor_plus_seconds_ms(anchor_ms, ep.start_time_s);
            let end_ms = anchor_plus_seconds_ms(anchor_ms, ep.end_time_s);
            let mid_ms = start_ms.saturating_add(end_ms.saturating_sub(start_ms) / 2);

            let before_start = start_ms.saturating_sub(5_000);
            let before_end = start_ms.saturating_sub(500);
            let during_start = start_ms.saturating_sub(1_500);
            let during_end = end_ms.saturating_add(1_500);
            let after_start = end_ms.saturating_add(500);
            let after_end = end_ms.saturating_add(5_000);

            let before_frames: Vec<&TelemetryFrame> = frames
                .iter()
                .filter(|f| f.timestamp_unix_ms >= before_start && f.timestamp_unix_ms < before_end)
                .collect();
            let mut during_frames: Vec<&TelemetryFrame> = frames
                .iter()
                .filter(|f| {
                    f.timestamp_unix_ms >= during_start && f.timestamp_unix_ms <= during_end
                })
                .collect();
            let mut nearest_fallback_dist_ms: Option<i64> = None;
            if during_frames.is_empty() {
                if let Some(nearest) = frames
                    .iter()
                    .filter(|f| (f.timestamp_unix_ms - mid_ms).abs() <= 5_000)
                    .min_by_key(|f| (f.timestamp_unix_ms - mid_ms).abs())
                {
                    nearest_fallback_dist_ms = Some((nearest.timestamp_unix_ms - mid_ms).abs());
                    during_frames.push(nearest);
                }
            }
            let after_frames: Vec<&TelemetryFrame> = frames
                .iter()
                .filter(|f| f.timestamp_unix_ms > after_start && f.timestamp_unix_ms <= after_end)
                .collect();

            let before_status =
                classify_slice_window(frames, before_frames.is_empty(), before_start, before_end);
            let during_status =
                classify_slice_window(frames, during_frames.is_empty(), during_start, during_end);
            let after_status =
                classify_slice_window(frames, after_frames.is_empty(), after_start, after_end);

            let before = summarize_telemetry_slice(&before_frames, identity);
            let mut during = summarize_telemetry_slice(&during_frames, identity);
            if let Some(d) = during.as_mut() {
                d.max_nearest_distance_ms = nearest_fallback_dist_ms;
            }
            let after = summarize_telemetry_slice(&after_frames, identity);

            let status = if during.is_some() {
                SpikeCorrelationStatus::MatchedTelemetry
            } else {
                SpikeCorrelationStatus::NoTelemetryInWindow
            };
            let ev = super::stutter_evidence::evaluate_episode_evidence(
                ep,
                status,
                before_status,
                during_status,
                after_status,
                before.as_ref(),
                during.as_ref(),
                after.as_ref(),
                Some(mid_ms),
                events,
                is_historical_limited,
            );
            let cause_candidate = ev.primary_category.to_legacy_cause_candidate();

            CorrelatedStutterEpisode {
                episode: ep.clone(),
                estimated_unix_ms: Some(mid_ms),
                status,
                before_status,
                during_status,
                after_status,
                before,
                during,
                after,
                cause_candidate,
                evidence: Some(ev),
            }
        })
        .collect()
}

/// Active or completed tracked game session keyed by process identity (`pid` + `start_time_secs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameSession {
    pub identity: TrackedGameIdentity,
    pub session_start_unix_ms: i64,
    pub last_seen_unix_ms: i64,
    pub ended_at_unix_ms: Option<i64>,
    pub is_active: bool,
    pub missing_poll_streak: u8,
    /// True when live process monitoring (`observe_processes`) observed the target leave the
    /// process list without clicking Stop Tracking. Disappearing alone is NOT proof of a crash.
    #[serde(default, alias = "observed_unexpected_exit")]
    pub observed_process_exit: bool,
    /// True when the user explicitly clicked Stop Tracking inside PC Detective X.
    #[serde(default)]
    pub stopped_by_user: bool,
}

impl GameSession {
    pub fn start(identity: TrackedGameIdentity, now_ms: i64) -> Self {
        Self {
            identity,
            session_start_unix_ms: now_ms,
            last_seen_unix_ms: now_ms,
            ended_at_unix_ms: None,
            is_active: true,
            missing_poll_streak: 0,
            observed_process_exit: false,
            stopped_by_user: false,
        }
    }

    pub fn mark_stopped_by_user(&mut self, now_ms: i64) {
        self.is_active = false;
        self.stopped_by_user = true;
        self.ended_at_unix_ms.get_or_insert(now_ms);
    }

    pub fn duration_ms(&self, now_ms: i64) -> i64 {
        let end = if self.is_active {
            now_ms.max(self.last_seen_unix_ms)
        } else {
            self.ended_at_unix_ms.unwrap_or(self.last_seen_unix_ms)
        };
        (end - self.session_start_unix_ms).max(0)
    }

    /// Updates session state from live `top_processes`. Distinguishes genuine active tracking
    /// from PID reuse by comparing `(pid, start_time_secs)`.
    pub fn observe_processes(&mut self, processes: &[ProcessTelemetry], now_ms: i64) {
        if !self.is_active {
            return;
        }
        let found = processes.iter().find(|p| {
            p.pid == self.identity.pid
                && (self.identity.start_time_secs == 0
                    || p.start_time_secs == self.identity.start_time_secs)
                && p.name.eq_ignore_ascii_case(&self.identity.name)
        });
        if let Some(proc_ref) = found {
            if self.identity.exe_path.is_empty() && !proc_ref.exe_path.is_empty() {
                self.identity.exe_path = proc_ref.exe_path.clone();
            }
            self.last_seen_unix_ms = now_ms;
            self.missing_poll_streak = 0;
        } else {
            self.missing_poll_streak = self.missing_poll_streak.saturating_add(1);
            // Two consecutive misses confirm process exit without false positives on transient polls.
            if self.missing_poll_streak >= 2 {
                self.is_active = false;
                self.ended_at_unix_ms = Some(now_ms);
                if !self.stopped_by_user {
                    self.observed_process_exit = true;
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessCandidateKind {
    LikelyGame,
    GeneralApplication,
    ExcludedUtilityOrLauncher,
    SystemProcess,
}

pub fn classify_process_candidate(p: &ProcessTelemetry, self_pid: u32) -> ProcessCandidateKind {
    if p.pid == self_pid || p.pid <= 4 {
        return ProcessCandidateKind::SystemProcess;
    }
    let system_ignore = [
        "svchost.exe",
        "dwm.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "smss.exe",
        "memory compression",
        "memcompression",
        "vmmem",
        "vmmemwsl",
        "wslhost.exe",
        "secure system",
        "registry",
        "system",
        "idle",
        "searchindexer.exe",
        "runtimebroker.exe",
        "conhost.exe",
        "explorer.exe",
        "sihost.exe",
        "ctfmon.exe",
        "taskhostw.exe",
        "fontdrvhost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "dllhost.exe",
        "smartscreen.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "textinputhost.exe",
        "applicationframehost.exe",
        "widgets.exe",
        "widgetservice.exe",
        "systemsettings.exe",
        "searchhost.exe",
        "searchapp.exe",
        "phoneexperiencehost.exe",
        "lockapp.exe",
        "logonui.exe",
        "wudfhost.exe",
        "dashost.exe",
        "spoolsv.exe",
        "wlanext.exe",
        "mousocoreworker.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
    ];
    if system_ignore
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&p.name))
    {
        return ProcessCandidateKind::SystemProcess;
    }

    let excluded_apps = [
        "photos.exe",
        "microsoft.photos.exe",
        "codex.exe",
        "windowsterminal.exe",
        "openai.codex.exe",
        // Wallpaper engines
        "wallpaper32.exe",
        "wallpaper64.exe",
        "webwallpaper32.exe",
        "ui32.exe",
        "lively.exe",
        "livelycef.exe",
        // Browsers & webviews
        "brave.exe",
        "chrome.exe",
        "msedge.exe",
        "msedgewebview2.exe",
        "firefox.exe",
        "opera.exe",
        "opera_gx.exe",
        "vivaldi.exe",
        "arc.exe",
        "waterfox.exe",
        "zen.exe",
        // Game launchers & store helpers
        "steam.exe",
        "steamwebhelper.exe",
        "steamservice.exe",
        "epicgameslauncher.exe",
        "epicwebhelper.exe",
        "eosoverlayrenderer-win64-shipping.exe",
        "upc.exe",
        "ubisoftconnect.exe",
        "ubisoftgamelauncher.exe",
        "eaapp.exe",
        "eadesktop.exe",
        "eabackgroundservice.exe",
        "origin.exe",
        "battle.net.exe",
        "agent.exe",
        "riotclientservices.exe",
        "riotclientux.exe",
        "riotclientuxrender.exe",
        "galaxyclient.exe",
        "galaxyclient helper.exe",
        "playnite.desktopapp.exe",
        "xboxpcapp.exe",
        "xboxappservices.exe",
        "gamingservices.exe",
        "gamingservicesnet.exe",
        // Overlays, recording, chat, AI, diagnostics & dev tools
        "discord.exe",
        "discordptb.exe",
        "discordcanary.exe",
        "chatgpt.exe",
        "claude.exe",
        "copilot.exe",
        "obs64.exe",
        "obs32.exe",
        "streamlabs obs.exe",
        "medal.exe",
        "medalencoder.exe",
        "nvcontainer.exe",
        "nvdisplay.container.exe",
        "nvidia share.exe",
        "nvidia overlay.exe",
        "nvidia app.exe",
        "geforceexperience.exe",
        "radeonsoftware.exe",
        "amdrsserv.exe",
        "rtss.exe",
        "msiafterburner.exe",
        "losslessscaling.exe",
        "taskmgr.exe",
        "procexp.exe",
        "procexp64.exe",
        "processhacker.exe",
        "code.exe",
        "devenv.exe",
        "antigravity.exe",
        "spotify.exe",
        "slack.exe",
        "teams.exe",
        "ms-teams.exe",
        "zoom.exe",
        "telegram.exe",
        "whatsapp.exe",
        "onedrive.exe",
        "dropbox.exe",
        "crashpad_handler.exe",
        "unrealcefsubprocess.exe",
        "vanguardtray.exe",
        "vgtray.exe",
        "vgc.exe",
        "easyanticheat.exe",
        "easyanticheat_eos.exe",
        "start_protected_game.exe",
        "eac_launcher.exe",
        "easyanticheat_launcher.exe",
        "battleye_launcher.exe",
        "beclient_x64.exe",
        "bsglauncher.exe",
        "redprelauncher.exe",
        "larianlauncher.exe",
        "paradox launcher.exe",
        "2klauncher.exe",
        "rockstarservice.exe",
        "socialclubhelper.exe",
        "bethesdanetlauncher.exe",
        "hoyoverse.exe",
        "zfgamebrowser.exe",
        "beservice.exe",
        "beservice_x64.exe",
        "pbsvc.exe",
        "dxsetup.exe",
        "vc_redist.x64.exe",
        "vc_redist.x86.exe",
        "pc-detective-x.exe",
    ];
    let lower_name = p.name.to_ascii_lowercase();
    let lower_path = p.exe_path.to_ascii_lowercase();

    // Kernel/virtual pseudo-processes (empty path and no .exe image name) are never user apps or games.
    if lower_path.trim().is_empty() && !lower_name.ends_with(".exe") {
        return ProcessCandidateKind::SystemProcess;
    }

    if excluded_apps
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&p.name))
        || lower_path.contains("\\windows\\system32\\")
        || lower_path.contains("\\windows\\syswow64\\")
        || lower_path.contains("\\windows\\systemapps\\")
        || lower_path.contains("\\windowsapps\\microsoft.windows.")
        || lower_path.contains("\\windowsapps\\microsoft.screensketch")
        || lower_path.contains("\\windowsapps\\microsoft.paint")
        || lower_path.contains("\\windowsapps\\microsoft.clipchamp")
        || lower_path.contains("\\windowsapps\\microsoft.bing")
        || lower_path.contains("\\windowsapps\\microsoft.yourphone")
        || lower_path.contains("\\windowsapps\\microsoft.xboxgamingoverlay")
        || lower_path.contains("\\windowsapps\\microsoft.gethelp")
        || lower_path.contains("\\windowsapps\\microsoft.zunemusic")
        || lower_path.contains("\\windowsapps\\microsoft.zunevideo")
        || lower_path.contains("\\windowsapps\\microsoft.store")
        || lower_path.contains("\\windowsapps\\microsoft.desktopappinstaller")
        || lower_path.contains("\\windowsapps\\openai.")
        || lower_path.contains("\\wallpaper_engine\\")
        || lower_path.contains("\\steam\\bin\\")
        || lower_path.contains("\\easyanticheat\\")
        || lower_path.contains("\\battleye\\")
        || lower_name.starts_with("start_protected_game")
        || lower_name.contains("prelauncher")
        || lower_name.contains("crashhandler")
        || lower_name.contains("crashreporter")
        || lower_name.contains("anticheat")
        || lower_name.contains("battleye")
        || lower_name.contains("webview")
        || lower_name.contains("webhelper")
        || lower_name.ends_with("updater.exe")
        || lower_name.ends_with("launcher.exe")
        || lower_name.ends_with("bootstrapper.exe")
        || lower_name.ends_with("helper.exe")
        || lower_name.ends_with("service.exe")
    {
        return ProcessCandidateKind::ExcludedUtilityOrLauncher;
    }

    if KNOWN_GAME_EXECUTABLES.contains(&lower_name.as_str())
        || lower_path.contains("\\steamapps\\common\\")
        || lower_path.contains("\\epic games\\")
        || lower_path.contains("\\xboxgames\\")
        || lower_path.contains("\\riot games\\")
        || lower_path.contains("\\gog galaxy\\games\\")
        || lower_path.contains("\\ubisoft game launcher\\games\\")
        || lower_path.contains("\\ea games\\")
        || lower_path.contains("\\origin games\\")
        || lower_path.contains("\\rockstar games\\")
        || lower_path.contains("\\games\\")
        || lower_name.contains("win64-shipping")
        || lower_name.contains("win32-shipping")
    {
        return ProcessCandidateKind::LikelyGame;
    }

    ProcessCandidateKind::GeneralApplication
}

const KNOWN_GAME_EXECUTABLES: &[&str] = &[
    "robloxplayerbeta.exe",
    "cod.exe",
    "blackops6.exe",
    "modernwarfare.exe",
    "eldenring.exe",
    "cyberpunk2077.exe",
    "witcher3.exe",
    "cs2.exe",
    "csgo.exe",
    "dota2.exe",
    "valorant-win64-shipping.exe",
    "valorant.exe",
    "fortniteclient-win64-shipping.exe",
    "r5apex.exe",
    "overwatch.exe",
    "gta5.exe",
    "rdr2.exe",
    "bg3.exe",
    "bg3_dx11.exe",
    "baldursgate3.exe",
    "helldivers2.exe",
    "palworld-win64-shipping.exe",
    "starfield.exe",
    "skyrimse.exe",
    "fallout4.exe",
    "rocketleague.exe",
    "destiny2.exe",
    "warframe.x64.exe",
    "pubg.exe",
    "tslgame.exe",
    "escapefromtarkov.exe",
    "pathofexile_x64.exe",
    "pathofexilex64steam.exe",
    "diablo iv.exe",
    "wow.exe",
    "ffxiv_dx11.exe",
    "lostark.exe",
    "marvelrivals-win64-shipping.exe",
    "b1-win64-shipping.exe",
    "blackmythwukong-win64-shipping.exe",
    "stalker2-win64-shipping.exe",
    "hl2.exe",
    "left4dead2.exe",
    "tf_win64.exe",
    "doometernalx64vk.exe",
    "doom.exe",
    "fh5.exe",
    "forzahorizon5.exe",
    "flightsimulator.exe",
    "alanwake2.exe",
    "control_dx12.exe",
    "metroexodus.exe",
    "re4.exe",
    "re2.exe",
    "re3.exe",
    "mhworld.exe",
    "monsterhunterwilds.exe",
    "bf2042.exe",
    "fc24.exe",
    "fc25.exe",
    "nba2k25.exe",
    "hades.exe",
    "hades2.exe",
    "hollow_knight.exe",
    "subnautica.exe",
    "rustclient.exe",
    "dayz_x64.exe",
    "arma3_x64.exe",
    "squad.exe",
    "deltaforce.exe",
    "arcraiders.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupportedGameMatchReason {
    KnownGameExecutable,
    GameLibraryInstallPath,
    GameEngineShippingBinary,
}

impl SupportedGameMatchReason {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::KnownGameExecutable, Language::English) => "Recognized game executable",
            (Self::KnownGameExecutable, Language::Arabic) => "ملف لعبة معروف",
            (Self::GameLibraryInstallPath, Language::English) => "Installed in game library folder",
            (Self::GameLibraryInstallPath, Language::Arabic) => "مثبت في مجلد ألعاب معروف",
            (Self::GameEngineShippingBinary, Language::English) => "Shipping game engine binary",
            (Self::GameEngineShippingBinary, Language::Arabic) => "ملف تشغيل لمحرك ألعاب",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SupportedGameDetection {
    pub identity: TrackedGameIdentity,
    pub reason: SupportedGameMatchReason,
    pub score: u64,
}

/// Returns `Some(reason)` ONLY when `p` is a genuine supported game process.
/// Strictly excludes desktop shells (`dwm.exe`, `explorer.exe`), web browsers, launchers,
/// overlays, anti-cheat daemons, and arbitrary general desktop applications.
pub fn is_supported_game_process(
    p: &ProcessTelemetry,
    self_pid: u32,
) -> Option<SupportedGameMatchReason> {
    if p.pid <= 4 || p.pid == self_pid || p.name.trim().is_empty() {
        return None;
    }
    let kind = classify_process_candidate(p, self_pid);
    if matches!(
        kind,
        ProcessCandidateKind::SystemProcess | ProcessCandidateKind::ExcludedUtilityOrLauncher
    ) {
        return None;
    }
    let lower_name = p.name.to_ascii_lowercase();
    if lower_name.contains("win64-shipping") || lower_name.contains("win32-shipping") {
        return Some(SupportedGameMatchReason::GameEngineShippingBinary);
    }
    if KNOWN_GAME_EXECUTABLES.iter().any(|k| *k == lower_name) {
        return Some(SupportedGameMatchReason::KnownGameExecutable);
    }
    if kind == ProcessCandidateKind::LikelyGame {
        return Some(SupportedGameMatchReason::GameLibraryInstallPath);
    }
    None
}

/// Detects the highest-priority currently running supported game without touching desktop
/// shells, launchers, overlays, or arbitrary non-game applications.
pub fn detect_supported_game_candidate(
    processes: &[ProcessTelemetry],
    self_pid: u32,
    foreground_pid: Option<u32>,
) -> Option<SupportedGameDetection> {
    detect_best_smart_auto_candidate_internal(processes, self_pid, foreground_pid, None).0
}

/// Smart Auto candidate ranker that also skips confirmed non-rendering wrappers and reports
/// `is_ambiguous = true` when two supported non-foreground candidates have near-identical priority.
pub fn detect_best_smart_auto_candidate(
    processes: &[ProcessTelemetry],
    self_pid: u32,
    foreground_pid: Option<u32>,
    smart_auto: &SmartAutoMonitorState,
) -> (Option<SupportedGameDetection>, bool) {
    detect_best_smart_auto_candidate_internal(processes, self_pid, foreground_pid, Some(smart_auto))
}

fn detect_best_smart_auto_candidate_internal(
    processes: &[ProcessTelemetry],
    self_pid: u32,
    foreground_pid: Option<u32>,
    smart_auto: Option<&SmartAutoMonitorState>,
) -> (Option<SupportedGameDetection>, bool) {
    let mut ranked: Vec<SupportedGameDetection> = Vec::new();
    for p in processes {
        let Some(reason) = is_supported_game_process(p, self_pid) else {
            continue;
        };
        let identity = TrackedGameIdentity {
            pid: p.pid,
            name: p.name.clone(),
            start_time_secs: p.start_time_secs,
            exe_path: p.exe_path.clone(),
        };
        if smart_auto.is_some_and(|sa| sa.is_non_rendering_wrapper(&identity)) {
            continue;
        }
        let kind = classify_process_candidate(p, self_pid);
        let mut sc = game_candidate_score(p, kind) + 2_000;
        if matches!(
            reason,
            SupportedGameMatchReason::KnownGameExecutable
                | SupportedGameMatchReason::GameEngineShippingBinary
        ) {
            sc += 3_000;
        }
        if foreground_pid == Some(p.pid) {
            sc += 4_000;
        }
        ranked.push(SupportedGameDetection {
            identity,
            reason,
            score: sc,
        });
    }
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.identity.pid.cmp(&b.identity.pid))
    });
    let is_ambiguous = ranked.len() >= 2
        && foreground_pid != Some(ranked[0].identity.pid)
        && ranked[0].score.saturating_sub(ranked[1].score) < 500;
    (ranked.into_iter().next(), is_ambiguous)
}

fn game_candidate_score(p: &ProcessTelemetry, kind: ProcessCandidateKind) -> u64 {
    let mut sc = p.working_set_mb + ((p.cpu_pct.max(0.0) as u64) * 20);
    if kind == ProcessCandidateKind::LikelyGame {
        sc += 8000;
    }
    sc
}

/// Strictly selects the best genuine running game candidate for Auto-Select.
/// Never auto-selects wallpaper engines, browsers, launchers, overlays, chat/AI apps, or OS shells.
pub fn select_auto_game_candidate(
    processes: &[ProcessTelemetry],
    self_pid: u32,
) -> Option<ProcessTelemetry> {
    rank_game_process_candidates(processes, self_pid)
        .into_iter()
        .next()
}

/// Ranks live processes cleanly for game selection, excluding OS shells, wallpaper engines,
/// browsers, game launchers, overlays, and desktop utilities by default.
pub fn rank_game_process_candidates(
    processes: &[ProcessTelemetry],
    self_pid: u32,
) -> Vec<ProcessTelemetry> {
    let mut out: Vec<ProcessTelemetry> = processes
        .iter()
        .filter(|p| is_supported_game_process(p, self_pid).is_some())
        .cloned()
        .collect();

    out.sort_by(|a, b| {
        let ka = classify_process_candidate(a, self_pid);
        let kb = classify_process_candidate(b, self_pid);
        game_candidate_score(b, kb).cmp(&game_candidate_score(a, ka))
    });
    out
}

/// Returns all non-system processes including excluded utilities/browsers/launchers so the user
/// can manually opt in to inspect any specific process if desired.
pub fn rank_all_non_system_candidates(
    processes: &[ProcessTelemetry],
    self_pid: u32,
) -> Vec<(ProcessTelemetry, ProcessCandidateKind)> {
    let mut out: Vec<(ProcessTelemetry, ProcessCandidateKind)> = processes
        .iter()
        .filter_map(|p| {
            let kind = classify_process_candidate(p, self_pid);
            if kind == ProcessCandidateKind::SystemProcess {
                None
            } else {
                Some((p.clone(), kind))
            }
        })
        .collect();

    out.sort_by(|(a, ka), (b, kb)| {
        let rank_group = |k: ProcessCandidateKind| match k {
            ProcessCandidateKind::LikelyGame => 2,
            ProcessCandidateKind::GeneralApplication => 1,
            ProcessCandidateKind::ExcludedUtilityOrLauncher => 0,
            ProcessCandidateKind::SystemProcess => 0,
        };
        rank_group(*kb)
            .cmp(&rank_group(*ka))
            .then_with(|| game_candidate_score(b, *kb).cmp(&game_candidate_score(a, *ka)))
    });
    out
}

pub fn filter_session_frames<'a>(
    frames: &'a [TelemetryFrame],
    session: &GameSession,
    window: GameTimeWindow,
) -> Vec<&'a TelemetryFrame> {
    let end_ms = session
        .ended_at_unix_ms
        .or_else(|| frames.last().map(|f| f.timestamp_unix_ms))
        .unwrap_or(session.last_seen_unix_ms);
    let min_ms = match window.duration_ms() {
        Some(span) => session.session_start_unix_ms.max(end_ms - span),
        None => session.session_start_unix_ms,
    };
    frames
        .iter()
        .filter(|f| f.timestamp_unix_ms >= min_ms && f.timestamp_unix_ms <= end_ms + 2_000)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TelemetryWindowStatus {
    SamplesAvailable,
    #[default]
    NoSamplesYet,
    RecordingGap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceSensorStatuses {
    pub cpu_temp: SensorAvailability,
    pub gpu_util: SensorAvailability,
    pub gpu_temp: SensorAvailability,
    pub gpu_power: SensorAvailability,
    pub vram: SensorAvailability,
    pub commit: SensorAvailability,
    pub game_process_seen: bool,
    pub game_private: SensorAvailability,
}

impl Default for SliceSensorStatuses {
    fn default() -> Self {
        Self {
            cpu_temp: SensorAvailability::UnsupportedByHardware,
            gpu_util: SensorAvailability::UnsupportedByHardware,
            gpu_temp: SensorAvailability::UnsupportedByHardware,
            gpu_power: SensorAvailability::UnsupportedByHardware,
            vram: SensorAvailability::UnsupportedByHardware,
            commit: SensorAvailability::UnsupportedByHardware,
            game_process_seen: false,
            game_private: SensorAvailability::UnsupportedByHardware,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TelemetrySliceMetrics {
    pub sample_count: usize,
    pub cpu_avg_pct: f32,
    pub cpu_max_pct: f32,
    pub cpu_temp_c: Option<f32>,
    pub gpu_util_pct: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub gpu_power_w: Option<f32>,
    #[serde(default)]
    pub gpu_clock_mhz: Option<u32>,
    pub vram_used_mb: Option<u64>,
    pub vram_total_mb: Option<u64>,
    pub ram_pct: f64,
    pub commit_pct: Option<f64>,
    pub disk_read_mbps: f64,
    pub disk_write_mbps: f64,
    pub game_cpu_pct: Option<f32>,
    pub game_ws_mb: Option<u64>,
    pub game_private_mb: Option<u64>,
    #[serde(default)]
    pub external_ram_leader_name: Option<String>,
    #[serde(default)]
    pub external_ram_leader_pid: Option<u32>,
    #[serde(default)]
    pub external_ram_leader_ws_mb: Option<u64>,
    #[serde(default)]
    pub sensor_statuses: SliceSensorStatuses,
    #[serde(default)]
    pub cpu_peak_thread_pct: Option<f32>,
    #[serde(default)]
    pub cpu_thread_count: Option<u16>,
    #[serde(default)]
    pub cpu_freq_avg_mhz: Option<u32>,
    #[serde(default)]
    pub ram_available_mb: Option<u64>,
    #[serde(default)]
    pub commit_total_mb: Option<u64>,
    #[serde(default)]
    pub commit_limit_mb: Option<u64>,
    #[serde(default)]
    pub page_faults_per_sec: Option<f64>,
    #[serde(default)]
    pub dxgi_process_vram_mb: Option<u64>,
    #[serde(default)]
    pub game_disk_read_kbps: Option<u64>,
    #[serde(default)]
    pub game_disk_write_kbps: Option<u64>,
    #[serde(default)]
    pub external_cpu_leader_name: Option<String>,
    #[serde(default)]
    pub external_cpu_leader_pid: Option<u32>,
    #[serde(default)]
    pub max_external_cpu_pct: Option<f32>,
    #[serde(default)]
    pub competing_process_count_mem: usize,
    #[serde(default)]
    pub max_nearest_distance_ms: Option<i64>,
    #[serde(default)]
    pub min_sample_timestamp_ms: Option<i64>,
    #[serde(default)]
    pub max_sample_timestamp_ms: Option<i64>,
    #[serde(default)]
    pub disk_avg_response_ms: Option<f64>,
    #[serde(default)]
    pub disk_queue_length: Option<f64>,
    #[serde(default)]
    pub external_disk_leader_name: Option<String>,
    #[serde(default)]
    pub external_disk_leader_pid: Option<u32>,
    #[serde(default)]
    pub external_disk_leader_read_kbps: Option<u64>,
    #[serde(default)]
    pub external_disk_leader_write_kbps: Option<u64>,
    #[serde(default)]
    pub external_disk_leader_exe_path: Option<String>,
}

/// Classification of a read-only background process detected competing with an active game session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BackgroundCulpritKind {
    BackgroundDownloadOrPatch,
    HighDiskIo,
    ConcurrentGpuOrRecorder,
    HighCpuUsage,
    HighRamUsage,
}

impl BackgroundCulpritKind {
    pub fn badge_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::BackgroundDownloadOrPatch, Language::English) => "Download / Patch",
            (Self::BackgroundDownloadOrPatch, Language::Arabic) => "تحميل / تحديث",
            (Self::HighDiskIo, Language::English) => "Disk I/O",
            (Self::HighDiskIo, Language::Arabic) => "نشاط قرص",
            (Self::ConcurrentGpuOrRecorder, Language::English) => "GPU / Recorder",
            (Self::ConcurrentGpuOrRecorder, Language::Arabic) => "تسجيل / طبقة GPU",
            (Self::HighCpuUsage, Language::English) => "High CPU",
            (Self::HighCpuUsage, Language::Arabic) => "استهلاك معالج",
            (Self::HighRamUsage, Language::English) => "High RAM",
            (Self::HighRamUsage, Language::Arabic) => "استهلاك ذاكرة",
        }
    }

    fn priority_rank(self) -> u8 {
        match self {
            Self::BackgroundDownloadOrPatch => 5,
            Self::HighDiskIo => 4,
            Self::ConcurrentGpuOrRecorder => 3,
            Self::HighCpuUsage => 2,
            Self::HighRamUsage => 1,
        }
    }
}

/// Lightweight, read-only attribution of a background process competing with gameplay
/// (e.g., Steam/Epic/Windows Update downloading or patching, high CPU browser/app, or OBS/recorder).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackgroundCulpritFinding {
    pub process_name: String,
    #[serde(default)]
    pub pid: u32,
    pub kind: BackgroundCulpritKind,
    /// Primary observed magnitude: MB/s for disk/download, CPU % for CPU/GPU-recorder, MB for RAM.
    #[serde(default)]
    pub peak_metric_value: f64,
    #[serde(default)]
    pub secondary_metric_value: Option<f64>,
    /// Number of confirmed stutter episodes that coincided with this culprit (`0` if session-level).
    #[serde(default)]
    pub correlated_episode_count: usize,
    pub summary_en: String,
    pub summary_ar: String,
}

impl BackgroundCulpritFinding {
    pub fn summary(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.summary_en,
            Language::Arabic => &self.summary_ar,
        }
    }

    pub fn build_localized_summaries(
        process_name: &str,
        kind: BackgroundCulpritKind,
        peak_metric_value: f64,
    ) -> (String, String) {
        match kind {
            BackgroundCulpritKind::BackgroundDownloadOrPatch => (
                format!(
                    "High background download/disk activity: {process_name} ({peak_metric_value:.1} MB/s)"
                ),
                format!(
                    "نشاط تحميل/قرص مرتفع في الخلفية: \u{2066}{process_name}\u{2069} (\u{2066}{peak_metric_value:.1} MB/s\u{2069})"
                ),
            ),
            BackgroundCulpritKind::HighDiskIo => (
                format!(
                    "High background disk activity: {process_name} ({peak_metric_value:.1} MB/s)"
                ),
                format!(
                    "نشاط قرص مرتفع في الخلفية: \u{2066}{process_name}\u{2069} (\u{2066}{peak_metric_value:.1} MB/s\u{2069})"
                ),
            ),
            BackgroundCulpritKind::ConcurrentGpuOrRecorder => (
                format!(
                    "Concurrent recorder/overlay GPU workload: {process_name} ({peak_metric_value:.1}% CPU)"
                ),
                format!(
                    "تطبيق تسجيل أو طبقة رسوميات نشط في الخلفية: \u{2066}{process_name}\u{2069} (\u{2066}{peak_metric_value:.1}% CPU\u{2069})"
                ),
            ),
            BackgroundCulpritKind::HighCpuUsage => (
                format!(
                    "High background CPU usage: {process_name} ({peak_metric_value:.1}% CPU)"
                ),
                format!(
                    "استهلاك معالج مرتفع في الخلفية: \u{2066}{process_name}\u{2069} (\u{2066}{peak_metric_value:.1}% CPU\u{2069})"
                ),
            ),
            BackgroundCulpritKind::HighRamUsage => (
                format!(
                    "High background RAM usage: {process_name} ({:.0} MB RAM)",
                    peak_metric_value
                ),
                format!(
                    "استهلاك ذاكرة مرتفع في الخلفية: \u{2066}{process_name}\u{2069} (\u{2066}{:.0} MB RAM\u{2069})",
                    peak_metric_value
                ),
            ),
        }
    }
}

fn is_ignored_system_pseudo_process(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "" | "system idle process" | "idle" | "memory compression" | "registry" | "secure system"
    )
}

/// Returns `true` for well-known game launchers, download managers, cloud sync tools,
/// and Windows Update/Servicing patchers whose heavy disk writes typically indicate
/// background downloads or patching during gameplay.
pub fn is_known_downloader_or_updater_process(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "steam.exe"
            | "steamservice.exe"
            | "steamwebhelper.exe"
            | "epicgameslauncher.exe"
            | "epicwebhelper.exe"
            | "battle.net.exe"
            | "agent.exe"
            | "eadesktop.exe"
            | "eabackgroundservice.exe"
            | "xboxpcapp.exe"
            | "gamingservices.exe"
            | "ubisoftconnect.exe"
            | "upc.exe"
            | "galaxyclient.exe"
            | "riotclientservices.exe"
            | "tiworker.exe"
            | "trustedinstaller.exe"
            | "mousocoreworker.exe"
            | "wuauclt.exe"
            | "usoclient.exe"
            | "msiexec.exe"
            | "qbittorrent.exe"
            | "utorrent.exe"
            | "idman.exe"
            | "aria2c.exe"
            | "onedrive.exe"
            | "dropbox.exe"
            | "googleupdate.exe"
            | "msmpeng.exe"
    )
}

/// Returns `true` for dedicated screen recorders, capture encoders, animated wallpaper engines,
/// and overlay tools known to compete for GPU/encoder/CPU cycles during gameplay.
pub fn is_known_gpu_or_recorder_process(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "obs64.exe"
            | "obs32.exe"
            | "streamlabs obs.exe"
            | "xsplit.core.exe"
            | "nvidia share.exe"
            | "nvidia overlay.exe"
            | "medal.exe"
            | "medalencoder.exe"
            | "overwolf.exe"
            | "steelseriesmoments.exe"
            | "wallpaper32.exe"
            | "wallpaper64.exe"
            | "lively.exe"
            | "amdow.exe"
    )
}

/// Detects significant non-game background culprits from a single `TelemetrySliceMetrics` window.
pub fn detect_background_culprits_for_slice(
    slice: &TelemetrySliceMetrics,
) -> Vec<BackgroundCulpritFinding> {
    let mut findings = Vec::new();

    // 1. Background download / patcher or heavy Disk I/O process
    if let Some(ref disk_name) = slice.external_disk_leader_name {
        if !is_ignored_system_pseudo_process(disk_name) {
            let total_kbps = slice
                .external_disk_leader_read_kbps
                .unwrap_or(0)
                .saturating_add(slice.external_disk_leader_write_kbps.unwrap_or(0));
            let total_mbps = total_kbps as f64 / 1024.0;
            let known_dl = is_known_downloader_or_updater_process(disk_name);
            let kind = if known_dl && total_mbps >= 5.0 {
                Some(BackgroundCulpritKind::BackgroundDownloadOrPatch)
            } else if total_mbps >= 15.0 {
                Some(BackgroundCulpritKind::HighDiskIo)
            } else {
                None
            };
            if let Some(kind) = kind {
                let (summary_en, summary_ar) = BackgroundCulpritFinding::build_localized_summaries(
                    disk_name, kind, total_mbps,
                );
                findings.push(BackgroundCulpritFinding {
                    process_name: disk_name.clone(),
                    pid: slice.external_disk_leader_pid.unwrap_or(0),
                    kind,
                    peak_metric_value: total_mbps,
                    secondary_metric_value: None,
                    correlated_episode_count: 0,
                    summary_en,
                    summary_ar,
                });
            }
        }
    }

    // 2. High background CPU usage or concurrent GPU/recorder workload
    if let (Some(ref cpu_name), Some(ext_cpu)) =
        (&slice.external_cpu_leader_name, slice.max_external_cpu_pct)
    {
        if !is_ignored_system_pseudo_process(cpu_name) && ext_cpu.is_finite() {
            let is_rec = is_known_gpu_or_recorder_process(cpu_name);
            let kind = if is_rec && ext_cpu >= 8.0 {
                Some(BackgroundCulpritKind::ConcurrentGpuOrRecorder)
            } else if ext_cpu >= 12.0 {
                Some(BackgroundCulpritKind::HighCpuUsage)
            } else {
                None
            };
            if let Some(kind) = kind {
                let val = ext_cpu as f64;
                let (summary_en, summary_ar) =
                    BackgroundCulpritFinding::build_localized_summaries(cpu_name, kind, val);
                findings.push(BackgroundCulpritFinding {
                    process_name: cpu_name.clone(),
                    pid: slice.external_cpu_leader_pid.unwrap_or(0),
                    kind,
                    peak_metric_value: val,
                    secondary_metric_value: None,
                    correlated_episode_count: 0,
                    summary_en,
                    summary_ar,
                });
            }
        }
    }

    // 3. Heavy background RAM contention
    if let (Some(ref ram_name), Some(ws_mb)) = (
        &slice.external_ram_leader_name,
        slice.external_ram_leader_ws_mb,
    ) {
        if !is_ignored_system_pseudo_process(ram_name)
            && ((ws_mb >= 2048 && slice.ram_pct >= 78.0) || ws_mb >= 3584)
        {
            let already_listed = findings
                .iter()
                .any(|f| f.process_name.eq_ignore_ascii_case(ram_name));
            if !already_listed {
                let val = ws_mb as f64;
                let (summary_en, summary_ar) = BackgroundCulpritFinding::build_localized_summaries(
                    ram_name,
                    BackgroundCulpritKind::HighRamUsage,
                    val,
                );
                findings.push(BackgroundCulpritFinding {
                    process_name: ram_name.clone(),
                    pid: slice.external_ram_leader_pid.unwrap_or(0),
                    kind: BackgroundCulpritKind::HighRamUsage,
                    peak_metric_value: val,
                    secondary_metric_value: Some(slice.ram_pct),
                    correlated_episode_count: 0,
                    summary_en,
                    summary_ar,
                });
            }
        }
    }

    findings
}

/// Aggregates and deduplicates background culprits across confirmed stutter episodes and
/// (optionally) full session telemetry frames, returning up to 5 highest-impact culprits.
pub fn aggregate_session_background_culprits(
    correlated_episodes: &[CorrelatedStutterEpisode],
    session_frames: &[TelemetryFrame],
    identity: Option<&TrackedGameIdentity>,
) -> Vec<BackgroundCulpritFinding> {
    let mut merged: std::collections::BTreeMap<
        (String, BackgroundCulpritKind),
        BackgroundCulpritFinding,
    > = std::collections::BTreeMap::new();

    let mut merge_finding = |finding: BackgroundCulpritFinding, from_episode: bool| {
        let key = (finding.process_name.to_ascii_lowercase(), finding.kind);
        match merged.entry(key) {
            std::collections::btree_map::Entry::Vacant(v) => {
                let mut item = finding;
                item.correlated_episode_count = usize::from(from_episode);
                v.insert(item);
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                let cur = o.get_mut();
                if from_episode {
                    cur.correlated_episode_count = cur.correlated_episode_count.saturating_add(1);
                }
                if finding.peak_metric_value > cur.peak_metric_value {
                    cur.peak_metric_value = finding.peak_metric_value;
                    cur.pid = finding.pid;
                    cur.secondary_metric_value = finding.secondary_metric_value;
                    let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                        &cur.process_name,
                        cur.kind,
                        cur.peak_metric_value,
                    );
                    cur.summary_en = en;
                    cur.summary_ar = ar;
                }
            }
        }
    };

    // 1. Confirmed gameplay stutter episodes carry highest causal correlation weight
    for ep in correlated_episodes {
        if !ep.episode.classification.is_confirmed_gameplay_stutter() {
            continue;
        }
        if let Some(ref dur) = ep.during {
            for f in detect_background_culprits_for_slice(dur) {
                merge_finding(f, true);
            }
        }
    }

    // 2. Session-wide telemetry frames catch background downloads/heavy apps active during gameplay
    // even when they happened between stutter windows or in lightweight summaries.
    if let Some(id) = identity {
        let self_pid = std::process::id();
        for frame in session_frames {
            let tot_ram = frame.memory.total_physical_mb.max(1) as f64;
            let ram_pct = (frame.memory.in_use_physical_mb as f64 / tot_ram) * 100.0;
            for p in &frame.top_processes {
                if p.pid == id.pid
                    || p.pid == self_pid
                    || p.name.eq_ignore_ascii_case(&id.name)
                    || is_ignored_system_pseudo_process(&p.name)
                {
                    continue;
                }
                let total_mbps = p.disk_read_kbps.saturating_add(p.disk_write_kbps) as f64 / 1024.0;
                if is_known_downloader_or_updater_process(&p.name) && total_mbps >= 5.0 {
                    let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                        &p.name,
                        BackgroundCulpritKind::BackgroundDownloadOrPatch,
                        total_mbps,
                    );
                    merge_finding(
                        BackgroundCulpritFinding {
                            process_name: p.name.clone(),
                            pid: p.pid,
                            kind: BackgroundCulpritKind::BackgroundDownloadOrPatch,
                            peak_metric_value: total_mbps,
                            secondary_metric_value: None,
                            correlated_episode_count: 0,
                            summary_en: en,
                            summary_ar: ar,
                        },
                        false,
                    );
                } else if total_mbps >= 20.0 {
                    let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                        &p.name,
                        BackgroundCulpritKind::HighDiskIo,
                        total_mbps,
                    );
                    merge_finding(
                        BackgroundCulpritFinding {
                            process_name: p.name.clone(),
                            pid: p.pid,
                            kind: BackgroundCulpritKind::HighDiskIo,
                            peak_metric_value: total_mbps,
                            secondary_metric_value: None,
                            correlated_episode_count: 0,
                            summary_en: en,
                            summary_ar: ar,
                        },
                        false,
                    );
                }

                if p.cpu_pct.is_finite() {
                    if is_known_gpu_or_recorder_process(&p.name) && p.cpu_pct >= 8.0 {
                        let val = p.cpu_pct as f64;
                        let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                            &p.name,
                            BackgroundCulpritKind::ConcurrentGpuOrRecorder,
                            val,
                        );
                        merge_finding(
                            BackgroundCulpritFinding {
                                process_name: p.name.clone(),
                                pid: p.pid,
                                kind: BackgroundCulpritKind::ConcurrentGpuOrRecorder,
                                peak_metric_value: val,
                                secondary_metric_value: None,
                                correlated_episode_count: 0,
                                summary_en: en,
                                summary_ar: ar,
                            },
                            false,
                        );
                    } else if p.cpu_pct >= 15.0 {
                        let val = p.cpu_pct as f64;
                        let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                            &p.name,
                            BackgroundCulpritKind::HighCpuUsage,
                            val,
                        );
                        merge_finding(
                            BackgroundCulpritFinding {
                                process_name: p.name.clone(),
                                pid: p.pid,
                                kind: BackgroundCulpritKind::HighCpuUsage,
                                peak_metric_value: val,
                                secondary_metric_value: None,
                                correlated_episode_count: 0,
                                summary_en: en,
                                summary_ar: ar,
                            },
                            false,
                        );
                    }
                }

                if (p.working_set_mb >= 2048 && ram_pct >= 80.0) || p.working_set_mb >= 4096 {
                    let val = p.working_set_mb as f64;
                    let (en, ar) = BackgroundCulpritFinding::build_localized_summaries(
                        &p.name,
                        BackgroundCulpritKind::HighRamUsage,
                        val,
                    );
                    merge_finding(
                        BackgroundCulpritFinding {
                            process_name: p.name.clone(),
                            pid: p.pid,
                            kind: BackgroundCulpritKind::HighRamUsage,
                            peak_metric_value: val,
                            secondary_metric_value: Some(ram_pct),
                            correlated_episode_count: 0,
                            summary_en: en,
                            summary_ar: ar,
                        },
                        false,
                    );
                }
            }
        }
    }

    let mut list: Vec<BackgroundCulpritFinding> = merged.into_values().collect();
    list.sort_by(|a, b| {
        (b.correlated_episode_count > 0)
            .cmp(&(a.correlated_episode_count > 0))
            .then_with(|| b.correlated_episode_count.cmp(&a.correlated_episode_count))
            .then_with(|| b.kind.priority_rank().cmp(&a.kind.priority_rank()))
            .then_with(|| b.peak_metric_value.total_cmp(&a.peak_metric_value))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
    list.truncate(5);
    list
}

pub fn summarize_telemetry_slice(
    frames: &[&TelemetryFrame],
    identity: &TrackedGameIdentity,
) -> Option<TelemetrySliceMetrics> {
    if frames.is_empty() {
        return None;
    }
    let n = frames.len() as f64;
    let cpu_avg = (frames.iter().map(|f| f.cpu_total_pct as f64).sum::<f64>() / n) as f32;
    let cpu_max = frames
        .iter()
        .map(|f| f.cpu_total_pct)
        .fold(0.0_f32, f32::max);

    let avg_opt_f32 = |vals: Vec<Option<f32>>| -> Option<f32> {
        let valid: Vec<f32> = vals.into_iter().flatten().collect();
        if valid.is_empty() {
            None
        } else {
            Some(valid.iter().sum::<f32>() / valid.len() as f32)
        }
    };
    let last_opt_u64 =
        |vals: Vec<Option<u64>>| -> Option<u64> { vals.into_iter().flatten().last() };

    let cpu_temp_c = avg_opt_f32(frames.iter().map(|f| f.cpu_temp_c.value).collect());
    let gpu_util_pct = avg_opt_f32(
        frames
            .iter()
            .map(|f| f.gpu.utilization_pct.value.map(|v| v as f32))
            .collect(),
    );
    let gpu_temp_c = avg_opt_f32(
        frames
            .iter()
            .map(|f| f.gpu.temperature_c.value.map(|v| v as f32))
            .collect(),
    );
    let gpu_power_w = avg_opt_f32(frames.iter().map(|f| f.gpu.power_draw_w.value).collect());
    let gpu_clock_vals: Vec<u32> = frames
        .iter()
        .filter_map(|f| f.gpu.core_clock_mhz.value)
        .collect();
    let gpu_clock_mhz = if gpu_clock_vals.is_empty() {
        None
    } else {
        let sum: u64 = gpu_clock_vals.iter().map(|&v| v as u64).sum();
        Some((sum / gpu_clock_vals.len() as u64) as u32)
    };
    let vram_used_mb = last_opt_u64(frames.iter().map(|f| f.gpu.vram_used_mb.value).collect());
    let vram_total_mb = last_opt_u64(frames.iter().map(|f| f.gpu.vram_total_mb.value).collect());

    let ram_pct = frames
        .iter()
        .map(|f| {
            let tot = f.memory.total_physical_mb.max(1) as f64;
            (f.memory.in_use_physical_mb as f64 / tot) * 100.0
        })
        .sum::<f64>()
        / n;

    let commits: Vec<f64> = frames
        .iter()
        .filter_map(|f| {
            let cur = f.memory.commit_total_mb.value?;
            let lim = f.memory.commit_limit_mb.value?;
            if lim > 0 {
                Some((cur as f64 / lim as f64) * 100.0)
            } else {
                None
            }
        })
        .collect();
    let commit_pct = if commits.is_empty() {
        None
    } else {
        Some(commits.iter().sum::<f64>() / commits.len() as f64)
    };

    let disk_read_mbps = frames.iter().map(|f| f.disk_total_read_mbps).sum::<f64>() / n;
    let disk_write_mbps = frames.iter().map(|f| f.disk_total_write_mbps).sum::<f64>() / n;

    let matching_procs: Vec<&ProcessTelemetry> = frames
        .iter()
        .filter_map(|f| {
            f.top_processes.iter().find(|p| {
                p.pid == identity.pid
                    && (identity.start_time_secs == 0
                        || p.start_time_secs == identity.start_time_secs)
                    && p.name.eq_ignore_ascii_case(&identity.name)
            })
        })
        .collect();

    let game_cpu_pct = if matching_procs.is_empty() {
        None
    } else {
        Some(matching_procs.iter().map(|p| p.cpu_pct).sum::<f32>() / matching_procs.len() as f32)
    };
    let game_ws_mb = matching_procs.last().map(|p| p.working_set_mb);
    let game_private_mb = matching_procs
        .iter()
        .filter_map(|p| p.private_bytes_mb.value)
        .next_back();

    let last_frame = frames.last().expect("frames non-empty");
    let self_pid = std::process::id();
    let is_external_proc = |p: &&ProcessTelemetry| -> bool {
        p.pid != identity.pid
            && p.pid != self_pid
            && !p.name.eq_ignore_ascii_case(&identity.name)
            && !is_ignored_system_pseudo_process(&p.name)
    };
    let external_ram_leader = frames
        .iter()
        .flat_map(|f| f.top_processes.iter())
        .filter(|p| is_external_proc(p) && p.working_set_mb > 0)
        .max_by_key(|p| p.working_set_mb);

    let sensor_statuses = SliceSensorStatuses {
        cpu_temp: if cpu_temp_c.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.cpu_temp_c.status
        },
        gpu_util: if gpu_util_pct.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.gpu.utilization_pct.status
        },
        gpu_temp: if gpu_temp_c.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.gpu.temperature_c.status
        },
        gpu_power: if gpu_power_w.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.gpu.power_draw_w.status
        },
        vram: if vram_used_mb.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.gpu.vram_used_mb.status
        },
        commit: if commit_pct.is_some() {
            SensorAvailability::Available
        } else {
            last_frame.memory.commit_total_mb.status
        },
        game_process_seen: !matching_procs.is_empty(),
        game_private: if game_private_mb.is_some() {
            SensorAvailability::Available
        } else if let Some(last_p) = matching_procs.last() {
            last_p.private_bytes_mb.status
        } else {
            SensorAvailability::TemporarilyUnavailable
        },
    };

    let cpu_peak_thread_pct = frames
        .iter()
        .flat_map(|f| f.cpu_per_core_pct.iter().copied())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .reduce(f32::max);
    let cpu_thread_count = frames
        .iter()
        .filter_map(|f| {
            let len = f.cpu_per_core_pct.len();
            if len > 0 {
                Some(len as u16)
            } else {
                None
            }
        })
        .max();
    let cpu_freq_vals: Vec<u64> = frames
        .iter()
        .map(|f| f.cpu_frequency_mhz)
        .filter(|&c| c > 0)
        .collect();
    let cpu_freq_avg_mhz = if cpu_freq_vals.is_empty() {
        None
    } else {
        Some((cpu_freq_vals.iter().sum::<u64>() / cpu_freq_vals.len() as u64) as u32)
    };
    let ram_available_mb = frames.iter().map(|f| f.memory.available_physical_mb).min();
    let commit_total_mb = last_opt_u64(
        frames
            .iter()
            .map(|f| f.memory.commit_total_mb.value)
            .collect(),
    );
    let commit_limit_mb = last_opt_u64(
        frames
            .iter()
            .map(|f| f.memory.commit_limit_mb.value)
            .collect(),
    );
    let pf_vals: Vec<f64> = frames
        .iter()
        .filter_map(|f| f.memory.page_faults_per_sec.value)
        .collect();
    let page_faults_per_sec = if pf_vals.is_empty() {
        None
    } else {
        Some(pf_vals.iter().sum::<f64>() / pf_vals.len() as f64)
    };
    let dxgi_process_vram_mb = last_opt_u64(
        frames
            .iter()
            .map(|f| f.gpu.dxgi_process_vram_mb.value)
            .collect(),
    );
    let game_disk_read_kbps = matching_procs.last().map(|p| p.disk_read_kbps);
    let game_disk_write_kbps = matching_procs.last().map(|p| p.disk_write_kbps);
    let external_cpu_leader = frames
        .iter()
        .flat_map(|f| f.top_processes.iter())
        .filter(|p| is_external_proc(p) && p.cpu_pct.is_finite() && p.cpu_pct > 0.0)
        .max_by(|a, b| a.cpu_pct.total_cmp(&b.cpu_pct));
    let external_disk_leader = frames
        .iter()
        .flat_map(|f| f.top_processes.iter())
        .filter(|p| is_external_proc(p) && p.disk_read_kbps.saturating_add(p.disk_write_kbps) > 0)
        .max_by_key(|p| p.disk_read_kbps.saturating_add(p.disk_write_kbps));
    let competing_process_count_mem = last_frame
        .top_processes
        .iter()
        .filter(|p| is_external_proc(p) && p.working_set_mb >= 1024)
        .count();
    let min_sample_timestamp_ms = frames.iter().map(|f| f.timestamp_unix_ms).min();
    let max_sample_timestamp_ms = frames.iter().map(|f| f.timestamp_unix_ms).max();

    Some(TelemetrySliceMetrics {
        sample_count: frames.len(),
        cpu_avg_pct: cpu_avg,
        cpu_max_pct: cpu_max,
        cpu_temp_c,
        gpu_util_pct,
        gpu_temp_c,
        gpu_power_w,
        gpu_clock_mhz,
        vram_used_mb,
        vram_total_mb,
        ram_pct,
        commit_pct,
        disk_read_mbps,
        disk_write_mbps,
        game_cpu_pct,
        game_ws_mb,
        game_private_mb,
        external_ram_leader_name: external_ram_leader.map(|p| p.name.clone()),
        external_ram_leader_pid: external_ram_leader.map(|p| p.pid),
        external_ram_leader_ws_mb: external_ram_leader.map(|p| p.working_set_mb),
        sensor_statuses,
        cpu_peak_thread_pct,
        cpu_thread_count,
        cpu_freq_avg_mhz,
        ram_available_mb,
        commit_total_mb,
        commit_limit_mb,
        page_faults_per_sec,
        dxgi_process_vram_mb,
        game_disk_read_kbps,
        game_disk_write_kbps,
        external_cpu_leader_name: external_cpu_leader.map(|p| p.name.clone()),
        external_cpu_leader_pid: external_cpu_leader.map(|p| p.pid),
        max_external_cpu_pct: external_cpu_leader.map(|p| p.cpu_pct),
        competing_process_count_mem,
        max_nearest_distance_ms: None,
        min_sample_timestamp_ms,
        max_sample_timestamp_ms,
        disk_avg_response_ms: None,
        disk_queue_length: None,
        external_disk_leader_name: external_disk_leader.map(|p| p.name.clone()),
        external_disk_leader_pid: external_disk_leader.map(|p| p.pid),
        external_disk_leader_read_kbps: external_disk_leader.map(|p| p.disk_read_kbps),
        external_disk_leader_write_kbps: external_disk_leader.map(|p| p.disk_write_kbps),
        external_disk_leader_exe_path: external_disk_leader
            .filter(|p| !p.exe_path.trim().is_empty())
            .map(|p| p.exe_path.clone()),
    })
}

/// Attaches measured PDH physical disk response latency (ms) and queue depth to a
/// telemetry slice using samples inside `[win_start_ms, win_end_ms]` (or nearest within
/// `±3_500 ms` only when none fell directly inside the window). Never fabricates readings.
pub fn attach_disk_latency_to_slice(
    slice: &mut TelemetrySliceMetrics,
    win_start_ms: i64,
    win_end_ms: i64,
    disk_samples: &[crate::windows::disk_latency::DiskLatencySample],
) {
    if disk_samples.is_empty() {
        return;
    }
    let mid_ms = (win_start_ms + win_end_ms) / 2;
    let mut in_window: Vec<&crate::windows::disk_latency::DiskLatencySample> = disk_samples
        .iter()
        .filter(|s| {
            s.status == SensorAvailability::Available
                && s.timestamp_unix_ms >= win_start_ms
                && s.timestamp_unix_ms <= win_end_ms
        })
        .collect();
    if in_window.is_empty() {
        if let Some(nearest) = disk_samples
            .iter()
            .filter(|s| {
                s.status == SensorAvailability::Available
                    && (s.timestamp_unix_ms - mid_ms).abs() <= 3_500
            })
            .min_by_key(|s| (s.timestamp_unix_ms - mid_ms).abs())
        {
            in_window.push(nearest);
        }
    }
    if in_window.is_empty() {
        return;
    }
    let lats: Vec<f64> = in_window.iter().filter_map(|s| s.avg_response_ms).collect();
    if !lats.is_empty() {
        slice.disk_avg_response_ms = Some(lats.iter().sum::<f64>() / lats.len() as f64);
    }
    let queues: Vec<f64> = in_window.iter().filter_map(|s| s.queue_length).collect();
    if !queues.is_empty() {
        slice.disk_queue_length = queues.into_iter().reduce(f64::max);
    }
}

/// Attaches aligned PDH disk latency/queue observations to correlated episodes and spikes.
pub fn attach_disk_latency_to_correlated(
    episodes: &mut [CorrelatedStutterEpisode],
    spikes: &mut [CorrelatedFrameSpike],
    disk_samples: &[crate::windows::disk_latency::DiskLatencySample],
) {
    if disk_samples.is_empty() {
        return;
    }
    for ep in episodes.iter_mut() {
        let Some(anchor_mid) = ep.estimated_unix_ms else {
            continue;
        };
        let dur_half = ((ep.episode.duration_ms.round() as i64) / 2).max(1);
        let ep_start = anchor_mid - dur_half;
        let ep_end = anchor_mid + dur_half;
        if let Some(ref mut b) = ep.before {
            attach_disk_latency_to_slice(b, ep_start - 5_000, ep_start - 500, disk_samples);
        }
        if let Some(ref mut d) = ep.during {
            attach_disk_latency_to_slice(d, ep_start - 1_500, ep_end + 1_500, disk_samples);
        }
        if let Some(ref mut a) = ep.after {
            attach_disk_latency_to_slice(a, ep_end + 500, ep_end + 5_000, disk_samples);
        }
    }
    for sp in spikes.iter_mut() {
        let Some(ts) = sp.estimated_unix_ms else {
            continue;
        };
        if let Some(ref mut m) = sp.metrics {
            attach_disk_latency_to_slice(m, ts - 2_500, ts + 2_500, disk_samples);
        }
        sp.cause_candidate = if matches!(
            sp.spike.focus_state,
            GameFocusState::Background | GameFocusState::TransitionCooldown
        ) {
            StutterCauseCandidate::InsufficientEvidence
        } else {
            classify_spike_cause_candidate(sp.status, sp.metrics.as_ref())
        };
    }
}

/// Extracts a bounded local frame-time & FPS trajectory around `center_time_s` (`±half_window_s`)
/// preserving peak frame times when downsampling.
pub fn extract_nearby_frame_samples(
    samples: &[FrameSample],
    center_time_s: f64,
    half_window_s: f64,
    max_points: usize,
) -> Vec<(f64, f64, f64)> {
    let win_start = (center_time_s - half_window_s).max(0.0);
    let win_end = center_time_s + half_window_s;
    let raw: Vec<(f64, f64, f64)> = samples
        .iter()
        .filter(|s| {
            s.time_s.is_finite()
                && s.frame_time_ms.is_finite()
                && s.frame_time_ms > 0.0
                && s.time_s >= win_start
                && s.time_s <= win_end
        })
        .map(|s| {
            (
                s.time_s,
                s.frame_time_ms,
                1000.0 / s.frame_time_ms.max(0.05),
            )
        })
        .collect();
    let cap = max_points.max(16);
    if raw.len() <= cap {
        return raw;
    }
    let step = raw.len() as f64 / cap as f64;
    let mut out = Vec::with_capacity(cap);
    for bucket in 0..cap {
        let start = (bucket as f64 * step).floor() as usize;
        let end = (((bucket + 1) as f64 * step).ceil() as usize).min(raw.len());
        if start < end {
            // Keep the highest frame_time_ms sample inside each bucket so spike peaks are never erased.
            if let Some(best) = raw[start..end]
                .iter()
                .max_by(|a, b| a.1.total_cmp(&b.1))
                .copied()
            {
                out.push(best);
            }
        }
    }
    out
}

fn classify_slice_window(
    all_frames: &[TelemetryFrame],
    slice_empty: bool,
    win_start: i64,
    win_end: i64,
) -> TelemetryWindowStatus {
    if !slice_empty {
        return TelemetryWindowStatus::SamplesAvailable;
    }
    if all_frames.is_empty() {
        return TelemetryWindowStatus::NoSamplesYet;
    }
    let has_earlier = all_frames.iter().any(|f| f.timestamp_unix_ms < win_start);
    let has_later = all_frames.iter().any(|f| f.timestamp_unix_ms > win_end);
    if has_earlier && has_later {
        TelemetryWindowStatus::RecordingGap
    } else {
        TelemetryWindowStatus::NoSamplesYet
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentSnapshotWindow {
    pub incident_timestamp_ms: i64,
    #[serde(default)]
    pub is_confirmed_incident: bool,
    #[serde(default)]
    pub is_manual_snapshot: bool,
    #[serde(default)]
    pub before_status: TelemetryWindowStatus,
    #[serde(default)]
    pub during_status: TelemetryWindowStatus,
    #[serde(default)]
    pub after_status: TelemetryWindowStatus,
    pub before: Option<TelemetrySliceMetrics>,
    pub during: Option<TelemetrySliceMetrics>,
    pub after: Option<TelemetrySliceMetrics>,
}

pub fn build_incident_inspector(
    frames: &[TelemetryFrame],
    identity: &TrackedGameIdentity,
    incident_ms: i64,
) -> IncidentSnapshotWindow {
    build_incident_inspector_with_mode(frames, identity, incident_ms, false, true)
}

pub fn build_incident_inspector_with_mode(
    frames: &[TelemetryFrame],
    identity: &TrackedGameIdentity,
    target_ms: i64,
    is_confirmed_incident: bool,
    is_manual_snapshot: bool,
) -> IncidentSnapshotWindow {
    let before_start = target_ms - 15_000;
    let before_end = target_ms - 2_000;
    let before_frames: Vec<&TelemetryFrame> = frames
        .iter()
        .filter(|f| f.timestamp_unix_ms >= before_start && f.timestamp_unix_ms < before_end)
        .collect();

    let during_start = target_ms - 2_500;
    let during_end = target_ms + 2_500;
    let mut during_frames: Vec<&TelemetryFrame> = frames
        .iter()
        .filter(|f| (f.timestamp_unix_ms - target_ms).abs() <= 2_500)
        .collect();
    if during_frames.is_empty() {
        if let Some(nearest) = frames
            .iter()
            .filter(|f| (f.timestamp_unix_ms - target_ms).abs() <= 10_000)
            .min_by_key(|f| (f.timestamp_unix_ms - target_ms).abs())
        {
            during_frames.push(nearest);
        }
    }

    let after_start = target_ms + 2_000;
    let after_end = target_ms + 15_000;
    let after_frames: Vec<&TelemetryFrame> = frames
        .iter()
        .filter(|f| f.timestamp_unix_ms > after_start && f.timestamp_unix_ms <= after_end)
        .collect();

    let before_status =
        classify_slice_window(frames, before_frames.is_empty(), before_start, before_end);
    let during_status =
        classify_slice_window(frames, during_frames.is_empty(), during_start, during_end);
    let after_status =
        classify_slice_window(frames, after_frames.is_empty(), after_start, after_end);

    IncidentSnapshotWindow {
        incident_timestamp_ms: target_ms,
        is_confirmed_incident,
        is_manual_snapshot,
        before_status,
        during_status,
        after_status,
        before: summarize_telemetry_slice(&before_frames, identity),
        during: summarize_telemetry_slice(&during_frames, identity),
        after: summarize_telemetry_slice(&after_frames, identity),
    }
}

/// Strictly bounded classification distinguishing confirmed crash/hang/TDR/OS events
/// from live telemetry, user-requested stops, clean/unlogged exits, and insufficient evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameCrashCategory {
    GameApplicationCrash,
    GameApplicationHang,
    GpuDriverResetTdr,
    FullOsFreezeOrUnexpectedReboot,
    ProcessExitedNoFaultLogged,
    StoppedByUserNoIncident,
    LiveMonitoringNoIncident,
    InsufficientEvidence,
}

impl GameCrashCategory {
    pub fn is_confirmed_or_supported_fault(self) -> bool {
        matches!(
            self,
            GameCrashCategory::GameApplicationCrash
                | GameCrashCategory::GameApplicationHang
                | GameCrashCategory::GpuDriverResetTdr
                | GameCrashCategory::FullOsFreezeOrUnexpectedReboot
        )
    }

    pub fn label(&self, lang: Language) -> &'static str {
        match (self, lang) {
            (GameCrashCategory::GameApplicationCrash, Language::English) => {
                "Game application crash (WER confirmed)"
            }
            (GameCrashCategory::GameApplicationCrash, Language::Arabic) => {
                "انهيار تطبيق اللعبة (مؤكد عبر WER)"
            }
            (GameCrashCategory::GameApplicationHang, Language::English) => {
                "Game application hang (Windows confirmed)"
            }
            (GameCrashCategory::GameApplicationHang, Language::Arabic) => {
                "توقف اللعبة عن الاستجابة (Hang)"
            }
            (GameCrashCategory::GpuDriverResetTdr, Language::English) => "GPU driver reset / TDR",
            (GameCrashCategory::GpuDriverResetTdr, Language::Arabic) => {
                "إعادة ضبط تعريف البطاقة الرسومية (TDR)"
            }
            (GameCrashCategory::FullOsFreezeOrUnexpectedReboot, Language::English) => {
                "Full OS freeze or unexpected reboot"
            }
            (GameCrashCategory::FullOsFreezeOrUnexpectedReboot, Language::Arabic) => {
                "تجمد كامل للنظام أو إعادة تشغيل مفاجئة"
            }
            (GameCrashCategory::ProcessExitedNoFaultLogged, Language::English) => {
                "Process Exited — No Confirmed Crash"
            }
            (GameCrashCategory::ProcessExitedNoFaultLogged, Language::Arabic) => {
                "انتهت العملية — لا يوجد انهيار مؤكد"
            }
            (GameCrashCategory::StoppedByUserNoIncident, Language::English) => {
                "Tracking stopped by user — no fault logged"
            }
            (GameCrashCategory::StoppedByUserNoIncident, Language::Arabic) => {
                "أوقف المستخدم التتبع — لا توجد أعطال مسجلة"
            }
            (GameCrashCategory::LiveMonitoringNoIncident, Language::English) => {
                "Live monitoring active — no incident detected"
            }
            (GameCrashCategory::LiveMonitoringNoIncident, Language::Arabic) => {
                "المراقبة الحية نشطة — لم يُرصد أي حادث"
            }
            (GameCrashCategory::InsufficientEvidence, Language::English) => "Insufficient evidence",
            (GameCrashCategory::InsufficientEvidence, Language::Arabic) => {
                "أدلة غير كافية للجزم بالسبب"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimelineEntryKind {
    SessionStart,
    FrameSpike,
    CorrelatedEvent,
    SessionEnd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameTimelineEntry {
    pub timestamp_unix_ms: i64,
    pub kind: TimelineEntryKind,
    pub title_en: String,
    pub title_ar: String,
    pub detail_en: String,
    pub detail_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EventSearchScope {
    pub window_start_unix_ms: i64,
    pub window_end_unix_ms: i64,
    pub channels_en: String,
    pub channels_ar: String,
    pub total_loaded_events: usize,
    pub events_in_window: usize,
    pub matched_events_count: usize,
    pub subset_limited: bool,
    pub oldest_loaded_ms: Option<i64>,
    pub newest_loaded_ms: Option<i64>,
    pub limit_note_en: String,
    pub limit_note_ar: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameCrashDiagnosis {
    pub category: GameCrashCategory,
    pub evidence_status: EvidenceStatus,
    /// Present ONLY when a confirmed/supported fault event occurred; `None` for telemetry-only,
    /// user-stopped, normal exit, or insufficient-evidence sessions.
    pub incident_timestamp_ms: Option<i64>,
    /// When a verified incident is backed by a WER Event 1001 record, keeps the WER report
    /// submission/logging timestamp (`TimeCreated`) separate from any verified dump incident time.
    #[serde(default)]
    pub wer_submission_timestamp_ms: Option<i64>,
    /// Number of WER Event 1001 records excluded because attached WATCHDOG/kernel dumps predate
    /// or fall outside this game session window.
    #[serde(default)]
    pub excluded_historical_wer_count: usize,
    #[serde(default)]
    pub has_confirmed_incident: bool,
    pub observed_en: Vec<String>,
    pub observed_ar: Vec<String>,
    pub cause_en: String,
    pub cause_ar: String,
    pub evidence_events: Vec<WindowsSystemEvent>,
    #[serde(default)]
    pub suspected_events: Vec<WindowsSystemEvent>,
    pub missing_evidence_en: Vec<String>,
    pub missing_evidence_ar: Vec<String>,
    pub inspector: Option<IncidentSnapshotWindow>,
    #[serde(default)]
    pub event_search_scope: EventSearchScope,
    #[serde(default)]
    pub timeline: Vec<GameTimelineEntry>,
    pub next_steps_en: Vec<String>,
    pub next_steps_ar: Vec<String>,
    #[serde(default)]
    pub stutter_diagnosis_report: Option<super::stutter_evidence::SessionStutterDiagnosisSummary>,
}

fn parse_pid_token(raw: &str) -> Option<u32> {
    let t = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok().filter(|&p| p > 0)
    } else {
        t.parse::<u32>().ok().filter(|&p| p > 0)
    }
}

fn extract_event_pid(ev: &WindowsSystemEvent) -> Option<u32> {
    for key in ["FaultingProcessId", "ProcessId", "ProcessID", "Pid", "PID"] {
        if let Some(val) = ev.event_data.get(key) {
            if let Some(pid) = parse_pid_token(val) {
                return Some(pid);
            }
        }
    }
    None
}

fn event_matches_game(ev: &WindowsSystemEvent, target: &TrackedGameIdentity) -> bool {
    let norm = |s: &str| -> String {
        let b = s.trim().rsplit(['\\', '/']).next().unwrap_or(s.trim());
        b.to_ascii_lowercase()
    };
    let target_name = norm(&target.name);
    let mut name_matched = false;
    if let Some(ev_proc) = classify::extract_event_target_process(ev) {
        if norm(&ev_proc) == target_name {
            name_matched = true;
        }
    }
    if !name_matched && !target.exe_path.is_empty() {
        let exe_lower = target.exe_path.to_ascii_lowercase();
        if ev.summary.to_ascii_lowercase().contains(&exe_lower)
            || ev
                .event_data
                .values()
                .any(|v| v.to_ascii_lowercase().contains(&exe_lower))
        {
            name_matched = true;
        }
    }
    if !name_matched {
        return false;
    }
    if target.pid != 0 {
        if let Some(ev_pid) = extract_event_pid(ev) {
            if ev_pid != target.pid {
                return false;
            }
        }
    }
    true
}

fn format_local_ts_short(unix_ms: i64) -> String {
    Local
        .timestamp_millis_opt(unix_ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| format!("{unix_ms} ms"))
}

fn wer_dump_outside_session_window(
    wer: &classify::WerReportAnalysis,
    window_start: i64,
    window_end: i64,
) -> Option<i64> {
    let dump_ts = wer.dump_incident_timestamp_ms?;
    // WATCHDOG-YYYYMMDD-HHMM filenames carry minute granularity, so allow 60s clock/rounding slack.
    if dump_ts < window_start - 60_000 || dump_ts > window_end + 60_000 {
        Some(dump_ts)
    } else {
        None
    }
}

fn telemetry_shows_gpu_or_process_disruption(
    frames: &[TelemetryFrame],
    identity: &TrackedGameIdentity,
    target_ms: i64,
) -> bool {
    let near: Vec<&TelemetryFrame> = frames
        .iter()
        .filter(|f| (f.timestamp_unix_ms - target_ms).abs() <= 45_000)
        .collect();
    if near.is_empty() {
        return false;
    }
    let before_gpu = near
        .iter()
        .filter(|f| f.timestamp_unix_ms <= target_ms)
        .filter_map(|f| f.gpu.utilization_pct.value)
        .max();
    let after_gpu = near
        .iter()
        .filter(|f| f.timestamp_unix_ms >= target_ms)
        .filter_map(|f| f.gpu.utilization_pct.value)
        .min();
    if let (Some(b), Some(a)) = (before_gpu, after_gpu) {
        if b >= 35 && a <= b.saturating_sub(25) {
            return true;
        }
    }
    let proc_cpu = |f: &TelemetryFrame| -> Option<f32> {
        f.top_processes
            .iter()
            .find(|p| p.pid == identity.pid || p.name.eq_ignore_ascii_case(&identity.name))
            .map(|p| p.cpu_pct)
    };
    let before_cpu = near
        .iter()
        .filter(|f| f.timestamp_unix_ms <= target_ms)
        .filter_map(|f| proc_cpu(f))
        .fold(None::<f32>, |acc, x| Some(acc.map_or(x, |m| m.max(x))));
    let after_cpu = near
        .iter()
        .filter(|f| f.timestamp_unix_ms >= target_ms)
        .filter_map(|f| proc_cpu(f))
        .fold(None::<f32>, |acc, x| Some(acc.map_or(x, |m| m.min(x))));
    if let (Some(b), Some(a)) = (before_cpu, after_cpu) {
        if b >= 15.0 && a <= b * 0.4 {
            return true;
        }
    }
    false
}

fn gpu_event_has_supporting_evidence(
    ev: &WindowsSystemEvent,
    effective_ts: i64,
    is_explicit_tdr: bool,
    session: &GameSession,
    anchor_end: i64,
    frames: &[TelemetryFrame],
    session_events: &[WindowsSystemEvent],
) -> bool {
    let near_game_crash_or_hang = session_events.iter().any(|other| {
        matches!(
            other.kind,
            EventKind::ApplicationCrash | EventKind::ApplicationHang
        ) && event_matches_game(other, &session.identity)
            && (other.timestamp_unix_ms - effective_ts).abs() <= 60_000
    });
    let disrupted =
        telemetry_shows_gpu_or_process_disruption(frames, &session.identity, effective_ts);
    let matches_proc = event_matches_game(ev, &session.identity);

    if matches_proc {
        return is_explicit_tdr || near_game_crash_or_hang || disrupted;
    }
    if !is_explicit_tdr {
        return false;
    }
    if near_game_crash_or_hang {
        return true;
    }
    if !session.stopped_by_user
        && effective_ts >= session.session_start_unix_ms - 5_000
        && effective_ts <= anchor_end + 15_000
        && disrupted
    {
        return true;
    }
    false
}

struct ExcludedWerRecord {
    wer_submission_ms: i64,
    dump_incident_ms: i64,
    dumps: Vec<String>,
    code: Option<String>,
}

/// Diagnoses a tracked game session with full forensic separation between live monitoring,
/// normal/unlogged process exit, and confirmed Windows crash/hang/TDR/OS events.
pub fn diagnose_game_session(
    session: &GameSession,
    frames: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
) -> GameCrashDiagnosis {
    diagnose_game_session_with_meta(session, frames, events, None)
}

pub fn diagnose_game_session_with_meta(
    session: &GameSession,
    frames: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    query_meta: Option<&WindowsEventQueryMetadata>,
) -> GameCrashDiagnosis {
    let latest_frame_ms = frames.iter().map(|f| f.timestamp_unix_ms).max();
    let window_start = session.session_start_unix_ms - 5_000;
    let anchor_end = session.ended_at_unix_ms.unwrap_or_else(|| {
        latest_frame_ms
            .map(|m| m.max(session.last_seen_unix_ms))
            .unwrap_or(session.last_seen_unix_ms)
    });
    // Allow 90s post-exit slack because WER 1001 / crash dumps often flush after exit.
    let window_end = anchor_end + 90_000;

    let session_events: Vec<WindowsSystemEvent> = events
        .iter()
        .filter(|e| e.timestamp_unix_ms >= window_start && e.timestamp_unix_ms <= window_end)
        .cloned()
        .collect();

    let mut os_crash_events: Vec<WindowsSystemEvent> = Vec::new();
    let mut gpu_tdr_events: Vec<(WindowsSystemEvent, i64, Option<i64>)> = Vec::new();
    let mut game_crash_events: Vec<(WindowsSystemEvent, i64, Option<i64>)> = Vec::new();
    let mut game_hang_events: Vec<(WindowsSystemEvent, i64, Option<i64>)> = Vec::new();
    let mut suspected_events: Vec<WindowsSystemEvent> = Vec::new();
    let mut historical_wer_ignored: Vec<ExcludedWerRecord> = Vec::new();
    let mut unlinked_lke_193_events: Vec<WindowsSystemEvent> = Vec::new();
    let mut uncorroborated_gpu_events: usize = 0;

    for ev in &session_events {
        let wer_opt = classify::analyze_wer_report(ev);
        if let Some(ref wer) = wer_opt {
            // Never attribute historical WATCHDOG / kernel dump records merely because WER
            // flushed/submitted their Event 1001 records during this game session.
            if let Some(dump_ts) = wer_dump_outside_session_window(wer, window_start, window_end) {
                historical_wer_ignored.push(ExcludedWerRecord {
                    wer_submission_ms: wer.wer_submission_timestamp_ms,
                    dump_incident_ms: dump_ts,
                    dumps: wer.referenced_dumps.clone(),
                    code: wer.live_kernel_code.clone(),
                });
                continue;
            }
            // LiveKernelEvent 193 is a diagnostic live dump (VIDEO_DXGKRNL_LIVEDUMP), NOT automatic
            // evidence of a GPU TDR or game crash.
            if wer.is_code_193_livedump {
                if event_matches_game(ev, &session.identity) {
                    suspected_events.push(ev.clone());
                } else {
                    unlinked_lke_193_events.push(ev.clone());
                }
                continue;
            }
        }

        if matches!(
            ev.kind,
            EventKind::BugCheckReport
                | EventKind::WheaFatal
                | EventKind::UnexpectedShutdownLog
                | EventKind::KernelPowerUnclean
        ) {
            os_crash_events.push(ev.clone());
        } else if matches!(
            ev.kind,
            EventKind::DisplayTimeout | EventKind::GpuDriverEvent
        ) || wer_opt.as_ref().is_some_and(|w| w.is_gpu_tdr_code)
        {
            let is_explicit_tdr = ev.kind == EventKind::DisplayTimeout
                || wer_opt.as_ref().is_some_and(|w| w.is_gpu_tdr_code);
            let effective_ts = wer_opt
                .as_ref()
                .and_then(|w| w.dump_incident_timestamp_ms)
                .unwrap_or(ev.timestamp_unix_ms);
            let wer_sub_ts = wer_opt.as_ref().map(|w| w.wer_submission_timestamp_ms);
            if gpu_event_has_supporting_evidence(
                ev,
                effective_ts,
                is_explicit_tdr,
                session,
                anchor_end,
                frames,
                &session_events,
            ) {
                gpu_tdr_events.push((ev.clone(), effective_ts, wer_sub_ts));
            } else {
                uncorroborated_gpu_events += 1;
                suspected_events.push(ev.clone());
            }
        } else if ev.kind == EventKind::ApplicationCrash
            && event_matches_game(ev, &session.identity)
        {
            game_crash_events.push((ev.clone(), ev.timestamp_unix_ms, None));
        } else if ev.kind == EventKind::ApplicationHang && event_matches_game(ev, &session.identity)
        {
            game_hang_events.push((ev.clone(), ev.timestamp_unix_ms, None));
        } else if ev.kind == EventKind::WerReport && event_matches_game(ev, &session.identity) {
            let effective_ts = wer_opt
                .as_ref()
                .and_then(|w| w.dump_incident_timestamp_ms)
                .unwrap_or(ev.timestamp_unix_ms);
            let wer_sub_ts = wer_opt
                .as_ref()
                .map(|w| w.wer_submission_timestamp_ms)
                .or(Some(ev.timestamp_unix_ms));
            let is_hang_wer = ev
                .event_data
                .values()
                .any(|v| v.to_ascii_lowercase().contains("apphang"))
                || ev.summary.to_ascii_lowercase().contains("apphang");
            if is_hang_wer {
                game_hang_events.push((ev.clone(), effective_ts, wer_sub_ts));
            } else {
                game_crash_events.push((ev.clone(), effective_ts, wer_sub_ts));
            }
        } else if matches!(
            ev.kind,
            EventKind::ResourceExhaustion | EventKind::StorageStall | EventKind::StorageError
        ) && (ev.kind != EventKind::ResourceExhaustion
            || event_matches_game(ev, &session.identity))
        {
            suspected_events.push(ev.clone());
        }
    }

    let (
        category,
        evidence_status,
        primary_events,
        incident_timestamp_ms,
        wer_submission_timestamp_ms,
        has_confirmed_incident,
    ) = if !os_crash_events.is_empty() {
        let has_verified_code = os_crash_events
            .iter()
            .any(|e| matches!(e.kind, EventKind::BugCheckReport | EventKind::WheaFatal));
        let ts = os_crash_events[0].timestamp_unix_ms;
        (
            GameCrashCategory::FullOsFreezeOrUnexpectedReboot,
            if has_verified_code {
                EvidenceStatus::VerifiedObservation
            } else {
                EvidenceStatus::SupportedHypothesis
            },
            os_crash_events,
            Some(ts),
            None,
            true,
        )
    } else if !gpu_tdr_events.is_empty() {
        let ts = gpu_tdr_events[0].1;
        let sub_ts = gpu_tdr_events[0].2;
        let evs = gpu_tdr_events.into_iter().map(|(e, _, _)| e).collect();
        (
            GameCrashCategory::GpuDriverResetTdr,
            EvidenceStatus::VerifiedObservation,
            evs,
            Some(ts),
            sub_ts,
            true,
        )
    } else if !game_crash_events.is_empty() {
        let ts = game_crash_events[0].1;
        let sub_ts = game_crash_events[0].2;
        let evs = game_crash_events.into_iter().map(|(e, _, _)| e).collect();
        (
            GameCrashCategory::GameApplicationCrash,
            EvidenceStatus::VerifiedObservation,
            evs,
            Some(ts),
            sub_ts,
            true,
        )
    } else if !game_hang_events.is_empty() {
        let ts = game_hang_events[0].1;
        let sub_ts = game_hang_events[0].2;
        let evs = game_hang_events.into_iter().map(|(e, _, _)| e).collect();
        (
            GameCrashCategory::GameApplicationHang,
            EvidenceStatus::VerifiedObservation,
            evs,
            Some(ts),
            sub_ts,
            true,
        )
    } else if session.is_active {
        // Telemetry-only live session: never fabricate a crash or incident timestamp.
        (
            GameCrashCategory::LiveMonitoringNoIncident,
            EvidenceStatus::VerifiedObservation,
            Vec::new(),
            None,
            None,
            false,
        )
    } else if session.stopped_by_user {
        (
            GameCrashCategory::StoppedByUserNoIncident,
            EvidenceStatus::VerifiedObservation,
            Vec::new(),
            None,
            None,
            false,
        )
    } else if session.observed_process_exit {
        // Never classify a crash merely because process disappeared or post-exit samples are absent.
        (
            GameCrashCategory::ProcessExitedNoFaultLogged,
            EvidenceStatus::InsufficientEvidence,
            Vec::new(),
            None,
            None,
            false,
        )
    } else {
        (
            GameCrashCategory::InsufficientEvidence,
            EvidenceStatus::InsufficientEvidence,
            Vec::new(),
            None,
            None,
            false,
        )
    };

    // Build inspector: confirmed incident inspector around verified event, or manual telemetry snapshot around latest/end frame.
    let inspector = if let Some(ev_ts) = incident_timestamp_ms {
        Some(build_incident_inspector_with_mode(
            frames,
            &session.identity,
            ev_ts,
            true,
            false,
        ))
    } else if !frames.is_empty() {
        let snap_ts = latest_frame_ms.unwrap_or(session.last_seen_unix_ms);
        Some(build_incident_inspector_with_mode(
            frames,
            &session.identity,
            snap_ts,
            false,
            true,
        ))
    } else {
        None
    };

    let oldest_loaded_ms = query_meta
        .and_then(|m| m.oldest_returned_ms)
        .or_else(|| events.iter().map(|e| e.timestamp_unix_ms).min());
    let newest_loaded_ms = query_meta
        .and_then(|m| m.newest_returned_ms)
        .or_else(|| events.iter().map(|e| e.timestamp_unix_ms).max());
    let subset_limited = query_meta.is_some_and(|m| {
        m.truncated_to_subset || m.oldest_returned_ms.is_some_and(|o| o > window_start)
    });
    let (limit_note_en, limit_note_ar) = if let Some(meta) = query_meta {
        if meta.timed_out {
            (
                format!(
                    "Subset limited: query timed out after scanning {} records (loaded {} of max {} requested)",
                    meta.total_scanned_records, meta.returned_count, meta.max_events_requested
                ),
                format!(
                    "نتائج محدودة بمهلة الاستعلام بعد مسح {} سجلاً (تم تحميل {} من حد أقصى {})",
                    meta.total_scanned_records, meta.returned_count, meta.max_events_requested
                ),
            )
        } else if meta.truncated_to_subset {
            (
                format!(
                    "Subset limited: newest {} events queried ({}/channel cap); older records in this window may not be loaded",
                    meta.returned_count, meta.per_channel_limit
                ),
                format!(
                    "نتائج جزئية (Subset): أحدث {} حدثاً فقط (حد {}/قناة)؛ قد لا تظهر أحداث أقدم ضمن نفس الفترة",
                    meta.returned_count, meta.per_channel_limit
                ),
            )
        } else if oldest_loaded_ms.is_some_and(|o| o > window_start) {
            (
                format!(
                    "Loaded {} events completely, though oldest event starts after session start",
                    meta.returned_count
                ),
                format!(
                    "تم تحميل {} حدثاً بالكامل لكن أقدم حدث متاح أحدث من بداية الجلسة",
                    meta.returned_count
                ),
            )
        } else {
            (
                format!(
                    "Complete targeted query ({} events returned across System & Application, limit {})",
                    meta.returned_count, meta.max_events_requested
                ),
                format!(
                    "استعلام مكتمل للسجلات المستهدفة ({} حدث عبر System و Application، الحد {})",
                    meta.returned_count, meta.max_events_requested
                ),
            )
        }
    } else if events.is_empty() {
        (
            "Event log buffer currently has 0 loaded events (not yet refreshed or no matching records)".into(),
            "ذاكرة الأحداث لا تحتوي على أحداث محملة حالياً (لم تُحدَّث أو لا توجد سجلات مطابقة)".into(),
        )
    } else {
        (
            format!(
                "Evaluated {} in-memory loaded events against target window (query truncation metadata unknown)",
                events.len()
            ),
            format!(
                "تم فحص {} حدثاً محملاً في الذاكرة ضمن نافذة الجلسة (بيانات الاقتطاع غير متوفرة)",
                events.len()
            ),
        )
    };

    let event_search_scope = EventSearchScope {
        window_start_unix_ms: window_start,
        window_end_unix_ms: window_end,
        channels_en: "System & Application (WER, AppError, AppHang, TDR, BugCheck, WHEA, KP41, Storage/RADAR)".into(),
        channels_ar: "سجلات System و Application (أخطاء WER، توقف AppHang، إعادة ضبط GPU TDR، BugCheck/WHEA، التخزين/الذاكرة)".into(),
        total_loaded_events: events.len(),
        events_in_window: session_events.len(),
        matched_events_count: primary_events.len() + suspected_events.len(),
        subset_limited,
        oldest_loaded_ms,
        newest_loaded_ms,
        limit_note_en,
        limit_note_ar,
    };

    let mut observed_en = Vec::new();
    let mut observed_ar = Vec::new();
    let mut missing_en = Vec::new();
    let mut missing_ar = Vec::new();
    let mut next_en = Vec::new();
    let mut next_ar = Vec::new();

    observed_en.push(format!(
        "Tracked target: {} (PID {}, start_time={})",
        session.identity.name, session.identity.pid, session.identity.start_time_secs
    ));
    observed_ar.push(format!(
        "العملية المراقبة: {} (PID {}, وقت البدء={})",
        session.identity.name, session.identity.pid, session.identity.start_time_secs
    ));

    if let Some(ref insp) = inspector {
        if let Some(ref d) = insp.during {
            let prefix_en = if insp.is_confirmed_incident {
                "Telemetry at incident"
            } else {
                "Latest snapshot telemetry"
            };
            let prefix_ar = if insp.is_confirmed_incident {
                "القراءات وقت الحدث"
            } else {
                "قراءات اللقطة الحالية"
            };
            observed_en.push(format!(
                "{prefix_en}: CPU {:.1}%, RAM {:.1}%{}{}",
                d.cpu_avg_pct,
                d.ram_pct,
                d.gpu_util_pct
                    .map(|u| format!(", GPU {:.1}%", u))
                    .unwrap_or_default(),
                d.gpu_temp_c
                    .map(|t| format!(" ({:.0}°C)", t))
                    .unwrap_or_default()
            ));
            observed_ar.push(format!(
                "{prefix_ar}: المعالج {:.1}%، الرام {:.1}%{}{}",
                d.cpu_avg_pct,
                d.ram_pct,
                d.gpu_util_pct
                    .map(|u| format!("، معالج الرسوميات {:.1}%", u))
                    .unwrap_or_default(),
                d.gpu_temp_c
                    .map(|t| format!(" ({:.0}°C)", t))
                    .unwrap_or_default()
            ));
            if d.cpu_temp_c.is_none() {
                missing_en.push(
                    "CPU package temperature sensor unavailable safely without kernel drivers"
                        .into(),
                );
                missing_ar.push("حرارة المعالج غير متاحة بأمان بدون تحميل تعريفات نواة".into());
            }
        } else if insp.during_status == TelemetryWindowStatus::RecordingGap {
            missing_en.push(
                "Recording Gap around target timestamp: telemetry history spans across a missing capture interval"
                    .into(),
            );
            missing_ar
                .push("فجوة تسجيل حول التوقيت المحدد: سجل القياسات يسبق ويتبع فجوة مفقودة".into());
        }
        if has_confirmed_incident && insp.after.is_none() {
            let gap_msg_en = match insp.after_status {
                TelemetryWindowStatus::RecordingGap => {
                    "Recording gap after incident: post-event telemetry missing inside interval"
                }
                _ => "No samples yet / no post-event telemetry recorded after incident",
            };
            let gap_msg_ar = match insp.after_status {
                TelemetryWindowStatus::RecordingGap => {
                    "فجوة تسجيل بعد الحدث: قراءات ما بعد الحدث مفقودة ضمن نافذة التسجيل"
                }
                _ => "لا توجد عينات بعد الحدث حتى الآن (أو توقف التتبع بعده مباشرة)",
            };
            missing_en.push(gap_msg_en.into());
            missing_ar.push(gap_msg_ar.into());
        }
    } else {
        missing_en.push("No samples yet: no telemetry frames have been recorded yet".into());
        missing_ar.push("لا توجد عينات بعد: لم تُسجّل إطارات قياس حتى الآن".into());
    }

    if subset_limited {
        missing_en.push(event_search_scope.limit_note_en.clone());
        missing_ar.push(event_search_scope.limit_note_ar.clone());
    }

    for ev in &primary_events {
        let mut suffix_en = String::new();
        let mut suffix_ar = String::new();
        if let Some(wer) = classify::analyze_wer_report(ev) {
            let sub_str = format_local_ts_short(wer.wer_submission_timestamp_ms);
            if let Some(dump_ts) = wer.dump_incident_timestamp_ms {
                let dump_str = format_local_ts_short(dump_ts);
                suffix_en = format!(" | Dump Time: {dump_str} (WER submitted: {sub_str})");
                suffix_ar = format!(" | وقت التفريغ: {dump_str} (توقيت تسجيل WER: {sub_str})");
            } else {
                suffix_en = format!(" | WER submission timestamp: {sub_str}");
                suffix_ar = format!(" | توقيت تسجيل WER: {sub_str}");
            }
        }
        observed_en.push(format!(
            "[{}] Event {} — {}{}",
            ev.provider_name, ev.event_id, ev.summary, suffix_en
        ));
        observed_ar.push(format!(
            "[{}] حدث {} — {}{}",
            ev.provider_name, ev.event_id, ev.summary, suffix_ar
        ));
    }
    for ev in &suspected_events {
        observed_en.push(format!(
            "Suspected contributing event: [{}] Event {} — {}",
            ev.provider_name, ev.event_id, ev.summary
        ));
        observed_ar.push(format!(
            "حدث مساهم مشتبه به: [{}] حدث {} — {}",
            ev.provider_name, ev.event_id, ev.summary
        ));
    }
    if !historical_wer_ignored.is_empty() {
        let sample_dumps: String = historical_wer_ignored
            .iter()
            .take(3)
            .map(|r| {
                let d_name = r
                    .dumps
                    .first()
                    .map(String::as_str)
                    .unwrap_or("historical.dmp");
                let code_part = r
                    .code
                    .as_deref()
                    .map(|c| format!("code {c}, "))
                    .unwrap_or_default();
                format!(
                    "{d_name} ({code_part}dump {} vs WER logged {})",
                    format_local_ts_short(r.dump_incident_ms),
                    format_local_ts_short(r.wer_submission_ms)
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        observed_en.push(format!(
            "Excluded {} historical WER Event 1001 record(s) written during this window whose attached dump timestamps predate this session: {}",
            historical_wer_ignored.len(),
            sample_dumps
        ));
        observed_ar.push(format!(
            "استُبعدت {} سجلات تاريخية من WER (الحدث 1001) رغم كتابتها أثناء الجلسة لأن طوابع ملفات التفريغ المرفقة أقدم من الجلسة: {}",
            historical_wer_ignored.len(),
            sample_dumps
        ));
        missing_en.push(
            "WER report submission timestamp (TimeCreated) reflects when Windows queued/logged the report, not when historical WATCHDOG dumps occurred; historical records were not attributed to the game."
                .into(),
        );
        missing_ar.push(
            "طابع تسجيل تقرير WER (TimeCreated) يعكس وقت معالجة السجل في ويندوز لا وقت حدوث تفريغات WATCHDOG القديمة؛ ولذلك لم تُنسب السجلات التاريخية إلى الجلسة."
                .into(),
        );
    }
    if !unlinked_lke_193_events.is_empty() {
        observed_en.push(format!(
            "Ignored {} uncorroborated WER LiveKernelEvent code 193 record(s) (diagnostic live dump — not proof of a GPU TDR or fault in {}).",
            unlinked_lke_193_events.len(),
            session.identity.name
        ));
        observed_ar.push(format!(
            "تم تجاهل {} سجل(ات) LiveKernelEvent بالرمز 193 بدون دليل ارتباط (تفريغ تشخيصي حي وليس دليلاً تلقائياً على TDR أو عطل في {}).",
            unlinked_lke_193_events.len(),
            session.identity.name
        ));
    }
    if uncorroborated_gpu_events > 0 {
        missing_en.push(format!(
            "{} GPU/Display event(s) occurred in the search window without process match, application crash, or telemetry disruption linking them to {} (kept as suspected only).",
            uncorroborated_gpu_events, session.identity.name
        ));
        missing_ar.push(format!(
            "رُصد {} حدث/أحداث تخص العرض أو البطاقة الرسومية دون ربط مباشر بعملية {} أو انهيار تطبيقي أو اضطراب قياس (أُدرجت كمشتبه بها فقط).",
            uncorroborated_gpu_events, session.identity.name
        ));
    }

    let (cause_en, cause_ar) = match category {
        GameCrashCategory::GameApplicationCrash => {
            next_en.push("Inspect Application Error EventData (ExceptionCode & FaultingModuleName) in Windows Event Analyzer.".into());
            next_en.push("Verify game files / disable overlays or third-party injectors temporarily to isolate module faults.".into());
            next_ar
                .push("راجع رمز الاستثناء واسم الوحدة المسببة للعطل داخل محلل أحداث ويندوز.".into());
            next_ar.push(
                "تحقق من سلامة ملفات اللعبة وأوقف البرامج المتداخلة (Overlays) مؤقتاً لعزل المشكلة."
                    .into(),
            );
            (
                format!(
                    "Windows logged a process-level crash specifically naming {} during this game session.",
                    session.identity.name
                ),
                format!(
                    "سجل نظام ويندوز انهياراً مباشراً في التطبيق يخص العملية {} خلال هذه الجلسة.",
                    session.identity.name
                ),
            )
        }
        GameCrashCategory::GameApplicationHang => {
            next_en.push("Check whether GPU utilization, VRAM exhaustion, or storage I/O stalls preceded the hang in the Before/During/After table.".into());
            next_ar.push("تحقق مما إذا كان امتلاء الذاكرة الرسومية أو توقف التخزين قد سبق التهنيج في جدول المقارنة.".into());
            (
                format!(
                    "Windows logged an Application Hang event matching {} while the session was active.",
                    session.identity.name
                ),
                format!(
                    "سجل ويندوز توقف التطبيق عن الاستجابة للعملية {} أثناء تشغيل الجلسة.",
                    session.identity.name
                ),
            )
        }
        GameCrashCategory::GpuDriverResetTdr => {
            next_en.push("Compare GPU temperature, power, and VRAM immediately before the TDR event; remove aggressive GPU overclocks.".into());
            next_ar.push("قارن حرارة واستهلاك الطاقة وذاكرة البطاقة قبل الحدث مباشرة، وأزل أي كسر سرعة غير مستقر.".into());
            (
                "Windows recorded a Display driver Timeout Detection and Recovery (TDR / LiveKernelEvent 141) event during the session.".into(),
                "رصد نظام ويندوز إعادة ضبط لتعريف البطاقة الرسومية (TDR / LiveKernelEvent 141) أثناء الجلسة.".into(),
            )
        }
        GameCrashCategory::FullOsFreezeOrUnexpectedReboot => {
            let only_kp41 = primary_events.iter().all(|e| {
                matches!(
                    e.kind,
                    EventKind::KernelPowerUnclean | EventKind::UnexpectedShutdownLog
                )
            });
            if only_kp41 {
                missing_en.push(
                    "Kernel-Power Event 41 confirms an unclean reboot ONLY; without BugCheck or WHEA data, hardware/PSU fault cannot be proven.".into(),
                );
                missing_ar.push(
                    "الحدث Kernel-Power 41 يثبت حدوث إعادة تشغيل مفاجئة فقط؛ وبدون سجل BugCheck أو WHEA لا يمكن الجزم بعطل مزود الطاقة (PSU) أو العتاد.".into(),
                );
            }
            next_en.push("Review BugCheck codes and WHEA events in Freeze & Crash Detective and check C:\\Windows\\Minidump if present.".into());
            next_ar.push("راجع رموز BugCheck وأحداث WHEA في محقق التجمد والانهيار، وتفحص مجلد Minidump إن وُجد.".into());
            (
                if only_kp41 {
                    "The Windows session ended unexpectedly (Kernel-Power 41 / EventLog 6008) during gameplay, but exact hardware vs driver root cause remains unconfirmed.".into()
                } else {
                    "System-level BugCheck / WHEA hardware failure was logged during this game session.".into()
                },
                if only_kp41 {
                    "توقفت جلسة ويندوز بشكل غير متوقع (Kernel-Power 41 / 6008) أثناء اللعب، ولكن السبب الجذري (عتاد أم تعريف) غير مؤكد لعدم وجود سجل BugCheck.".into()
                } else {
                    "تم تسجيل عطل نظام حرج (BugCheck / WHEA) على مستوى نظام التشغيل أثناء جلسة اللعب.".into()
                },
            )
        }
        GameCrashCategory::ProcessExitedNoFaultLogged => {
            missing_en.push(format!(
                "No current-session WER crash, Application Error/Hang, corroborated GPU TDR, or OS reboot event matched {} in the searched window. Process disappearance outside PC DETECTIVE X and missing post-exit telemetry do not confirm a crash, and exit intent cannot be assumed without a fault log.",
                session.identity.name
            ));
            missing_ar.push(format!(
                "لم يطابق العملية {} أي انهيار WER حالي أو خطأ تطبيق أو TDR مؤكد أو إعادة تشغيل في نافذة البحث. اختفاء العملية خارج التطبيق أو غياب القراءات اللاحقة لا يُثبت انهياراً ولا يفترض سبب الخروج.",
                session.identity.name
            ));
            next_en.push("Refresh Event Log to check delayed post-exit records; only investigate crash dumps if the exit was unintended.".into());
            next_ar.push("اضغط تحديث سجل الأحداث للتحقق من السجلات المتأخرة، ولا تفترض انهياراً إلا إذا كان الإغلاق غير مقصود.".into());
            (
                format!(
                    "{} (PID {}) exited outside PC DETECTIVE X, and searched Windows logs contain no confirmed crash, hang, GPU TDR, or reboot evidence for this session (exact exit reason unknown without a logged fault).",
                    session.identity.name, session.identity.pid
                ),
                format!(
                    "انتهت العملية {} (PID {}) خارج تطبيق PC DETECTIVE X، ولا تحتوي سجلات ويندوز المفحوصة على أي دليل انهيار أو توقف أو إعادة ضبط رسومية لهذه الجلسة (سبب الخروج الدقيق غير معروف بدون سجل عطل).",
                    session.identity.name, session.identity.pid
                ),
            )
        }
        GameCrashCategory::StoppedByUserNoIncident => {
            next_en.push("Select Track again when launching another test session, or inspect Manual Telemetry Snapshot below.".into());
            next_ar.push(
                "اختر تتبع العملية مجدداً عند بدء جلسة جديدة، أو استعرض لقطة القياس اليدوية أدناه."
                    .into(),
            );
            (
                "Tracking was stopped by the user; no crash, hang, GPU TDR, or OS fault event matched during the session.".into(),
                "تم إيقاف التتبع بطلب المستخدم؛ ولم يُرصد أي انهيار أو توقف أو إعادة ضبط رسومية خلال الجلسة.".into(),
            )
        }
        GameCrashCategory::LiveMonitoringNoIncident => {
            next_en.push("Use Manual Telemetry Snapshot or load a PresentMon CSV to inspect pacing while live telemetry continues normally.".into());
            next_ar.push("استخدم لقطة القياس اليدوية أو حمّل ملف PresentMon CSV لفحص سلاسة الإطارات أثناء استمرار اللعب بشكل طبيعي.".into());
            (
                format!(
                    "Live telemetry session active for {} — zero confirmed crash, hang, or GPU TDR incidents detected.",
                    session.identity.name
                ),
                format!(
                    "جلسة المراقبة الحية نشطة للعملية {} — لا توجد حوادث انهيار أو توقف أو إعادة ضبط رسومية مرصودة.",
                    session.identity.name
                ),
            )
        }
        GameCrashCategory::InsufficientEvidence => {
            missing_en.push(format!(
                "No process-matched crash/hang, GPU TDR, or OS reboot event occurred during {}'s session window.",
                session.identity.name
            ));
            missing_ar.push(format!(
                "لم يُسجل أي انهيار مطابق للعملية {} أو إعادة ضبط رسومية أو إعادة تشغيل للنظام خلال نافذة الجلسة.",
                session.identity.name
            ));
            next_en.push("Refresh Event Log or review Manual Telemetry Snapshot for CPU, GPU, and RAM behavior.".into());
            next_ar.push(
                "حدّث سجل الأحداث أو افحص لقطة القياس اليدوية لمراقبة سلوك المعالج والذاكرة.".into(),
            );
            (
                "No confirmed crash, hang, GPU TDR, or OS fault in telemetry and searched Windows logs.".into(),
                "لا توجد أدلة على انهيار أو توقف أو إعادة ضبط رسومية في القراءات أو السجلات المفحوصة.".into(),
            )
        }
    };

    let mut timeline = Vec::new();
    timeline.push(GameTimelineEntry {
        timestamp_unix_ms: session.session_start_unix_ms,
        kind: TimelineEntryKind::SessionStart,
        title_en: format!("Session Started: {}", session.identity.name),
        title_ar: format!("بدء تتبع الجلسة: {}", session.identity.name),
        detail_en: format!(
            "PID {} (start_time={})",
            session.identity.pid, session.identity.start_time_secs
        ),
        detail_ar: format!(
            "المعرف PID {} (وقت البدء={})",
            session.identity.pid, session.identity.start_time_secs
        ),
    });
    for ev in &primary_events {
        let wer = classify::analyze_wer_report(ev);
        let entry_ts = wer
            .as_ref()
            .and_then(|w| w.dump_incident_timestamp_ms)
            .unwrap_or(ev.timestamp_unix_ms);
        let (detail_en, detail_ar) = if let Some(ref w) = wer {
            let sub = format_local_ts_short(w.wer_submission_timestamp_ms);
            if let Some(d_ts) = w.dump_incident_timestamp_ms {
                let d_str = format_local_ts_short(d_ts);
                (
                    format!("{} (Dump: {d_str}; WER logged: {sub})", ev.summary),
                    format!("{} (التفريغ: {d_str}؛ تسجيل WER: {sub})", ev.summary),
                )
            } else {
                (
                    format!("{} (WER submitted: {sub})", ev.summary),
                    format!("{} (توقيت تسجيل WER: {sub})", ev.summary),
                )
            }
        } else {
            (ev.summary.clone(), ev.summary.clone())
        };
        timeline.push(GameTimelineEntry {
            timestamp_unix_ms: entry_ts,
            kind: TimelineEntryKind::CorrelatedEvent,
            title_en: format!("[{}] Event {}", ev.provider_name, ev.event_id),
            title_ar: format!("[{}] حدث {}", ev.provider_name, ev.event_id),
            detail_en,
            detail_ar,
        });
    }
    for ev in &suspected_events {
        timeline.push(GameTimelineEntry {
            timestamp_unix_ms: ev.timestamp_unix_ms,
            kind: TimelineEntryKind::CorrelatedEvent,
            title_en: format!("Suspected: [{}] Event {}", ev.provider_name, ev.event_id),
            title_ar: format!("مشتبه به: [{}] حدث {}", ev.provider_name, ev.event_id),
            detail_en: ev.summary.clone(),
            detail_ar: ev.summary.clone(),
        });
    }
    if let Some(ended_ms) = session.ended_at_unix_ms {
        let (end_title_en, end_title_ar, end_detail_en, end_detail_ar) = if session.stopped_by_user
        {
            (
                "Tracking Stopped by User".into(),
                "تم إيقاف التتبع يدوياً".into(),
                format!("Monitoring stopped on {}", session.identity.name),
                format!("أُوقف تتبع العملية {} بطلب المستخدم", session.identity.name),
            )
        } else if session.observed_process_exit {
            let matched = !primary_events.is_empty();
            (
                if matched {
                    "Process Exited (Correlated Event Found)"
                } else {
                    "Process Exited — No Confirmed Crash"
                }
                .into(),
                if matched {
                    "انتهت العملية (مع رصد حدث مرتبط)"
                } else {
                    "انتهت العملية — لا يوجد انهيار مؤكد"
                }
                .into(),
                format!(
                    "PID {} left process list{}",
                    session.identity.pid,
                    if matched {
                        ""
                    } else {
                        " outside PC DETECTIVE X — no confirmed fault logged (exit reason unknown)"
                    }
                ),
                format!(
                    "خرجت العملية PID {} من قائمة المهام{}",
                    session.identity.pid,
                    if matched {
                        ""
                    } else {
                        " خارج التطبيق — لا يوجد عطل مؤكد مسجل (سبب الخروج غير معروف)"
                    }
                ),
            )
        } else {
            (
                "Session Ended".into(),
                "انتهاء الجلسة".into(),
                session.identity.name.clone(),
                session.identity.name.clone(),
            )
        };
        timeline.push(GameTimelineEntry {
            timestamp_unix_ms: ended_ms,
            kind: TimelineEntryKind::SessionEnd,
            title_en: end_title_en,
            title_ar: end_title_ar,
            detail_en: end_detail_en,
            detail_ar: end_detail_ar,
        });
    }
    timeline.sort_by_key(|t| t.timestamp_unix_ms);

    GameCrashDiagnosis {
        category,
        evidence_status,
        incident_timestamp_ms,
        wer_submission_timestamp_ms,
        excluded_historical_wer_count: historical_wer_ignored.len(),
        has_confirmed_incident,
        observed_en,
        observed_ar,
        cause_en,
        cause_ar,
        evidence_events: primary_events,
        suspected_events,
        missing_evidence_en: missing_en,
        missing_evidence_ar: missing_ar,
        inspector,
        event_search_scope,
        timeline,
        next_steps_en: next_en,
        next_steps_ar: next_ar,
        stutter_diagnosis_report: None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameSessionSummary {
    pub duration_ms: i64,
    pub verified_incidents_count: usize,
    pub verified_incident_notes_en: Vec<String>,
    pub verified_incident_notes_ar: Vec<String>,
    pub suspected_issues_count: usize,
    pub suspected_issue_notes_en: Vec<String>,
    pub suspected_issue_notes_ar: Vec<String>,
    /// Populated ONLY when a real PresentMon CSV capture is loaded. Never synthesized.
    pub detected_frametime_spikes: Option<usize>,
    pub max_frametime_spike_ms: Option<f64>,
    pub gpu_temp_latest_c: Option<f32>,
    pub gpu_temp_avg_c: Option<f32>,
    pub gpu_temp_max_c: Option<f32>,
    pub gpu_temp_status: SensorAvailability,
    pub ram_latest_used_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub ram_peak_pct: Option<f64>,
    pub vram_latest_used_mb: Option<u64>,
    pub vram_total_mb: Option<u64>,
    pub vram_peak_pct: Option<f64>,
    pub vram_status: SensorAvailability,
    pub missing_evidence_en: Vec<String>,
    pub missing_evidence_ar: Vec<String>,
}

pub fn build_game_session_summary(
    session: &GameSession,
    frames: &[TelemetryFrame],
    diagnosis: &GameCrashDiagnosis,
    frame_capture: &FrameCaptureStatus,
    now_ms: i64,
) -> GameSessionSummary {
    let sess_end = if session.is_active {
        now_ms
    } else {
        session
            .ended_at_unix_ms
            .unwrap_or(session.last_seen_unix_ms)
    };
    let sess_frames: Vec<&TelemetryFrame> = frames
        .iter()
        .filter(|f| {
            f.timestamp_unix_ms >= session.session_start_unix_ms - 5_000
                && f.timestamp_unix_ms <= sess_end + 5_000
        })
        .collect();
    let sample_slice: Vec<&TelemetryFrame> = if sess_frames.is_empty() {
        frames.iter().collect()
    } else {
        sess_frames
    };

    let mut verified_notes_en = Vec::new();
    let mut verified_notes_ar = Vec::new();
    let verified_count = if diagnosis.has_confirmed_incident
        && diagnosis.evidence_status == EvidenceStatus::VerifiedObservation
    {
        for ev in &diagnosis.evidence_events {
            verified_notes_en.push(format!(
                "[{}] Event {}: {}",
                ev.provider_name, ev.event_id, ev.summary
            ));
            verified_notes_ar.push(format!(
                "[{}] حدث {}: {}",
                ev.provider_name, ev.event_id, ev.summary
            ));
        }
        diagnosis.evidence_events.len().max(1)
    } else {
        0
    };

    let mut suspected_notes_en = Vec::new();
    let mut suspected_notes_ar = Vec::new();
    if diagnosis.has_confirmed_incident
        && diagnosis.evidence_status == EvidenceStatus::SupportedHypothesis
    {
        suspected_notes_en.push(diagnosis.cause_en.clone());
        suspected_notes_ar.push(diagnosis.cause_ar.clone());
    }
    for ev in &diagnosis.suspected_events {
        suspected_notes_en.push(format!(
            "[{}] Event {}: {}",
            ev.provider_name, ev.event_id, ev.summary
        ));
        suspected_notes_ar.push(format!(
            "[{}] حدث {}: {}",
            ev.provider_name, ev.event_id, ev.summary
        ));
    }

    let (detected_frametime_spikes, max_frametime_spike_ms) = match frame_capture {
        FrameCaptureStatus::Available { summary, .. } => {
            let fg_spikes: Vec<&FrameSpikeEvent> = summary
                .spikes
                .iter()
                .filter(|s| !is_non_gameplay_spike(s, &summary.stutter_episodes))
                .collect();
            let max_ms = fg_spikes
                .iter()
                .map(|s| s.frame_time_ms)
                .fold(0.0_f64, f64::max);
            if !fg_spikes.is_empty() && summary.confirmed_focused_stutter_count > 0 {
                suspected_notes_en.push(format!(
                    "{} frametime spikes captured in PresentMon CSV (max {:.1} ms)",
                    fg_spikes.len(),
                    max_ms
                ));
                suspected_notes_ar.push(format!(
                    "تم رصد {} قفزة في زمن الإطار بملف PresentMon (الحد الأقصى {:.1} ms)",
                    fg_spikes.len(),
                    max_ms
                ));
            }
            (
                Some(fg_spikes.len()),
                (!fg_spikes.is_empty()).then_some(max_ms),
            )
        }
        FrameCaptureStatus::Unavailable(_) => (None, None),
    };

    let gpu_temps: Vec<f32> = sample_slice
        .iter()
        .filter_map(|f| f.gpu.temperature_c.value.map(|v| v as f32))
        .collect();
    let gpu_temp_latest_c = gpu_temps.last().copied();
    let gpu_temp_avg_c = if gpu_temps.is_empty() {
        None
    } else {
        Some(gpu_temps.iter().sum::<f32>() / gpu_temps.len() as f32)
    };
    let gpu_temp_max_c = gpu_temps.iter().copied().reduce(f32::max);
    let gpu_temp_status = if gpu_temp_latest_c.is_some() {
        SensorAvailability::Available
    } else {
        sample_slice
            .last()
            .map(|f| f.gpu.temperature_c.status)
            .unwrap_or(SensorAvailability::UnsupportedByHardware)
    };

    let ram_latest = sample_slice
        .last()
        .map(|f| (f.memory.in_use_physical_mb, f.memory.total_physical_mb));
    let ram_peak_pct = sample_slice
        .iter()
        .map(|f| {
            (f.memory.in_use_physical_mb as f64 / f.memory.total_physical_mb.max(1) as f64) * 100.0
        })
        .reduce(f64::max);
    if ram_peak_pct.is_some_and(|p| p >= 92.0) {
        let p = ram_peak_pct.unwrap();
        suspected_notes_en.push(format!("High physical RAM usage during session ({p:.1}%)"));
        suspected_notes_ar.push(format!(
            "استهلاك مرتفع للذاكرة العشوائية خلال الجلسة ({p:.1}%)"
        ));
    }

    let vram_latest_used_mb = sample_slice
        .iter()
        .filter_map(|f| f.gpu.vram_used_mb.value)
        .next_back();
    let vram_total_mb = sample_slice
        .iter()
        .filter_map(|f| f.gpu.vram_total_mb.value)
        .next_back();
    let vram_peak_pct = sample_slice
        .iter()
        .filter_map(|f| {
            let u = f.gpu.vram_used_mb.value?;
            let t = f.gpu.vram_total_mb.value?;
            if t > 0 {
                Some((u as f64 / t as f64) * 100.0)
            } else {
                None
            }
        })
        .reduce(f64::max);
    let vram_status = if vram_latest_used_mb.is_some() {
        SensorAvailability::Available
    } else {
        sample_slice
            .last()
            .map(|f| f.gpu.vram_used_mb.status)
            .unwrap_or(SensorAvailability::UnsupportedByHardware)
    };
    if vram_peak_pct.is_some_and(|p| p >= 92.0) {
        let p = vram_peak_pct.unwrap();
        suspected_notes_en.push(format!("Near-capacity GPU VRAM pressure ({p:.1}%)"));
        suspected_notes_ar.push(format!(
            "ضغط مرتفع على ذاكرة البطاقة الرسومية VRAM ({p:.1}%)"
        ));
    }

    let mut missing_en = diagnosis.missing_evidence_en.clone();
    let mut missing_ar = diagnosis.missing_evidence_ar.clone();
    if detected_frametime_spikes.is_none() {
        missing_en.push("No real PresentMon FPS CSV loaded (frametime spikes unavailable)".into());
        missing_ar.push("لم يُحمّل ملف PresentMon CSV حقيقي (قفزات الإطار غير متاحة)".into());
    }
    if gpu_temp_status != SensorAvailability::Available
        && !missing_en.iter().any(|s| s.contains("GPU temp"))
    {
        missing_en.push("GPU temperature sensor unavailable".into());
        missing_ar.push("حساس حرارة البطاقة الرسومية غير متاح".into());
    }
    if vram_status != SensorAvailability::Available {
        missing_en.push("GPU VRAM usage sensor unavailable".into());
        missing_ar.push("حساس استهلاك ذاكرة البطاقة VRAM غير متاح".into());
    }

    GameSessionSummary {
        duration_ms: session.duration_ms(now_ms),
        verified_incidents_count: verified_count,
        verified_incident_notes_en: verified_notes_en,
        verified_incident_notes_ar: verified_notes_ar,
        suspected_issues_count: suspected_notes_en.len(),
        suspected_issue_notes_en: suspected_notes_en,
        suspected_issue_notes_ar: suspected_notes_ar,
        detected_frametime_spikes,
        max_frametime_spike_ms,
        gpu_temp_latest_c,
        gpu_temp_avg_c,
        gpu_temp_max_c,
        gpu_temp_status,
        ram_latest_used_mb: ram_latest.map(|r| r.0),
        ram_total_mb: ram_latest.map(|r| r.1),
        ram_peak_pct,
        vram_latest_used_mb,
        vram_total_mb,
        vram_peak_pct,
        vram_status,
        missing_evidence_en: missing_en,
        missing_evidence_ar: missing_ar,
    }
}

/// Checks overall CPU temperature telemetry honesty across a slice of frames so the Game Detective UI
/// never fabricates a temperature when hardware/OS blocks safe sensor access.
pub fn session_cpu_temp_availability(frames: &[&TelemetryFrame]) -> SensorAvailability {
    if let Some(f) = frames.last() {
        if f.cpu_temp_c.value.is_some() {
            return SensorAvailability::Available;
        }
        return f.cpu_temp_c.status;
    }
    SensorAvailability::UnsupportedByHardware
}

#[derive(Debug, Default)]
pub struct GameSessionStatsCache {
    pub last_csv_mtime_secs: Option<u64>,
    pub per_mode_notes: HashMap<String, String>,
}

// =============================================================================
// V6.3 — External Official PresentMon Console Live FPS & Streaming Provider
// =============================================================================

pub const OFFICIAL_PRESENTMON_GITHUB_URL: &str = "https://github.com/GameTechDev/PresentMon";
pub const MAX_LIVE_FRAME_SAMPLES: usize = 36_000;
const MAX_PROVIDER_BINARY_SCAN_BYTES: u64 = 128 * 1024 * 1024;
const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

static NEXT_CAPTURE_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LiveCaptureState {
    #[default]
    Disabled,
    ProviderMissing,
    Ready,
    Starting,
    Capturing,
    Stopping,
    Stopped,
    AccessDenied,
    Unsupported,
    Error,
}

impl LiveCaptureState {
    pub fn is_active_pipeline(self) -> bool {
        matches!(
            self,
            LiveCaptureState::Starting | LiveCaptureState::Capturing | LiveCaptureState::Stopping
        )
    }

    pub fn badge(self, lang: Language) -> &'static str {
        match (self, lang) {
            (LiveCaptureState::Disabled, Language::English) => "Disabled",
            (LiveCaptureState::Disabled, Language::Arabic) => "معطّل",
            (LiveCaptureState::ProviderMissing, Language::English) => "ProviderMissing",
            (LiveCaptureState::ProviderMissing, Language::Arabic) => "المزود مفقود",
            (LiveCaptureState::Ready, Language::English) => "Ready",
            (LiveCaptureState::Ready, Language::Arabic) => "جاهز",
            (LiveCaptureState::Starting, Language::English) => "Starting",
            (LiveCaptureState::Starting, Language::Arabic) => "جارٍ البدء",
            (LiveCaptureState::Capturing, Language::English) => "Capturing",
            (LiveCaptureState::Capturing, Language::Arabic) => "قيد الالتقاط الحي",
            (LiveCaptureState::Stopping, Language::English) => "Stopping",
            (LiveCaptureState::Stopping, Language::Arabic) => "جارٍ الإيقاف",
            (LiveCaptureState::Stopped, Language::English) => "Stopped",
            (LiveCaptureState::Stopped, Language::Arabic) => "متوقف",
            (LiveCaptureState::AccessDenied, Language::English) => "AccessDenied",
            (LiveCaptureState::AccessDenied, Language::Arabic) => "صلاحيات غير كافية",
            (LiveCaptureState::Unsupported, Language::English) => "Unsupported",
            (LiveCaptureState::Unsupported, Language::Arabic) => "غير مدعوم",
            (LiveCaptureState::Error, Language::English) => "Error",
            (LiveCaptureState::Error, Language::Arabic) => "خطأ",
        }
    }

    pub fn localized_description(self, detail: &str, lang: Language) -> String {
        let localized_detail = localize_live_capture_detail(detail, lang);
        let suffix_en = if localized_detail.is_empty() {
            String::new()
        } else {
            format!(" — {localized_detail}")
        };
        let suffix_ar = if localized_detail.is_empty() {
            String::new()
        } else {
            format!(" — {localized_detail}")
        };
        match (self, lang) {
            (LiveCaptureState::Disabled, Language::English) => format!(
                "Live PresentMon capture is disabled (OFF by default or blocked in Safe Mode){suffix_en}"
            ),
            (LiveCaptureState::Disabled, Language::Arabic) => format!(
                "الالتقاط الحي عبر PresentMon معطّل (متوقف افتراضياً أو محظور في الوضع الآمن){suffix_ar}"
            ),
            (LiveCaptureState::ProviderMissing, Language::English) => format!(
                "PresentMon console executable not found. Select a trusted local binary from {OFFICIAL_PRESENTMON_GITHUB_URL}{suffix_en}"
            ),
            (LiveCaptureState::ProviderMissing, Language::Arabic) => format!(
                "لم يتم العثور على ملف PresentMon التنفيذي. اختر ملفاً موثوقاً من {OFFICIAL_PRESENTMON_GITHUB_URL}{suffix_ar}"
            ),
            (LiveCaptureState::Ready, Language::English) => {
                format!("Validated PresentMon provider ready for live FPS capture{suffix_en}")
            }
            (LiveCaptureState::Ready, Language::Arabic) => {
                format!("تم التحقق من مزود PresentMon وهو جاهز لالتقاط FPS الحي{suffix_ar}")
            }
            (LiveCaptureState::Starting, Language::English) => {
                format!("Starting owned PresentMon capture process...{suffix_en}")
            }
            (LiveCaptureState::Starting, Language::Arabic) => {
                format!("جارٍ تشغيل عملية التقاط PresentMon...{suffix_ar}")
            }
            (LiveCaptureState::Capturing, Language::English) => {
                format!("Streaming live frame timings from PresentMon stdout CSV{suffix_en}")
            }
            (LiveCaptureState::Capturing, Language::Arabic) => {
                format!("يتم بث أزمنة الإطارات الحية من مخرجات PresentMon{suffix_ar}")
            }
            (LiveCaptureState::Stopping, Language::English) => {
                format!("Stopping owned PresentMon child process...{suffix_en}")
            }
            (LiveCaptureState::Stopping, Language::Arabic) => {
                format!("جارٍ إيقاف عملية PresentMon التابعة...{suffix_ar}")
            }
            (LiveCaptureState::Stopped, Language::English) => {
                format!("Live capture stopped cleanly{suffix_en}")
            }
            (LiveCaptureState::Stopped, Language::Arabic) => {
                format!("توقف الالتقاط الحي بشكل نظيف{suffix_ar}")
            }
            (LiveCaptureState::AccessDenied, Language::English) => format!(
                "Standard-user live FPS permission is not active in this Windows session yet. Click \"Start Live FPS Now (No Restart)\" to capture immediately, or complete One-Time Permission Setup for silent zero-UAC recording after your next sign-in.{suffix_en}"
            ),
            (LiveCaptureState::AccessDenied, Language::Arabic) => format!(
                "صلاحية قياس الإطارات للمستخدم العادي غير نشطة في هذه الجلسة بعد. اضغط «بدء قياس الفريمات الآن (بدون إعادة تشغيل)» للقياس فوراً، أو أكمل إعداد الصلاحية لمرة واحدة للتسجيل الصامت بدون UAC بعد إعادة الدخول القادمة.{suffix_ar}"
            ),
            (LiveCaptureState::Unsupported, Language::English) => format!(
                "Unsupported binary: executable does not expose required PresentMon console capture options (--process_id / --output_stdout){suffix_en}"
            ),
            (LiveCaptureState::Unsupported, Language::Arabic) => format!(
                "ملف غير مدعوم: الملف التنفيذي لا يدعم خيارات التقاط PresentMon المطلوبة (--process_id / --output_stdout){suffix_ar}"
            ),
            (LiveCaptureState::Error, Language::English) => {
                format!("Live capture error{suffix_en}")
            }
            (LiveCaptureState::Error, Language::Arabic) => {
                format!("حدث خطأ أثناء الالتقاط الحي{suffix_ar}")
            }
        }
    }
}

fn localize_live_capture_detail(detail: &str, lang: Language) -> String {
    let trimmed = detail.trim();
    if trimmed.is_empty() || lang == Language::English {
        return trimmed.to_owned();
    }
    match trimmed {
        "Configure PresentMon executable path" => "حدّد مسار ملف PresentMon التنفيذي".to_owned(),
        "Disabled by Safe Mode" => "معطّل بواسطة الوضع الآمن".to_owned(),
        "Blocked by Safe Mode" => "محظور بواسطة الوضع الآمن".to_owned(),
        "Enable live PresentMon capture opt-in first" => {
            "فعّل خيار الالتقاط الحي عبر PresentMon أولاً".to_owned()
        }
        "Select an active running game process before starting live capture" => {
            "اختر عملية لعبة قيد التشغيل قبل بدء الالتقاط الحي".to_owned()
        }
        "Stopped cleanly by user" => "تم الإيقاف بشكل نظيف بواسطة المستخدم".to_owned(),
        _ => {
            if let Some(rest) = trimmed.strip_prefix("Not found: ") {
                format!("غير موجود: {rest}")
            } else if trimmed.starts_with("No trusted PresentMon binary found")
                || trimmed.starts_with("No trusted PresentMon executable found")
            {
                String::new()
            } else {
                trimmed.to_owned()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PresentMonProviderInfo {
    pub path: PathBuf,
    pub version: Option<String>,
    #[serde(skip)]
    pub validated_sha256: String,
    pub file_size_bytes: u64,
    pub supports_stdout_csv: bool,
    pub supports_process_id: bool,
    pub supports_no_console_stats: bool,
    pub supports_terminate_on_proc_exit: bool,
    pub supports_session_name: bool,
    pub supports_terminate_existing_session: bool,
    pub is_valid: bool,
    #[serde(default)]
    pub is_bundled: bool,
    #[serde(default)]
    pub is_official_v2: bool,
}

impl PresentMonProviderInfo {
    pub fn ready_label(&self, lang: Language) -> String {
        if !self.is_valid {
            return match lang {
                Language::English => "PresentMon — Unavailable".to_owned(),
                Language::Arabic => "PresentMon — غير متاح".to_owned(),
            };
        }
        let ver = self.version.as_deref().unwrap_or("CLI");
        let short_ver = if ver.starts_with("2.6") { "2.6.0" } else { ver };
        match lang {
            Language::English => format!("PresentMon {short_ver} — Ready"),
            Language::Arabic => format!("PresentMon {short_ver} — جاهز"),
        }
    }

    pub fn localized_summary(&self, lang: Language) -> String {
        let ver = self.version.as_deref().unwrap_or("unknown");
        let origin = match (self.is_bundled, self.is_official_v2, lang) {
            (true, true, Language::English) => "Bundled Official 2.x",
            (true, true, Language::Arabic) => "رسمي مدمج 2.x",
            (true, false, Language::English) => "Bundled",
            (true, false, Language::Arabic) => "مدمج",
            (false, true, Language::English) => "Official 2.x",
            (false, true, Language::Arabic) => "رسمي 2.x",
            (false, false, Language::English) => "External",
            (false, false, Language::Arabic) => "خارجي",
        };
        match lang {
            Language::English => format!(
                "PresentMon v{ver} ({origin}, {:.2} MiB) — flags: --process_id, --output_stdout{}{}",
                self.file_size_bytes as f64 / (1024.0 * 1024.0),
                if self.supports_terminate_on_proc_exit {
                    ", --terminate_on_proc_exit"
                } else {
                    ""
                },
                if self.supports_session_name {
                    ", --session_name"
                } else {
                    ""
                }
            ),
            Language::Arabic => format!(
                "PresentMon إصدار {ver} ({origin}، {:.2} MiB) — يدعم: --process_id و --output_stdout{}{}",
                self.file_size_bytes as f64 / (1024.0 * 1024.0),
                if self.supports_terminate_on_proc_exit {
                    " و --terminate_on_proc_exit"
                } else {
                    ""
                },
                if self.supports_session_name {
                    " و --session_name"
                } else {
                    ""
                }
            ),
        }
    }
}

fn parse_dotted_version_bytes(slice: &[u8], stride: usize) -> Option<String> {
    let mut s = String::new();
    let mut i = 0usize;
    while i < slice.len() && s.len() < 24 {
        if stride == 2 && (i + 1 >= slice.len() || slice[i + 1] != 0) {
            break;
        }
        let b = slice[i];
        if b.is_ascii_digit() || b == b'.' {
            s.push(b as char);
            i += stride;
        } else {
            break;
        }
    }
    let trimmed = s.trim_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 2 && parts.len() <= 4 && parts.iter().all(|p| !p.is_empty()) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

fn extract_presentmon_embedded_version(bytes: &[u8]) -> Option<String> {
    for prefix in [b"PresentMon-".as_slice(), b"PresentMon ".as_slice()] {
        for (idx, w) in bytes.windows(prefix.len()).enumerate() {
            if w == prefix {
                if let Some(ver) =
                    parse_dotted_version_bytes(&bytes[idx + prefix.len()..bytes.len()], 1)
                {
                    if ver.starts_with("2.") {
                        return Some(ver);
                    }
                }
            }
        }
    }
    // Check UTF-16LE "PresentMon " / "PresentMon-"
    for prefix_ascii in ["PresentMon ", "PresentMon-"] {
        let mut wide = Vec::with_capacity(prefix_ascii.len() * 2);
        for b in prefix_ascii.bytes() {
            wide.push(b);
            wide.push(0);
        }
        for (idx, w) in bytes.windows(wide.len()).enumerate() {
            if w == wide.as_slice() {
                if let Some(ver) =
                    parse_dotted_version_bytes(&bytes[idx + wide.len()..bytes.len()], 2)
                {
                    if ver.starts_with("2.") {
                        return Some(ver);
                    }
                }
            }
        }
    }
    None
}

/// Extracts PE `VS_FIXEDFILEINFO` FileVersion (`major.minor.build.revision`), or falls back to
/// embedded PresentMon 2.x version strings (since official PresentMon 2.6.0 omits `VS_FIXEDFILEINFO`),
/// without launching the external binary.
pub fn extract_pe_file_version(bytes: &[u8]) -> Option<String> {
    // VS_FIXEDFILEINFO dwSignature = 0xFEEF04BD (little-endian: BD 04 EF FE)
    let needle = [0xBD_u8, 0x04, 0xEF, 0xFE];
    for pos in (0..bytes.len().saturating_sub(52)).step_by(2) {
        if bytes[pos..pos + 4] == needle {
            let struc_ver = u32::from_le_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            if struc_ver == 0x0001_0000 {
                let ms = u32::from_le_bytes([
                    bytes[pos + 8],
                    bytes[pos + 9],
                    bytes[pos + 10],
                    bytes[pos + 11],
                ]);
                let ls = u32::from_le_bytes([
                    bytes[pos + 12],
                    bytes[pos + 13],
                    bytes[pos + 14],
                    bytes[pos + 15],
                ]);
                let major = ms >> 16;
                let minor = ms & 0xFFFF;
                let build = ls >> 16;
                let rev = ls & 0xFFFF;
                return Some(format!("{major}.{minor}.{build}.{rev}"));
            }
        }
    }
    extract_presentmon_embedded_version(bytes)
}

fn contains_ascii_or_utf16le(haystack: &[u8], needle: &str) -> bool {
    let ascii = needle.as_bytes();
    if !ascii.is_empty() && haystack.windows(ascii.len()).any(|w| w == ascii) {
        return true;
    }
    let mut wide = Vec::with_capacity(ascii.len() * 2);
    for &b in ascii {
        wide.push(b);
        wide.push(0);
    }
    !wide.is_empty() && haystack.windows(wide.len()).any(|w| w == wide.as_slice())
}

fn is_bundled_presentmon_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains(r"\tools\presentmon\") || lower.contains("/tools/presentmon/") {
        return true;
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if path.starts_with(exe_dir.join("tools"))
                || path.starts_with(exe_dir.join("PresentMon"))
            {
                return true;
            }
        }
    }
    false
}

// Only app-relative bundled locations are eligible for unattended discovery.
// Cargo's target/{debug,release}[/deps] layout also supports source-tree tests.
pub fn discover_presentmon_candidates() -> Vec<PathBuf> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    let bundled = Path::new("tools/PresentMon/PresentMon-2.6.0-x64.exe");
    let mut candidates = vec![dir.join(bundled)];
    let profile = if dir.ends_with("deps") {
        dir.parent().unwrap_or(dir)
    } else {
        dir
    };
    if (profile.ends_with("release") || profile.ends_with("debug"))
        && profile.parent().is_some_and(|p| p.ends_with("target"))
    {
        if let Some(root) = profile.ancestors().nth(2) {
            candidates.push(root.join(bundled));
        }
    }
    candidates.retain(|p| p.is_file());
    candidates
}

const BUNDLED_PRESENTMON_SHA256: &str = pcdx_optimizer::fps_stream::BUNDLED_PRESENTMON_SHA256;

/// Validates a configured PresentMon console binary statically (including PE `PE\0\0` and x86_64
/// machine architecture `0x8664` verification) without executing or elevating it.
pub fn validate_presentmon_provider(
    path: &Path,
) -> Result<PresentMonProviderInfo, (LiveCaptureState, String)> {
    let trimmed = path.to_string_lossy().trim().to_owned();
    if trimmed.is_empty() {
        return Err((
            LiveCaptureState::ProviderMissing,
            "No PresentMon executable path configured".to_owned(),
        ));
    }

    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err((
                LiveCaptureState::ProviderMissing,
                format!("Executable not found at {}", path.display()),
            ));
        }
        Err(e) => {
            return Err((LiveCaptureState::Error, e.to_string()));
        }
    };

    if !meta.is_file() {
        return Err((
            LiveCaptureState::Unsupported,
            format!("Path is not a regular file: {}", path.display()),
        ));
    }

    if !path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err((
            LiveCaptureState::Unsupported,
            "Provider path must point to a Windows .exe executable".to_owned(),
        ));
    }

    if meta.len() > MAX_PROVIDER_BINARY_SCAN_BYTES || meta.len() < 64 {
        return Err((
            LiveCaptureState::Unsupported,
            format!(
                "Executable size ({} bytes) is outside valid range",
                meta.len()
            ),
        ));
    }

    let bytes = std::fs::read(path).map_err(|e| (LiveCaptureState::Error, e.to_string()))?;
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err((
            LiveCaptureState::Unsupported,
            "Selected file is not a valid Windows PE executable".to_owned(),
        ));
    }

    let e_lfanew =
        u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if e_lfanew.saturating_add(6) > bytes.len() || &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err((
            LiveCaptureState::Unsupported,
            "Selected file does not contain a valid PE COFF header".to_owned(),
        ));
    }
    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
    if machine != 0x8664 {
        return Err((
            LiveCaptureState::Unsupported,
            format!(
                "Unsupported PE architecture 0x{machine:04X}; 64-bit x86_64 executable required"
            ),
        ));
    }

    let has_metrics = contains_ascii_or_utf16le(&bytes, "MsBetweenPresents")
        || contains_ascii_or_utf16le(&bytes, "FrameTime");
    let supports_stdout_csv = contains_ascii_or_utf16le(&bytes, "output_stdout");
    let supports_process_id = contains_ascii_or_utf16le(&bytes, "process_id");
    let supports_no_console_stats = contains_ascii_or_utf16le(&bytes, "no_console_stats");
    let supports_terminate_on_proc_exit =
        contains_ascii_or_utf16le(&bytes, "terminate_on_proc_exit");
    let supports_session_name = contains_ascii_or_utf16le(&bytes, "session_name");
    let supports_terminate_existing_session =
        contains_ascii_or_utf16le(&bytes, "terminate_existing_session");

    if !(has_metrics && supports_stdout_csv && supports_process_id) {
        return Err((
            LiveCaptureState::Unsupported,
            format!(
                "{} does not expose PresentMon CSV/stdout CLI markers",
                path.display()
            ),
        ));
    }

    let version = extract_pe_file_version(&bytes);
    let is_official_v2 = version.as_deref().is_some_and(|v| v.starts_with("2."))
        || contains_ascii_or_utf16le(&bytes, "v2_metrics")
        || contains_ascii_or_utf16le(&bytes, "PresentMon 2.");
    let validated_sha256 = pcdx_recovery::crypto::sha256_hex(&bytes);
    let is_bundled = is_bundled_presentmon_path(path)
        && validated_sha256.eq_ignore_ascii_case(BUNDLED_PRESENTMON_SHA256);

    Ok(PresentMonProviderInfo {
        path: path.to_path_buf(),
        validated_sha256,
        version,
        file_size_bytes: meta.len(),
        supports_stdout_csv,
        supports_process_id,
        supports_no_console_stats,
        supports_terminate_on_proc_exit,
        supports_session_name,
        supports_terminate_existing_session,
        is_valid: true,
        is_bundled,
        is_official_v2,
    })
}

/// Resolves the best PresentMon provider: honors an explicit user-configured path first; otherwise
/// auto-selects bundled/discovered official PresentMon 2.x before any legacy 1.x copy.
pub fn select_best_presentmon_provider(
    explicit_user_path: &str,
) -> Result<PresentMonProviderInfo, (LiveCaptureState, String)> {
    select_best_presentmon_provider_from(explicit_user_path, &discover_presentmon_candidates())
}

pub fn select_best_presentmon_provider_from(
    explicit_user_path: &str,
    candidates: &[PathBuf],
) -> Result<PresentMonProviderInfo, (LiveCaptureState, String)> {
    let trimmed = explicit_user_path.trim();
    if !trimmed.is_empty() {
        return validate_presentmon_provider(Path::new(trimmed));
    }

    let mut best: Option<PresentMonProviderInfo> = None;
    let mut last_err: Option<(LiveCaptureState, String)> = None;
    for cand in candidates {
        match validate_presentmon_provider(cand) {
            Ok(info)
                if !info
                    .validated_sha256
                    .eq_ignore_ascii_case(BUNDLED_PRESENTMON_SHA256) =>
            {
                last_err = Some((LiveCaptureState::Unsupported, "Unverified automatic PresentMon provider / لم يتم التحقق من ملف PresentMon المكتشف".into()));
            }
            Ok(info) => {
                let score = (
                    info.is_official_v2,
                    info.is_bundled,
                    info.supports_terminate_on_proc_exit,
                    info.supports_session_name,
                );
                let replace = best.as_ref().is_none_or(|cur| {
                    let cur_score = (
                        cur.is_official_v2,
                        cur.is_bundled,
                        cur.supports_terminate_on_proc_exit,
                        cur.supports_session_name,
                    );
                    score > cur_score
                });
                if replace {
                    best = Some(info);
                }
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
    }

    if let Some(info) = best {
        Ok(info)
    } else {
        Err(last_err.unwrap_or((
            LiveCaptureState::ProviderMissing,
            "No bundled or installed PresentMon executable found".to_owned(),
        )))
    }
}

/// Builds conservative, scoped PresentMon CLI arguments targeting ONLY `target_pid` and an owned `session_name`.
/// Never passes `--restart_as_admin`.
pub fn build_presentmon_command_args(
    info: &PresentMonProviderInfo,
    target_pid: u32,
    session_name: &str,
) -> Vec<String> {
    let mut args = vec![
        "--process_id".to_owned(),
        target_pid.to_string(),
        "--output_stdout".to_owned(),
    ];
    if info.supports_no_console_stats {
        args.push("--no_console_stats".to_owned());
    }
    if info.supports_terminate_on_proc_exit {
        args.push("--terminate_on_proc_exit".to_owned());
    }
    if info.supports_session_name && !session_name.trim().is_empty() {
        args.push("--session_name".to_owned());
        args.push(session_name.to_owned());
    }
    args
}

#[derive(Debug, Clone)]
pub struct LivePresentMonStreamParser {
    target: TrackedGameIdentity,
    partial_line_buf: String,
    header_detected: bool,
    cols: PresentMonCsvColumns,
    first_time_offset_s: Option<f64>,
    elapsed_accum_s: f64,
    pub swap_filter: SwapChainFilterState,
    pub has_dropped_column: bool,
    pub rows_accepted: usize,
    pub malformed_rows_skipped: usize,
    pub target_filtered_out: usize,
}

impl LivePresentMonStreamParser {
    pub fn new(target: TrackedGameIdentity) -> Self {
        Self {
            target,
            partial_line_buf: String::new(),
            header_detected: false,
            cols: PresentMonCsvColumns::default(),
            first_time_offset_s: None,
            elapsed_accum_s: 0.0,
            swap_filter: SwapChainFilterState::default(),
            has_dropped_column: false,
            rows_accepted: 0,
            malformed_rows_skipped: 0,
            target_filtered_out: 0,
        }
    }

    pub fn header_detected(&self) -> bool {
        self.header_detected
    }

    /// Feeds an arbitrary chunk (which may split lines across read boundaries) and returns accepted frames.
    pub fn push_chunk(&mut self, chunk: &str) -> Vec<FrameSample> {
        let mut out = Vec::new();
        for ch in chunk.chars() {
            if ch == '\n' {
                let line = std::mem::take(&mut self.partial_line_buf);
                if let Some(sample) = self.push_line(&line) {
                    out.push(sample);
                }
            } else if ch != '\r' && self.partial_line_buf.len() < 64 * 1024 {
                self.partial_line_buf.push(ch);
            }
        }
        out
    }

    /// Flushes any trailing line on EOF.
    pub fn finish_eof(&mut self) -> Option<FrameSample> {
        if self.partial_line_buf.trim().is_empty() {
            self.partial_line_buf.clear();
            return None;
        }
        let line = std::mem::take(&mut self.partial_line_buf);
        self.push_line(&line)
    }

    pub fn push_line(&mut self, raw_line: &str) -> Option<FrameSample> {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            return None;
        }

        if !self.header_detected {
            let lower = line.to_ascii_lowercase();
            if lower.contains("msbetweenpresents")
                || lower.contains("frametime")
                || lower.contains("msbetweenappstart")
            {
                self.cols = PresentMonCsvColumns::from_header_line(line);
                if self.cols.idx_ft_ms.is_some() {
                    self.header_detected = true;
                }
            }
            return None;
        }

        let fields = split_csv_row(line);
        let get = |idx: Option<usize>| -> Option<&str> {
            idx.and_then(|i| fields.get(i))
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        };

        let Some(ft_str) = get(self.cols.idx_ft_ms) else {
            self.malformed_rows_skipped += 1;
            return None;
        };
        let Ok(ft_ms) = ft_str.parse::<f64>() else {
            self.malformed_rows_skipped += 1;
            return None;
        };
        if !ft_ms.is_finite() || ft_ms <= 0.05 || ft_ms > 60_000.0 {
            self.malformed_rows_skipped += 1;
            return None;
        }

        let application = get(self.cols.idx_app)
            .unwrap_or(&self.target.name)
            .to_owned();
        let process_id = get(self.cols.idx_pid).and_then(|v| v.parse::<u32>().ok());
        // If header includes PID column, verify strictly when PID != 0; reject wrong processes
        if self.cols.idx_pid.is_some() && process_id.is_none() {
            self.malformed_rows_skipped += 1;
            return None;
        }
        if !matches_target_process(&self.target, &application, process_id) {
            self.target_filtered_out += 1;
            return None;
        }

        let rel_time_s = if let Some(ts_str) = get(self.cols.idx_time_s) {
            let Ok(t_s) = ts_str.parse::<f64>() else {
                self.malformed_rows_skipped += 1;
                return None;
            };
            if !t_s.is_finite() || t_s < 0.0 {
                self.malformed_rows_skipped += 1;
                return None;
            }
            let base = *self.first_time_offset_s.get_or_insert(t_s);
            (t_s - base).max(0.0)
        } else if let Some(tms_str) = get(self.cols.idx_time_ms) {
            let Ok(t_ms) = tms_str.parse::<f64>() else {
                self.malformed_rows_skipped += 1;
                return None;
            };
            if !t_ms.is_finite() || t_ms < 0.0 {
                self.malformed_rows_skipped += 1;
                return None;
            }
            let t_s = t_ms / 1000.0;
            let base = *self.first_time_offset_s.get_or_insert(t_s);
            (t_s - base).max(0.0)
        } else {
            self.elapsed_accum_s
        };

        let swap_chain = get(self.cols.idx_swap).map(str::to_owned);
        if !self.swap_filter.accept(swap_chain.as_deref(), rel_time_s) {
            return None;
        }
        self.elapsed_accum_s += ft_ms / 1000.0;

        let dropped = self.cols.parse_dropped(&get);
        if self.cols.has_drop_indicator() && dropped.is_some() {
            self.has_dropped_column = true;
        }
        let displayed_time_ms = get(self.cols.idx_disp_ms)
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0);

        self.rows_accepted += 1;
        Some(FrameSample {
            time_s: rel_time_s,
            frame_time_ms: ft_ms,
            fps: 1000.0 / ft_ms,
            display_latency_ms: displayed_time_ms,
            gpu_active_ms: get(self.cols.idx_gpu_ms)
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 0.0),
            dropped,
            application,
            process_id,
            present_mode: get(self.cols.idx_mode).map(|s| s.to_owned()),
            swap_chain_address: swap_chain,
            displayed_time_ms,
            focus_state: GameFocusState::Unknown,
        })
    }
}

pub fn push_bounded_live_frame(buf: &mut VecDeque<FrameSample>, sample: FrameSample) {
    while buf.len() >= MAX_LIVE_FRAME_SAMPLES {
        buf.pop_front();
    }
    buf.push_back(sample);
}

/// Outcome classification for UAC elevation errors when launching instant elevated capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UacLaunchErrorKind {
    Cancelled,
    AccessDenied,
    Failed,
}

/// Classifies a Win32 or HRESULT error returned by `ShellExecuteExW("runas")`.
pub fn classify_uac_launch_error_kind(code: i32) -> UacLaunchErrorKind {
    const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
    const WIN32_ERROR_CANCELLED: i32 = 1223;
    const HRESULT_ACCESS_DENIED: i32 = -2_147_024_891; // 0x80070005
    const WIN32_ACCESS_DENIED: i32 = 5;
    if code == HRESULT_ERROR_CANCELLED || code == WIN32_ERROR_CANCELLED {
        UacLaunchErrorKind::Cancelled
    } else if code == HRESULT_ACCESS_DENIED || code == WIN32_ACCESS_DENIED {
        UacLaunchErrorKind::AccessDenied
    } else {
        UacLaunchErrorKind::Failed
    }
}

/// Clean, non-error bilingual status notice shown when the user cancels the UAC prompt for
/// instant elevated FPS capture.
pub fn uac_cancelled_notice(lang: Language) -> &'static str {
    match lang {
        Language::English => {
            "Administrator approval (UAC) was cancelled — live FPS capture was not started. You can click \"Start Live FPS Now (No Restart)\" anytime."
        }
        Language::Arabic => {
            "تم إلغاء موافقة المسؤول (UAC) — لم يبدأ قياس الفريمات. يمكنك الضغط على «بدء قياس الفريمات الآن (بدون إعادة تشغيل)» في أي وقت."
        }
    }
}

#[derive(Debug, Clone)]
pub enum LiveCaptureEvent {
    CapturingStarted,
    FramesBatch {
        samples: Vec<FrameSample>,
        has_dropped_column: bool,
        distinct_swap_chains: usize,
        secondary_swapchain_filtered: usize,
        batch_received_unix_ms: i64,
    },
    UacCancelled,
    ProcessExited {
        final_state: LiveCaptureState,
        detail: String,
        stderr_tail: String,
    },
}

/// Bounded non-deadlocking event send helper for PresentMon streaming:
/// attempts `try_send`, retries up to 100ms in 10ms slices checking `stop_flag`, and explicitly
/// records any dropped batch/frame counts rather than blocking shutdown forever.
pub fn send_live_capture_event_bounded(
    tx: &crossbeam_channel::Sender<LiveCaptureEvent>,
    ev: LiveCaptureEvent,
    stop_flag: &AtomicBool,
    dropped_batches: &AtomicU64,
    dropped_frames: &AtomicU64,
) -> bool {
    if stop_flag.load(Ordering::Acquire) {
        return false;
    }
    match tx.try_send(ev) {
        Ok(()) => true,
        Err(crossbeam_channel::TrySendError::Disconnected(_)) => false,
        Err(crossbeam_channel::TrySendError::Full(mut pending)) => {
            for _ in 0..10 {
                if stop_flag.load(Ordering::Acquire) {
                    return false;
                }
                match tx.send_timeout(pending, std::time::Duration::from_millis(10)) {
                    Ok(()) => return true,
                    Err(crossbeam_channel::SendTimeoutError::Timeout(ret)) => {
                        pending = ret;
                    }
                    Err(crossbeam_channel::SendTimeoutError::Disconnected(_)) => return false,
                }
            }
            if let LiveCaptureEvent::FramesBatch { ref samples, .. } = pending {
                dropped_frames.fetch_add(samples.len() as u64, Ordering::Relaxed);
            }
            let total_b = dropped_batches.fetch_add(1, Ordering::Relaxed) + 1;
            if total_b <= 3 || total_b.is_multiple_of(50) {
                tracing::warn!(
                    dropped_batches = total_b,
                    "PresentMon bounded event queue saturated; dropped batch after 100ms wait"
                );
            }
            false
        }
    }
}

/// Owns a child PresentMon console process, bounded stdout CSV streaming thread, and
/// non-intrusive 100ms Win32 foreground-PID observer thread.
type FocusSampleQueue = Arc<Mutex<VecDeque<(i64, Option<u32>)>>>;

pub struct LivePresentMonCaptureHandle {
    _provider_lock: Option<std::fs::File>,
    pub provider_path: PathBuf,
    pub session_name: String,
    pub target_identity: TrackedGameIdentity,
    pub capture_start_unix_ms: i64,
    pub is_elevated_fallback: bool,
    supports_session_name: bool,
    supports_terminate_existing_session: bool,
    stop_requested: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_signal: Option<Arc<pcdx_optimizer::fps_stream::FpsStopSignal>>,
    dropped_batches: Arc<AtomicU64>,
    dropped_frames: Arc<AtomicU64>,
    focus_samples: FocusSampleQueue,
    child: Option<Child>,
    worker: Option<JoinHandle<()>>,
    focus_worker: Option<JoinHandle<()>>,
    pub rx: Receiver<LiveCaptureEvent>,
}

fn classify_presentmon_exit(
    exit_code: Option<i32>,
    stderr_tail: &str,
    rows_accepted: usize,
    header_detected: bool,
    stop_requested: bool,
    is_elevated: bool,
) -> (LiveCaptureState, String) {
    if stop_requested {
        return (
            LiveCaptureState::Stopped,
            "Stopped cleanly by user / session guard".to_owned(),
        );
    }
    let lower = stderr_tail.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("failed to start trace")
        || lower.contains("privilege")
        || lower.contains("administrator")
        || lower.contains("performance log users")
        || (!is_elevated && exit_code == Some(1) && !header_detected && rows_accepted == 0)
    {
        return (
            LiveCaptureState::AccessDenied,
            if stderr_tail.trim().is_empty() {
                "ETW trace session denied without Administrator or Performance Log Users rights"
                    .to_owned()
            } else {
                stderr_tail.trim().chars().take(240).collect()
            },
        );
    }
    if lower.contains("unrecognized option") || lower.contains("invalid argument") {
        return (
            LiveCaptureState::Unsupported,
            stderr_tail.trim().chars().take(240).collect(),
        );
    }
    match exit_code {
        Some(0) => (
            LiveCaptureState::Stopped,
            "PresentMon exited cleanly after target process ended".to_owned(),
        ),
        Some(code) => (
            LiveCaptureState::Error,
            if stderr_tail.trim().is_empty() {
                format!("PresentMon exited unexpectedly (code {code})")
            } else {
                format!(
                    "code {code}: {}",
                    stderr_tail.trim().chars().take(200).collect::<String>()
                )
            },
        ),
        None => (
            LiveCaptureState::Error,
            "PresentMon stdout pipe terminated unexpectedly".to_owned(),
        ),
    }
}

impl LivePresentMonCaptureHandle {
    pub fn spawn(
        provider: &PresentMonProviderInfo,
        target: TrackedGameIdentity,
        capture_start_unix_ms: i64,
    ) -> Result<Self, (LiveCaptureState, String)> {
        if target.pid == 0 {
            return Err((
                LiveCaptureState::Error,
                "Cannot start live FPS capture without an active game PID".to_owned(),
            ));
        }
        let seq = NEXT_CAPTURE_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let session_name = format!("PCDX_Live_{}_{}", std::process::id(), seq);
        let args = build_presentmon_command_args(provider, target.pid, &session_name);

        let image_path = provider
            .path
            .canonicalize()
            .map_err(|e| (LiveCaptureState::ProviderMissing, e.to_string()))?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1); // Only concurrent readers, through the owned ETW cleanup.
        }
        let image = options
            .open(&image_path)
            .map_err(|e| (LiveCaptureState::AccessDenied, e.to_string()))?;
        let mut bytes = Vec::new();
        (&image)
            .take(MAX_PROVIDER_BINARY_SCAN_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| (LiveCaptureState::Error, e.to_string()))?;
        if bytes.len() as u64 > MAX_PROVIDER_BINARY_SCAN_BYTES
            || pcdx_recovery::crypto::sha256_hex(&bytes) != provider.validated_sha256
        {
            return Err((
                LiveCaptureState::Unsupported,
                "PresentMon changed since validation / تغيّر ملف PresentMon بعد التحقق".into(),
            ));
        }
        drop(bytes);
        let mut cmd = Command::new(&image_path);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err((LiveCaptureState::AccessDenied, e.to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err((LiveCaptureState::ProviderMissing, e.to_string()));
            }
            Err(e) => return Err((LiveCaptureState::Error, e.to_string())),
        };

        let stdout = child.stdout.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            (
                LiveCaptureState::Error,
                "Failed to attach stdout pipe to PresentMon child".to_owned(),
            )
        })?;
        let stderr = child.stderr.take();

        let (tx, rx) = bounded::<LiveCaptureEvent>(256);
        let stop_requested = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop_requested);
        let dropped_batches = Arc::new(AtomicU64::new(0));
        let dropped_frames = Arc::new(AtomicU64::new(0));
        let db_clone = Arc::clone(&dropped_batches);
        let df_clone = Arc::clone(&dropped_frames);
        let focus_samples = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
        let fs_clone = Arc::clone(&focus_samples);
        let focus_stop = Arc::clone(&stop_requested);
        let target_clone = target.clone();
        let elevated = crate::windows::has_etw_trace_permission();

        let worker_spawn = std::thread::Builder::new()
            .name(format!("pcdx_pmon_{}", target.pid))
            .spawn(move || {
                let stderr_handle = stderr.map(|err_pipe| {
                    std::thread::spawn(move || {
                        let mut buf = Vec::new();
                        let _ = err_pipe.take(8192).read_to_end(&mut buf);
                        String::from_utf8_lossy(&buf).into_owned()
                    })
                });

                let mut reader = BufReader::new(stdout);
                let mut parser = LivePresentMonStreamParser::new(target_clone);
                let mut header_sent = false;
                let mut pending_batch: Vec<FrameSample> = Vec::with_capacity(64);
                let mut last_flush = std::time::Instant::now();
                let mut line_buf = String::new();

                loop {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    line_buf.clear();
                    match reader.read_line(&mut line_buf) {
                        Ok(0) => break, // EOF
                        Ok(_) => {
                            let had_header = parser.header_detected();
                            if let Some(sample) = parser.push_line(&line_buf) {
                                pending_batch.push(sample);
                            }
                            if !had_header && parser.header_detected() && !header_sent {
                                header_sent = true;
                                let _ = tx.try_send(LiveCaptureEvent::CapturingStarted);
                            }
                            if !pending_batch.is_empty()
                                && (pending_batch.len() >= 32
                                    || last_flush.elapsed() >= std::time::Duration::from_millis(50))
                            {
                                let samples = std::mem::take(&mut pending_batch);
                                let _ = send_live_capture_event_bounded(
                                    &tx,
                                    LiveCaptureEvent::FramesBatch {
                                        samples,
                                        has_dropped_column: parser.has_dropped_column,
                                        distinct_swap_chains: parser.swap_filter.distinct_count(),
                                        secondary_swapchain_filtered: parser
                                            .swap_filter
                                            .secondary_frames_filtered,
                                        batch_received_unix_ms: chrono::Utc::now()
                                            .timestamp_millis(),
                                    },
                                    &stop_flag,
                                    &db_clone,
                                    &df_clone,
                                );
                                last_flush = std::time::Instant::now();
                            }
                        }
                        Err(_) => break,
                    }
                }

                if !pending_batch.is_empty() && !stop_flag.load(Ordering::Acquire) {
                    let _ = send_live_capture_event_bounded(
                        &tx,
                        LiveCaptureEvent::FramesBatch {
                            samples: pending_batch,
                            has_dropped_column: parser.has_dropped_column,
                            distinct_swap_chains: parser.swap_filter.distinct_count(),
                            secondary_swapchain_filtered: parser
                                .swap_filter
                                .secondary_frames_filtered,
                            batch_received_unix_ms: chrono::Utc::now().timestamp_millis(),
                        },
                        &stop_flag,
                        &db_clone,
                        &df_clone,
                    );
                }

                let stderr_tail = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let (final_state, detail) = classify_presentmon_exit(
                    None,
                    &stderr_tail,
                    parser.rows_accepted,
                    parser.header_detected(),
                    stop_flag.load(Ordering::Acquire),
                    elevated,
                );
                let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                    final_state,
                    detail,
                    stderr_tail,
                });
            });

        let worker = match worker_spawn {
            Ok(w) => w,
            Err(e) => {
                stop_requested.store(true, Ordering::SeqCst);
                let _ = child.kill();
                let _ = child.wait();
                return Err((LiveCaptureState::Error, e.to_string()));
            }
        };

        let focus_worker = std::thread::Builder::new()
            .name(format!("pcdx_focus_{}", target.pid))
            .spawn(move || {
                let mut last_pid: Option<Option<u32>> = None;
                let mut last_push_at = std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .unwrap_or_else(std::time::Instant::now);
                while !focus_stop.load(Ordering::Acquire) {
                    let cur_pid = crate::windows::query_foreground_process_id();
                    if last_pid != Some(cur_pid)
                        || last_push_at.elapsed() >= std::time::Duration::from_millis(500)
                    {
                        last_pid = Some(cur_pid);
                        last_push_at = std::time::Instant::now();
                        let ts_ms = chrono::Utc::now().timestamp_millis();
                        if let Ok(mut guard) = fs_clone.lock() {
                            if guard.len() >= 256 {
                                guard.pop_front();
                            }
                            guard.push_back((ts_ms, cur_pid));
                        }
                    }
                    for _ in 0..4 {
                        if focus_stop.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            })
            .ok();

        Ok(Self {
            _provider_lock: Some(image),
            provider_path: image_path,
            session_name,
            target_identity: target,
            capture_start_unix_ms,
            is_elevated_fallback: false,
            supports_session_name: provider.supports_session_name,
            supports_terminate_existing_session: provider.supports_terminate_existing_session,
            stop_requested,
            #[cfg(windows)]
            stop_signal: None,
            dropped_batches,
            dropped_frames,
            focus_samples,
            child: Some(child),
            worker: Some(worker),
            focus_worker,
            rx,
        })
    }

    /// Launches instant elevated PresentMon FPS capture for the current Windows session ONLY upon
    /// explicit user click (`Start Live FPS Now (No Restart)`), using the verified installed
    /// `pcdx-optimizer-worker.exe fps-capture` companion process and a same-user hardened named pipe.
    /// Zero console windows, zero permanent services, zero kernel drivers, and automatic teardown
    /// on stop, game exit, or application close.
    pub fn spawn_elevated_via_worker(
        provider: &PresentMonProviderInfo,
        target: TrackedGameIdentity,
        capture_start_unix_ms: i64,
    ) -> Result<Self, (LiveCaptureState, String)> {
        if !pcdx_optimizer::fps_stream::is_valid_target_pid(target.pid) {
            return Err((
                LiveCaptureState::Error,
                "Cannot start live FPS capture without an active game PID".to_owned(),
            ));
        }

        #[cfg(not(windows))]
        {
            let _ = (provider, target, capture_start_unix_ms);
            Err((
                LiveCaptureState::Unsupported,
                "Instant elevated live FPS capture is Windows-only".to_owned(),
            ))
        }

        #[cfg(windows)]
        {
            use pcdx_optimizer::fps_stream::{
                AcceptWaitResult, FpsStreamServer, ManualResetEvent, ReadChunkResult,
            };
            use pcdx_optimizer::recovery_report::{
                ReportBuffer, PROFILE_MISMATCH, PROFILE_MISMATCH_EXIT,
            };
            use windows::core::{w, PCWSTR};
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::Threading::{
                GetExitCodeProcess, GetProcessId, WaitForSingleObject,
            };
            use windows::Win32::UI::Shell::{
                ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            };
            use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

            let worker_exe = std::env::current_exe()
                .map_err(|_| {
                    (
                        LiveCaptureState::Error,
                        "Unable to locate installed PC Detective X folder".to_owned(),
                    )
                })?
                .with_file_name("pcdx-optimizer-worker.exe");
            let Some(worker_pin) = option_env!("PCDX_WORKER_SHA256") else {
                return Err((
                    LiveCaptureState::Error,
                    "Instant elevated capture requires the verified Program Files installation of PC DETECTIVE X. / يتطلب وضع القياس الفوري تثبيت PC DETECTIVE X الموثّق داخل Program Files."
                        .to_owned(),
                ));
            };
            if pcdx_optimizer::worker::verify_recovery_binary(&worker_exe, worker_pin).is_err() {
                return Err((
                    LiveCaptureState::Error,
                    "Instant elevated capture requires PC DETECTIVE X installed cleanly in Program Files. Reinstall or launch the installed app. / يتطلب وضع القياس الفوري تثبيت PC DETECTIVE X بشكل سليم داخل Program Files."
                        .to_owned(),
                ));
            }

            let parent_pid = std::process::id();
            let sid = crate::windows::native_helper_ipc::query_process_user_sid_string(parent_pid)
                .map_err(|_| {
                    (
                        LiveCaptureState::Error,
                        "Unable to verify current Windows account identity".to_owned(),
                    )
                })?;

            let seq = NEXT_CAPTURE_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
            let session_name = format!("PCDX_Live_{parent_pid}_{seq}");

            let server = FpsStreamServer::create().map_err(|_| {
                (
                    LiveCaptureState::Error,
                    "Unable to initialize secure live FPS stream channel".to_owned(),
                )
            })?;
            let stop_signal = server.stop_signal();

            let (tx, rx) = bounded::<LiveCaptureEvent>(256);
            let stop_requested = Arc::new(AtomicBool::new(false));
            let stop_flag = Arc::clone(&stop_requested);
            let dropped_batches = Arc::new(AtomicU64::new(0));
            let dropped_frames = Arc::new(AtomicU64::new(0));
            let db_clone = Arc::clone(&dropped_batches);
            let df_clone = Arc::clone(&dropped_frames);
            let focus_samples = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
            let fs_clone = Arc::clone(&focus_samples);
            let focus_stop = Arc::clone(&stop_requested);
            let target_clone = target.clone();
            let session_clone = session_name.clone();
            let target_pid = target.pid;

            let worker_spawn = std::thread::Builder::new()
                .name(format!("pcdx_pmon_elev_{target_pid}"))
                .spawn(move || {
                    let pending_accept = match server.begin_accept() {
                        Ok(p) => p,
                        Err(_) => {
                            let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                final_state: LiveCaptureState::Error,
                                detail: "Unable to prepare live FPS stream listener".to_owned(),
                                stderr_tail: String::new(),
                            });
                            return;
                        }
                    };
                    let report = match ReportBuffer::create() {
                        Ok(r) => r,
                        Err(_) => {
                            let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                final_state: LiveCaptureState::Error,
                                detail: "Unable to initialize capture status channel".to_owned(),
                                stderr_tail: String::new(),
                            });
                            return;
                        }
                    };

                    let worker_path_wide: Vec<u16> = worker_exe
                        .to_string_lossy()
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    let args_str = format!(
                        "fps-capture {sid} {target_pid} {parent_pid} {session_clone} {} {}",
                        server.token(),
                        report.token()
                    );
                    let args_wide: Vec<u16> = args_str
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();

                    let mut exec_info = SHELLEXECUTEINFOW {
                        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
                        lpVerb: w!("runas"),
                        lpFile: PCWSTR(worker_path_wide.as_ptr()),
                        lpParameters: PCWSTR(args_wide.as_ptr()),
                        nShow: SW_HIDE.0,
                        ..Default::default()
                    };

                    if let Err(e) = unsafe { ShellExecuteExW(&mut exec_info) } {
                        match classify_uac_launch_error_kind(e.code().0) {
                            UacLaunchErrorKind::Cancelled => {
                                let _ = tx.try_send(LiveCaptureEvent::UacCancelled);
                            }
                            UacLaunchErrorKind::AccessDenied => {
                                let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                    final_state: LiveCaptureState::AccessDenied,
                                    detail: "Administrator approval (UAC) was denied. / تم رفض تفويض المسؤول (UAC)."
                                        .to_owned(),
                                    stderr_tail: String::new(),
                                });
                            }
                            UacLaunchErrorKind::Failed => {
                                let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                    final_state: LiveCaptureState::Error,
                                    detail: "Administrator approval (UAC) could not be started. / تعذّر بدء طلب تفويض المسؤول (UAC)."
                                        .to_owned(),
                                    stderr_tail: String::new(),
                                });
                            }
                        }
                        return;
                    }

                    if exec_info.hProcess.is_invalid() {
                        let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                            final_state: LiveCaptureState::Error,
                            detail: "Elevated capture helper handle unavailable".to_owned(),
                            stderr_tail: String::new(),
                        });
                        return;
                    }

                    let worker_pid = unsafe { GetProcessId(exec_info.hProcess) };
                    let accept = server.wait_for_accept(
                        pending_accept,
                        Some(exec_info.hProcess.0 as isize),
                        (worker_pid > 0).then_some(worker_pid),
                        15_000,
                    );

                    let mut parser = LivePresentMonStreamParser::new(target_clone);
                    let mut header_sent = false;
                    let mut pending_batch: Vec<FrameSample> = Vec::with_capacity(64);
                    let mut last_flush = std::time::Instant::now();

                    match accept {
                        AcceptWaitResult::Connected => {
                            if let Ok(read_event) = ManualResetEvent::new() {
                                let mut chunk = [0u8; 4096];
                                let mut pending_bytes: Vec<u8> = Vec::with_capacity(4096);
                                loop {
                                    if stop_flag.load(Ordering::Acquire) {
                                        break;
                                    }
                                    match server.read_chunk_interruptible(&mut chunk, &read_event) {
                                        ReadChunkResult::Data(n) => {
                                            pending_bytes.extend_from_slice(&chunk[..n]);
                                            while let Some(nl_pos) =
                                                pending_bytes.iter().position(|&b| b == b'\n')
                                            {
                                                let line_bytes: Vec<u8> =
                                                    pending_bytes.drain(..=nl_pos).collect();
                                                let line = String::from_utf8_lossy(&line_bytes);
                                                let had_header = parser.header_detected();
                                                if let Some(sample) = parser.push_line(&line) {
                                                    pending_batch.push(sample);
                                                }
                                                if !had_header
                                                    && parser.header_detected()
                                                    && !header_sent
                                                {
                                                    header_sent = true;
                                                    let _ = tx.try_send(
                                                        LiveCaptureEvent::CapturingStarted,
                                                    );
                                                }
                                                if !pending_batch.is_empty()
                                                    && (pending_batch.len() >= 32
                                                        || last_flush.elapsed()
                                                            >= std::time::Duration::from_millis(50))
                                                {
                                                    let samples = std::mem::take(&mut pending_batch);
                                                    let _ = send_live_capture_event_bounded(
                                                        &tx,
                                                        LiveCaptureEvent::FramesBatch {
                                                            samples,
                                                            has_dropped_column: parser
                                                                .has_dropped_column,
                                                            distinct_swap_chains: parser
                                                                .swap_filter
                                                                .distinct_count(),
                                                            secondary_swapchain_filtered: parser
                                                                .swap_filter
                                                                .secondary_frames_filtered,
                                                            batch_received_unix_ms: chrono::Utc::now()
                                                                .timestamp_millis(),
                                                        },
                                                        &stop_flag,
                                                        &db_clone,
                                                        &df_clone,
                                                    );
                                                    last_flush = std::time::Instant::now();
                                                }
                                            }
                                            if pending_bytes.len() > 16_384 {
                                                pending_bytes.clear();
                                            }
                                        }
                                        ReadChunkResult::Eof => {
                                            if !pending_bytes.is_empty()
                                                && !stop_flag.load(Ordering::Acquire)
                                            {
                                                let tail = String::from_utf8_lossy(&pending_bytes);
                                                if let Some(sample) = parser.push_line(&tail) {
                                                    pending_batch.push(sample);
                                                }
                                            }
                                            break;
                                        }
                                        ReadChunkResult::Stopped | ReadChunkResult::Error(_) => {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        AcceptWaitResult::Stopped => {
                            stop_flag.store(true, Ordering::SeqCst);
                        }
                        AcceptWaitResult::PeerMismatch => {
                            let _ = unsafe { CloseHandle(exec_info.hProcess) };
                            let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                final_state: LiveCaptureState::Error,
                                detail: "Rejected untrusted capture stream peer".to_owned(),
                                stderr_tail: String::new(),
                            });
                            return;
                        }
                        AcceptWaitResult::TimedOut => {
                            server.stop_signal().signal();
                            unsafe {
                                let _ = WaitForSingleObject(exec_info.hProcess, 1_500);
                                let _ = CloseHandle(exec_info.hProcess);
                            }
                            let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                                final_state: LiveCaptureState::Error,
                                detail: "Elevated capture helper timed out before streaming frames / انتهت مهلة بدء أداة قياس الفريمات"
                                    .to_owned(),
                                stderr_tail: String::new(),
                            });
                            return;
                        }
                        AcceptWaitResult::WorkerExited | AcceptWaitResult::Error(_) => {}
                    }

                    if !pending_batch.is_empty() && !stop_flag.load(Ordering::Acquire) {
                        let _ = send_live_capture_event_bounded(
                            &tx,
                            LiveCaptureEvent::FramesBatch {
                                samples: pending_batch,
                                has_dropped_column: parser.has_dropped_column,
                                distinct_swap_chains: parser.swap_filter.distinct_count(),
                                secondary_swapchain_filtered: parser
                                    .swap_filter
                                    .secondary_frames_filtered,
                                batch_received_unix_ms: chrono::Utc::now().timestamp_millis(),
                            },
                            &stop_flag,
                            &db_clone,
                            &df_clone,
                        );
                    }

                    // Close pipe server handle before waiting on worker so any blocked write unblocks.
                    drop(server);

                    let mut exit_code_raw = 0u32;
                    let exit_code = unsafe {
                        let _ = WaitForSingleObject(exec_info.hProcess, 1_500);
                        let got = GetExitCodeProcess(exec_info.hProcess, &mut exit_code_raw).is_ok();
                        let _ = CloseHandle(exec_info.hProcess);
                        const STILL_ACTIVE: u32 = 259;
                        if got && exit_code_raw != STILL_ACTIVE {
                            Some(exit_code_raw as i32)
                        } else {
                            None
                        }
                    };

                    if stop_flag.load(Ordering::Acquire) {
                        let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                            final_state: LiveCaptureState::Stopped,
                            detail: "Stopped cleanly by user / session guard".to_owned(),
                            stderr_tail: String::new(),
                        });
                        return;
                    }

                    if exit_code == Some(i32::from(PROFILE_MISMATCH_EXIT)) {
                        let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                            final_state: LiveCaptureState::AccessDenied,
                            detail: PROFILE_MISMATCH.to_owned(),
                            stderr_tail: String::new(),
                        });
                        return;
                    }

                    let report_msg = report
                        .read()
                        .ok()
                        .filter(|s| !s.trim().is_empty() && s.trim() != "OK")
                        .unwrap_or_default();
                    let (final_state, detail) = classify_presentmon_exit(
                        exit_code,
                        &report_msg,
                        parser.rows_accepted,
                        parser.header_detected(),
                        false,
                        true,
                    );
                    let _ = tx.try_send(LiveCaptureEvent::ProcessExited {
                        final_state,
                        detail,
                        stderr_tail: report_msg,
                    });
                });

            let worker = match worker_spawn {
                Ok(w) => w,
                Err(e) => {
                    stop_requested.store(true, Ordering::SeqCst);
                    stop_signal.signal();
                    return Err((LiveCaptureState::Error, e.to_string()));
                }
            };

            let focus_worker = std::thread::Builder::new()
                .name(format!("pcdx_focus_{}", target.pid))
                .spawn(move || {
                    let mut last_pid: Option<Option<u32>> = None;
                    let mut last_push_at = std::time::Instant::now()
                        .checked_sub(std::time::Duration::from_secs(1))
                        .unwrap_or_else(std::time::Instant::now);
                    while !focus_stop.load(Ordering::Acquire) {
                        let cur_pid = crate::windows::query_foreground_process_id();
                        if last_pid != Some(cur_pid)
                            || last_push_at.elapsed() >= std::time::Duration::from_millis(500)
                        {
                            last_pid = Some(cur_pid);
                            last_push_at = std::time::Instant::now();
                            let ts_ms = chrono::Utc::now().timestamp_millis();
                            if let Ok(mut guard) = fs_clone.lock() {
                                if guard.len() >= 256 {
                                    guard.pop_front();
                                }
                                guard.push_back((ts_ms, cur_pid));
                            }
                        }
                        for _ in 0..4 {
                            if focus_stop.load(Ordering::Acquire) {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                    }
                })
                .ok();

            Ok(Self {
                _provider_lock: None,
                provider_path: provider.path.clone(),
                session_name,
                target_identity: target,
                capture_start_unix_ms,
                is_elevated_fallback: true,
                supports_session_name: provider.supports_session_name,
                supports_terminate_existing_session: provider.supports_terminate_existing_session,
                stop_requested,
                stop_signal: Some(stop_signal),
                dropped_batches,
                dropped_frames,
                focus_samples,
                child: None,
                worker: Some(worker),
                focus_worker,
                rx,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_parts_for_test(
        target: TrackedGameIdentity,
        capture_start_unix_ms: i64,
        stop_requested: Arc<AtomicBool>,
        dropped_batches: Arc<AtomicU64>,
        dropped_frames: Arc<AtomicU64>,
        child: Option<Child>,
        worker: Option<JoinHandle<()>>,
        rx: Receiver<LiveCaptureEvent>,
    ) -> Self {
        Self {
            _provider_lock: None,
            provider_path: PathBuf::new(),
            session_name: "PCDX_Test".to_owned(),
            target_identity: target,
            capture_start_unix_ms,
            is_elevated_fallback: false,
            supports_session_name: false,
            supports_terminate_existing_session: false,
            stop_requested,
            #[cfg(windows)]
            stop_signal: None,
            dropped_batches,
            dropped_frames,
            focus_samples: Arc::new(Mutex::new(VecDeque::new())),
            child,
            worker,
            focus_worker: None,
            rx,
        }
    }

    pub fn dropped_event_counts(&self) -> (u64, u64) {
        (
            self.dropped_batches.load(Ordering::Relaxed),
            self.dropped_frames.load(Ordering::Relaxed),
        )
    }

    pub fn drain_focus_samples(&self) -> Vec<(i64, Option<u32>)> {
        if let Ok(mut guard) = self.focus_samples.lock() {
            guard.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn try_poll_exit_status(&mut self) -> Option<i32> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code().unwrap_or(1);
                self.child = None;
                Some(code)
            }
            _ => None,
        }
    }

    /// Signals stop, drains any queued events BEFORE joining threads so saturated producers can
    /// never deadlock on exit, terminates owned PresentMon cleanly, and returns drained events.
    pub fn stop_and_drain(&mut self) -> Vec<LiveCaptureEvent> {
        self.stop_requested.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        if let Some(ref sig) = self.stop_signal {
            sig.signal();
        }
        let mut drained = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            drained.push(ev);
        }
        let was_killed_while_running = if let Some(mut child) = self.child.take() {
            match child.try_wait() {
                Ok(Some(_)) => false,
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    true
                }
            }
        } else {
            false
        };
        if let Some(fw) = self.focus_worker.take() {
            let _ = fw.join();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        while let Ok(ev) = self.rx.try_recv() {
            drained.push(ev);
        }
        // Only terminate the dedicated session name owned by PC DETECTIVE X if we killed an active capture.
        if was_killed_while_running
            && !self.provider_path.as_os_str().is_empty()
            && self.supports_session_name
            && self.supports_terminate_existing_session
        {
            let mut cleanup = Command::new(&self.provider_path);
            cleanup
                .args([
                    "--terminate_existing_session",
                    "--session_name",
                    &self.session_name,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                cleanup.creation_flags(CREATE_NO_WINDOW_FLAG);
            }
            if let Ok(mut c) = cleanup.spawn() {
                for _ in 0..10 {
                    if matches!(c.try_wait(), Ok(Some(_))) {
                        return drained;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        drained
    }

    pub fn stop(&mut self) {
        let _ = self.stop_and_drain();
    }
}

impl Drop for LivePresentMonCaptureHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn reclassify_exit_with_code(
    prev_state: LiveCaptureState,
    prev_detail: &str,
    exit_code: i32,
    header_seen: bool,
    rows_accepted: usize,
) -> (LiveCaptureState, String) {
    if prev_state == LiveCaptureState::Stopped || prev_state == LiveCaptureState::AccessDenied {
        return (prev_state, prev_detail.to_owned());
    }
    classify_presentmon_exit(
        Some(exit_code),
        prev_detail,
        rows_accepted,
        header_seen,
        false,
        crate::windows::has_etw_trace_permission(),
    )
}

// ----------------------------------------------------------------------------
// V6.11 Smart Automatic Game Monitoring & Rolling Pre/Post-Event Windows
// ----------------------------------------------------------------------------

pub const DEFAULT_PRE_EVENT_WINDOW_MS: i64 = 15_000;
pub const DEFAULT_POST_EVENT_WINDOW_MS: i64 = 10_000;
pub const MAX_ROLLING_PRE_FRAMES: usize = 64;
pub const MAX_ROLLING_PRE_SAMPLES: usize = 3_600;
pub const MAX_PINNED_EVENT_TELEMETRY_FRAMES: usize = 240;
pub const MAX_PINNED_EVENT_SAMPLES: usize = 1_200;
pub const MAX_PRESERVED_EVENT_WINDOWS: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AnomalyWindowKind {
    #[default]
    FrametimeSpike,
    StutterEpisode,
    ConfirmedCrashOrHang,
}

impl AnomalyWindowKind {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FrametimeSpike, Language::English) => "Abnormal Frametime Spike",
            (Self::FrametimeSpike, Language::Arabic) => "قفزة شاذة في زمن الإطار",
            (Self::StutterEpisode, Language::English) => "Confirmed Stutter Episode",
            (Self::StutterEpisode, Language::Arabic) => "نوبة تقطيع مؤكدة",
            (Self::ConfirmedCrashOrHang, Language::English) => "Confirmed Game Crash / Hang",
            (Self::ConfirmedCrashOrHang, Language::Arabic) => "انهيار أو تجمد مؤكد للعبة",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreservedAnomalyWindow {
    pub start_ms: i64,
    pub end_ms: i64,
    pub pre_start_ms: i64,
    pub post_end_ms: i64,
    pub kind: AnomalyWindowKind,
    pub peak_frame_time_ms: Option<f64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BatchFrametimeAnomaly {
    pub first_time_s: f64,
    pub last_time_s: f64,
    pub peak_frame_time_ms: f64,
    pub abnormal_frame_count: usize,
    pub effective_cutoff_ms: f64,
}

/// Evaluates a live/streaming frame batch against existing `FrameSpikeThresholds`, ignoring
/// Alt+Tab `Background` / `TransitionCooldown` frames so intentional background FPS caps never false-trigger.
pub fn detect_batch_frametime_anomalies(
    samples: &[FrameSample],
    baseline_median_ms: Option<f64>,
    thresholds: FrameSpikeThresholds,
) -> Option<BatchFrametimeAnomaly> {
    let mut fg_fts: Vec<f64> = samples
        .iter()
        .filter(|s| {
            matches!(
                s.focus_state,
                GameFocusState::Foreground | GameFocusState::Unknown
            )
        })
        .filter_map(|s| {
            (s.frame_time_ms.is_finite() && s.frame_time_ms > 0.0).then_some(s.frame_time_ms)
        })
        .collect();
    if fg_fts.is_empty() {
        return None;
    }
    let median_ft = baseline_median_ms
        .filter(|m| m.is_finite() && *m > 0.0)
        .unwrap_or_else(|| {
            fg_fts.sort_by(|a, b| a.total_cmp(b));
            fg_fts[fg_fts.len() / 2]
        });
    let cutoff = sanitize_spike_threshold_ms(median_ft, thresholds);

    let mut first_t = f64::INFINITY;
    let mut last_t = f64::NEG_INFINITY;
    let mut peak_ft = 0.0_f64;
    let mut count = 0usize;
    for s in samples {
        if !matches!(
            s.focus_state,
            GameFocusState::Foreground | GameFocusState::Unknown
        ) {
            continue;
        }
        let ft = s.frame_time_ms;
        if is_valid_frame_time_ms(ft) && s.time_s.is_finite() && ft >= cutoff {
            first_t = first_t.min(s.time_s);
            last_t = last_t.max(s.time_s);
            peak_ft = peak_ft.max(ft);
            count += 1;
        }
    }
    if count > 0 {
        Some(BatchFrametimeAnomaly {
            first_time_s: first_t,
            last_time_s: last_t,
            peak_frame_time_ms: peak_ft,
            abnormal_frame_count: count,
            effective_cutoff_ms: cutoff,
        })
    } else {
        None
    }
}

/// Maintains a bounded rolling pre-event buffer and pins `[event - 15s ..= event + 10s]`
/// telemetry + frame samples so anomaly context is never lost in long sessions or downsampling.
#[derive(Debug, Clone, Default)]
pub struct RollingEventWindowTracker {
    pub rolling_telemetry: VecDeque<TelemetryFrame>,
    pub rolling_samples: VecDeque<FrameSample>,
    pub windows: Vec<PreservedAnomalyWindow>,
    pub pinned_telemetry: BTreeMap<i64, TelemetryFrame>,
    pub pinned_samples: Vec<FrameSample>,
}

impl RollingEventWindowTracker {
    pub fn reset(&mut self) {
        self.rolling_telemetry.clear();
        self.rolling_samples.clear();
        self.windows.clear();
        self.pinned_telemetry.clear();
        self.pinned_samples.clear();
    }

    pub fn has_anomaly(&self) -> bool {
        !self.windows.is_empty()
    }

    pub fn has_pending_post_event_window(&self, now_ms: i64) -> bool {
        self.windows.iter().any(|w| now_ms <= w.post_end_ms)
    }

    /// Seeds up to `DEFAULT_PRE_EVENT_WINDOW_MS` (15s) of immediately preceding hardware telemetry
    /// when a game launches so early launch stutters or crashes still capture a pre-event baseline.
    pub fn seed_pre_launch_telemetry(&mut self, history: &[TelemetryFrame], session_start_ms: i64) {
        let min_ts = session_start_ms.saturating_sub(DEFAULT_PRE_EVENT_WINDOW_MS);
        let max_ts = session_start_ms.saturating_add(1_000);
        for f in history {
            if f.timestamp_unix_ms >= min_ts && f.timestamp_unix_ms <= max_ts {
                self.observe_telemetry_frame(f);
            }
        }
    }

    pub fn observe_telemetry_frame(&mut self, frame: &TelemetryFrame) {
        let ts = frame.timestamp_unix_ms;
        if self
            .rolling_telemetry
            .back()
            .is_some_and(|last| last.timestamp_unix_ms == ts)
        {
            if let Some(last) = self.rolling_telemetry.back_mut() {
                *last = frame.clone();
            }
        } else {
            self.rolling_telemetry.push_back(frame.clone());
        }
        let keep_since = ts.saturating_sub(DEFAULT_PRE_EVENT_WINDOW_MS + 5_000);
        while self
            .rolling_telemetry
            .front()
            .is_some_and(|f| f.timestamp_unix_ms < keep_since)
            || self.rolling_telemetry.len() > MAX_ROLLING_PRE_FRAMES
        {
            self.rolling_telemetry.pop_front();
        }

        let inside_window = self
            .windows
            .iter()
            .any(|w| ts >= w.pre_start_ms && ts <= w.post_end_ms);
        if inside_window {
            self.insert_pinned_telemetry(frame);
        }
    }

    fn insert_pinned_telemetry(&mut self, frame: &TelemetryFrame) {
        self.pinned_telemetry
            .insert(frame.timestamp_unix_ms, frame.clone());
        while self.pinned_telemetry.len() > MAX_PINNED_EVENT_TELEMETRY_FRAMES {
            // Retain newest / edge frames conservatively if many bursts occurred
            let Some(&first_k) = self.pinned_telemetry.keys().next() else {
                break;
            };
            self.pinned_telemetry.remove(&first_k);
        }
    }

    pub fn record_anomaly_event(
        &mut self,
        event_start_ms: i64,
        event_end_ms: i64,
        kind: AnomalyWindowKind,
        peak_frame_time_ms: Option<f64>,
        detail: String,
    ) {
        let start_ms = event_start_ms.min(event_end_ms);
        let end_ms = event_start_ms.max(event_end_ms);
        let pre_start_ms = start_ms.saturating_sub(DEFAULT_PRE_EVENT_WINDOW_MS);
        let post_end_ms = end_ms.saturating_add(DEFAULT_POST_EVENT_WINDOW_MS);

        if let Some(existing) = self
            .windows
            .iter_mut()
            .find(|w| start_ms <= w.post_end_ms && end_ms >= w.pre_start_ms && w.kind == kind)
        {
            existing.start_ms = existing.start_ms.min(start_ms);
            existing.end_ms = existing.end_ms.max(end_ms);
            existing.pre_start_ms = existing
                .start_ms
                .saturating_sub(DEFAULT_PRE_EVENT_WINDOW_MS);
            existing.post_end_ms = existing.end_ms.saturating_add(DEFAULT_POST_EVENT_WINDOW_MS);
            if let Some(p) = peak_frame_time_ms {
                existing.peak_frame_time_ms =
                    Some(existing.peak_frame_time_ms.map_or(p, |cur| cur.max(p)));
            }
            if !detail.is_empty() {
                existing.detail = detail;
            }
        } else {
            if self.windows.len() >= MAX_PRESERVED_EVENT_WINDOWS {
                self.windows.remove(0);
            }
            self.windows.push(PreservedAnomalyWindow {
                start_ms,
                end_ms,
                pre_start_ms,
                post_end_ms,
                kind,
                peak_frame_time_ms,
                detail,
            });
        }

        let rolling_matches: Vec<TelemetryFrame> = self
            .rolling_telemetry
            .iter()
            .filter(|f| f.timestamp_unix_ms >= pre_start_ms && f.timestamp_unix_ms <= post_end_ms)
            .cloned()
            .collect();
        for f in rolling_matches {
            self.insert_pinned_telemetry(&f);
        }
    }

    pub fn observe_frame_batch(
        &mut self,
        samples: &[FrameSample],
        anchor_ms: Option<i64>,
        now_ms: i64,
        baseline_median_ms: Option<f64>,
        thresholds: FrameSpikeThresholds,
    ) -> Option<BatchFrametimeAnomaly> {
        for s in samples {
            if s.time_s.is_finite() && is_valid_frame_time_ms(s.frame_time_ms) {
                self.rolling_samples.push_back(s.clone());
            }
        }
        let newest_t = self
            .rolling_samples
            .back()
            .map(|s| s.time_s)
            .filter(|t| t.is_finite())
            .unwrap_or(0.0);
        let cutoff_t = newest_t - 25.0;
        while self
            .rolling_samples
            .front()
            .is_some_and(|s| !s.time_s.is_finite() || s.time_s < cutoff_t)
            || self.rolling_samples.len() > MAX_ROLLING_PRE_SAMPLES
        {
            self.rolling_samples.pop_front();
        }

        // Continue pinning post-event samples for active relative windows
        let anchor_ref = anchor_ms.unwrap_or(now_ms);
        let has_rel_window = self.windows.iter().any(|w| {
            let sample_end_ms = anchor_plus_seconds_ms(anchor_ref, newest_t);
            sample_end_ms <= w.post_end_ms.saturating_add(2_000)
        });
        if has_rel_window {
            for s in samples {
                if !s.time_s.is_finite() {
                    continue;
                }
                let s_ms = anchor_plus_seconds_ms(anchor_ref, s.time_s);
                if self
                    .windows
                    .iter()
                    .any(|w| s_ms >= w.pre_start_ms && s_ms <= w.post_end_ms)
                {
                    self.push_pinned_sample(s.clone());
                }
            }
        }

        let anomaly = detect_batch_frametime_anomalies(samples, baseline_median_ms, thresholds)?;
        let (ev_start_ms, ev_end_ms) = if let Some(a_ms) = anchor_ms {
            (
                anchor_plus_seconds_ms(a_ms, anomaly.first_time_s),
                anchor_plus_seconds_ms(a_ms, anomaly.last_time_s),
            )
        } else {
            (now_ms, now_ms)
        };
        let detail = format!(
            "{} frame(s) >= {:.1} ms (peak {:.1} ms)",
            anomaly.abnormal_frame_count, anomaly.effective_cutoff_ms, anomaly.peak_frame_time_ms
        );
        self.record_anomaly_event(
            ev_start_ms,
            ev_end_ms,
            AnomalyWindowKind::FrametimeSpike,
            Some(anomaly.peak_frame_time_ms),
            detail,
        );
        let win_pre_t = anomaly.first_time_s - (DEFAULT_PRE_EVENT_WINDOW_MS as f64 / 1000.0);
        let win_post_t = anomaly.last_time_s + (DEFAULT_POST_EVENT_WINDOW_MS as f64 / 1000.0);
        let pre_snap: Vec<FrameSample> = self
            .rolling_samples
            .iter()
            .filter(|s| s.time_s >= win_pre_t && s.time_s <= win_post_t)
            .cloned()
            .collect();
        for s in pre_snap {
            self.push_pinned_sample(s);
        }
        Some(anomaly)
    }

    fn push_pinned_sample(&mut self, sample: FrameSample) {
        if self
            .pinned_samples
            .last()
            .is_some_and(|last| (last.time_s - sample.time_s).abs() < 1e-6)
        {
            return;
        }
        self.pinned_samples.push(sample);
        if self.pinned_samples.len() > MAX_PINNED_EVENT_SAMPLES {
            let excess = self.pinned_samples.len() - MAX_PINNED_EVENT_SAMPLES;
            self.pinned_samples.drain(0..excess);
        }
    }

    pub fn merged_telemetry(&self, base_frames: &[TelemetryFrame]) -> Vec<TelemetryFrame> {
        let mut by_ts: BTreeMap<i64, TelemetryFrame> = BTreeMap::new();
        for f in base_frames {
            by_ts.insert(f.timestamp_unix_ms, f.clone());
        }
        for (ts, f) in &self.pinned_telemetry {
            by_ts.insert(*ts, f.clone());
        }
        by_ts.into_values().collect()
    }

    pub fn priority_timestamps_ms(&self) -> Vec<i64> {
        let mut out: Vec<i64> =
            Vec::with_capacity(self.windows.len() * 3 + self.pinned_telemetry.len());
        for w in &self.windows {
            out.push(w.pre_start_ms);
            out.push(w.start_ms);
            out.push(w.end_ms);
            out.push(w.post_end_ms);
        }
        out.extend(self.pinned_telemetry.keys().copied());
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmartAutoPhase {
    #[default]
    Off,
    AutoMonitoring,
    GameDetected,
    Attaching,
    StartingCapture,
    Capturing,
    CapturePaused,
    CaptureFailed,
    AnomalyDetected,
    SessionSaved,
}

impl SmartAutoPhase {
    pub fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Off, Language::English) => "AUTO MONITORING OFF",
            (Self::Off, Language::Arabic) => "المراقبة التلقائية متوقفة",
            (Self::AutoMonitoring, Language::English) => "AUTO MONITORING",
            (Self::AutoMonitoring, Language::Arabic) => "مراقبة تلقائية نشطة",
            (Self::GameDetected, Language::English) => "GAME DETECTED",
            (Self::GameDetected, Language::Arabic) => "تم اكتشاف لعبة",
            (Self::Attaching, Language::English) => "ATTACHING GAME",
            (Self::Attaching, Language::Arabic) => "جاري ربط اللعبة",
            (Self::StartingCapture, Language::English) => "STARTING CAPTURE",
            (Self::StartingCapture, Language::Arabic) => "جاري بدء الالتقاط",
            (Self::Capturing, Language::English) => "CAPTURING",
            (Self::Capturing, Language::Arabic) => "جاري الالتقاط",
            (Self::CapturePaused, Language::English) => "AUTO PAUSED",
            (Self::CapturePaused, Language::Arabic) => "متوقف يدوياً",
            (Self::CaptureFailed, Language::English) => "CAPTURE BLOCKED",
            (Self::CaptureFailed, Language::Arabic) => "تعذّر بدء الالتقاط",
            (Self::AnomalyDetected, Language::English) => "ANOMALY DETECTED",
            (Self::AnomalyDetected, Language::Arabic) => "تم رصد خلل بالأداء",
            (Self::SessionSaved, Language::English) => "SESSION SAVED",
            (Self::SessionSaved, Language::Arabic) => "تم حفظ الجلسة",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SmartAutoRunKey {
    pub pid: u32,
    pub start_time_secs: u64,
    pub name_lower: String,
}

impl SmartAutoRunKey {
    pub fn from_identity(id: &TrackedGameIdentity) -> Self {
        Self {
            pid: id.pid,
            start_time_secs: id.start_time_secs,
            name_lower: id.name.to_ascii_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmartAutoRunRecord {
    pub session_id: String,
    pub started_at_unix_ms: i64,
    pub last_seen_unix_ms: i64,
    pub is_smart_auto: bool,
    pub user_stopped_manually: bool,
    pub finalized: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmartSavedNotice {
    pub session_id: String,
    pub game_name: String,
    pub saved_at_unix_ms: i64,
    pub is_full_diagnostic: bool,
    pub had_anomaly_or_crash: bool,
}

/// Coordinates opt-in Smart Automatic Game Monitoring lifecycle, duplicate run prevention,
/// manual Start/Stop interoperability, and status indicators (`AUTO MONITORING`, `GAME DETECTED`,
/// `CAPTURING`, `ANOMALY DETECTED`, `SESSION SAVED`).
#[derive(Debug, Clone, Default)]
pub struct SmartAutoMonitorState {
    pub detected_game: Option<SupportedGameDetection>,
    pub active_run_is_auto: bool,
    pub smart_auto_was_enabled: bool,
    pub anomaly_detected_current: bool,
    pub status_reason: Option<(String, String)>,
    pub last_saved_notice: Option<SmartSavedNotice>,
    pub last_finalized_session_id: Option<String>,
    pub last_finalized_at_ms: i64,
    pub handled_runs: HashMap<SmartAutoRunKey, SmartAutoRunRecord>,
    pub retry_attempts: HashMap<SmartAutoRunKey, u8>,
    pub last_retry_at_ms: HashMap<SmartAutoRunKey, i64>,
    pub non_rendering_wrappers: HashSet<SmartAutoRunKey>,
}

impl SmartAutoMonitorState {
    fn resolve_run_key(&self, identity: &TrackedGameIdentity) -> SmartAutoRunKey {
        let exact = SmartAutoRunKey::from_identity(identity);
        if self.handled_runs.contains_key(&exact) {
            return exact;
        }
        // Fallback when OS start_time_secs was initially unavailable (0) and later resolved
        let name_low = identity.name.trim().to_ascii_lowercase();
        for existing in self.handled_runs.keys() {
            if existing.pid == identity.pid
                && existing.name_lower == name_low
                && (existing.start_time_secs == 0 || identity.start_time_secs == 0)
            {
                return existing.clone();
            }
        }
        exact
    }

    pub fn register_active_run(
        &mut self,
        identity: &TrackedGameIdentity,
        session_id: String,
        now_ms: i64,
        is_smart_auto: bool,
    ) {
        let key = SmartAutoRunKey::from_identity(identity);
        self.active_run_is_auto = is_smart_auto;
        self.retry_attempts.remove(&key);
        self.last_retry_at_ms.remove(&key);
        self.handled_runs.insert(
            key,
            SmartAutoRunRecord {
                session_id,
                started_at_unix_ms: now_ms,
                last_seen_unix_ms: now_ms,
                is_smart_auto,
                user_stopped_manually: false,
                finalized: false,
            },
        );
        if self.handled_runs.len() > 64 {
            let mut oldest: Option<SmartAutoRunKey> = None;
            let mut oldest_ts = i64::MAX;
            for (k, v) in &self.handled_runs {
                if v.finalized && v.last_seen_unix_ms < oldest_ts {
                    oldest_ts = v.last_seen_unix_ms;
                    oldest = Some(k.clone());
                }
            }
            if let Some(k) = oldest {
                self.handled_runs.remove(&k);
                self.retry_attempts.remove(&k);
                self.last_retry_at_ms.remove(&k);
            }
        }
    }

    pub fn touch_run_seen(&mut self, identity: &TrackedGameIdentity, now_ms: i64) {
        let key = self.resolve_run_key(identity);
        if let Some(rec) = self.handled_runs.get_mut(&key) {
            rec.last_seen_unix_ms = now_ms;
        }
    }

    /// Marks the given process run as explicitly stopped/paused by the user, inserting a record
    /// even if the run was manually started outside `register_active_run`.
    pub fn mark_manual_stop(&mut self, identity: &TrackedGameIdentity) {
        let key = self.resolve_run_key(identity);
        let entry = self
            .handled_runs
            .entry(key)
            .or_insert_with(|| SmartAutoRunRecord {
                session_id: String::new(),
                started_at_unix_ms: 0,
                last_seen_unix_ms: 0,
                is_smart_auto: self.active_run_is_auto,
                user_stopped_manually: true,
                finalized: false,
            });
        entry.user_stopped_manually = true;
    }

    pub fn clear_manual_stop(&mut self, identity: &TrackedGameIdentity) {
        let key = self.resolve_run_key(identity);
        if let Some(rec) = self.handled_runs.get_mut(&key) {
            rec.user_stopped_manually = false;
        }
        self.retry_attempts.remove(&key);
        self.last_retry_at_ms.remove(&key);
    }

    /// Clears per-run manual pause suppression when the user explicitly toggles Smart Auto Capture
    /// back ON (or turns Safe Mode OFF) in Settings so running games can be picked up immediately.
    pub fn clear_manual_stops_on_reenable(&mut self) {
        for rec in self.handled_runs.values_mut() {
            rec.user_stopped_manually = false;
        }
        self.retry_attempts.clear();
        self.last_retry_at_ms.clear();
        self.non_rendering_wrappers.clear();
        self.status_reason = None;
    }

    pub fn mark_non_rendering_wrapper(&mut self, identity: &TrackedGameIdentity) {
        if self.non_rendering_wrappers.len() >= 64 {
            self.non_rendering_wrappers.clear();
        }
        let key = self.resolve_run_key(identity);
        self.non_rendering_wrappers.insert(key);
        self.non_rendering_wrappers
            .insert(SmartAutoRunKey::from_identity(identity));
    }

    pub fn is_non_rendering_wrapper(&self, identity: &TrackedGameIdentity) -> bool {
        let exact = SmartAutoRunKey::from_identity(identity);
        if self.non_rendering_wrappers.contains(&exact) {
            return true;
        }
        let name_low = identity.name.trim().to_ascii_lowercase();
        self.non_rendering_wrappers.iter().any(|k| {
            k.pid == identity.pid
                && k.name_lower == name_low
                && (k.start_time_secs == 0 || identity.start_time_secs == 0)
        })
    }

    pub fn is_manually_stopped(&self, identity: &TrackedGameIdentity) -> bool {
        let key = self.resolve_run_key(identity);
        self.handled_runs
            .get(&key)
            .is_some_and(|r| r.user_stopped_manually)
    }

    pub fn can_retry_transient_failure(&self, identity: &TrackedGameIdentity, now_ms: i64) -> bool {
        const MAX_AUTO_RETRIES: u8 = 2;
        const RETRY_COOLDOWN_MS: i64 = 4_000;
        let key = self.resolve_run_key(identity);
        let attempts = self.retry_attempts.get(&key).copied().unwrap_or(0);
        if attempts >= MAX_AUTO_RETRIES {
            return false;
        }
        let last_ms = self.last_retry_at_ms.get(&key).copied().unwrap_or(i64::MIN);
        now_ms.saturating_sub(last_ms) >= RETRY_COOLDOWN_MS
    }

    pub fn record_retry_attempt(&mut self, identity: &TrackedGameIdentity, now_ms: i64) {
        let key = self.resolve_run_key(identity);
        let count = self.retry_attempts.entry(key.clone()).or_insert(0);
        *count = count.saturating_add(1);
        self.last_retry_at_ms.insert(key, now_ms);
    }

    pub fn reset_retry(&mut self, identity: &TrackedGameIdentity) {
        let key = self.resolve_run_key(identity);
        self.retry_attempts.remove(&key);
        self.last_retry_at_ms.remove(&key);
    }

    pub fn mark_run_finalized(
        &mut self,
        identity: &TrackedGameIdentity,
        session_id: &str,
        now_ms: i64,
        is_full_diagnostic: bool,
        had_anomaly_or_crash: bool,
    ) {
        let key = self.resolve_run_key(identity);
        if let Some(rec) = self.handled_runs.get_mut(&key) {
            rec.finalized = true;
            rec.last_seen_unix_ms = now_ms;
        }
        self.last_finalized_session_id = Some(session_id.to_owned());
        self.last_finalized_at_ms = now_ms;
        self.last_saved_notice = Some(SmartSavedNotice {
            session_id: session_id.to_owned(),
            game_name: identity.name.clone(),
            saved_at_unix_ms: now_ms,
            is_full_diagnostic,
            had_anomaly_or_crash,
        });
    }

    /// Returns `true` only if Smart Auto Capture is allowed to attach to this process run without
    /// creating a duplicate session or overriding an explicit manual Stop Capture.
    pub fn can_auto_attach_run(&self, identity: &TrackedGameIdentity) -> bool {
        if self.is_non_rendering_wrapper(identity) {
            return false;
        }
        let key = self.resolve_run_key(identity);
        match self.handled_runs.get(&key) {
            Some(rec) => !rec.user_stopped_manually && !rec.finalized,
            None => true,
        }
    }

    pub fn existing_session_id_for_run(&self, identity: &TrackedGameIdentity) -> Option<&str> {
        let key = self.resolve_run_key(identity);
        self.handled_runs.get(&key).map(|r| r.session_id.as_str())
    }
}

/// High-level semantic verdict tier for V6.13 plain-language diagnostic panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainDiagnosticVerdict {
    Healthy,
    Info,
    Caution,
    Critical,
    Insufficient,
}

/// One evidence-honest bullet in a V6.13 plain-language diagnostic explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainDiagnosticEvidenceItem {
    pub label_en: String,
    pub label_ar: String,
    pub kind: EvidenceStatus,
    pub is_amber: bool,
    pub is_red: bool,
}

/// Unified hardware telemetry summary extracted from live or archived telemetry frames.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GameTelemetryAggregates {
    pub sample_count: usize,
    pub gpu_util_avg_pct: Option<f32>,
    pub gpu_util_max_pct: Option<u32>,
    pub gpu_temp_avg_c: Option<f32>,
    pub gpu_temp_max_c: Option<u32>,
    pub cpu_util_avg_pct: Option<f32>,
    pub cpu_max_thread_pct: Option<f32>,
    pub cpu_temp_max_c: Option<f32>,
    pub ram_peak_pct: Option<f64>,
    pub commit_peak_pct: Option<f64>,
    pub vram_peak_pct: Option<f64>,
}

impl GameTelemetryAggregates {
    /// Summarizes hardware utilization, thermal peaks, single-thread peaks, and memory pressure
    /// across any telemetry frame slice (live ring buffer or saved archive).
    pub fn from_telemetry_frames(frames: &[TelemetryFrame]) -> Self {
        let mut out = Self {
            sample_count: frames.len(),
            ..Self::default()
        };
        if frames.is_empty() {
            return out;
        }
        let mut gpu_u_sum = 0.0f64;
        let mut gpu_u_cnt = 0usize;
        let mut gpu_t_sum = 0.0f64;
        let mut gpu_t_cnt = 0usize;
        let mut cpu_sum = 0.0f64;

        for f in frames {
            cpu_sum += f.cpu_total_pct as f64;
            for &c in &f.cpu_per_core_pct {
                if c.is_finite() {
                    out.cpu_max_thread_pct = Some(out.cpu_max_thread_pct.map_or(c, |m| m.max(c)));
                }
            }
            if let Some(t) = f.cpu_temp_c.value.filter(|v| v.is_finite()) {
                out.cpu_temp_max_c = Some(out.cpu_temp_max_c.map_or(t, |m| m.max(t)));
            }
            if let Some(u) = f.gpu.utilization_pct.value {
                gpu_u_sum += u as f64;
                gpu_u_cnt += 1;
                out.gpu_util_max_pct = Some(out.gpu_util_max_pct.map_or(u, |m| m.max(u)));
            }
            if let Some(t) = f.gpu.temperature_c.value {
                gpu_t_sum += t as f64;
                gpu_t_cnt += 1;
                out.gpu_temp_max_c = Some(out.gpu_temp_max_c.map_or(t, |m| m.max(t)));
            }
            if f.memory.total_physical_mb > 0 {
                let pct = (f.memory.in_use_physical_mb as f64 / f.memory.total_physical_mb as f64)
                    * 100.0;
                out.ram_peak_pct = Some(out.ram_peak_pct.map_or(pct, |m| m.max(pct)));
            }
            if let (Some(ct), Some(cl)) = (
                f.memory.commit_total_mb.value,
                f.memory.commit_limit_mb.value.filter(|&v| v > 0),
            ) {
                let pct = (ct as f64 / cl as f64) * 100.0;
                out.commit_peak_pct = Some(out.commit_peak_pct.map_or(pct, |m| m.max(pct)));
            }
            if let (Some(vu), Some(vt)) = (
                f.gpu.vram_used_mb.value,
                f.gpu.vram_total_mb.value.filter(|&v| v > 0),
            ) {
                let pct = (vu as f64 / vt as f64) * 100.0;
                out.vram_peak_pct = Some(out.vram_peak_pct.map_or(pct, |m| m.max(pct)));
            }
        }
        out.cpu_util_avg_pct = Some((cpu_sum / frames.len() as f64) as f32);
        if gpu_u_cnt > 0 {
            out.gpu_util_avg_pct = Some((gpu_u_sum / gpu_u_cnt as f64) as f32);
        }
        if gpu_t_cnt > 0 {
            out.gpu_temp_avg_c = Some((gpu_t_sum / gpu_t_cnt as f64) as f32);
        }
        out
    }
}

/// Input parameters for deterministic V6.13 plain-language game session interpretation.
pub struct GameDiagnosticInput<'a> {
    pub game_name: &'a str,
    pub is_archived: bool,
    pub frame_sum: Option<&'a FrameStatsSummary>,
    pub focused_sum: Option<&'a FrameStatsSummary>,
    pub scope_used: AnalysisScope,
    pub hw: &'a GameTelemetryAggregates,
    pub crash_diagnosis: Option<&'a GameCrashDiagnosis>,
}

/// Complete plain-language explanation answering what happened, whether it is normal or abnormal,
/// what verified/correlated/missing evidence supports it, and safe next steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainLanguageGameDiagnosis {
    pub verdict: PlainDiagnosticVerdict,
    pub badge_en: String,
    pub badge_ar: String,
    pub what_happening_en: String,
    pub what_happening_ar: String,
    pub is_normal_en: String,
    pub is_normal_ar: String,
    pub evidence: Vec<PlainDiagnosticEvidenceItem>,
    pub next_step_en: String,
    pub next_step_ar: String,
}

impl PlainLanguageGameDiagnosis {
    pub fn verdict_badge(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.badge_en,
            Language::Arabic => &self.badge_ar,
        }
    }

    pub fn what_happening(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.what_happening_en,
            Language::Arabic => &self.what_happening_ar,
        }
    }

    pub fn is_normal_text(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.is_normal_en,
            Language::Arabic => &self.is_normal_ar,
        }
    }

    pub fn next_step(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.next_step_en,
            Language::Arabic => &self.next_step_ar,
        }
    }
}

fn push_evidence_item(
    list: &mut Vec<PlainDiagnosticEvidenceItem>,
    kind: EvidenceStatus,
    is_amber: bool,
    is_red: bool,
    label_en: String,
    label_ar: String,
) {
    list.push(PlainDiagnosticEvidenceItem {
        label_en,
        label_ar,
        kind,
        is_amber,
        is_red,
    });
}

/// Builds a deterministic, evidence-honest bilingual summary for a live or archived game session.
pub fn build_plain_game_diagnosis(input: &GameDiagnosticInput<'_>) -> PlainLanguageGameDiagnosis {
    let mut evidence = Vec::new();
    let mut has_critical = false;
    let mut has_caution = false;

    let session_kind_en = if input.is_archived {
        "Recorded session"
    } else {
        "Current session"
    };
    let session_kind_ar = if input.is_archived {
        "الجلسة المسجلة"
    } else {
        "الجلسة الحالية"
    };

    // 1. Crash / Hang / TDR verification first (only Critical when actually verified).
    let verified_crash = input.crash_diagnosis.is_some_and(|d| {
        d.has_confirmed_incident && d.evidence_status == EvidenceStatus::VerifiedObservation
    });
    if let Some(diag) = input.crash_diagnosis {
        if verified_crash {
            has_critical = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!("Crash/Freeze finding: {}", diag.cause_en),
                format!("تشخيص التعطل: {}", diag.cause_ar),
            );
        } else if diag.has_confirmed_incident {
            has_caution = true;
            push_evidence_item(
                &mut evidence,
                diag.evidence_status,
                true,
                false,
                format!("Correlated stability signal: {}", diag.cause_en),
                format!("إشارة استقرار مرتبطة: {}", diag.cause_ar),
            );
        }
    }

    // 2. FPS, 1% / 0.1% Low & Frame-time spikes / confirmed stutters + background exclusions.
    let mut fps_is_degraded = false;
    let zero_focused_gameplay = input.scope_used == AnalysisScope::FullSession
        && input.frame_sum.is_some_and(|fs| {
            input
                .focused_sum
                .is_some_and(|f| f.frame_count == 0 || f.duration_s <= 0.0)
                || (fs.confirmed_focused_stutter_count == 0
                    && fs.non_gameplay_episode_count() > 0
                    && input.focused_sum.is_none())
        });
    if let Some(fs) = input.frame_sum {
        let excl_ref = input.focused_sum.unwrap_or(fs);
        let excl_frames = excl_ref.total_excluded_frames();
        let excl_s = excl_ref.total_excluded_time_s();
        if fs.frame_count >= 30 {
            let low1 = fs.canonical_1_pct_low_fps();
            let low01 = fs.canonical_0_1_pct_low_fps();
            let low1_txt_en = low1
                .map(|v| format!("{v:.1} FPS"))
                .unwrap_or_else(|| "N/A".into());
            let low01_txt = low01
                .map(|v| format!("{v:.1} FPS"))
                .unwrap_or_else(|| "N/A (<200 frames)".into());
            let low01_txt_ar = low01
                .map(|v| format!("{v:.1} FPS"))
                .unwrap_or_else(|| "غير متاح (<200 إطار)".into());

            let stutters = fs.confirmed_focused_stutter_count;
            let low1_ratio = low1.map(|v| v / fs.avg_fps.max(1.0)).unwrap_or(1.0);
            let skip_full_session_variance = zero_focused_gameplay
                || (stutters == 0
                    && input.scope_used == AnalysisScope::FullSession
                    && (fs.non_gameplay_episode_count() > 0 || excl_frames > 0));
            fps_is_degraded = if skip_full_session_variance {
                false
            } else {
                stutters >= 3
                    || (low1.is_some_and(|v| v < 45.0) && fs.avg_fps >= 75.0)
                    || low1_ratio < 0.42
            };
            let mild_variance = if skip_full_session_variance {
                false
            } else {
                !fps_is_degraded && (stutters > 0 || low1_ratio < 0.55)
            };
            if fps_is_degraded || mild_variance {
                has_caution = true;
            }

            if zero_focused_gameplay {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::InsufficientEvidence,
                    false,
                    false,
                    format!(
                        "Focused Gameplay duration is 0.0s ({excl_frames} non-gameplay frames / {excl_s:.1}s excluded; 0 confirmed gameplay stutters)."
                    ),
                    format!(
                        "مدة اللعب النشط في المقدمة 0.0 ثانية (تم استبعاد {excl_frames} إطار خلفية/انتقال خلال {excl_s:.1} ث؛ 0 نوبة تقطيع لعب مؤكدة)."
                    ),
                );
            }

            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                fps_is_degraded,
                false,
                format!(
                    "{}: Avg {:.1} FPS | 1% Low {} | 0.1% Low {} | Worst frame {:.1} ms.",
                    input.scope_used.label(Language::English),
                    fs.avg_fps,
                    low1_txt_en,
                    low01_txt,
                    fs.worst_frame_time_ms,
                ),
                format!(
                    "{}: متوسط {:.1} FPS | أدنى 1% {} | أدنى 0.1% {} | أسوأ إطار {:.1} ms.",
                    input.scope_used.label(Language::Arabic),
                    fs.avg_fps,
                    low1_txt_en,
                    low01_txt_ar,
                    fs.worst_frame_time_ms,
                ),
            );

            let fg_spikes_count = fs
                .spikes
                .iter()
                .filter(|s| !is_non_gameplay_spike(s, &fs.stutter_episodes))
                .count();
            let non_gp_spikes = fs.stutter_spike_count.saturating_sub(fg_spikes_count);
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                stutters > 0,
                false,
                if non_gp_spikes > 0 {
                    format!(
                        "Frame-time pacing: {} confirmed gameplay stutter episode(s), {} foreground spike(s) above {:.1} ms ({} unfocused/transition spikes excluded).",
                        stutters, fg_spikes_count, fs.effective_spike_threshold_ms, non_gp_spikes
                    )
                } else {
                    format!(
                        "Frame-time pacing: {} confirmed gameplay stutter episode(s), {} isolated spike(s) above {:.1} ms.",
                        stutters, fg_spikes_count, fs.effective_spike_threshold_ms
                    )
                },
                {
                    let ar_stutter_phrase = |n: usize| -> String {
                        match n {
                            0 => "0 نوبات تقطيع لعب مؤكدة".to_owned(),
                            1 => "نوبة تقطيع لعب واحدة مؤكدة".to_owned(),
                            2 => "نوبتا تقطيع لعب مؤكدتان".to_owned(),
                            3..=10 => format!("{n} نوبات تقطيع لعب مؤكدة"),
                            _ => format!("{n} نوبة تقطيع لعب مؤكدة"),
                        }
                    };
                    let ar_spike_phrase = |n: usize, kind: &str| -> String {
                        match n {
                            0 => format!("0 قفزات {kind}"),
                            1 => format!("قفزة {kind} واحدة"),
                            2 if kind == "أمامية" => "قفزتان أماميتان".to_owned(),
                            2 => format!("قفزتا {kind}"),
                            3..=10 => format!("{n} قفزات {kind}"),
                            _ => format!("{n} قفزة {kind}"),
                        }
                    };
                    if non_gp_spikes > 0 {
                        format!(
                            "انتظام الإطارات: {}، و{} فوق عتبة {:.1} ms ({} مستبعدة).",
                            ar_stutter_phrase(stutters),
                            ar_spike_phrase(fg_spikes_count, "أمامية"),
                            fs.effective_spike_threshold_ms,
                            ar_spike_phrase(non_gp_spikes, "خلفية/انتقال"),
                        )
                    } else {
                        format!(
                            "انتظام الإطارات: {}، و{} فوق عتبة {:.1} ms.",
                            ar_stutter_phrase(stutters),
                            ar_spike_phrase(fg_spikes_count, "إطار"),
                            fs.effective_spike_threshold_ms,
                        )
                    }
                },
            );

            if excl_frames > 0 || excl_s >= 1.0 {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    false,
                    false,
                    format!(
                        "Alt+Tab & background filtering: {excl_frames} non-gameplay frames ({excl_s:.1}s) excluded so minimized menus did not skew lows or stutters."
                    ),
                    format!(
                        "استبعاد الخلفية والانتقال (Alt+Tab): تم عزل {excl_frames} إطاراً ({excl_s:.1}ث) حتى لا تشوّه القوائم الخلفية نتائج اللعب."
                    ),
                );
            }
        } else {
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::InsufficientEvidence,
                false,
                false,
                format!(
                    "Limited frame capture ({} frames): >=30 gameplay frames required for reliable 1% Low FPS.",
                    fs.frame_count
                ),
                format!(
                    "عينات إطارات محدودة ({} إطار): يلزم >=30 إطار لعب لحساب 1% Low بموثوقية.",
                    fs.frame_count
                ),
            );
        }
    } else {
        push_evidence_item(
            &mut evidence,
            EvidenceStatus::InsufficientEvidence,
            false,
            false,
            "No PresentMon FPS frame stream attached to this session; frame pacing conclusions are unavailable.".into(),
            "لا يتوفر تدفق إطارات PresentMon لهذه الجلسة؛ لا يمكن استنتاج انتظام الفريمات.".into(),
        );
    }

    // 3. GPU Utilization & Temperature (strictly healthy when saturated normally in 3D workloads).
    if let Some(gpu_u) = input.hw.gpu_util_avg_pct {
        let t_max = input.hw.gpu_temp_max_c;
        let temp_note_en = t_max
            .map(|t| format!("peak GPU temp {t}°C"))
            .unwrap_or_else(|| "GPU temp sensor unavailable".into());
        let temp_note_ar = t_max
            .map(|t| format!("ذروة حرارة البطاقة {t}°C"))
            .unwrap_or_else(|| "مستشعر حرارة البطاقة غير متاح".into());

        if let Some(t) = t_max {
            if t >= 90 {
                has_critical = true;
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    false,
                    true,
                    format!("GPU thermal limit reached: peak {t}°C at {gpu_u:.0}% load — thermal throttling risk."),
                    format!("وصلت البطاقة للحد الحراري: ذروة {t}°C مع استغلال {gpu_u:.0}% — خطر خفض التردد حرارياً."),
                );
            } else if t >= 82 {
                has_caution = true;
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    true,
                    false,
                    format!("Elevated GPU temperature ({t}°C) alongside {gpu_u:.0}% average utilization."),
                    format!("حرارة بطاقة الرسوميات مرتفعة نسبياً ({t}°C) مع متوسط استغلال {gpu_u:.0}%."),
                );
            } else if gpu_u >= 90.0 {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    false,
                    false,
                    format!("Healthy GPU saturation ({gpu_u:.0}% avg load, {temp_note_en}): normal GPU-bound 3D rendering, not a fault."),
                    format!("استثمار طبيعي كامل للبطاقة الرسومية ({gpu_u:.0}%، {temp_note_ar}): سلوك طبيعي للألعاب وليس خللاً بالعتاد."),
                );
            } else if gpu_u < 65.0 && fps_is_degraded {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::SupportedHypothesis,
                    true,
                    false,
                    format!("Modest GPU load ({gpu_u:.0}% avg, {temp_note_en}) during choppy pacing — frame delivery may be limited by CPU threads, frame cap, or engine hitches rather than GPU power."),
                    format!("حمل البطاقة متوسط/منخفض ({gpu_u:.0}%، {temp_note_ar}) مع تذبذب الإطارات — قد يكون القيد من خيط معالجة أو محرك اللعبة وليس عطل GPU."),
                );
            } else {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    false,
                    false,
                    format!("GPU load averaged {gpu_u:.0}% with {temp_note_en} (within normal operating envelope)."),
                    format!("متوسط استغلال البطاقة الرسومية {gpu_u:.0}% و{temp_note_ar} (ضمن النطاق الطبيعي)."),
                );
            }
        } else if gpu_u >= 90.0 {
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                false,
                format!("High GPU utilization ({gpu_u:.0}% avg) reflects expected 3D workload saturation; {temp_note_en}."),
                format!("استغلال مرتفع للبطاقة ({gpu_u:.0}%) يعكس ضغط رسومي طبيعي؛ {temp_note_ar}."),
            );
        }
    }

    // 4. CPU Load, Single-Thread Saturation & Temperature availability.
    if let Some(cpu_avg) = input.hw.cpu_util_avg_pct {
        if let Some(max_t) = input.hw.cpu_max_thread_pct {
            if max_t >= 88.0 && cpu_avg < 55.0 {
                has_caution = true;
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::SupportedHypothesis,
                    true,
                    false,
                    format!("Single-thread CPU saturation observed: peak logical thread hit {max_t:.0}% while total CPU averaged only {cpu_avg:.0}%."),
                    format!("لوحظ تشبع خيط معالجة منفرد: بلغت ذروة أحد الخيوط {max_t:.0}% بينما متوسط المعالج الكلي {cpu_avg:.0}% فقط."),
                );
            } else if cpu_avg >= 88.0 {
                has_caution = true;
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    true,
                    false,
                    format!("High total CPU load ({cpu_avg:.0}% avg, peak thread {max_t:.0}%) leaves limited scheduling headroom."),
                    format!("ضغط كلي مرتفع على المعالج (متوسط {cpu_avg:.0}%، أعلى خيط {max_t:.0}%) مما يقلص الهامش المتاح."),
                );
            } else {
                push_evidence_item(
                    &mut evidence,
                    EvidenceStatus::VerifiedObservation,
                    false,
                    false,
                    format!(
                        "CPU load stayed balanced ({cpu_avg:.0}% avg, peak thread {max_t:.0}%)."
                    ),
                    format!("حمل المعالج متوازن (متوسط {cpu_avg:.0}%، أعلى خيط {max_t:.0}%)."),
                );
            }
        }
    }
    if let Some(ct) = input.hw.cpu_temp_max_c {
        if ct >= 88.0 {
            has_critical = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!(
                    "High CPU package temperature peak ({ct:.0}°C) — near thermal throttle zone."
                ),
                format!("ذروة حرارة المعالج مرتفعة جداً ({ct:.0}°C) — قريبة من حد الخفض الحراري."),
            );
        }
    } else if input.hw.sample_count > 0 {
        push_evidence_item(
            &mut evidence,
            EvidenceStatus::InsufficientEvidence,
            false,
            false,
            "CPU temperature sensor unavailable in Safe Read-Only mode (no kernel driver installed).".into(),
            "مستشعر حرارة المعالج غير متاح في وضع القراءة الآمن (دون تعريف نواة).".into(),
        );
    }

    // 5. Physical RAM, Commit Pressure & Dedicated VRAM Allocation.
    if let Some(ram_p) = input.hw.ram_peak_pct {
        if ram_p >= 95.0 {
            has_critical = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!("Severe physical RAM pressure ({ram_p:.0}% peak): OS paging can directly cause multi-frame hitches."),
                format!("ضغط شديد على الذاكرة العشوائية ({ram_p:.0}%): قد يؤدي إلى ترحيل للقرص وتقطيع ملحوظ."),
            );
        } else if ram_p >= 85.0 {
            has_caution = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                true,
                false,
                format!("Elevated physical RAM occupancy ({ram_p:.0}% peak)."),
                format!("استهلاك مرتفع للذاكرة العشوائية (ذروة {ram_p:.0}%)."),
            );
        }
    }
    if let Some(com_p) = input.hw.commit_peak_pct {
        if com_p >= 95.0 {
            has_critical = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!("Virtual commit charge reached {com_p:.0}% of commit limit — risk of allocation failures."),
                format!("بلغ الالتزام الافتراضي للذاكرة {com_p:.0}% من الحد الأقصى — خطر فشل التخصيص."),
            );
        }
    }
    if let Some(vram_p) = input.hw.vram_peak_pct {
        if vram_p >= 94.0 {
            has_caution = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                true,
                false,
                format!("VRAM allocation reached {vram_p:.0}% of dedicated capacity (high texture budget, not a GPU fault; check for streaming stutters)."),
                format!("بلغ تخصيص VRAM نسبة {vram_p:.0}% من السعة المخصصة (امتلاء ميزانية الخامات وليس خللاً؛ راقب تقطيع التحميل)."),
            );
        }
    }

    // Synthesize clear 3-question conclusion: What is happening / Normal vs Concerning / Next step.
    let frame_count = input.frame_sum.map(|s| s.frame_count).unwrap_or(0);
    let verdict = if has_critical {
        PlainDiagnosticVerdict::Critical
    } else if input.frame_sum.is_none() || frame_count < 30 || zero_focused_gameplay {
        if has_caution {
            PlainDiagnosticVerdict::Caution
        } else {
            PlainDiagnosticVerdict::Insufficient
        }
    } else if has_caution {
        PlainDiagnosticVerdict::Caution
    } else {
        PlainDiagnosticVerdict::Healthy
    };

    let (badge_en, badge_ar) = match verdict {
        PlainDiagnosticVerdict::Healthy => ("Normal & Healthy", "طبيعي ومستقر"),
        PlainDiagnosticVerdict::Info => ("Informational", "معلوماتي"),
        PlainDiagnosticVerdict::Caution => ("Concerning Signals", "مؤشرات تستحق المراجعة"),
        PlainDiagnosticVerdict::Critical => ("Critical / Action Needed", "حالة حرجة / يلزم فحص"),
        PlainDiagnosticVerdict::Insufficient => ("Limited Evidence", "أدلة غير مكتملة"),
    };

    let game_lbl = if input.game_name.trim().is_empty() {
        "Active Title"
    } else {
        input.game_name
    };
    let fs_opt = input.frame_sum.filter(|s| s.frame_count >= 30);

    let (what_happening_en, what_happening_ar, is_normal_en, is_normal_ar, next_step_en, next_step_ar) =
        match (verdict, fs_opt) {
            (PlainDiagnosticVerdict::Critical, _) if verified_crash => (
                format!("{session_kind_en} for {game_lbl} recorded a confirmed crash, hang, or display timeout event."),
                format!("{session_kind_ar} للعبة {game_lbl} سجلت حادثة تعطل أو تجمد أو انقطاع عرض مؤكدة."),
                "Abnormal: Corroborated system/application stability events occurred alongside this game run.".into(),
                "غير طبيعي: توجد أحداث استقرار موثقة بالنظام متزامنة مع تشغيل اللعبة.".into(),
                "Inspect the Crash & Freeze tab and Windows Events panel for exact module names and faulting driver timestamps.".into(),
                "افحص تبويب الأعطال والتجمد وسجل أحداث Windows لمعرفة اسم الوحدة أو التعريف المسبب.".into(),
            ),
            (PlainDiagnosticVerdict::Critical, _) => (
                format!("{session_kind_en} for {game_lbl} hit a critical thermal limit or severe memory exhaustion threshold."),
                format!("{session_kind_ar} للعبة {game_lbl} وصلت إلى حد حراري حرج أو استنزاف شديد للذاكرة."),
                "Abnormal: Temperature or RAM/commit pressure crossed safe operating margins.".into(),
                "غير طبيعي: تجاوزت الحرارة أو ضغط الذاكرة الحدود التشغيلية الآمنة.".into(),
                "Check case airflow/fan speeds if thermal, or close background RAM-heavy apps before retesting.".into(),
                "تحقق من التهوية وسرعة المراوح إذا كان حرارياً، أو أغلق التطبيقات المستهلكة للذاكرة وأعد التجربة.".into(),
            ),
            (_, Some(fs)) if zero_focused_gameplay => {
                let excl_ref = input.focused_sum.unwrap_or(fs);
                let excl_s = excl_ref.total_excluded_time_s();
                let bg_eps = fs.non_gameplay_episode_count();
                let excl_note_en = if bg_eps > 0 || excl_s > 0.05 {
                    format!(
                        " All {} spike(s) / {bg_eps} episode(s) ({excl_s:.1}s) occurred while unfocused or during Alt+Tab transitions — not during active gameplay.",
                        fs.stutter_spike_count
                    )
                } else {
                    String::new()
                };
                let excl_note_ar = if bg_eps > 0 || excl_s > 0.05 {
                    format!(
                        " جميع القفزات ({}) / النوبات ({bg_eps}، {excl_s:.1} ث) حدثت أثناء وجود النافذة في الخلفية أو أثناء Alt+Tab وليست تقطيعاً أثناء اللعب الفعلي.",
                        fs.stutter_spike_count
                    )
                } else {
                    String::new()
                };
                (
                    format!(
                        "{session_kind_en} for {game_lbl} recorded 0.0s of focused foreground gameplay and 0 confirmed gameplay stutters (Full Session fallback: {:.1} FPS across {} frames).{excl_note_en}",
                        fs.avg_fps, fs.frame_count
                    ),
                    format!(
                        "{session_kind_ar} للعبة {game_lbl} سجلت 0.0 ثانية من اللعب النشط في المقدمة و0 نوبة تقطيع لعب مؤكدة (نطاق الجلسة الكاملة: {:.1} FPS عبر {} إطار).{excl_note_ar}",
                        fs.avg_fps, fs.frame_count
                    ),
                    "Insufficient focused gameplay evidence: background throttling or Alt+Tab transitions do not establish in-game stuttering.".into(),
                    "أدلة اللعب النشط غير مكتملة: تقييد الخلفية أو تبديل النوافذ (Alt+Tab) لا يُثبت وجود تقطيع أثناء اللعب الفعلي.".into(),
                    "Switch focus into active in-game play (or record a Manual Gameplay Segment) for at least 30–60 seconds to measure focused pacing.".into(),
                    "وجّه التركيز إلى داخل اللعب الفعلي (أو سجّل مقطع لعب يدوي) لمدة 30–60 ثانية على الأقل لقياس السلاسة الحقيقية.".into(),
                )
            }
            (PlainDiagnosticVerdict::Caution, Some(fs)) => {
                let low1 = fs.canonical_1_pct_low_fps().map(|v| format!("{v:.1}")).unwrap_or_else(|| "N/A".into());
                let stutters = fs.confirmed_focused_stutter_count;
                (
                    format!(
                        "{session_kind_en} for {game_lbl} averaged {:.1} FPS, with 1% Low at {low1} FPS and {stutters} confirmed stutter(s).",
                        fs.avg_fps
                    ),
                    {
                        let stutter_ar = match stutters {
                            0 => "دون أي نوبات تقطيع مؤكدة".to_owned(),
                            1 => "مع نوبة تقطيع واحدة مؤكدة".to_owned(),
                            2 => "مع نوبتي تقطيع مؤكدتين".to_owned(),
                            3..=10 => format!("مع {stutters} نوبات تقطيع مؤكدة"),
                            _ => format!("مع {stutters} نوبة تقطيع مؤكدة"),
                        };
                        format!(
                            "{session_kind_ar} للعبة {game_lbl} حققت متوسط {:.1} FPS، مع 1% Low عند {low1} FPS، {stutter_ar}.",
                            fs.avg_fps
                        )
                    },
                    if fps_is_degraded {
                        "Concerning pacing: Frame times dipped noticeably during active gameplay even if average FPS looked acceptable.".into()
                    } else if stutters == 0 {
                        "No confirmed gameplay stutters (0), though non-frame hardware or thermal signals warrant attention.".into()
                    } else {
                        "Partially elevated metrics: Performance is playable overall, but minor stutters or resource contention appeared.".into()
                    },
                    if fps_is_degraded {
                        "يوجد تذبذب يستحق الانتباه: هبطت الإطارات في اللحظات الثقيلة رغم ارتفاع المتوسط العام.".into()
                    } else if stutters == 0 {
                        "لا توجد نوبات تقطيع لعب مؤكدة (0)، لكن توجد مؤشرات عتاد أو حرارة تستحق المراجعة.".into()
                    } else {
                        "مؤشرات متوسطة الانتباه: الأداء العام قابل للعب مع وجود تقطيع طفيف أو ضغط جزئي في الموارد.".into()
                    },
                    "Open Stutters (Alt+3) to inspect Before/During/After telemetry around each episode, or compare against another run.".into(),
                    "افتح تبويب التقطيع (Alt+3) لمراجعة حالة العتاد قبل وأثناء وبعد كل نوبة، أو قارن مع جلسة أخرى.".into(),
                )
            }
            (PlainDiagnosticVerdict::Healthy, Some(fs)) => {
                let low1 = fs.canonical_1_pct_low_fps().map(|v| format!("{v:.1}")).unwrap_or_else(|| "N/A".into());
                let gpu_note_en = input
                    .hw
                    .gpu_util_avg_pct
                    .filter(|&u| u >= 90.0)
                    .map(|u| format!(" GPU saturation at {u:.0}% is normal 3D workload behavior."))
                    .unwrap_or_default();
                let gpu_note_ar = input
                    .hw
                    .gpu_util_avg_pct
                    .filter(|&u| u >= 90.0)
                    .map(|u| format!(" استغلال GPU بنسبة {u:.0}% سلوك طبيعي للألعاب ثلاثية الأبعاد."))
                    .unwrap_or_default();
                (
                    format!(
                        "{session_kind_en} for {game_lbl} delivered steady pacing ({:.1} FPS avg, 1% Low {low1} FPS, {} confirmed stutters).{gpu_note_en}",
                        fs.avg_fps, fs.confirmed_focused_stutter_count
                    ),
                    format!(
                        "{session_kind_ar} للعبة {game_lbl} أظهرت سلاسة مستقرة (متوسط {:.1} FPS، أدنى 1% {low1} FPS، {} تقطيع مؤكد).{gpu_note_ar}",
                        fs.avg_fps, fs.confirmed_focused_stutter_count
                    ),
                    "Normal & Healthy: Frame pacing, low-percentile stability, and verified hardware sensors show no fault evidence.".into(),
                    "طبيعي ومستقر: انتظام الإطارات وأدنى النسب وقراءات العتاد المتاحة لا تُظهر دليلاً على عطل.".into(),
                    "No troubleshooting needed. You can keep this session as a clean baseline for future Comparisons.".into(),
                    "لا يلزم أي إجراء تصحيحي؛ يمكنك الاحتفاظ بهذه الجلسة كمرجع نظيف للمقارنات المستقبلية.".into(),
                )
            }
            (_, _) => (
                format!("{session_kind_en} for {game_lbl} does not yet contain enough focused gameplay frames for a full pacing verdict."),
                format!("{session_kind_ar} للعبة {game_lbl} لا تحتوي بعد على إطارات لعب كافية لإصدار تقييم كامل للسلاسة."),
                "Insufficient frame evidence: Hardware counters alone cannot verify frame-time smoothness.".into(),
                "أدلة غير مكتملة: مؤشرات العتاد وحدها لا تكفي لتأكيد سلاسة زمن الإطار.".into(),
                "Capture at least 30–60 seconds of active in-game movement with PresentMon active.".into(),
                "سجّل 30–60 ثانية على الأقل أثناء اللعب الفعلي مع تفعيل PresentMon للحصول على تشخيص دقيق.".into(),
            ),
        };

    PlainLanguageGameDiagnosis {
        verdict,
        badge_en: badge_en.into(),
        badge_ar: badge_ar.into(),
        what_happening_en,
        what_happening_ar,
        is_normal_en,
        is_normal_ar,
        evidence,
        next_step_en,
        next_step_ar,
    }
}

/// Builds a concise, evidence-grounded plain-language summary for the System Overview screen
/// that strictly reflects whichever categories actually triggered (thermal vs memory vs crash vs storage).
pub fn build_plain_system_health_diagnosis(
    latest: Option<&TelemetryFrame>,
    findings_count: usize,
    critical_findings: usize,
) -> PlainLanguageGameDiagnosis {
    build_plain_system_health_diagnosis_detailed(
        latest,
        findings_count,
        critical_findings,
        false,
        false,
        critical_findings > 0,
        false,
    )
}

/// Evaluates System Overview plain-language diagnosis directly against live telemetry and active
/// `DiagnosticFinding` items so alert copy never mentions uninvolved categories (e.g. thermal or crash
/// when only physical memory saturation is active).
pub fn build_plain_system_health_diagnosis_for_findings(
    latest: Option<&TelemetryFrame>,
    findings: &[crate::diagnostics::DiagnosticFinding],
) -> PlainLanguageGameDiagnosis {
    use crate::diagnostics::EvidenceStatus;
    let mut crit_count = 0usize;
    let mut has_crash_crit = false;
    let mut has_storage_crit = false;
    let mut has_mem_crit = false;
    for f in findings {
        let is_verified = f.status == EvidenceStatus::VerifiedObservation;
        if f.id.starts_with("whea-kp41") || f.id.starts_with("gpu-tdr") {
            if is_verified {
                crit_count += 1;
                has_crash_crit = true;
            }
        } else if f.id.starts_with("storage-smart-fail") {
            if is_verified {
                crit_count += 1;
                has_storage_crit = true;
            }
        } else if f.id.starts_with("mem-pressure-SustainedMemoryExhaustion")
            || f.id.starts_with("mem-pressure-CommitLimitPressure")
            || f.id.starts_with("mem-pressure-PhysicalMemoryPressure")
        {
            if is_verified {
                crit_count += 1;
                has_mem_crit = true;
            }
        } else if is_verified && f.id.contains("Critical") {
            crit_count += 1;
        }
    }
    build_plain_system_health_diagnosis_detailed(
        latest,
        findings.len(),
        crit_count,
        false,
        has_mem_crit,
        has_crash_crit,
        has_storage_crit,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_plain_system_health_diagnosis_detailed(
    latest: Option<&TelemetryFrame>,
    findings_count: usize,
    critical_findings: usize,
    thermal_finding: bool,
    memory_finding: bool,
    crash_finding: bool,
    storage_finding: bool,
) -> PlainLanguageGameDiagnosis {
    let mut evidence = Vec::new();
    let Some(f) = latest else {
        return PlainLanguageGameDiagnosis {
            verdict: PlainDiagnosticVerdict::Insufficient,
            badge_en: "Collecting Telemetry".into(),
            badge_ar: "جارٍ جمع القراءات".into(),
            what_happening_en: "Waiting for initial hardware sensor samples from Windows.".into(),
            what_happening_ar: "بانتظار وصول أولى عينات المستشعرات من نظام Windows.".into(),
            is_normal_en: "Normal startup transient; telemetry initializes within a few seconds."
                .into(),
            is_normal_ar: "حالة بدء تشغيل طبيعية؛ تبدأ القياسات بالظهور خلال ثوانٍ.".into(),
            evidence,
            next_step_en: "Wait briefly for live gauges and findings to populate automatically."
                .into(),
            next_step_ar: "انتظر لحظات لتحديث المؤشرات والنتائج تلقائياً.".into(),
        };
    };

    let hw = GameTelemetryAggregates::from_telemetry_frames(std::slice::from_ref(f));
    let mut has_critical = critical_findings > 0;
    let mut has_caution = findings_count > 0;
    let mut crit_thermal = thermal_finding;
    let mut crit_memory = memory_finding;
    let crit_crash = crash_finding;
    let crit_storage = storage_finding;

    if let Some(u) = f.gpu.utilization_pct.value {
        let t_str = f
            .gpu
            .temperature_c
            .value
            .map(|t| format!("{t}°C"))
            .unwrap_or_else(|| "N/A".into());
        if f.gpu.temperature_c.value.is_some_and(|t| t >= 90) {
            has_critical = true;
            crit_thermal = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!("GPU thermal limit warning: {t_str} at {u}% load."),
                format!("تحذير حراري للبطاقة الرسومية: {t_str} عند استغلال {u}%."),
            );
        } else if u >= 95 {
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                false,
                format!("GPU is fully utilized ({u}%, temp {t_str}): expected behavior in active 3D workloads, not an error."),
                format!("البطاقة مستغلة بالكامل ({u}%، حرارة {t_str}): سلوك متوقع في الألعاب ثلاثية الأبعاد وليس خطأ."),
            );
        } else {
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                false,
                format!("GPU at {u}% utilization (temp {t_str})."),
                format!("استغلال البطاقة الرسومية {u}% (الحرارة {t_str})."),
            );
        }
    }

    let ram_pct = hw.ram_peak_pct.unwrap_or(0.0);
    if ram_pct >= 95.0 {
        has_critical = true;
        crit_memory = true;
        push_evidence_item(
            &mut evidence,
            EvidenceStatus::VerifiedObservation,
            false,
            true,
            format!("Physical RAM is near exhaustion ({ram_pct:.0}% used)."),
            format!("الذاكرة العشوائية قريبة من الامتلاء التام ({ram_pct:.0}%)."),
        );
    } else if ram_pct >= 85.0 {
        has_caution = true;
        push_evidence_item(
            &mut evidence,
            EvidenceStatus::VerifiedObservation,
            true,
            false,
            format!("Elevated physical RAM usage ({ram_pct:.0}%)."),
            format!("استهلاك مرتفع للذاكرة العشوائية ({ram_pct:.0}%)."),
        );
    }

    if let Some(max_t) = hw.cpu_max_thread_pct {
        if max_t >= 90.0 && f.cpu_total_pct < 50.0 {
            has_caution = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::SupportedHypothesis,
                true,
                false,
                format!(
                    "One CPU thread is heavily loaded ({max_t:.0}%) while overall CPU is {:.0}%.",
                    f.cpu_total_pct
                ),
                format!(
                    "خيط معالجة منفرد محمل بنسبة {max_t:.0}% بينما المعالج الكلي {:.0}%.",
                    f.cpu_total_pct
                ),
            );
        }
    }

    if let Some(t) = f.cpu_temp_c.value.filter(|v| v.is_finite()) {
        if t >= 95.0 {
            has_critical = true;
            crit_thermal = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                true,
                format!("CPU Package thermal limit warning ({t:.0}°C)."),
                format!("تحذير حراري لحزمة المعالج ({t:.0}°C)."),
            );
        } else if t >= 88.0 {
            has_caution = true;
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                true,
                false,
                format!("CPU Package temperature is elevated ({t:.0}°C)."),
                format!("حرارة حزمة المعالج مرتفعة نسبياً ({t:.0}°C)."),
            );
        } else {
            push_evidence_item(
                &mut evidence,
                EvidenceStatus::VerifiedObservation,
                false,
                false,
                format!(
                    "CPU Package temperature at {t:.0}°C ({}).",
                    f.cpu_temp_c.source
                ),
                format!("حرارة حزمة المعالج {t:.0}°C ({}).", f.cpu_temp_c.source),
            );
        }
    } else {
        push_evidence_item(
            &mut evidence,
            EvidenceStatus::InsufficientEvidence,
            false,
            false,
            "CPU temperature omitted in Safe Read-Only mode without kernel drivers.".into(),
            "حرارة المعالج غير مقروءة في وضع القراءة الآمن دون تعريف نواة.".into(),
        );
    }

    let verdict = if has_critical {
        PlainDiagnosticVerdict::Critical
    } else if has_caution {
        PlainDiagnosticVerdict::Caution
    } else {
        PlainDiagnosticVerdict::Healthy
    };

    let mut active_reasons_en: Vec<&'static str> = Vec::new();
    let mut active_reasons_ar: Vec<&'static str> = Vec::new();
    if crit_thermal {
        active_reasons_en.push("high temperature thresholds");
        active_reasons_ar.push("ارتفاع الحرارة الحرجة");
    }
    if crit_memory {
        active_reasons_en.push("critical memory pressure");
        active_reasons_ar.push("ضغط الذاكرة الحرج");
    }
    if crit_crash {
        active_reasons_en.push("fatal WHEA/crash events");
        active_reasons_ar.push("أخطاء WHEA أو أعطال مسجلة");
    }
    if crit_storage {
        active_reasons_en.push("critical storage health");
        active_reasons_ar.push("تنبيه حرج بصحة التخزين");
    }
    let crit_summary_en = if active_reasons_en.is_empty() {
        format!("System telemetry shows {findings_count} active finding(s) requiring attention.")
    } else {
        format!(
            "System telemetry shows {findings_count} active finding(s), triggered by {}.",
            active_reasons_en.join(" and ")
        )
    };
    let crit_summary_ar = if active_reasons_ar.is_empty() {
        format!("تظهر القراءات {findings_count} نتيجة نشطة تستدعي المراجعة.")
    } else {
        format!(
            "تظهر القراءات {findings_count} نتيجة نشطة، بسبب {}.",
            active_reasons_ar.join(" و")
        )
    };

    let (badge_en, badge_ar, what_en, what_ar, norm_en, norm_ar, step_en, step_ar) = match verdict {
        PlainDiagnosticVerdict::Critical => (
            "Critical Attention",
            "يلزم فحص فوري",
            crit_summary_en,
            crit_summary_ar,
            "Abnormal: Confirmed evidence requires checking the highlighted component page.",
            "غير طبيعي: توجد مؤشرات مؤكدة تستدعي مراجعة صفحة المكون المعني.",
            "Review Priority Findings below or click any highlighted gauge card for deeper forensics.",
            "راجع النتائج ذات الأولوية أدناه أو انقر على البطاقة المميزة للتحقيق التفصيلي.",
        ),
        PlainDiagnosticVerdict::Caution => (
            "Review Warnings",
            "مؤشرات للمراجعة",
            format!("Core sensors are online with {findings_count} advisory finding(s) or elevated load detected."),
            format!("المستشعرات نشطة مع رصد {findings_count} ملاحظة أو ضغط مرتفع نسبياً."),
            "Watch closely: Not an emergency, though resource contention or past events warrant review.",
            "يستحق المتابعة: ليس عطلاً طارئاً، لكن وجود ضغط بالموارد أو أحداث سابقة يفضل مراجعته.",
            "Inspect highlighted cards or run Games & FPS Capture if diagnosing in-game stutter.",
            "افحص البطاقات المميزة أو شغّل مراقبة الألعاب إذا كنت تشخّص تقطيعاً أثناء اللعب.",
        ),
        _ => (
            "System Healthy",
            "النظام سليم",
            format!(
                "CPU ({:.0}%), RAM ({ram_pct:.0}%), GPU, and storage telemetry look balanced with no critical faults.",
                f.cpu_total_pct
            ),
            format!(
                "المعالج ({:.0}%) والذاكرة ({ram_pct:.0}%) والرسوميات والتخزين في حالة متوازنة دون أخطاء حرجة.",
                f.cpu_total_pct
            ),
            "Normal operation: Resource usage aligns safely with current workload.",
            "تشغيل طبيعي: استهلاك الموارد متوافق بشكل آمن مع الحمل الحالي.",
            "Continue monitoring normally, or open Games & FPS when testing game smoothness.",
            "يمكنك متابعة المراقبة بشكل اعتيادي أو فتح تبويب الألعاب لاختبار السلاسة.",
        ),
    };

    PlainLanguageGameDiagnosis {
        verdict,
        badge_en: badge_en.into(),
        badge_ar: badge_ar.into(),
        what_happening_en: what_en,
        what_happening_ar: what_ar,
        is_normal_en: norm_en.into(),
        is_normal_ar: norm_ar.into(),
        evidence,
        next_step_en: step_en.into(),
        next_step_ar: step_ar.into(),
    }
}

/// Readiness state for each subsystem evaluated by the lightweight Startup Self-Check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfCheckState {
    Ready,
    Limited,
    PermissionRequired,
    Unavailable,
}

impl SelfCheckState {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Ready, Language::English) => "Ready",
            (Self::Ready, Language::Arabic) => "جاهز",
            (Self::Limited, Language::English) => "Limited",
            (Self::Limited, Language::Arabic) => "محدود",
            (Self::PermissionRequired, Language::English) => "Permission Required",
            (Self::PermissionRequired, Language::Arabic) => "يتطلب صلاحية",
            (Self::Unavailable, Language::English) => "Unavailable",
            (Self::Unavailable, Language::Arabic) => "غير متاح",
        }
    }

    pub fn severity_rank(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Limited => 1,
            Self::PermissionRequired => 2,
            Self::Unavailable => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSelfCheckItem {
    pub id: &'static str,
    pub title_en: &'static str,
    pub title_ar: &'static str,
    pub state: SelfCheckState,
    pub detail_en: String,
    pub detail_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupSelfCheckReport {
    pub overall: SelfCheckState,
    pub items: Vec<StartupSelfCheckItem>,
}

pub struct StartupSelfCheckInput<'a> {
    pub safe_mode: bool,
    pub presentmon_live_opt_in: bool,
    pub smart_auto_enabled: bool,
    pub presentmon_provider: Option<&'a PresentMonProviderInfo>,
    pub presentmon_candidate_exists: bool,
    pub etw_permitted: bool,
    pub live_capture_state: LiveCaptureState,
    pub latest_frame: Option<&'a TelemetryFrame>,
    pub telemetry_db_size_kb: u64,
    pub telemetry_db_rows: usize,
    pub telemetry_db_coverage_hours: f64,
    pub session_count: usize,
    pub session_max_count: usize,
    pub session_used_bytes: u64,
    pub session_max_bytes: u64,
    pub session_retention_hours: u32,
    pub session_storage_halted: bool,
    pub session_corrupted_count: usize,
}

/// Evaluates lightweight startup & runtime readiness without elevating privileges,
/// modifying Windows groups, or spawning intrusive background hooks.
pub fn build_startup_self_check_report(
    input: &StartupSelfCheckInput<'_>,
) -> StartupSelfCheckReport {
    let mut items = Vec::with_capacity(6);

    // 1. PresentMon availability
    let pm_ok = input.presentmon_provider.is_some() || input.presentmon_candidate_exists;
    let (pm_state, pm_en, pm_ar) = if input.safe_mode {
        (
            SelfCheckState::Limited,
            "Disabled in Safe Mode (strict OS-only telemetry).".to_owned(),
            "معطّل في الوضع الآمن (قياسات النظام الأساسية فقط).".to_owned(),
        )
    } else if let Some(info) = input.presentmon_provider {
        let ver = info.version.as_deref().unwrap_or("2.6.0");
        (
            SelfCheckState::Ready,
            format!("PresentMon v{ver} validated ({})", info.path.display()),
            format!("تم التحقق من أداة PresentMon الإصدار {ver} وهي جاهزة"),
        )
    } else if input.presentmon_candidate_exists {
        (
            SelfCheckState::Ready,
            "PresentMon console binary located in tools/PresentMon.".to_owned(),
            "ملف PresentMon التنفيذي متوفر وجاهز داخل tools/PresentMon.".to_owned(),
        )
    } else {
        (
            SelfCheckState::Unavailable,
            "PresentMon executable not found (hardware telemetry only).".to_owned(),
            "تعذر العثور على ملف PresentMon (سيقتصر القياس على العتاد فقط).".to_owned(),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "presentmon",
        title_en: "PresentMon Integration",
        title_ar: "أداة PresentMon",
        state: pm_state,
        detail_en: pm_en,
        detail_ar: pm_ar,
    });

    // 2. ETW permission availability
    let etw_denied = input.live_capture_state == LiveCaptureState::AccessDenied;
    let (etw_state, etw_en, etw_ar) = if input.safe_mode {
        (
            SelfCheckState::Limited,
            "Skipped while Safe Mode is active.".to_owned(),
            "متوقف أثناء تفعيل الوضع الآمن.".to_owned(),
        )
    } else if input.etw_permitted && !etw_denied {
        (
            SelfCheckState::Ready,
            "Token holds ETW permissions (Administrator or Performance Log Users).".to_owned(),
            "تتوفر صلاحيات تتبع ETW (مسؤول أو عضو Performance Log Users).".to_owned(),
        )
    } else {
        (
            SelfCheckState::PermissionRequired,
            "Run as Administrator or join 'Performance Log Users' to enable ETW FPS capture (no auto-elevation).".to_owned(),
            "يتطلب تشغيل كمسؤول أو العضوية في 'Performance Log Users' لالتقاط إطارات PresentMon (دون رفع صلاحيات تلقائي).".to_owned(),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "etw_permission",
        title_en: "ETW Capture Permissions",
        title_ar: "صلاحيات تتبع ETW",
        state: etw_state,
        detail_en: etw_en,
        detail_ar: etw_ar,
    });

    // 3. Sensor availability
    let (sens_state, sens_en, sens_ar) = if input.safe_mode {
        (
            SelfCheckState::Limited,
            "OS counters only; NVML/raw storage IOCTLs disabled by Safe Mode.".to_owned(),
            "عدادات النظام فقط؛ NVML وقراءات الأقراص المباشرة معطلة بالوضع الآمن.".to_owned(),
        )
    } else if let Some(frame) = input.latest_frame {
        let gpu_ok = frame.gpu.utilization_pct.value.is_some();
        let cpu_t_ok = frame.cpu_temp_c.value.is_some();
        if gpu_ok && cpu_t_ok {
            (
                SelfCheckState::Ready,
                "CPU, RAM, GPU, temperatures, and storage counters active.".to_owned(),
                "حساسات المعالج والذاكرة والبطاقة الرسومية والحرارة والتخزين نشطة.".to_owned(),
            )
        } else if gpu_ok {
            (
                SelfCheckState::Limited,
                "Core OS + NVIDIA GPU sensors active; CPU package temp requires kernel driver (read-only mode).".to_owned(),
                "النظام والبطاقة الرسومية متاحان؛ حرارة المعالج غير متاحة في وضع القراءة الآمن بدون تعريف نواة.".to_owned(),
            )
        } else {
            (
                SelfCheckState::Limited,
                "Core CPU/RAM OS counters active; GPU NVML counters unavailable or idle."
                    .to_owned(),
                "عدادات المعالج والذاكرة متاحة؛ مستشعرات NVML للبطاقة غير متوفرة حالياً.".to_owned(),
            )
        }
    } else {
        (
            SelfCheckState::Limited,
            "Collecting initial Windows hardware telemetry sample...".to_owned(),
            "جارٍ استلام أولى قراءات مستشعرات العتاد من النظام...".to_owned(),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "sensors",
        title_en: "Hardware Sensors",
        title_ar: "مستشعرات العتاد",
        state: sens_state,
        detail_en: sens_en,
        detail_ar: sens_ar,
    });

    // 4. Database access and health
    let max_db_rows = crate::storage::MAX_TELEMETRY_DB_ROWS;
    let span_en = if input.telemetry_db_coverage_hours >= 0.05 {
        format!("{:.1}h span", input.telemetry_db_coverage_hours)
    } else {
        "starting".to_owned()
    };
    let span_ar = if input.telemetry_db_coverage_hours >= 0.05 {
        format!("تغطية {:.1}س", input.telemetry_db_coverage_hours)
    } else {
        "بداية التسجيل".to_owned()
    };
    let (db_state, db_en, db_ar) = if input.telemetry_db_rows > max_db_rows {
        let mib = input.telemetry_db_size_kb as f64 / 1024.0;
        (
            SelfCheckState::Limited,
            format!(
                "Accessible ({mib:.1} MiB on disk, {} logical rows -> {} cap; {span_en}, incremental pruning active — file size stays allocated until optional offline compaction).",
                input.telemetry_db_rows, max_db_rows
            ),
            format!(
                "متاحة ({mib:.1} MiB على القرص، {} سجل منطقي نحو حد {}؛ {span_ar}، التنظيف التدريجي نشط — يبقى حجم الملف الفيزيائي محفوظاً حتى الضغط اليدوي الاختياري).",
                input.telemetry_db_rows, max_db_rows
            ),
        )
    } else if input.telemetry_db_size_kb > 250 * 1024 {
        let mib = input.telemetry_db_size_kb as f64 / 1024.0;
        (
            SelfCheckState::Limited,
            format!(
                "Accessible ({mib:.1} MiB on disk, {} logical rows within {} cap; {span_en} — pre-allocated redb pages remain on disk without data loss).",
                input.telemetry_db_rows, max_db_rows
            ),
            format!(
                "متاحة ({mib:.1} MiB على القرص، {} سجل منطقي ضمن حد {}؛ {span_ar} — الصفحات المحجوزة مسبقاً في redb تبقى على القرص دون فقدان بيانات).",
                input.telemetry_db_rows, max_db_rows
            ),
        )
    } else {
        (
            SelfCheckState::Ready,
            format!(
                "telemetry.redb online ({} KB on disk, {} logical rows, {span_en}).",
                input.telemetry_db_size_kb, input.telemetry_db_rows
            ),
            format!(
                "قاعدة telemetry.redb سليمة ومتصلة ({} KB على القرص، {} سجل منطقي، {span_ar}).",
                input.telemetry_db_size_kb, input.telemetry_db_rows
            ),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "telemetry_db",
        title_en: "Telemetry Database Health",
        title_ar: "صحة قاعدة القياسات",
        state: db_state,
        detail_en: db_en,
        detail_ar: db_ar,
    });

    // 5. Session storage availability
    let used_mib = input.session_used_bytes as f64 / (1024.0 * 1024.0);
    let max_mib = input.session_max_bytes as f64 / (1024.0 * 1024.0);
    let (sess_state, sess_en, sess_ar) = if input.session_storage_halted {
        (
            SelfCheckState::Limited,
            format!(
                "Storage limit reached ({used_mib:.1}/{max_mib:.0} MiB); unpin or clean sessions to resume recording."
            ),
            format!(
                "بلغ مخزن الجلسات السقف ({used_mib:.1}/{max_mib:.0} MiB)؛ نظّف أو ألغِ التثبيت لاستئناف التسجيل."
            ),
        )
    } else if input.session_corrupted_count > 0 {
        (
            SelfCheckState::Limited,
            format!(
                "Active ({}/{} sessions, {:.1}/{:.0} MiB, {}h retention; {} damaged file(s) safely isolated).",
                input.session_count,
                input.session_max_count,
                used_mib,
                max_mib,
                input.session_retention_hours,
                input.session_corrupted_count
            ),
            format!(
                "نشط ({}/{} جلسة، {:.1}/{:.0} MiB، احتفاظ {}س؛ تم عزل {} ملف تالف بأمان).",
                input.session_count,
                input.session_max_count,
                used_mib,
                max_mib,
                input.session_retention_hours,
                input.session_corrupted_count
            ),
        )
    } else {
        (
            SelfCheckState::Ready,
            format!(
                "Ready ({}/{} sessions, {:.1}/{:.0} MiB, {}h retention).",
                input.session_count,
                input.session_max_count,
                used_mib,
                max_mib,
                input.session_retention_hours
            ),
            format!(
                "جاهز ({}/{} جلسة، {:.1}/{:.0} MiB، احتفاظ {} ساعة).",
                input.session_count,
                input.session_max_count,
                used_mib,
                max_mib,
                input.session_retention_hours
            ),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "session_storage",
        title_en: "Game Session Storage",
        title_ar: "تخزين جلسات الألعاب",
        state: sess_state,
        detail_en: sess_en,
        detail_ar: sess_ar,
    });

    // 6. Active Smart Auto Capture configuration
    let (auto_state, auto_en, auto_ar) = if input.safe_mode {
        (
            SelfCheckState::Limited,
            "Disabled under Safe Mode (read-only protection).".to_owned(),
            "معطّل أثناء الوضع الآمن (حماية للقراءة فقط).".to_owned(),
        )
    } else if input.smart_auto_enabled && input.presentmon_live_opt_in {
        if !pm_ok {
            (
                SelfCheckState::Limited,
                "Enabled, but PresentMon binary is missing (hardware session tracking only)."
                    .to_owned(),
                "مفعّل، لكن ملف PresentMon غير موجود (تتبع العتاد للجلسات فقط).".to_owned(),
            )
        } else if !input.etw_permitted || etw_denied {
            (
                SelfCheckState::PermissionRequired,
                "Enabled, waiting for ETW permissions for FPS stream (hardware tracking active)."
                    .to_owned(),
                "مفعّل، وينتظر صلاحيات ETW لتدفق الإطارات (تتبع العتاد يعمل).".to_owned(),
            )
        } else {
            (
                SelfCheckState::Ready,
                "Active (automatic game detection + PresentMon FPS capture ready).".to_owned(),
                "نشط وجاهز (اكتشاف تلقائي للألعاب + التقاط PresentMon الحي).".to_owned(),
            )
        }
    } else if input.smart_auto_enabled {
        (
            SelfCheckState::Limited,
            "Smart Auto enabled without PresentMon live FPS opt-in.".to_owned(),
            "الالتقاط الذكي مفعّل دون تفعيل خيار PresentMon المباشر.".to_owned(),
        )
    } else {
        (
            SelfCheckState::Limited,
            "Manual tracking mode (Smart Auto disabled in Settings).".to_owned(),
            "وضع الاختيار اليدوي (الالتقاط الذكي غير مفعّل بالإعدادات).".to_owned(),
        )
    };
    items.push(StartupSelfCheckItem {
        id: "smart_auto",
        title_en: "Smart Auto Capture",
        title_ar: "الالتقاط الذكي التلقائي",
        state: auto_state,
        detail_en: auto_en,
        detail_ar: auto_ar,
    });

    let overall = items
        .iter()
        .map(|i| i.state)
        .max_by_key(|s| s.severity_rank())
        .unwrap_or(SelfCheckState::Ready);

    StartupSelfCheckReport { overall, items }
}
