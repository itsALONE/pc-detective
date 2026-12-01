//! Phase 3 Windows Resource Adapters.
//!
//! Phase 3 implements a single strictly bounded Windows adapter: `visual.animation`
//! via Microsoft's documented `SystemParametersInfoW` (`SPI_GETANIMATION` / `SPI_SETANIMATION`)
//! API. All other catalog resources remain fail-closed until dedicated, verified adapters
//! are implemented and validated inside a disposable Windows VM in future phases.

pub mod capture_preferences;
pub mod feedback_tasks;
pub mod nic_simulation;
pub mod optional_feature;
pub mod power_scheme;
pub mod service_simulation;
pub mod user_preferences;
pub mod visual_animation;

pub use visual_animation::{
    MockVisualAnimationBackend, VisualAnimationAdapter, VisualAnimationBackend,
    VisualAnimationReading, Win32VisualAnimationBackend, VISUAL_ANIMATION_ID,
};

/// Strict Phase 3 allowlist of catalog IDs that had a verified typed adapter in Phase 3.
pub const PHASE3_EXECUTABLE_ALLOWLIST: &[&str] = &[VISUAL_ANIMATION_ID];

/// Complete V7 production allowlist of 26 safe, measurable, 100% reversible Windows tweaks
/// backed by `pcdx_recovery::real_adapters::WindowsRealTweaksAdapter` in both
/// `pcdx-optimizer-worker.exe` and `pcdx-emergency-recovery.exe`.
pub const PRODUCTION_REAL_TWEAK_ALLOWLIST: &[&str] =
    pcdx_recovery::real_adapters::PRODUCTION_REAL_TWEAK_IDS;

/// Returns true only if `resource_id` was in the original Phase 3 single-adapter allowlist.
pub fn has_executable_adapter(resource_id: &str) -> bool {
    PHASE3_EXECUTABLE_ALLOWLIST.contains(&resource_id)
}

/// Returns true if `resource_id` has a real, reversible production execution path in V7.
pub fn has_production_adapter(resource_id: &str) -> bool {
    pcdx_recovery::real_adapters::is_production_real_tweak(resource_id)
}
