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

/// Strict Phase 3 allowlist of catalog IDs that have a verified typed adapter implementation.
pub const PHASE3_EXECUTABLE_ALLOWLIST: &[&str] = &[VISUAL_ANIMATION_ID];

/// Returns true only if `resource_id` has an implemented, allowlisted typed adapter in this phase.
pub fn has_executable_adapter(resource_id: &str) -> bool {
    PHASE3_EXECUTABLE_ALLOWLIST.contains(&resource_id)
}
