//! First Limited Windows Adapter: `visual.animation` (Window Minimize/Restore Animation).
//!
//! Uses only documented Win32 APIs:
//! - `user32!SystemParametersInfoW` with `SPI_GETANIMATION` (`0x0048`) and `SPI_SETANIMATION` (`0x0049`)
//!   operating on `ANIMATIONINFO { cbSize: 8, iMinAnimate }`.
//! - Read-only `advapi32!RegOpenKeyExW` / `RegQueryValueExW` checks against Microsoft's
//!   `Policies\Explorer\TurnOffSPIAnimations` (HKLM & HKCU) to detect Group Policy enforcement.
//!
//! Host safety invariant:
//! - `Win32VisualAnimationBackend::read_only()` structurally disables `SPI_SETANIMATION` writes.
//! - Live write calls require explicit opt-in via `with_explicit_vm_live_writes()` (disposable
//!   Windows VM acceptance testing only; NEVER enabled on the development host).

use pcdx_recovery::{
    engine::{AdapterRead, ResourceAdapter},
    ResourceId, Value,
};

pub const VISUAL_ANIMATION_ID: &str = "visual.animation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisualAnimationReading {
    Observed {
        enabled: bool,
        policy_controlled: bool,
    },
    Unsupported(String),
    AccessDenied(String),
    Error(String),
}

/// Pluggable low-level backend for reading and updating the Windows window animation setting.
pub trait VisualAnimationBackend {
    fn read_animation(&self) -> VisualAnimationReading;
    fn write_animation(&mut self, enabled: bool) -> Result<(), String>;
}

/// Typed `pcdx_recovery::engine::ResourceAdapter` for `visual.animation`.
pub struct VisualAnimationAdapter<B: VisualAnimationBackend> {
    backend: B,
}

impl<B: VisualAnimationBackend> VisualAnimationAdapter<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
}

impl<B: VisualAnimationBackend> ResourceAdapter for VisualAnimationAdapter<B> {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        if id.as_str() != VISUAL_ANIMATION_ID {
            return AdapterRead::Unsupported(format!(
                "adapter only supports '{VISUAL_ANIMATION_ID}', got '{}'",
                id.as_str()
            ));
        }
        match self.backend.read_animation() {
            VisualAnimationReading::Observed {
                enabled,
                policy_controlled,
            } => AdapterRead::Observed {
                value: Some(Value::Bool(enabled)),
                policy_controlled,
            },
            VisualAnimationReading::Unsupported(m) => AdapterRead::Unsupported(m),
            VisualAnimationReading::AccessDenied(m) => AdapterRead::AccessDenied(m),
            VisualAnimationReading::Error(m) => AdapterRead::Error(m),
        }
    }

    fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
        if id.as_str() != VISUAL_ANIMATION_ID {
            return Err(format!(
                "refusing to apply non-allowlisted resource '{}' in visual.animation adapter",
                id.as_str()
            ));
        }
        let Some(Value::Bool(target_enabled)) = desired else {
            return Err("visual.animation requires an explicit boolean desired value".into());
        };
        // Pre-write check: never attempt to override policy-controlled or unsupported states.
        match self.backend.read_animation() {
            VisualAnimationReading::Observed {
                policy_controlled: true,
                ..
            } => return Err("visual.animation is controlled by Windows Group Policy".into()),
            VisualAnimationReading::Observed {
                policy_controlled: false,
                ..
            } => {}
            VisualAnimationReading::Unsupported(m) => return Err(format!("unsupported: {m}")),
            VisualAnimationReading::AccessDenied(m) => return Err(format!("access denied: {m}")),
            VisualAnimationReading::Error(m) => return Err(format!("read error: {m}")),
        }
        self.backend.write_animation(*target_enabled)
    }

    fn verify(&self, id: &ResourceId, expected: &Option<Value>) -> Result<bool, String> {
        if id.as_str() != VISUAL_ANIMATION_ID {
            return Err(format!(
                "refusing to verify non-allowlisted resource '{}'",
                id.as_str()
            ));
        }
        let Some(Value::Bool(expected_enabled)) = expected else {
            return Err("visual.animation verification requires a boolean expected value".into());
        };
        match self.backend.read_animation() {
            VisualAnimationReading::Observed {
                enabled,
                policy_controlled: false,
            } => Ok(enabled == *expected_enabled),
            VisualAnimationReading::Observed {
                policy_controlled: true,
                ..
            } => Err("visual.animation became policy-controlled".into()),
            VisualAnimationReading::Unsupported(m) => Err(format!("unsupported: {m}")),
            VisualAnimationReading::AccessDenied(m) => Err(format!("access denied: {m}")),
            VisualAnimationReading::Error(m) => Err(m),
        }
    }
}

/// Deterministic in-memory mock backend for Phase 3 testing without touching host Windows settings.
#[derive(Debug, Clone)]
pub struct MockVisualAnimationBackend {
    enabled: bool,
    policy_controlled: bool,
    unsupported: Option<String>,
    access_denied: Option<String>,
    read_error: Option<String>,
    fail_next_write: Option<String>,
    silent_noop_write: bool,
    write_count: usize,
    applied_history: Vec<bool>,
}

impl MockVisualAnimationBackend {
    pub fn new(initial_enabled: bool) -> Self {
        Self {
            enabled: initial_enabled,
            policy_controlled: false,
            unsupported: None,
            access_denied: None,
            read_error: None,
            fail_next_write: None,
            silent_noop_write: false,
            write_count: 0,
            applied_history: Vec::new(),
        }
    }

    pub fn current_enabled(&self) -> bool {
        self.enabled
    }

    pub fn write_count(&self) -> usize {
        self.write_count
    }

    pub fn applied_history(&self) -> &[bool] {
        &self.applied_history
    }

    pub fn set_policy_controlled(&mut self, controlled: bool) {
        self.policy_controlled = controlled;
    }

    pub fn set_unsupported(&mut self, reason: Option<&str>) {
        self.unsupported = reason.map(str::to_owned);
    }

    pub fn set_access_denied(&mut self, reason: Option<&str>) {
        self.access_denied = reason.map(str::to_owned);
    }

    pub fn set_read_error(&mut self, reason: Option<&str>) {
        self.read_error = reason.map(str::to_owned);
    }

    pub fn fail_next_write(&mut self, reason: &str) {
        self.fail_next_write = Some(reason.to_owned());
    }

    /// Simulates a broken OS/driver call that returns success without persisting the change.
    pub fn set_silent_noop_write(&mut self, noop: bool) {
        self.silent_noop_write = noop;
    }

    /// Simulates an external actor (user or Windows policy/app) changing the setting outside PCDX.
    pub fn simulate_external_change(&mut self, enabled: bool) {
        self.enabled = enabled;
    }
}

impl VisualAnimationBackend for MockVisualAnimationBackend {
    fn read_animation(&self) -> VisualAnimationReading {
        if let Some(ref reason) = self.unsupported {
            return VisualAnimationReading::Unsupported(reason.clone());
        }
        if let Some(ref reason) = self.access_denied {
            return VisualAnimationReading::AccessDenied(reason.clone());
        }
        if let Some(ref reason) = self.read_error {
            return VisualAnimationReading::Error(reason.clone());
        }
        VisualAnimationReading::Observed {
            enabled: self.enabled,
            policy_controlled: self.policy_controlled,
        }
    }

    fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
        if let Some(reason) = self.fail_next_write.take() {
            return Err(reason);
        }
        if self.policy_controlled {
            return Err("policy-controlled setting cannot be written".into());
        }
        self.write_count += 1;
        self.applied_history.push(enabled);
        if !self.silent_noop_write {
            self.enabled = enabled;
        }
        Ok(())
    }
}

/// Real Windows Win32 `SystemParametersInfoW` backend for `visual.animation`.
///
/// Always construct with [`Win32VisualAnimationBackend::read_only`] on the host machine.
/// Live mutations are structurally blocked unless explicitly enabled for a disposable VM.
pub struct Win32VisualAnimationBackend {
    allow_live_writes: bool,
}

impl Win32VisualAnimationBackend {
    pub fn read_only() -> Self {
        Self {
            allow_live_writes: false,
        }
    }

    /// Explicit opt-in for authorized disposable Windows VM acceptance testing ONLY.
    pub fn with_explicit_vm_live_writes() -> Self {
        Self {
            allow_live_writes: true,
        }
    }

    /// Narrowly scoped opt-in strictly for the explicitly approved low-risk `visual.animation`
    /// host canary test. Leaves `read_only()` as default and `with_explicit_vm_live_writes()` intact.
    pub fn with_explicit_host_canary_write(
        approval_phrase: &str,
        env_token: &str,
    ) -> Result<Self, String> {
        if approval_phrase != pcdx_recovery::keystore::HOST_CANARY_APPROVAL_PHRASE
            || env_token != pcdx_recovery::keystore::HOST_CANARY_ENV_VALUE
        {
            return Err(
                "BLOCKED: Host canary visual.animation write requires exact explicit approval phrase and environment token."
                    .into(),
            );
        }
        Ok(Self {
            allow_live_writes: true,
        })
    }

    pub fn allows_live_writes(&self) -> bool {
        self.allow_live_writes
    }
}

#[cfg(windows)]
mod win32_ffi {
    use super::VisualAnimationReading;
    use std::ffi::c_void;

    const SPI_GETANIMATION: u32 = 0x0048;
    const SPI_SETANIMATION: u32 = 0x0049;
    const SPIF_UPDATEINIFILE: u32 = 0x0001;
    const SPIF_SENDCHANGE: u32 = 0x0002;

    #[repr(C)]
    struct AnimationInfo {
        cb_size: u32,
        i_min_animate: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut c_void,
            f_win_ini: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    pub fn read_win32_animation() -> VisualAnimationReading {
        let mut info = AnimationInfo {
            cb_size: std::mem::size_of::<AnimationInfo>() as u32,
            i_min_animate: 0,
        };
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETANIMATION,
                info.cb_size,
                (&mut info as *mut AnimationInfo).cast::<c_void>(),
                0,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return if err == 5 {
                VisualAnimationReading::AccessDenied(format!(
                    "SystemParametersInfoW(SPI_GETANIMATION) access denied (win32={err})"
                ))
            } else {
                VisualAnimationReading::Error(format!(
                    "SystemParametersInfoW(SPI_GETANIMATION) failed (win32={err})"
                ))
            };
        }
        VisualAnimationReading::Observed {
            enabled: info.i_min_animate != 0,
            policy_controlled: match pcdx_recovery::animation_policy::animation_policy_controlled()
            {
                Ok(v) => v,
                Err(e) => return VisualAnimationReading::Error(e),
            },
        }
    }

    pub fn write_win32_animation(enabled: bool) -> Result<(), String> {
        pcdx_recovery::gaming::require_clear()?;
        if pcdx_recovery::animation_policy::animation_policy_controlled()? {
            return Err(
                "Windows Group Policy TurnOffSPIAnimations controls window animations".into(),
            );
        }
        let mut info = AnimationInfo {
            cb_size: std::mem::size_of::<AnimationInfo>() as u32,
            i_min_animate: i32::from(enabled),
        };
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_SETANIMATION,
                info.cb_size,
                (&mut info as *mut AnimationInfo).cast::<c_void>(),
                SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "SystemParametersInfoW(SPI_SETANIMATION) failed (win32={err})"
            ));
        }
        Ok(())
    }
}

impl VisualAnimationBackend for Win32VisualAnimationBackend {
    fn read_animation(&self) -> VisualAnimationReading {
        #[cfg(windows)]
        {
            win32_ffi::read_win32_animation()
        }
        #[cfg(not(windows))]
        {
            VisualAnimationReading::Unsupported(
                "Win32 SystemParametersInfoW is only available on Windows".into(),
            )
        }
    }

    fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
        if !self.allow_live_writes {
            return Err(
                "Live Win32 SPI_SETANIMATION writes are disabled in read-only/host mode".into(),
            );
        }
        #[cfg(windows)]
        {
            win32_ffi::write_win32_animation(enabled)
        }
        #[cfg(not(windows))]
        {
            let _ = enabled;
            Err("Win32 SystemParametersInfoW is only available on Windows".into())
        }
    }
}
