use eframe::egui_wgpu;
use eframe::wgpu;
use std::path::Path;
use std::sync::Arc;

/// Lightweight summary of a graphics adapter discovered during pre-flight backend probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedAdapter {
    pub backend: wgpu::Backend,
    pub name: String,
    pub device_type: wgpu::DeviceType,
    pub vendor: u32,
    pub device: u32,
    pub driver: String,
}

impl From<wgpu::AdapterInfo> for ProbedAdapter {
    fn from(info: wgpu::AdapterInfo) -> Self {
        Self {
            backend: info.backend,
            name: info.name,
            device_type: info.device_type,
            vendor: info.vendor,
            device: info.device,
            driver: info.driver,
        }
    }
}

/// Ordered candidate graphics backend configuration attempted by `eframe::run_native`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendAttempt {
    pub backends: wgpu::Backends,
    pub label: &'static str,
    pub power_preference: wgpu::PowerPreference,
    pub is_software_fallback: bool,
    pub probed_adapter: Option<ProbedAdapter>,
}

/// Returns `true` when the adapter represents a hardware/paravirtual GPU rather than a CPU rasterizer
/// (such as Microsoft Basic Render Driver / WARP, llvmpipe, SwiftShader, or GDI Generic).
pub fn is_hardware_adapter(adapter: &ProbedAdapter) -> bool {
    match adapter.device_type {
        wgpu::DeviceType::DiscreteGpu
        | wgpu::DeviceType::IntegratedGpu
        | wgpu::DeviceType::VirtualGpu => true,
        wgpu::DeviceType::Cpu => false,
        wgpu::DeviceType::Other => {
            let lower = adapter.name.to_ascii_lowercase();
            !(lower.contains("basic render")
                || lower.contains("warp")
                || lower.contains("llvmpipe")
                || lower.contains("swiftshader")
                || lower.contains("gdi generic")
                || lower.contains("software"))
        }
    }
}

/// Returns `true` when the adapter is a software/CPU rasterizer (including Microsoft WARP).
pub fn is_software_adapter(adapter: &ProbedAdapter) -> bool {
    !is_hardware_adapter(adapter)
}

fn find_first_hardware(adapters: &[ProbedAdapter]) -> Option<ProbedAdapter> {
    adapters.iter().find(|a| is_hardware_adapter(a)).cloned()
}

fn find_first_software(adapters: &[ProbedAdapter]) -> Option<ProbedAdapter> {
    adapters.iter().find(|a| is_software_adapter(a)).cloned()
}

/// Pure deterministic backend fallback planner.
///
/// Priority rules on Windows:
/// 1. If `WGPU_BACKEND` is explicitly set by the user/tester, honor it strictly with zero override.
/// 2. If DX12 exposes a hardware GPU, prefer DX12 first (never forcing software rendering on healthy PCs)
///    with lazy Vulkan -> OpenGL fallbacks in case runtime surface/device creation fails.
/// 3. If DX12 has no hardware GPU (e.g., older DX11-era GPU), prefer Vulkan hardware -> OpenGL hardware
///    before falling back to DX12 Microsoft WARP software rendering (`DeviceType::Cpu`).
/// 4. If no hardware GPU exists on DX12/Vulkan/OpenGL (e.g., clean VM / Microsoft Basic Display Adapter),
///    select DX12 Microsoft WARP (`DeviceType::Cpu`) first, then Vulkan/OpenGL last-resort fallbacks.
pub fn plan_backend_attempts_from_probes(
    explicit_env_backends: Option<wgpu::Backends>,
    power_preference: wgpu::PowerPreference,
    dx12_adapters: &[ProbedAdapter],
    vulkan_adapters: &[ProbedAdapter],
    gl_adapters: &[ProbedAdapter],
) -> Vec<BackendAttempt> {
    if let Some(bits) = explicit_env_backends {
        if !bits.is_empty() {
            return vec![BackendAttempt {
                backends: bits,
                label: "WGPU_BACKEND (user override)",
                power_preference,
                is_software_fallback: false,
                probed_adapter: None,
            }];
        }
    }

    let dx12_hw = find_first_hardware(dx12_adapters);
    let dx12_sw = find_first_software(dx12_adapters);
    let vk_hw = find_first_hardware(vulkan_adapters);
    let vk_sw = find_first_software(vulkan_adapters);
    let gl_hw = find_first_hardware(gl_adapters);
    let gl_sw = find_first_software(gl_adapters);

    let mut plan: Vec<BackendAttempt> = Vec::with_capacity(3);

    if let Some(hw) = dx12_hw {
        plan.push(BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: "DX12",
            power_preference,
            is_software_fallback: false,
            probed_adapter: Some(hw),
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: "Vulkan",
            power_preference,
            is_software_fallback: false,
            probed_adapter: vk_hw,
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::GL,
            label: "OpenGL",
            power_preference,
            is_software_fallback: false,
            probed_adapter: gl_hw,
        });
        return plan;
    }

    if let Some(hw) = vk_hw {
        plan.push(BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: "Vulkan",
            power_preference,
            is_software_fallback: false,
            probed_adapter: Some(hw),
        });
        if let Some(hw_gl) = gl_hw {
            plan.push(BackendAttempt {
                backends: wgpu::Backends::GL,
                label: "OpenGL",
                power_preference,
                is_software_fallback: false,
                probed_adapter: Some(hw_gl),
            });
        }
        plan.push(BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: if dx12_sw.is_some() {
                "DX12 (Microsoft WARP software fallback)"
            } else {
                "DX12"
            },
            power_preference,
            is_software_fallback: dx12_sw.is_some(),
            probed_adapter: dx12_sw,
        });
        if !plan.iter().any(|a| a.backends == wgpu::Backends::GL) {
            plan.push(BackendAttempt {
                backends: wgpu::Backends::GL,
                label: "OpenGL",
                power_preference,
                is_software_fallback: gl_sw.is_some(),
                probed_adapter: gl_sw,
            });
        }
        return plan;
    }

    if let Some(hw) = gl_hw {
        plan.push(BackendAttempt {
            backends: wgpu::Backends::GL,
            label: "OpenGL",
            power_preference,
            is_software_fallback: false,
            probed_adapter: Some(hw),
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: if dx12_sw.is_some() {
                "DX12 (Microsoft WARP software fallback)"
            } else {
                "DX12"
            },
            power_preference,
            is_software_fallback: dx12_sw.is_some(),
            probed_adapter: dx12_sw,
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: if vk_sw.is_some() {
                "Vulkan (software fallback)"
            } else {
                "Vulkan"
            },
            power_preference,
            is_software_fallback: vk_sw.is_some(),
            probed_adapter: vk_sw,
        });
        return plan;
    }

    if let Some(sw) = dx12_sw {
        plan.push(BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: "DX12 (Microsoft WARP software fallback)",
            power_preference,
            is_software_fallback: true,
            probed_adapter: Some(sw),
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: if vk_sw.is_some() {
                "Vulkan (software fallback)"
            } else {
                "Vulkan"
            },
            power_preference,
            is_software_fallback: vk_sw.is_some(),
            probed_adapter: vk_sw,
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::GL,
            label: "OpenGL",
            power_preference,
            is_software_fallback: gl_sw.is_some(),
            probed_adapter: gl_sw,
        });
        return plan;
    }

    if let Some(sw) = vk_sw {
        plan.push(BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: "Vulkan (software fallback)",
            power_preference,
            is_software_fallback: true,
            probed_adapter: Some(sw),
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: "DX12",
            power_preference,
            is_software_fallback: false,
            probed_adapter: None,
        });
        plan.push(BackendAttempt {
            backends: wgpu::Backends::GL,
            label: "OpenGL",
            power_preference,
            is_software_fallback: gl_sw.is_some(),
            probed_adapter: gl_sw,
        });
        return plan;
    }

    // Default ordered chain when pre-flight enumeration returned no adapters.
    vec![
        BackendAttempt {
            backends: wgpu::Backends::DX12,
            label: "DX12",
            power_preference,
            is_software_fallback: false,
            probed_adapter: None,
        },
        BackendAttempt {
            backends: wgpu::Backends::VULKAN,
            label: "Vulkan",
            power_preference,
            is_software_fallback: false,
            probed_adapter: None,
        },
        BackendAttempt {
            backends: wgpu::Backends::GL,
            label: "OpenGL",
            power_preference,
            is_software_fallback: false,
            probed_adapter: gl_sw,
        },
    ]
}

fn probe_single_backend(backends: wgpu::Backends) -> Vec<ProbedAdapter> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        flags: wgpu::InstanceFlags::empty(),
        dx12_shader_compiler: wgpu::Dx12Compiler::Fxc,
        gles_minor_version: wgpu::Gles3MinorVersion::Automatic,
    });
    instance
        .enumerate_adapters(backends)
        .into_iter()
        .map(|adapter| ProbedAdapter::from(adapter.get_info()))
        .collect()
}

/// Probes available Windows graphics backends with minimal DLL overhead.
///
/// When DX12 reports a hardware adapter, Vulkan and OpenGL are NOT initialized during startup
/// (avoiding unnecessary vendor ICD DLL loading and memory footprint), while still remaining in
/// the lazy fallback chain if DX12 fails during window/surface initialization.
pub fn discover_graphics_backend_plan() -> (Vec<BackendAttempt>, Vec<String>) {
    let explicit_env = wgpu::util::backend_bits_from_env();
    let power_preference =
        wgpu::util::power_preference_from_env().unwrap_or(wgpu::PowerPreference::LowPower);
    let mut notes = Vec::new();

    if let Some(bits) = explicit_env {
        if !bits.is_empty() {
            notes.push(format!(
                "Graphics backend override detected via WGPU_BACKEND={bits:?} (power_preference={power_preference:?})"
            ));
            let plan =
                plan_backend_attempts_from_probes(Some(bits), power_preference, &[], &[], &[]);
            return (plan, notes);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let dx12_adapters = probe_single_backend(wgpu::Backends::DX12);
        notes.push(format!(
            "DX12 probe discovered {} adapter(s): {}",
            dx12_adapters.len(),
            summarize_probed_list(&dx12_adapters)
        ));

        if dx12_adapters.iter().any(is_hardware_adapter) {
            let plan =
                plan_backend_attempts_from_probes(None, power_preference, &dx12_adapters, &[], &[]);
            return (plan, notes);
        }

        // Only probe Vulkan / OpenGL when no hardware DX12 adapter was present.
        let vulkan_adapters = probe_single_backend(wgpu::Backends::VULKAN);
        notes.push(format!(
            "Vulkan probe discovered {} adapter(s): {}",
            vulkan_adapters.len(),
            summarize_probed_list(&vulkan_adapters)
        ));

        let gl_adapters = if vulkan_adapters.iter().any(is_hardware_adapter) {
            Vec::new()
        } else {
            let gl = probe_single_backend(wgpu::Backends::GL);
            notes.push(format!(
                "OpenGL probe discovered {} adapter(s): {}",
                gl.len(),
                summarize_probed_list(&gl)
            ));
            gl
        };

        let plan = plan_backend_attempts_from_probes(
            None,
            power_preference,
            &dx12_adapters,
            &vulkan_adapters,
            &gl_adapters,
        );
        (plan, notes)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let plan = vec![BackendAttempt {
            backends: wgpu::Backends::PRIMARY | wgpu::Backends::GL,
            label: "Default",
            power_preference,
            is_software_fallback: false,
            probed_adapter: None,
        }];
        (plan, notes)
    }
}

fn summarize_probed_list(adapters: &[ProbedAdapter]) -> String {
    if adapters.is_empty() {
        return "(none)".to_string();
    }
    adapters
        .iter()
        .map(|a| format!("{} [{:?}]", a.name, a.device_type))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Builds a safe, memory-efficient `wgpu::DeviceDescriptor` compatible with hardware GPUs,
/// OpenGL 3.3+ drivers, and Microsoft WARP software rendering (`DeviceType::Cpu`).
pub fn build_device_descriptor(adapter: &wgpu::Adapter) -> wgpu::DeviceDescriptor<'static> {
    let info = adapter.get_info();
    let adapter_limits = adapter.limits();
    let base_limits =
        if info.backend == wgpu::Backend::Gl || info.device_type == wgpu::DeviceType::Cpu {
            wgpu::Limits::downlevel_webgl2_defaults()
        } else {
            wgpu::Limits::default()
        };

    let mut required_limits = base_limits.using_resolution(adapter_limits.clone());
    required_limits.max_texture_dimension_2d =
        adapter_limits.max_texture_dimension_2d.clamp(2048, 8192);

    wgpu::DeviceDescriptor {
        label: Some("pc_detective_x_wgpu_device"),
        required_features: wgpu::Features::default(),
        required_limits,
        memory_hints: wgpu::MemoryHints::MemoryUsage,
    }
}

/// Builds an `egui_wgpu::WgpuConfiguration` for a single backend attempt.
pub fn build_wgpu_configuration(attempt: &BackendAttempt) -> egui_wgpu::WgpuConfiguration {
    egui_wgpu::WgpuConfiguration {
        supported_backends: attempt.backends,
        power_preference: attempt.power_preference,
        present_mode: wgpu::PresentMode::AutoVsync,
        device_descriptor: Arc::new(build_device_descriptor),
        ..Default::default()
    }
}

/// Formats the active runtime graphics adapter and backend for startup logs.
pub fn format_active_adapter_summary(info: &wgpu::AdapterInfo) -> String {
    let driver = if info.driver.trim().is_empty() {
        "n/a"
    } else {
        info.driver.trim()
    };
    let software_note = if info.device_type == wgpu::DeviceType::Cpu {
        " [software_fallback]"
    } else {
        ""
    };
    format!(
        "Graphics renderer initialized: backend={:?}, adapter=\"{}\", device_type={:?}{software_note}, vendor=0x{:04X}, device=0x{:04X}, driver=\"{}\"",
        info.backend, info.name, info.device_type, info.vendor, info.device, driver
    )
}

/// Formats a clear bilingual (English + Arabic) error message when all graphics backends fail.
pub fn format_graphics_init_failure_message(
    failures: &[(String, String)],
    data_dir: &Path,
) -> String {
    let log_path = data_dir.join("logs").join("pcdx_startup.log");
    let mut details = String::new();
    for (backend, err) in failures {
        details.push_str(&format!("  - {backend}: {err}\n"));
    }
    if details.is_empty() {
        details.push_str("  - No supported graphics adapter was available.\n");
    }

    format!(
        "PC DETECTIVE X could not initialize a graphics renderer (DirectX 12, Vulkan, or OpenGL).\n\
         \n\
         Attempted backends:\n\
         {details}\
         \n\
         Suggested actions:\n\
         1. Ensure Windows DirectX 12 / graphics drivers are up to date.\n\
         2. In virtual machines or remote sessions, ensure Microsoft Basic Render Driver (WARP) or 3D acceleration is available.\n\
         3. You may explicitly select a backend via the WGPU_BACKEND environment variable (dx12, vulkan, or gl).\n\
         4. See diagnostic log: {}\n\
         \n\
         ---\n\
         تعذّر تهيئة محرّك الرسوميات في PC DETECTIVE X (DirectX 12 أو Vulkan أو OpenGL).\n\
         يُرجى التحقق من تعريف بطاقة الرسوميات أو توفر DirectX 12 / Microsoft WARP، أو تجربة تحديد المحرّك عبر المتغير WGPU_BACKEND (dx12 / vulkan / gl).\n\
         ملف سجل التشخيص: {}",
        log_path.display(),
        log_path.display()
    )
}
