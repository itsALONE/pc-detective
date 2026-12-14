//! DXGI adapter discovery and process-local VRAM budget.
//! Prioritizes discrete hardware GPUs over integrated iGPUs and software/RDP renderers
//! (`Microsoft Basic Render Driver`) on multi-GPU laptops, AMD/Intel systems, and VMs.
use super::{SensorAvailability, SourcedMetric};

/// Read-only summary of a single DXGI display adapter discovered via `IDXGIFactory1::EnumAdapters1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DxgiAdapterSummary {
    pub index: u32,
    pub name: String,
    pub vendor_id: u32,
    pub dedicated_vram_mb: u64,
    pub shared_mem_mb: u64,
    pub is_software: bool,
    pub process_local_vram_mb: Option<u64>,
}

fn is_software_or_virtual_adapter(adapter: &DxgiAdapterSummary) -> bool {
    if adapter.is_software {
        return true;
    }
    let low = adapter.name.to_ascii_lowercase();
    low.contains("microsoft basic render")
        || low.contains("microsoft basic display")
        || low.contains("microsoft remote display")
}

/// Deterministically selects the best display adapter for telemetry attribution:
/// 1. Real hardware GPUs beat software/virtual adapters (`DXGI_ADAPTER_FLAG_SOFTWARE`, Microsoft Basic Render).
/// 2. Higher `dedicated_vram_mb` wins (discrete RTX/RX/Arc GPU beats low-dedicated-VRAM iGPU on laptops).
/// 3. Ties break by `shared_mem_mb` descending, then lowest DXGI enumeration `index`.
pub fn select_preferred_dxgi_adapter(
    adapters: &[DxgiAdapterSummary],
) -> Option<&DxgiAdapterSummary> {
    adapters.iter().max_by(|a, b| {
        let a_hw = !is_software_or_virtual_adapter(a);
        let b_hw = !is_software_or_virtual_adapter(b);
        a_hw.cmp(&b_hw)
            .then_with(|| a.dedicated_vram_mb.cmp(&b.dedicated_vram_mb))
            .then_with(|| a.shared_mem_mb.cmp(&b.shared_mem_mb))
            .then_with(|| b.index.cmp(&a.index))
    })
}

/// Enumerates all DXGI adapters and returns the preferred primary GPU summary (read-only, unprivileged).
pub fn query_preferred_dxgi_adapter() -> Option<DxgiAdapterSummary> {
    #[cfg(windows)]
    {
        use windows::core::Interface;
        use windows::Win32::Graphics::Dxgi::{
            CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
            DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_QUERY_VIDEO_MEMORY_INFO,
        };

        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1().ok()? };
        let mut discovered = Vec::new();
        for idx in 0..16u32 {
            let Ok(adapter) = (unsafe { factory.EnumAdapters1(idx) }) else {
                break;
            };
            let Ok(desc) = (unsafe { adapter.GetDesc1() }) else {
                continue;
            };
            let nul = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let name = String::from_utf16_lossy(&desc.Description[..nul])
                .trim()
                .to_owned();
            let is_software = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0;
            let process_local_vram_mb = adapter.cast::<IDXGIAdapter3>().ok().and_then(|adapter3| {
                let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                unsafe {
                    adapter3
                        .QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info)
                        .ok()
                        .map(|_| info.CurrentUsage / (1024 * 1024))
                }
            });
            discovered.push(DxgiAdapterSummary {
                index: idx,
                name: if name.is_empty() {
                    format!("Display Adapter #{idx}")
                } else {
                    name
                },
                vendor_id: desc.VendorId,
                dedicated_vram_mb: (desc.DedicatedVideoMemory as u64) / (1024 * 1024),
                shared_mem_mb: (desc.SharedSystemMemory as u64) / (1024 * 1024),
                is_software,
                process_local_vram_mb,
            });
        }
        select_preferred_dxgi_adapter(&discovered).cloned()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn process_local_vram_mb() -> SourcedMetric<u64> {
    #[cfg(windows)]
    {
        if let Some(preferred) = query_preferred_dxgi_adapter() {
            if let Some(value) = preferred.process_local_vram_mb {
                return SourcedMetric::available(
                    value,
                    "DXGI IDXGIAdapter3 process-local VRAM usage",
                );
            }
        }
        SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "DXGI QueryVideoMemoryInfo unavailable",
        )
    }
    #[cfg(not(windows))]
    {
        SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI Windows only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_discrete_gpu_over_integrated_gpu_and_software_adapter() {
        let adapters = vec![
            DxgiAdapterSummary {
                index: 0,
                name: "Intel(R) UHD Graphics".into(),
                vendor_id: 0x8086,
                dedicated_vram_mb: 128,
                shared_mem_mb: 16384,
                is_software: false,
                process_local_vram_mb: Some(42),
            },
            DxgiAdapterSummary {
                index: 1,
                name: "AMD Radeon RX 7800 XT".into(),
                vendor_id: 0x1002,
                dedicated_vram_mb: 16384,
                shared_mem_mb: 16384,
                is_software: false,
                process_local_vram_mb: Some(512),
            },
            DxgiAdapterSummary {
                index: 2,
                name: "Microsoft Basic Render Driver".into(),
                vendor_id: 0x1414,
                dedicated_vram_mb: 0,
                shared_mem_mb: 16384,
                is_software: true,
                process_local_vram_mb: Some(0),
            },
        ];
        let winner = select_preferred_dxgi_adapter(&adapters).expect("winner");
        assert_eq!(winner.name, "AMD Radeon RX 7800 XT");
        assert_eq!(winner.dedicated_vram_mb, 16384);
    }

    #[test]
    fn falls_back_cleanly_to_software_adapter_in_headless_or_vm_environment() {
        let adapters = vec![DxgiAdapterSummary {
            index: 0,
            name: "Microsoft Basic Render Driver".into(),
            vendor_id: 0x1414,
            dedicated_vram_mb: 0,
            shared_mem_mb: 4096,
            is_software: true,
            process_local_vram_mb: None,
        }];
        let winner = select_preferred_dxgi_adapter(&adapters).expect("vm fallback");
        assert!(winner.is_software);
        assert_eq!(winner.name, "Microsoft Basic Render Driver");
    }
}
