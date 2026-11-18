//! DXGI adapter budget: this is the process's CURRENT VRAM allocation, not all applications' total usage.
use super::{SensorAvailability, SourcedMetric};

pub fn process_local_vram_mb() -> SourcedMetric<u64> {
    #[cfg(windows)]
    {
        use windows::core::Interface;
        use windows::Win32::Graphics::Dxgi::{
            CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
            DXGI_QUERY_VIDEO_MEMORY_INFO,
        };
        let result = (|| -> windows::core::Result<u64> {
            unsafe {
                let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
                let adapter = factory.EnumAdapters1(0)?;
                let adapter3: IDXGIAdapter3 = adapter.cast()?;
                let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                adapter3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info)?;
                Ok(info.CurrentUsage / (1024 * 1024))
            }
        })();
        match result {
            Ok(value) => {
                SourcedMetric::available(value, "DXGI IDXGIAdapter3 process-local VRAM usage")
            }
            Err(_) => SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI QueryVideoMemoryInfo unavailable",
            ),
        }
    }
    #[cfg(not(windows))]
    {
        SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI Windows only")
    }
}
