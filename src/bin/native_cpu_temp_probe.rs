//! Isolated, read-only Rust CLI probe for validating native Intel CPU Package DTS readings
//! via an ALREADY-INSTALLED signed PawnIO driver and pinned `IntelMSR.bin` (`v0.2.12`).
//!
//! Security & operational guarantees:
//! - Kept completely separate from `pc-detective-x.exe` so the main GUI never needs Administrator elevation.
//! - NEVER installs, extracts, downloads, starts, or modifies any kernel driver or Windows security setting.
//! - NEVER auto-elevates via UAC; requires explicit Administrator launch only when authorized.
//! - REFUSES to open or query PawnIO while any game or anti-cheat process is running.
//! - Verifies the exact pinned SHA-256 of `IntelMSR.bin` (`v0.2.12`) before loading.
//! - Invokes strictly read-only `ioctl_read_msr` on `{0x1A2, 0x1B1}` (zero MSR write capability).
//! - Compares live native Intel DTS readings side-by-side against read-only HWiNFO64 Shared Memory
//!   when HWiNFO64 is running, and verifies continued standalone readings when HWiNFO64 is fully closed.

use pc_detective_x::windows::hwinfo_shm::{
    detect_installed_hwinfo, poll_hwinfo_cpu_package_temp, read_hwinfo_sm2_poll_time_fast,
    HwinfoProviderState,
};
use pc_detective_x::windows::is_process_elevated;
#[cfg(target_os = "windows")]
use pc_detective_x::windows::native_cpu_sensor::PawnIoIntelMsrClient;
use pc_detective_x::windows::native_cpu_sensor::{
    detect_cpu_thermal_capabilities, detect_pawnio_environment, detect_running_games_or_anticheat,
    evaluate_native_validation_samples, format_pawnio_version, read_intel_package_temp_via_reader,
    verify_file_sha256, NativeVsHwinfoSample, OFFICIAL_INTEL_MSR_BIN_SHA256,
    OFFICIAL_INTEL_MSR_BIN_VERSION, OFFICIAL_PAWNIO_SETUP_VERSION,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct ProbeArgs {
    dry_run: bool,
    sync_hwinfo: bool,
    samples: usize,
    interval_ms: u64,
    dll_path: Option<PathBuf>,
    module_path: Option<PathBuf>,
}

fn parse_args() -> ProbeArgs {
    let mut args = std::env::args().skip(1);
    let mut out = ProbeArgs {
        dry_run: false,
        sync_hwinfo: false,
        samples: 10,
        interval_ms: 1000,
        dll_path: None,
        module_path: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" => out.dry_run = true,
            "--sync-hwinfo" => out.sync_hwinfo = true,
            "--samples" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<usize>().ok()) {
                    out.samples = v.clamp(1, 300);
                }
            }
            "--interval-ms" => {
                if let Some(v) = args.next().and_then(|s| s.parse::<u64>().ok()) {
                    out.interval_ms = v.clamp(250, 10_000);
                }
            }
            "--dll" => {
                if let Some(v) = args.next() {
                    out.dll_path = Some(PathBuf::from(v));
                }
            }
            "--module" => {
                if let Some(v) = args.next() {
                    out.module_path = Some(PathBuf::from(v));
                }
            }
            "--help" | "-h" => {
                println!(
                    "PC DETECTIVE X — Isolated Native Intel CPU Package DTS Probe (Read-Only)\n\
                     Usage:\n\
                     \x20 native_cpu_temp_probe.exe [--dry-run] [--sync-hwinfo] [--samples N] [--interval-ms MS]\n\
                     \x20                           [--dll <PawnIOLib.dll>] [--module <IntelMSR.bin>]\n\
                     \n\
                     Safety rules:\n\
                     \x20 - Never installs or loads kernel drivers.\n\
                     \x20 - Refuses live MSR reads if any game or anti-cheat process is running.\n\
                     \x20 - Pins IntelMSR.bin v{OFFICIAL_INTEL_MSR_BIN_VERSION} SHA-256 before loading.\n\
                     \x20 - Strictly read-only: only MSR 0x1A2 and 0x1B1 via ioctl_read_msr."
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other} (use --help)");
                std::process::exit(2);
            }
        }
    }
    out
}

fn main() {
    let args = parse_args();
    let caps = detect_cpu_thermal_capabilities();
    let env = detect_pawnio_environment();
    let elevated = is_process_elevated();
    let blocking_procs = detect_running_games_or_anticheat();
    let hwinfo_install = detect_installed_hwinfo();
    let hwinfo_now = poll_hwinfo_cpu_package_temp(
        true,
        false,
        &hwinfo_install,
        chrono::Utc::now().timestamp_millis(),
    );

    println!("=== PC DETECTIVE X — ISOLATED NATIVE INTEL DTS PROBE (READ-ONLY) ===");
    println!(
        "CPU CPUID     : vendor='{}' | is_intel={} | core_dts={} | package_dts(0x1B1)={}",
        caps.vendor_id, caps.is_intel, caps.supports_core_dts, caps.supports_package_dts
    );
    println!("Elevated UAC  : {elevated}");
    println!(
        "PawnIO.sys    : {}",
        env.driver_sys_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT INSTALLED".to_string())
    );
    let dll_path = args.dll_path.or(env.library_dll_path.clone());
    let module_path = args.module_path.or(env.intel_msr_module_path.clone());
    println!(
        "PawnIOLib.dll : {}",
        dll_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".to_string())
    );
    println!(
        "IntelMSR.bin  : {}",
        module_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "NOT FOUND".to_string())
    );
    if let Some(ref mp) = module_path {
        match verify_file_sha256(mp, OFFICIAL_INTEL_MSR_BIN_SHA256) {
            Ok(h) => println!("Module SHA256 : MATCH (v{OFFICIAL_INTEL_MSR_BIN_VERSION}, {h})"),
            Err(e) => println!("Module SHA256 : FAILED ({e:?})"),
        }
    }
    println!(
        "HWiNFO64 SM2  : {:?}{}",
        hwinfo_now.status.state,
        hwinfo_now
            .status
            .reading
            .as_ref()
            .map(|r| format!(
                " ({:.1}°C | sensor='{}' | label='{}' | tier='{}' | poll_time={} | age={}s)",
                r.temp_c,
                r.sensor_name,
                r.reading_label,
                r.ranking_tier,
                r.poll_time_unix_secs,
                r.age_secs
            ))
            .unwrap_or_default()
    );
    println!(
        "Game/AC Guard : {}",
        if blocking_procs.is_empty() {
            "CLEAR (zero game/anti-cheat processes detected)".to_string()
        } else {
            format!("BLOCKED — running: {}", blocking_procs.join(", "))
        }
    );

    if args.dry_run {
        println!("DRY-RUN COMPLETE: read-only preflight only; no driver opened or queried.");
        return;
    }

    // Hard Safety Gate 1: Never run while games or anti-cheat processes are active.
    if !blocking_procs.is_empty() {
        eprintln!(
            "ABORTED (code 4): Close all games and anti-cheat processes before running live PawnIO verification: {}",
            blocking_procs.join(", ")
        );
        std::process::exit(4);
    }

    // Hard Safety Gate 2: Must be explicitly launched elevated (never auto-elevate).
    if !elevated {
        eprintln!(
            "ABORTED (code 5): This isolated test binary requires explicit Administrator elevation (Run as Administrator) to open \\\\.\\PawnIO."
        );
        std::process::exit(5);
    }

    // Hard Safety Gate 3: Driver must already be installed (never install or load automatically).
    if !env.is_driver_present() {
        eprintln!(
            "ABORTED (code 6): PawnIO.sys (official v{OFFICIAL_PAWNIO_SETUP_VERSION}) is NOT installed. Install only with explicit authorization."
        );
        std::process::exit(6);
    }

    let Some(dll) = dll_path else {
        eprintln!("ABORTED (code 6): PawnIOLib.dll was not found.");
        std::process::exit(6);
    };
    let Some(module) = module_path else {
        eprintln!("ABORTED (code 6): Signed IntelMSR.bin was not found (pass --module <path>).");
        std::process::exit(6);
    };

    #[cfg(target_os = "windows")]
    {
        let mut client = match PawnIoIntelMsrClient::open_verified(
            &dll,
            &module,
            Some(OFFICIAL_INTEL_MSR_BIN_SHA256),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "ABORTED (code 7): Failed to open verified PawnIO IntelMSR client: {e:?}"
                );
                std::process::exit(7);
            }
        };

        println!(
            "CONNECTED     : PawnIOLib v{} | IntelMSR.bin v{} (SHA-256 verified) | Read-Only Mode (0x1A2, 0x1B1)",
            format_pawnio_version(client.library_version()),
            OFFICIAL_INTEL_MSR_BIN_VERSION
        );
        println!(
            "--- LIVE SAMPLES ({} samples | mode={}) ---",
            args.samples,
            if args.sync_hwinfo {
                "edge-synced to HWiNFO64 poll_time (<=5ms)"
            } else {
                "fixed interval"
            }
        );

        let mut cached_1a2 = None;
        let mut recorded: Vec<NativeVsHwinfoSample> = Vec::with_capacity(args.samples);
        let mut last_hw_poll_time: Option<i64> = hwinfo_now
            .status
            .reading
            .as_ref()
            .map(|r| r.poll_time_unix_secs);

        for idx in 1..=args.samples {
            // In --sync-hwinfo mode, wait purely in user-mode for HWiNFO64's SM2 poll_time to tick
            // so the native MSR read executes within ~5 ms of HWiNFO64's fresh sample.
            let mut hw = poll_hwinfo_cpu_package_temp(
                true,
                false,
                &hwinfo_install,
                chrono::Utc::now().timestamp_millis(),
            );
            if args.sync_hwinfo && hw.status.state == HwinfoProviderState::Connected {
                let start_wait = Instant::now();
                let baseline_pt = last_hw_poll_time
                    .or_else(|| hw.status.reading.as_ref().map(|r| r.poll_time_unix_secs));
                // Ultra-lightweight 44-byte header-only check every 10ms (zero sensor parsing during wait)
                // to avoid inducing single-core turbo wakeups before the native MSR read.
                while start_wait.elapsed() < Duration::from_millis(4_500) {
                    match read_hwinfo_sm2_poll_time_fast() {
                        Some(pt) if baseline_pt.is_none_or(|b| pt > b) => {
                            hw = poll_hwinfo_cpu_package_temp(
                                true,
                                false,
                                &hwinfo_install,
                                chrono::Utc::now().timestamp_millis(),
                            );
                            break;
                        }
                        None => {
                            hw = poll_hwinfo_cpu_package_temp(
                                true,
                                false,
                                &hwinfo_install,
                                chrono::Utc::now().timestamp_millis(),
                            );
                            break;
                        }
                        Some(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            }

            let t0 = Instant::now();
            let native_res =
                read_intel_package_temp_via_reader(&mut client, &caps, &mut cached_1a2);
            let elapsed_us = t0.elapsed().as_micros();

            if !args.sync_hwinfo {
                hw = poll_hwinfo_cpu_package_temp(
                    true,
                    false,
                    &hwinfo_install,
                    chrono::Utc::now().timestamp_millis(),
                );
            }
            let hw_reading = if hw.status.state == HwinfoProviderState::Connected {
                hw.status.reading.as_ref()
            } else {
                None
            };
            let hw_temp = hw_reading.map(|r| r.temp_c);

            match native_res {
                Ok(sample) => {
                    recorded.push(NativeVsHwinfoSample {
                        native_temp_c: sample.temp_c,
                        hwinfo_temp_c: hw_temp,
                        read_latency_us: elapsed_us,
                    });
                    let cmp = match hw_reading {
                        Some(r) => {
                            let diff = (sample.temp_c - r.temp_c).abs();
                            let freshness = match last_hw_poll_time {
                                Some(prev) if r.poll_time_unix_secs == prev => "STALE_DUP",
                                _ => "FRESH",
                            };
                            last_hw_poll_time = Some(r.poll_time_unix_secs);
                            format!(
                                "HWiNFO={:.1}°C ({}, poll_time={}, age={}s, tier={}) | |Δ|={diff:.1}°C",
                                r.temp_c,
                                freshness,
                                r.poll_time_unix_secs,
                                r.age_secs,
                                r.ranking_tier
                            )
                        }
                        None => {
                            "HWiNFO=STOPPED/NOT_RUNNING (standalone native reading)".to_string()
                        }
                    };
                    println!(
                        "  [{idx:02}/{}] Native={:.1}°C (TjMax={}°C, tcc_off={}°C, delta={}°C, throttle={}, prochot={}, read={}µs) | {cmp}",
                        args.samples,
                        sample.temp_c,
                        sample.tj_max_c,
                        sample.tcc_offset_c,
                        sample.digital_readout_delta_c,
                        sample.thermal_throttle_active,
                        sample.prochot_active,
                        elapsed_us
                    );
                }
                Err(e) => {
                    eprintln!("  [{idx:02}/{}] Native MSR read error: {e:?}", args.samples);
                    std::process::exit(8);
                }
            }
            if idx < args.samples && !args.sync_hwinfo {
                std::thread::sleep(Duration::from_millis(args.interval_ms));
            }
        }

        if let Some(summary) =
            evaluate_native_validation_samples(&recorded, args.samples.min(5), 2.5)
        {
            println!(
                "SUMMARY       : total={} | paired={} | standalone={} | range={:.1}..{:.1}°C | max_read={}µs",
                summary.total_samples,
                summary.paired_samples,
                summary.standalone_samples,
                summary.native_min_c,
                summary.native_max_c,
                summary.max_read_latency_us
            );
            if let (Some(avg_d), Some(max_d)) = (summary.avg_abs_delta_c, summary.max_abs_delta_c) {
                let mut abs_deltas: Vec<f32> = recorded
                    .iter()
                    .filter_map(|s| s.hwinfo_temp_c.map(|h| (s.native_temp_c - h).abs()))
                    .collect();
                abs_deltas.sort_by(|a, b| a.total_cmp(b));
                let median_d = if abs_deltas.is_empty() {
                    0.0
                } else {
                    abs_deltas[abs_deltas.len() / 2]
                };
                let signed_sum: f32 = recorded
                    .iter()
                    .filter_map(|s| s.hwinfo_temp_c.map(|h| s.native_temp_c - h))
                    .sum();
                let mean_bias = if summary.paired_samples > 0 {
                    signed_sum / summary.paired_samples as f32
                } else {
                    0.0
                };
                println!(
                    "HWINFO PARITY : avg |Δ|={avg_d:.2}°C | median |Δ|={median_d:.2}°C | max |Δ|={max_d:.2}°C | mean bias={mean_bias:+.2}°C | verdict={}",
                    if summary.parity_passed {
                        "PASS"
                    } else {
                        "REVIEW_DELTA"
                    }
                );
            }
            if summary.standalone_samples > 0 {
                println!(
                    "STANDALONE    : {} samples with HWiNFO64 stopped | verdict={}",
                    summary.standalone_samples,
                    if summary.standalone_passed {
                        "PASS"
                    } else {
                        "INSUFFICIENT_SAMPLES"
                    }
                );
            }
        }
    }
}
