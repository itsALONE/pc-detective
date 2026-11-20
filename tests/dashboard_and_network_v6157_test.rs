mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    spawn_collector_worker, CollectorCommand, GpuTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    summarize_frames_with_thresholds, FocusTimeline, FrameSample, FrameSpikeThresholds,
    GameFocusState, GameSession,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, make_session_id, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::dashboard::{
    build_gaming_dashboard_snapshot, evaluate_gpu_dashboard_state, evaluate_ram_dashboard_state,
    evaluate_ssd_dashboard_state, select_top_priority_warning, GamingCardState,
};
use pc_detective_x::ui::theme::SeverityTone;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::network::{
    classify_interface_row, compute_safe_throughput_mbps, run_opt_in_ping_test,
    sanitize_ping_target_ipv4, InterfaceCategory, NetworkConnectionKind, NetworkConnectionStatus,
    NetworkCounterTracker, NetworkTelemetrySample, PingTestResult, RawNetworkInterfaceRow,
    WindowsNetworkSampler, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PROP_VIRTUAL,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, NDIS_PHYSICAL_MEDIUM_802_3,
    NDIS_PHYSICAL_MEDIUM_NATIVE_802_11,
};
use pc_detective_x::windows::{
    HardwareInventory, SensorAvailability, SourcedMetric, StorageSmartHealth, SystemMemoryDetails,
};
use std::sync::Arc;
use std::time::Duration;

fn strip_isolates(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'))
        .collect()
}

fn contains_unshaped_arabic_run(s: &str) -> bool {
    let mut consecutive_nominal = 0usize;
    for ch in s.chars() {
        if ('\u{0621}'..='\u{064A}').contains(&ch) {
            consecutive_nominal += 1;
            if consecutive_nominal >= 2 {
                return true;
            }
        } else {
            consecutive_nominal = 0;
        }
    }
    false
}

fn make_eth_row(
    luid: u64,
    idx: u32,
    desc: &str,
    up: bool,
    in_b: u64,
    out_b: u64,
) -> RawNetworkInterfaceRow {
    RawNetworkInterfaceRow {
        interface_luid: luid,
        interface_index: idx,
        alias: "Ethernet".to_owned(),
        description: desc.to_owned(),
        if_type: IF_TYPE_ETHERNET_CSMACD,
        physical_medium: NDIS_PHYSICAL_MEDIUM_802_3,
        oper_up: up,
        media_connected: up,
        is_hardware_interface: true,
        is_filter_interface: false,
        connector_present: true,
        in_octets: in_b,
        out_octets: out_b,
        receive_link_speed_bps: 2_500_000_000,
        transmit_link_speed_bps: 2_500_000_000,
    }
}

fn make_wifi_row(
    luid: u64,
    idx: u32,
    desc: &str,
    up: bool,
    in_b: u64,
    out_b: u64,
) -> RawNetworkInterfaceRow {
    RawNetworkInterfaceRow {
        interface_luid: luid,
        interface_index: idx,
        alias: "Wi-Fi".to_owned(),
        description: desc.to_owned(),
        if_type: IF_TYPE_IEEE80211,
        physical_medium: NDIS_PHYSICAL_MEDIUM_NATIVE_802_11,
        oper_up: up,
        media_connected: up,
        is_hardware_interface: true,
        is_filter_interface: false,
        connector_present: true,
        in_octets: in_b,
        out_octets: out_b,
        receive_link_speed_bps: 866_000_000,
        transmit_link_speed_bps: 866_000_000,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_frame(
    ts_ms: i64,
    ram_used_mb: u64,
    ram_total_mb: u64,
    gpu_util: Option<u32>,
    gpu_temp: Option<u32>,
    ssd_used_gb: u64,
    ssd_avail_gb: u64,
    ssd_cap_gb: u64,
) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 7200,
        cpu_total_pct: 38.4,
        cpu_per_core_pct: vec![38.4, 71.2, 24.0, 19.5],
        cpu_frequency_mhz: 4850,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Direct CPU DTS MSR Sensor",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".to_owned(),
            utilization_pct: match gpu_util {
                Some(u) => SourcedMetric::available(u, "NVML"),
                None => SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML"),
            },
            temperature_c: match gpu_temp {
                Some(t) => SourcedMetric::available(t, "NVML"),
                None => SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML"),
            },
            vram_used_mb: SourcedMetric::available(5325, "NVML"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI",
            ),
            vram_total_mb: SourcedMetric::available(16384, "NVML"),
            power_draw_w: SourcedMetric::available(112.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2640, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: ram_total_mb,
            available_physical_mb: ram_total_mb.saturating_sub(ram_used_mb),
            in_use_physical_mb: ram_used_mb,
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            commit_total_mb: SourcedMetric::available(ram_used_mb + 2048, "Win32"),
            commit_limit_mb: SourcedMetric::available(56_000, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Win32",
            ),
        },
        disk_total_read_mbps: 1.5,
        disk_total_write_mbps: 0.4,
        top_processes: Vec::new(),
        storage_health: vec![StorageSmartHealth {
            drive_index: 0,
            model: "KINGSTON SNV2S2000G (C:)".to_owned(),
            serial_redacted: "VOL-0".to_owned(),
            capacity_gb: ssd_cap_gb,
            used_gb: ssd_used_gb,
            available_gb: ssd_avail_gb,
            temperature_c: SourcedMetric::available(37, "SMART"),
            remaining_life_pct: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "SMART",
            ),
            predicted_failure: SourcedMetric::available(false, "SMART"),
            unsafe_shutdowns: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "SMART",
            ),
            media_errors: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "SMART"),
        }],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.14,
            app_working_set_mb: 320.0,
            app_private_mb: 345.0,
            db_size_kb: 1552,
            db_writes_total: 4,
            collection_duration_us: 900,
            blackbox_records_total: 12,
            blackbox_session_records: 12,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

#[test]
fn v6157_network_byte_to_bit_math_and_anomaly_guards() {
    // 12,500,000 bytes over 2.0 seconds = 100,000,000 bits / 2.0 s = 50.0 Mbps exact
    let (mbps, anom) = compute_safe_throughput_mbps(1_000_000, 13_500_000, 2.0, Some(1000));
    assert!(!anom);
    assert!((mbps - 50.0).abs() < 1e-6, "Expected 50.0 Mbps, got {mbps}");

    // 250,000 bytes over 1.0 second = 2.0 Mbps exact
    let (mbps2, anom2) = compute_safe_throughput_mbps(0, 250_000, 1.0, Some(1000));
    assert!(!anom2);
    assert!((mbps2 - 2.0).abs() < 1e-6);

    // Counter reset / wrap decrease must safely clamp to 0.0 Mbps with anomaly flag
    let (mbps_reset, anom_reset) = compute_safe_throughput_mbps(50_000_000, 1_000, 2.0, Some(1000));
    assert!(anom_reset);
    assert_eq!(mbps_reset, 0.0);

    // Zero, negative, NaN, sub-tick, and sleep/wake gap dt must guard cleanly
    for bad_dt in [0.0, -2.0, f64::NAN, f64::INFINITY, 0.05, 120.0] {
        let (v, a) = compute_safe_throughput_mbps(0, 5_000_000, bad_dt, Some(1000));
        assert!(a, "Expected anomaly guard for dt={bad_dt}");
        assert_eq!(v, 0.0);
    }

    // Implausible spike exceeding 2x NIC link speed (e.g. 5,000 Mbps on a 1,000 Mbps NIC)
    let (spike_v, spike_a) = compute_safe_throughput_mbps(0, 1_250_000_000, 2.0, Some(1000));
    assert!(spike_a);
    assert_eq!(spike_v, 0.0);
}

#[test]
fn v6157_network_vpn_virtual_and_multi_adapter_zero_double_counting() {
    let mut tracker = NetworkCounterTracker::new();

    // Real-world workstation snapshot: physical Realtek 2.5GbE + active Tailscale VPN +
    // Hyper-V vEthernet + VirtualBox Host-Only + WAN Miniport + Loopback.
    let vpn_row = RawNetworkInterfaceRow {
        interface_luid: 1002,
        interface_index: 6,
        alias: "Tailscale".to_owned(),
        description: "Tailscale Tunnel".to_owned(),
        if_type: IF_TYPE_TUNNEL,
        physical_medium: 0,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: false,
        is_filter_interface: false,
        connector_present: false,
        in_octets: 100_000,
        out_octets: 50_000,
        receive_link_speed_bps: 100_000_000_000,
        transmit_link_speed_bps: 100_000_000_000,
    };
    let hyperv_row = RawNetworkInterfaceRow {
        interface_luid: 1003,
        interface_index: 20,
        alias: "vEthernet (Default Switch)".to_owned(),
        description: "Hyper-V Virtual Ethernet Adapter".to_owned(),
        if_type: IF_TYPE_ETHERNET_CSMACD,
        physical_medium: NDIS_PHYSICAL_MEDIUM_802_3,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: true,
        is_filter_interface: false,
        connector_present: true,
        in_octets: 500_000,
        out_octets: 500_000,
        receive_link_speed_bps: 10_000_000_000,
        transmit_link_speed_bps: 10_000_000_000,
    };
    let vbox_row = RawNetworkInterfaceRow {
        interface_luid: 1004,
        interface_index: 18,
        alias: "Ethernet 2".to_owned(),
        description: "VirtualBox Host-Only Ethernet Adapter".to_owned(),
        if_type: IF_TYPE_ETHERNET_CSMACD,
        physical_medium: NDIS_PHYSICAL_MEDIUM_802_3,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: true,
        is_filter_interface: false,
        connector_present: true,
        in_octets: 300_000,
        out_octets: 300_000,
        receive_link_speed_bps: 1_000_000_000,
        transmit_link_speed_bps: 1_000_000_000,
    };
    let loopback_row = RawNetworkInterfaceRow {
        interface_luid: 1005,
        interface_index: 1,
        alias: "Loopback Pseudo-Interface 1".to_owned(),
        description: "Software Loopback Interface 1".to_owned(),
        if_type: IF_TYPE_SOFTWARE_LOOPBACK,
        physical_medium: 0,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: false,
        is_filter_interface: false,
        connector_present: false,
        in_octets: 9_000_000,
        out_octets: 9_000_000,
        receive_link_speed_bps: 0,
        transmit_link_speed_bps: 0,
    };
    let prop_virt = RawNetworkInterfaceRow {
        interface_luid: 1006,
        interface_index: 12,
        alias: "Local Area Connection* 8".to_owned(),
        description: "WAN Miniport (Network Monitor)".to_owned(),
        if_type: IF_TYPE_PROP_VIRTUAL,
        physical_medium: 0,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: false,
        is_filter_interface: false,
        connector_present: false,
        in_octets: 1_000_000,
        out_octets: 1_000_000,
        receive_link_speed_bps: 0,
        transmit_link_speed_bps: 0,
    };

    assert_eq!(
        classify_interface_row(&vpn_row),
        InterfaceCategory::VpnOrTunnel
    );
    assert_eq!(
        classify_interface_row(&hyperv_row),
        InterfaceCategory::VirtualOrHypervisor
    );
    assert_eq!(
        classify_interface_row(&vbox_row),
        InterfaceCategory::VirtualOrHypervisor
    );
    assert_eq!(
        classify_interface_row(&loopback_row),
        InterfaceCategory::LoopbackOrFilter
    );
    assert_eq!(
        classify_interface_row(&prop_virt),
        InterfaceCategory::VirtualOrHypervisor
    );

    let eth_t0 = make_eth_row(
        1001,
        3,
        "Realtek Gaming 2.5GbE Family Controller",
        true,
        1_000_000,
        500_000,
    );
    let snap0 = tracker.process_snapshot(
        &[
            eth_t0,
            vpn_row.clone(),
            hyperv_row.clone(),
            vbox_row.clone(),
            loopback_row.clone(),
            prop_virt.clone(),
        ],
        10_000,
    );
    assert_eq!(snap0.status, NetworkConnectionStatus::Connected);
    assert_eq!(snap0.connection_kind, NetworkConnectionKind::Ethernet);
    assert_eq!(snap0.download_mbps, Some(0.0));
    assert!(snap0.vpn_or_virtual_excluded);
    assert_eq!(snap0.active_vpn_name.as_deref(), Some("Tailscale"));

    // 2 seconds later: physical NIC moved +25,000,000 B in (100 Mbps) & +5,000,000 B out (20 Mbps).
    // Even though Tailscale VPN ALSO moved +25,000,000 B and Hyper-V moved +10,000,000 B,
    // throughput MUST remain strictly 100.0 Mbps / 20.0 Mbps (zero double counting!).
    let eth_t1 = make_eth_row(
        1001,
        3,
        "Realtek Gaming 2.5GbE Family Controller",
        true,
        26_000_000,
        5_500_000,
    );
    let mut vpn_t1 = vpn_row.clone();
    vpn_t1.in_octets += 25_000_000;
    vpn_t1.out_octets += 5_000_000;
    let mut hv_t1 = hyperv_row.clone();
    hv_t1.in_octets += 10_000_000;
    let snap1 = tracker.process_snapshot(&[eth_t1, vpn_t1, hv_t1, vbox_row.clone()], 12_000);
    assert!(!snap1.anomaly_reset_guarded);
    assert!((snap1.download_mbps.unwrap() - 100.0).abs() < 1e-6);
    assert!((snap1.upload_mbps.unwrap() - 20.0).abs() < 1e-6);
    assert!(snap1.vpn_or_virtual_excluded);

    // Multi-adapter (Ethernet + Wi-Fi simultaneously Up): Wi-Fi carries higher traffic -> switches
    // primary cleanly with anomaly guard on switch tick, then meters ONLY Wi-Fi without summing both.
    let eth_t2 = make_eth_row(
        1001,
        3,
        "Realtek Gaming 2.5GbE Family Controller",
        true,
        26_100_000,
        5_500_000,
    );
    let wifi_t2 = make_wifi_row(
        2001,
        4,
        "Intel(R) Wi-Fi 6E AX211",
        true,
        5_000_000,
        1_000_000,
    );
    let _ = tracker.process_snapshot(&[eth_t2.clone(), wifi_t2], 14_000);

    let eth_t3 = make_eth_row(
        1001,
        3,
        "Realtek Gaming 2.5GbE Family Controller",
        true,
        26_200_000,
        5_500_000,
    );
    let wifi_t3 = make_wifi_row(
        2001,
        4,
        "Intel(R) Wi-Fi 6E AX211",
        true,
        15_000_000, // +10 MB over 2s -> 40 Mbps
        2_000_000,
    );
    let snap_switch = tracker.process_snapshot(&[eth_t3, wifi_t3], 16_000);
    assert_eq!(snap_switch.connected_physical_adapters, 2);
    assert_eq!(snap_switch.connection_kind, NetworkConnectionKind::WiFi);
    assert!(
        snap_switch.anomaly_reset_guarded,
        "Switching primary adapter must guard transition tick"
    );
    assert_eq!(snap_switch.download_mbps, Some(0.0));

    // Next tick on Wi-Fi: +5 MB over 2s = 20.0 Mbps (never summed with Ethernet!)
    let eth_t4 = make_eth_row(
        1001,
        3,
        "Realtek Gaming 2.5GbE Family Controller",
        true,
        27_200_000,
        5_500_000,
    );
    let wifi_t4 = make_wifi_row(
        2001,
        4,
        "Intel(R) Wi-Fi 6E AX211",
        true,
        20_000_000,
        3_000_000,
    );
    let snap_wifi = tracker.process_snapshot(&[eth_t4, wifi_t4], 18_000);
    assert!(!snap_wifi.anomaly_reset_guarded);
    assert_eq!(snap_wifi.connection_kind, NetworkConnectionKind::WiFi);
    assert!((snap_wifi.download_mbps.unwrap() - 20.0).abs() < 1e-6);
    assert!((snap_wifi.upload_mbps.unwrap() - 4.0).abs() < 1e-6);
}

#[test]
fn v6157_network_offline_mode_and_live_readonly_getiftable2() {
    let mut tracker = NetworkCounterTracker::new();
    let eth_down = make_eth_row(1001, 3, "Realtek Gaming 2.5GbE", false, 0, 0);
    let wifi_down = make_wifi_row(2001, 4, "Intel Wi-Fi 6E", false, 0, 0);
    let hyperv_up = RawNetworkInterfaceRow {
        interface_luid: 1003,
        interface_index: 20,
        alias: "vEthernet (Default Switch)".to_owned(),
        description: "Hyper-V Virtual Ethernet Adapter".to_owned(),
        if_type: IF_TYPE_ETHERNET_CSMACD,
        physical_medium: NDIS_PHYSICAL_MEDIUM_802_3,
        oper_up: true,
        media_connected: true,
        is_hardware_interface: true,
        is_filter_interface: false,
        connector_present: true,
        in_octets: 123_456,
        out_octets: 123_456,
        receive_link_speed_bps: 10_000_000_000,
        transmit_link_speed_bps: 10_000_000_000,
    };

    let offline = tracker.process_snapshot(&[eth_down, wifi_down, hyperv_up], 50_000);
    assert_eq!(offline.status, NetworkConnectionStatus::Disconnected);
    assert_eq!(offline.connection_kind, NetworkConnectionKind::Disconnected);
    assert_eq!(offline.download_mbps, Some(0.0));
    assert_eq!(offline.upload_mbps, Some(0.0));
    assert!(offline.vpn_or_virtual_excluded);

    // Live native GetIfTable2 read-only poll (zero admin required, zero outbound traffic)
    let mut live_sampler = WindowsNetworkSampler::new();
    let sample = live_sampler.sample(chrono::Utc::now().timestamp_millis());
    assert_eq!(sample.availability, SensorAvailability::Available);
    if let Some(dl) = sample.download_mbps {
        assert!(dl.is_finite() && dl >= 0.0);
    }
    if let Some(ul) = sample.upload_mbps {
        assert!(ul.is_finite() && ul >= 0.0);
    }
}

#[test]
fn v6157_ping_strictly_opt_in_safe_mode_blocked_and_collector_passive() {
    let iso = IsolatedDataDirGuard::new("v6157_ping_optin");

    let defaults = AppSettings::default();
    assert!(!defaults.network_ping_test_enabled);
    assert!(!defaults.allows_network_ping_test());
    assert_eq!(defaults.network_ping_target, "1.1.1.1");

    // Disabled by default -> immediate error without sending a single packet
    assert!(run_opt_in_ping_test("1.1.1.1", false, false, None).is_err());
    // Safe Mode overrides opt-in -> immediate error without sending a single packet
    assert!(run_opt_in_ping_test("1.1.1.1", true, true, None).is_err());

    let safe_with_optin = AppSettings {
        safe_mode: true,
        network_ping_test_enabled: true,
        ..Default::default()
    };
    assert!(!safe_with_optin.allows_network_ping_test());

    // Strict IPv4 validation rejects hostnames, shell metacharacters, broadcast, multicast, unspecified
    assert!(sanitize_ping_target_ipv4("1.1.1.1").is_ok());
    assert!(sanitize_ping_target_ipv4("8.8.8.8").is_ok());
    assert!(sanitize_ping_target_ipv4("google.com").is_err());
    assert!(sanitize_ping_target_ipv4("1.1.1.1 && calc.exe").is_err());
    assert!(sanitize_ping_target_ipv4("0.0.0.0").is_err());
    assert!(sanitize_ping_target_ipv4("255.255.255.255").is_err());
    assert!(sanitize_ping_target_ipv4("224.0.0.1").is_err());

    // Collector worker emits passive network sample even in Safe Mode with zero outbound probes
    let db_path = iso.path().join("passive_net.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("open store"));
    let channels = spawn_collector_worker(
        AppSettings {
            safe_mode: true,
            ..Default::default()
        },
        Arc::clone(&store),
    );
    let net_sample = channels
        .network_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("collector must emit passive GetIfTable2 sample");
    assert_eq!(net_sample.availability, SensorAvailability::Available);
    let _ = channels.cmd_tx.send(CollectorCommand::Shutdown);
    if let Some(h) = channels.worker_handle {
        h.join().expect("collector join");
    }
    drop(store);
}

#[test]
fn v6157_dashboard_ssd_ram_gpu_honesty_and_single_priority_warning() {
    // 1. SSD at 86.9% used with 243 GB free MUST NOT trigger exaggerated warnings
    let ssd_large_free = evaluate_ssd_dashboard_state(1618, 243, 1861, false, false, Some(37));
    assert_eq!(ssd_large_free.tone, SeverityTone::Ok);
    assert!(ssd_large_free.badge_en.is_none());
    assert!(!ssd_large_free.is_actionable_warning);
    assert!(ssd_large_free.note_en.contains("243 GB free"));

    // SSD with genuinely low free space (28 GB free on 500 GB drive = 94.4%) SHOULD warn; <15 GB -> Critical
    let ssd_low = evaluate_ssd_dashboard_state(472, 28, 500, false, true, Some(41));
    assert_eq!(ssd_low.tone, SeverityTone::Warn);
    assert!(ssd_low.is_actionable_warning);
    assert_eq!(ssd_low.badge_en, Some("Low Free Space"));

    let ssd_crit = evaluate_ssd_dashboard_state(990, 10, 1000, false, true, Some(42));
    assert_eq!(ssd_crit.tone, SeverityTone::Critical);
    assert!(ssd_crit.is_actionable_warning);

    // 2. RAM severe pressure provides plain-language explanation
    let ram_severe = evaluate_ram_dashboard_state(31_850, 718, 32_568, Some(45_000), Some(56_000));
    assert!(ram_severe.is_severe_pressure);
    assert_eq!(ram_severe.tone, SeverityTone::Critical);
    assert!(ram_severe.note_en.contains("page to disk"));
    assert!(ram_severe.note_ar.contains("للقرص"));

    let ram_ok = evaluate_ram_dashboard_state(14_000, 18_568, 32_568, Some(18_000), Some(56_000));
    assert!(!ram_ok.is_severe_pressure);
    assert_eq!(ram_ok.tone, SeverityTone::Ok);
    assert!(ram_ok.badge_en.is_none());

    // 3. GPU thermal-only warnings & missing sensor honesty
    let f_gpu_full_cool = make_frame(
        1_795_000_000_000,
        14_000,
        32_768,
        Some(99),
        Some(62),
        1618,
        243,
        1861,
    );
    let gpu_cool = evaluate_gpu_dashboard_state(&f_gpu_full_cool.gpu);
    assert!(!gpu_cool.thermal_warning);
    assert_eq!(gpu_cool.badge_en, Some("Fully Utilized"));
    assert_eq!(gpu_cool.bar_tone, SeverityTone::Info);

    let f_gpu_hot = make_frame(
        1_795_000_000_000,
        14_000,
        32_768,
        Some(85),
        Some(92),
        1618,
        243,
        1861,
    );
    let gpu_hot = evaluate_gpu_dashboard_state(&f_gpu_hot.gpu);
    assert!(gpu_hot.thermal_warning);
    assert_eq!(gpu_hot.bar_tone, SeverityTone::Critical);

    let f_missing = make_frame(
        1_795_000_000_000,
        14_000,
        32_768,
        None,
        None,
        1618,
        243,
        1861,
    );
    let gpu_na = evaluate_gpu_dashboard_state(&f_missing.gpu);
    assert_eq!(gpu_na.primary_value, None);
    assert_eq!(gpu_na.primary_display_en, "Sensor N/A");

    // 4. Single highest-priority warning: healthy PC -> None; high RAM + healthy 87% SSD -> RAM only
    assert!(select_top_priority_warning(Some(&f_gpu_full_cool), &[]).is_none());

    let f_high_ram = make_frame(
        1_795_000_000_000,
        31_850,
        32_768,
        Some(48),
        Some(46),
        1618,
        243,
        1861,
    );
    let top_warn = select_top_priority_warning(Some(&f_high_ram), &[])
        .expect("severe RAM pressure must produce one priority warning");
    assert_eq!(top_warn.target_tab, ScreenTab::RamDetective);
    assert!(top_warn.title_en.contains("Severe Memory Pressure"));
}

#[test]
fn v6157_gaming_card_no_data_last_session_and_live_states() {
    let iso = IsolatedDataDirGuard::new("v6157_gaming_states");
    let db_path = iso.path().join("gaming.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).unwrap());

    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings::default(),
        vec![make_frame(
            1_795_000_000_000,
            14_000,
            32_768,
            Some(55),
            Some(50),
            1618,
            243,
            1861,
        )],
        Vec::new(),
        None,
        ScreenTab::CommandCenter,
    );

    // 1. No Data state when no active game & no saved sessions
    let snap_none = build_gaming_dashboard_snapshot(
        app.game_detective_for_test(),
        app.session_store_for_test(),
    );
    assert_eq!(snap_none.state, GamingCardState::NoData);
    assert!(snap_none.current_fps.is_none());
    assert!(snap_none.avg_focused_fps.is_none());
    assert!(snap_none.low_1_pct_fps.is_none());

    // 2. Last Session state when a completed game session exists in session_store
    let now_ms = 1_795_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 9672,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 1_794_995_000,
        exe_path: r"C:\Games\Rob Run\ROB RUN.exe".to_owned(),
    };
    let mut sess = GameSession::start(id.clone(), now_ms - 600_000);
    sess.ended_at_unix_ms = Some(now_ms - 60_000);
    sess.is_active = false;
    let samples: Vec<FrameSample> = (0..180)
        .map(|i| FrameSample {
            time_s: i as f64 * 0.0053,
            frame_time_ms: 5.29,
            fps: 189.0,
            display_latency_ms: Some(7.0),
            gpu_active_ms: Some(4.0),
            dropped: Some(false),
            application: id.name.clone(),
            process_id: Some(id.pid),
            present_mode: Some("Hardware: Independent Flip".to_owned()),
            swap_chain_address: Some("0x1000".to_owned()),
            displayed_time_ms: Some(5.29),
            focus_state: GameFocusState::Foreground,
        })
        .collect();
    let mut stats =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    stats.avg_fps = 188.9;
    stats.low_1_pct_fps = Some(75.1);
    stats.tail_1_pct_avg_fps = Some(75.1);
    stats.confirmed_focused_stutter_count = 3;
    let sid = make_session_id(&id, now_ms - 600_000, 1);
    let diag = pc_detective_x::diagnostics::game_perf::diagnose_game_session_with_meta(
        &sess,
        &[],
        &[],
        None,
    );
    let sum = build_summary_for_record(
        sid,
        &sess,
        SavedSessionStatus::Completed,
        false,
        None,
        now_ms - 60_000,
        "PresentMon 2.6.0 — ROB RUN.exe".to_owned(),
        SavedDataOrigin::LivePresentMon,
        Some(&stats),
        Some(&stats),
        None,
        true,
        &[],
        &diag,
        Vec::new(),
    );
    let rec = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: sum,
        session: sess,
        focus_timeline: FocusTimeline::new_for_identity(id, 1.5),
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(now_ms - 600_000),
        full_summary: Some(stats.clone()),
        focused_summary: Some(stats),
        gameplay_summary: None,
        plot_samples: samples,
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: Vec::new(),
        diagnosis: diag,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };
    let outcome = app.session_store_mut_for_test().upsert_session(
        rec,
        RetentionPolicy::default(),
        now_ms,
        None,
    );
    assert!(outcome.persisted);

    let snap_last = build_gaming_dashboard_snapshot(
        app.game_detective_for_test(),
        app.session_store_for_test(),
    );
    assert_eq!(snap_last.state, GamingCardState::LastSession);
    assert_eq!(snap_last.game_name.as_deref(), Some("ROB RUN.exe"));
    assert!(
        snap_last.current_fps.is_none(),
        "Last Session must never display Current Live FPS"
    );
    assert!((snap_last.avg_focused_fps.unwrap() - 188.9).abs() < 0.2);
    assert!((snap_last.low_1_pct_fps.unwrap() - 75.1).abs() < 0.2);
    assert_eq!(snap_last.confirmed_stutters, Some(3));

    // 3. Live state takes priority over Last Session when a game is actively monitored
    app.apply_tab15_demo_mode(Language::English);
    let snap_live = build_gaming_dashboard_snapshot(
        app.game_detective_for_test(),
        app.session_store_for_test(),
    );
    assert_eq!(snap_live.state, GamingCardState::Live);
    assert!(snap_live.current_fps.is_some());
    assert!(snap_live.avg_focused_fps.is_some());
}

#[test]
fn v6157_command_center_6card_render_matrix_en_ar_resolutions() {
    let iso = IsolatedDataDirGuard::new("v6157_ui_matrix");
    let inv = HardwareInventory {
        hostname: "WORKSTATION-V6157".to_owned(),
        os_version: "Windows 11 (26200)".to_owned(),
        cpu_brand: "Intel(R) Core(TM) i9-14900KF".to_owned(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUSTeK".to_owned(),
        motherboard_product: "PRIME B760-PLUS".to_owned(),
        bios_version: "1825".to_owned(),
        bios_release_date: "2025-10-01".to_owned(),
        is_elevated_admin: false,
    };

    for (w, h) in [(1280.0f32, 800.0f32), (1440.0, 900.0), (1920.0, 1080.0)] {
        for lang in [Language::English, Language::Arabic] {
            for view_mode in [UiViewMode::Simple, UiViewMode::Advanced] {
                let db_path = iso
                    .path()
                    .join(format!("m_{w:.0}_{h:.0}_{lang:?}_{view_mode:?}.redb"));
                let store = Arc::new(TelemetryStore::open(&db_path).unwrap());
                let settings = AppSettings {
                    language: lang,
                    view_mode,
                    network_ping_test_enabled: false,
                    ..Default::default()
                };
                let mut app = PcDetectiveApp::new_headless_for_test(
                    store,
                    settings,
                    vec![make_frame(
                        1_795_000_000_000,
                        18_000,
                        32_768,
                        Some(48),
                        Some(46),
                        1618,
                        243,
                        1861,
                    )],
                    Vec::new(),
                    Some(inv.clone()),
                    ScreenTab::CommandCenter,
                );
                app.push_network_sample_for_test(NetworkTelemetrySample {
                    timestamp_unix_ms: 1_795_000_000_000,
                    download_mbps: Some(24.6),
                    upload_mbps: Some(3.15),
                    connection_kind: NetworkConnectionKind::Ethernet,
                    status: NetworkConnectionStatus::Connected,
                    adapter_name: Some("Realtek Gaming 2.5GbE Family Controller".to_owned()),
                    link_speed_mbps: Some(2500),
                    connected_physical_adapters: 1,
                    vpn_or_virtual_excluded: true,
                    active_vpn_name: Some("Tailscale".to_owned()),
                    anomaly_reset_guarded: false,
                    availability: SensorAvailability::Available,
                });

                let ctx = egui::Context::default();
                configure_workstation_theme_and_fonts(&ctx);
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        ..Default::default()
                    },
                    |c| app.render_ui_frame_for_test(c),
                );
                let mut texts = Vec::new();
                for s in &out.shapes {
                    if let egui::epaint::Shape::Text(t) = &s.shape {
                        let txt = strip_isolates(t.galley.text());
                        let r = t.visual_bounding_rect();
                        assert!(r.min.x.is_finite() && r.max.x.is_finite());
                        if lang == Language::Arabic {
                            assert!(
                                !contains_unshaped_arabic_run(&txt),
                                "Unshaped Arabic text at {w}x{h} {view_mode:?}: {txt:?}"
                            );
                        }
                        texts.push(txt);
                    }
                }
                let joined = texts.join("\n");
                assert!(
                    joined.contains("24.6 Mbps"),
                    "Missing Download Mbps at {w}x{h}"
                );
                assert!(
                    joined.contains("3.15 Mbps"),
                    "Missing Upload Mbps at {w}x{h}"
                );
                if lang == Language::English {
                    assert!(joined.contains("CPU Usage"));
                    assert!(joined.contains("GPU Usage"));
                    assert!(joined.contains("RAM Used"));
                    assert!(joined.contains("Disk Space Used"));
                    assert!(joined.contains("GAMING"));
                    assert!(joined.contains("NETWORK"));
                    assert!(joined.contains("Ethernet • Connected"));
                    assert!(joined.contains("Live throughput (not maximum ISP plan speed)"));
                    assert!(joined.contains("Passive only — zero outbound traffic"));
                    assert!(joined.contains("243 GB free"));
                    assert!(
                        !joined.contains("Low Free Space"),
                        "Must not show exaggerated Low Free Space warning when 243 GB free remains"
                    );
                }
            }
        }
    }

    // Verify opt-in ping enabled displays destination & "not game-server latency" disclaimer
    let db_ping = iso.path().join("ping_ui.redb");
    let store = Arc::new(TelemetryStore::open(&db_ping).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings {
            language: Language::English,
            network_ping_test_enabled: true,
            network_ping_target: "1.1.1.1".to_owned(),
            ..Default::default()
        },
        vec![make_frame(
            1_795_000_000_000,
            16_000,
            32_768,
            Some(40),
            Some(45),
            1618,
            243,
            1861,
        )],
        Vec::new(),
        Some(inv),
        ScreenTab::CommandCenter,
    );
    app.set_ping_result_for_test(Some(PingTestResult {
        target_ip: "1.1.1.1".to_owned(),
        target_label: "1.1.1.1 (Cloudflare DNS)".to_owned(),
        timestamp_unix_ms: 1_795_000_000_000,
        probes_sent: 4,
        probes_received: 4,
        avg_rtt_ms: Some(18.0),
        min_rtt_ms: Some(17.0),
        max_rtt_ms: Some(20.0),
        packet_loss_pct: 0.0,
        error_note: None,
    }));
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let out = ctx.run(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        },
        |c| app.render_ui_frame_for_test(c),
    );
    let txt: String = out
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::epaint::Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(txt.contains("18 ms"));
    assert!(txt.contains("1.1.1.1 (Cloudflare DNS)"));
    assert!(txt.contains("not game-server latency"));
}
