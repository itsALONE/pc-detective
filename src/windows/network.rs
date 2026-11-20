//! Read-only Windows network-interface telemetry and strictly opt-in ICMP probe module.
//!
//! Safety guarantees:
//! - Default monitoring is 100% passive and read-only using native Windows `GetIfTable2` /
//!   `FreeMibTable` (`iphlpapi.dll`), generating ZERO outbound network traffic, ZERO sockets,
//!   ZERO configuration changes, and requiring ZERO elevated privileges.
//! - Filters out loopback, NDIS filter drivers, virtual/hypervisor switches, and VPN tunnels
//!   so traffic is never double-counted across physical and overlay interfaces.
//! - Guards against adapter resets, disconnects, counter decreases/wraps, adapter LUID switches,
//!   and sleep/wake elapsed-time jumps so throughput never produces negative, NaN, or bogus spikes.
//! - Optional ICMP ping / packet-loss testing is OFF by default, blocked in Safe Mode, never runs
//!   automatically, uses strictly bounded native `IcmpSendEcho` (4 small probes on explicit user
//!   click), identifies the exact IPv4 target, and explicitly notes that generic ICMP ping is NOT
//!   game-server latency.

use crate::windows::SensorAvailability;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum retained interface counter baselines in memory (strictly bounded).
const MAX_TRACKED_INTERFACE_BASELINES: usize = 64;
/// Minimum elapsed seconds between counter deltas to avoid sub-tick jitter amplification.
const MIN_COUNTER_DELTA_SECS: f64 = 0.25;
/// Maximum elapsed seconds before treating gap as sleep/wake or suspend and resetting baseline.
const MAX_COUNTER_DELTA_SECS: f64 = 30.0;
/// Hard plausibility ceiling in Mbps when link speed is unknown (100 Gbps).
const HARD_MAX_PLAUSIBLE_MBPS: f64 = 100_000.0;
/// Number of ICMP echo probes sent during an explicit user-triggered ping check.
pub const OPT_IN_PING_PROBE_COUNT: u32 = 4;
/// Per-probe ICMP timeout in milliseconds.
const OPT_IN_PING_TIMEOUT_MS: u32 = 1000;
/// Maximum in-memory passive network telemetry history samples.
pub const MAX_NETWORK_HISTORY_SAMPLES: usize = 180;
/// Maximum retained manual ping test history entries.
pub const MAX_PING_HISTORY_ENTRIES: usize = 10;

/// Default public IPv4 ping target (only used when user explicitly enables & clicks Ping Test).
pub const DEFAULT_PING_TARGET_IP: &str = "1.1.1.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkConnectionKind {
    Ethernet,
    WiFi,
    Disconnected,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkConnectionStatus {
    Connected,
    Disconnected,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceCategory {
    PhysicalEthernet,
    PhysicalWiFi,
    VpnOrTunnel,
    VirtualOrHypervisor,
    LoopbackOrFilter,
}

/// Platform-independent parsed view of a `MIB_IF_ROW2` entry for deterministic unit testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNetworkInterfaceRow {
    pub interface_luid: u64,
    pub interface_index: u32,
    pub alias: String,
    pub description: String,
    pub if_type: u32,
    pub physical_medium: u32,
    pub oper_up: bool,
    pub media_connected: bool,
    pub is_hardware_interface: bool,
    pub is_filter_interface: bool,
    pub connector_present: bool,
    pub in_octets: u64,
    pub out_octets: u64,
    pub receive_link_speed_bps: u64,
    pub transmit_link_speed_bps: u64,
}

/// Passive read-only network telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkTelemetrySample {
    pub timestamp_unix_ms: i64,
    /// Current observed download throughput in Mbps (live traffic, NOT ISP maximum plan speed).
    pub download_mbps: Option<f64>,
    /// Current observed upload throughput in Mbps (live traffic, NOT ISP maximum plan speed).
    pub upload_mbps: Option<f64>,
    pub connection_kind: NetworkConnectionKind,
    pub status: NetworkConnectionStatus,
    pub adapter_name: Option<String>,
    /// Negotiated local NIC link rate in Mbps (strictly separate from live throughput).
    pub link_speed_mbps: Option<u64>,
    /// Number of connected physical interfaces detected (only the primary adapter is metered).
    pub connected_physical_adapters: usize,
    /// True when active VPN/tunnel or virtual/hypervisor adapters were excluded to avoid double-counting.
    pub vpn_or_virtual_excluded: bool,
    /// Optional name of a detected active VPN/tunnel interface for transparency.
    pub active_vpn_name: Option<String>,
    /// True when a counter reset, adapter switch, or sleep/wake gap caused throughput to reset safely.
    pub anomaly_reset_guarded: bool,
    pub availability: SensorAvailability,
}

impl NetworkTelemetrySample {
    pub fn unavailable(timestamp_unix_ms: i64, availability: SensorAvailability) -> Self {
        Self {
            timestamp_unix_ms,
            download_mbps: None,
            upload_mbps: None,
            connection_kind: NetworkConnectionKind::Unavailable,
            status: NetworkConnectionStatus::Unavailable,
            adapter_name: None,
            link_speed_mbps: None,
            connected_physical_adapters: 0,
            vpn_or_virtual_excluded: false,
            active_vpn_name: None,
            anomaly_reset_guarded: false,
            availability,
        }
    }

    pub fn disconnected(
        timestamp_unix_ms: i64,
        vpn_or_virtual_excluded: bool,
        active_vpn_name: Option<String>,
    ) -> Self {
        Self {
            timestamp_unix_ms,
            download_mbps: Some(0.0),
            upload_mbps: Some(0.0),
            connection_kind: NetworkConnectionKind::Disconnected,
            status: NetworkConnectionStatus::Disconnected,
            adapter_name: None,
            link_speed_mbps: None,
            connected_physical_adapters: 0,
            vpn_or_virtual_excluded,
            active_vpn_name,
            anomaly_reset_guarded: false,
            availability: SensorAvailability::Available,
        }
    }
}

/// Result of an explicit, user-triggered, bounded ICMP ping & packet-loss check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingTestResult {
    pub target_ip: String,
    pub target_label: String,
    pub timestamp_unix_ms: i64,
    pub probes_sent: u32,
    pub probes_received: u32,
    pub avg_rtt_ms: Option<f64>,
    pub min_rtt_ms: Option<f64>,
    pub max_rtt_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub error_note: Option<String>,
}

/// Known standard Windows IFTYPE constants.
pub const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
pub const IF_TYPE_IEEE80211: u32 = 71;
pub const IF_TYPE_TUNNEL: u32 = 131;

/// Known standard Windows NDIS_PHYSICAL_MEDIUM constants.
pub const NDIS_PHYSICAL_MEDIUM_WIRELESS_LAN: u32 = 1;
pub const NDIS_PHYSICAL_MEDIUM_NATIVE_802_11: u32 = 9;
pub const NDIS_PHYSICAL_MEDIUM_802_3: u32 = 14;

/// Classifies a Windows network interface row into physical Ethernet, physical Wi-Fi,
/// VPN/tunnel, virtual/hypervisor, or loopback/NDIS filter.
pub fn classify_interface_row(row: &RawNetworkInterfaceRow) -> InterfaceCategory {
    if row.is_filter_interface || row.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return InterfaceCategory::LoopbackOrFilter;
    }

    let combined = format!(
        "{} {}",
        row.alias.to_ascii_lowercase(),
        row.description.to_ascii_lowercase()
    );

    // 1. Explicit VPN / Tunnel classification (never summed on top of physical NICs).
    const VPN_KEYWORDS: &[&str] = &[
        "tailscale",
        "wireguard",
        "wintun",
        "tap-windows",
        "openvpn",
        "nordlynx",
        "protonvpn",
        "mullvad",
        "zerotier",
        "hamachi",
        "anyconnect",
        "fortinet",
        "globalprotect",
        "sonicwall",
        "pulse secure",
        "softether",
        "cloudflare warp",
        "warp",
        "vpn",
        "tunnel",
        "radmin",
    ];
    if row.if_type == IF_TYPE_TUNNEL || VPN_KEYWORDS.iter().any(|k| combined.contains(k)) {
        return InterfaceCategory::VpnOrTunnel;
    }

    // 2. Virtual, hypervisor, WAN miniport, loopback, or pseudo-interface exclusion.
    const VIRTUAL_KEYWORDS: &[&str] = &[
        "hyper-v",
        "vethernet",
        "vswitch",
        "virtualbox",
        "vmware",
        "vmnet",
        "wan miniport",
        "wsl",
        "loopback",
        "teredo",
        "6to4",
        "ip-https",
        "isatap",
        "kernel debug",
        "wi-fi direct",
        "wifi direct",
        "bluetooth",
        "npcap",
        "virtual",
        "pseudo-interface",
        "host-only",
        "bridge miniport",
        "multiplexor",
        "qos packet scheduler",
        "wfp ",
        "lightweight filter",
    ];
    if row.if_type == IF_TYPE_PROP_VIRTUAL
        || !row.is_hardware_interface
        || !row.connector_present
        || VIRTUAL_KEYWORDS.iter().any(|k| combined.contains(k))
    {
        return InterfaceCategory::VirtualOrHypervisor;
    }

    // 3. Physical Wi-Fi vs Physical Ethernet.
    if row.if_type == IF_TYPE_IEEE80211
        || row.physical_medium == NDIS_PHYSICAL_MEDIUM_NATIVE_802_11
        || row.physical_medium == NDIS_PHYSICAL_MEDIUM_WIRELESS_LAN
        || combined.contains("wi-fi")
        || combined.contains("wifi")
        || combined.contains("wireless")
        || combined.contains("802.11")
        || combined.contains("wlan")
    {
        return InterfaceCategory::PhysicalWiFi;
    }

    if row.if_type == IF_TYPE_ETHERNET_CSMACD || row.physical_medium == NDIS_PHYSICAL_MEDIUM_802_3 {
        return InterfaceCategory::PhysicalEthernet;
    }

    InterfaceCategory::VirtualOrHypervisor
}

/// Converts a byte delta over an elapsed interval `dt_s` into SI Mbps (`bytes * 8 / dt_s / 1e6`),
/// rejecting counter resets, non-finite inputs, sub-tick/sleep gaps, and impossible spikes.
pub fn compute_safe_throughput_mbps(
    prev_octets: u64,
    curr_octets: u64,
    dt_s: f64,
    link_speed_mbps: Option<u64>,
) -> (f64, bool) {
    if !dt_s.is_finite() || !(MIN_COUNTER_DELTA_SECS..=MAX_COUNTER_DELTA_SECS).contains(&dt_s) {
        return (0.0, true);
    }
    if curr_octets < prev_octets {
        // Counter reset, driver reload, or wrap anomaly -> safely reset to 0.0 Mbps.
        return (0.0, true);
    }
    let delta_bytes = curr_octets - prev_octets;
    let mbps = ((delta_bytes as f64) * 8.0) / (dt_s * 1_000_000.0);
    if !mbps.is_finite() || mbps < 0.0 {
        return (0.0, true);
    }
    let max_plausible = match link_speed_mbps.filter(|&s| s > 0) {
        Some(link) => ((link as f64) * 2.0).clamp(100.0, HARD_MAX_PLAUSIBLE_MBPS),
        None => HARD_MAX_PLAUSIBLE_MBPS,
    };
    if mbps > max_plausible {
        return (0.0, true);
    }
    (mbps, false)
}

#[derive(Debug, Clone, Copy)]
struct InterfaceBaseline {
    in_octets: u64,
    out_octets: u64,
}

/// Stateful counter tracker that turns consecutive `RawNetworkInterfaceRow` tables into clean,
/// single-adapter deduplicated throughput readings without double-counting VPNs or multi-NICs.
pub struct NetworkCounterTracker {
    baselines: HashMap<u64, InterfaceBaseline>,
    primary_luid: Option<u64>,
    last_sample_ts_ms: Option<i64>,
}

impl Default for NetworkCounterTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkCounterTracker {
    pub fn new() -> Self {
        Self {
            baselines: HashMap::new(),
            primary_luid: None,
            last_sample_ts_ms: None,
        }
    }

    /// Processes a raw interface table snapshot at `timestamp_unix_ms`.
    pub fn process_snapshot(
        &mut self,
        rows: &[RawNetworkInterfaceRow],
        timestamp_unix_ms: i64,
    ) -> NetworkTelemetrySample {
        let mut connected_physical: Vec<(&RawNetworkInterfaceRow, InterfaceCategory)> = Vec::new();
        let mut vpn_or_virtual_excluded = false;
        let mut active_vpn_name: Option<String> = None;

        for row in rows {
            let cat = classify_interface_row(row);
            let is_active = row.oper_up && row.media_connected;
            match cat {
                InterfaceCategory::PhysicalEthernet | InterfaceCategory::PhysicalWiFi => {
                    if is_active {
                        connected_physical.push((row, cat));
                    }
                }
                InterfaceCategory::VpnOrTunnel => {
                    if is_active {
                        vpn_or_virtual_excluded = true;
                        if active_vpn_name.is_none() {
                            let label = if !row.alias.trim().is_empty() {
                                row.alias.trim().to_owned()
                            } else {
                                row.description.trim().to_owned()
                            };
                            if !label.is_empty() {
                                active_vpn_name = Some(label);
                            }
                        }
                    }
                }
                InterfaceCategory::VirtualOrHypervisor => {
                    if is_active {
                        vpn_or_virtual_excluded = true;
                    }
                }
                InterfaceCategory::LoopbackOrFilter => {}
            }
        }

        // Compute elapsed time since previous sample.
        let dt_s = self
            .last_sample_ts_ms
            .map(|prev| (timestamp_unix_ms.saturating_sub(prev)) as f64 / 1000.0);

        if connected_physical.is_empty() {
            self.baselines.clear();
            self.primary_luid = None;
            self.last_sample_ts_ms = Some(timestamp_unix_ms);
            return NetworkTelemetrySample::disconnected(
                timestamp_unix_ms,
                vpn_or_virtual_excluded,
                active_vpn_name,
            );
        }

        // Select the single primary connected physical adapter so multi-adapter systems never double-count.
        // Priority:
        // 1. Physical adapter with meaningful live byte delta (>= 4 KiB) -> highest active traffic wins.
        // 2. Otherwise keep previously selected primary LUID if still connected (avoids flapping).
        // 3. Otherwise prefer PhysicalEthernet over PhysicalWiFi, then highest link speed, then lowest ifIndex.
        let mut best_active: Option<(&RawNetworkInterfaceRow, InterfaceCategory, u64)> = None;
        if let Some(dt) =
            dt_s.filter(|&d| (MIN_COUNTER_DELTA_SECS..=MAX_COUNTER_DELTA_SECS).contains(&d))
        {
            let _ = dt;
            for &(row, cat) in &connected_physical {
                if let Some(prev) = self.baselines.get(&row.interface_luid) {
                    if row.in_octets >= prev.in_octets && row.out_octets >= prev.out_octets {
                        let delta = (row.in_octets - prev.in_octets)
                            .saturating_add(row.out_octets - prev.out_octets);
                        if delta >= 4096 {
                            let replace = match best_active {
                                None => true,
                                Some((_, _, best_delta)) => delta > best_delta,
                            };
                            if replace {
                                best_active = Some((row, cat, delta));
                            }
                        }
                    }
                }
            }
        }

        let (selected_row, selected_cat) = if let Some((row, cat, _)) = best_active {
            (row, cat)
        } else if let Some(prev_luid) = self.primary_luid {
            if let Some(&(row, cat)) = connected_physical
                .iter()
                .find(|(r, _)| r.interface_luid == prev_luid)
            {
                (row, cat)
            } else {
                pick_default_physical_adapter(&connected_physical)
            }
        } else {
            pick_default_physical_adapter(&connected_physical)
        };

        let link_bps = selected_row
            .receive_link_speed_bps
            .max(selected_row.transmit_link_speed_bps);
        let link_speed_mbps = if (1_000_000..u64::MAX / 2).contains(&link_bps) {
            Some(link_bps / 1_000_000)
        } else {
            None
        };

        let switched_adapter = self
            .primary_luid
            .is_some_and(|prev| prev != selected_row.interface_luid);

        let (download_mbps, upload_mbps, anomaly_reset_guarded) = match (
            dt_s,
            self.baselines.get(&selected_row.interface_luid).copied(),
        ) {
            (Some(dt), Some(prev)) if !switched_adapter => {
                let (dl, dl_anom) = compute_safe_throughput_mbps(
                    prev.in_octets,
                    selected_row.in_octets,
                    dt,
                    link_speed_mbps,
                );
                let (ul, ul_anom) = compute_safe_throughput_mbps(
                    prev.out_octets,
                    selected_row.out_octets,
                    dt,
                    link_speed_mbps,
                );
                (Some(dl), Some(ul), dl_anom || ul_anom)
            }
            (Some(_), _) if switched_adapter => (Some(0.0), Some(0.0), true),
            _ => {
                // First observation tick: establish clean baseline without fabricating throughput.
                (Some(0.0), Some(0.0), false)
            }
        };

        // Rebuild bounded baselines strictly from currently connected physical adapters.
        self.baselines.clear();
        for &(row, _) in connected_physical
            .iter()
            .take(MAX_TRACKED_INTERFACE_BASELINES)
        {
            self.baselines.insert(
                row.interface_luid,
                InterfaceBaseline {
                    in_octets: row.in_octets,
                    out_octets: row.out_octets,
                },
            );
        }
        self.primary_luid = Some(selected_row.interface_luid);
        self.last_sample_ts_ms = Some(timestamp_unix_ms);

        let adapter_name = if !selected_row.description.trim().is_empty() {
            Some(selected_row.description.trim().to_owned())
        } else if !selected_row.alias.trim().is_empty() {
            Some(selected_row.alias.trim().to_owned())
        } else {
            None
        };

        let connection_kind = match selected_cat {
            InterfaceCategory::PhysicalWiFi => NetworkConnectionKind::WiFi,
            _ => NetworkConnectionKind::Ethernet,
        };

        NetworkTelemetrySample {
            timestamp_unix_ms,
            download_mbps,
            upload_mbps,
            connection_kind,
            status: NetworkConnectionStatus::Connected,
            adapter_name,
            link_speed_mbps,
            connected_physical_adapters: connected_physical.len(),
            vpn_or_virtual_excluded,
            active_vpn_name,
            anomaly_reset_guarded,
            availability: SensorAvailability::Available,
        }
    }
}

fn pick_default_physical_adapter<'a>(
    adapters: &[(&'a RawNetworkInterfaceRow, InterfaceCategory)],
) -> (&'a RawNetworkInterfaceRow, InterfaceCategory) {
    adapters
        .iter()
        .copied()
        .min_by(|(a, cat_a), (b, cat_b)| {
            let rank = |c: InterfaceCategory| match c {
                InterfaceCategory::PhysicalEthernet => 0u8,
                InterfaceCategory::PhysicalWiFi => 1u8,
                _ => 2u8,
            };
            rank(*cat_a)
                .cmp(&rank(*cat_b))
                .then_with(|| b.receive_link_speed_bps.cmp(&a.receive_link_speed_bps))
                .then_with(|| a.interface_index.cmp(&b.interface_index))
        })
        .expect("connected_physical checked non-empty")
}

/// Read-only Windows `GetIfTable2` passive network sampler.
pub struct WindowsNetworkSampler {
    tracker: NetworkCounterTracker,
}

impl Default for WindowsNetworkSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsNetworkSampler {
    pub fn new() -> Self {
        Self {
            tracker: NetworkCounterTracker::new(),
        }
    }

    /// Reads local Windows interface counters via `GetIfTable2`.
    /// Pure read-only local kernel query: zero outbound packets, zero sockets, zero admin required.
    pub fn sample(&mut self, timestamp_unix_ms: i64) -> NetworkTelemetrySample {
        match query_windows_interface_rows() {
            Ok(rows) => self.tracker.process_snapshot(&rows, timestamp_unix_ms),
            Err(status) => NetworkTelemetrySample::unavailable(timestamp_unix_ms, status),
        }
    }
}

#[cfg(target_os = "windows")]
fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

/// Queries local Windows interface table via native `GetIfTable2` / `FreeMibTable`.
#[cfg(target_os = "windows")]
pub fn query_windows_interface_rows() -> Result<Vec<RawNetworkInterfaceRow>, SensorAvailability> {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, MediaConnectStateConnected};

    let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIfTable2(&mut table_ptr) };
    if err != NO_ERROR || table_ptr.is_null() {
        return Err(SensorAvailability::ApiUnavailable);
    }

    let mut out = Vec::new();
    unsafe {
        let count = (*table_ptr).NumEntries as usize;
        if count > 0 {
            let first_row = (*table_ptr).Table.as_ptr();
            let slice = std::slice::from_raw_parts(first_row, count.min(512));
            out.reserve(slice.len());
            for row in slice {
                let flags = row.InterfaceAndOperStatusFlags._bitfield;
                let is_hardware_interface = (flags & 0x01) != 0;
                let is_filter_interface = (flags & 0x02) != 0;
                let connector_present = (flags & 0x04) != 0;
                let luid_val = row.InterfaceLuid.Value;
                out.push(RawNetworkInterfaceRow {
                    interface_luid: luid_val,
                    interface_index: row.InterfaceIndex,
                    alias: utf16_cstr_to_string(&row.Alias),
                    description: utf16_cstr_to_string(&row.Description),
                    if_type: row.Type,
                    physical_medium: row.PhysicalMediumType.0 as u32,
                    oper_up: row.OperStatus == IfOperStatusUp,
                    media_connected: row.MediaConnectState == MediaConnectStateConnected,
                    is_hardware_interface,
                    is_filter_interface,
                    connector_present,
                    in_octets: row.InOctets,
                    out_octets: row.OutOctets,
                    receive_link_speed_bps: row.ReceiveLinkSpeed,
                    transmit_link_speed_bps: row.TransmitLinkSpeed,
                });
            }
        }
        FreeMibTable(table_ptr as *const core::ffi::c_void);
    }

    Ok(out)
}

#[cfg(not(target_os = "windows"))]
pub fn query_windows_interface_rows() -> Result<Vec<RawNetworkInterfaceRow>, SensorAvailability> {
    Err(SensorAvailability::UnsupportedByHardware)
}

/// Validates and normalizes an explicit user-selected IPv4 ping destination.
/// Rejects hostnames/URLs/shell characters so no DNS lookups or external commands occur.
pub fn sanitize_ping_target_ipv4(input: &str) -> Result<Ipv4Addr, String> {
    let trimmed = input.trim();
    let addr: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| "Enter a valid IPv4 address (e.g. 1.1.1.1 or 8.8.8.8).".to_owned())?;
    if addr.is_unspecified() || addr.is_broadcast() || addr.is_multicast() {
        return Err("Unspecified, broadcast, or multicast addresses are not permitted.".to_owned());
    }
    Ok(addr)
}

/// Returns a human-readable destination label for known public targets.
pub fn ping_target_display_label(ip: &str) -> String {
    match ip.trim() {
        "1.1.1.1" => "1.1.1.1 (Cloudflare DNS)".to_owned(),
        "8.8.8.8" => "8.8.8.8 (Google DNS)".to_owned(),
        "9.9.9.9" => "9.9.9.9 (Quad9 DNS)".to_owned(),
        other => other.to_owned(),
    }
}

/// Executes a strictly opt-in, bounded 4-probe ICMP echo check via native Win32 `IcmpSendEcho`.
///
/// Safety guard:
/// - Immediately refuses without sending a single packet if `explicit_opt_in == false` or `safe_mode == true`.
/// - Never alters DNS, routing, firewall, or adapter settings.
/// - Works with standard user privileges (no elevation required).
pub fn run_opt_in_ping_test(
    target_ip: &str,
    explicit_opt_in: bool,
    safe_mode: bool,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<PingTestResult, String> {
    if safe_mode {
        return Err("Ping test is disabled in Safe Mode (zero outbound traffic).".to_owned());
    }
    if !explicit_opt_in {
        return Err(
            "Ping test is disabled by default; enable explicit opt-in first to run a check."
                .to_owned(),
        );
    }
    let ipv4 = sanitize_ping_target_ipv4(target_ip)?;
    let normalized_ip = ipv4.to_string();
    let target_label = ping_target_display_label(&normalized_ip);

    #[cfg(target_os = "windows")]
    {
        use windows::Win32::NetworkManagement::IpHelper::{
            IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
        };

        let handle = unsafe { IcmpCreateFile() }
            .map_err(|e| format!("Windows ICMP interface unavailable: {e}"))?;

        let dest_addr = u32::from_ne_bytes(ipv4.octets());
        let payload = [b'P'; 32];
        let mut reply_buf = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];

        let mut sent = 0u32;
        let mut rtts: Vec<f64> = Vec::with_capacity(OPT_IN_PING_PROBE_COUNT as usize);
        let mut last_err_status: Option<u32> = None;

        for idx in 0..OPT_IN_PING_PROBE_COUNT {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                break;
            }
            sent += 1;
            reply_buf.fill(0);
            let t0 = Instant::now();
            let replies = unsafe {
                IcmpSendEcho(
                    handle,
                    dest_addr,
                    payload.as_ptr() as *const core::ffi::c_void,
                    payload.len() as u16,
                    None,
                    reply_buf.as_mut_ptr() as *mut core::ffi::c_void,
                    reply_buf.len() as u32,
                    OPT_IN_PING_TIMEOUT_MS,
                )
            };
            if replies > 0 {
                let reply = unsafe { *(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
                if reply.Status == 0 {
                    // IP_SUCCESS == 0; use sub-ms wall clock only if RoundTripTime rounds to 0ms? No, keep honest OS ms!
                    rtts.push(reply.RoundTripTime as f64);
                } else {
                    last_err_status = Some(reply.Status);
                }
            } else {
                last_err_status = Some(11010); // IP_REQ_TIMED_OUT
            }

            // Pace probes politely (~120ms gap) without blocking shutdown.
            if idx + 1 < OPT_IN_PING_PROBE_COUNT
                && !cancel.is_some_and(|c| c.load(Ordering::Acquire))
            {
                let remaining = Duration::from_millis(120).saturating_sub(t0.elapsed());
                if !remaining.is_zero() {
                    std::thread::sleep(remaining);
                }
            }
        }

        let _ = unsafe { IcmpCloseHandle(handle) };

        let received = rtts.len() as u32;
        let loss_pct = if sent > 0 {
            ((sent.saturating_sub(received)) as f64 / sent as f64) * 100.0
        } else {
            100.0
        };
        let (avg_rtt_ms, min_rtt_ms, max_rtt_ms) = if !rtts.is_empty() {
            let sum: f64 = rtts.iter().sum();
            let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
            let max = rtts.iter().copied().fold(0.0f64, f64::max);
            (Some(sum / rtts.len() as f64), Some(min), Some(max))
        } else {
            (None, None, None)
        };
        let error_note = if received == 0 {
            Some(match last_err_status {
                Some(11010) => {
                    "No reply received (offline, ICMP blocked, or timed out).".to_owned()
                }
                Some(code) => format!("ICMP unreachable (Windows status {code})."),
                None => "No valid reply received.".to_owned(),
            })
        } else {
            None
        };

        Ok(PingTestResult {
            target_ip: normalized_ip,
            target_label,
            timestamp_unix_ms: chrono::Utc::now().timestamp_millis(),
            probes_sent: sent,
            probes_received: received,
            avg_rtt_ms,
            min_rtt_ms,
            max_rtt_ms,
            packet_loss_pct: loss_pct,
            error_note,
        })
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (cancel, normalized_ip, target_label);
        Err("ICMP ping test is only supported on Windows.".to_owned())
    }
}
