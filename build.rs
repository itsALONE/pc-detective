use std::path::{Path, PathBuf};

#[cfg(target_os = "windows")]
fn push_res_entry(buf: &mut Vec<u8>, res_type: u16, res_id: u16, payload: &[u8]) {
    let data_size = payload.len() as u32;
    let header_size = 32u32;
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    // TYPE (numeric ordinal)
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    // NAME (numeric ordinal)
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_id.to_le_bytes());
    // DataVersion, MemoryFlags (MOVEABLE | PURE | DISCARDABLE), LanguageId (en-US), Version, Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0x1030u16.to_le_bytes());
    buf.extend_from_slice(&0x0409u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(payload);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Builds a standard 32-bit Windows `.res` file embedding every icon image from `ico_path`
/// (`RT_ICON` = 3, IDs `1..=N`) plus the primary `RT_GROUP_ICON` (= 14, ID `1`) so Windows
/// Explorer, Taskbar, Task Manager, and Desktop/Start Menu shortcuts render the custom icon
/// cleanly without external crates or `rc.exe` PATH assumptions.
#[cfg(target_os = "windows")]
fn write_windows_icon_res(ico_path: &Path, out_res: &Path) -> Result<(), String> {
    let ico = std::fs::read(ico_path).map_err(|e| format!("read {}: {e}", ico_path.display()))?;
    if ico.len() < 6 {
        return Err("ICO file too small".into());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 || ico.len() < 6 + count * 16 {
        return Err("Invalid ICO directory header".into());
    }

    let mut res = Vec::with_capacity(ico.len() + 512);
    // Required 32-byte leading null resource header for 32-bit Windows .res files
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&32u32.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0xFFFFu16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u16.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());
    res.extend_from_slice(&0u32.to_le_bytes());

    let mut group_dir = Vec::with_capacity(6 + count * 14);
    group_dir.extend_from_slice(&0u16.to_le_bytes());
    group_dir.extend_from_slice(&1u16.to_le_bytes());
    group_dir.extend_from_slice(&(count as u16).to_le_bytes());

    for idx in 0..count {
        let dir_off = 6 + idx * 16;
        let bytes_in_res = u32::from_le_bytes([
            ico[dir_off + 8],
            ico[dir_off + 9],
            ico[dir_off + 10],
            ico[dir_off + 11],
        ]) as usize;
        let img_off = u32::from_le_bytes([
            ico[dir_off + 12],
            ico[dir_off + 13],
            ico[dir_off + 14],
            ico[dir_off + 15],
        ]) as usize;
        let img_end = img_off
            .checked_add(bytes_in_res)
            .ok_or_else(|| "ICO entry offset overflow".to_string())?;
        if img_end > ico.len() || bytes_in_res == 0 {
            return Err(format!("ICO entry {idx} out of bounds"));
        }
        let icon_id = (idx + 1) as u16;
        // RT_ICON = 3
        push_res_entry(&mut res, 3, icon_id, &ico[img_off..img_end]);

        // GRPICONDIRENTRY: first 12 bytes of ICONDIRENTRY + 2-byte nID
        group_dir.extend_from_slice(&ico[dir_off..dir_off + 12]);
        group_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    // RT_GROUP_ICON = 14, ID = 1 (primary application icon for Explorer / Task Manager / Taskbar)
    push_res_entry(&mut res, 14, 1, &group_dir);

    std::fs::write(out_res, res).map_err(|e| format!("write {}: {e}", out_res.display()))
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-changed=assets/pc_detective.ico");
    #[cfg(target_os = "windows")]
    {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            let manifest_dir =
                PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
            let manifest = manifest_dir.join("assets").join("app.manifest");
            if manifest.is_file() {
                for bin in [
                    "pc-detective-x",
                    "pcdx-sensor-helper",
                    "pcdx-thermal-broker",
                    "native_cpu_temp_probe",
                ] {
                    println!("cargo:rustc-link-arg-bin={bin}=/MANIFEST:EMBED");
                    println!(
                        "cargo:rustc-link-arg-bin={bin}=/MANIFESTINPUT:{}",
                        manifest.display()
                    );
                }
            }

            let ico_path = manifest_dir.join("assets").join("pc_detective.ico");
            if ico_path.is_file() {
                let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
                let res_path = out_dir.join("pc_detective_icon.res");
                write_windows_icon_res(&ico_path, &res_path)
                    .expect("generate Windows PE icon resource");
                println!(
                    "cargo:rustc-link-arg-bin=pc-detective-x={}",
                    res_path.display()
                );
            }
        }
    }
}
