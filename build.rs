fn main() {
    println!("cargo:rerun-if-changed=assets/app.manifest");
    #[cfg(target_os = "windows")]
    {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            let manifest = std::path::PathBuf::from(
                std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
            )
            .join("assets")
            .join("app.manifest");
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
        }
    }
}
