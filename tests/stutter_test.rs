use pc_detective_x::diagnostics::stutter::analyze_presentmon_csv;

#[test]
fn refuses_fake_or_missing_frametimes() {
    let file = std::env::temp_dir().join(format!("pcdx_{}_stutter.csv", std::process::id()));
    std::fs::write(&file, "CpuUsage,GpuUsage\n20,80\n").unwrap();
    assert!(analyze_presentmon_csv(&file).is_err());
    let _ = std::fs::remove_file(file);
}

#[test]
fn calculates_p99_from_actual_imported_sample_values() {
    let file = std::env::temp_dir().join(format!("pcdx_{}_frames.csv", std::process::id()));
    let mut data = "Application,MsBetweenPresents\n".to_string();
    for _ in 0..99 {
        data.push_str("game.exe,16.0\n");
    }
    data.push_str("game.exe,80.0\n");
    std::fs::write(&file, data).unwrap();
    let info = analyze_presentmon_csv(&file).unwrap();
    assert_eq!(info.frame_count, 100);
    assert_eq!(info.spikes_over_2x_median, 1);
    let _ = std::fs::remove_file(file);
}
