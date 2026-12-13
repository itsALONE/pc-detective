use pcdx_optimizer::{
    catalog::{catalog, Class},
    preview,
    profiles::{
        analyze_compatibility, compare_profiles, default_example_profiles, export_profile_json,
        export_profile_to_path, parse_and_validate_import_file, parse_and_validate_import_json,
        EntryCompatibilityStatus, ProfileCompatibilityMeta, ProfileError, ProfileLibrary,
        ProfileOrigin, ProfileStore, ProfileTweakEntry, MAX_EXPORT_BYTES, PROFILE_FORMAT_ID,
        PROFILE_SCHEMA_VERSION,
    },
    scan::{Observation, Reading, Scan, Status},
    ExecutionReadiness, Selection,
};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase4b-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn r(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: detail.into(),
        enabled,
    }
}

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn sample_scan() -> Scan {
    Scan::from([
        (
            "os".into(),
            known(vec![r("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        ("edition".into(), known(vec![r("Professional", "", None)])),
        (
            "gaming".into(),
            known(vec![r("gate", "clear", Some(false))]),
        ),
        (
            "animation".into(),
            known(vec![r("window animation", "False", Some(false))]),
        ),
        (
            "balanced".into(),
            known(vec![r("Balanced", "active", Some(true))]),
        ),
        (
            "performance".into(),
            known(vec![r("High performance", "inactive", Some(false))]),
        ),
        (
            "privacy.advertising".into(),
            known(vec![r("Enabled", "1", Some(true))]),
        ),
        (
            "reg.allowgamedvr".into(),
            known(vec![r("policy", "0", Some(false))]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r("DWORD", "1", Some(true))]),
        ),
        (
            "services".into(),
            known(vec![
                r("WinDefend", "Automatic;Running", Some(true)),
                r("Spooler", "Automatic;Running", Some(true)),
            ]),
        ),
        ("bluetooth".into(), Observation::empty(Status::Unavailable)),
        ("printers".into(), known(vec![r("PDF", "", None)])),
        ("tasks".into(), Observation::empty(Status::AccessDenied)),
    ])
}

#[test]
fn example_profiles_are_valid_editable_honest_and_never_contain_protected_targets() {
    let cat = catalog().unwrap();
    let examples = default_example_profiles("2026-11-26T13:20:00Z");
    assert_eq!(examples.len(), 1);

    let safe = &examples[0];
    assert_eq!(safe.id, "example.safe-to-turn-off");
    assert!(safe.name.contains("Safe to Turn Off"));
    assert_eq!(safe.entry_count(), 18);
    assert!(safe
        .entries
        .iter()
        .any(|e| e.id == "updates.delivery-optimization" && !e.desired));

    for p in &examples {
        assert_eq!(p.origin, ProfileOrigin::ExamplePreset);
        assert!(!p.read_only_baseline);
        assert!(
            p.description.to_lowercase().contains("does not guarantee"),
            "example profile '{}' must include honest non-guarantee disclaimer",
            p.name
        );
        assert!(
            p.description.to_lowercase().contains("never auto-applied"),
            "example profile '{}' must state never auto-applied",
            p.name
        );
        for e in &p.entries {
            let def = cat.get(&e.id).expect("example tweak must exist in catalog");
            assert_ne!(
                def.class,
                Class::Protected,
                "example profile must never target Protected setting {}",
                e.id
            );
            assert_ne!(
                def.class,
                Class::Informational,
                "example profile must never target Informational setting {}",
                e.id
            );
        }
    }
}

#[test]
fn profile_crud_search_compare_and_explicit_preview_never_auto_applies() {
    let cat = catalog().unwrap();
    let scan = sample_scan();
    let mut lib = ProfileLibrary::with_default_examples("2026-11-26T13:20:00Z");

    // 1. Create custom profile
    let mut sel = Selection::new();
    sel.insert("visual.animation".into(), true);
    let created = lib
        .create_custom(
            "My Competitive Test",
            "Smooth window animation preview",
            &sel,
            &cat,
            "2026-11-26T13:21:00Z",
        )
        .unwrap();
    assert_eq!(created.origin, ProfileOrigin::Custom);
    assert_eq!(created.entry_count(), 1);

    // Duplicate name rejected
    assert!(matches!(
        lib.create_custom(
            "my competitive test",
            "dup",
            &sel,
            &cat,
            "2026-11-26T13:21:01Z"
        ),
        Err(ProfileError::NameAlreadyExists(_))
    ));

    // 2. Rename & update description
    let renamed = lib
        .rename(
            &created.id,
            "My Animation Preset",
            "Updated description — Arabic search test: تحسين النوافذ",
            "2026-11-26T13:22:00Z",
        )
        .unwrap();
    assert_eq!(renamed.name, "My Animation Preset");

    // 3. Search EN & AR & tweak ID
    assert_eq!(lib.search("تحسين النوافذ").len(), 1);
    assert_eq!(lib.search("animation preset").len(), 1);
    assert!(!lib.search("visual.animation").is_empty());
    assert!(!lib.search("privacy.advertising").is_empty());

    // 4. Update individual tweak states
    let mut sel2 = Selection::new();
    sel2.insert("visual.animation".into(), true);
    sel2.insert("privacy.advertising".into(), false);
    let updated = lib
        .update_entries(&created.id, &sel2, &cat, "2026-11-26T13:23:00Z")
        .unwrap();
    assert_eq!(updated.entry_count(), 2);

    // 5. Duplicate
    let dup = lib
        .duplicate(
            &created.id,
            Some("My Animation Copy"),
            "2026-11-26T13:24:00Z",
        )
        .unwrap();
    assert_ne!(dup.id, created.id);
    assert_eq!(dup.entries, updated.entries);

    // 6. Compare two profiles
    let safe_preset = lib.get("example.safe-to-turn-off").unwrap().clone();
    let comp_a = lib
        .create_custom(
            "Compare A",
            "Comparison test A",
            &Selection::from([
                ("visual.animation".into(), false),
                ("power.balanced".into(), false),
                ("power.performance".into(), true),
            ]),
            &cat,
            "2026-11-26T13:24:10Z",
        )
        .unwrap();
    let comp_b = lib
        .create_custom(
            "Compare B",
            "Comparison test B",
            &Selection::from([
                ("visual.animation".into(), true),
                ("power.balanced".into(), true),
                ("privacy.advertising".into(), false),
            ]),
            &cat,
            "2026-11-26T13:24:20Z",
        )
        .unwrap();
    let diff = compare_profiles(&comp_a, &comp_b, &cat);
    assert!(
        diff.different_values
            .iter()
            .any(|d| d.id == "visual.animation" && !d.desired_a && d.desired_b),
        "visual.animation differs between Compare A (OFF) and Compare B (ON)"
    );
    assert!(diff
        .different_values
        .iter()
        .any(|d| d.id == "power.balanced" && !d.desired_a && d.desired_b));
    assert!(diff.only_in_a.iter().any(|x| x.id == "power.performance"));
    assert!(diff.only_in_b.iter().any(|x| x.id == "privacy.advertising"));
    let diff_safe = compare_profiles(&safe_preset, &comp_b, &cat);
    assert!(diff_safe.identical_count >= 1);

    // 7. Loading profile into selection + preview NEVER authorizes execution on its own
    let single_eligible = lib
        .create_custom(
            "Eligible Animation Only",
            "Only visual.animation ON",
            &Selection::from([("visual.animation".into(), true)]),
            &cat,
            "2026-11-26T13:25:00Z",
        )
        .unwrap();
    let loaded_sel = single_eligible.to_selection();
    let plan = preview(&cat, &scan, &loaded_sel);
    assert!(plan.dry_run);
    assert!(plan.dry_run_valid);
    assert!(!plan.recovery_checkpoint_verified);
    assert!(!plan.authorized_for_execution);
    assert_eq!(plan.readiness, ExecutionReadiness::DryRunValidOnly);

    // 8. Delete
    let removed = lib.delete(&dup.id).unwrap();
    assert_eq!(removed.id, dup.id);
    assert!(lib.get(&dup.id).is_none());
}

#[test]
fn baseline_capture_is_read_only_and_excludes_protected_and_unavailable_items() {
    let cat = catalog().unwrap();
    let scan = sample_scan();
    let mut lib = ProfileLibrary::with_default_examples("2026-11-26T13:20:00Z");

    let base = lib
        .capture_baseline_from_scan(
            Some("My Clean Baseline"),
            None,
            &cat,
            &scan,
            "2026-11-26T13:25:00Z",
        )
        .unwrap();
    assert_eq!(base.origin, ProfileOrigin::BaselineSnapshot);
    assert!(base.read_only_baseline);
    assert_eq!(base.compatibility.min_windows_build, Some(26300));

    // Must include observed known Eligible/Conditional binary settings
    assert!(base
        .entries
        .iter()
        .any(|e| e.id == "visual.animation" && !e.desired));
    assert!(base
        .entries
        .iter()
        .any(|e| e.id == "power.balanced" && e.desired));
    assert!(base
        .entries
        .iter()
        .any(|e| e.id == "svc.spooler" && e.desired));

    // Must NOT include Protected (WinDefend), PolicyControlled (reg.gamedvr-enabled), or Unavailable/AccessDenied
    assert!(!base.entries.iter().any(|e| e.id == "svc.windefend"));
    assert!(!base.entries.iter().any(|e| e.id == "reg.gamedvr-enabled"));
    assert!(!base.entries.iter().any(|e| e.id == "task.dmclient"));

    // Direct entry mutation on baseline is rejected
    assert!(matches!(
        lib.update_entries(
            &base.id,
            &Selection::from([("visual.animation".into(), true)]),
            &cat,
            "2026-11-26T13:26:00Z"
        ),
        Err(ProfileError::BaselineReadOnly(_))
    ));

    // Duplicating baseline yields an editable custom copy
    let editable_copy = lib
        .duplicate(
            &base.id,
            Some("Editable From Baseline"),
            "2026-11-26T13:27:00Z",
        )
        .unwrap();
    assert!(!editable_copy.read_only_baseline);
    assert!(lib
        .update_entries(
            &editable_copy.id,
            &Selection::from([("visual.animation".into(), true)]),
            &cat,
            "2026-11-26T13:28:00Z"
        )
        .is_ok());
}

#[test]
fn atomic_storage_persistence_upgrade_preservation_and_corruption_recovery() {
    let cat = catalog().unwrap();
    let dir = temp_dir("storage");
    let store = ProfileStore::new(&dir);

    // 1. Fresh load seeds 1 built-in preset (Safe to Turn Off — 18 settings) with zero warnings
    let (mut lib, warn) = store.load(&cat, "2026-11-26T13:20:00Z");
    assert!(warn.is_none());
    assert_eq!(lib.profiles.len(), 1);

    // Delete built-in preset + add custom profile, then save atomically
    lib.delete("example.safe-to-turn-off").unwrap();
    let custom = lib
        .create_custom(
            "User Custom Preserved",
            "Must survive reloads and upgrades",
            &Selection::from([("visual.animation".into(), true)]),
            &cat,
            "2026-11-26T13:21:00Z",
        )
        .unwrap();
    store.save(&lib).unwrap();
    assert!(store.file_path().exists());

    // 2. Reload preserves custom profile and does not forcibly re-add deleted built-in preset
    let (reloaded, warn2) = store.load(&cat, "2026-11-26T13:22:00Z");
    assert!(warn2.is_none());
    assert!(reloaded.get(&custom.id).is_some());
    assert!(reloaded.get("example.safe-to-turn-off").is_none());
    assert_eq!(reloaded.profiles.len(), 1);

    // 3. Corrupt the store file -> must preserve a .corrupt backup and return a clear bilingual warning
    std::fs::write(store.file_path(), b"{ truncated corrupt json !!!").unwrap();
    let (recovered, warn3) = store.load(&cat, "2026-11-26T13:23:00Z");
    let warn3 = warn3.expect("corrupt store must emit StoreLoadWarning");
    let backup = warn3
        .corrupt_backup_path
        .expect("corrupt store must be backed up instead of deleted");
    assert!(backup.exists());
    assert!(!warn3.message.en.is_empty());
    assert!(!warn3.message.ar.is_empty());
    assert_eq!(recovered.profiles.len(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn export_import_round_trip_zero_pii_and_collision_non_overwrite() {
    let cat = catalog().unwrap();
    let scan = sample_scan();
    let dir = temp_dir("roundtrip");
    let mut lib = ProfileLibrary::with_default_examples("2026-11-26T13:20:00Z");

    let custom = lib
        .create_custom(
            "Low Latency Review",
            "Clean review profile for export round-trip",
            &Selection::from([("visual.animation".into(), true)]),
            &cat,
            "2026-11-26T13:21:00Z",
        )
        .unwrap();

    let export_path = dir.join("low_latency_review.json");
    let json_mem = export_profile_json(&custom, &cat).unwrap();
    let json = export_profile_to_path(&custom, &cat, &export_path).unwrap();
    assert_eq!(json_mem, json);

    // Verify zero PII / zero secrets / zero recovery material
    let lower = json.to_ascii_lowercase();
    for forbidden in [
        "s-1-5-21",
        "recovery-key",
        "recovery-journal",
        "dpapi",
        "protected_blob",
        "hmac",
        "password",
        "c:\\users\\",
        "programdata",
    ] {
        assert!(
            !lower.contains(forbidden),
            "export must never contain sensitive token '{forbidden}'"
        );
    }
    if let Ok(user) = std::env::var("USERNAME") {
        if user.len() >= 4 {
            assert!(
                !lower.contains(&user.to_ascii_lowercase()),
                "export must not leak OS USERNAME"
            );
        }
    }
    if let Ok(host) = std::env::var("COMPUTERNAME") {
        if host.len() >= 4 {
            assert!(
                !lower.contains(&host.to_ascii_lowercase()),
                "export must not leak OS COMPUTERNAME"
            );
        }
    }

    // Import from file -> review detects name collision and suggests unique name
    let review = parse_and_validate_import_file(&export_path, &cat, Some(&scan), &lib).unwrap();
    assert!(review.name_collision);
    assert_eq!(review.suggested_unique_name, "Low Latency Review (2)");
    assert_eq!(review.compatibility.eligible_ready_count, 1);
    assert_eq!(
        review.compatibility.preview_readiness,
        ExecutionReadiness::DryRunValidOnly
    );

    // Committing with colliding name MUST FAIL (never silently overwrite!)
    assert!(matches!(
        lib.commit_reviewed_import(
            &review,
            Some("Low Latency Review"),
            true,
            &cat,
            "2026-11-26T13:22:00Z"
        ),
        Err(ProfileError::NameAlreadyExists(_))
    ));

    // Committing with unique name succeeds cleanly
    let imported = lib
        .commit_reviewed_import(
            &review,
            Some(&review.suggested_unique_name),
            true,
            &cat,
            "2026-11-26T13:23:00Z",
        )
        .unwrap();
    assert_eq!(imported.origin, ProfileOrigin::Imported);
    assert_eq!(imported.name, "Low Latency Review (2)");
    assert_eq!(imported.entries, custom.entries);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn import_strictly_rejects_commands_scripts_executables_registry_paths_versions_duplicates_and_oversized(
) {
    let cat = catalog().unwrap();
    let scan = sample_scan();
    let lib = ProfileLibrary::with_default_examples("2026-11-26T13:20:00Z");

    // 1. Arbitrary command field
    let cmd_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "Evil",
            "description": "test",
            "origin": "Custom",
            "command": "cmd /c calc.exe",
            "entries": [],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(cmd_json.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::ForbiddenContent(_))
    ));

    // 2. Script embedded inside description
    let script_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "ScriptTest",
            "description": "Run powershell -enc AAAA to boost FPS",
            "origin": "Custom",
            "entries": [],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(script_json.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::ForbiddenContent(_))
    ));

    // 3. Executable binary payload (MZ header)
    let mut pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00".to_vec();
    pe_bytes.extend_from_slice(b"{\"format\":\"pcdx-optimizer-profile\"}");
    assert!(matches!(
        parse_and_validate_import_json(&pe_bytes, &cat, Some(&scan), &lib),
        Err(ProfileError::ForbiddenContent(_))
    ));

    // 4. Arbitrary registry path in entry id
    let reg_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "RegPathTest",
            "description": "test",
            "origin": "Custom",
            "entries": [
                {{"id": "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "desired": false}}
            ],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(reg_json.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::ForbiddenContent(_) | ProfileError::InvalidEntryId(_))
    ));

    // 5. Unsupported schema version
    let bad_schema = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": 99,
            "catalog_version": 1,
            "profile_name": "FutureSchema",
            "description": "test",
            "origin": "Custom",
            "entries": [],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(bad_schema.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::UnsupportedSchemaVersion(_))
    ));

    // 6. Unsupported catalog version
    let bad_catalog = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 42,
            "profile_name": "FutureCatalog",
            "description": "test",
            "origin": "Custom",
            "entries": [],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(bad_catalog.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::UnsupportedCatalogVersion(_))
    ));

    // 7. Duplicate JSON object key
    let dup_key = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "First",
            "profile_name": "Second",
            "description": "test",
            "origin": "Custom",
            "entries": [],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(dup_key.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::DuplicateJsonKey(_))
    ));

    // 8. Duplicate tweak entry ID
    let dup_entry = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "DupEntry",
            "description": "test",
            "origin": "Custom",
            "entries": [
                {{"id": "visual.animation", "desired": true}},
                {{"id": "visual.animation", "desired": false}}
            ],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(dup_entry.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::DuplicateEntry(_))
    ));

    // 9. Unknown catalog ID
    let unknown_id = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "UnknownId",
            "description": "test",
            "origin": "Custom",
            "entries": [
                {{"id": "fake.tweak.nonexistent", "desired": false}}
            ],
            "disclaimer": "test"
        }}"#
    );
    assert!(matches!(
        parse_and_validate_import_json(unknown_id.as_bytes(), &cat, Some(&scan), &lib),
        Err(ProfileError::UnknownCatalogEntry(_))
    ));

    // 10. Malformed JSON
    assert!(matches!(
        parse_and_validate_import_json(b"{ not valid json", &cat, Some(&scan), &lib),
        Err(ProfileError::MalformedJson(_))
    ));

    // 11. Oversized file (> 128 KiB)
    let oversized = vec![b' '; MAX_EXPORT_BYTES + 16];
    assert!(matches!(
        parse_and_validate_import_json(&oversized, &cat, Some(&scan), &lib),
        Err(ProfileError::OversizedInput(_))
    ));
}

#[test]
fn compatibility_checker_flags_protected_policy_unavailable_build_mismatch_and_conflicts() {
    let cat = catalog().unwrap();
    let scan = sample_scan();
    let mut lib = ProfileLibrary::with_default_examples("2026-11-26T13:20:00Z");

    // Profile JSON containing Protected (WinDefend), PolicyControlled (reg.gamedvr-enabled),
    // Unavailable (svc.bluetoothuserservice), conflicting power plans, and future build requirement
    let tricky_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "Mixed Protected & Conflicts",
            "description": "Tests compatibility detection",
            "origin": "Custom",
            "compatibility": {{
                "min_windows_build": 29000,
                "note": "Requires newer build"
            }},
            "entries": [
                {{"id": "visual.animation", "desired": true}},
                {{"id": "svc.windefend", "desired": false}},
                {{"id": "reg.gamedvr-enabled", "desired": false}},
                {{"id": "svc.bluetoothuserservice", "desired": false}},
                {{"id": "power.balanced", "desired": true}},
                {{"id": "power.performance", "desired": true}}
            ],
            "disclaimer": "review only"
        }}"#
    );

    let review =
        parse_and_validate_import_json(tricky_json.as_bytes(), &cat, Some(&scan), &lib).unwrap();
    let rep = &review.compatibility;
    assert!(rep.has_protected_entries());
    assert_eq!(rep.protected_count, 1);
    assert_eq!(rep.policy_or_access_count, 1);
    assert_eq!(rep.unavailable_or_unsupported_count, 1);
    assert_eq!(rep.eligible_ready_count, 1);
    assert!(rep.build_mismatch_warning.is_some());
    assert_eq!(rep.preview_readiness, ExecutionReadiness::Blocked);
    assert!(rep.preview_issue_count >= 3);

    // Verify exact per-entry classifications
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == "svc.windefend"
                && f.status == EntryCompatibilityStatus::ProtectedBlocked)
    );
    assert!(rep
        .findings
        .iter()
        .any(|f| f.id == "reg.gamedvr-enabled"
            && f.status == EntryCompatibilityStatus::PolicyControlled));
    assert!(rep
        .findings
        .iter()
        .any(|f| f.id == "svc.bluetoothuserservice"
            && f.status == EntryCompatibilityStatus::UnavailableOnDevice));

    // When importing with strip_protected_and_informational = true, svc.windefend is excluded cleanly
    let imported = lib
        .commit_reviewed_import(&review, None, true, &cat, "2026-11-26T13:25:00Z")
        .unwrap();
    assert!(!imported.entries.iter().any(|e| e.id == "svc.windefend"));
    assert!(imported.entries.iter().any(|e| e.id == "visual.animation"));

    // Standalone analyze_compatibility on a raw Protected entry always reports Blocked
    let raw_rep = analyze_compatibility(
        &[ProfileTweakEntry {
            id: "svc.windefend".into(),
            desired: false,
        }],
        &ProfileCompatibilityMeta::default(),
        &cat,
        Some(&scan),
    );
    assert!(raw_rep.has_protected_entries());
    assert_eq!(raw_rep.preview_readiness, ExecutionReadiness::Blocked);
}
