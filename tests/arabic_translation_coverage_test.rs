use pc_detective_x::{
    diagnostics::EvidenceStatus,
    settings::Language,
    ui::{
        i18n::{shape_arabic_for_egui, tr},
        ScreenTab,
    },
};

fn is_arabic_or_presentation_char(c: char) -> bool {
    ('\u{0600}'..='\u{06FF}').contains(&c)
        || ('\u{0750}'..='\u{077F}').contains(&c)
        || ('\u{FB50}'..='\u{FDFF}').contains(&c)
        || ('\u{FE70}'..='\u{FEFF}').contains(&c)
}

#[test]
fn test_all_fifteen_screen_tabs_have_arabic_titles() {
    let tabs = ScreenTab::all();
    assert_eq!(
        tabs.len(),
        15,
        "There must be exactly 15 workstation screens"
    );

    for tab in tabs {
        let en_title = tab.title(Language::English);
        let ar_title = tab.title(Language::Arabic);

        assert!(!en_title.is_empty(), "English title must not be empty");
        assert!(!ar_title.is_empty(), "Arabic title must not be empty");
        // Ensure Arabic title contains reshaped Arabic characters
        assert!(
            ar_title.chars().any(is_arabic_or_presentation_char),
            "Tab {:?} Arabic title '{}' must contain Arabic unicode glyphs",
            tab,
            ar_title
        );
    }
}

#[test]
fn test_evidence_status_arabic_labels() {
    let statuses = [
        EvidenceStatus::VerifiedObservation,
        EvidenceStatus::SupportedHypothesis,
        EvidenceStatus::InsufficientEvidence,
    ];

    for status in statuses {
        let en = status.label(Language::English);
        let ar = status.label(Language::Arabic);
        assert!(!en.is_empty());
        assert!(!ar.is_empty());
        assert!(
            ar.chars().any(is_arabic_or_presentation_char),
            "EvidenceStatus {:?} must have Arabic glyphs",
            status
        );
    }
}

#[test]
fn test_bidi_shaping_mixed_arabic_and_latin_identifiers() {
    let sample_texts = [
        "خطأ غير متوقع في تعريف Kernel-Power Event ID 41 بمعدل 12.5%",
        "سجل BlackBox يحتوي على 1,500 عينة مع ذاكرة 32 GB",
        "المعالج يعمل بتردد 4.8 GHz مع حرارة 68 °C",
        "سجل WHEA-Logger أظهر 0 أخطاء مصححة",
    ];

    for text in sample_texts {
        let shaped = shape_arabic_for_egui(text);
        assert!(!shaped.is_empty());
        // Must preserve non-zero length and not crash or produce malformed UTF-8
        assert!(shaped.chars().count() > 0);
        assert!(shaped.chars().any(is_arabic_or_presentation_char));
    }
}

#[test]
fn test_tr_helper_switching() {
    let en_phrase = "System Health Investigation";
    let ar_phrase = "فحص سلامة النظام المتقدم";

    let en_out = tr(Language::English, en_phrase, ar_phrase);
    assert_eq!(en_out, en_phrase);

    let ar_out = tr(Language::Arabic, en_phrase, ar_phrase);
    assert_ne!(ar_out, en_phrase);
    assert!(ar_out.chars().any(is_arabic_or_presentation_char));
}

#[test]
fn test_v6_locale_catalog_completeness_and_tokens() {
    use pc_detective_x::ui::locale_catalog::TextKey;

    assert!(
        TextKey::ALL.len() >= 150,
        "expected full V6 TextKey catalog"
    );
    for key in TextKey::ALL {
        let en = key.en();
        let ar = key.ar();
        assert!(!en.trim().is_empty(), "English text empty for {:?}", key);
        assert!(!ar.trim().is_empty(), "Arabic text empty for {:?}", key);
        // Brand / language toggle tokens can remain pure Latin, everything else needs Arabic glyphs.
        let allowed_latin_only = matches!(key, TextKey::AppTitle | TextKey::SwitchToEnglish);
        if !allowed_latin_only {
            assert!(
                ar.chars().any(is_arabic_or_presentation_char),
                "TextKey::{:?} Arabic translation '{}' must contain Arabic script",
                key,
                ar
            );
        }
    }

    assert!(pc_detective_x::ui::ScreenTab::all()
        .contains(&pc_detective_x::ui::ScreenTab::GamePerformanceDetective));
}

#[test]
fn test_deep_scan_stages_and_v61_keys_have_arabic_localization() {
    use pc_detective_x::diagnostics::deep_scan::DeepScanStage;
    use pc_detective_x::ui::locale_catalog::TextKey;

    for key in [
        TextKey::GameMetricCurrentFps,
        TextKey::GameMetricP99Ms,
        TextKey::GameMetricDuration,
        TextKey::GameMetricState,
        TextKey::GameSpikeThresholdsHeading,
        TextKey::GameSpikeThresholdMinMs,
        TextKey::GameSpikeThresholdMult,
        TextKey::GameSpikeThresholdDeltaMs,
        TextKey::GameSpikeResetBtn,
        TextKey::GameSpikesCorrelationTitle,
        TextKey::GameChronTimelineTitle,
        TextKey::GameNoValidCandidateNote,
        TextKey::GpuTempVramHistoryTitle,
        TextKey::GameSessionSummaryTitle,
        TextKey::GameManualSnapshotTitle,
        TextKey::GameConfirmedIncidentTitle,
        TextKey::GameNoIncidentDetected,
        TextKey::GameNoSamplesYet,
        TextKey::GameRecordingGap,
        TextKey::GameUnavailableSensor,
        TextKey::GameEventSearchScope,
    ] {
        assert!(!key.en().trim().is_empty());
        assert!(key.ar().chars().any(is_arabic_or_presentation_char));
    }

    for cat in [
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::GameApplicationCrash,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::GameApplicationHang,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::GpuDriverResetTdr,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::FullOsFreezeOrUnexpectedReboot,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::ProcessExitedNoFaultLogged,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::StoppedByUserNoIncident,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::LiveMonitoringNoIncident,
        pc_detective_x::diagnostics::game_perf::GameCrashCategory::InsufficientEvidence,
    ] {
        assert!(!cat.label(Language::English).trim().is_empty());
        assert!(cat
            .label(Language::Arabic)
            .chars()
            .any(is_arabic_or_presentation_char));
    }

    let sample_stage = DeepScanStage {
        name: "Event Log Deep Correlation".into(),
        name_ar: "الارتباط العميق بسجل الأحداث".into(),
        observations: vec!["Checked 120 events".into()],
        observations_ar: vec!["تم فحص 120 حدثاً".into()],
        limitations: vec!["Read-only event query".into()],
        limitations_ar: vec!["استعلام للقراءة فقط".into()],
    };
    assert_eq!(
        sample_stage.localized_name(Language::English),
        "Event Log Deep Correlation"
    );
    assert!(sample_stage
        .localized_name(Language::Arabic)
        .chars()
        .any(is_arabic_or_presentation_char));
    assert!(sample_stage.localized_observations(Language::Arabic)[0]
        .chars()
        .any(is_arabic_or_presentation_char));
    assert!(sample_stage.localized_limitations(Language::Arabic)[0]
        .chars()
        .any(is_arabic_or_presentation_char));
}
