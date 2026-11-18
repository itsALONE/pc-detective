#[test]
fn test_all_tab_titles_shape_properly() {
    use pc_detective_x::settings::Language;
    use pc_detective_x::ui::ScreenTab;

    for tab in ScreenTab::all() {
        let en_title = tab.title(Language::English);
        let ar_title = tab.title(Language::Arabic);
        assert!(!en_title.is_empty());
        assert!(!ar_title.is_empty());
        println!("Tab {:?}: EN='{}' | AR='{}'", tab, en_title, ar_title);
    }
}
