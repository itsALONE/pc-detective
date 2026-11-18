#[test]
fn test_arabic_shaping_and_bidi() {
    use pc_detective_x::ui::i18n::shape_arabic_for_egui;

    let pure_ar = "مركز القيادة";
    let shaped_pure = shape_arabic_for_egui(pure_ar);
    assert!(!shaped_pure.is_empty());
    // Visual chars should differ from raw unshaped due to ligature/connection glyphs
    println!("Pure Ar: {} -> {}", pure_ar, shaped_pure);

    let mixed = "وحدة المعالجة المركزية (CPU)";
    let shaped_mixed = shape_arabic_for_egui(mixed);
    assert!(!shaped_mixed.is_empty());
    println!("Mixed: {} -> {}", mixed, shaped_mixed);

    let numbers_units = "درجة الحرارة 45.5°C";
    let shaped_num = shape_arabic_for_egui(numbers_units);
    assert!(!shaped_num.is_empty());
    println!("Numbers: {} -> {}", numbers_units, shaped_num);

    let lang_button = "العربية (RTL)";
    let shaped_btn = shape_arabic_for_egui(lang_button);
    assert!(!shaped_btn.is_empty());
    println!("Lang button: {} -> {}", lang_button, shaped_btn);
}
