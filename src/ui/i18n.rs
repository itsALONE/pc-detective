use crate::settings::Language;
use arabic_reshaper::reshape_line;
use unicode_bidi::{BidiInfo, Level};

const LRI: char = '\u{2066}';
const PDI: char = '\u{2069}';

/// Wraps a technical identifier, path, number, or code in Unicode LRI/PDI isolates
/// so embedded LTR tokens preserve natural reading order inside Arabic RTL sentences.
pub fn isolate_ltr(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    if token.starts_with(LRI) && token.ends_with(PDI) {
        return token.to_owned();
    }
    let mut out = String::with_capacity(token.len() + 6);
    out.push(LRI);
    out.push_str(token);
    out.push(PDI);
    out
}

pub fn contains_arabic(s: &str) -> bool {
    s.chars().any(is_arabic_char)
}

pub fn is_arabic_char(c: char) -> bool {
    ('\u{0600}'..='\u{06FF}').contains(&c)
        || ('\u{0750}'..='\u{077F}').contains(&c)
        || ('\u{08A0}'..='\u{08FF}').contains(&c)
        || is_presentation_form(c)
}

fn is_unshaped_arabic_letter(c: char) -> bool {
    // Exclude Tatweel (`U+0640`) because `ar-reshaper` emits it unchanged; treating it as
    // unshaped breaks `is_already_visually_shaped()` idempotence on tatweel-containing strings.
    (('\u{0621}'..='\u{064A}').contains(&c) && c != '\u{0640}')
        || ('\u{0671}'..='\u{06D3}').contains(&c)
}

fn is_presentation_form(c: char) -> bool {
    ('\u{FB50}'..='\u{FDFF}').contains(&c) || ('\u{FE70}'..='\u{FEFF}').contains(&c)
}

fn is_combining_mark(c: char) -> bool {
    ('\u{0610}'..='\u{061A}').contains(&c)
        || ('\u{064B}'..='\u{065F}').contains(&c)
        || c == '\u{0670}'
        || ('\u{06D6}'..='\u{06ED}').contains(&c)
        || ('\u{0300}'..='\u{036F}').contains(&c)
}

fn is_bidi_format_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Applies Unicode BiDi Rule L4 glyph mirroring inside RTL visual runs.
pub fn mirror_bidi_char(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        '«' => '»',
        '»' => '«',
        '‹' => '›',
        '›' => '‹',
        _ => c,
    }
}

/// Returns original logical UTF-8 string without BiDi visual reversal.
/// Always use logical strings for search, exports, clipboard copy, logs, and TextEdit buffers.
pub fn tr_logical<'a>(lang: Language, en: &'a str, ar: &'a str) -> &'a str {
    match lang {
        Language::English => en,
        Language::Arabic => ar,
    }
}

/// Shapes Arabic text and reorders visual runs once for immediate-mode `egui` rendering.
/// Kept compatible with existing tests; multi-line wrapped paragraphs in UI should prefer
/// `wrap_and_shape_arabic_with_measurer` / `ui::rtl` helpers so line breaks follow reading order.
pub fn tr<'a>(lang: Language, en: &'a str, ar: &'a str) -> String {
    match lang {
        Language::English => en.to_string(),
        Language::Arabic => shape_arabic_for_egui(ar),
    }
}

/// Reshapes Arabic base letters into connected Presentation Forms while preserving logical order.
pub fn shape_arabic_logical(input: &str) -> String {
    if !input.chars().any(is_unshaped_arabic_letter) {
        return input.to_string();
    }
    let mut shaped = String::with_capacity(input.len() * 2);
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            shaped.push('\n');
        }
        if !line.chars().any(is_unshaped_arabic_letter) {
            shaped.push_str(line);
            continue;
        }
        // Guard against `ar_reshaper` 1.5 panic when a ZWJ (`\u{200D}`, common in Arabic typography
        // and ZWJ emojis like `👨‍💻`) precedes an Arabic ligature (`لا`, `لأ`, `لإ`, `لآ`, `الله`),
        // or when a segment starts with a combining mark. Splitting on `\u{200D}` ensures
        // `reshape_line` never sees a ZWJ while preserving emoji ZWJ sequences cleanly.
        let mut first_seg = true;
        let mut prev_ended_arabic = false;
        for raw_seg in line.split('\u{200D}') {
            let safe_seg = raw_seg.trim_start_matches(is_combining_mark);
            let starts_arabic = safe_seg.chars().next().is_some_and(is_arabic_char);
            if !first_seg && !prev_ended_arabic && !starts_arabic {
                shaped.push('\u{200D}');
            }
            first_seg = false;
            if safe_seg.chars().any(is_unshaped_arabic_letter) {
                shaped.push_str(&reshape_line(safe_seg));
            } else {
                shaped.push_str(safe_seg);
            }
            prev_ended_arabic = safe_seg.chars().last().is_some_and(is_arabic_char);
        }
    }
    shaped
}

fn is_inline_space(c: char) -> bool {
    c == ' ' || c == '\u{00A0}'
}

fn is_signed_digit_start(chars: &[char], idx: usize) -> bool {
    match chars.get(idx) {
        Some(ch) if ch.is_ascii_digit() => true,
        Some('+' | '-') => chars.get(idx + 1).is_some_and(|ch| ch.is_ascii_digit()),
        _ => false,
    }
}

fn is_tech_start(chars: &[char], idx: usize) -> bool {
    let c = chars[idx];
    if c.is_ascii_alphanumeric() {
        return true;
    }
    // Scientific/measurement unit prefixes (`μs`, `µs`, `°C`, `°F`) must stay attached to their
    // numeric value inside the LTR isolate so `4419 μs` never splits and reverses to `4419 sμ`.
    if matches!(c, 'μ' | 'µ' | '°') {
        if let Some(&next) = chars.get(idx + 1) {
            return next.is_ascii_alphabetic();
        }
    }
    if matches!(c, '+' | '-' | '~' | '±' | '\\' | '%') {
        if let Some(&next) = chars.get(idx + 1) {
            return next.is_ascii_alphanumeric() || matches!(next, '.' | '\\' | '/');
        }
    }
    // Keep numeric comparison operators (`<10%`, `< 10%`, `< -5%`, `<=5ms`, `>= 0.85`, `>60`)
    // inside the LTR isolate so Unicode BiDi mirroring never flips `<10%` into `>10%` in Arabic
    // RTL prose. Never treat the `>` of an ASCII arrow (`->`) as a greater-than operator.
    if matches!(c, '<' | '>' | '≤' | '≥') {
        if c == '>' && idx > 0 && chars[idx - 1] == '-' {
            return false;
        }
        if let Some(&next) = chars.get(idx + 1) {
            if is_signed_digit_start(chars, idx + 1) {
                return true;
            }
            if next == '='
                && (is_signed_digit_start(chars, idx + 2)
                    || (chars.get(idx + 2).is_some_and(|&ch| is_inline_space(ch))
                        && is_signed_digit_start(chars, idx + 3)))
            {
                return true;
            }
            if is_inline_space(next) && is_signed_digit_start(chars, idx + 2) {
                return true;
            }
        }
    }
    false
}

fn is_tech_body_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '-' | '_'
                | '.'
                | '/'
                | '\\'
                | ':'
                | ','
                | '%'
                | '+'
                | '='
                | '@'
                | '#'
                | '~'
                | '°'
                | '²'
                | '³'
                | '±'
                | 'μ'
                | 'µ'
        )
}

fn is_trailing_sentence_punct(c: char, next_after_token: Option<char>, is_list_num: bool) -> bool {
    if is_list_num && c == '.' {
        return false;
    }
    matches!(c, ',' | ';' | ':' | '!' | '?')
        || (c == '.' && next_after_token.is_none_or(|n| n.is_whitespace()))
}

/// Automatically wraps embedded ASCII technical tokens, metrics, filenames, paths, and numbers
/// in LRI..PDI isolates so they keep their LTR internal structure inside Arabic RTL text.
pub fn auto_isolate_technical_tokens(input: &str) -> String {
    if !contains_arabic(input) {
        return input.to_string();
    }

    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len() + 16);
    let mut i = 0usize;
    let mut inside_user_isolate = false;

    while i < chars.len() {
        let c = chars[i];
        if c == LRI {
            inside_user_isolate = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == PDI {
            inside_user_isolate = false;
            out.push(c);
            i += 1;
            continue;
        }
        if inside_user_isolate {
            out.push(c);
            i += 1;
            continue;
        }

        if is_tech_start(&chars, i) {
            let start = i;
            let mut end = i + 1;

            while end < chars.len() {
                let cur = chars[end];
                if cur == LRI || cur == PDI {
                    break;
                }
                if is_tech_body_char(cur) {
                    end += 1;
                    continue;
                }
                // Bridge single space/NBSP directly after a comparison operator (`< 10%`, `<= -5%`, `>= 0.85`).
                if is_inline_space(cur)
                    && end > start
                    && matches!(chars[end - 1], '<' | '>' | '=' | '≤' | '≥')
                    && is_signed_digit_start(&chars, end + 1)
                {
                    end += 1;
                    continue;
                }
                // Bridge compact ASCII transition arrows (`3.0s->26.0s`) inside one LTR isolate.
                if cur == '>'
                    && end > start
                    && chars[end - 1] == '-'
                    && end + 1 < chars.len()
                    && is_tech_start(&chars, end + 1)
                {
                    end += 1;
                    continue;
                }
                // Bridge spaced ASCII transition arrows (`120 -> 45 FPS`, `3.0s -> 26.0s`)
                // between two technical tokens so they never split or flip `->` into `<-`.
                if is_inline_space(cur)
                    && chars.get(end + 1) == Some(&'-')
                    && chars.get(end + 2) == Some(&'>')
                    && chars.get(end + 3).is_some_and(|&ch| is_inline_space(ch))
                    && end + 4 < chars.len()
                    && is_tech_start(&chars, end + 4)
                {
                    end += 4;
                    continue;
                }
                // Bridge en-dash numeric ranges (e.g., "2–5s", "10–20%", "60–120 FPS")
                // so ranges never reverse to "5–2" inside Arabic RTL text.
                if cur == '–'
                    && end > start
                    && chars[end - 1].is_ascii_digit()
                    && end + 1 < chars.len()
                    && chars[end + 1].is_ascii_digit()
                {
                    end += 1;
                    continue;
                }
                // Bridge apostrophe inside English possessives/names (e.g. "Khorvie's PowerPlan")
                if cur == '\''
                    && end > start
                    && chars[end - 1].is_ascii_alphanumeric()
                    && end + 1 < chars.len()
                    && chars[end + 1].is_ascii_alphanumeric()
                {
                    end += 1;
                    continue;
                }
                // Bridge " / " between two technical tokens (e.g. "327 / 1861 GB",
                // "7.0.0-rc1 / R6.5.3", "10.4 / 31.8 GB") while leaving Arabic slash phrases
                // like "الأدنى 18 / الأعلى 155" untouched so Arabic words flow naturally RTL.
                if is_inline_space(cur)
                    && chars.get(end + 1) == Some(&'/')
                    && chars.get(end + 2).is_some_and(|&ch| is_inline_space(ch))
                    && end + 3 < chars.len()
                    && is_tech_start(&chars, end + 3)
                {
                    end += 3;
                    continue;
                }
                // Bridge single space or NBSP across multi-word technical expressions like
                // "Kernel-Power Event ID 41", "45.5 °C", "1,500 MB", "RTX 4070 Ti".
                if is_inline_space(cur) && end + 1 < chars.len() && is_tech_start(&chars, end + 1) {
                    // Never bridge across trailing period of an ordinal prefix like "1. "
                    let prev_char = chars[end - 1];
                    if prev_char == '.'
                        && chars[start..end - 1].iter().all(|ch| ch.is_ascii_digit())
                    {
                        break;
                    }
                    end += 1;
                    continue;
                }
                break;
            }

            let is_list_num = (start == 0 || chars[start - 1] == '\n')
                && end - start >= 2
                && chars[end - 1] == '.'
                && chars[start..end - 1].iter().all(|ch| ch.is_ascii_digit());

            while end > start + 1
                && is_trailing_sentence_punct(chars[end - 1], chars.get(end).copied(), is_list_num)
            {
                // Preserve Windows drive letters like `C:` or `D:` instead of stripping `:`.
                if chars[end - 1] == ':' && end - start == 2 && chars[start].is_ascii_alphabetic() {
                    break;
                }
                end -= 1;
            }

            // Trim trailing inline spaces/NBSP if any
            while end > start && is_inline_space(chars[end - 1]) {
                end -= 1;
            }

            out.push(LRI);
            for &ch in &chars[start..end] {
                out.push(ch);
            }
            out.push(PDI);
            i = end;
        } else {
            out.push(c);
            i += 1;
        }
    }

    out
}

fn reorder_ltr_isolate_for_egui(inner: &str) -> String {
    if inner.is_empty() {
        return String::new();
    }
    if !contains_arabic(inner) {
        return strip_bidi_controls(inner);
    }
    let bidi = BidiInfo::new(inner, Some(Level::ltr()));
    let Some(para) = bidi.paragraphs.first() else {
        return strip_bidi_controls(inner);
    };
    let range = para.range.clone();
    if range.is_empty() {
        return String::new();
    }
    let (levels, runs) = bidi.visual_runs(para, range);
    let mut out = String::with_capacity(inner.len());
    for run in runs {
        let slice = &inner[run.clone()];
        if levels[run.start].is_rtl() {
            let mut clusters: Vec<(char, Vec<char>)> = Vec::new();
            for ch in slice.chars() {
                if is_bidi_format_control(ch) {
                    continue;
                }
                if is_combining_mark(ch) {
                    if let Some((_, marks)) = clusters.last_mut() {
                        marks.push(ch);
                        continue;
                    }
                }
                clusters.push((mirror_bidi_char(ch), Vec::new()));
            }
            for (base, marks) in clusters.into_iter().rev() {
                out.push(base);
                for m in marks {
                    out.push(m);
                }
            }
        } else {
            for ch in slice.chars() {
                if !is_bidi_format_control(ch) {
                    out.push(ch);
                }
            }
        }
    }
    out
}

/// Reorders a single logical line (already shaped) into visual LTR-layout order for `egui`,
/// preserving combining marks attached to their base glyph, honoring explicit `LRI..PDI` isolates,
/// mirroring RTL delimiters (Rule L4), and stripping BiDi format controls.
pub fn reorder_logical_line_for_egui(shaped_logical_line: &str) -> String {
    if shaped_logical_line.is_empty() {
        return String::new();
    }

    // `unicode-bidi 0.3` treats U+2066..U+2069 (LRI/PDI) as ignored neutrals. Extracting balanced
    // LRI..PDI spans into neutral U+FFFC placeholders preserves strict internal LTR order
    // (such as "+13.1 FPS" and "7 -> 18") while letting the outer sentence flow RTL.
    let mut outer_line = String::with_capacity(shaped_logical_line.len());
    let mut placeholder_spans: std::collections::HashMap<usize, String> =
        std::collections::HashMap::new();
    if shaped_logical_line.contains(LRI) {
        let mut chars = shaped_logical_line.char_indices();
        while let Some((idx, ch)) = chars.next() {
            if ch == LRI {
                let inner_start = idx + LRI.len_utf8();
                let mut depth = 1usize;
                let mut inner_end = shaped_logical_line.len();
                let mut found_pdi = false;
                for (j, cj) in chars.by_ref() {
                    if cj == LRI {
                        depth += 1;
                    } else if cj == PDI {
                        depth -= 1;
                        if depth == 0 {
                            inner_end = j;
                            found_pdi = true;
                            break;
                        }
                    }
                }
                let inner_slice = if found_pdi {
                    &shaped_logical_line[inner_start..inner_end]
                } else {
                    &shaped_logical_line[inner_start..]
                };
                let byte_pos = outer_line.len();
                outer_line.push('\u{FFFC}');
                placeholder_spans.insert(byte_pos, reorder_ltr_isolate_for_egui(inner_slice));
            } else if ch != '\u{FFFC}' {
                outer_line.push(ch);
            }
        }
    } else {
        outer_line.push_str(shaped_logical_line);
    }

    let bidi = BidiInfo::new(&outer_line, Some(Level::rtl()));
    let Some(para) = bidi.paragraphs.first() else {
        return strip_bidi_controls(shaped_logical_line);
    };
    let line_range = para.range.clone();
    if !line_range.is_empty() {
        let (levels, runs) = bidi.visual_runs(para, line_range);
        let mut out = String::with_capacity(shaped_logical_line.len());
        for run in runs {
            let slice = &outer_line[run.clone()];
            if levels[run.start].is_rtl() {
                enum RtlAtom {
                    Placeholder(String),
                    Cluster(char, Vec<char>),
                }
                let mut clusters: Vec<RtlAtom> = Vec::new();
                for (rel_idx, ch) in slice.char_indices() {
                    let abs_idx = run.start + rel_idx;
                    if let Some(span) = placeholder_spans.get(&abs_idx) {
                        clusters.push(RtlAtom::Placeholder(span.clone()));
                        continue;
                    }
                    if is_bidi_format_control(ch) {
                        continue;
                    }
                    if is_combining_mark(ch) {
                        if let Some(RtlAtom::Cluster(_, marks)) = clusters.last_mut() {
                            marks.push(ch);
                            continue;
                        }
                    }
                    clusters.push(RtlAtom::Cluster(mirror_bidi_char(ch), Vec::new()));
                }
                for atom in clusters.into_iter().rev() {
                    match atom {
                        RtlAtom::Placeholder(s) => out.push_str(&s),
                        RtlAtom::Cluster(base, marks) => {
                            out.push(base);
                            for m in marks {
                                out.push(m);
                            }
                        }
                    }
                }
            } else {
                for (rel_idx, ch) in slice.char_indices() {
                    let abs_idx = run.start + rel_idx;
                    if let Some(span) = placeholder_spans.get(&abs_idx) {
                        out.push_str(span);
                        continue;
                    }
                    if !is_bidi_format_control(ch) {
                        out.push(ch);
                    }
                }
            }
        }
        out
    } else {
        String::new()
    }
}

fn strip_bidi_controls(s: &str) -> String {
    s.chars().filter(|&c| !is_bidi_format_control(c)).collect()
}

/// Detects strings that have already passed through Arabic presentation shaping (no unshaped
/// base letters remain while shaped presentation forms exist), preventing double reversal.
pub fn is_already_visually_shaped(input: &str) -> bool {
    let mut has_presentation = false;
    for c in input.chars() {
        if is_unshaped_arabic_letter(c) {
            return false;
        }
        if is_presentation_form(c) {
            has_presentation = true;
        }
    }
    has_presentation
}

/// Shapes and reorders embedded Arabic runs inside an LTR-base string (such as diagnostic JSON
/// containing `"message_ar"` rendered in English mode) while keeping surrounding LTR syntax intact.
/// Idempotent and zero-overhead for pure ASCII/English strings.
pub fn shape_embedded_arabic_in_ltr(input: &str) -> String {
    if input.is_empty() || !contains_arabic(input) {
        return input.to_string();
    }
    if is_already_visually_shaped(input) {
        return strip_bidi_controls(input);
    }
    let shaped = shape_arabic_logical(input);
    let mut out = String::with_capacity(shaped.len());
    for (idx, line) in shaped.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if contains_arabic(line) {
            out.push_str(&reorder_ltr_isolate_for_egui(line));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Converts logical Arabic / mixed text into single-pass visual-order shaped text for `egui`.
/// Idempotent: calling this function twice on an already-shaped string will NOT reverse it again.
pub fn shape_arabic_for_egui(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    if is_already_visually_shaped(input) {
        return strip_bidi_controls(input);
    }
    if !contains_arabic(input) && !input.chars().any(is_bidi_format_control) {
        return input.to_string();
    }

    let isolated = auto_isolate_technical_tokens(input);
    let shaped = shape_arabic_logical(&isolated);
    let mut out = String::with_capacity(shaped.len());
    for (idx, line) in shaped.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&reorder_logical_line_for_egui(line));
    }
    out
}

/// Wraps a logical Arabic/mixed paragraph to `max_width` using `char_width` metrics BEFORE
/// applying per-line BiDi reordering, so Line 1 always starts at the logical beginning of the
/// sentence and every wrapped line flows cleanly RTL top-to-bottom.
pub fn wrap_and_shape_arabic_with_measurer<F>(
    input: &str,
    max_width: f32,
    mut char_width: F,
) -> Vec<String>
where
    F: FnMut(char) -> f32,
{
    if input.is_empty() {
        return vec![String::new()];
    }
    if is_already_visually_shaped(input) {
        return input.split('\n').map(strip_bidi_controls).collect();
    }

    // Pure non-Arabic / ASCII strings (e.g. "155.0 FPS", "-32 (-16.5%)", "327 / 1861 GB",
    // "795 MB", or English GitHub release notes) must NEVER be forced through Level::rtl()
    // BiDi reordering, which would reverse units ("FPS 155.0"), signs ("32-"), or trailing periods.
    if !contains_arabic(input) && !input.chars().any(is_bidi_format_control) {
        let effective_width = max_width.max(40.0);
        let space_w = char_width(' ').max(2.0);
        let mut out_lines = Vec::new();
        for raw_para in input.split('\n') {
            if raw_para.is_empty() {
                out_lines.push(String::new());
                continue;
            }
            let mut cur_line = String::new();
            let mut cur_w = 0.0f32;
            for word in raw_para.split_whitespace() {
                let word_w: f32 = word.chars().map(&mut char_width).sum();
                let needed = if cur_line.is_empty() {
                    word_w
                } else {
                    space_w + word_w
                };
                if !cur_line.is_empty() && cur_w + needed > effective_width {
                    out_lines.push(std::mem::take(&mut cur_line));
                    cur_w = 0.0;
                }
                if !cur_line.is_empty() {
                    cur_line.push(' ');
                    cur_w += space_w;
                }
                cur_line.push_str(word);
                cur_w += word_w;
            }
            if !cur_line.is_empty() {
                out_lines.push(cur_line);
            }
        }
        if out_lines.is_empty() {
            out_lines.push(String::new());
        }
        return out_lines;
    }

    let isolated = auto_isolate_technical_tokens(input);
    let shaped = shape_arabic_logical(&isolated);
    let effective_width = max_width.max(40.0);

    let mut visual_lines = Vec::new();
    for raw_para in shaped.split('\n') {
        if raw_para.is_empty() {
            visual_lines.push(String::new());
            continue;
        }

        // Tokenize logical paragraph into whitespace-separated words while tracking open LRI state.
        let tokens = split_logical_tokens(raw_para);
        let mut current_line = String::new();
        let mut current_width = 0.0f32;
        let space_w = char_width(' ').max(2.0);
        let mut active_isolate = false;

        for token in tokens {
            if token.chars().all(|c| c == ' ') {
                continue;
            }
            let token_w: f32 = token
                .chars()
                .filter(|&c| !is_bidi_format_control(c))
                .map(&mut char_width)
                .sum();

            let needed = if current_line.is_empty() {
                token_w
            } else {
                space_w + token_w
            };

            if !current_line.is_empty() && current_width + needed > effective_width {
                if active_isolate {
                    current_line.push(PDI);
                }
                visual_lines.push(reorder_logical_line_for_egui(&current_line));
                current_line.clear();
                current_width = 0.0;
                if active_isolate {
                    current_line.push(LRI);
                }
            }

            if !current_line.is_empty() && !current_line.ends_with(LRI) {
                current_line.push(' ');
                current_width += space_w;
            }
            for ch in token.chars() {
                match ch {
                    LRI => active_isolate = true,
                    PDI => active_isolate = false,
                    _ => {}
                }
                current_line.push(ch);
            }
            current_width += token_w;
        }

        if !current_line.is_empty() {
            if active_isolate {
                current_line.push(PDI);
            }
            visual_lines.push(reorder_logical_line_for_egui(&current_line));
        }
    }

    if visual_lines.is_empty() {
        visual_lines.push(String::new());
    }
    visual_lines
}

fn split_logical_tokens(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_space = false;
    let mut iso_depth = 0usize;
    let mut iso_start_char = 0usize;
    for (char_pos, (idx, ch)) in s.char_indices().enumerate() {
        let keep_short_isolate_together = iso_depth > 0 && (char_pos - iso_start_char) <= 32;
        let is_sp = ch == ' ' && !keep_short_isolate_together;
        if idx == 0 {
            in_space = is_sp;
        } else if is_sp != in_space {
            out.push(&s[start..idx]);
            start = idx;
            in_space = is_sp;
        }
        if ch == LRI {
            if iso_depth == 0 {
                iso_start_char = char_pos;
            }
            iso_depth += 1;
        } else if ch == PDI {
            iso_depth = iso_depth.saturating_sub(1);
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}
