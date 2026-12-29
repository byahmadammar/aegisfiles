use std::ops::Range;

use gpui_kit::{
    AbsoluteLength, AnyElement, App, Bounds, ContentMask, Context, Element, ElementId, Entity,
    GlobalElementId, Hsla, InspectorElementId, IntoElement, KeyDownEvent, LayoutId, Pixels,
    TextRun, Window,
    base::input::{InputBaseState, InputModeKind},
    fill, point, size,
};
use unicode_bidi::{BidiClass, BidiInfo, Level, bidi_class};
use unicode_segmentation::UnicodeSegmentation;

pub fn is_bidi_format_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Deprecated Unicode BiDi swapping/shaping controls (`U+206A..=U+206F`), interlinear annotation
/// controls (`U+FFF9..=U+FFFB`), and embedded BOM (`U+FEFF`). Note: `U+200C` (ZWNJ) and `U+200D`
/// (ZWJ) are deliberately preserved for Persian/Kurdish words and emoji ZWJ sequences.
pub fn is_hidden_spoof_format_control(c: char) -> bool {
    matches!(c, '\u{206A}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

/// Single-line dangerous control and line-breaking characters: C0/DEL/C1 (`c.is_control()`,
/// including `\0`, `\r`, `\n`, `\t`, ESC `\x1B`, CSI `\u{009B}`) and Unicode LS/PS (`U+2028`, `U+2029`).
pub fn is_single_line_control_or_sep(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

pub fn has_bidi_override(text: &str) -> bool {
    text.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}'))
}

fn has_unbalanced_bidi_isolates(text: &str) -> bool {
    let mut depth = 0i32;
    for c in text.chars() {
        match c {
            '\u{2066}' | '\u{2067}' | '\u{2068}' => depth += 1,
            '\u{2069}' => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    depth != 0
}

/// Detects potentially deceptive BiDi override/embedding characters (including `U+202E` RLO),
/// unbalanced BiDi isolate controls (`U+2066`..=`U+2069`), balanced isolates that can reorder
/// filename extensions (wrapping `.` or using RLI/FSI alongside an extension), invisible
/// strong RTL marks (`U+061C` ALM, `U+200F` RLM), deprecated BiDi/annotation controls, and
/// embedded C0/C1/NUL/line-separator control characters in a raw filename on disk.
pub fn has_bidi_override_spoof(text: &str) -> bool {
    if has_bidi_override(text) {
        return true;
    }
    let has_dot = text.contains('.');
    let mut depth = 0i32;
    for c in text.chars() {
        if is_hidden_spoof_format_control(c) || is_single_line_control_or_sep(c) {
            return true;
        }
        match c {
            '\u{061C}' | '\u{200F}' => return true,
            '\u{2067}' | '\u{2068}' => {
                if has_dot {
                    return true;
                }
                depth += 1;
            }
            '\u{2066}' => depth += 1,
            '\u{2069}' => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            '.' if depth > 0 => return true,
            _ => {}
        }
    }
    depth != 0
}

/// Strips all BiDi format controls (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`,
/// `U+2066..=U+2069`) without allocating when none are present.
pub fn strip_all_bidi_controls(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(is_bidi_format_control) {
        std::borrow::Cow::Owned(
            text.chars()
                .filter(|c| !is_bidi_format_control(*c))
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Strips all BiDi format controls and hidden spoof format controls, and replaces any C0/C1/NUL
/// or Unicode line/paragraph separator with `U+FFFD` (``) so control-byte injection in filenames
/// or paths is visibly neutralized without allocating on clean strings.
pub fn sanitize_filename_controls(text: &str) -> std::borrow::Cow<'_, str> {
    if text.chars().any(|c| {
        is_bidi_format_control(c)
            || is_hidden_spoof_format_control(c)
            || is_single_line_control_or_sep(c)
    }) {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            if is_bidi_format_control(c) || is_hidden_spoof_format_control(c) {
                continue;
            }
            if is_single_line_control_or_sep(c) {
                out.push('\u{FFFD}');
            } else {
                out.push(c);
            }
        }
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Formats a filesystem path safely for single-line UI display without altering the real `Path`.
pub fn display_path(path: &std::path::Path) -> String {
    sanitize_filename_controls(&path.to_string_lossy()).into_owned()
}

/// Sanitizes arbitrary single-line UI labels (tab titles, operation summaries, peer names, metadata):
/// strips BiDi overrides/isolates/marks and hidden spoof controls, collapses `\r`, `\n`, `\t`,
/// `U+2028`, `U+2029` to `' '`, and replaces remaining C0/C1/NUL control chars with `U+FFFD`.
pub fn sanitize_single_line_display(text: &str) -> String {
    if !text.chars().any(|c| {
        is_bidi_format_control(c)
            || is_hidden_spoof_format_control(c)
            || is_single_line_control_or_sep(c)
    }) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_bidi_format_control(c) || is_hidden_spoof_format_control(c) {
            continue;
        }
        if matches!(c, '\r' | '\n' | '\t' | '\u{2028}' | '\u{2029}') {
            out.push(' ');
        } else if c.is_control() {
            out.push('\u{FFFD}');
        } else {
            out.push(c);
        }
    }
    out
}

/// Sanitizes multi-line dialog text (`prompt.rs`) while preserving intentional `\n` and `\t`:
/// strips explicit BiDi overrides (`U+202A..=U+202E`), unbalanced BiDi isolates, and hidden
/// spoof controls, normalizes `\r\n` / `\r` / `U+2028` / `U+2029` to `\n`, and replaces NUL and
/// other C0/C1 control characters with `U+FFFD`.
pub fn sanitize_multiline_display(text: &str) -> String {
    let bidi_clean = sanitize_bidi_overrides(text);
    if !bidi_clean.chars().any(|c| {
        is_hidden_spoof_format_control(c)
            || matches!(c, '\r' | '\u{2028}' | '\u{2029}')
            || (c.is_control() && !matches!(c, '\n' | '\t'))
    }) {
        return bidi_clean.into_owned();
    }
    let mut out = String::with_capacity(bidi_clean.len());
    let mut chars = bidi_clean.chars().peekable();
    while let Some(c) = chars.next() {
        if is_hidden_spoof_format_control(c) {
            continue;
        }
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\u{2028}' | '\u{2029}' => out.push('\n'),
            '\n' | '\t' => out.push(c),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Detects high-risk exploit / RCE / NTLM-coercion URI schemes that must never be handed to
/// `ShellExecuteExW` (`ms-msdt:`, `search-ms:`, `ms-appinstaller:`, `ms-word:`, `javascript:`, etc.).
pub fn is_blocked_dangerous_uri_scheme(url: &str) -> bool {
    let cleaned: String = url
        .chars()
        .filter(|&c| {
            !c.is_whitespace()
                && !c.is_control()
                && !is_bidi_format_control(c)
                && !is_hidden_spoof_format_control(c)
        })
        .take(64)
        .collect();
    let Some((scheme, _)) = cleaned.split_once(':') else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "ms-msdt"
            | "search-ms"
            | "search"
            | "ms-appinstaller"
            | "ms-spd"
            | "ms-word"
            | "ms-excel"
            | "ms-powerpoint"
            | "ms-visio"
            | "ms-access"
            | "ms-officecmd"
            | "javascript"
            | "vbscript"
            | "data"
            | "mhtml"
            | "mk"
            | "its"
            | "ms-its"
            | "res"
            | "hcp"
            | "jar"
            | "jnlp"
    )
}

/// Validates that `url` is a clean `http://` or `https://` web URL safe to pass to the OS browser
/// (no whitespace, C0/C1 controls, backslashes, BiDi/hidden controls, or `@` authority spoofing).
pub fn safe_external_web_url(url: &str) -> Option<&str> {
    let u = url.trim();
    if u.is_empty()
        || u.chars().any(|c| {
            c.is_whitespace()
                || is_single_line_control_or_sep(c)
                || c == '\\'
                || is_bidi_format_control(c)
                || is_hidden_spoof_format_control(c)
        })
    {
        return None;
    }
    let (scheme, rest) = u.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let after_slashes = rest.strip_prefix("//")?;
    let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || !authority.chars().any(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    Some(u)
}

/// Formats a transparent bilingual warning showing the stripped real filename and extension
/// without altering the real filename on disk.
pub fn bidi_spoof_warning_text(name: &str, rtl_ui: bool) -> String {
    let real = sanitize_filename_controls(name);
    let isolated = format!("\u{200E}\u{2066}{real}\u{2069}\u{200E}");
    if rtl_ui {
        format!(
            "\u{200F}تحذير أمني: اسم الملف يحتوي على محارف تحكم مخفية في اتجاه النص (BiDi/RLO) قد تخفي الامتداد الحقيقي.\n\u{200F}الاسم الفعلي على القرص: {isolated}\n\u{200F}هل تريد المتابعة وفتح الملف؟"
        )
    } else {
        format!(
            "Security warning: this filename contains hidden BiDi/RLO override characters that can disguise its real extension.\nReal name on disk: {isolated}\nDo you want to open it anyway?"
        )
    }
}

/// Strips explicit BiDi overrides/embeddings (`U+202A..=U+202E`) and any unbalanced BiDi isolate
/// controls (`U+2066..=U+2069`) while preserving legitimately balanced isolates and UI marks.
pub fn sanitize_bidi_overrides(text: &str) -> std::borrow::Cow<'_, str> {
    if !has_bidi_override(text) && !has_unbalanced_bidi_isolates(text) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut open: Vec<usize> = Vec::new();
    let mut drop_at: Vec<usize> = Vec::new();
    for (idx, c) in text.char_indices() {
        match c {
            '\u{202A}'..='\u{202E}' => drop_at.push(idx),
            '\u{2066}' | '\u{2067}' | '\u{2068}' => open.push(idx),
            '\u{2069}' => {
                if open.pop().is_none() {
                    drop_at.push(idx);
                }
            }
            _ => {}
        }
    }
    drop_at.extend(open);
    drop_at.sort_unstable();
    let mut out = String::with_capacity(text.len());
    for (idx, c) in text.char_indices() {
        if drop_at.binary_search(&idx).is_err() {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn is_single_rli_wrapped(text: &str) -> bool {
    if !(text.starts_with('\u{2067}') && text.ends_with('\u{2069}')) {
        return false;
    }
    let last = text.len() - '\u{2069}'.len_utf8();
    let mut depth = 0usize;
    for (idx, c) in text.char_indices() {
        match c {
            '\u{2066}' | '\u{2067}' | '\u{2068}' => depth += 1,
            '\u{2069}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx != last {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

pub fn display_text(text: &str) -> String {
    let clean = sanitize_bidi_overrides(text);
    if is_single_rli_wrapped(&clean) {
        return clean.into_owned();
    }
    if first_strong_is_rtl(&clean) {
        format!("\u{2067}{clean}\u{2069}")
    } else {
        clean.into_owned()
    }
}

/// Ensures every line of an RTL UI string begins with `\u{200F}` (`RLM`, strong `BidiClass::R`)
/// so `rf-gpui`'s `unicode_bidi::get_base_direction` always selects DirectWrite
/// `DWRITE_READING_DIRECTION_RIGHT_TO_LEFT`, even when a line begins with an embedded Latin
/// product/technical term like `"Windows"`, `"Dock"`, or `"Everything"`.
pub fn rtl_paragraph(text: &str) -> String {
    let clean = sanitize_bidi_overrides(text);
    if clean.is_empty() || !has_rtl(&clean) {
        return clean.into_owned();
    }
    clean
        .split('\n')
        .map(|line| {
            if line.is_empty() || line.starts_with('\u{200F}') {
                line.to_string()
            } else {
                format!("\u{200F}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Word-wraps an RTL paragraph into logical top-to-bottom lines where every line fits within
/// `avail_width` and begins with `\u{200F}` (`RLM`). Because each line fits `<= avail_width`,
/// `rf-gpui`'s `LineLayout::wrap` never slices a single long DirectWrite RTL line by visual `x`
/// (avoiding backwards multi-line row order and clipped sentence heads).
pub fn wrap_rtl_lines(text: &str, avail_width: f32, measure: impl Fn(&str) -> f32) -> Vec<String> {
    let clean = sanitize_bidi_overrides(text);
    if clean.is_empty() {
        return Vec::new();
    }
    let avail = if avail_width.is_finite() && avail_width >= 1.0 {
        avail_width
    } else {
        1.0
    };
    let with_rlm = |line: &str| {
        if line.starts_with('\u{200F}') {
            line.to_string()
        } else {
            format!("\u{200F}{line}")
        }
    };
    let mut out = Vec::new();
    for para in clean.split('\n') {
        let trimmed = para.trim();
        if trimmed.is_empty() {
            out.push(String::new());
            continue;
        }
        let words: Vec<&str> = trimmed.split_whitespace().collect();
        let mut current = String::new();
        for word in words {
            if current.is_empty() {
                current.push_str(word);
                continue;
            }
            let candidate = format!("{current} {word}");
            let shaped = with_rlm(&candidate);
            if measure(&shaped) <= avail {
                current = candidate;
            } else {
                out.push(with_rlm(&current));
                current.clear();
                current.push_str(word);
            }
        }
        if !current.is_empty() {
            out.push(with_rlm(&current));
        }
    }
    out
}

/// Formats mixed Arabic + technical Latin messages (such as
/// `"تعذّرت قراءة عنصر من tar: invalid gzip header"`) by isolating each `": "`-delimited clause
/// in its own directional isolate AND reinforcing boundaries with explicit Unicode 1.1 strong
/// directional marks (`\u{200F}` `RLM` around `": "` and `\u{200E}` `LRM` around pure-LTR
/// technical suffixes). This guarantees identical unflipped shaping in both `unicode_bidi` and
/// Windows DirectWrite (`IDWriteTextLayout`), preventing UAX #9 Rule N1 from fusing `"tar"`
/// across `": "` into `"invalid gzip header"`.
pub fn format_mixed_rtl_message(text: &str) -> String {
    let clean = sanitize_bidi_overrides(text);
    if !has_rtl(&clean) {
        return clean.into_owned();
    }
    clean
        .split('\n')
        .map(|line| {
            if !has_rtl(line) {
                return line.to_string();
            }
            if line.contains(": ") {
                let parts: Vec<String> = line
                    .split(": ")
                    .map(|seg| {
                        let s = seg.trim_matches([
                            '\u{200E}', '\u{200F}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
                        ]);
                        // Splitting on `": "` can bisect an isolate pair; re-sanitize per clause.
                        let s = sanitize_bidi_overrides(s);
                        if has_rtl(&s) {
                            format!("\u{2067}{s}\u{2069}")
                        } else {
                            format!("\u{200E}\u{2066}{s}\u{2069}\u{200E}")
                        }
                    })
                    .collect();
                format!("\u{200F}{}", parts.join("\u{200F}: \u{200F}"))
            } else if line.starts_with('\u{200F}') {
                line.to_string()
            } else {
                format!("\u{200F}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Formats a localized drive label (e.g. `("قرص محلي", 'C')`) so the Arabic label renders in RTL
/// while `(C:)` is bounded by explicit `\u{200E}` (`LRM`) strong marks + `\u{2066}...\u{2069}`,
/// guaranteeing Windows DirectWrite never mirrors/flips `(C:)` into `(:C)`.
pub fn drive_display_label(kind: &str, letter: char) -> String {
    let clean = sanitize_bidi_overrides(kind);
    if has_rtl(&clean) {
        format!("\u{200F}{clean} \u{200E}\u{2066}({letter}:)\u{2069}\u{200E}")
    } else {
        format!("{clean} ({letter}:)")
    }
}

fn is_rtl_char(c: char) -> bool {
    matches!(bidi_class(c), BidiClass::R | BidiClass::AL)
}

fn is_combining_mark(c: char) -> bool {
    bidi_class(c) == BidiClass::NSM
}

fn split_filename_ext(name: &str) -> (&str, &str) {
    let lower = name.to_ascii_lowercase();
    for compound in [
        ".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tar.lz4", ".tar.7z", ".7z.001", ".zip.001",
        ".rar.001",
    ] {
        if lower.ends_with(compound) && name.len() > compound.len() {
            let idx = name.len() - compound.len();
            return (&name[..idx], &name[idx..]);
        }
    }
    match name.rfind('.') {
        Some(i)
            if i > 0
                && name.len() - i <= 16
                && !name[i..].contains(' ')
                && !has_rtl(&name[i..]) =>
        {
            (&name[..i], &name[i..])
        }
        _ => (name, ""),
    }
}

/// Formats file and folder names containing RTL characters so:
/// 1. All raw BiDi format controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`,
///    `U+061C`) are stripped so attackers cannot spoof extensions via RLO, isolates, ALM, or RLM,
///    and repeated formatting remains idempotent.
/// 2. Pure/RTL-framed folder names without a file extension keep natural `\u{200F}` RTL reading order.
/// 3. Filenames with an extension or trailing version/numeric suffix (e.g.
///    `"تقرير_الأمان_2026.txt"`, `"وثيقة_تصميم_v1.2.2_Final.pdf"`, `"ملخص_المشروع.md"`) isolate
///    the RTL stem phrase in `\u{2067}...\u{2069}` inside `\u{200E}` identifier flow, keeping
///    multi-word Arabic stems in true RTL order while locking `_2026.txt` / `_v1.2.2_Final.pdf`
///    and the `.ext` dot at the trailing end without dot-flipping (`txt.2026`) or buried `.pdf_`.
pub fn display_filename(name: &str) -> String {
    let clean = sanitize_filename_controls(name);
    if !has_rtl(&clean) {
        return clean.into_owned();
    }
    let (stem, ext) = split_filename_ext(&clean);
    let mut first_rtl: Option<usize> = None;
    let mut last_rtl_end: Option<usize> = None;
    let mut chars = stem.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if is_rtl_char(ch) {
            if first_rtl.is_none() {
                first_rtl = Some(idx);
            }
            let mut end = idx + ch.len_utf8();
            while let Some(&(next_idx, next_ch)) = chars.peek() {
                if is_combining_mark(next_ch) {
                    end = next_idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            last_rtl_end = Some(end);
        }
    }
    let (Some(start), Some(end)) = (first_rtl, last_rtl_end) else {
        return clean.into_owned();
    };
    if ext.is_empty() && start == 0 && end == stem.len() {
        return format!("\u{200F}{stem}");
    }
    let prefix = &stem[..start];
    let rtl_core = &stem[start..end];
    let suffix = &stem[end..];
    format!("\u{200E}{prefix}\u{2067}{rtl_core}\u{2069}\u{200E}{suffix}{ext}\u{200E}")
}

/// The text a rename box holds for `name` and the byte offset of the name inside it. The box holds the same isolate the
/// committed row shows the name in. Without it a Persian name put its Latin extension on the left in the box and on the
/// right in the row. Every F2 flipped the name. (issue 3527)
pub fn edit_text(name: &str) -> (String, usize) {
    // The box always adds its own pair around a right-to-left name, even when the name carries a pair of its own:
    // that is what lets strip_edit_marks take out exactly the pair added here and leave the name's own marks alone.
    if first_strong_is_rtl(name) {
        (format!("\u{2067}{name}\u{2069}"), '\u{2067}'.len_utf8())
    } else {
        (name.to_owned(), 0)
    }
}

/// `text` from a rename box with the isolate pair of [`edit_text`] taken out. The pair guides the layout only and
/// must never reach the file name itself; isolate marks that are part of the name stay.
pub fn strip_edit_marks(text: &str) -> String {
    let mut name = text.to_owned();
    for at in box_marks(text).into_iter().rev() {
        name.remove(at);
    }
    name
}

/// Byte offsets, in order, of the marks in `text` that are the box's own.
fn box_marks(text: &str) -> Vec<usize> {
    let last = text.len().saturating_sub('\u{2069}'.len_utf8());
    if text.starts_with('\u{2067}') && text.ends_with('\u{2069}') {
        return vec![0, last];
    }
    // End or Home puts the caret outside the pair, and what is typed there lands beyond a mark. The pair still is the
    // box's: it holds a right to left text and one of its marks is still at its edge of the box. Left in, both marks
    // went into the file name. (issue 4751)
    let mut open = Vec::new();
    for (at, c) in text.char_indices() {
        match c {
            '\u{2066}' | '\u{2067}' | '\u{2068}' => open.push((at, c)),
            '\u{2069}' => {
                let Some((from, mark)) = open.pop() else {
                    continue;
                };
                if mark != '\u{2067}' || !first_strong_is_rtl(&text[from + mark.len_utf8()..at]) {
                    continue;
                }
                // a name's own pair at its end, such as after "clip ", stands behind a space: nothing typed at Home does
                let before = &text[..from];
                let own_tail = before.ends_with(char::is_whitespace) && !before.trim().is_empty();
                if from == 0 || (at == last && !own_tail) {
                    return vec![from, at];
                }
            }
            _ => {}
        }
    }
    // The pair is broken: an edit took one of the box's two marks out (End, then Backspace, deletes the closing one and nothing
    // on the screen changes). The half that is left is still the box's and must not reach the name. It is told from a mark of
    // the name's own by having no partner: an opening mark at the very start of a text with more openers than closers, or a
    // closing mark at the very end of one with more closers than openers.
    let opens = text
        .chars()
        .filter(|c| matches!(c, '\u{2066}' | '\u{2067}' | '\u{2068}'))
        .count();
    let closes = text.chars().filter(|c| *c == '\u{2069}').count();
    if opens > closes && text.starts_with('\u{2067}') {
        return vec![0];
    }
    if closes > opens && text.ends_with('\u{2069}') {
        return vec![last];
    }
    Vec::new()
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Puts the isolate of [`edit_text`] back around a rename box text that an edit left without it. Typing a Persian name
/// over a Latin stem is that edit. The selection keeps its place in the name. (issue 3527)
pub fn keep_edit_isolate<M: InputModeKind>(
    state: &Entity<InputBaseState<M>>,
    window: &mut Window,
    cx: &mut App,
) {
    let val = state.read(cx).value();
    let plain = strip_edit_marks(&val);
    let (shown, offset) = edit_text(&plain);
    if shown == val.to_string() {
        return;
    }
    let range = state.read(cx).selected_range();
    let reversed = state.read(cx).is_selection_reversed();
    // the caret keeps its place in the name, so one that stood outside the pair comes back inside it
    let marks = box_marks(&val);
    let at = |i: usize| {
        let gone: usize = marks.iter().filter(|&&m| m < i).count() * '\u{2069}'.len_utf8();
        floor_char_boundary(&shown, i.saturating_sub(gone).saturating_add(offset))
    };
    let (start, end) = (at(range.start), at(range.end));
    let range = start.min(end)..start.max(end);
    state.update(cx, |s, cx| {
        s.set_value(shown, window, cx);
        s.set_selected_range_with_direction(range, reversed, cx);
    });
}

/// The drive card capacity line with its free word between the two sizes. The line opens with the free size and its Latin unit is the first strong character. A plain line is then laid out left to right and the Arabic free word pulls the number and unit pairs apart. Each pair keeps its own left to right isolate here. The whole line takes a right to left isolate when the free word needs one so it reads in Arabic order. (issue 2588)
pub fn capacity_line(free: &str, free_word: &str, total: &str) -> String {
    if has_rtl(free_word) {
        format!("\u{2067}\u{2066}{free}\u{2069} {free_word} / \u{2066}{total}\u{2069}\u{2069}")
    } else {
        format!("{free} {free_word} / {total}")
    }
}

pub fn handle_key_down<T: 'static, M: InputModeKind>(
    state: &Entity<InputBaseState<M>>,
    ev: &KeyDownEvent,
    cx: &mut Context<T>,
) {
    let modifiers = &ev.keystroke.modifiers;
    if modifiers.control || modifiers.alt || modifiers.platform {
        return;
    }

    let key = match ev.keystroke.key.as_str() {
        "left" => VisualDirection::Left,
        "right" => VisualDirection::Right,
        _ => return,
    };
    let text = state.read(cx).value();
    let Some((range, reversed)) = move_selection(
        &text,
        state.read(cx).selected_range(),
        state.read(cx).cursor(),
        state.read(cx).is_selection_reversed(),
        key,
        modifiers.shift,
    ) else {
        return;
    };

    state.update(cx, |input, cx| {
        input.set_selected_range_with_direction(range, reversed, cx)
    });
    cx.stop_propagation();
}

#[derive(Clone, Copy)]
enum VisualDirection {
    Left,
    Right,
}

pub fn first_strong_is_rtl(text: &str) -> bool {
    text.chars()
        .find_map(|c| match bidi_class(c) {
            BidiClass::R | BidiClass::AL => Some(true),
            BidiClass::L => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}

pub fn has_rtl(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(bidi_class(c), BidiClass::R | BidiClass::AL))
}

fn visual_boundaries(text: &str) -> Vec<usize> {
    let base_level = if first_strong_is_rtl(text) {
        Level::rtl()
    } else {
        Level::ltr()
    };
    let bidi = BidiInfo::new(text, Some(base_level));
    if bidi.paragraphs.is_empty() {
        return vec![0];
    }
    let mut boundaries = Vec::with_capacity(text.len() + 1);
    for paragraph in &bidi.paragraphs {
        let mut line_end = paragraph.range.end;
        while line_end > paragraph.range.start {
            let Some(ch) = text[paragraph.range.start..line_end].chars().next_back() else {
                break;
            };
            if bidi_class(ch) == BidiClass::B {
                line_end -= ch.len_utf8();
            } else {
                break;
            }
        }
        let line_range = paragraph.range.start..line_end;
        if line_range.is_empty() {
            if boundaries.last() != Some(&line_range.start) {
                boundaries.push(line_range.start);
            }
            continue;
        }
        let levels = bidi.reordered_levels(paragraph, line_range.clone());
        let para_text = &text[line_range.clone()];
        let graphemes: Vec<(usize, usize, Level)> = para_text
            .grapheme_indices(true)
            .map(|(rel_start, grapheme)| {
                let start = line_range.start + rel_start;
                (start, start + grapheme.len(), levels[start])
            })
            .collect();
        let g_levels: Vec<Level> = graphemes.iter().map(|(_, _, level)| *level).collect();
        let order = BidiInfo::reorder_visual(&g_levels);

        for index in order {
            let (start, end, level) = graphemes[index];
            let pair = if level.is_rtl() {
                [end, start]
            } else {
                [start, end]
            };
            for boundary in pair {
                if boundaries.last() != Some(&boundary) {
                    boundaries.push(boundary);
                }
            }
        }
    }
    // Preserve the trailing empty line boundary after a final paragraph separator (`\n`, `\r`, `\u{2029}`)
    // so a caret placed at `text.len()` is never trapped.
    if text
        .chars()
        .next_back()
        .is_some_and(|ch| bidi_class(ch) == BidiClass::B)
        && boundaries.last() != Some(&text.len())
    {
        boundaries.push(text.len());
    }
    if boundaries.is_empty() {
        boundaries.push(0);
    }
    boundaries
}

fn move_selection(
    text: &str,
    range: Range<usize>,
    cursor: usize,
    reversed: bool,
    direction: VisualDirection,
    extend: bool,
) -> Option<(Range<usize>, bool)> {
    if !has_rtl(text) {
        return None;
    }

    let boundaries = visual_boundaries(text);
    let len = text.len();
    let range = range.start.min(range.end).min(len)..range.start.max(range.end).min(len);
    let clamped_cursor = cursor.min(len);
    // Recover cleanly if a caller passes a cursor offset inside a combining/ZWJ cluster.
    let cursor = if boundaries.contains(&clamped_cursor) {
        clamped_cursor
    } else {
        boundaries
            .iter()
            .copied()
            .min_by_key(|&b| b.abs_diff(clamped_cursor))
            .unwrap_or(0)
    };
    let step = match direction {
        VisualDirection::Left => -1isize,
        VisualDirection::Right => 1,
    };

    if !extend && !range.is_empty() {
        let edge = boundaries
            .iter()
            .enumerate()
            .filter(|(_, offset)| range.start <= **offset && **offset <= range.end)
            .map(|(position, offset)| (position, *offset));
        let edge = match step {
            -1 => edge.min_by_key(|(position, _)| *position),
            _ => edge.max_by_key(|(position, _)| *position),
        }
        .map(|(_, offset)| offset)
        .unwrap_or(cursor);
        return Some((edge..edge, false));
    }

    let positions: Vec<usize> = boundaries
        .iter()
        .enumerate()
        .filter_map(|(i, offset)| (*offset == cursor).then_some(i))
        .collect();
    let position = if step < 0 {
        positions.iter().rev().copied().find(|i| *i > 0)
    } else {
        positions
            .iter()
            .copied()
            .find(|i| *i + 1 < boundaries.len())
    };
    let next = position
        .and_then(|i| i.checked_add_signed(step))
        .map(|i| boundaries[i])
        .unwrap_or(cursor);

    let anchor = if extend {
        if range.is_empty() {
            cursor
        } else if reversed {
            range.end
        } else {
            range.start
        }
    } else {
        next
    };
    let (start, end) = if extend {
        (anchor.min(next), anchor.max(next))
    } else {
        (next, next)
    };
    Some((start..end, extend && next < anchor))
}

/// The selection of a text box whose text has right-to-left letters, drawn by us (see [`selection_spans`]).
///
/// gpui-base paints a selection as one band from the x of its first byte to the x of its last (`layout_range_corners`,
/// through `x_for_index`). In right-to-left text reading order runs the other way on the screen, so F2 on
/// "מסמך חדש 2.png" lit only the "מ" beside ".png" although the whole name was selected (typing replaced all of it).
/// This wraps the box: under it, the selected letters are lit where they are drawn, and the toolkit's band is made clear
/// for that frame. Boxes without right-to-left letters are left to the toolkit as before.
pub fn selection<M: InputModeKind, E: IntoElement>(
    state: &Entity<InputBaseState<M>>,
    font_size: impl Into<AbsoluteLength>,
    input: E,
) -> RtlSelection<M> {
    RtlSelection {
        state: state.clone(),
        font_size: font_size.into(),
        child: input.into_any_element(),
    }
}

pub struct RtlSelection<M: InputModeKind> {
    state: Entity<InputBaseState<M>>,
    /// The box's text size (the kit's box takes the size given to it, which its parent does not see).
    font_size: AbsoluteLength,
    child: AnyElement,
}

impl<M: InputModeKind> Element for RtlSelection<M> {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        // (the box's own layout: this element adds none)
        (self.child.request_layout(window, cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        self.child.prepaint(window, cx);
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        // (after the box's prepaint, which placed its text for this frame, and before its paint, so the band lies under the letters)
        if let Some((bands, view)) = self.bands(window, cx) {
            let color = gpui_kit::component::theme::Theme::global(cx).selection;
            // (a long name scrolled in its box: only the part inside the box)
            window.with_content_mask(Some(ContentMask { bounds: view }), |window| {
                for band in bands {
                    window.paint_quad(fill(band, color));
                }
            });
            let style = kit_input_style(Hsla { a: 0.001, ..color }, cx);
            self.state.update(cx, |s, _| s.set_editor_style(style));
        }
        self.child.paint(window, cx);
    }
}

impl<M: InputModeKind> RtlSelection<M> {
    /// Where the selected letters are drawn, in window coordinates, and the box's text area; `None` leaves the
    /// selection to the toolkit.
    fn bands(
        &self,
        window: &mut Window,
        cx: &App,
    ) -> Option<(Vec<Bounds<Pixels>>, Bounds<Pixels>)> {
        let s = self.state.read(cx);
        let text = s.value();
        let range = s.selected_range();
        // (the toolkit shows a selection only in the active window and while the box or its menu has the keyboard)
        if range.is_empty()
            || !has_rtl(&text)
            || !window.is_window_active()
            || !s.has_selection_focus(window, cx)
        {
            return None;
        }
        // The caret of this frame gives the line's place (scroll and alignment included): the toolkit puts it at the
        // line's origin plus `x_for_index(cursor)` of the same shaped line.
        let caret = s.prepaint_caret_geometry()?;
        let style = window.text_style();
        let run = TextRun {
            len: text.len(),
            font: style.font(),
            color: style.color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let font_size = self.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(text, font_size, &[run], None);
        let origin_x = caret.cursor_bounds().left() - line.x_for_index(s.cursor());
        let top = caret.cursor_bounds().center().y - caret.line_height() / 2.;
        let glyphs = line
            .runs
            .iter()
            .flat_map(|r| r.glyphs.iter().map(|g| (g.index, g.position.x)));
        let bands = selection_spans(glyphs, line.width, range)
            .into_iter()
            .map(|span| {
                Bounds::new(
                    point(origin_x + span.start, top),
                    size(span.end - span.start, caret.line_height()),
                )
            })
            .collect();
        Some((bands, caret.input_bounds()))
    }
}

/// The style gpui-component's `Input` gives its box on every render (gpui-component 0.9.0, `input.rs`), with another
/// selection colour: gpui-base offers no way to read the style back, only to set all of it.
fn kit_input_style(selection: Hsla, cx: &App) -> gpui_kit::base::input::InputEditorStyle {
    let t = gpui_kit::component::theme::Theme::global(cx);
    let hl = &t.highlight_theme;
    gpui_kit::base::input::InputEditorStyle {
        foreground: t.foreground,
        muted_foreground: t.muted_foreground,
        background: hl
            .style
            .editor_background
            .unwrap_or_else(|| t.input_background()),
        border: t.border,
        selection,
        caret: t.caret,
        diagnostics: gpui_kit::base::input::DiagnosticColors {
            error: hl.style.status.error(cx),
            warning: hl.style.status.warning(cx),
            info: hl.style.status.info(cx),
            hint: hl.style.status.hint(cx),
        },
        highlight_styles: hl.clone(),
        editor_invisible: hl.style.editor_invisible,
        editor_active_line: hl.style.editor_active_line,
        editor_gutter_background: hl.style.editor_gutter_background,
        // (a one-line box has nothing to fold)
        fold_icon_renderer: None,
    }
}

/// The x ranges (from the line's origin) where the glyphs of the byte range `range` are drawn, left to right, joined
/// where they touch.
///
/// `glyphs` are the shaped line's (byte index, left x) pairs. A glyph reaches to the next glyph's left edge on the
/// screen, or to the line's end: in a right-to-left run the shaper gives each glyph's left edge too, so this holds in
/// both directions without knowing the runs' levels.
fn selection_spans(
    glyphs: impl Iterator<Item = (usize, Pixels)>,
    width: Pixels,
    range: Range<usize>,
) -> Vec<Range<Pixels>> {
    let glyphs: Vec<(usize, Pixels)> = glyphs.collect();
    let mut edges: Vec<Pixels> = glyphs.iter().map(|(_, x)| *x).collect();
    edges.push(width);
    edges.sort_by(|a, b| f32::from(*a).total_cmp(&f32::from(*b)));
    edges.dedup();
    let mut spans: Vec<Range<Pixels>> = glyphs
        .iter()
        .filter(|(index, _)| range.contains(index))
        .map(|(_, x)| *x..edges.iter().copied().find(|e| e > x).unwrap_or(width))
        .filter(|span| span.end > span.start)
        .collect();
    spans.sort_by(|a, b| f32::from(a.start).total_cmp(&f32::from(b.start)));
    let mut joined: Vec<Range<Pixels>> = Vec::with_capacity(spans.len());
    for span in spans {
        match joined.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => joined.push(span),
        }
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::px;

    /// (byte index, left x) of a line drawn with every glyph 10 px wide, given in the order the shaper lists them.
    fn line(order: &[usize]) -> Vec<(usize, Pixels)> {
        order
            .iter()
            .enumerate()
            .map(|(i, ix)| (*ix, px(10. * i as f32)))
            .collect()
    }

    #[test]
    fn a_right_to_left_name_is_lit_where_its_letters_are_drawn() {
        // "אבג.png": the shaper lists the Hebrew run in reading order with its x running right to left
        // (bytes 0, 2, 4 drawn at 20, 10, 0), then ".png" left to right
        let glyphs = vec![
            (0, px(20.)),
            (2, px(10.)),
            (4, px(0.)),
            (6, px(30.)),
            (7, px(40.)),
            (8, px(50.)),
            (9, px(60.)),
        ];
        // the name without its extension: all three letters, one band (the toolkit drew only the "א", 20..30)
        assert_eq!(
            selection_spans(glyphs.clone().into_iter(), px(70.), 0..6),
            vec![px(0.)..px(30.)]
        );
        // one letter in the middle: where it is drawn
        assert_eq!(
            selection_spans(glyphs.clone().into_iter(), px(70.), 2..4),
            vec![px(10.)..px(20.)]
        );
        // the last letter and the extension, side by side in reading order but apart on the screen: two bands
        assert_eq!(
            selection_spans(glyphs.into_iter(), px(70.), 4..10),
            vec![px(0.)..px(10.), px(30.)..px(70.)]
        );
    }

    #[test]
    fn a_left_to_right_name_keeps_one_band_from_start_to_end() {
        let glyphs = line(&[0, 1, 2, 3, 4, 5]);
        assert_eq!(
            selection_spans(glyphs.clone().into_iter(), px(60.), 0..3),
            vec![px(0.)..px(30.)]
        );
        // the last glyph reaches the line's end
        assert_eq!(
            selection_spans(glyphs.into_iter(), px(60.), 4..6),
            vec![px(40.)..px(60.)]
        );
    }

    #[test]
    fn a_selection_split_by_the_screen_order_gives_two_bands() {
        // "ab אב": bytes 3 and 5 are drawn in the reverse order, a selection of "b א" lies in two places
        let glyphs = vec![
            (0, px(0.)),
            (1, px(10.)),
            (2, px(20.)),
            (3, px(40.)),
            (5, px(30.)),
        ];
        assert_eq!(
            selection_spans(glyphs.into_iter(), px(50.), 1..5),
            vec![px(10.)..px(30.), px(40.)..px(50.)]
        );
    }

    #[test]
    fn isolates_only_rtl_first_strong_display_text() {
        assert_eq!(display_text("سلام"), "\u{2067}سلام\u{2069}");
        assert_eq!(display_text("\u{2067}سلام\u{2069}"), "\u{2067}سلام\u{2069}");
        assert_eq!(display_text("Folder سلام"), "Folder سلام");
        assert_eq!(display_text("123 سلام"), "\u{2067}123 سلام\u{2069}");
    }

    #[test]
    fn a_rename_box_holds_the_row_isolate_and_gives_the_name_back() {
        let (shown, offset) = edit_text("سلام.mp4");
        assert_eq!(shown, "\u{2067}سلام.mp4\u{2069}");
        assert_eq!(offset, 3);
        assert_eq!(strip_edit_marks(&shown), "سلام.mp4");
        let (shown, offset) = edit_text("clip.mp4");
        assert_eq!((shown.as_str(), offset), ("clip.mp4", 0));
        assert_eq!(strip_edit_marks(&shown), "clip.mp4");
    }

    #[test]
    fn a_rename_box_gives_back_a_name_with_its_own_isolate_marks() {
        // F2 then Enter without typing must not rename the file: only the pair the box added comes out,
        // the marks that are part of the name itself stay, wherever they sit in it
        for name in [
            "\u{2067}سلام\u{2069}.mp4",
            "سلام \u{2066}clip\u{2069}.mp4",
            "clip \u{2067}سلام\u{2069}.mp4",
            "\u{2066}clip\u{2069}.mp4",
        ] {
            let (shown, _) = edit_text(name);
            assert_eq!(strip_edit_marks(&shown), name, "{name:?}");
        }
    }

    #[test]
    fn half_of_the_boxes_pair_never_reaches_the_name() {
        // End, then Backspace: the closing mark is gone and the box looks the same. Enter must not leave the opening one in the name.
        assert_eq!(strip_edit_marks("\u{2067}سلام.mp4"), "سلام.mp4");
        // Home, then Delete: the opening mark is gone
        assert_eq!(strip_edit_marks("سلام.mp4\u{2069}"), "سلام.mp4");
        // the same with a name that has a pair of its own: only the box's half goes
        assert_eq!(
            strip_edit_marks("\u{2067}سلام \u{2066}clip\u{2069}.mp4"),
            "سلام \u{2066}clip\u{2069}.mp4"
        );
        // and a text the box never wrapped is left as it is
        assert_eq!(strip_edit_marks("clip.mp4"), "clip.mp4");
        assert_eq!(
            strip_edit_marks("clip \u{2067}سلام\u{2069}.mp4"),
            "clip \u{2067}سلام\u{2069}.mp4"
        );
    }

    #[test]
    fn text_typed_outside_the_boxes_pair_does_not_save_the_marks() {
        // F2, End, "1" (issue 4751)
        assert_eq!(strip_edit_marks("\u{2067}ملف.txt\u{2069}1"), "ملف.txt1");
        // F2, Home, "x" and Home, space
        assert_eq!(strip_edit_marks("x\u{2067}ملف.txt\u{2069}"), "xملف.txt");
        assert_eq!(strip_edit_marks(" \u{2067}ملف.txt\u{2069}"), " ملف.txt");
        // a name that ends in a pair of its own keeps it
        assert_eq!(
            strip_edit_marks("clip \u{2067}سلام\u{2069}"),
            "clip \u{2067}سلام\u{2069}"
        );
    }

    #[test]
    fn a_capacity_line_keeps_each_size_with_its_unit_in_arabic() {
        assert_eq!(
            capacity_line("120 GB", "فارغ", "1.00 TB"),
            "\u{2067}\u{2066}120 GB\u{2069} فارغ / \u{2066}1.00 TB\u{2069}\u{2069}"
        );
        assert_eq!(
            capacity_line("120 GB", "free", "1.00 TB"),
            "120 GB free / 1.00 TB"
        );
    }

    #[test]
    fn horizontal_caret_moves_in_visual_order_for_rtl_and_mixed_text() {
        let arabic = "ابت";
        assert_eq!(visual_boundaries(arabic), vec![arabic.len(), 4, 2, 0]);
        assert_eq!(
            move_selection(
                arabic,
                arabic.len()..arabic.len(),
                arabic.len(),
                false,
                VisualDirection::Right,
                false
            ),
            Some((4..4, false))
        );

        let mixed = "a אב";
        let boundaries = visual_boundaries(mixed);
        assert_eq!(boundaries.first(), Some(&0));
        assert!(
            boundaries
                .iter()
                .all(|offset| mixed.is_char_boundary(*offset))
        );
        assert!(move_selection(mixed, 0..0, 0, false, VisualDirection::Right, false).is_some());

        let combining = "שָ";
        assert_eq!(visual_boundaries(combining), vec![combining.len(), 0]);

        // Multi-paragraph RTL text must keep each paragraph in logical top-to-bottom order
        // without duplicating newline offsets or inverting paragraph 2 ahead of paragraph 1.
        let multiline = "ابت\nجحخ";
        assert_eq!(visual_boundaries(multiline), vec![6, 4, 2, 0, 13, 11, 9, 7]);
    }

    #[test]
    fn shift_and_selection_keep_the_active_caret_endpoint() {
        let text = "אב";
        let (range, reversed) =
            move_selection(text, 0..0, 0, false, VisualDirection::Left, true).unwrap();
        assert_eq!(range, 0..2);
        assert!(!reversed);

        let (collapsed, reversed) =
            move_selection(text, 0..2, 2, false, VisualDirection::Left, false).unwrap();
        assert_eq!(collapsed, 2..2);
        assert!(!reversed);
    }

    fn visual_string(text: &str) -> String {
        let base = match unicode_bidi::get_base_direction(text) {
            unicode_bidi::Direction::Rtl => Level::rtl(),
            _ => Level::ltr(),
        };
        let bidi = BidiInfo::new(text, Some(base));
        let para = &bidi.paragraphs[0];
        let line = para.range.clone();
        bidi.reorder_line(para, line)
            .chars()
            .filter(|c| {
                !matches!(
                    *c,
                    '\u{200E}' | '\u{200F}' | '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'
                )
            })
            .collect()
    }

    #[test]
    fn stage3_rtl_paragraphs_and_wrapped_lines_keep_rtl_base_direction_and_logical_row_order() {
        let title = rtl_paragraph("استخدام سطح مكتب Windows الخاص");
        assert_eq!(
            unicode_bidi::get_base_direction(title.as_str()),
            unicode_bidi::Direction::Rtl
        );
        let vis_title = visual_string(&title);
        let windows_pos = vis_title.find("Windows").unwrap();
        // In RTL visual order (left-to-right), "الخاص" stands to the LEFT of "Windows", and
        // "استخدام سطح مكتب" stands to the RIGHT of "Windows".
        assert!(
            windows_pos > 0 && windows_pos + "Windows".len() < vis_title.len(),
            "{vis_title}"
        );

        let desc = "أثناء تشغيل Dock، لا يرسم rustyfiles سطح مكتب خاصًا به: يبقى سطح مكتب Windows وأيقوناته كما هي.";
        let lines = wrap_rtl_lines(desc, 38.0, |s| s.chars().count() as f32);
        assert!(lines.len() >= 3, "{lines:?}");
        assert!(lines[0].contains("أثناء تشغيل Dock"));
        assert!(lines.last().unwrap().contains("كما هي."));
        for l in &lines {
            assert_eq!(
                unicode_bidi::get_base_direction(l.as_str()),
                unicode_bidi::Direction::Rtl,
                "every wrapped RTL line must trigger DirectWrite RTL base direction: {l:?}"
            );
        }
    }

    #[test]
    fn stage3_mixed_arabic_tar_error_and_drive_label_do_not_flip_clauses() {
        let strip_isolates = |s: &str| -> String {
            s.chars()
                .filter(|c| !matches!(*c, '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'))
                .collect()
        };

        let err = format_mixed_rtl_message("تعذّرت قراءة عنصر من tar: invalid gzip header");
        assert_eq!(
            unicode_bidi::get_base_direction(err.as_str()),
            unicode_bidi::Direction::Rtl
        );
        let vis_err = visual_string(&err);
        let vis_err_dwrite = visual_string(&strip_isolates(&err));
        assert!(
            vis_err.starts_with("invalid gzip header :tar "),
            "expected technical detail on left and 'tar' attached to Arabic preposition on right, got: {vis_err:?}"
        );
        assert!(
            vis_err_dwrite.starts_with("invalid gzip header :tar "),
            "DirectWrite (isolate-stripped) must also keep 'tar' on right of colon, got: {vis_err_dwrite:?}"
        );

        let drive = drive_display_label("قرص محلي", 'C');
        assert_eq!(
            unicode_bidi::get_base_direction(drive.as_str()),
            unicode_bidi::Direction::Rtl
        );
        let vis_drive = visual_string(&drive);
        let vis_drive_dwrite = visual_string(&strip_isolates(&drive));
        assert!(
            vis_drive.starts_with("(C:) "),
            "expected unflipped (C:) on left of RTL drive label, got: {vis_drive:?}"
        );
        assert!(
            vis_drive_dwrite.starts_with("(C:) "),
            "DirectWrite must never flip (C:) to (:C), got: {vis_drive_dwrite:?}"
        );
    }

    #[test]
    fn stage3_mixed_filenames_keep_arabic_phrase_rtl_and_lock_extension_at_end() {
        let strip_isolates = |s: &str| -> String {
            s.chars()
                .filter(|c| !matches!(*c, '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'))
                .collect()
        };

        let f1 = display_filename("تقرير_الأمان_2026.txt");
        assert_eq!(
            f1,
            "\u{200E}\u{2067}تقرير_الأمان\u{2069}\u{200E}_2026.txt\u{200E}"
        );
        let vis1 = visual_string(&f1);
        let vis1_dwrite = visual_string(&strip_isolates(&f1));
        assert!(
            vis1.ends_with("_2026.txt"),
            "extension must never flip to txt.2026: {vis1:?}"
        );
        assert!(
            vis1_dwrite.ends_with("_2026.txt"),
            "DirectWrite must keep _2026.txt at trailing end: {vis1_dwrite:?}"
        );

        let f2 = display_filename("وثيقة_تصميم_v1.2.2_Final.pdf");
        assert_eq!(
            f2,
            "\u{200E}\u{2067}وثيقة_تصميم\u{2069}\u{200E}_v1.2.2_Final.pdf\u{200E}"
        );
        let vis2 = visual_string(&f2);
        let vis2_dwrite = visual_string(&strip_isolates(&f2));
        assert!(
            vis2.ends_with("_v1.2.2_Final.pdf"),
            ".pdf must stay at trailing end, never buried in middle: {vis2:?}"
        );
        assert!(
            vis2_dwrite.ends_with("_v1.2.2_Final.pdf"),
            "DirectWrite must keep _v1.2.2_Final.pdf at trailing end: {vis2_dwrite:?}"
        );

        let spoofed = "invoice_\u{202E}fdp.exe";
        assert!(has_bidi_override(spoofed));
        assert!(has_bidi_override_spoof(spoofed));
        assert_eq!(display_filename(spoofed), "invoice_fdp.exe");
        assert!(has_bidi_override_spoof("report\u{2067}.pdf"));
        assert!(!has_bidi_override_spoof("تقرير_الأمان_2026.txt"));
        assert!(bidi_spoof_warning_text(spoofed, false).contains("invoice_fdp.exe"));
        assert!(bidi_spoof_warning_text(spoofed, true).contains("تحذير أمني"));

        let tar = display_filename("نسخة_احتياطية.tar.gz");
        let vis_tar = visual_string(&tar);
        let vis_tar_dw = visual_string(&strip_isolates(&tar));
        assert!(
            vis_tar.ends_with(".tar.gz"),
            "compound extension must stay LTR at end: {vis_tar:?}"
        );
        assert!(
            vis_tar_dw.ends_with(".tar.gz"),
            "DirectWrite compound extension must stay LTR at end: {vis_tar_dw:?}"
        );

        let split_arch = display_filename("ملخص_المشروع.7z.001");
        let vis_split = visual_string(&split_arch);
        assert!(
            vis_split.ends_with(".7z.001"),
            "split archive extension must stay LTR at end: {vis_split:?}"
        );

        // Interior BiDi isolates and ALM (U+061C) must be stripped from displayed filenames and warnings.
        let iso_spoof = "invoice_\u{2067}fdp.exe\u{2069}";
        assert_eq!(display_filename(iso_spoof), "invoice_fdp.exe");
        let alm_spoof = "report\u{061C}fdp.exe";
        assert!(has_bidi_override_spoof(alm_spoof));
        assert_eq!(display_filename(alm_spoof), "reportfdp.exe");
        assert!(bidi_spoof_warning_text(alm_spoof, false).contains("reportfdp.exe"));
        assert!(!bidi_spoof_warning_text("a\u{200F}\u{200E}b.exe", false).contains('\u{200F}'));
    }

    #[test]
    fn adversarial_bidi_spoofing_vectors_detected_and_neutralized() {
        let spoof_vectors = [
            "invoice_\u{202E}fdp.exe",                 // RLO
            "invoice_\u{202D}fdp.exe",                 // LRO
            "invoice_\u{202B}fdp.exe",                 // RLE
            "invoice_\u{202A}fdp.exe",                 // LRE
            "invoice_\u{202C}fdp.exe",                 // PDF
            "invoice_\u{2067}pdf\u{200F}.exe",         // Unbalanced RLI + RLM
            "invoice_\u{2067}pdf\u{200F}.exe\u{2069}", // Balanced RLI + RLM extension flip!
            "invoice_\u{2068}pdf.exe\u{2069}",         // Balanced FSI wrapping dot
            "invoice_\u{2066}pdf.exe\u{2069}",         // Balanced LRI wrapping dot
            "invoice_\u{2069}pdf.exe",                 // Unmatched PDI
            "invoice_\u{200F}pdf\u{200F}.exe",         // RLM
            "invoice_\u{061C}pdf\u{061C}.exe",         // ALM
            "تقرير_pdf.\u{061C}exe\u{061C}",           // Arabic + ALM extension spoof
            "تقرير_\u{2069}ا\u{2067}fdp.exe",          // Interior PDI breakout + unclosed RLI
        ];
        for name in spoof_vectors {
            assert!(
                has_bidi_override_spoof(name),
                "must detect BiDi spoof vector: {name:?}"
            );
            let shown = display_filename(name);
            assert!(
                !has_bidi_override(&shown),
                "display_filename leaked override in {name:?} -> {shown:?}"
            );
            assert!(
                !has_unbalanced_bidi_isolates(&shown),
                "display_filename leaked unbalanced isolate in {name:?} -> {shown:?}"
            );
            let vis = visual_string(&shown);
            assert!(
                vis.ends_with(".exe"),
                "real .exe extension must stay visually at trailing end for {name:?}, got vis={vis:?} (shown={shown:?})"
            );
            // Warning text strips all bidi controls and keeps real extension at end
            let warn_en = bidi_spoof_warning_text(name, false);
            let warn_ar = bidi_spoof_warning_text(name, true);
            assert!(!has_bidi_override(&warn_en) && !has_unbalanced_bidi_isolates(&warn_en));
            assert!(!has_bidi_override(&warn_ar) && !has_unbalanced_bidi_isolates(&warn_ar));
            assert!(!warn_en.contains('\u{061C}') && !warn_ar.contains('\u{061C}'));
        }

        // Benign names must not false-positive
        for benign in [
            "تقرير_الأمان_2026.txt",
            "وثيقة_تصميم_v1.2.2_Final.pdf",
            "می\u{200C}خواهم.txt",
            "2026-\u{200E}12-25.txt",
            "",
        ] {
            assert!(
                !has_bidi_override_spoof(benign),
                "false positive on benign filename: {benign:?}"
            );
        }

        // display_filename must be idempotent
        for name in [
            "تقرير_الأمان_2026.txt",
            "مجلد_عربي",
            "وثيقة_تصميم_v1.2.2_Final.pdf",
            "invoice_\u{202E}fdp.exe",
        ] {
            let once = display_filename(name);
            let twice = display_filename(&once);
            assert_eq!(
                once, twice,
                "display_filename must be idempotent for {name:?}"
            );
        }
    }

    #[test]
    fn sanitize_display_text_and_mixed_message_handle_split_and_unbalanced_isolates() {
        // Unbalanced isolates stripped, balanced isolates preserved
        assert_eq!(
            sanitize_bidi_overrides("\u{2067}سلام\u{2069}"),
            "\u{2067}سلام\u{2069}"
        );
        assert_eq!(sanitize_bidi_overrides("report\u{2067}.pdf"), "report.pdf");
        assert_eq!(
            sanitize_bidi_overrides("a\u{2067}b\u{2069}\u{2069}c"),
            "a\u{2067}b\u{2069}c"
        );
        assert_eq!(sanitize_bidi_overrides("\u{2069}abc\u{2067}"), "abc");

        // Two adjacent isolates are NOT a single outer wrapper
        let split = "\u{2067}سلام\u{2069} mid \u{2067}مرحبا\u{2069}";
        let wrapped = display_text(split);
        assert_eq!(wrapped, format!("\u{2067}{split}\u{2069}"));

        // Isolate split across ": " in format_mixed_rtl_message must not leak unclosed isolate
        let msg = format_mixed_rtl_message("خطأ \u{2067}foo: bar\u{2069}");
        assert!(
            !has_unbalanced_bidi_isolates(&msg),
            "leaked unbalanced isolate across colon split: {msg:?}"
        );

        // wrap_rtl_lines handles empty, NaN/zero width, combining marks, and existing RLM
        assert!(wrap_rtl_lines("", 10.0, |_| 1.0).is_empty());
        let nan_wrapped = wrap_rtl_lines("\u{200F}مرحبا بالعالم", f32::NAN, |s| {
            s.chars().count() as f32
        });
        assert_eq!(nan_wrapped.len(), 2);
        assert!(!nan_wrapped[0].starts_with("\u{200F}\u{200F}"));
    }

    #[test]
    fn visual_boundaries_and_move_selection_handle_trailing_newlines_combining_emoji_and_nan() {
        // Trailing newline boundary must exist so caret on empty trailing line is not trapped
        let trailing = "ابت\n";
        let bounds = visual_boundaries(trailing);
        assert_eq!(bounds.last(), Some(&trailing.len()));
        let moved = move_selection(
            trailing,
            trailing.len()..trailing.len(),
            trailing.len(),
            false,
            VisualDirection::Left,
            false,
        )
        .unwrap();
        assert_ne!(
            moved.0.start,
            trailing.len(),
            "caret must escape trailing line"
        );

        // Mid-cluster cursor inside Arabic letter + combining mark must recover instead of freezing
        let harakat = "ش\u{064E}ب";
        let recovered =
            move_selection(harakat, 2..2, 2, false, VisualDirection::Left, false).unwrap();
        assert!(harakat.is_char_boundary(recovered.0.start));
        assert!(harakat.is_char_boundary(recovered.0.end));

        // Emoji ZWJ + Arabic mixed text never panics and produces only valid char boundaries
        let emoji_ar = "👨‍👩‍👧‍👦 مرحبا🌍";
        let eb = visual_boundaries(emoji_ar);
        assert!(eb.iter().all(|&o| emoji_ar.is_char_boundary(o)));
        assert!(move_selection(emoji_ar, 0..0, 0, false, VisualDirection::Right, false).is_some());
        // Reversed / out-of-bounds input ranges never panic
        #[allow(clippy::reversed_empty_ranges)]
        let rev_res = move_selection(emoji_ar, 999..1, 999, true, VisualDirection::Left, false);
        assert!(rev_res.is_some());
        assert_eq!(visual_boundaries(""), vec![0]);

        // selection_spans must never panic on NaN coordinates or tied combining-mark x positions
        let tied = vec![(0, px(0.)), (2, px(0.)), (4, px(10.))];
        assert_eq!(
            selection_spans(tied.into_iter(), px(20.), 0..4),
            vec![px(0.)..px(10.)]
        );
        let with_nan = vec![(0, px(f32::NAN)), (1, px(0.)), (2, px(10.))];
        let _ = selection_spans(with_nan.into_iter(), px(20.), 0..3);
    }

    #[test]
    fn redteam_control_chars_hidden_spoof_controls_and_dangerous_uri_schemes_neutralized() {
        // C0/C1/NUL/ANSI/line-separator filename spoofing vectors
        let control_vectors = [
            "report.pdf\0.exe",
            "invoice.pdf\nRun as Administrator.exe",
            "invoice.pdf\r\nFake line.exe",
            "secret\x1b[2J\x1b[Hclean.exe",
            "doc\u{0085}nextline.exe",
            "doc\u{2028}linesep.exe",
            "doc\u{2029}parasep.exe",
            "doc\u{206A}swap.exe",
            "doc\u{FFF9}hidden\u{FFFB}.exe",
            "\u{FEFF}bom_script.cmd",
        ];
        for raw in control_vectors {
            assert!(
                has_bidi_override_spoof(raw),
                "must detect control/hidden spoof vector: {raw:?}"
            );
            let shown = display_filename(raw);
            assert!(
                !shown.chars().any(|c| {
                    is_bidi_format_control(c)
                        || is_hidden_spoof_format_control(c)
                        || is_single_line_control_or_sep(c)
                }),
                "display_filename leaked control/hidden char in {raw:?} -> {shown:?}"
            );
            assert!(shown.ends_with(".exe") || shown.ends_with(".cmd"));
            // Idempotence preserved even with replacement characters
            assert_eq!(display_filename(&shown), shown);
        }

        // Persian ZWNJ and Emoji ZWJ remain untouched and non-spoofed
        assert_eq!(
            display_filename("می\u{200C}خواهم.txt"),
            "\u{200E}\u{2067}می\u{200C}خواهم\u{2069}\u{200E}.txt\u{200E}"
        );
        assert_eq!(display_filename("family_👨‍👩‍👧‍👦.png"), "family_👨‍👩‍👧‍👦.png");

        // display_path neutralizes RLO and newlines in directory components
        let p = std::path::Path::new("C:\\Downloads\\invoice_\u{202E}fdp.exe");
        assert_eq!(display_path(p), "C:\\Downloads\\invoice_fdp.exe");

        // sanitize_multiline_display preserves \n while stripping RLO and NUL/ESC
        let msg = sanitize_multiline_display("Line 1\r\nLine 2: \u{202E}fdp.exe\0\x1b[31m");
        assert_eq!(msg, "Line 1\nLine 2: fdp.exe\u{FFFD}\u{FFFD}[31m");

        // Dangerous URI schemes blocked, clean http/https URLs permitted
        for dangerous in [
            "ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=?\"",
            "MS-MSDT:foo",
            "  \u{202E}ms-msdt:/id PCWDiagnostic",
            "search-ms:query=calc&crumb=location:\\\\attacker\\share",
            "ms-appinstaller:?source=https://evil.example/app.msix",
            "ms-word:ofe|u|https://evil.example/doc.docx",
            "javascript:alert(document.cookie)",
            "vbscript:Execute(\"CreateObject...\")",
            "data:text/html,<script>alert(1)</script>",
            "mhtml:https://evil.example/x.mht!x",
            "file://attacker/share/payload.exe",
        ] {
            assert!(
                safe_external_web_url(dangerous).is_none(),
                "must reject non-web URL {dangerous:?}"
            );
            if !dangerous.starts_with("file:") {
                assert!(
                    is_blocked_dangerous_uri_scheme(dangerous),
                    "must classify exploit URI scheme {dangerous:?} as blocked"
                );
            }
        }

        assert_eq!(
            safe_external_web_url(" https://github.com/byahmadammar/aegisfiles "),
            Some("https://github.com/byahmadammar/aegisfiles")
        );
        assert!(safe_external_web_url("https://user@evil.example/path").is_none());
        assert!(safe_external_web_url("https://evil.example\\share\\x").is_none());
        assert!(safe_external_web_url("https://evil.example/\u{202E}fdp.exe").is_none());
    }
}
