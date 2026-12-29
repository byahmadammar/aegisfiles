//! Theme folders: colours and icons of the user's own (issues 93 and 94: "a theme folder that loads colors and icons" as the first
//! step towards themes and icon packs).
//!
//! A theme is a folder in `<settings folder>\themes\` (Settings > Appearance > Theme folder picks one):
//! * `theme.toml`: colours over the built-in palette, in a `[dark]` and a `[light]` table (one is enough), each key a colour of the
//!   palette (`accent`, `text`, `window_bg` ...: [`COLOR_KEYS`]) and each value `#RRGGBB` or `#RRGGBBAA`;
//! * `icons\`: pictures (`.png`, `.svg` or `.ico`) for folders (`folder`), for file types by extension (`pdf`, `zip` ...) and for
//!   every other file (`file`). A program's own icon (an .exe's, a shortcut's) stays unless the theme has a picture for exactly
//!   its extension.
//!
//! Read when the setting changes; a theme that cannot be read is no theme (and says why in the log). `docs/themes.md` has an
//! example.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use gpui_kit::Hsla;

use crate::theme::Palette;

/// The palette's colours a theme may set, by their names in `theme.toml`.
pub const COLOR_KEYS: &[&str] = &[
    "window_bg",
    "titlebar_bg",
    "sidebar_bg",
    "content_bg",
    "card_bg",
    "bar_bg",
    "tile_bg",
    "tile_hover",
    "border",
    "divider",
    "text",
    "text_secondary",
    "text_tertiary",
    "accent",
    "accent_text",
    "hover",
    "pressed",
    "selection",
    "selection_border",
    "tab_active",
    "danger",
];

const ICON_EXTS: &[&str] = &["png", "svg", "ico"];

#[derive(Default, Debug)]
pub struct Theme {
    pub name: String,
    dark: Vec<(String, Hsla)>,
    light: Vec<(String, Hsla)>,
    /// "folder", "file" or an extension (lower case) -> its picture.
    icons: HashMap<String, PathBuf>,
}

static CURRENT: RwLock<Option<Arc<Theme>>> = RwLock::new(None);

/// `<settings folder>\themes`.
pub fn dir() -> Option<PathBuf> {
    crate::settings::app_dir().map(|d| d.join("themes"))
}

const MAX_THEME_TOML_BYTES: u64 = 1024 * 1024;

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_plain_dir_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && !rf_core::sec::is_symlink_or_reparse(path).unwrap_or(true)
}

fn is_plain_file_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        && !rf_core::sec::is_symlink_or_reparse(path).unwrap_or(true)
}

/// First-party Aegis Native themes compiled directly into the binary so portable runs have
/// crisp WCAG AA+/AAA palettes out-of-the-box with zero disk writes and zero network calls.
pub const BUILTIN_THEMES: &[(&str, &str)] = &[
    (
        "aegis-native",
        include_str!("../../../themes/aegis-native/theme.toml"),
    ),
    (
        "graphite",
        include_str!("../../../themes/graphite/theme.toml"),
    ),
];

pub fn builtin_toml(name: &str) -> Option<&'static str> {
    BUILTIN_THEMES
        .iter()
        .find_map(|&(id, toml)| (id == name).then_some(toml))
}

pub fn load_builtin(name: &str) -> Option<Theme> {
    let text = builtin_toml(name)?;
    let (dark, light) = parse_colors(text).ok()?;
    Some(Theme {
        name: name.to_string(),
        dark,
        light,
        icons: HashMap::new(),
    })
}

/// Built-in themes plus any user theme folders in `<settings folder>\themes`, sorted by name.
pub fn list() -> Vec<String> {
    let mut v: Vec<String> = BUILTIN_THEMES
        .iter()
        .map(|&(id, _)| id.to_string())
        .collect();
    if let Some(d) = dir().filter(|d| is_plain_dir_nofollow(d)) {
        for name in std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| is_plain_dir_nofollow(&e.path()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| is_safe_theme_name(name))
        {
            if !v
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&name))
            {
                v.push(name);
            }
        }
    }
    v.sort_by_key(|s| s.to_lowercase());
    v
}

/// Rejects UNC/SMB paths, URLs, separators, drive prefixes, NUL/control characters,
/// reserved Windows device names, trailing dots/spaces, and traversal tokens in theme names.
pub fn is_safe_theme_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= 128
        && name == name.trim()
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.ends_with('.')
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.chars().any(|c| c.is_control())
        && !is_reserved_windows_name(name)
        && !lower.starts_with("file://")
        && !lower.starts_with(r"\\?\unc\")
}

/// The theme in use (`""`: none). Called when the settings change.
/// Prefers a valid custom user folder in `<settings folder>\themes\<name>`, falling back to
/// compiled-in [`BUILTIN_THEMES`] with zero disk I/O.
pub fn set(name: &str) {
    let now = CURRENT
        .read()
        .ok()
        .and_then(|c| c.as_ref().map(|t| t.name.clone()))
        .unwrap_or_default();
    if now == name && !name.is_empty() {
        return;
    }
    let one_name = is_safe_theme_name(name);
    let theme = one_name
        .then(|| {
            let from_disk = dir()
                .filter(|d| is_plain_dir_nofollow(d))
                .map(|d| d.join(name))
                .filter(|p| is_plain_dir_nofollow(p))
                .filter(|p| rf_win::drives::validate_local_disk_path(&p.to_string_lossy()).is_ok())
                .map(|p| load(&p, name))
                .filter(|t| !t.dark.is_empty() || !t.light.is_empty() || !t.icons.is_empty());
            from_disk.or_else(|| load_builtin(name))
        })
        .flatten()
        .map(Arc::new);
    if let Ok(mut c) = CURRENT.write() {
        *c = theme;
    }
}

fn current() -> Option<Arc<Theme>> {
    CURRENT.read().ok()?.clone()
}

/// Reads a theme folder safely without following symlinks/reparse points or blocking on FIFOs.
/// Colours that cannot be read are left out and logged.
pub fn load(folder: &Path, name: &str) -> Theme {
    let mut t = Theme {
        name: name.to_string(),
        ..Default::default()
    };
    if !is_plain_dir_nofollow(folder) {
        log::warn!(
            "theme {name}: theme folder is missing, not a directory, or a symlink/reparse point; skipped"
        );
        return t;
    }
    let file = folder.join("theme.toml");
    if std::fs::symlink_metadata(&file).is_ok()
        && rf_win::drives::validate_local_disk_path(&file.to_string_lossy()).is_err()
    {
        log::warn!("theme {name}: theme.toml failed local-disk validation; skipped");
        return t;
    }
    match rf_core::sec::read_regular_to_vec_nofollow(&file, Some(MAX_THEME_TOML_BYTES)) {
        Ok(bytes) => match toml_text(&bytes) {
            Some(text) => match parse_colors(&text) {
                Ok((dark, light)) => (t.dark, t.light) = (dark, light),
                Err(e) => log::warn!("theme {name}: theme.toml: {e}"),
            },
            None => log::warn!(
                "theme {name}: theme.toml is not UTF-8 or UTF-16 text; its colours are not used"
            ),
        },
        // (a theme of icons only has no theme.toml)
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => log::warn!("theme {name}: theme.toml: {e}"),
    }
    let icons_dir = folder.join("icons");
    match std::fs::symlink_metadata(&icons_dir) {
        Ok(_) => {
            if !is_plain_dir_nofollow(&icons_dir) {
                log::warn!(
                    "theme {name}: icons directory is a symlink/reparse point or not a directory; skipped"
                );
                return t;
            }
            if rf_win::drives::validate_local_disk_path(&icons_dir.to_string_lossy()).is_err() {
                log::warn!("theme {name}: icons directory failed local-disk validation; skipped");
                return t;
            }
        }
        Err(_) => return t,
    }
    for e in std::fs::read_dir(icons_dir).into_iter().flatten().flatten() {
        let p = e.path();
        if !is_plain_file_nofollow(&p) {
            log::warn!(
                "theme {name}: skipping symlink/non-regular icon '{}'",
                p.display()
            );
            continue;
        }
        if rf_win::drives::validate_local_disk_path(&p.to_string_lossy()).is_err() {
            log::warn!("theme {name}: skipping non-local icon '{}'", p.display());
            continue;
        }
        let ext = p
            .extension()
            .map(|x| x.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let Some(stem) = p.file_stem().map(|s| s.to_string_lossy().to_lowercase()) else {
            continue;
        };
        if ICON_EXTS.contains(&ext.as_str()) {
            // (one picture per name: an .svg is preferred, then a .png)
            let better = |old: &PathBuf| {
                rank(&ext)
                    < rank(
                        &old.extension()
                            .map(|x| x.to_string_lossy().to_lowercase())
                            .unwrap_or_default(),
                    )
            };
            if t.icons.get(&stem).is_none_or(better) {
                t.icons.insert(stem, p);
            }
        }
    }
    // what was found, in the log, so that a theme that "does nothing" says why (issue 997: "Nothing is written to rustyfiles.log")
    log::info!(target: "rustyfiles::start", "theme {name}: {} dark and {} light colours, {} icons", t.dark.len(), t.light.len(), t.icons.len());
    t
}

/// The text of a theme file: UTF-8, or UTF-16 with its byte order mark, which Windows PowerShell's `>` writes. A byte order mark
/// is dropped. Issue 997: a theme.toml written that way was read as no file at all, without a word in the log. Pure.
pub(crate) fn toml_text(bytes: &[u8]) -> Option<String> {
    let units = |be: bool| {
        bytes[2..]
            .chunks_exact(2)
            .map(|c| {
                if be {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    u16::from_le_bytes([c[0], c[1]])
                }
            })
            .collect::<Vec<u16>>()
    };
    match bytes {
        [0xFF, 0xFE, ..] => String::from_utf16(&units(false)).ok(),
        [0xFE, 0xFF, ..] => String::from_utf16(&units(true)).ok(),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        _ => String::from_utf8(bytes.to_vec()).ok(),
    }
}

fn rank(ext: &str) -> usize {
    ICON_EXTS
        .iter()
        .position(|e| *e == ext)
        .map_or(usize::MAX, |i| [1, 0, 2][i])
}

/// `[dark]` and `[light]` of a `theme.toml`. Pure.
pub fn parse_colors(text: &str) -> Result<(Vec<(String, Hsla)>, Vec<(String, Hsla)>), String> {
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let part = |key: &str| -> Vec<(String, Hsla)> {
        let Some(toml::Value::Table(t)) = table.get(key) else {
            return Vec::new();
        };
        t.iter()
            .filter(|(k, _)| {
                let known = COLOR_KEYS.contains(&k.as_str());
                if !known {
                    log::warn!("theme: {key}.{k} is no colour key of the palette (docs/themes.md lists them)");
                }
                known
            })
            .filter_map(|(k, v)| match v.as_str().and_then(parse_hex) {
                Some(c) => Some((k.clone(), c)),
                None => {
                    log::warn!("theme: {key}.{k} is no #RRGGBB colour");
                    None
                }
            })
            .collect()
    };
    Ok((part("dark"), part("light")))
}

/// `#RRGGBB` or `#RRGGBBAA`. Pure.
pub fn parse_hex(s: &str) -> Option<Hsla> {
    let h = s.trim().strip_prefix('#')?;
    let v = u32::from_str_radix(h, 16).ok()?;
    match h.len() {
        6 => Some(gpui_kit::rgb(v).into()),
        8 => Some(gpui_kit::rgba(v).into()),
        _ => None,
    }
}

/// Puts the theme's colours over a palette (its dark or light set, as the palette is).
pub fn apply(p: &mut Palette) {
    let Some(t) = current() else { return };
    let set = if p.dark { &t.dark } else { &t.light };
    for (k, c) in set {
        if let Some(slot) = field(p, k) {
            *slot = *c;
        }
    }
}

fn field<'a>(p: &'a mut Palette, key: &str) -> Option<&'a mut Hsla> {
    Some(match key {
        "window_bg" => &mut p.window_bg,
        "titlebar_bg" => &mut p.titlebar_bg,
        "sidebar_bg" => &mut p.sidebar_bg,
        "content_bg" => &mut p.content_bg,
        "card_bg" => &mut p.card_bg,
        "bar_bg" => &mut p.bar_bg,
        "tile_bg" => &mut p.tile_bg,
        "tile_hover" => &mut p.tile_hover,
        "border" => &mut p.border,
        "divider" => &mut p.divider,
        "text" => &mut p.text,
        "text_secondary" => &mut p.text_secondary,
        "text_tertiary" => &mut p.text_tertiary,
        "accent" => &mut p.accent,
        "accent_text" => &mut p.accent_text,
        "hover" => &mut p.hover,
        "pressed" => &mut p.pressed,
        "selection" => &mut p.selection,
        "selection_border" => &mut p.selection_border,
        "tab_active" => &mut p.tab_active,
        "danger" => &mut p.danger,
        _ => return None,
    })
}

/// The theme's picture for an item: a folder's, its extension's, or (for a file without a picture of its own, such as a
/// program's) the theme's picture for every file.
pub fn icon_file(is_dir: bool, ext: &str, own_picture: bool) -> Option<PathBuf> {
    let t = current()?;
    pick_icon(&t.icons, is_dir, ext, own_picture)
}

/// [`icon_file`] for a given set of pictures. Pure.
fn pick_icon(
    icons: &HashMap<String, PathBuf>,
    is_dir: bool,
    ext: &str,
    own_picture: bool,
) -> Option<PathBuf> {
    if is_dir {
        return icons.get("folder").cloned();
    }
    let ext = ext.to_lowercase();
    if let Some(p) = icons.get(&ext).filter(|_| !ext.is_empty()) {
        return Some(p.clone());
    }
    (!own_picture).then(|| icons.get("file").cloned()).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue 997: a theme.toml saved as UTF-16 (Windows PowerShell's `>`) or with a UTF-8 byte order mark is read like a plain one.
    #[test]
    fn a_theme_file_in_utf16_or_with_a_byte_order_mark_is_read() {
        let text = "[dark]
accent = \"#4CC3FF\"
";
        let mut le = vec![0xFF, 0xFE];
        le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let mut be = vec![0xFE, 0xFF];
        be.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(text.as_bytes());
        for bytes in [le, be, bom, text.as_bytes().to_vec()] {
            let read = toml_text(&bytes).expect("read");
            assert_eq!(read, text);
            let (dark, _) = parse_colors(&read).unwrap();
            assert_eq!(dark.len(), 1);
        }
        assert!(
            toml_text(&[0xC3, 0x28]).is_none(),
            "bytes that are no text are refused, not read as an empty file"
        );
    }

    #[test]
    fn colours_are_read_by_the_palettes_names() {
        let (dark, light) = parse_colors("[dark]\naccent = \"#88C0D0\"\nwindow_bg = \"#2E3440CC\"\nnot_a_colour = \"#FFFFFF\"\ntext = \"blue\"\n[light]\naccent = \"#5E81AC\"\n").unwrap();
        let keys: Vec<&str> = dark.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            ["accent", "window_bg"],
            "unknown keys and colours that are no #RRGGBB are left out"
        );
        assert_eq!(light.len(), 1);
        assert!(
            (dark[1].1.a - 0.8).abs() < 0.01,
            "#RRGGBBAA keeps its alpha"
        );
        assert!(parse_colors("[dark\n").is_err());
    }

    #[test]
    fn a_program_keeps_its_own_icon_unless_its_extension_has_a_picture() {
        let icons: HashMap<String, PathBuf> = [
            ("folder", "f.svg"),
            ("file", "x.svg"),
            ("pdf", "pdf.png"),
            ("lnk", "lnk.svg"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), PathBuf::from(v)))
        .collect();
        assert_eq!(
            pick_icon(&icons, true, "", true),
            Some(PathBuf::from("f.svg"))
        );
        assert_eq!(
            pick_icon(&icons, false, "PDF", false),
            Some(PathBuf::from("pdf.png"))
        );
        assert_eq!(
            pick_icon(&icons, false, "txt", false),
            Some(PathBuf::from("x.svg")),
            "any other file"
        );
        assert_eq!(
            pick_icon(&icons, false, "exe", true),
            None,
            "a program's own icon stays"
        );
        assert_eq!(
            pick_icon(&icons, false, "lnk", true),
            Some(PathBuf::from("lnk.svg")),
            "unless its extension has a picture"
        );
    }

    #[test]
    fn theme_names_reject_unc_and_traversal() {
        assert!(is_safe_theme_name("nord-dark"));
        for bad in [
            "",
            ".",
            "..",
            r"\\host\share",
            "//host/share",
            r"\\?\UNC\host\share",
            "file://host/t",
            "C:\\theme",
            "a/b",
            "CON",
            "NUL.toml",
            "com1",
            "theme\0bad",
            "theme\nbad",
            " theme",
            "theme ",
            "theme.",
            "a..b",
        ] {
            assert!(!is_safe_theme_name(bad), "must reject theme name {bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn redteam_theme_load_refuses_symlinks_and_fifos() {
        let base = std::env::temp_dir().join(format!("rf-theme-redteam-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = base.join("outside");
        let theme_dir = base.join("mytheme");
        let icons_dir = theme_dir.join("icons");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&icons_dir).unwrap();

        let outside_toml = outside.join("theme.toml");
        std::fs::write(&outside_toml, "[dark]\naccent = \"#4CC3FF\"\n").unwrap();
        let outside_icon = outside.join("pdf.svg");
        std::fs::write(&outside_icon, b"<svg/>").unwrap();

        // Symlinked theme.toml and symlinked icon must both be ignored.
        std::os::unix::fs::symlink(&outside_toml, theme_dir.join("theme.toml")).unwrap();
        std::os::unix::fs::symlink(&outside_icon, icons_dir.join("pdf.svg")).unwrap();
        let loaded = load(&theme_dir, "mytheme");
        assert!(
            loaded.dark.is_empty(),
            "must not follow symlinked theme.toml"
        );
        assert!(loaded.icons.is_empty(), "must not accept symlinked icon");

        // Symlinked icons directory must be refused.
        std::fs::remove_dir_all(&icons_dir).unwrap();
        std::os::unix::fs::symlink(&outside, &icons_dir).unwrap();
        let loaded2 = load(&theme_dir, "mytheme");
        assert!(loaded2.icons.is_empty(), "must not follow symlinked icons/");

        // Symlinked theme folder itself must be refused.
        let sym_folder = base.join("sym-theme");
        std::os::unix::fs::symlink(&outside, &sym_folder).unwrap();
        let loaded3 = load(&sym_folder, "sym-theme");
        assert!(
            loaded3.dark.is_empty(),
            "must not follow symlinked theme folder"
        );

        // FIFO at theme.toml must not block.
        std::fs::remove_file(theme_dir.join("theme.toml")).unwrap();
        let fifo = theme_dir.join("theme.toml");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let loaded4 = load(&theme_dir, "mytheme");
        assert!(loaded4.dark.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    fn srgb_lin(c: f32) -> f64 {
        let c = f64::from(c.clamp(0.0, 1.0));
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }

    fn rel_lum(c: Hsla) -> f64 {
        let r: gpui_kit::Rgba = c.into();
        0.2126 * srgb_lin(r.r) + 0.7152 * srgb_lin(r.g) + 0.0722 * srgb_lin(r.b)
    }

    fn contrast_on(fg: Hsla, bg: Hsla) -> f64 {
        let fg_rgb: gpui_kit::Rgba = fg.into();
        let bg_rgb: gpui_kit::Rgba = bg.into();
        let a = fg_rgb.a.clamp(0.0, 1.0);
        let blended = gpui_kit::Rgba {
            r: fg_rgb.r * a + bg_rgb.r * (1.0 - a),
            g: fg_rgb.g * a + bg_rgb.g * (1.0 - a),
            b: fg_rgb.b * a + bg_rgb.b * (1.0 - a),
            a: 1.0,
        };
        let l1 = rel_lum(blended.into());
        let l2 = rel_lum(bg);
        (l1.max(l2) + 0.05) / (l1.min(l2) + 0.05)
    }

    fn composite_over(fg: Hsla, bg: Hsla) -> Hsla {
        let fg_rgb: gpui_kit::Rgba = fg.into();
        let bg_rgb: gpui_kit::Rgba = bg.into();
        let a = fg_rgb.a.clamp(0.0, 1.0);
        gpui_kit::Rgba {
            r: fg_rgb.r * a + bg_rgb.r * (1.0 - a),
            g: fg_rgb.g * a + bg_rgb.g * (1.0 - a),
            b: fg_rgb.b * a + bg_rgb.b * (1.0 - a),
            a: 1.0,
        }
        .into()
    }

    fn assert_theme_wcag_all_surfaces(id: &str, theme: &Theme) {
        let mut dark_p = Palette::dark();
        for (k, c) in &theme.dark {
            if let Some(slot) = field(&mut dark_p, k) {
                *slot = *c;
            }
        }
        let mut light_p = Palette::light();
        for (k, c) in &theme.light {
            if let Some(slot) = field(&mut light_p, k) {
                *slot = *c;
            }
        }

        for (label, p) in [("dark", &dark_p), ("light", &light_p)] {
            for (surf_name, raw_bg) in [
                ("window_bg", p.window_bg),
                ("titlebar_bg", p.titlebar_bg),
                ("sidebar_bg", p.sidebar_bg),
                ("content_bg", p.content_bg),
                ("card_bg", p.card_bg),
                ("bar_bg", p.bar_bg),
                ("tile_bg", p.tile_bg),
                ("tile_hover", p.tile_hover),
                ("tab_active", p.tab_active),
            ] {
                let bg = composite_over(raw_bg, p.window_bg);
                let c_text = contrast_on(p.text, bg);
                let c_sec = contrast_on(p.text_secondary, bg);
                let c_tert = contrast_on(p.text_tertiary, bg);
                assert!(
                    c_text >= 7.0,
                    "{id} [{label}] primary ink on {surf_name} must be >= 7:1 (AAA), got {c_text:.2}"
                );
                assert!(
                    c_sec >= 4.5,
                    "{id} [{label}] secondary ink on {surf_name} must be >= 4.5:1 (AA), got {c_sec:.2}"
                );
                assert!(
                    c_tert >= 4.5,
                    "{id} [{label}] tertiary ink on {surf_name} must be >= 4.5:1 (AA), got {c_tert:.2}"
                );
            }
            let c_acc_btn = contrast_on(p.accent_text, p.accent);
            assert!(
                c_acc_btn >= 4.5,
                "{id} [{label}] accent_text on accent must be >= 4.5:1 (AA), got {c_acc_btn:.2}"
            );
        }
    }

    #[test]
    fn builtin_aegis_themes_load_offline_and_meet_wcag_contrast_standards() {
        let available = list();
        assert!(available.iter().any(|t| t == "aegis-native"));
        assert!(available.iter().any(|t| t == "graphite"));

        for &(id, _) in BUILTIN_THEMES {
            let theme = load_builtin(id).expect("built-in theme must parse");
            assert!(!theme.dark.is_empty() && !theme.light.is_empty());
            assert_theme_wcag_all_surfaces(id, &theme);
        }

        // Also enforce WCAG contrast across all 16 first-party themes on disk (including sidebar_bg & tile_hover).
        let themes_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("themes");
        for id in [
            "aegis-native",
            "graphite",
            "deep-tide",
            "glacier",
            "charcoal",
            "ink",
            "vampire",
            "fjord",
            "paper",
            "sage",
            "onyx",
            "smoke",
            "espresso",
            "obsidian",
            "carbon",
            "storm",
        ] {
            let theme = load(&themes_root.join(id), id);
            assert!(!theme.dark.is_empty() && !theme.light.is_empty(), "{id}");
            assert_theme_wcag_all_surfaces(id, &theme);
        }
    }
}
