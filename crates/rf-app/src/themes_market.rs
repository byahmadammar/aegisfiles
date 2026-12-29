//! The themes of the Add-ons store: `themes.json` in rustyfiles' own repository lists themes (a `theme.toml` each, see `themes.rs` and
//! `docs/themes.md`), and one click brings one into the themes folder. Like the add-ons' list, nothing is downloaded until the user
//! clicks, and a file whose SHA-256 is not the listed one is not written.
//!
//! `RUSTYFILES_THEMES_MANIFEST` names another list (a URL, or a file path) for testing.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::addons::{FileRef, Maker};

pub const MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes.json";

/// A `theme.toml` is a few KB of colours: a download that goes past this is not one, and is stopped.
const MAX_FILE: u64 = 256 * 1024;
/// The theme list's size limit: the list is about 1.2 MB with its 1951 themes, so 8 MB leaves room to grow (it was read with the
/// add-on list's 1 MB and came out cut).
const MAX_LIST: u64 = 8 << 20;

#[derive(Clone, Debug, Deserialize)]
pub struct ThemeList {
    pub themes: Vec<ThemeInfo>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ThemeInfo {
    /// Becomes the folder's name in the themes folder: plain letters, digits, `-` and `_`.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub author: Option<String>,
    /// "rustyfiles" or "community" (missing: rustyfiles).
    #[serde(default)]
    pub by: Option<String>,
    /// "dark" or "light": the side the theme leads with, for the store's Dark / Light filter (missing: both).
    #[serde(default)]
    pub appearance: Option<String>,
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// Two or three `#RRGGBB` colours of the theme, drawn as its preview strip.
    #[serde(default)]
    pub colors: Vec<String>,
    /// The `theme.toml`.
    pub file: FileRef,
}

impl ThemeInfo {
    pub fn maker(&self) -> Maker {
        Maker::parse(self.by.as_deref())
    }
}

const TRUSTED_THEME_REPO_PREFIXES: &[&str] = &[
    "https://raw.githubusercontent.com/gelenmedya/rustyfiles/",
    "https://raw.githubusercontent.com/byahmadammar/aegisfiles/",
];

fn looks_like_uri_scheme(s: &str) -> bool {
    let t = s.trim();
    if t.contains("://") {
        return true;
    }
    let Some((scheme, _)) = t.split_once(':') else {
        return false;
    };
    // Single ASCII letter followed by `:` is a Windows drive path (`C:\...`), not a URI scheme.
    scheme.len() >= 2
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn has_clean_trusted_theme_path(url: &str, required_suffix: &str) -> bool {
    let u = url.trim();
    if u.is_empty()
        || !u.ends_with(required_suffix)
        || u.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '\\' | '@' | '?' | '#' | '%')
                || crate::rtl::is_bidi_format_control(c)
                || crate::rtl::is_hidden_spoof_format_control(c)
        })
    {
        return false;
    }
    let Some(rest) = TRUSTED_THEME_REPO_PREFIXES
        .iter()
        .find_map(|prefix| u.strip_prefix(prefix))
    else {
        return false;
    };
    !rest.is_empty()
        && rest.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

/// Validates that a remote theme manifest URL points strictly over HTTPS to an official repository
/// path ending in `/themes.json` with zero traversal, userinfo, query/fragment, or control characters.
pub fn is_trusted_remote_theme_manifest_url(url: &str) -> bool {
    has_clean_trusted_theme_path(url, "/themes.json")
}

/// Validates that a remote theme file URL points strictly over HTTPS to an official repository
/// path ending in `/theme.toml` with zero traversal, userinfo, query/fragment, or control characters.
pub fn is_trusted_remote_theme_file_url(url: &str) -> bool {
    has_clean_trusted_theme_path(url, "/theme.toml")
}

fn validate_fetched_theme_list(from: &str, list: ThemeList) -> Result<ThemeList, String> {
    if looks_like_uri_scheme(from) {
        for t in &list.themes {
            if !is_trusted_remote_theme_file_url(&t.file.url) {
                return Err(format!(
                    "refusing untrusted theme URL in remote manifest for {:?}",
                    t.id
                ));
            }
        }
    }
    Ok(list)
}

/// Reads the list (blocking: call it off the UI thread).
pub fn fetch_list() -> Result<ThemeList, String> {
    let from = std::env::var("RUSTYFILES_THEMES_MANIFEST")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| MANIFEST_URL.to_string());
    if looks_like_uri_scheme(&from) && !is_trusted_remote_theme_manifest_url(&from) {
        return Err("refusing untrusted remote theme manifest URL".into());
    }
    let parsed: ThemeList =
        serde_json::from_slice(&crate::addons::read_source_max(&from, MAX_LIST)?)
            .map_err(|e| e.to_string())?;
    validate_fetched_theme_list(&from, parsed)
}

/// Whether an id may become a folder name (it was read from a list on the internet).
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !crate::addons::is_reserved_windows_name(id)
}

fn ensure_not_symlink_or_reparse(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || rf_core::sec::is_symlink_or_reparse(path).unwrap_or(true)
            {
                return Err(format!(
                    "refusing symlink/reparse point at {label} '{}'",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn ensure_tree_has_no_symlinks(root: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || rf_core::sec::is_symlink_or_reparse(root).unwrap_or(true)
    {
        return Err(format!(
            "refusing non-directory or symlink/reparse point '{}'",
            root.display()
        ));
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let p = entry.path();
            let em = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            if em.file_type().is_symlink()
                || rf_core::sec::is_symlink_or_reparse(&p).unwrap_or(true)
            {
                return Err(format!(
                    "refusing symlink/reparse point inside theme folder '{}'",
                    p.display()
                ));
            }
            if em.is_dir() {
                stack.push(p);
            }
        }
    }
    Ok(())
}

/// Whether the theme `id` is in the themes folder `root`.
pub fn installed_in(root: &Path, id: &str) -> bool {
    if !valid_id(id) {
        return false;
    }
    let folder = root.join(id);
    let toml = folder.join("theme.toml");
    std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && !rf_core::sec::is_symlink_or_reparse(&folder).unwrap_or(true)
        && std::fs::symlink_metadata(&toml)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        && !rf_core::sec::is_symlink_or_reparse(&toml).unwrap_or(true)
}

/// [`installed_in`] for the user's themes folder.
pub fn installed(id: &str) -> bool {
    crate::themes::dir().is_some_and(|d| installed_in(&d, id))
}

/// Brings `info`'s `theme.toml` into `<root>\<id>\`: downloaded into an unpredictable `create_new`
/// temp file, verified in constant time against the list's strict 64-hex SHA-256 (and re-verified
/// on the exact bytes read via `O_NOFOLLOW`), parsed as a theme, and atomically written. Blocking.
pub fn install_in(
    root: &Path,
    info: &ThemeInfo,
    cancelled: &dyn Fn() -> bool,
) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};

    if !valid_id(&info.id) {
        return Err(format!(
            "the list names a theme id that is no plain name: {:?}",
            info.id
        ));
    }
    if looks_like_uri_scheme(&info.file.url) && !is_trusted_remote_theme_file_url(&info.file.url) {
        return Err("refusing untrusted remote theme URL".into());
    }
    let Some(expected_sha) = rf_core::sec::decode_sha256_hex(&info.file.sha256) else {
        return Err(
            "the list carries an invalid SHA-256 digest for the theme: it was not installed".into(),
        );
    };
    ensure_not_symlink_or_reparse(root, "themes root")?;
    std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    ensure_not_symlink_or_reparse(root, "themes root")?;

    let seen = std::cell::Cell::new(0u64);
    let got = crate::addons::download_to_unique_temp(
        root,
        &format!("theme-{}", info.id),
        &info.file.url,
        0,
        &|n| seen.set(n),
        &|| cancelled() || seen.get() > MAX_FILE,
    );
    let (tmp, stream_sha) = match got {
        Ok(res) => res,
        Err(e) => {
            return Err(if e == "cancelled" && seen.get() > MAX_FILE {
                "the file is far larger than a theme file: it was not installed".to_string()
            } else {
                e
            });
        }
    };
    let result = (|| -> Result<PathBuf, String> {
        if seen.get() > MAX_FILE {
            return Err(
                "the file is far larger than a theme file: it was not installed".to_string(),
            );
        }
        if !rf_core::sec::ct_eq_bytes(&stream_sha, &expected_sha) {
            return Err("the download is not the file the list names (its SHA-256 differs): it was not installed".to_string());
        }
        let bytes = rf_core::sec::read_regular_to_vec_nofollow(&tmp, Some(MAX_FILE))
            .map_err(|e| e.to_string())?;
        // Re-verify the exact bytes loaded into memory so no TOCTOU swap between download and read can slip through.
        let mem_sha: [u8; 32] = Sha256::digest(&bytes).into();
        if !rf_core::sec::ct_eq_bytes(&mem_sha, &expected_sha) {
            return Err("the download is not the file the list names (its SHA-256 differs): it was not installed".to_string());
        }
        let text = crate::themes::toml_text(&bytes).ok_or("theme.toml is not text")?;
        let (dark, light) = crate::themes::parse_colors(&text)?;
        if dark.is_empty() && light.is_empty() {
            return Err("theme.toml has no colour of the palette".to_string());
        }
        let folder = root.join(&info.id);
        ensure_not_symlink_or_reparse(&folder, "theme folder")?;
        std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        ensure_not_symlink_or_reparse(&folder, "theme folder")?;
        rf_core::sec::atomic_write_bytes_nofollow(&folder.join("theme.toml"), &bytes)
            .map_err(|e| e.to_string())?;
        Ok(folder)
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Removes the theme folder `id` from `root`, refusing symlinks/reparse points. Blocking.
pub fn remove_in(root: &Path, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err("no such theme".into());
    }
    let folder = root.join(id);
    match std::fs::symlink_metadata(&folder) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", folder.display())),
    }
    ensure_tree_has_no_symlinks(&folder)?;
    std::fs::remove_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let _ = rf_core::sec::sync_parent_dir(&folder);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha_of(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn repo_root() -> PathBuf {
        std::env::var_os("RUSTYFILES_TEST_REPO_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rf-themes-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn who_made_a_theme_defaults_to_rustyfiles() {
        let list: ThemeList = serde_json::from_str(
            r##"{"themes":[{"id":"a","name":"A","version":"1","file":{"url":"u","sha256":"s"}},
                          {"id":"b","name":"B","version":"1","by":"community","author":"chip","colors":["#000000","#ffffff"],"file":{"url":"u","sha256":"s"}}]}"##,
        )
        .unwrap();
        assert_eq!(list.themes[0].maker(), Maker::Rustyfiles);
        assert_eq!(list.themes[1].maker(), Maker::Community);
        assert_eq!(list.themes[1].author.as_deref(), Some("chip"));
        assert_eq!(list.themes[1].colors.len(), 2);
    }

    /// Every theme the list names is in the repository, and the SHA-256 in the list is that file's. The hashes must be written
    /// again whenever a theme file changes (`Get-FileHash -Algorithm SHA256 themes\<id>\theme.toml`).
    #[test]
    fn every_listed_theme_is_in_the_repository_with_its_sha256() {
        let bytes = std::fs::read(repo_root().join("themes.json")).unwrap();
        assert!(
            (bytes.len() as u64) < MAX_LIST / 2,
            "the list nears the size the app reads: raise MAX_LIST"
        );
        let list: ThemeList = serde_json::from_slice(&bytes).unwrap();
        assert!(!list.themes.is_empty());
        for t in &list.themes {
            assert!(valid_id(&t.id), "{}", t.id);
            // (ours sit in themes\<id>, the community's converted ones in themes\zed\<id>)
            let rel = if t.maker() == Maker::Community {
                format!("zed/{}", t.id)
            } else {
                t.id.clone()
            };
            assert_eq!(
                t.file.url,
                format!(
                    "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/{rel}/theme.toml"
                )
            );
            assert!(
                t.appearance
                    .as_deref()
                    .is_none_or(|a| a == "dark" || a == "light"),
                "{}: appearance",
                t.id
            );
            let bytes = std::fs::read(repo_root().join("themes").join(&rel).join("theme.toml"))
                .unwrap_or_else(|e| panic!("{}: {e}", t.id));
            assert_eq!(
                sha_of(&bytes),
                t.file.sha256,
                "{}: the list's SHA-256 is not the file's",
                t.id
            );
            let (dark, light) =
                crate::themes::parse_colors(&crate::themes::toml_text(&bytes).unwrap()).unwrap();
            assert!(
                !dark.is_empty() && !light.is_empty(),
                "{}: both tables",
                t.id
            );
            assert!(
                (2..=3).contains(&t.colors.len()),
                "{}: the preview strip",
                t.id
            );
            assert!(
                t.colors
                    .iter()
                    .all(|c| crate::themes::parse_hex(c).is_some()),
                "{}",
                t.id
            );
        }
    }

    /// A community theme is somebody else's work: its licence travels with it (a LICENSE next to its theme.toml), with where it came
    /// from, and the list names its author.
    #[test]
    fn every_community_theme_has_its_licence_and_source_next_to_it() {
        let list: ThemeList =
            serde_json::from_slice(&std::fs::read(repo_root().join("themes.json")).unwrap())
                .unwrap();
        for t in list.themes.iter().filter(|t| t.maker() == Maker::Community) {
            let dir = repo_root().join("themes").join("zed").join(&t.id);
            let lic = std::fs::read_to_string(dir.join("LICENSE"))
                .unwrap_or_else(|e| panic!("{}: no LICENSE: {e}", t.id));
            assert!(
                lic.to_lowercase().contains("permission is hereby granted"),
                "{}: LICENSE is not the MIT text",
                t.id
            );
            assert!(dir.join("SOURCE.txt").is_file(), "{}: no SOURCE.txt", t.id);
            assert!(
                t.author.as_deref().is_some_and(|a| !a.trim().is_empty()),
                "{}: no author",
                t.id
            );
        }
    }

    #[test]
    fn a_theme_is_installed_only_when_its_sha256_is_right_and_removed_whole() {
        let base = scratch("install");
        let src = base.join("src.toml");
        std::fs::write(&src, "[dark]\naccent = \"#3DD6C6\"\n").unwrap();
        let bytes = std::fs::read(&src).unwrap();
        let root = base.join("themes");
        let mut info = ThemeInfo {
            id: "demo".into(),
            name: "Demo".into(),
            author: None,
            by: None,
            appearance: None,
            version: "1".into(),
            description: String::new(),
            colors: vec![],
            file: FileRef {
                url: src.display().to_string(),
                sha256: "00".repeat(32),
                size: 0,
            },
        };
        let err = install_in(&root, &info, &|| false).unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        assert!(
            !installed_in(&root, "demo"),
            "nothing is written from a wrong file"
        );
        assert!(
            !root.join(".demo.download").exists(),
            "and nothing is left over"
        );
        info.file.sha256 = sha_of(&bytes).to_uppercase();
        let folder = install_in(&root, &info, &|| false).unwrap();
        assert_eq!(std::fs::read(folder.join("theme.toml")).unwrap(), bytes);
        assert!(installed_in(&root, "demo"));
        remove_in(&root, "demo").unwrap();
        assert!(!installed_in(&root, "demo"));
        // a file that is no theme is refused even when it is the listed one
        std::fs::write(&src, "this is not toml [").unwrap();
        info.file.sha256 = sha_of(&std::fs::read(&src).unwrap());
        assert!(install_in(&root, &info, &|| false).is_err());
        assert!(!installed_in(&root, "demo"));
        // an id that climbs out of the folder is refused
        info.id = "..".into();
        assert!(install_in(&root, &info, &|| false).is_err());
        assert!(remove_in(&root, r"..\x").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn redteam_themes_market_rejects_reserved_ids_and_malformed_sha256() {
        for bad in ["", ".", "..", "CON", "NUL", "com1", "lpt9", "a/b", "a\0b"] {
            assert!(!valid_id(bad), "must reject theme id {bad:?}");
        }
        let base = scratch("redteam-sha");
        let src = base.join("src.toml");
        std::fs::write(&src, "[dark]\naccent = \"#3DD6C6\"\n").unwrap();
        let good_sha = sha_of(&std::fs::read(&src).unwrap());
        let root = base.join("themes");

        for bad_sha in [
            String::new(),
            " ".repeat(64),
            format!(" {good_sha}"),
            format!("{good_sha}\n"),
            good_sha[..63].to_string(),
        ] {
            let info = ThemeInfo {
                id: "demo".into(),
                name: "Demo".into(),
                author: None,
                by: None,
                appearance: None,
                version: "1".into(),
                description: String::new(),
                colors: vec![],
                file: FileRef {
                    url: src.display().to_string(),
                    sha256: bad_sha,
                    size: 0,
                },
            };
            assert!(install_in(&root, &info, &|| false).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn redteam_themes_market_resists_symlink_download_trap_and_remove_escape() {
        let base = scratch("redteam-sym");
        let outside = base.join("outside");
        let root = base.join("themes");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, b"UNTOUCHED").unwrap();

        let src = base.join("src.toml");
        std::fs::write(&src, "[dark]\naccent = \"#3DD6C6\"\n").unwrap();
        let good_sha = sha_of(&std::fs::read(&src).unwrap());

        // 1. Pre-planted predictable `.demo.download` symlink must NOT be followed or clobber victim.
        std::os::unix::fs::symlink(&victim, root.join(".demo.download")).unwrap();
        let info = ThemeInfo {
            id: "demo".into(),
            name: "Demo".into(),
            author: None,
            by: None,
            appearance: None,
            version: "1".into(),
            description: String::new(),
            colors: vec![],
            file: FileRef {
                url: src.display().to_string(),
                sha256: good_sha,
                size: 0,
            },
        };
        assert!(install_in(&root, &info, &|| false).is_ok());
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");

        // 2. Symlink at destination theme.toml must be refused without overwriting victim.
        std::fs::remove_file(root.join("demo").join("theme.toml")).unwrap();
        std::os::unix::fs::symlink(&victim, root.join("demo").join("theme.toml")).unwrap();
        assert!(install_in(&root, &info, &|| false).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");

        // 3. Symlinked theme folder must be refused by remove_in (outside dir untouched).
        std::os::unix::fs::symlink(&outside, root.join("escaped")).unwrap();
        assert!(remove_in(&root, "escaped").is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn redteam_themes_market_rejects_untrusted_remote_urls_and_smuggled_local_paths() {
        assert!(is_trusted_remote_theme_manifest_url(MANIFEST_URL));
        assert!(is_trusted_remote_theme_manifest_url(
            "https://raw.githubusercontent.com/byahmadammar/aegisfiles/main/themes.json"
        ));
        assert!(is_trusted_remote_theme_file_url(
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/graphite/theme.toml"
        ));
        assert!(is_trusted_remote_theme_file_url(
            "https://raw.githubusercontent.com/byahmadammar/aegisfiles/main/themes/aegis-native/theme.toml"
        ));

        let shipped: ThemeList =
            serde_json::from_slice(include_bytes!("../../../themes.json")).unwrap();
        for t in &shipped.themes {
            assert!(
                is_trusted_remote_theme_file_url(&t.file.url),
                "shipped theme URL must satisfy strict segment allowlist: {}",
                t.file.url
            );
        }

        let bad_urls = [
            "http://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/graphite/theme.toml",
            "https://127.0.0.1:8080/themes/graphite/theme.toml",
            "https://169.254.169.254/latest/meta-data/theme.toml",
            "https://evil.example.com/gelenmedya/rustyfiles/main/themes/graphite/theme.toml",
            "https://raw.githubusercontent.com@evil.example/gelenmedya/rustyfiles/main/themes/x/theme.toml",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/../secrets/theme.toml",
            "https://raw.githubusercontent.com/byahmadammar/aegisfiles/%2e%2e/%2e%2e/attacker/evil/main/themes.json",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/%2e%2e/%2e%2e/attacker/evil/main/theme.toml",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/..%2f..%2fattacker/theme.toml",
            "https://raw.githubusercontent.com/byahmadammar/aegisfiles/main/%2e%2e/themes.json",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/\u{FEFF}graphite/theme.toml",
            "https://raw.githubusercontent.com/byahmadammar/aegisfiles/main/\u{FEFF}themes.json",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/\u{206A}x/theme.toml",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/\u{FFF9}x\u{FFFB}/theme.toml",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/x/theme.toml?track=1",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/x/theme.toml#frag",
            "https://raw.githubusercontent.com/gelenmedya/rustyfiles/main/themes/x/evil.exe",
            "file:///C:/Windows/win.ini",
            "file://attacker/share/theme.toml",
            "smb://attacker/share/theme.toml",
            "ftp://attacker/theme.toml",
            "ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=?\"",
            "javascript:alert(1)",
            "search-ms:query=evil&crumb=location:\\\\attacker\\share",
        ];

        let base = scratch("redteam-urls");
        let root = base.join("themes");
        let valid_sha = "ab".repeat(32);

        for bad in bad_urls {
            assert!(
                !is_trusted_remote_theme_file_url(bad),
                "must reject untrusted theme file URL {bad:?}"
            );
            assert!(
                !is_trusted_remote_theme_manifest_url(bad),
                "must reject untrusted manifest URL {bad:?}"
            );
            let info = ThemeInfo {
                id: "demo".into(),
                name: "Demo".into(),
                author: None,
                by: None,
                appearance: None,
                version: "1".into(),
                description: String::new(),
                colors: vec![],
                file: FileRef {
                    url: bad.to_string(),
                    sha256: valid_sha.clone(),
                    size: 0,
                },
            };
            let err = install_in(&root, &info, &|| false).unwrap_err();
            assert!(
                err.contains("untrusted"),
                "expected untrusted URL rejection for {bad:?}, got {err:?}"
            );
        }
        assert!(
            !root.exists(),
            "refused remote URLs must not even create the themes directory"
        );

        // Remote manifest smuggling a local disk path `C:\Windows\win.ini` or `/etc/passwd` must fail closed.
        for smuggled_local in [
            r"C:\Windows\win.ini",
            "/etc/passwd",
            r"\\attacker\share\theme.toml",
        ] {
            let list = ThemeList {
                themes: vec![ThemeInfo {
                    id: "smuggled".into(),
                    name: "Smuggled".into(),
                    author: None,
                    by: None,
                    appearance: None,
                    version: "1".into(),
                    description: String::new(),
                    colors: vec![],
                    file: FileRef {
                        url: smuggled_local.to_string(),
                        sha256: valid_sha.clone(),
                        size: 0,
                    },
                }],
            };
            assert!(
                validate_fetched_theme_list(MANIFEST_URL, list).is_err(),
                "remote manifest must not smuggle local/UNC path {smuggled_local:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
