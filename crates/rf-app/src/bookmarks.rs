//! A bookmarks bar as browsers have one, under the address bar (Settings › Appearance › "Bookmarks bar", issue 694). A bookmark is a folder or a file of this PC, or a web address; bookmarks can be grouped in folders, which open
//! as menus. The bar is kept in `bookmarks.json` beside `settings.toml`, and it is imported from and exported to the Netscape bookmark
//! file that browsers write (Chrome, Edge, Firefox) and that Clover, the tabs-for-Explorer extension, wrote too.

use std::path::{Path, PathBuf};

use gpui_kit::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Bookmark {
    /// A folder or a file (a path), or a web address.
    Link { name: String, target: String },
    /// A group of bookmarks: a menu on the bar.
    Folder {
        name: String,
        children: Vec<Bookmark>,
    },
}

impl Bookmark {
    pub fn name(&self) -> &str {
        match self {
            Bookmark::Link { name, .. } | Bookmark::Folder { name, .. } => name,
        }
    }

    /// The bookmark of a folder or file of this PC, under its own name.
    /// Redacts any embedded remote credentials before extracting the leaf name or storing `target`.
    pub fn for_path(path: &Path) -> Self {
        let raw = path.to_string_lossy();
        let target = rf_core::history::redact_credentials(&raw);
        let name = rf_core::history::display_name(path);
        Bookmark::Link { name, target }
    }

    fn redacted_at(&self, depth: usize) -> Self {
        if depth > MAX_HTML_DEPTH + 2 {
            return match self {
                Bookmark::Link { name, target } => Bookmark::Link {
                    name: rf_core::history::redact_credentials(name),
                    target: rf_core::history::redact_credentials(target),
                },
                Bookmark::Folder { name, .. } => Bookmark::Folder {
                    name: rf_core::history::redact_credentials(name),
                    children: Vec::new(),
                },
            };
        }
        match self {
            Bookmark::Link { name, target } => Bookmark::Link {
                name: rf_core::history::redact_credentials(name),
                target: rf_core::history::redact_credentials(target),
            },
            Bookmark::Folder { name, children } => Bookmark::Folder {
                name: rf_core::history::redact_credentials(name),
                children: children.iter().map(|c| c.redacted_at(depth + 1)).collect(),
            },
        }
    }
}

fn redact_list(list: &[Bookmark]) -> Vec<Bookmark> {
    list.iter().map(|b| b.redacted_at(0)).collect()
}

/// Where a link leads: a path of this PC, or (`None`) a web address for the browser.
pub fn local_path(target: &str) -> Option<PathBuf> {
    let t = target.trim();
    if t.contains('\0') {
        return None;
    }
    let b = t.as_bytes();
    let is_path =
        (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()) || t.starts_with("\\\\");
    is_path.then(|| PathBuf::from(t))
}

/// The bar's bookmarks, read from the file once and kept here while the app runs.
pub struct Bookmarks(pub Vec<Bookmark>);

impl Global for Bookmarks {}

fn file() -> Option<PathBuf> {
    crate::settings::app_dir().map(|d| d.join("bookmarks.json"))
}

/// The bar's bookmarks (read from the file the first time).
pub fn items(cx: &mut App) -> Vec<Bookmark> {
    if !cx.has_global::<Bookmarks>() {
        let read = file().map(|f| load_from(&f));
        cx.set_global(Bookmarks(read.unwrap_or_default()));
    }
    cx.global::<Bookmarks>().0.clone()
}

/// Maximum size accepted when loading `bookmarks.json` (16 MiB).
const MAX_BOOKMARKS_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum folder nesting depth in Netscape HTML import/export (guards against stack overflow).
const MAX_HTML_DEPTH: usize = 64;

static UNREADABLE_BOOKMARKS_PATHS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashSet<PathBuf>>,
> = std::sync::LazyLock::new(|| parking_lot::Mutex::new(std::collections::HashSet::new()));

fn check_existing_regular(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || rf_core::sec::is_symlink_or_reparse(path)?
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to access symlink or non-regular bookmarks file",
                ));
            }
            Ok(true)
        }
    }
}

fn read_regular_nofollow_retry(path: &Path) -> std::io::Result<String> {
    let mut last = None;
    for attempt in 0..3 {
        match rf_core::sec::read_regular_to_string_nofollow(path, Some(MAX_BOOKMARKS_BYTES)) {
            Ok(t) => return Ok(t),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::InvalidData
                        | std::io::ErrorKind::InvalidInput
                ) =>
            {
                return Err(e);
            }
            Err(e) => {
                last = Some(e);
                if attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(80));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("read failed")))
}

/// Reads bookmarks from `path`, distinguishing `NotFound`, corrupt data (`InvalidData`/bad JSON),
/// and transient/access failures (`PermissionDenied`, sharing violation, I/O error).
/// Never treats an unreadable existing file as a clean empty configuration (A11).
pub(crate) fn load_from(path: &Path) -> Vec<Bookmark> {
    match check_existing_regular(path) {
        Ok(false) => {
            UNREADABLE_BOOKMARKS_PATHS.lock().remove(path);
            return Vec::new();
        }
        Ok(true) => {}
        Err(e) => {
            log::warn!("bookmarks load refused {}: {e}", path.display());
            UNREADABLE_BOOKMARKS_PATHS.lock().insert(path.to_path_buf());
            return Vec::new();
        }
    }
    let text = match read_regular_nofollow_retry(path) {
        Ok(t) => {
            UNREADABLE_BOOKMARKS_PATHS.lock().remove(path);
            t
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            UNREADABLE_BOOKMARKS_PATHS.lock().remove(path);
            return Vec::new();
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            if rf_core::backup_corrupt_checked(path).is_ok() {
                UNREADABLE_BOOKMARKS_PATHS.lock().remove(path);
            } else {
                UNREADABLE_BOOKMARKS_PATHS.lock().insert(path.to_path_buf());
            }
            return Vec::new();
        }
        Err(e) => {
            log::warn!("bookmarks load unreadable {}: {e}", path.display());
            UNREADABLE_BOOKMARKS_PATHS.lock().insert(path.to_path_buf());
            return Vec::new();
        }
    };
    match serde_json::from_str::<Vec<Bookmark>>(text.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("bookmarks parse {}: {e}", path.display());
            if rf_core::backup_corrupt_checked(path).is_err() {
                UNREADABLE_BOOKMARKS_PATHS.lock().insert(path.to_path_buf());
            }
            Vec::new()
        }
    }
}

/// Atomically writes bookmarks to `path` via an unpredictable `create_new(true)` temp file,
/// `sync_all()`, atomic rename, and parent-directory sync.
/// Fail-closed (A11):
/// - Probes `symlink_metadata(path)` and refuses symlinks, reparse points, FIFOs, and directories.
/// - Refuses to overwrite existing unreadable/locked/access-denied files.
/// - Backs up corrupt files via `backup_corrupt_checked` and aborts if backup fails.
pub(crate) fn save_to(path: &Path, list: &[Bookmark]) -> std::io::Result<()> {
    if UNREADABLE_BOOKMARKS_PATHS.lock().contains(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "bookmarks file '{}' was unreadable when loaded; reload after restoring access before saving",
                path.display()
            ),
        ));
    }
    if check_existing_regular(path)? {
        match read_regular_nofollow_retry(path) {
            Ok(txt) => {
                if serde_json::from_str::<Vec<Bookmark>>(txt.trim_start_matches('\u{feff}'))
                    .is_err()
                {
                    rf_core::backup_corrupt_checked(path)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                rf_core::backup_corrupt_checked(path)?;
            }
            Err(e) => return Err(e),
        }
    }
    let safe = redact_list(list);
    let text = serde_json::to_string_pretty(&safe).map_err(std::io::Error::other)?;
    rf_core::sec::atomic_write_bytes_nofollow(path, text.as_bytes())
}
/// Changes the bar's bookmarks, writes them to the file (off this thread) and draws the windows again.
pub fn update(cx: &mut App, f: impl FnOnce(&mut Vec<Bookmark>)) {
    let mut list = items(cx);
    f(&mut list);
    let list = redact_list(&list);
    cx.set_global(Bookmarks(list.clone()));
    if let Some(path) = file() {
        // writes take turns, and a write that a newer change has already passed is skipped:
        // two quick changes must not land in the wrong order and bring the older list back
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        static LATEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mine = LATEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        std::thread::spawn(move || {
            let _turn = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if mine < LATEST.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if let Err(e) = save_to(&path, &list) {
                log::warn!("bookmarks save: {e}");
            }
        });
    }
    cx.refresh_windows();
}

// ---- The Netscape bookmark file ("bookmarks.html")

fn unescape(s: &str) -> String {
    s.trim()
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The value of attribute `name` in the text of a tag (`A HREF="…" ADD_DATE="…"`), whatever its case.
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let at = lower.find(&format!("{name}=\""))? + name.len() + 2;
    let end = tag[at..].find('"')? + at;
    Some(tag[at..end].to_string())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'A'..='Z'
            | 'a'..='z'
            | '0'..='9'
            | '-'
            | '_'
            | '.'
            | '~'
            | '/'
            | ':'
            | '('
            | ')'
            | '!'
            | '$'
            | '\''
            | '*'
            | ','
            | ';'
            | '='
            | '@'
            | '+' => out.push(c),
            _ => {
                let mut buf = [0u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
        }
    }
    out
}

/// A bookmark file's address as a link's target: `file:///E:/Juegos/Mi%20carpeta` is the path `E:\Juegos\Mi carpeta`.
fn target_of(href: &str) -> String {
    let h = href.trim();
    let raw = match h
        .strip_prefix("file:///")
        .or_else(|| h.strip_prefix("FILE:///"))
    {
        Some(rest) => percent_decode(rest).replace('/', "\\"),
        None => match h.strip_prefix("file://") {
            // a share: file://server/share
            Some(rest) => format!("\\\\{}", percent_decode(rest).replace('/', "\\")),
            None => h.to_string(),
        },
    };
    rf_core::history::redact_credentials(&raw.replace('\0', ""))
}

fn href_of(target: &str) -> String {
    match local_path(target) {
        Some(p) => {
            let s = p.to_string_lossy().replace('\\', "/");
            match s.strip_prefix("//") {
                Some(share) => format!("file://{}", percent_encode_path(share)),
                None => format!("file:///{}", percent_encode_path(&s)),
            }
        }
        None => target.to_string(),
    }
}

/// The bookmarks of a Netscape bookmark file. The bar is the folder the file marks as the toolbar's
/// (`PERSONAL_TOOLBAR_FOLDER="true"`), as browsers read it; whatever else the file has follows it, its folders as folders.
pub fn parse_html(text: &str) -> Vec<Bookmark> {
    let lower = text.to_ascii_lowercase();
    // open folders: (name, children, is the toolbar's)
    let mut stack: Vec<(String, Vec<Bookmark>, bool)> = vec![(String::new(), Vec::new(), false)];
    let mut header: Option<(String, bool)> = None;
    let mut toolbar: Option<Vec<Bookmark>> = None;
    let mut i = 0;
    while let Some(off) = lower[i..].find('<') {
        let start = i + off;
        let Some(len) = lower[start..].find('>') else {
            break;
        };
        let end = start + len;
        let tag = &lower[start + 1..end];
        let raw = &text[start + 1..end];
        i = end + 1;
        if tag.starts_with("h3") {
            let close = lower[i..].find("</h3>").map_or(i, |o| i + o);
            header = Some((
                rf_core::history::redact_credentials(&unescape(&text[i..close])),
                tag.contains("personal_toolbar_folder=\"true\""),
            ));
            i = close;
        } else if tag == "a" || tag.starts_with("a ") {
            let close = lower[i..].find("</a>").map_or(i, |o| i + o);
            let name = unescape(&text[i..close]);
            if let Some(href) = attr(raw, "href") {
                // (an address in the file is written as HTML: `&amp;` for `&`)
                let target = target_of(&unescape(&href));
                let name = if name.is_empty() {
                    target.clone()
                } else {
                    rf_core::history::redact_credentials(&name)
                };
                if let Some(top) = stack.last_mut() {
                    top.1.push(Bookmark::Link { name, target });
                }
            }
            i = close;
        } else if tag.starts_with("dl") {
            // a folder's list; the file's own outer list has no header
            let (name, is_toolbar) = header.take().unwrap_or_default();
            if stack.len() < MAX_HTML_DEPTH {
                stack.push((name, Vec::new(), is_toolbar));
            }
        } else if tag.starts_with("/dl") && stack.len() > 1 {
            let (name, children, is_toolbar) = stack.pop().unwrap_or_default();
            if is_toolbar && toolbar.is_none() {
                toolbar = Some(children);
            } else if name.is_empty() {
                // the outer list: its items are the root's
                if let Some(top) = stack.last_mut() {
                    top.1.extend(children);
                }
            } else if let Some(top) = stack.last_mut() {
                top.1.push(Bookmark::Folder { name, children });
            }
        }
    }
    // (a list left open at the end of the file counts as closed)
    while stack.len() > 1 {
        let (name, children, is_toolbar) = stack.pop().unwrap_or_default();
        if is_toolbar && toolbar.is_none() {
            toolbar = Some(children);
        } else if let Some(top) = stack.last_mut() {
            if name.is_empty() {
                top.1.extend(children);
            } else {
                top.1.push(Bookmark::Folder { name, children });
            }
        }
    }
    let rest = stack.pop().map(|s| s.1).unwrap_or_default();
    let mut out = toolbar.unwrap_or_default();
    out.extend(rest);
    out
}

/// The bar as a Netscape bookmark file, its bookmarks in the toolbar's folder: browsers (and Clover) read it back as their bar.
pub fn to_html(items: &[Bookmark]) -> String {
    fn write(out: &mut String, items: &[Bookmark], depth: usize) {
        if depth > MAX_HTML_DEPTH + 2 {
            return;
        }
        let pad = "    ".repeat(depth);
        for b in items {
            match b {
                Bookmark::Link { name, target } => {
                    out.push_str(&format!(
                        "{pad}<DT><A HREF=\"{}\">{}</A>\n",
                        escape(&href_of(target)),
                        escape(name)
                    ));
                }
                Bookmark::Folder { name, children } => {
                    out.push_str(&format!(
                        "{pad}<DT><H3>{}</H3>\n{pad}<DL><p>\n",
                        escape(name)
                    ));
                    write(out, children, depth + 1);
                    out.push_str(&format!("{pad}</DL><p>\n"));
                }
            }
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut out = String::from(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<!-- This is an automatically generated file.\n     It will be read and overwritten.\n     DO NOT EDIT! -->\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n",
    );
    out.push_str(&format!("    <DT><H3 ADD_DATE=\"{now}\" LAST_MODIFIED=\"{now}\" PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks</H3>\n    <DL><p>\n"));
    let safe = redact_list(items);
    write(&mut out, &safe, 2);
    out.push_str("    </DL><p>\n</DL><p>\n");
    out
}

#[cfg(test)]
mod tests {
    // (not `super::*`: GPUI's own `test` attribute would come with it and stand for the standard one)
    use super::{Bookmark, load_from, local_path, parse_html, save_to, to_html};

    const SAMPLE: &str = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3 ADD_DATE="1498714413" LAST_MODIFIED="1552072263" PERSONAL_TOOLBAR_FOLDER="true">Bookmarks</H3>
    <DL><p>
        <DT><A HREF="file:///D:/Projects/My%20Folder" ADD_DATE="1498714479" ICON="data:image/png;base64,AAAA">My Folder</A>
        <DT><H3>More</H3>
        <DL><p>
            <DT><A HREF="https://example.com/a?b=1&amp;c=2">Web &amp; more</A>
        </DL><p>
    </DL><p>
    <DT><A HREF="file:///C:/Tools">Tools</A>
</DL><p>
"#;

    #[test]
    fn reads_the_toolbar_folder_first_then_the_rest() {
        let items = parse_html(SAMPLE);
        assert_eq!(
            items,
            vec![
                Bookmark::Link {
                    name: "My Folder".into(),
                    target: r"D:\Projects\My Folder".into()
                },
                Bookmark::Folder {
                    name: "More".into(),
                    children: vec![Bookmark::Link {
                        name: "Web & more".into(),
                        target: "https://example.com/a?b=1&c=2".into()
                    }]
                },
                Bookmark::Link {
                    name: "Tools".into(),
                    target: r"C:\Tools".into()
                },
            ]
        );
    }

    /// A real bookmark file, when `BOOKMARKS_FILE` names one (a browser's export).
    #[test]
    fn reads_a_real_file() {
        let Some(path) = std::env::var_os("BOOKMARKS_FILE") else {
            eprintln!("[SKIPPED_ENV_FIXTURE: BOOKMARKS_FILE not set]");
            return;
        };
        let text = std::fs::read_to_string(path).unwrap();
        let items = parse_html(text.trim_start_matches('\u{feff}'));
        for b in &items {
            println!("{b:?}");
        }
        assert!(!items.is_empty());
        assert_eq!(parse_html(&to_html(&items)), items);
    }

    #[test]
    fn a03_reads_self_contained_bookmarks_html_file() {
        let dir =
            std::env::temp_dir().join(format!("rf-bookmarks-html-a03-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks_export.html");
        std::fs::write(&path, SAMPLE).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let items = parse_html(text.trim_start_matches('\u{feff}'));
        assert!(!items.is_empty());
        assert_eq!(parse_html(&to_html(&items)), items);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_file_is_kept_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("rf-bookmarks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks.json");

        // no file yet: an empty bar, and nothing set aside
        assert!(load_from(&path).is_empty());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        // a damaged file: an empty bar, but the file itself survives under its `.bozuk-` name
        std::fs::write(&path, "[{\"kind\":\"link\",\"name\":\"cut off\"").unwrap();
        assert!(load_from(&path).is_empty());
        assert!(!path.exists());
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(kept.len(), 1);
        assert!(
            kept[0]
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("bookmarks.json.bozuk-")
        );
        assert!(
            std::fs::read_to_string(&kept[0])
                .unwrap()
                .contains("cut off")
        );

        // saving after that writes a fresh file and leaves the kept copy alone
        let list = vec![Bookmark::Link {
            name: "Tools".into(),
            target: r"C:\Tools".into(),
        }];
        save_to(&path, &list).unwrap();
        assert_eq!(load_from(&path), list);
        assert!(kept[0].exists());
        // and no temporary file is left behind
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_what_it_reads_back() {
        let items = parse_html(SAMPLE);
        assert_eq!(parse_html(&to_html(&items)), items);
        assert!(to_html(&items).contains("file:///D:/Projects/My%20Folder"));
    }

    #[test]
    fn corrupt_bookmarks_json_is_backed_up_before_returning_empty() {
        let dir = std::env::temp_dir().join(format!("rf-bookmarks-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks.json");
        std::fs::write(&path, "{not valid json").unwrap();
        let loaded = super::load_from(&path);
        assert!(loaded.is_empty());
        assert!(!path.exists(), "corrupt file must be renamed aside");
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bozuk-"))
            .collect();
        assert_eq!(backups.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a11_save_aborts_if_corrupt_bookmarks_backup_fails() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir =
            std::env::temp_dir().join(format!("rf-bookmarks-a11-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks.json");
        std::fs::write(&path, "{CORRUPT-DATA}").unwrap();
        // Hold without FILE_SHARE_DELETE so rename/backup MUST fail.
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(
            super::save_to(&path, &[]).is_err(),
            "save must abort when corrupt backup fails"
        );
        drop(_lock);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{CORRUPT-DATA}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a11_v3_locked_bookmarks_preserved_and_recovered_after_unlock() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("rf-bookmarks-a11-v3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks.json");
        let original = vec![Bookmark::Link {
            name: "مشاريع".into(),
            target: r"C:\Projects".into(),
        }];
        super::save_to(&path, &original).unwrap();
        let original_bytes = std::fs::read(&path).unwrap();

        // Hold exclusive lock (share_mode = 0) simulating transient sharing violation.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .unwrap();

        // Unreadable existing file must NOT be treated as empty or backed up as corrupt,
        // and save_to must refuse to overwrite unknown existing data.
        let loaded_locked = super::load_from(&path);
        assert!(loaded_locked.is_empty());
        assert!(
            super::save_to(&path, &[]).is_err(),
            "save_to must refuse overwriting unreadable locked bookmarks.json"
        );
        let corrupt_backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bozuk-"))
            .collect();
        assert!(
            corrupt_backups.is_empty(),
            "sharing violation must never be backed up as corrupt JSON"
        );

        // Once lock is released, reload recovers the exact original bookmarks cleanly!
        drop(lock);
        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
        let recovered = super::load_from(&path);
        assert_eq!(recovered, original);
        // Subsequent save succeeds after clean recovery.
        super::save_to(&path, &original).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bookmarks_html_rejects_nul_and_deep_nesting_without_stack_overflow() {
        assert_eq!(local_path("C:\\Tools\0evil"), None);
        let nul_html = r#"<DL><A HREF="file:///C:/Tools%00evil">T</A></DL>"#;
        let parsed = parse_html(nul_html);
        assert_eq!(parsed.len(), 1);
        match &parsed[0] {
            Bookmark::Link { target, .. } => assert!(!target.contains('\0')),
            _ => panic!("expected link"),
        }

        // 5000 nested <DL> tags must not stack overflow in parse_html or to_html.
        let mut deep = String::new();
        for i in 0..5000 {
            deep.push_str(&format!("<DT><H3>F{i}</H3><DL>"));
        }
        deep.push_str(r#"<DT><A HREF="https://example.com">leaf</A>"#);
        let parsed_deep = parse_html(&deep);
        let rendered = to_html(&parsed_deep);
        assert!(rendered.contains("leaf"));
    }

    #[cfg(unix)]
    #[test]
    fn bookmarks_rejects_symlink_fifo_dir_and_predictable_tmp_clobber() {
        let dir = std::env::temp_dir().join(format!("rf-bookmarks-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.json");
        std::fs::write(&victim, b"[{\"kind\":\"link\",\"name\":\"Secret\",\"target\":\"C:\\\\S\"}]").unwrap();

        // 1. Symlink at target path must be refused on both load_from and save_to without touching victim.
        let link = dir.join("bookmarks_link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(load_from(&link).is_empty(), "load_from must not follow symlinks");
        assert!(save_to(&link, &[]).is_err(), "save_to must refuse symlinks");
        assert!(std::fs::read_to_string(&victim).unwrap().contains("Secret"));
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());

        // 2. Directory at target path must be refused.
        assert!(save_to(&dir, &[]).is_err());

        // 3. Pre-placed legacy predictable `.json.<pid>.<n>.tmp` symlinks must not be clobbered.
        let target = dir.join("bookmarks.json");
        for n in 0..=2 {
            let legacy_tmp = target.with_extension(format!("json.{}.{n}.tmp", std::process::id()));
            std::os::unix::fs::symlink(&victim, &legacy_tmp).unwrap();
        }
        let sample = vec![Bookmark::Link {
            name: "Safe".into(),
            target: r"C:\Safe".into(),
        }];
        save_to(&target, &sample).unwrap();
        assert!(std::fs::read_to_string(&victim).unwrap().contains("Secret"));
        assert_eq!(load_from(&target), sample);

        // 4. FIFO at target path must be rejected without hanging.
        let fifo = dir.join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());
        assert!(load_from(&fifo).is_empty());
        assert!(save_to(&fifo, &sample).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bookmark_for_path_and_save_redact_remote_credentials() {
        for raw in [
            "sftp://alice:TOP_SECRET_1@host.example/work/docs",
            "ftp://bob:pa/ss@host.example/share",
            "ftps://carol:SECR3T_2@host.example:990/drop",
            "ftpes://dave:SECR3T_3@host.example/in?password=QUERY_SECRET#FRAG_SECRET",
        ] {
            let b = Bookmark::for_path(std::path::Path::new(raw));
            match b {
                Bookmark::Link { name, target } => {
                    for secret in [
                        "TOP_SECRET_1",
                        "pa/ss",
                        "SECR3T_2",
                        "SECR3T_3",
                        "QUERY_SECRET",
                        "FRAG_SECRET",
                    ] {
                        assert!(!name.contains(secret), "name leaked {secret}: {name:?}");
                        assert!(
                            !target.contains(secret),
                            "target leaked {secret}: {target:?}"
                        );
                    }
                }
                _ => panic!("expected Bookmark::Link"),
            }
        }

        // `save_to` and `to_html` must also strip plaintext passwords even if constructed directly.
        let dir = std::env::temp_dir().join(format!("rf-bookmarks-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bookmarks.json");
        let raw_list = vec![Bookmark::Folder {
            name: "sftp://u:FOLDER_PASS@srv/team".into(),
            children: vec![Bookmark::Link {
                name: "ftp://u:LABEL_PASS@srv/files".into(),
                target: "sftp://u:LINK_PASS@srv/files".into(),
            }],
        }];
        save_to(&path, &raw_list).unwrap();
        let disk = std::fs::read_to_string(&path).unwrap();
        for secret in ["FOLDER_PASS", "LABEL_PASS", "LINK_PASS"] {
            assert!(!disk.contains(secret), "bookmarks.json leaked {secret}: {disk}");
        }
        let html = to_html(&raw_list);
        for secret in ["FOLDER_PASS", "LABEL_PASS", "LINK_PASS"] {
            assert!(!html.contains(secret), "to_html leaked {secret}: {html}");
        }
        let parsed = parse_html(
            r#"<DL><DT><H3>sftp://alice:HTML_H3_PASS@host/folder</H3><DL><DT><A HREF="sftp://alice:HTML_PASS@host/dir">sftp://alice:HTML_NAME_PASS@host/dir</A></DL></DL>"#,
        );
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("HTML_H3_PASS"));
        assert!(!serialized.contains("HTML_PASS"));
        assert!(!serialized.contains("HTML_NAME_PASS"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
