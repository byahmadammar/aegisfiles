//! rf-core: platform-independent model for rustyfiles (entries, sorting, filtering, navigation).

pub mod addrcmd;
pub mod cliphist;
pub mod dcjpeg;
pub mod entry;
pub mod filediff;
pub mod format;
pub mod freedesktop_trash;
pub mod history;
pub mod hotkey;
pub mod ical;
pub mod media_duration;
pub mod namefilter;
pub mod navtree;
pub mod openrules;
pub mod organize;
pub mod panecompare;
pub mod previewpane;
pub mod propcols;
pub mod recycle_bin;
pub mod rename;
pub mod shelf;
pub mod sort;
pub mod sortkeys;
pub mod tags;
pub mod thumbcache;
pub mod touched;
pub mod tr;
pub mod transfer;
pub mod treecompare;
pub mod treemap;

pub use entry::{Entry, EntryKind, attrs};
pub use history::{History, Location};
pub use sort::{SortDir, SortKey, SortSpec, SortThen};

#[cfg(windows)]
fn rename_no_replace(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lpexistingfilename: *const u16,
            lpnewfilename: *const u16,
            dwflags: u32,
        ) -> i32;
    }
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    let wide = |p: &std::path::Path| -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let s = wide(src);
    let d = wide(dst);
    if unsafe { MoveFileExW(s.as_ptr(), d.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
fn rename_no_replace(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dst) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination already exists",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::rename(src, dst),
        Err(e) => Err(e),
    }
}

/// Renames an unreadable settings/data file to `<name>.bozuk-<ms>-<pid>-<seq>` without overwriting
/// any existing backup. Fails closed (`Err`) if the rename fails so callers can abort overwriting
/// the corrupt file on disk (Codex A11).
pub fn backup_corrupt_checked(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base_name = path
        .file_name()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot back up path without a filename",
            )
        })?
        .to_os_string();
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    for attempt in 0..1024u32 {
        let mut name = base_name.clone();
        if attempt == 0 {
            name.push(format!(".bozuk-{ms}-{}-{seq}", std::process::id()));
        } else {
            name.push(format!(".bozuk-{ms}-{}-{seq}-{attempt}", std::process::id()));
        }
        let dest = path.with_file_name(name);
        if std::fs::symlink_metadata(&dest).is_ok() {
            continue;
        }
        match rename_no_replace(path, &dest) {
            Ok(()) => return Ok(dest),
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || matches!(e.raw_os_error(), Some(80 | 183)) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique corrupt backup path",
    ))
}

/// Best-effort wrapper around [`backup_corrupt_checked`] for read paths that do not overwrite `path`.
pub fn backup_corrupt(path: &std::path::Path) {
    let _ = backup_corrupt_checked(path);
}

/// Reads a small config file, retrying briefly on transient errors (antivirus / sync tools
/// holding it open) so a passing lock is not mistaken for a broken file.
pub fn read_config(path: &std::path::Path) -> std::io::Result<String> {
    let mut last = None;
    for attempt in 0..3 {
        match std::fs::read_to_string(path) {
            Ok(t) => return Ok(t),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::InvalidData =>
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
pub mod desktop;
pub mod textload;
pub mod wintags;
