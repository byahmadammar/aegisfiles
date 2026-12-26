//! What HyperDownload has finished: the "Finished" list of the Downloads page (`downloads_view.rs`). rustyfiles keeps it itself (the
//! add-on forgets a download once rustyfiles has taken its result), in `<local data>\hyperdownload-history.json`, newest first, at
//! most [`MAX`] entries. A download's card writes its entry when the file is complete (`hyperdownload::download_source`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// The most entries kept.
const MAX: usize = 500;

/// Maximum size accepted when loading `hyperdownload-history.json` (16 MiB).
const MAX_HISTORY_BYTES: u64 = 16 * 1024 * 1024;

/// Bumped at every change: a page that drew the list at another number reads it again.
static GENERATION: AtomicU64 = AtomicU64::new(1);
/// Serializes read-modify-write updates (`record` / `forget` / `clear`) across threads.
static IO_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// What the row shows: the file's name, or a torrent's name.
    pub name: String,
    /// The file, or a torrent's folder (or its single file).
    pub path: PathBuf,
    /// Its size in bytes when it finished.
    pub size: u64,
    /// Where it came from: the link, or the `.torrent` file (shown on hover).
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub torrent: bool,
    /// When it finished (milliseconds since 1970, UTC).
    pub finished_ms: i64,
}

fn file() -> Option<PathBuf> {
    crate::settings::local_data_dir().map(|d| d.join("hyperdownload-history.json"))
}

/// The list's change counter.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

pub(crate) fn load_from(path: &Path) -> Vec<Entry> {
    match rf_core::sec::read_regular_to_vec_nofollow(path, Some(MAX_HISTORY_BYTES)) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            log::warn!("hd_history load {}: {e}", path.display());
            Vec::new()
        }
    }
}

pub(crate) fn save_to(path: &Path, list: &[Entry]) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || rf_core::sec::is_symlink_or_reparse(path)?
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let bytes = serde_json::to_vec_pretty(list)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    rf_core::sec::atomic_write_bytes_nofollow(path, &bytes)
}

/// The entries, newest first.
pub fn load() -> Vec<Entry> {
    file().map(|f| load_from(&f)).unwrap_or_default()
}

fn save(list: &[Entry]) {
    let Some(f) = file() else { return };
    match save_to(&f, list) {
        Ok(()) => {
            GENERATION.fetch_add(1, Ordering::Relaxed);
        }
        Err(e) => {
            log::warn!("hd_history save {}: {e}", f.display());
        }
    }
}

/// `list` with `e` put first: an older entry for the same file goes, and the list keeps at most [`MAX`].
pub fn with_entry(mut list: Vec<Entry>, e: Entry) -> Vec<Entry> {
    list.retain(|o| o.path != e.path);
    list.insert(0, e);
    list.truncate(MAX);
    list
}

/// Adds a finished download.
pub fn record(e: Entry) {
    let _guard = IO_LOCK.lock();
    save(&with_entry(load(), e));
}

/// Takes one file off the list (the file itself stays).
pub fn forget(path: &Path) {
    let _guard = IO_LOCK.lock();
    let mut list = load();
    list.retain(|e| e.path != path);
    save(&list);
}

/// Empties the list (the files stay).
pub fn clear() {
    let _guard = IO_LOCK.lock();
    save(&[]);
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str, at: i64) -> Entry {
        Entry {
            name: path.into(),
            path: PathBuf::from(path),
            size: 1,
            source: String::new(),
            torrent: false,
            finished_ms: at,
        }
    }

    #[test]
    fn the_newest_comes_first_and_a_file_is_listed_once() {
        let list = with_entry(with_entry(Vec::new(), e("a", 1)), e("b", 2));
        assert_eq!(
            list.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        let list = with_entry(list, e("a", 3));
        assert_eq!(
            list.iter()
                .map(|x| (x.name.as_str(), x.finished_ms))
                .collect::<Vec<_>>(),
            [("a", 3), ("b", 2)]
        );
        let many = (0..MAX + 10).fold(Vec::new(), |l, i| {
            with_entry(l, e(&i.to_string(), i as i64))
        });
        assert_eq!(many.len(), MAX);
        assert_eq!(many[0].name, (MAX + 9).to_string());
    }

    #[test]
    fn save_to_and_load_from_roundtrip_and_reject_dir() {
        let dir = std::env::temp_dir().join(format!("rf-hd-hist-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hyperdownload-history.json");
        let list = vec![e("alpha.bin", 100), e("beta.bin", 50)];
        save_to(&file, &list).unwrap();
        assert_eq!(load_from(&file), list);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert!(save_to(&dir, &list).is_err());
        assert!(load_from(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn hd_history_rejects_symlink_fifo_and_predictable_tmp_clobber() {
        let dir = std::env::temp_dir().join(format!("rf-hd-hist-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.json");
        std::fs::write(&victim, b"[{\"name\":\"secret\",\"path\":\"/s\",\"size\":1,\"finished_ms\":1}]").unwrap();

        // 1. Symlink at target path must be refused on both load_from and save_to.
        let link = dir.join("history_link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(load_from(&link).is_empty(), "load_from must not follow symlinks");
        assert!(save_to(&link, &[e("x", 1)]).is_err(), "save_to must refuse symlinks");
        assert!(std::fs::read_to_string(&victim).unwrap().contains("secret"));

        // 2. Pre-placed legacy predictable `.json.tmp` symlink must not be clobbered.
        let target = dir.join("hyperdownload-history.json");
        let legacy_tmp = target.with_extension("json.tmp");
        std::os::unix::fs::symlink(&victim, &legacy_tmp).unwrap();
        save_to(&target, &[e("ok", 2)]).unwrap();
        assert!(std::fs::read_to_string(&victim).unwrap().contains("secret"));
        assert_eq!(load_from(&target), vec![e("ok", 2)]);

        // 3. FIFO must be rejected without blocking on load_from and save_to.
        let fifo = dir.join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());
        assert!(load_from(&fifo).is_empty());
        assert!(save_to(&fifo, &[e("x", 1)]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
