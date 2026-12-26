//! The folders the user went to, kept across runs (`%LOCALAPPDATA%\rustyfiles\folder_history.json`), so they can be found again
//! by a few letters: in the command palette (Ctrl+Shift+P, unless `palette_folder_history` is off) and in the folder-only search
//! (Ctrl+P, `SearchFolderHistory`). The sidebar's recent folders are the last of them ([`listed`]).
//!
//! A folder a tab lands on is recorded by [`record`]; the list is written a moment later on a worker, merged with what the file
//! holds by then, so two rustyfiles processes keep each other's visits. [`rank`] orders the list for what was typed.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rf_core::Location;
use serde::{Deserialize, Serialize};

/// How many folders are kept (the least recently visited go first).
const KEEP: usize = 500;
const FILE: &str = "folder_history.json";
/// Maximum size accepted when loading `folder_history.json` (16 MiB).
const MAX_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
/// A burst of visits is written once, this long after the first of them.
const SAVE_AFTER: Duration = Duration::from_secs(2);
/// A folder left within this time for one inside it was only on the way there: the sidebar does not list it.
const PASSING_MS: i64 = 5000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub path: PathBuf,
    /// When it was last visited (ms since the Unix epoch).
    pub last_ms: i64,
    /// How many times it was visited.
    pub count: u32,
}

#[derive(Default)]
struct Store {
    /// Most recently visited first.
    visits: Vec<Visit>,
    loaded: bool,
    unreadable_on_load: bool,
    save_pending: bool,
    /// The sidebar's recent folders, as listed last.
    listed: Vec<PathBuf>,
    /// What [`forget`] took out in this run: a [`key`] ("" for every folder) and when.
    forgotten: Vec<(String, i64)>,
}

static STORE: LazyLock<Mutex<Store>> = LazyLock::new(|| Mutex::new(Store::default()));
/// Serializes disk read-merge-write cycles across debounced saves, `flush_now()`, and `forget()`.
static SAVE_LOCK: Mutex<()> = Mutex::new(());

fn file() -> Option<PathBuf> {
    // tests load folders too: they must not read or write the user's own history
    if cfg!(test) {
        return None;
    }
    crate::settings::local_data_dir().map(|d| d.join(FILE))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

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
                    "refusing to access symlink or non-regular folder history file",
                ));
            }
            Ok(true)
        }
    }
}

fn read_regular_nofollow_retry(path: &Path) -> std::io::Result<String> {
    let mut last = None;
    for attempt in 0..3 {
        match rf_core::sec::read_regular_to_string_nofollow(path, Some(MAX_HISTORY_BYTES)) {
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
                    std::thread::sleep(Duration::from_millis(80));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("read failed")))
}

fn read_file() -> Vec<Visit> {
    let Some(p) = file() else { return Vec::new() };
    read_file_from(&p)
}

fn read_file_checked(path: &Path) -> Result<Vec<Visit>, std::io::Error> {
    if !check_existing_regular(path)? {
        return Ok(Vec::new());
    }
    let text = match read_regular_nofollow_retry(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            rf_core::backup_corrupt_checked(path)?;
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    match serde_json::from_str::<Vec<Visit>>(text.trim_start_matches('\u{feff}')) {
        Ok(v) => Ok(v),
        Err(e) => {
            log::warn!("folder history parse {}: {e}", path.display());
            rf_core::backup_corrupt_checked(path)?;
            Ok(Vec::new())
        }
    }
}

pub(crate) fn read_file_from(path: &Path) -> Vec<Visit> {
    match read_file_checked(path) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("folder history load {}: {e}", path.display());
            Vec::new()
        }
    }
}

fn loaded(st: &mut Store) -> &mut Vec<Visit> {
    if !st.loaded {
        take_in(st, read_file());
    }
    &mut st.visits
}

/// The file's list into the one in memory, without what was taken out since.
fn take_in(st: &mut Store, on_disk: Vec<Visit>) {
    st.loaded = true;
    st.visits = merge(std::mem::take(&mut st.visits), on_disk);
    let Store {
        visits, forgotten, ..
    } = st;
    visits.retain(|v| {
        !forgotten
            .iter()
            .any(|(k, at)| v.last_ms <= *at && (k.is_empty() || *k == key(&v.path)))
    });
}

/// The same folder whatever its case or a trailing separator (Windows paths).
fn key(p: &Path) -> String {
    p.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

/// Notes a visit to `loc` (folders on disk or the network only; a path carrying a password is never kept).
pub fn record(loc: &Location) {
    let Location::Path(p) = loc else { return };
    let s = p.to_string_lossy();
    if s.is_empty() || s.contains('\0') || rf_core::history::redact_credentials(&s) != s {
        return;
    }
    let mut st = STORE.lock();
    // only the list in memory: this runs on the UI thread at every folder load, the first one during the start, so the file is read
    // by the save below on its worker (a visit made before that merges with what the file holds)
    touch(&mut st.visits, p, now_ms());
    if !st.save_pending {
        st.save_pending = true;
        let _ = std::thread::Builder::new()
            .name("rf-history-save".into())
            .spawn(|| {
                std::thread::sleep(SAVE_AFTER);
                save();
            });
    }
}

fn touch(visits: &mut Vec<Visit>, p: &Path, now: i64) {
    let k = key(p);
    match visits.iter().position(|v| key(&v.path) == k) {
        Some(i) => {
            let mut v = visits.remove(i);
            // the folder that is already the latest again (a refresh, a reload) is not another visit
            if i != 0 {
                v.count = v.count.saturating_add(1);
            }
            v.last_ms = now;
            v.path = p.to_path_buf();
            visits.insert(0, v);
        }
        None => {
            visits.insert(
                0,
                Visit {
                    path: p.to_path_buf(),
                    last_ms: now,
                    count: 1,
                },
            );
            visits.truncate(KEEP);
        }
    }
}

/// Both lists in one: a folder in both keeps its latest visit and its larger count; most recent first, at most [`KEEP`].
fn merge(a: Vec<Visit>, b: Vec<Visit>) -> Vec<Visit> {
    let mut out: Vec<Visit> = Vec::with_capacity(a.len().max(b.len()));
    for v in a.into_iter().chain(b) {
        let k = key(&v.path);
        match out.iter_mut().find(|o| key(&o.path) == k) {
            Some(o) => {
                if v.last_ms > o.last_ms {
                    o.last_ms = v.last_ms;
                    o.path = v.path;
                }
                o.count = o.count.max(v.count);
            }
            None => out.push(v),
        }
    }
    out.sort_by(|x, y| y.last_ms.cmp(&x.last_ms));
    out.truncate(KEEP);
    out
}

fn write_visits_atomic(path: &Path, visits: &[Visit]) -> std::io::Result<()> {
    let _ = check_existing_regular(path)?;
    let json = serde_json::to_vec(visits).map_err(std::io::Error::other)?;
    rf_core::sec::atomic_write_bytes_nofollow(path, &json)
}

#[cfg(test)]
fn save_to_checked(path: &Path, incoming: &[Visit]) -> std::io::Result<()> {
    let on_disk = read_file_checked(path)?;
    let merged = merge(incoming.to_vec(), on_disk);
    write_visits_atomic(path, &merged)
}

fn save() {
    let Some(path) = file() else { return };
    let _io_guard = SAVE_LOCK.lock();
    // Fail-closed (A11): never overwrite an unreadable/locked/access-denied/symlinked history file.
    let on_disk = match read_file_checked(&path) {
        Ok(v) => v,
        Err(e) => {
            log::error!("folder history save ABORTED (read/backup failed): {e}");
            STORE.lock().unreadable_on_load = true;
            return;
        }
    };
    let mut st = STORE.lock();
    st.unreadable_on_load = false;
    st.save_pending = false;
    take_in(&mut st, on_disk);
    let all = st.visits.clone();
    drop(st);
    if let Err(e) = write_visits_atomic(&path, &all) {
        log::warn!("folder history save: {e}");
    }
}

/// Synchronously flushes any pending debounced folder-history write (called on shutdown/logoff).
pub fn flush_now() {
    let pending = STORE.lock().save_pending;
    if pending {
        save();
    }
}

/// The remembered folders, most recently visited first.
pub fn snapshot() -> Vec<Visit> {
    loaded(&mut STORE.lock()).clone()
}

/// Reads the file, for [`listed`]. On a worker.
pub fn load() {
    let on_disk = read_file();
    let mut st = STORE.lock();
    if !st.loaded {
        take_in(&mut st, on_disk);
    }
}

/// The sidebar's recent folders: the `n` visited last that are not in `pins`. `None` before the file was read ([`load`]).
pub fn listed(n: usize, pins: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let mut st = STORE.lock();
    if !st.loaded {
        return None;
    }
    st.listed = in_place(&st.listed, latest(&st.visits, n, pins));
    Some(st.listed.clone())
}

pub fn is_listed(p: &Path) -> bool {
    STORE.lock().listed.iter().any(|l| l == p)
}

/// Takes a folder out of the history, or all of them.
pub fn forget(folder: Option<&Path>) {
    let k = folder.map(key).unwrap_or_default();
    let mut st = STORE.lock();
    st.visits.retain(|v| !k.is_empty() && key(&v.path) != k);
    st.forgotten.push((k, now_ms()));
    drop(st);
    std::thread::spawn(save);
}

/// The `n` folders visited last: no drive, none of `pins`, and none that was only on the way to one inside it.
fn latest(visits: &[Visit], n: usize, pins: &[PathBuf]) -> Vec<PathBuf> {
    let pins: Vec<String> = pins.iter().map(|p| key(p)).collect();
    let mut after: Option<(String, i64)> = None;
    visits
        .iter()
        .filter(|v| {
            let k = key(&v.path);
            let passed = after.as_ref().is_some_and(|(next, ms)| {
                ms - v.last_ms < PASSING_MS && *next != k && Path::new(next).starts_with(&k)
            });
            // ("c:", and "" for the root on Linux: those are under Drives)
            let keep = !passed && !k.is_empty() && !k.ends_with(':') && !pins.contains(&k);
            after = Some((k, v.last_ms));
            keep
        })
        .take(n)
        .map(|v| v.path.clone())
        .collect()
}

/// `latest` as the sidebar shows it: a folder that is listed already keeps its row, so that rows do not move under the pointer.
/// One visited since goes first; an older one that gets the place of a removed one goes last.
fn in_place(shown: &[PathBuf], mut latest: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut rest = latest.split_off(
        latest
            .iter()
            .position(|p| shown.contains(p))
            .unwrap_or(latest.len()),
    );
    rest.sort_by_key(|p| shown.iter().position(|s| s == p).unwrap_or(usize::MAX));
    latest.append(&mut rest);
    latest
}

/// The folders matching `q` (any case; empty: all of them), best first, each with how well its name or path matches (comparable
/// with the command palette's command scores). Among equal matches the more recent and the more visited come first.
pub fn rank<'a>(visits: &'a [Visit], q: &str) -> Vec<(i32, &'a Visit)> {
    let q = q.trim().to_lowercase();
    let mut v: Vec<(i32, i32, usize)> = visits
        .iter()
        .enumerate()
        .filter_map(|(i, v)| {
            let matched = if q.is_empty() {
                0
            } else {
                let name = rf_core::history::display_name(&v.path);
                // the folder's own name counts more than a match somewhere in its parents
                let by_name = crate::command_palette::score(&name, &q).map(|s| s + 20);
                let by_path = crate::command_palette::score(&v.path.to_string_lossy(), &q);
                by_name.max(by_path)?
            };
            let recent = 10 - i.min(10) as i32;
            let often = v.count.clamp(1, 32).ilog2() as i32;
            Some((matched, matched + recent + often, i))
        })
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)));
    v.into_iter().map(|(m, _, i)| (m, &visits[i])).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(p: &str, last_ms: i64, count: u32) -> Visit {
        Visit {
            path: PathBuf::from(p),
            last_ms,
            count,
        }
    }

    #[test]
    fn a_visit_goes_to_the_front_once_and_a_reload_is_not_counted() {
        let mut v = Vec::new();
        touch(&mut v, Path::new(r"C:\a"), 1);
        touch(&mut v, Path::new(r"C:\b"), 2);
        touch(&mut v, Path::new(r"c:\A\"), 3);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].path.as_path(), v[0].count), (Path::new(r"c:\A\"), 2));
        touch(&mut v, Path::new(r"C:\a"), 4);
        assert_eq!(v[0].count, 2, "the latest folder again is a reload");
        assert_eq!(v[0].last_ms, 4);
    }

    #[test]
    fn merging_keeps_the_latest_visit_and_the_larger_count() {
        let m = merge(
            vec![visit(r"C:\a", 5, 1), visit(r"C:\b", 1, 9)],
            vec![visit(r"c:\B", 7, 2), visit(r"C:\c", 3, 1)],
        );
        let got: Vec<_> = m
            .iter()
            .map(|v| (v.path.to_string_lossy().into_owned(), v.last_ms, v.count))
            .collect();
        assert_eq!(
            got,
            [
                (r"c:\B".into(), 7, 9),
                (r"C:\a".into(), 5, 1),
                (r"C:\c".into(), 3, 1)
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn the_sidebar_lists_the_last_folders_without_those_on_the_way() {
        let v = [
            visit(r"C:\Work\App\src", 60_000, 1),
            visit(r"C:\Work\App", 59_000, 1),
            visit(r"C:\Work", 58_000, 3),
            visit(r"C:\", 57_000, 9),
            visit(r"D:\Music", 50_000, 1),
            visit(r"C:\Work\Notes", 40_000, 1),
            visit(r"C:\Work\Plans", 30_000, 1),
            visit(r"D:\Old", 1, 1),
        ];
        let of = |n, pins: &[PathBuf]| {
            latest(&v, n, pins)
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of(3, &[]),
            [r"C:\Work\App\src", r"D:\Music", r"C:\Work\Notes"]
        );
        assert_eq!(
            of(9, &[PathBuf::from(r"d:\music\")]),
            [
                r"C:\Work\App\src",
                r"C:\Work\Notes",
                r"C:\Work\Plans",
                r"D:\Old"
            ]
        );
        // stayed in before going on to the one inside
        let v = [
            visit(r"C:\Work\App", 60_000, 1),
            visit(r"C:\Work", 50_000, 1),
        ];
        assert_eq!(latest(&v, 5, &[]).len(), 2);
    }

    #[test]
    fn a_listed_folder_keeps_its_row() {
        let p = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(in_place(&[], p(&["a", "b"])), p(&["a", "b"]));
        assert_eq!(
            in_place(&p(&["a", "b", "c"]), p(&["c", "a", "b"])),
            p(&["a", "b", "c"]),
            "opened from the list"
        );
        assert_eq!(
            in_place(&p(&["a", "b", "c"]), p(&["new", "c", "a"])),
            p(&["new", "a", "c"])
        );
        assert_eq!(
            in_place(&p(&["a", "b", "c"]), p(&["c", "a", "older"])),
            p(&["a", "c", "older"]),
            "b was removed"
        );
    }

    #[test]
    fn a_forgotten_folder_does_not_come_back_from_the_file() {
        let disk = || vec![visit(r"C:\a", 5, 1), visit(r"C:\b", 4, 1)];
        let mut st = Store {
            forgotten: vec![(key(Path::new(r"C:\A")), 10)],
            ..Default::default()
        };
        take_in(&mut st, disk());
        assert_eq!(st.visits, [visit(r"C:\b", 4, 1)]);
        // visited again since: it is back
        st.visits.insert(0, visit(r"C:\a", 11, 1));
        take_in(&mut st, disk());
        assert_eq!(st.visits.len(), 2);
        let mut st = Store {
            forgotten: vec![(String::new(), 10)],
            ..Default::default()
        };
        take_in(&mut st, disk());
        assert!(st.visits.is_empty(), "all of them");
    }

    #[test]
    fn the_name_beats_the_parents_and_recency_breaks_ties() {
        let v = [
            visit(r"C:\Users\me\Downloads\old", 3, 1),
            visit(r"D:\Downloads", 2, 1),
            visit(r"E:\x", 1, 1),
        ];
        let r: Vec<_> = rank(&v, "down")
            .into_iter()
            .map(|(_, v)| v.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(r, [r"D:\Downloads", r"C:\Users\me\Downloads\old"]);
        // nothing typed: all of them, most recent first
        let all: Vec<_> = rank(&v, "").into_iter().map(|(_, v)| v.last_ms).collect();
        assert_eq!(all, [3, 2, 1]);
        assert!(rank(&v, "zzz").is_empty());
    }

    #[test]
    fn a_path_with_a_password_is_not_kept() {
        let before = snapshot().len();
        record(&Location::Path(PathBuf::from(
            "ftp://user:secret@host/share",
        )));
        record(&Location::Path(PathBuf::from("/tmp/evil\0path")));
        assert_eq!(snapshot().len(), before);
    }

    #[test]
    fn save_to_checked_merges_atomic_and_backs_up_corrupt_regular_file() {
        let dir = std::env::temp_dir().join(format!("rf-fh-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("folder_history.json");

        std::fs::write(&path, "{broken json").unwrap();
        save_to_checked(&path, &[visit("/work/a", 10, 1)]).unwrap();
        let loaded = read_file_from(&path);
        assert_eq!(loaded, vec![visit("/work/a", 10, 1)]);
        let backups = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bozuk-"))
            .count();
        assert_eq!(backups, 1, "corrupt regular history file must be backed up");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

        // Directory at target must fail closed without clobbering.
        assert!(save_to_checked(&dir, &[visit("/work/b", 20, 1)]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folder_history_rejects_symlink_fifo_and_predictable_tmp_clobber() {
        let dir = std::env::temp_dir().join(format!("rf-fh-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.json");
        std::fs::write(&victim, b"DO-NOT-CLOBBER").unwrap();

        // 1. Symlink at target path must be refused on read & save, never backed up as corrupt.
        let link = dir.join("history_link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(read_file_checked(&link).is_err());
        assert!(save_to_checked(&link, &[visit("/x", 1, 1)]).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO-NOT-CLOBBER");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());

        // 2. Pre-placed legacy predictable `.json.<pid>.tmp` symlink must not be clobbered.
        let target = dir.join("folder_history.json");
        let legacy_tmp = target.with_extension(format!("json.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &legacy_tmp).unwrap();
        save_to_checked(&target, &[visit("/safe", 42, 2)]).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO-NOT-CLOBBER");
        assert_eq!(read_file_from(&target), vec![visit("/safe", 42, 2)]);

        // 3. FIFO at target path must be rejected without blocking on read and save.
        let fifo = dir.join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());
        assert!(read_file_checked(&fifo).is_err());
        assert!(save_to_checked(&fifo, &[visit("/y", 2, 1)]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
