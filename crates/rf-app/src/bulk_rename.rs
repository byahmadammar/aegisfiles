//! Bulk rename dialog card (Files' "Bulk rename", improved): find & replace (plain/regex),
//! pattern with counter, case change, prefix/suffix. Live preview with conflict highlighting;
//! Apply is disabled while any conflict exists. Renames run on a background thread using a
//! swap-safe two-phase scheme (`rf_core::rename::plan`).
//!
//! Embed: `cx.new(|cx| BulkRename::new(paths, window, cx))`, subscribe to [`BulkRenameEvent::Close`].
//! The view renders only the 720x520 card; the caller positions it as an overlay.
#![allow(dead_code)]

use crate::t;
use std::collections::HashSet;
use std::path::PathBuf;

use gpui_kit::assets::IconName as L;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use rf_core::rename::{self, CaseKind, Mode, RenameError, RenameItem, RenameSpec};

use crate::theme::{self, Palette};

pub enum BulkRenameEvent {
    Close,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Find,
    Pattern,
    Case,
    Affix,
}

pub struct BulkRename {
    dir: PathBuf,
    names: Vec<String>,
    items: Vec<RenameItem>,
    siblings: Vec<String>,
    tab: Tab,
    find: Entity<InputState>,
    replace: Entity<InputState>,
    pattern: Entity<InputState>,
    start: Entity<InputState>,
    step: Entity<InputState>,
    prefix: Entity<InputState>,
    suffix: Entity<InputState>,
    case_insensitive: bool,
    regex: bool,
    include_ext: bool,
    case_kind: CaseKind,
    results: Vec<Result<String, RenameError>>,
    meta_ready: bool,
    applying: bool,
    errors: Vec<String>,
    _subs: Vec<Subscription>,
    _task: Option<Task<()>>,
}

impl EventEmitter<BulkRenameEvent> for BulkRename {}

pub(crate) fn can_bulk_rename(paths: &[PathBuf]) -> bool {
    let Some(dir) = paths
        .first()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
    else {
        return false;
    };
    paths.len() >= 2
        && !rf_win::ftp::is_remote(dir)
        && !crate::archive_view::is_browsable_path_by_name(dir)
        && paths.iter().all(|p| p.parent() == Some(dir))
}

pub fn new(paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<BulkRename>) -> BulkRename {
    BulkRename::new(paths, window, cx)
}

impl BulkRename {
    pub fn new(paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let dir = paths
            .first()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        // Names are known immediately; metadata (dates) and siblings (conflict checks) are read
        // in the background so opening the dialog never touches the disk on the UI thread.
        let names: Vec<String> = paths
            .iter()
            .map(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        let items: Vec<RenameItem> = names
            .iter()
            .map(|n| RenameItem::new(n.clone(), false, 0))
            .collect();
        let siblings: Vec<String> = Vec::new();
        let (paths2, dir2, names2) = (paths.clone(), dir.clone(), names.clone());
        let meta = cx.background_spawn(async move {
            let items: Vec<RenameItem> = paths2
                .iter()
                .zip(&names2)
                .map(|(p, name)| {
                    let ms_of = |t: std::io::Result<std::time::SystemTime>| {
                        t.ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or(0)
                    };
                    let (is_dir, ms, created) = std::fs::symlink_metadata(p)
                        .map(|m| (m.is_dir(), ms_of(m.modified()), ms_of(m.created())))
                        .unwrap_or((false, 0, 0));
                    RenameItem::new(name.clone(), is_dir, ms).with_created(created)
                })
                .collect();
            let batch: HashSet<String> = names2.iter().map(|n| n.to_lowercase()).collect();
            let siblings: Vec<String> = std::fs::read_dir(&dir2)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| !batch.contains(&n.to_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            (items, siblings)
        });
        cx.spawn(async move |this, cx| {
            let (items, siblings) = meta.await;
            let _ = this.update(cx, |b, cx| {
                b.items = items;
                b.siblings = siblings;
                b.meta_ready = true;
                b.recompute(cx);
            });
        })
        .detach();

        let mk =
            |window: &mut Window, cx: &mut Context<Self>, ph: &'static str, val: &'static str| {
                cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder(ph)
                        .default_value(val)
                })
            };
        let find = mk(window, cx, t!("Aranacak metin"), "");
        let replace = mk(window, cx, t!("Yerine yazılacak"), "");
        let pattern = mk(window, cx, t!("Tatil_{n:03}"), "{name}_{n:02}");
        let start = mk(window, cx, "1", "1");
        let step = mk(window, cx, "1", "1");
        let prefix = mk(window, cx, t!("Önek"), "");
        let suffix = mk(window, cx, t!("Sonek"), "");

        let mut subs = Vec::new();
        for input in [&find, &replace, &pattern, &start, &step, &prefix, &suffix] {
            subs.push(
                cx.subscribe_in(input, window, |this, _, ev: &InputEvent, _, cx| {
                    if matches!(ev, InputEvent::Change) {
                        this.recompute(cx);
                    }
                }),
            );
        }
        find.update(cx, |s, cx| s.focus(window, cx));

        let mut this = Self {
            dir,
            names,
            items,
            siblings,
            tab: Tab::Find,
            find,
            replace,
            pattern,
            start,
            step,
            prefix,
            suffix,
            case_insensitive: true,
            regex: false,
            include_ext: false,
            case_kind: CaseKind::Lower,
            results: Vec::new(),
            meta_ready: false,
            applying: false,
            errors: Vec::new(),
            _subs: subs,
            _task: None,
        };
        this.recompute(cx);
        this
    }

    fn spec(&self, cx: &App) -> RenameSpec {
        let text = |e: &Entity<InputState>| e.read(cx).value().to_string();
        let num = |e: &Entity<InputState>| text(e).trim().parse::<i64>().unwrap_or(1);
        let mode = match self.tab {
            Tab::Find => Mode::FindReplace {
                find: text(&self.find),
                replace: text(&self.replace),
                case_insensitive: self.case_insensitive,
                regex: self.regex,
            },
            Tab::Pattern => Mode::Pattern {
                pattern: text(&self.pattern),
                start: num(&self.start),
                step: num(&self.step),
            },
            Tab::Case => Mode::Case(self.case_kind),
            Tab::Affix => Mode::PrefixSuffix {
                prefix: text(&self.prefix),
                suffix: text(&self.suffix),
            },
        };
        RenameSpec {
            mode,
            include_ext: self.include_ext,
            existing: self.siblings.clone(),
        }
    }

    fn recompute(&mut self, cx: &mut Context<Self>) {
        let spec = self.spec(cx);
        self.results = rename::compute(&self.items, &spec);
        cx.notify();
    }

    fn conflicts(&self) -> usize {
        self.results.iter().filter(|r| r.is_err()).count()
    }

    fn changed(&self) -> usize {
        self.results
            .iter()
            .zip(&self.names)
            .filter(|(r, n)| matches!(r, Ok(new) if new != *n))
            .count()
    }

    fn can_apply(&self) -> bool {
        self.meta_ready
            && !self.applying
            && self.errors.is_empty()
            && self.conflicts() == 0
            && self.changed() > 0
    }

    fn apply(&mut self, cx: &mut Context<Self>) {
        if !self.can_apply() {
            return;
        }
        let pairs: Vec<(String, String)> = self
            .names
            .iter()
            .zip(&self.results)
            .filter_map(|(o, r)| r.as_ref().ok().map(|n| (o.clone(), n.clone())))
            .collect();
        let dir = self.dir.clone();
        self.applying = true;
        let work = cx.background_spawn(async move { run_plan(&dir, &pairs) });
        self._task = Some(cx.spawn(async move |this, cx| {
            let errors = work.await;
            let _ = this.update(cx, |v, cx| {
                v.applying = false;
                if errors.is_empty() {
                    cx.emit(BulkRenameEvent::Close);
                } else {
                    v.errors = errors;
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
}

/// Executes the swap-safe plan and records ONE atomic `UndoOp::BatchRenamed` entry plus a
/// durable `<Recovery>\rename-<pid>-<ts>.rnj` recovery journal. Returns one message per failure.
pub(crate) fn run_plan(dir: &std::path::Path, pairs: &[(String, String)]) -> Vec<String> {
    let (errors, succeeded) = execute_plan_internal(dir, pairs);
    if errors.is_empty() && !succeeded.is_empty() {
        if succeeded.len() == 1 {
            let (from, to) = &succeeded[0];
            crate::undo::push(crate::undo::UndoOp::Renamed {
                from: dir.join(from),
                to: dir.join(to),
            });
        } else {
            crate::undo::push(crate::undo::UndoOp::BatchRenamed {
                dir: dir.to_path_buf(),
                pairs: succeeded,
            });
        }
    }
    errors
}

/// Executes a swap-safe plan without pushing to the undo stack (used by `UndoOp::BatchRenamed`
/// undo/redo handlers).
pub(crate) fn run_plan_without_undo(
    dir: &std::path::Path,
    pairs: &[(String, String)],
) -> Vec<String> {
    execute_plan_internal(dir, pairs).0
}

/// Describes an interrupted batch-rename recovery journal (`rename-*.rnj`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterruptedRename {
    pub journal: std::path::PathBuf,
    pub target_dir: std::path::PathBuf,
    pub step_count: usize,
    pub has_corrupt_tail: bool,
}

/// Outcome of rolling back a single interrupted batch-rename `.rnj` journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RenameRecoveryOutcome {
    pub restored: usize,
    pub completed_already: usize,
    pub conflicts: usize,
    pub errors: Vec<String>,
    pub has_corrupt_tail: bool,
    pub journal_removed: bool,
}

/// Deterministic fault-injection boundaries for A07 durable bulk-rename tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameFaultPoint {
    BeforeIntent,
    AfterIntentBeforeRename,
    AfterRenameBeforeCompletion,
    JournalWriteError,
    JournalSyncError,
    AfterTmpStage,
    DuringFinalPublish,
    AfterFinalBeforeCompletion,
    DuringRecoveryMove,
    DuringJournalCleanup,
}

#[cfg(test)]
thread_local! {
    static RENAME_FAULT_HOOK: std::cell::RefCell<
        Option<Box<dyn FnMut(RenameFaultPoint, usize) -> std::io::Result<()>>>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn inject_rename_fault(point: RenameFaultPoint, step_ix: usize) -> std::io::Result<()> {
    RENAME_FAULT_HOOK.with(|slot| {
        if let Some(cb) = slot.borrow_mut().as_mut() {
            cb(point, step_ix)
        } else {
            Ok(())
        }
    })
}

#[cfg(not(test))]
#[inline]
fn inject_rename_fault(_point: RenameFaultPoint, _step_ix: usize) -> std::io::Result<()> {
    Ok(())
}

#[derive(Clone, Debug)]
struct LogicalRenameItem {
    item_id: usize,
    orig: String,
    tmp: Option<String>,
    final_name: String,
    file_id: Option<(u32, u32, u32)>,
    hold: Option<String>,
}

#[derive(Clone, Debug)]
enum ProbeState {
    Absent,
    Present {
        id: (u32, u32, u32),
        is_reparse: bool,
        is_dir: bool,
        actual_name: Option<String>,
    },
    Inaccessible(String),
}

fn next_entropy_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    RandomState::new().hash_one((std::process::id(), seq, nanos))
}

/// Hardened cross-platform `.rnj` journal reader/writer wire-compatible with `rf-win/src/journal.rs`
/// (`<8-hex-crc32>\t<tab-separated-fields>\n`, IEEE CRC-32 polynomial `0xEDB88320`).
/// Enforces:
/// - `create_new(true)` (`O_CREAT|O_EXCL`) + `0o600` perms on Unix + exclusive lock (`flock`/`share_mode(1)`).
/// - `O_NOFOLLOW | O_NONBLOCK` / `FILE_FLAG_OPEN_REPARSE_POINT` + regular-file verification on reads/appends.
/// - Field sanitization rejecting `\t`, `\r`, `\n`, `\0` (prevents journal line/field injection).
/// - Bounded read cap (64 MiB) + strict 8-hex CRC-32 validation.
/// - `flush()` + `sync_all()` + parent-directory sync on creation and removal.
mod rnj_io {
    use std::fs::{File, OpenOptions};
    use std::io::{self, BufWriter, Write};
    use std::path::Path;

    /// Maximum `.rnj` file size accepted on read (64 MiB).
    const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

    #[cfg(windows)]
    const FILE_SHARE_READ: u32 = 1;
    #[cfg(windows)]
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    #[cfg(windows)]
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    #[cfg(windows)]
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const UNIX_O_NOFOLLOW: i32 = 0o100000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    const UNIX_O_NOFOLLOW: i32 = 0o400000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const UNIX_O_NOFOLLOW: i32 = 0x0100;

    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    const UNIX_O_NONBLOCK: i32 = 0o4000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    const UNIX_O_NONBLOCK: i32 = 0x0080;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    const UNIX_O_NONBLOCK: i32 = 0x4000;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const UNIX_O_NONBLOCK: i32 = 0x0004;

    pub(super) fn crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    pub(super) struct Writer {
        out: BufWriter<File>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(super) struct ReadReport {
        pub records: Vec<Vec<String>>,
        pub has_corrupt_tail: bool,
    }

    fn verify_plain_regular_handle(f: &File) -> io::Result<()> {
        let meta = f.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal handle is not a plain regular file",
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let attrs = meta.file_attributes();
            if (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "journal handle is a reparse point or directory",
                ));
            }
        }
        Ok(())
    }

    impl Writer {
        pub(super) fn create(path: &Path) -> io::Result<Self> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                opts.share_mode(FILE_SHARE_READ)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let f = opts.open(path)?;
            #[cfg(unix)]
            if let Err(e) = f.try_lock() {
                drop(f);
                let _ = std::fs::remove_file(path);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("failed acquiring journal lock: {e}"),
                ));
            }
            let _ = rf_core::sec::sync_parent_dir(path);
            Ok(Self {
                out: BufWriter::with_capacity(64 << 10, f),
            })
        }

        pub(super) fn append(path: &Path) -> io::Result<Self> {
            if rf_core::sec::is_symlink_or_reparse(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to append to symlink or reparse journal",
                ));
            }
            let mut opts = OpenOptions::new();
            opts.append(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                opts.share_mode(FILE_SHARE_READ)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
            }
            let f = opts.open(path)?;
            verify_plain_regular_handle(&f)?;
            #[cfg(unix)]
            if let Err(e) = f.try_lock() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("rename journal is locked by another writer: {e}"),
                ));
            }
            Ok(Self {
                out: BufWriter::with_capacity(64 << 10, f),
            })
        }

        pub(super) fn record(&mut self, fields: &[&str]) -> io::Result<()> {
            for field in fields {
                if field.contains(['\t', '\n', '\r', '\0']) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "journal record field contains forbidden control character",
                    ));
                }
            }
            let payload = fields.join("\t");
            let line = format!("{:08x}\t{payload}\n", crc32_ieee(payload.as_bytes()));
            self.out.write_all(line.as_bytes())
        }

        pub(super) fn sync(&mut self) -> io::Result<()> {
            self.out.flush()?;
            self.out.get_ref().sync_all()
        }
    }

    pub(super) fn in_use(path: &Path) -> bool {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        if rf_core::sec::is_symlink_or_reparse(path).unwrap_or(true) {
            return false;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            OpenOptions::new()
                .append(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .is_err()
                && std::fs::symlink_metadata(path).is_ok()
        }
        #[cfg(unix)]
        {
            let Ok(f) = rf_core::sec::open_regular_read_nofollow(path) else {
                return false;
            };
            matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))
        }
        #[cfg(all(not(windows), not(unix)))]
        {
            false
        }
    }

    pub(super) fn read_checked(path: &Path) -> io::Result<ReadReport> {
        let bytes = rf_core::sec::read_regular_to_vec_nofollow(path, Some(MAX_JOURNAL_BYTES))?;
        let mut records = Vec::new();
        let mut has_corrupt_tail = false;
        let mut rest = &bytes[..];
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let (ln, tail) = rest.split_at(nl);
            rest = &tail[1..];
            if ln.contains(&0) {
                has_corrupt_tail = true;
                break;
            }
            let Ok(s) = std::str::from_utf8(ln) else {
                has_corrupt_tail = true;
                break;
            };
            let Some((crc, payload)) = s.split_once('\t') else {
                has_corrupt_tail = true;
                break;
            };
            if crc.len() != 8 || !crc.bytes().all(|b| b.is_ascii_hexdigit()) {
                has_corrupt_tail = true;
                break;
            }
            if u32::from_str_radix(crc, 16).ok() != Some(crc32_ieee(payload.as_bytes())) {
                has_corrupt_tail = true;
                break;
            }
            records.push(payload.split('\t').map(str::to_string).collect());
        }
        if !has_corrupt_tail && !rest.is_empty() {
            has_corrupt_tail = true;
        }
        Ok(ReadReport {
            records,
            has_corrupt_tail,
        })
    }

    pub(super) fn remove_journal_checked(path: &Path) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || rf_core::sec::is_symlink_or_reparse(path)?
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to remove non-regular or symlinked journal path",
            ));
        }
        std::fs::remove_file(path)?;
        let _ = rf_core::sec::sync_parent_dir(path);
        Ok(())
    }
}

#[cfg(windows)]
fn register_journal_sync_guard(
    arc: std::sync::Arc<parking_lot::Mutex<Option<rnj_io::Writer>>>,
) -> rf_win::shutdown_guard::ActiveSyncGuard {
    rf_win::shutdown_guard::register_durable_sync_hook(move |budget| {
        let Some(mut g) = arc.try_lock_for(budget) else {
            return Err("rename journal writer lock busy past shutdown deadline".to_string());
        };
        if let Some(ref mut wr) = *g {
            wr.sync()
                .map_err(|e| format!("rename journal FlushFileBuffers failed: {e}"))?;
        }
        Ok(())
    })
}

#[cfg(not(windows))]
struct ActiveSyncGuardStub;

#[cfg(not(windows))]
fn register_journal_sync_guard(
    _arc: std::sync::Arc<parking_lot::Mutex<Option<rnj_io::Writer>>>,
) -> ActiveSyncGuardStub {
    ActiveSyncGuardStub
}

#[cfg(windows)]
type JournalSyncGuard = rf_win::shutdown_guard::ActiveSyncGuard;
#[cfg(not(windows))]
type JournalSyncGuard = ActiveSyncGuardStub;

#[cfg(windows)]
fn wait_if_flushing_platform() {
    rf_win::shutdown_guard::wait_if_flushing();
}
#[cfg(not(windows))]
fn wait_if_flushing_platform() {}

#[cfg(windows)]
fn is_shutting_down_platform() -> bool {
    rf_win::shutdown_guard::is_shutting_down()
}
#[cfg(not(windows))]
fn is_shutting_down_platform() -> bool {
    false
}

fn recovery_name_key(name: &str) -> String {
    #[cfg(windows)]
    {
        name.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        name.to_string()
    }
}

fn format_triple_id(id: (u32, u32, u32)) -> String {
    format!("{}:{}:{}", id.0, id.1, id.2)
}

fn capture_dir_id(path: &std::path::Path) -> Option<(u32, u32, u32)> {
    match probe_recovery_path(path) {
        ProbeState::Present {
            id,
            is_dir: true,
            is_reparse: false,
            ..
        } => Some(id),
        _ => None,
    }
}

fn capture_file_id_str(path: &std::path::Path) -> String {
    match file_id_of_handle(path) {
        Ok(id) => format_triple_id(id),
        Err(_) => "-".to_string(),
    }
}

fn parse_triple_id(s: &str) -> Option<(u32, u32, u32)> {
    if s == "-" || s.is_empty() {
        return None;
    }
    let mut it = s.split(':');
    let v = it.next()?.parse().ok()?;
    let h = it.next()?.parse().ok()?;
    let l = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((v, h, l))
}

#[cfg(windows)]
fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };
    const FILE_READ_ATTRIBUTES_RAW: u32 = 0x0080;
    const FILE_FLAG_BACKUP_SEMANTICS_RAW: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
    let opened = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES_RAW)
        .share_mode(1 | 2 | 4)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS_RAW | FILE_FLAG_OPEN_REPARSE_POINT_RAW)
        .open(path);
    let f = match opened {
        Ok(f) => f,
        Err(e) => {
            let raw = e.raw_os_error();
            if e.kind() == std::io::ErrorKind::NotFound || raw == Some(2) || raw == Some(3) {
                return ProbeState::Absent;
            }
            return ProbeState::Inaccessible(format!("{e} (os_error={raw:?})"));
        }
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if let Err(e) = unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) } {
        return ProbeState::Inaccessible(format!("GetFileInformationByHandle failed: {e}"));
    }
    let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    let actual_name = {
        use windows::Win32::Storage::FileSystem::{
            FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
            VOLUME_NAME_DOS,
        };
        let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_DOS.0 | FILE_NAME_NORMALIZED.0);
        let mut buf = vec![0u16; 512];
        let mut len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(f.as_raw_handle()), &mut buf, flags)
        } as usize;
        if len >= buf.len() {
            buf.resize(len + 2, 0);
            len = unsafe {
                GetFinalPathNameByHandleW(HANDLE(f.as_raw_handle()), &mut buf, flags)
            } as usize;
        }
        if len > 0 && len < buf.len() {
            String::from_utf16(&buf[..len])
                .ok()
                .and_then(|s| {
                    std::path::Path::new(&s)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
        } else {
            None
        }
    };
    ProbeState::Present {
        id: (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ),
        is_reparse,
        is_dir,
        actual_name,
    }
}

#[cfg(unix)]
fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
    use std::os::unix::fs::MetadataExt;
    let clean = rf_core::sec::strip_trailing_slashes_unix(path);
    match std::fs::symlink_metadata(clean.as_ref()) {
        Ok(meta) => {
            let is_symlink = meta.file_type().is_symlink();
            let is_dir = meta.is_dir();
            if !is_symlink && !is_dir && !meta.is_file() {
                return ProbeState::Inaccessible(
                    "special non-regular file unsupported for batch rename".to_string(),
                );
            }
            let dev = meta.dev();
            let ino = meta.ino();
            let id = (
                (dev as u32) ^ ((dev >> 32) as u32),
                (ino >> 32) as u32,
                ino as u32,
            );
            ProbeState::Present {
                id,
                is_reparse: is_symlink,
                is_dir,
                actual_name: clean
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProbeState::Absent,
        Err(e) => ProbeState::Inaccessible(e.to_string()),
    }
}

#[cfg(all(not(windows), not(unix)))]
fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
    match std::fs::symlink_metadata(path) {
        Ok(_) => ProbeState::Inaccessible("platform file identity unsupported".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProbeState::Absent,
        Err(e) => ProbeState::Inaccessible(e.to_string()),
    }
}

fn file_id_of_handle(path: &std::path::Path) -> std::io::Result<(u32, u32, u32)> {
    match probe_recovery_path(path) {
        ProbeState::Present { id, is_reparse, .. } if !is_reparse => Ok(id),
        ProbeState::Present { .. } => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reparse point or symlink cannot be identity-bound for batch rename",
        )),
        ProbeState::Absent => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("file not found: {}", path.display()),
        )),
        ProbeState::Inaccessible(msg) => Err(std::io::Error::other(msg)),
    }
}

fn verify_and_rename_noreplace_in_dir(
    dir: &std::path::Path,
    expected_dir_id: (u32, u32, u32),
    src: &std::path::Path,
    dst: &std::path::Path,
    expected_id: (u32, u32, u32),
) -> std::io::Result<()> {
    match probe_recovery_path(dir) {
        ProbeState::Present {
            id,
            is_dir: true,
            is_reparse: false,
            ..
        } if id == expected_dir_id => {}
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "target directory '{}' identity or type changed before rename",
                    dir.display()
                ),
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        const DELETE_RAW: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES_RAW: u32 = 0x0080;
        const FILE_FLAG_BACKUP_SEMANTICS_RAW: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
        // Open ONCE with `DELETE` and without `FILE_SHARE_DELETE`, verify `(id, !is_reparse)` on
        // that exact handle, and rename through `FileRenameInfo` to eliminate any TOCTOU swap.
        let file = std::fs::OpenOptions::new()
            .access_mode(DELETE_RAW | FILE_READ_ATTRIBUTES_RAW)
            .share_mode(1 | 2)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS_RAW | FILE_FLAG_OPEN_REPARSE_POINT_RAW)
            .open(src)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(|e| std::io::Error::other(format!("GetFileInformationByHandle failed: {e}")))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to rename reparse point or symlink '{}'", src.display()),
            ));
        }
        let actual_id = (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        );
        if actual_id != expected_id {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "source identity mismatch for '{}' before rename",
                    src.display()
                ),
            ));
        }
        rf_win::fastcopy::rename_handle_no_replace(&file, dst).map_err(std::io::Error::from)
    }
    #[cfg(not(windows))]
    {
        match probe_recovery_path(src) {
            ProbeState::Present {
                id,
                is_reparse: false,
                ..
            } if id == expected_id => {}
            ProbeState::Present {
                is_reparse: true, ..
            } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to rename reparse point or symlink '{}'", src.display()),
                ));
            }
            ProbeState::Present { .. } => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "source identity mismatch for '{}' before rename",
                        src.display()
                    ),
                ));
            }
            ProbeState::Absent => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("source disappeared before rename: '{}'", src.display()),
                ));
            }
            ProbeState::Inaccessible(msg) => {
                return Err(std::io::Error::other(format!(
                    "cannot inspect source '{}': {msg}",
                    src.display()
                )));
            }
        }
        rf_win::fileops::rename_no_replace(src, dst)
    }
}

/// Validates a single directory-local filename component (no path traversal, no separators,
/// no drive/UNC prefixes, no NUL or control characters, no journal tab/newline delimiters).
fn is_safe_single_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.chars().any(|c| {
        matches!(c, '/' | '\\' | '\0' | '\t' | '\r' | '\n') || (c as u32) < 32 || c == '\x7f'
    }) {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return false;
    }
    #[cfg(windows)]
    if name.contains(':') {
        return false;
    }
    let mut comps = std::path::Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(c)), None) if c == std::ffi::OsStr::new(name)
    )
}

fn is_safe_tmp_name(name: &str) -> bool {
    is_safe_single_component(name)
        && name.starts_with("~rf")
        && name.ends_with(".tmp")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'~' | b'_' | b'-' | b'.'))
}

fn is_safe_dir_path(dir: &std::path::Path, require_absolute: bool) -> bool {
    if dir.as_os_str().is_empty() {
        return false;
    }
    if dir.as_os_str().as_encoded_bytes().contains(&0) {
        return false;
    }
    let s = dir.to_string_lossy();
    if s.contains(['\t', '\r', '\n', '\0']) {
        return false;
    }
    if crate::settings_transfer::contains_remote_path(&s) {
        return false;
    }
    if require_absolute && !dir.is_absolute() {
        return false;
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    // Also inspect raw `/`- and `\`-split segments because Windows verbatim paths
    // (`\\?\C:\dir\..\escape`) expose `..` as `Component::Normal("..")` and Win32
    // strips trailing spaces from `".. "`.
    !s.split(['/', '\\']).any(|seg| {
        let trimmed = seg.trim_end_matches(' ');
        seg == ".."
            || trimmed == ".."
            || (seg != "." && !seg.is_empty() && seg.trim_end_matches([' ', '.']).is_empty())
    })
}

fn parse_rename_journal(
    records: &[Vec<String>],
) -> Result<
    (
        std::path::PathBuf,
        Option<(u32, u32, u32)>,
        String,
        Vec<LogicalRenameItem>,
    ),
    String,
> {
    let mut is_v2 = false;
    let mut saw_v = false;
    let mut tx_id = String::from("legacy");
    let mut target_dir: Option<(std::path::PathBuf, Option<(u32, u32, u32)>)> = None;
    let mut v2_items: Vec<LogicalRenameItem> = Vec::new();
    let mut v2_item_ids: HashSet<usize> = HashSet::new();
    let mut v2_holds: std::collections::HashMap<usize, String> = std::collections::HashMap::new();
    let mut v1_steps: Vec<(usize, String, String, Option<(u32, u32, u32)>)> = Vec::new();

    for r in records {
        let Some(tag) = r.first().map(String::as_str) else {
            return Err("empty record in rename journal".to_string());
        };
        match tag {
            "V" => {
                if saw_v || r.len() != 3 || r[1] != "2" || r[2].is_empty() {
                    return Err(format!(
                        "unsupported or malformed rename journal version record: {r:?}"
                    ));
                }
                saw_v = true;
                is_v2 = true;
                tx_id = r[2].clone();
            }
            "D" => {
                if target_dir.is_some() || (r.len() != 3 && r.len() != 2) {
                    return Err(format!("malformed or duplicate D record: {r:?}"));
                }
                let dir_path = std::path::PathBuf::from(&r[1]);
                if !is_safe_dir_path(&dir_path, true) {
                    return Err(format!(
                        "unsafe or relative target directory in D record: {}",
                        r[1]
                    ));
                }
                let dir_id = r.get(2).and_then(|s| parse_triple_id(s));
                target_dir = Some((dir_path, dir_id));
            }
            "L" => {
                if r.len() != 6 {
                    return Err(format!("malformed L record: {r:?}"));
                }
                let item_id = r[1]
                    .parse::<usize>()
                    .map_err(|_| format!("invalid L item_id: {}", r[1]))?;
                if !v2_item_ids.insert(item_id) {
                    return Err(format!("duplicate L item_id in rename journal: {item_id}"));
                }
                if !is_safe_single_component(&r[2]) {
                    return Err(format!("unsafe original filename in L record: {}", r[2]));
                }
                if !is_safe_single_component(&r[4]) {
                    return Err(format!("unsafe final filename in L record: {}", r[4]));
                }
                let tmp = if r[3] == "-" || r[3].is_empty() {
                    None
                } else if is_safe_tmp_name(&r[3]) {
                    Some(r[3].clone())
                } else {
                    return Err(format!("unsafe temp name in L record: {}", r[3]));
                };
                let fid = parse_triple_id(&r[5]);
                v2_items.push(LogicalRenameItem {
                    item_id,
                    orig: r[2].clone(),
                    tmp,
                    final_name: r[4].clone(),
                    file_id: fid,
                    hold: None,
                });
            }
            "P" => {
                if r.len() != 2 {
                    return Err(format!("malformed P record: {r:?}"));
                }
            }
            "I" => {
                if r.len() != 7 {
                    return Err(format!("malformed I record: {r:?}"));
                }
            }
            "K" => {
                if r.len() != 4 {
                    return Err(format!("malformed K record: {r:?}"));
                }
            }
            "R_HOLD" => {
                if r.len() != 4 {
                    return Err(format!("malformed R_HOLD record: {r:?}"));
                }
                let item_id = r[1]
                    .parse::<usize>()
                    .map_err(|_| format!("invalid R_HOLD item_id: {}", r[1]))?;
                if !is_safe_tmp_name(&r[2]) {
                    return Err(format!("unsafe hold name in R_HOLD record: {}", r[2]));
                }
                v2_holds.insert(item_id, r[2].clone());
            }
            "R" => {
                if r.len() != 4 {
                    return Err(format!("malformed R record: {r:?}"));
                }
            }
            "TX_DONE" | "TX_RECOVERED" => {
                if r.len() != 2 {
                    return Err(format!("malformed completion record: {r:?}"));
                }
            }
            // Legacy v1 records
            "S" => {
                if r.len() == 5 {
                    let ix = r[1]
                        .parse::<usize>()
                        .map_err(|_| format!("invalid legacy S index: {}", r[1]))?;
                    if !is_safe_single_component(&r[2]) || !is_safe_single_component(&r[3]) {
                        return Err(format!(
                            "unsafe filename in legacy S record: {} -> {}",
                            r[2], r[3]
                        ));
                    }
                    v1_steps.push((ix, r[2].clone(), r[3].clone(), parse_triple_id(&r[4])));
                } else if r.len() == 3 {
                    if !is_safe_single_component(&r[1]) || !is_safe_single_component(&r[2]) {
                        return Err(format!(
                            "unsafe filename in legacy S record: {} -> {}",
                            r[1], r[2]
                        ));
                    }
                    v1_steps.push((v1_steps.len(), r[1].clone(), r[2].clone(), None));
                } else {
                    return Err(format!("malformed legacy S record: {r:?}"));
                }
            }
            "C" => {
                if r.len() < 2 {
                    return Err(format!("malformed legacy C record: {r:?}"));
                }
            }
            other => {
                return Err(format!("unknown record tag '{other}' in rename journal"));
            }
        }
    }

    let Some((dir, expected_dir_id)) = target_dir else {
        return Err("rename journal missing target directory record".to_string());
    };

    if is_v2 {
        for item in &mut v2_items {
            if let Some(h) = v2_holds.get(&item.item_id) {
                item.hold = Some(h.clone());
            }
        }
        return Ok((dir, expected_dir_id, tx_id, v2_items));
    }

    // Backward-compatible legacy v1 reconstruction: ALWAYS link `orig -> ~rf*.tmp` with its
    // paired `~rf*.tmp -> final` so `C\t<tmp_step_ix>` NEVER marks an unfinished logical item done!
    let mut consumed = HashSet::<usize>::new();
    let mut items = Vec::new();
    for (i, (_, from, to, fid)) in v1_steps.iter().enumerate() {
        if consumed.contains(&i) {
            continue;
        }
        if is_safe_tmp_name(to) {
            let mut paired_final = None;
            for (j, (_, f2, t2, fid2)) in v1_steps.iter().enumerate() {
                if j > i && !consumed.contains(&j) && f2 == to {
                    consumed.insert(j);
                    paired_final = Some((t2.clone(), *fid2));
                    break;
                }
            }
            let (final_name, pair_fid) = match paired_final {
                Some((t2, fid2)) => (t2, fid.or(fid2)),
                None => (from.clone(), *fid),
            };
            items.push(LogicalRenameItem {
                item_id: items.len(),
                orig: from.clone(),
                tmp: Some(to.clone()),
                final_name,
                file_id: pair_fid,
                hold: v2_holds.get(&items.len()).cloned(),
            });
        } else if !is_safe_tmp_name(from) {
            items.push(LogicalRenameItem {
                item_id: items.len(),
                orig: from.clone(),
                tmp: None,
                final_name: to.clone(),
                file_id: *fid,
                hold: v2_holds.get(&items.len()).cloned(),
            });
        } else {
            // Orphan `~rf*.tmp -> final` without preceding `orig -> tmp`: ambiguous!
            return Err(format!(
                "ambiguous legacy rename journal step '{from} -> {to}' without original name"
            ));
        }
    }
    Ok((dir, expected_dir_id, tx_id, items))
}

/// Discovers interrupted (unlocked) batch-rename `.rnj` journals in `rec_dir` without deleting or
/// modifying any file on disk (Codex A07: never silently auto-rollback on startup!).
pub fn list_interrupted_renames(rec_dir: &std::path::Path) -> Vec<InterruptedRename> {
    if rf_core::sec::is_symlink_or_reparse(rec_dir).unwrap_or(true) {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(rec_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("rnj") {
            continue;
        }
        // Never follow symlinked, reparse-point, or non-regular (e.g. FIFO/dir) journal entries.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || rf_core::sec::is_symlink_or_reparse(&path).unwrap_or(true)
        {
            continue;
        }
        // Exclusive lock check: skip journals held open by any live process.
        if rnj_io::in_use(&path) {
            continue;
        }
        match rnj_io::read_checked(&path) {
            Ok(report) => {
                let target_dir = report
                    .records
                    .iter()
                    .find(|r| r.first().map(String::as_str) == Some("D") && r.len() >= 2)
                    .map(|r| std::path::PathBuf::from(&r[1]))
                    .unwrap_or_default();
                let step_count = report
                    .records
                    .iter()
                    .filter(|r| matches!(r.first().map(String::as_str), Some("L") | Some("S")))
                    .count();
                out.push(InterruptedRename {
                    journal: path,
                    target_dir,
                    step_count,
                    has_corrupt_tail: report.has_corrupt_tail,
                });
            }
            Err(_) => {
                out.push(InterruptedRename {
                    journal: path,
                    target_dir: std::path::PathBuf::new(),
                    step_count: 0,
                    has_corrupt_tail: true,
                });
            }
        }
    }
    out.sort_by(|a, b| a.journal.cmp(&b.journal));
    out
}

/// Rolls back an interrupted batch-rename `.rnj` journal as a coordinated transaction:
/// - Handles both `.rnj` v2 (`V\t2`) and backward-compatible legacy v1 (`D`/`S`/`C`).
/// - Links temporary staging steps with their logical final transitions.
/// - Requires verified directory and per-file `NodeIdentity` before moving anything.
/// - Never treats `AccessDenied` / sharing violations as `NotFound`.
/// - Resolves cyclic rename chains in dependency-safe order (with durable `R_HOLD` if needed)
///   without overwriting unrelated files.
/// - Retains `.rnj` whenever any error, conflict, ambiguity, or corrupt tail remains.
pub fn rollback_rename_journal(journal_path: &std::path::Path) -> RenameRecoveryOutcome {
    let mut out = RenameRecoveryOutcome::default();
    match std::fs::symlink_metadata(journal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || rf_core::sec::is_symlink_or_reparse(journal_path).unwrap_or(true)
            {
                out.errors.push(format!(
                    "refusing to read symlink or non-regular rename journal '{}'",
                    journal_path.display()
                ));
                return out;
            }
        }
        Err(e) => {
            out.errors.push(format!(
                "failed inspecting rename journal '{}': {e}",
                journal_path.display()
            ));
            return out;
        }
    }
    if rnj_io::in_use(journal_path) {
        out.errors.push(format!(
            "rename journal '{}' is currently locked by a live process",
            journal_path.display()
        ));
        return out;
    }
    let report = match rnj_io::read_checked(journal_path) {
        Ok(r) => r,
        Err(e) => {
            out.errors.push(format!(
                "failed reading rename journal '{}': {e}",
                journal_path.display()
            ));
            return out;
        }
    };
    out.has_corrupt_tail = report.has_corrupt_tail;

    let (dir, expected_dir_id, tx_id, items) = match parse_rename_journal(&report.records) {
        Ok(parsed) => parsed,
        Err(e) => {
            out.errors.push(format!(
                "invalid rename journal '{}': {e}",
                journal_path.display()
            ));
            return out;
        }
    };

    let Some(exp_dir_id) = expected_dir_id else {
        out.errors.push(format!(
            "rename journal '{}' missing verified target directory identity; preserving files untouched",
            journal_path.display()
        ));
        return out;
    };
    match probe_recovery_path(&dir) {
        ProbeState::Present {
            id,
            is_dir: true,
            is_reparse: false,
            ..
        } if id == exp_dir_id => {}
        ProbeState::Present { .. } => {
            out.errors.push(format!(
                "target directory '{}' identity changed; refusing automatic rename rollback",
                dir.display()
            ));
            return out;
        }
        ProbeState::Absent => {
            out.errors.push(format!(
                "target directory '{}' not found; retaining rename journal",
                dir.display()
            ));
            return out;
        }
        ProbeState::Inaccessible(msg) => {
            out.errors.push(format!(
                "cannot inspect target directory '{}': {msg}",
                dir.display()
            ));
            return out;
        }
    }

    if items.is_empty() {
        if !out.has_corrupt_tail {
            match rnj_io::remove_journal_checked(journal_path) {
                Ok(()) => out.journal_removed = true,
                Err(e) => out.errors.push(format!(
                    "failed removing empty rename journal '{}': {e}",
                    journal_path.display()
                )),
            }
        }
        return out;
    }

    // Refuse blind moves when ANY logical item lacks a verified `NodeIdentity`.
    let mut missing_id = false;
    for item in &items {
        if item.file_id.is_none() {
            out.conflicts += 1;
            out.errors.push(format!(
                "logical item '{}' -> '{}' lacks verified file identity; refusing automatic move",
                item.orig, item.final_name
            ));
            missing_id = true;
        }
    }
    if missing_id {
        return out;
    }

    // Probe every candidate path referenced by every logical item in this transaction, keyed
    // case-insensitively on Windows so case-only renames (`foo.txt -> FOO.txt`) never collide
    // with themselves while `actual_name` preserves exact on-disk casing.
    let mut path_states: std::collections::HashMap<String, ProbeState> =
        std::collections::HashMap::new();
    let mut probe_names: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for item in &items {
        probe_names
            .entry(recovery_name_key(&item.orig))
            .or_insert_with(|| item.orig.clone());
        probe_names
            .entry(recovery_name_key(&item.final_name))
            .or_insert_with(|| item.final_name.clone());
        if let Some(ref t) = item.tmp {
            probe_names
                .entry(recovery_name_key(t))
                .or_insert_with(|| t.clone());
        }
        if let Some(ref h) = item.hold {
            probe_names
                .entry(recovery_name_key(h))
                .or_insert_with(|| h.clone());
        }
    }
    for (key, name) in probe_names {
        let state = probe_recovery_path(&dir.join(&name));
        if let ProbeState::Inaccessible(ref msg) = state {
            out.errors.push(format!(
                "cannot inspect '{}' during recovery: {msg}",
                dir.join(&name).display()
            ));
        }
        path_states.insert(key, state);
    }

    // Locate where each logical item's verified `NodeIdentity` currently sits.
    let mut current_loc: Vec<Option<String>> = Vec::with_capacity(items.len());
    let mut all_at_final = true;
    let mut all_at_orig = true;
    for item in &items {
        let exp_fid = item.file_id.unwrap();
        let mut candidates: Vec<(String, String)> = Vec::new();
        let mut push_cand = |name: &str| {
            let k = recovery_name_key(name);
            if !candidates.iter().any(|(ek, _)| *ek == k) {
                candidates.push((k, name.to_string()));
            }
        };
        push_cand(&item.orig);
        push_cand(&item.final_name);
        if let Some(ref t) = item.tmp {
            push_cand(t);
        }
        if let Some(ref h) = item.hold {
            push_cand(h);
        }
        let mut matches = Vec::new();
        for (k, c) in &candidates {
            if let Some(ProbeState::Present {
                id,
                is_reparse: false,
                actual_name,
                ..
            }) = path_states.get(k)
                && *id == exp_fid
            {
                matches.push(actual_name.clone().unwrap_or_else(|| c.clone()));
            }
        }
        match matches.as_slice() {
            [only] => {
                if only != &item.final_name {
                    all_at_final = false;
                }
                if only != &item.orig {
                    all_at_orig = false;
                }
                // Check for unexpected unrelated occupant sitting on `item.tmp` when not holding our file.
                if let Some(ref t) = item.tmp
                    && recovery_name_key(only) != recovery_name_key(t)
                    && matches!(
                        path_states.get(&recovery_name_key(t)),
                        Some(ProbeState::Present { .. })
                    )
                {
                    out.conflicts += 1;
                    out.errors.push(format!(
                        "temp path '{}' holds an unrelated file; preserved untouched",
                        dir.join(t).display()
                    ));
                }
                current_loc.push(Some(only.clone()));
            }
            [] => {
                all_at_final = false;
                all_at_orig = false;
                // Distinguish unrelated substitution from missing file.
                let unrelated_at_tmp = item.tmp.as_ref().is_some_and(|t| {
                    matches!(
                        path_states.get(&recovery_name_key(t)),
                        Some(ProbeState::Present { .. })
                    )
                });
                let unrelated_at_orig = matches!(
                    path_states.get(&recovery_name_key(&item.orig)),
                    Some(ProbeState::Present { .. })
                );
                if unrelated_at_tmp || unrelated_at_orig {
                    out.conflicts += 1;
                    out.errors.push(format!(
                        "verified identity {} for '{}' not found; existing occupant preserved untouched",
                        format_triple_id(exp_fid),
                        item.orig
                    ));
                } else {
                    out.errors.push(format!(
                        "verified identity {} for '{}' missing from orig/tmp/final paths",
                        format_triple_id(exp_fid),
                        item.orig
                    ));
                }
                current_loc.push(None);
            }
            many => {
                all_at_final = false;
                all_at_orig = false;
                out.conflicts += 1;
                out.errors.push(format!(
                    "ambiguous duplicate identity {} found at {many:?}",
                    format_triple_id(exp_fid)
                ));
                current_loc.push(None);
            }
        }
    }

    // If any error/conflict occurred during inspection, preserve everything & retain `.rnj`.
    if !out.errors.is_empty() || out.conflicts > 0 {
        return out;
    }

    // All items already verified at their intended final paths (e.g., crash right after last
    // rename before completion marker, or during `.rnj` cleanup).
    if all_at_final {
        out.completed_already = items.len();
        if !out.has_corrupt_tail {
            let mut w = match rnj_io::Writer::append(journal_path) {
                Ok(w) => w,
                Err(e) => {
                    out.errors.push(format!(
                        "cannot acquire/append rename journal '{}' before cleanup: {e}",
                        journal_path.display()
                    ));
                    return out;
                }
            };
            if let Err(e) = w.record(&["TX_RECOVERED", &tx_id]).and_then(|()| w.sync()) {
                out.errors.push(format!(
                    "failed recording TX_RECOVERED in '{}': {e}",
                    journal_path.display()
                ));
                return out;
            }
            drop(w);
            if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
                out.errors.push(format!("journal cleanup fault: {e}"));
                return out;
            }
            match rnj_io::remove_journal_checked(journal_path) {
                Ok(()) => out.journal_removed = true,
                Err(e) => out.errors.push(format!(
                    "failed removing resolved rename journal '{}': {e}",
                    journal_path.display()
                )),
            }
        }
        return out;
    }

    // All items already verified at their original paths (idempotent repeated recovery).
    if all_at_orig {
        if !out.has_corrupt_tail {
            let w = match rnj_io::Writer::append(journal_path) {
                Ok(w) => w,
                Err(e) => {
                    out.errors.push(format!(
                        "cannot acquire rename journal '{}' before cleanup: {e}",
                        journal_path.display()
                    ));
                    return out;
                }
            };
            drop(w);
            if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
                out.errors.push(format!("journal cleanup fault: {e}"));
                return out;
            }
            match rnj_io::remove_journal_checked(journal_path) {
                Ok(()) => out.journal_removed = true,
                Err(e) => out.errors.push(format!(
                    "failed removing resolved rename journal '{}': {e}",
                    journal_path.display()
                )),
            }
        }
        return out;
    }

    // Coordinated dependency-safe rollback of every item not currently at `item.orig`.
    let mut writer_opt = if !out.has_corrupt_tail {
        match rnj_io::Writer::append(journal_path) {
            Ok(w) => Some(w),
            Err(e) => {
                out.errors.push(format!(
                    "cannot acquire/append rename journal '{}' for rollback: {e}",
                    journal_path.display()
                ));
                return out;
            }
        }
    } else {
        None
    };

    let mut remaining: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(i, it)| current_loc[*i].as_deref() != Some(it.orig.as_str()))
        .map(|(i, _)| i)
        .collect();

    while !remaining.is_empty() {
        // 1. Move any item whose `orig` slot is currently `Absent`.
        let mut progressed = false;
        let mut next_remaining = Vec::new();
        for idx in remaining {
            let item = &items[idx];
            let exp_fid = item.file_id.unwrap();
            let cur = current_loc[idx].clone().unwrap();
            let orig_key = recovery_name_key(&item.orig);
            let cur_key = recovery_name_key(&cur);
            let orig_free = match path_states.get(&orig_key) {
                Some(ProbeState::Absent) => true,
                // Case-only rename rollback (`FOO.txt` -> `foo.txt` on Windows NTFS): the slot is
                // occupied only by this exact same verified file identity!
                Some(ProbeState::Present {
                    id,
                    is_reparse: false,
                    ..
                }) if *id == exp_fid && cur_key == orig_key => true,
                _ => false,
            };
            if !orig_free {
                next_remaining.push(idx);
                continue;
            }
            if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringRecoveryMove, idx) {
                out.errors.push(format!(
                    "recovery interrupted before restoring '{}' -> '{}': {e}",
                    cur, item.orig
                ));
                // Stop safely preserving `.rnj` for next recovery pass.
                drop(writer_opt);
                return out;
            }
            let cur_is_dir = matches!(
                path_states.get(&cur_key),
                Some(ProbeState::Present { is_dir: true, .. })
            );
            let src = dir.join(&cur);
            let dst = dir.join(&item.orig);
            match verify_and_rename_noreplace_in_dir(&dir, exp_dir_id, &src, &dst, exp_fid) {
                Ok(()) => {
                    if cur_key != orig_key {
                        path_states.insert(cur_key, ProbeState::Absent);
                    }
                    path_states.insert(
                        orig_key,
                        ProbeState::Present {
                            id: exp_fid,
                            is_reparse: false,
                            is_dir: cur_is_dir,
                            actual_name: Some(item.orig.clone()),
                        },
                    );
                    current_loc[idx] = Some(item.orig.clone());
                    out.restored += 1;
                    progressed = true;
                    if let Some(ref mut w) = writer_opt {
                        let id_s = item.item_id.to_string();
                        if let Err(e) = w
                            .record(&["R", &id_s, &cur, &item.orig])
                            .and_then(|()| w.sync())
                        {
                            out.errors
                                .push(format!("failed syncing recovery record: {e}"));
                        }
                    }
                }
                Err(e) => {
                    out.errors.push(format!(
                        "failed restoring '{}' -> '{}': {e}",
                        src.display(),
                        dst.display()
                    ));
                    next_remaining.push(idx);
                }
            }
        }
        remaining = next_remaining;
        if remaining.is_empty() {
            break;
        }
        if progressed {
            continue;
        }

        // 2. No direct move could proceed. Check if `remaining` is a pure cycle owned by this
        //    transaction (zero unrelated occupants). If so, stage one member into a durable
        //    recovery hold `~rfrec_*.tmp` to break the cycle without overwriting anything!
        let remaining_ids: HashSet<(u32, u32, u32)> = remaining
            .iter()
            .filter_map(|&idx| items[idx].file_id)
            .collect();
        let mut blocker_conflict = false;
        for &idx in &remaining {
            let item = &items[idx];
            match path_states.get(&recovery_name_key(&item.orig)) {
                Some(ProbeState::Present {
                    id,
                    is_reparse: false,
                    ..
                }) if remaining_ids.contains(id) => {}
                Some(ProbeState::Present { .. }) => {
                    out.conflicts += 1;
                    out.errors.push(format!(
                        "cannot restore '{}' because an unrelated file occupies the destination; preserved both versions",
                        item.orig
                    ));
                    blocker_conflict = true;
                }
                _ => {
                    out.errors.push(format!(
                        "cannot restore '{}' because destination state is ambiguous/inaccessible",
                        item.orig
                    ));
                    blocker_conflict = true;
                }
            }
        }
        if blocker_conflict {
            break;
        }

        // Pure cycle detected: pick the first member and move it to a unique unpredictable durable hold file.
        let break_idx = remaining[0];
        let break_item = &items[break_idx];
        let break_fid = break_item.file_id.unwrap();
        let break_cur = current_loc[break_idx].clone().unwrap();
        let break_is_dir = matches!(
            path_states.get(&recovery_name_key(&break_cur)),
            Some(ProbeState::Present { is_dir: true, .. })
        );
        let mut hold_name = None;
        for _ in 0..64 {
            let cand = format!(
                "~rfrec_{}_{}_{:08x}.tmp",
                std::process::id(),
                break_item.item_id,
                next_entropy_u64() as u32
            );
            if matches!(probe_recovery_path(&dir.join(&cand)), ProbeState::Absent) {
                hold_name = Some(cand);
                break;
            }
        }
        let Some(hold_name) = hold_name else {
            out.errors.push(
                "failed allocating unique cycle-break hold name during recovery".to_string(),
            );
            break;
        };
        if let Some(ref mut w) = writer_opt {
            let id_s = break_item.item_id.to_string();
            let fid_s = format_triple_id(break_fid);
            if let Err(e) = w
                .record(&["R_HOLD", &id_s, &hold_name, &fid_s])
                .and_then(|()| w.sync())
            {
                out.errors.push(format!(
                    "failed recording durable recovery hold before breaking cycle: {e}"
                ));
                break;
            }
        } else {
            out.errors.push(
                "cannot record durable recovery hold in read-only or corrupt-tail journal"
                    .to_string(),
            );
            break;
        }
        if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringRecoveryMove, break_idx) {
            out.errors.push(format!(
                "recovery interrupted before cycle-break hold '{}': {e}",
                hold_name
            ));
            break;
        }
        match verify_and_rename_noreplace_in_dir(
            &dir,
            exp_dir_id,
            &dir.join(&break_cur),
            &dir.join(&hold_name),
            break_fid,
        ) {
            Ok(()) => {
                path_states.insert(recovery_name_key(&break_cur), ProbeState::Absent);
                path_states.insert(
                    recovery_name_key(&hold_name),
                    ProbeState::Present {
                        id: break_fid,
                        is_reparse: false,
                        is_dir: break_is_dir,
                        actual_name: Some(hold_name.clone()),
                    },
                );
                current_loc[break_idx] = Some(hold_name);
            }
            Err(e) => {
                out.errors.push(format!(
                    "failed moving '{}' to cycle-break hold '{}': {e}",
                    break_cur, hold_name
                ));
                break;
            }
        }
    }

    let _ = rf_core::sec::sync_dir(dir.as_ref());
    drop(writer_opt);

    let all_back_at_orig = items
        .iter()
        .enumerate()
        .all(|(i, it)| current_loc[i].as_deref() == Some(it.orig.as_str()));
    if all_back_at_orig && out.errors.is_empty() && out.conflicts == 0 && !out.has_corrupt_tail {
        if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
            out.errors.push(format!("journal cleanup fault: {e}"));
            return out;
        }
        match rnj_io::remove_journal_checked(journal_path) {
            Ok(()) => out.journal_removed = true,
            Err(e) => out.errors.push(format!(
                "failed removing rename journal '{}': {e}",
                journal_path.display()
            )),
        }
    }
    out
}

/// Legacy helper delegating to explicit per-journal [`rollback_rename_journal`].
#[allow(dead_code)]
pub fn recover_interrupted_renames(rec_dir: &std::path::Path) -> usize {
    list_interrupted_renames(rec_dir)
        .into_iter()
        .map(|j| rollback_rename_journal(&j.journal).restored)
        .sum()
}

fn build_logical_items(
    dir: &std::path::Path,
    steps: &[rename::Step],
    temp_names: &HashSet<String>,
) -> std::io::Result<(Vec<LogicalRenameItem>, Vec<(usize, &'static str)>)> {
    let mut items = Vec::new();
    let mut step_meta: Vec<(usize, &'static str)> = Vec::with_capacity(steps.len());
    let mut tmp_to_item: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for s in steps {
        if temp_names.contains(&s.to) {
            let fid = file_id_of_handle(&dir.join(&s.from))?;
            let id = items.len();
            items.push(LogicalRenameItem {
                item_id: id,
                orig: s.from.clone(),
                tmp: Some(s.to.clone()),
                final_name: String::new(),
                file_id: Some(fid),
                hold: None,
            });
            tmp_to_item.insert(s.to.clone(), id);
            step_meta.push((id, "TMP"));
        } else if let Some(&id) = tmp_to_item.get(&s.from) {
            items[id].final_name = s.to.clone();
            step_meta.push((id, "FIN"));
        } else {
            let fid = file_id_of_handle(&dir.join(&s.from))?;
            let id = items.len();
            items.push(LogicalRenameItem {
                item_id: id,
                orig: s.from.clone(),
                tmp: None,
                final_name: s.to.clone(),
                file_id: Some(fid),
                hold: None,
            });
            step_meta.push((id, "FIN"));
        }
    }
    Ok((items, step_meta))
}

fn create_rename_journal_v2(
    rec_dir: &std::path::Path,
    dir: &std::path::Path,
    dir_id: (u32, u32, u32),
    tx_id: &str,
    items: &[LogicalRenameItem],
) -> std::io::Result<(std::path::PathBuf, rnj_io::Writer)> {
    match std::fs::symlink_metadata(rec_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || rf_core::sec::is_symlink_or_reparse(rec_dir)?
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "recovery directory is a symlink, reparse point, or not a directory",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(rec_dir)?;
            if rf_core::sec::is_symlink_or_reparse(rec_dir)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "recovery directory became a symlink or reparse point",
                ));
            }
        }
        Err(e) => return Err(e),
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let pid = std::process::id();
    let mut created = None;
    for _ in 0..64 {
        let rand = next_entropy_u64();
        let path = rec_dir.join(format!("rename-{pid}-{ts}-{rand:016x}.rnj"));
        match rnj_io::Writer::create(&path) {
            Ok(w) => {
                created = Some((path, w));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let Some((path, mut w)) = created else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique rename recovery journal",
        ));
    };
    let dir_id_s = format_triple_id(dir_id);
    let dir_str = dir.to_string_lossy().into_owned();
    let count_s = items.len().to_string();
    let written = (|| -> std::io::Result<()> {
        w.record(&["V", "2", tx_id])?;
        w.record(&["D", &dir_str, &dir_id_s])?;
        for item in items {
            let id_s = item.item_id.to_string();
            let tmp_s = item.tmp.as_deref().unwrap_or("-");
            let fid_s = item
                .file_id
                .map(format_triple_id)
                .unwrap_or_else(|| "-".to_string());
            w.record(&["L", &id_s, &item.orig, tmp_s, &item.final_name, &fid_s])?;
        }
        w.record(&["P", &count_s])?;
        w.sync()?;
        let _ = rf_core::sec::sync_parent_dir(&path);
        Ok(())
    })();
    if let Err(e) = written {
        drop(w);
        let _ = std::fs::remove_file(&path);
        let _ = rf_core::sec::sync_parent_dir(&path);
        return Err(e);
    }
    Ok((path, w))
}

fn execute_plan_with_recovery_dir(
    dir: &std::path::Path,
    pairs: &[(String, String)],
    rec_dir: Option<&std::path::Path>,
) -> (Vec<String>, Vec<(String, String)>) {
    static TX_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if !is_safe_dir_path(dir, false) {
        return (
            vec![format!(
                "Batch rename aborted: target directory '{}' contains invalid path components or control characters",
                dir.display()
            )],
            Vec::new(),
        );
    }
    for (from, to) in pairs {
        if !is_safe_single_component(from) || !is_safe_single_component(to) {
            return (
                vec![format!(
                    "Batch rename aborted: unsafe filename in rename pair ('{from}' -> '{to}')"
                )],
                Vec::new(),
            );
        }
    }
    let dir_id = match probe_recovery_path(dir) {
        ProbeState::Present {
            id,
            is_dir: true,
            is_reparse: false,
            ..
        } => id,
        ProbeState::Present { .. } => {
            return (
                vec![format!(
                    "Batch rename aborted: target '{}' is not a plain local directory",
                    dir.display()
                )],
                Vec::new(),
            );
        }
        ProbeState::Absent => {
            return (
                vec![format!(
                    "Batch rename aborted: target directory '{}' not found",
                    dir.display()
                )],
                Vec::new(),
            );
        }
        ProbeState::Inaccessible(msg) => {
            return (
                vec![format!(
                    "Batch rename aborted: cannot inspect directory '{}': {msg}",
                    dir.display()
                )],
                Vec::new(),
            );
        }
    };

    let pid = std::process::id();
    let tmp = |i: usize| {
        for _ in 0..128 {
            let name = format!("~rf{pid}_{i}_{:08x}.tmp", next_entropy_u64() as u32);
            if matches!(probe_recovery_path(&dir.join(&name)), ProbeState::Absent) {
                return name;
            }
        }
        format!("~rf{pid}_{i}_{:016x}.tmp", next_entropy_u64())
    };
    let temps = std::cell::RefCell::new(std::collections::HashMap::<usize, String>::new());
    let steps = rename::plan(pairs, |i| {
        temps
            .borrow_mut()
            .entry(i)
            .or_insert_with(|| tmp(i))
            .clone()
    });
    if steps.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let temp_names: HashSet<String> = temps.borrow().values().cloned().collect();
    let (items, step_meta) = match build_logical_items(dir, &steps, &temp_names) {
        Ok(x) => x,
        Err(e) => {
            return (
                vec![format!(
                    "Batch rename aborted before making changes: failed verifying source file identity: {e}"
                )],
                Vec::new(),
            );
        }
    };

    let tx_id = format!(
        "{pid}-{}-{:x}-{:08x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
        TX_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        next_entropy_u64() as u32
    );

    // Fail BEFORE renaming any file if `.rnj` creation or initial plan sync fails (A07).
    let journal_arc: Option<(
        std::path::PathBuf,
        std::sync::Arc<parking_lot::Mutex<Option<rnj_io::Writer>>>,
        JournalSyncGuard,
    )> = match rec_dir {
        Some(rd) => match create_rename_journal_v2(rd, dir, dir_id, &tx_id, &items) {
            Ok((jp, w)) => {
                let arc = std::sync::Arc::new(parking_lot::Mutex::new(Some(w)));
                let sync_guard = register_journal_sync_guard(arc.clone());
                Some((jp, arc, sync_guard))
            }
            Err(e) => {
                return (
                    vec![format!(
                        "Batch rename aborted before making changes: failed creating recovery journal: {e}"
                    )],
                    Vec::new(),
                );
            }
        },
        None => None,
    };

    let mut errors = Vec::new();
    let mut succeeded = Vec::new();
    let mut journal_failed = false;
    let mut aborted_early = false;

    for (ix, s) in steps.into_iter().enumerate() {
        wait_if_flushing_platform();
        if is_shutting_down_platform() {
            errors.push("Batch rename paused because system shutdown/logoff started; recovery journal retained.".to_string());
            aborted_early = true;
            break;
        }
        let (item_id, phase) = step_meta[ix];
        let exp_fid = items[item_id].file_id.unwrap();
        let fid_s = format_triple_id(exp_fid);
        let ix_s = ix.to_string();
        let id_s = item_id.to_string();

        if let Err(e) = inject_rename_fault(RenameFaultPoint::BeforeIntent, ix) {
            errors.push(format!(
                "Batch rename interrupted before intent (step {ix}): {e}"
            ));
            aborted_early = true;
            break;
        }

        // Write & sync durable intent BEFORE the filesystem rename.
        if let Some((_, ref arc, _)) = journal_arc {
            let write_res =
                inject_rename_fault(RenameFaultPoint::JournalWriteError, ix).and_then(|()| {
                    let mut guard = arc.lock();
                    let w = guard.as_mut().ok_or_else(|| {
                        std::io::Error::other("rename journal writer closed unexpectedly")
                    })?;
                    w.record(&["I", &ix_s, &id_s, phase, &s.from, &s.to, &fid_s])
                });
            if let Err(e) = write_res {
                errors.push(format!(
                    "Batch rename aborted before step {ix} ({} → {}): journal write failed: {e}",
                    s.from, s.to
                ));
                journal_failed = true;
                aborted_early = true;
                break;
            }
            let sync_res =
                inject_rename_fault(RenameFaultPoint::JournalSyncError, ix).and_then(|()| {
                    let mut guard = arc.lock();
                    let w = guard.as_mut().ok_or_else(|| {
                        std::io::Error::other("rename journal writer closed unexpectedly")
                    })?;
                    w.sync()
                });
            if let Err(e) = sync_res {
                errors.push(format!(
                    "Batch rename aborted before step {ix} ({} → {}): journal sync failed: {e}",
                    s.from, s.to
                ));
                journal_failed = true;
                aborted_early = true;
                break;
            }
        }

        if let Err(e) = inject_rename_fault(RenameFaultPoint::AfterIntentBeforeRename, ix) {
            errors.push(format!(
                "Batch rename interrupted after intent before rename (step {ix}): {e}"
            ));
            aborted_early = true;
            break;
        }
        if phase == "FIN"
            && let Err(e) = inject_rename_fault(RenameFaultPoint::DuringFinalPublish, ix)
        {
            errors.push(format!(
                "Batch rename interrupted during final publish (step {ix}): {e}"
            ));
            aborted_early = true;
            break;
        }

        match verify_and_rename_noreplace_in_dir(
            dir,
            dir_id,
            &dir.join(&s.from),
            &dir.join(&s.to),
            exp_fid,
        ) {
            Ok(()) => {
                let post_fault = if phase == "TMP" {
                    inject_rename_fault(RenameFaultPoint::AfterTmpStage, ix)
                } else {
                    inject_rename_fault(RenameFaultPoint::AfterFinalBeforeCompletion, ix)
                }
                .and_then(|()| {
                    inject_rename_fault(RenameFaultPoint::AfterRenameBeforeCompletion, ix)
                });
                if let Err(e) = post_fault {
                    errors.push(format!(
                        "Batch rename interrupted after renaming '{}' → '{}' before completion record: {e}",
                        s.from, s.to
                    ));
                    aborted_early = true;
                    break;
                }
                if let Some((_, ref arc, _)) = journal_arc {
                    let k_res = {
                        let mut guard = arc.lock();
                        if let Some(ref mut w) = *guard {
                            w.record(&["K", &ix_s, &id_s, phase])
                                .and_then(|()| w.sync())
                        } else {
                            Err(std::io::Error::other("rename journal writer missing"))
                        }
                    };
                    if let Err(e) = k_res {
                        errors.push(format!(
                            "Batch rename stopped after step {ix} ({} → {}): completion sync failed: {e}",
                            s.from, s.to
                        ));
                        journal_failed = true;
                        aborted_early = true;
                        break;
                    }
                }
                if phase == "FIN" {
                    succeeded.push((items[item_id].orig.clone(), s.to.clone()));
                }
            }
            Err(e) => {
                errors.push(format!("{} → {}: {e}", items[item_id].orig, s.to));
                aborted_early = true;
                break;
            }
        }
    }

    let _ = rf_core::sec::sync_dir(dir.as_ref());

    // If a step failed mid-flight (and NOT due to a journal I/O failure or shutdown), roll back
    // cleanly through the coordinated transaction recoverer so cyclic swaps never strand `.tmp`.
    let mut rolled_back_cleanly = false;
    if let Some((jp, arc, sync_guard)) = journal_arc {
        if !aborted_early && errors.is_empty() && !journal_failed {
            let done_res = {
                let mut guard = arc.lock();
                if let Some(ref mut w) = *guard {
                    w.record(&["TX_DONE", &tx_id]).and_then(|()| w.sync())
                } else {
                    Err(std::io::Error::other("rename journal writer missing"))
                }
            };
            drop(arc.lock().take());
            drop(sync_guard);
            match done_res {
                Ok(()) => {
                    if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
                        errors.push(format!("failed removing completed rename journal: {e}"));
                    } else if let Err(e) = rnj_io::remove_journal_checked(&jp) {
                        errors.push(format!(
                            "failed removing completed rename journal '{}': {e}",
                            jp.display()
                        ));
                    }
                }
                Err(e) => {
                    errors.push(format!("failed syncing TX_DONE for rename journal: {e}"));
                }
            }
        } else {
            // Release exclusive journal lock before optional coordinated rollback.
            drop(arc.lock().take());
            drop(sync_guard);
            if !journal_failed && !is_shutting_down_platform() {
                let rec = rollback_rename_journal(&jp);
                if rec.journal_removed && rec.errors.is_empty() && rec.conflicts == 0 {
                    rolled_back_cleanly = true;
                    succeeded.clear();
                } else if !rec.errors.is_empty() {
                    errors.extend(rec.errors);
                }
            }
        }
        let _ = rolled_back_cleanly;
    }

    (errors, succeeded)
}

fn execute_plan_internal(
    dir: &std::path::Path,
    pairs: &[(String, String)],
) -> (Vec<String>, Vec<(String, String)>) {
    #[cfg(windows)]
    let rec_dir = rf_win::fastcopy::journal_dir().or_else(crate::settings::recovery_dir);
    #[cfg(not(windows))]
    let rec_dir = crate::settings::recovery_dir();
    execute_plan_with_recovery_dir(dir, pairs, rec_dir.as_deref())
}

fn checkbox(id: &'static str, label: &'static str, on: bool, p: &Palette) -> Stateful<Div> {
    h_flex()
        .id(id)
        .gap_2()
        .items_center()
        .cursor_pointer()
        .text_sm()
        .child(
            div()
                .size(px(16.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(4.))
                .border_1()
                .border_color(if on { p.accent } else { p.text_tertiary })
                .when(on, |d| d.bg(p.accent))
                .when(on, |d| {
                    d.child(Icon::new(L::Check).size(px(12.)).text_color(p.accent_text))
                }),
        )
        .child(label)
}

fn chip(id: impl Into<ElementId>, label: &'static str, on: bool, p: &Palette) -> Stateful<Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded(theme::RADIUS_SM)
        .text_sm()
        .cursor_pointer()
        .when(on, |d| d.bg(p.card_bg).text_color(p.text).shadow_sm())
        .when(!on, |d| {
            d.text_color(p.text_secondary)
                .hover(|s| s.text_color(p.text))
        })
        .child(label)
}

fn button(
    id: &'static str,
    label: &'static str,
    primary: bool,
    enabled: bool,
    p: &Palette,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(32.))
        .px_4()
        .flex()
        .items_center()
        .justify_center()
        .rounded(theme::RADIUS_SM)
        .text_sm()
        .when(primary, |d| {
            d.bg(p.accent)
                .text_color(p.accent_text)
                .border_2()
                .border_color(transparent_black())
        })
        .when(!primary, |d| d.bg(p.hover))
        .when(enabled && primary, |d| {
            d.cursor_pointer()
                .hover(|s| p.dialog_primary_hover(s))
                .active(|s| s.bg(p.dialog_colored_button(p.accent, true)))
        })
        .when(enabled && !primary, |d| {
            d.cursor_pointer()
                .hover(|s| s.bg(p.dialog_button_hover()))
                .active(|s| s.bg(p.dialog_button_pressed()))
        })
        .when(!enabled, |d| d.opacity(0.45))
        .child(label)
}

fn field(label: &'static str, input: &Entity<InputState>, p: &Palette) -> Div {
    v_flex()
        .gap_1()
        .flex_1()
        .min_w_0()
        .child(div().text_xs().text_color(p.text_secondary).child(label))
        .child(crate::text_menu::input(input))
}

impl Render for BulkRename {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let conflicts = self.conflicts();
        let changed = self.changed();
        let can_apply = self.can_apply();
        let has_errors = !self.errors.is_empty();

        let header = h_flex()
            .px_4()
            .py_3()
            .gap_2()
            .items_center()
            .border_b_1()
            .border_color(p.divider)
            .child(
                Icon::new(L::List)
                    .size(px(18.))
                    .text_color(p.text_secondary),
            )
            .child(
                v_flex()
                    .flex_1()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(t!("Toplu yeniden adlandır")),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_secondary)
                            .child(crate::i18n::items(self.names.len())),
                    ),
            )
            .child(
                div()
                    .id("br-close")
                    .size(px(28.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(theme::RADIUS_SM)
                    .cursor_pointer()
                    .hover(|s| s.bg(p.hover))
                    .child(Icon::new(L::X).size(px(14.)))
                    .on_click(cx.listener(|_, _, _, cx| cx.emit(BulkRenameEvent::Close))),
            );

        // Mode segmented control
        let tabs = [
            (Tab::Find, t!("Bul ve değiştir")),
            (Tab::Pattern, t!("Desen")),
            (Tab::Case, t!("Büyük/küçük harf")),
            (Tab::Affix, t!("Önek/sonek")),
        ];
        let mut seg = h_flex()
            .p_0p5()
            .gap_0p5()
            .rounded(theme::RADIUS)
            .bg(p.hover);
        for (i, (t, label)) in tabs.into_iter().enumerate() {
            seg = seg.child(
                chip(("br-tab", i), label, self.tab == t, &p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.tab = t;
                        this.recompute(cx);
                    },
                )),
            );
        }

        let controls: AnyElement = match self.tab {
            Tab::Find => v_flex()
                .gap_2()
                .child(h_flex().gap_3().child(field(t!("Bul"), &self.find, &p)).child(field(t!("Değiştir"), &self.replace, &p)))
                .child(
                    h_flex()
                        .gap_4()
                        .child(checkbox("br-ci", t!("Büyük/küçük harfe duyarsız"), self.case_insensitive, &p).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.case_insensitive = !this.case_insensitive;
                                this.recompute(cx);
                            }),
                        ))
                        .child(checkbox("br-re", t!("Düzenli ifade (regex, $1 grupları)"), self.regex, &p).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.regex = !this.regex;
                                this.recompute(cx);
                            },
                        ))),
                )
                .into_any_element(),
            Tab::Pattern => v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_3()
                        .child(field(t!("Desen"), &self.pattern, &p))
                        .child(div().w(px(80.)).child(field(t!("Başlangıç"), &self.start, &p)))
                        .child(div().w(px(80.)).child(field(t!("Adım"), &self.step, &p))),
                )
                // the parts a pattern is made of, one click each (issue 435: a number, today's date, the dates of the file)
                .child({
                    let mut row = h_flex().gap_1().flex_wrap().items_center().child(div().text_xs().text_color(p.text_secondary).mr_1().child(t!("Ekle:")));
                    for (i, (label, token)) in [
                        (t!("Sıra numarası"), "{n:02}"),
                        (t!("Özgün ad"), "{name}"),
                        (t!("Bugünün tarihi"), "{today}"),
                        (t!("Oluşturma tarihi"), "{created}"),
                        (t!("Değiştirme tarihi"), "{date}"),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        row = row.child(chip(("br-ins", i), label, false, &p).on_click(cx.listener(move |this, _, window, cx| {
                            this.pattern.update(cx, |s, cx| {
                                // (after something, with a "_" between unless it already ends with a separator)
                                let now = s.value().to_string();
                                let sep = if now.is_empty() || now.ends_with(['_', '-', ' ', '.', '(', '[']) { "" } else { "_" };
                                let v = format!("{now}{sep}{token}");
                                s.set_value(v, window, cx);
                            });
                            this.recompute(cx);
                        })));
                    }
                    row
                })
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_secondary)
                        .child(t!("{n} sayaç ({n:03} sıfırla doldurur) · {name} özgün ad · {ext} uzantı · {date} değiştirme, {created} oluşturma, {today} bugünün tarihi (YYYY-AA-GG)")),
                )
                .into_any_element(),
            Tab::Case => {
                let mut row = h_flex().p_0p5().gap_0p5().rounded(theme::RADIUS).bg(p.hover).w_auto();
                for (i, (k, label)) in [(CaseKind::Lower, t!("küçük harf")), (CaseKind::Upper, t!("BÜYÜK HARF")), (CaseKind::Title, t!("Başlık Düzeni"))]
                    .into_iter()
                    .enumerate()
                {
                    row = row.child(chip(("br-case", i), label, self.case_kind == k, &p).on_click(cx.listener(move |this, _, _, cx| {
                        this.case_kind = k;
                        this.recompute(cx);
                    })));
                }
                h_flex().child(row).into_any_element()
            }
            Tab::Affix => h_flex()
                .gap_3()
                .child(field(t!("Önek"), &self.prefix, &p))
                .child(field(t!("Sonek (uzantıdan önce)"), &self.suffix, &p))
                .into_any_element(),
        };

        let options = h_flex().items_center().child(
            checkbox("br-ext", t!("Uzantıyı da değiştir"), self.include_ext, &p).on_click(
                cx.listener(|this, _, _, cx| {
                    this.include_ext = !this.include_ext;
                    this.recompute(cx);
                }),
            ),
        );

        let top = v_flex()
            .px_4()
            .py_3()
            .gap_3()
            .child(h_flex().child(seg))
            .child(controls)
            .child(options);

        let list_head = h_flex()
            .px_4()
            .py_1()
            .gap_2()
            .text_xs()
            .text_color(p.text_secondary)
            .border_t_1()
            .border_b_1()
            .border_color(p.divider)
            .child(div().flex_1().child(t!("Eski ad")))
            .child(div().w(px(16.)))
            .child(div().flex_1().child(t!("Yeni ad")));

        let n = self.names.len();
        let list = uniform_list(
            "br-rows",
            n,
            cx.processor(move |this, range: std::ops::Range<usize>, window, _cx| {
                let p = Palette::for_window(window);
                range
                    .map(|i| {
                        let old = this.names[i].clone();
                        let (new_text, err, changed) = match &this.results[i] {
                            Ok(nn) => (nn.clone(), None, *nn != old),
                            Err(e) => (String::new(), Some(crate::i18n::td(&e.to_string())), false),
                        };
                        let bad = err.is_some();
                        h_flex()
                            .id(("br-row", i))
                            .w_full()
                            .h(px(28.))
                            .px_3()
                            .gap_2()
                            .items_center()
                            .rounded(theme::RADIUS_SM)
                            .text_sm()
                            .when(bad, |d| d.bg(p.danger.opacity(0.10)))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .text_color(p.text_secondary)
                                    .child(old),
                            )
                            .child(
                                Icon::new(L::ArrowRight)
                                    .size(px(14.))
                                    .text_color(p.text_tertiary),
                            )
                            .child(match err {
                                Some(e) => h_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_1()
                                    .items_center()
                                    .text_color(p.danger)
                                    .child(Icon::new(L::TriangleAlert).size(px(13.)))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .text_ellipsis()
                                            .whitespace_nowrap()
                                            .child(e),
                                    )
                                    .into_any_element(),
                                None => div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .when(changed, |d| {
                                        d.text_color(p.text).font_weight(FontWeight::MEDIUM)
                                    })
                                    .when(!changed, |d| d.text_color(p.text_tertiary))
                                    .child(new_text)
                                    .into_any_element(),
                            })
                            .into_any_element()
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1()
        .p_1p5();

        let status = if has_errors {
            format!(
                "{} {}",
                crate::i18n::items(self.errors.len()),
                t!("yeniden adlandırılamadı")
            )
        } else if self.applying {
            t!("Uygulanıyor…").to_string()
        } else if conflicts > 0 {
            format!("{conflicts} {}", t!("çakışma var, düzeltmeden uygulanamaz"))
        } else {
            format!("{} {}", crate::i18n::items(changed), t!("değişecek"))
        };

        let footer = h_flex()
            .px_4()
            .py_3()
            .gap_2()
            .items_center()
            .border_t_1()
            .border_color(p.divider)
            .child(
                div()
                    .flex_1()
                    .text_sm()
                    .text_color(if conflicts > 0 || has_errors {
                        p.danger
                    } else {
                        p.text_secondary
                    })
                    .child(status),
            )
            .child(
                button(
                    "br-cancel",
                    if has_errors {
                        t!("Kapat")
                    } else {
                        t!("İptal")
                    },
                    false,
                    true,
                    &p,
                )
                .on_click(cx.listener(|_, _, _, cx| cx.emit(BulkRenameEvent::Close))),
            )
            .child(
                button("br-apply", t!("Uygula"), true, can_apply, &p)
                    .on_click(cx.listener(|this, _, _, cx| this.apply(cx))),
            );

        let errors_box = has_errors.then(|| {
            v_flex()
                .max_h(px(90.))
                .overflow_hidden()
                .px_4()
                .py_2()
                .gap_0p5()
                .bg(p.danger.opacity(0.10))
                .text_xs()
                .text_color(p.danger)
                .children(
                    self.errors
                        .iter()
                        .take(6)
                        .map(|e| div().child(crate::i18n::td(e))),
                )
        });

        v_flex()
            .w(px(720.))
            .h(px(520.))
            .rounded(px(12.))
            .overflow_hidden()
            .bg(p.card_bg)
            .border_1()
            .border_color(p.border)
            .shadow_lg()
            .text_color(p.text)
            // Escape leaves, as in every other dialog (the inputs keep their other keys; a text
            // menu open over an input takes the first Escape for itself)
            .capture_key_down(cx.listener(|_, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape"
                    && !ev.keystroke.modifiers.modified()
                    && !crate::fluent_menu::is_open(cx)
                {
                    cx.stop_propagation();
                    cx.emit(BulkRenameEvent::Close);
                }
            }))
            .child(header)
            .child(top)
            .child(list_head)
            .child(list)
            .children(errors_box)
            .child(footer)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::can_bulk_rename;
    #[cfg(windows)]
    use super::run_plan;

    #[test]
    fn can_bulk_rename_requires_at_least_two_same_plain_parent_items() {
        assert!(!can_bulk_rename(&[]));
        #[cfg(windows)]
        let (p1, p2, pb, pz1, pz2) = (
            PathBuf::from(r"C:\a\one.txt"),
            PathBuf::from(r"C:\a\two.txt"),
            PathBuf::from(r"C:\b\two.txt"),
            PathBuf::from(r"C:\a\pack.zip\one.txt"),
            PathBuf::from(r"C:\a\pack.zip\two.txt"),
        );
        #[cfg(not(windows))]
        let (p1, p2, pb, pz1, pz2) = (
            PathBuf::from("/a/one.txt"),
            PathBuf::from("/a/two.txt"),
            PathBuf::from("/b/two.txt"),
            PathBuf::from("/a/pack.zip/one.txt"),
            PathBuf::from("/a/pack.zip/two.txt"),
        );
        assert!(!can_bulk_rename(std::slice::from_ref(&p1)));
        assert!(can_bulk_rename(&[p1.clone(), p2]));
        assert!(!can_bulk_rename(&[p1, pb]));
        assert!(!can_bulk_rename(&[
            PathBuf::from("ftp://host/a/one.txt"),
            PathBuf::from("ftp://host/a/two.txt")
        ]));
        assert!(!can_bulk_rename(&[pz1, pz2]));
    }

    #[cfg(windows)]
    #[test]
    fn run_plan_rollback_preserves_files_when_swap_step_fails() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir =
            std::env::temp_dir().join(format!("rf-bulkrename-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.join("b.txt"), b"beta").unwrap();
        // Hold a.txt exclusively so moving a.txt -> b.txt (and tmp -> a.txt) fails;
        // rollback must restore b.txt from its temp file without replacing a.txt.
        let _lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.join("a.txt"))
            .unwrap();
        let errs = run_plan(
            &dir,
            &[
                ("a.txt".into(), "b.txt".into()),
                ("b.txt".into(), "a.txt".into()),
            ],
        );
        drop(_lock);
        assert!(!errs.is_empty(), "locked swap must report errors");
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"beta");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cyclic_75_file_batch_rename_roundtrips_via_single_undo_plan() {
        let dir = std::env::temp_dir().join(format!("rf-bulkrename-75-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let n = 75usize;
        let mut pairs = Vec::with_capacity(n);
        for i in 0..n {
            let src = format!("f{i:03}.txt");
            let dst = format!("f{:03}.txt", (i + 1) % n);
            std::fs::write(dir.join(&src), format!("payload-{i}")).unwrap();
            pairs.push((src, dst));
        }
        let errs = super::run_plan_without_undo(&dir, &pairs);
        assert!(
            errs.is_empty(),
            "forward cyclic 75-file rename failed: {errs:?}"
        );
        for i in 0..n {
            let dst = format!("f{:03}.txt", (i + 1) % n);
            assert_eq!(
                std::fs::read_to_string(dir.join(&dst)).unwrap(),
                format!("payload-{i}")
            );
        }
        // Single inverse pass restores every single file back to its original name/content.
        let inv: Vec<(String, String)> = pairs.into_iter().map(|(a, b)| (b, a)).collect();
        let errs = super::run_plan_without_undo(&dir, &inv);
        assert!(
            errs.is_empty(),
            "inverse cyclic 75-file rename failed: {errs:?}"
        );
        for i in 0..n {
            let src = format!("f{i:03}.txt");
            assert_eq!(
                std::fs::read_to_string(dir.join(&src)).unwrap(),
                format!("payload-{i}")
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_interrupted_renames_restores_stranded_tmp_and_removes_rnj() {
        let root = std::env::temp_dir().join(format!("rf-rnj-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("work");
        let rec = root.join("Recovery");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&rec).unwrap();
        // Simulate crash after moving `a.txt` -> `~rf99999_0_0.tmp`
        let tmp_p = dir.join("~rf99999_0_0.tmp");
        std::fs::write(&tmp_p, b"SAVED-ALPHA").unwrap();
        let dir_id = super::capture_dir_id(&dir)
            .map(|(v, h, l)| format!("{v}:{h}:{l}"))
            .unwrap();
        let file_id = super::capture_file_id_str(&tmp_p);
        let rnj = rec.join("rename-99999-12345.rnj");
        {
            let mut w = super::rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["S", "0", "a.txt", "~rf99999_0_0.tmp", &file_id])
                .unwrap();
            w.record(&["S", "1", "~rf99999_0_0.tmp", "b.txt", &file_id])
                .unwrap();
            w.sync().unwrap();
        }
        let restored = super::recover_interrupted_renames(&rec);
        assert_eq!(restored, 1);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"SAVED-ALPHA");
        assert!(!tmp_p.exists());
        assert!(!rnj.exists(), "resolved .rnj must be removed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a07_rnj_lock_skip_abort_before_rename_and_substituted_tmp_inode() {
        let root = std::env::temp_dir().join(format!("rf-rnj-a07-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("work");
        let rec = root.join("Recovery");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&rec).unwrap();

        // 1. Live exclusive lock held on `.rnj` -> list_interrupted_renames MUST skip it.
        let active_rnj = rec.join("rename-active-1.rnj");
        let live_writer = super::rnj_io::Writer::create(&active_rnj).unwrap();
        assert!(
            super::list_interrupted_renames(&rec).is_empty(),
            "locked .rnj must be skipped"
        );
        drop(live_writer);

        // 2. Journal creation failure (file blocking rec_dir) -> aborts BEFORE renaming any file!
        let src = dir.join("orig.txt");
        std::fs::write(&src, b"KEEP-NAME").unwrap();
        let bad_rec = root.join("not_a_dir");
        std::fs::write(&bad_rec, b"blocker").unwrap();
        let (errs, done) = super::execute_plan_with_recovery_dir(
            &dir,
            &[("orig.txt".to_string(), "renamed.txt".to_string())],
            Some(&bad_rec),
        );
        assert!(!errs.is_empty());
        assert!(done.is_empty());
        assert!(
            src.is_file(),
            "source must remain untouched when .rnj cannot be created"
        );
        assert!(!dir.join("renamed.txt").exists());

        // 3. Substituted `~rf*.tmp` inode -> rollback preserves substitute & retains `.rnj`.
        let swap_tmp = dir.join("~rf88888_0_0.tmp");
        std::fs::write(&swap_tmp, b"OLD").unwrap();
        let orig_fid = super::capture_file_id_str(&swap_tmp);
        let sub_holder = dir.join("unrelated-substitute-holder.dat");
        std::fs::write(&sub_holder, b"UNRELATED-SUBSTITUTE").unwrap();
        std::fs::remove_file(&swap_tmp).unwrap();
        std::fs::rename(&sub_holder, &swap_tmp).unwrap();
        let dir_id = super::capture_dir_id(&dir)
            .map(|(v, h, l)| format!("{v}:{h}:{l}"))
            .unwrap();
        let swap_rnj = rec.join("rename-88888-swap.rnj");
        {
            let mut w = super::rnj_io::Writer::create(&swap_rnj).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["S", "0", "alpha.txt", "~rf88888_0_0.tmp", &orig_fid])
                .unwrap();
            w.sync().unwrap();
        }
        let outcome = super::rollback_rename_journal(&swap_rnj);
        assert_eq!(outcome.conflicts, 1);
        assert!(!outcome.journal_removed);
        assert!(swap_rnj.is_file());
        assert_eq!(std::fs::read(&swap_tmp).unwrap(), b"UNRELATED-SUBSTITUTE");

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod a07_v3_tests {
    use super::*;
    use core::prelude::v1::test;

    fn mkroot(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("rf-a07-v3-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("work");
        let rec = root.join("Recovery");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&rec).unwrap();
        (root, dir, rec)
    }

    fn set_fault(f: Option<Box<dyn FnMut(RenameFaultPoint, usize) -> std::io::Result<()>>>) {
        RENAME_FAULT_HOOK.with(|slot| *slot.borrow_mut() = f);
    }

    #[test]
    fn a07_v3_legacy_v1_committed_tmp_step_is_still_recovered_and_arabic_cycle_works() {
        let (root, dir, rec) = mkroot("legacy-c0");
        // Reproduce exact A-v2 review defect: legacy v1 journal has `C\t0` on `orig -> ~rf*.tmp`.
        let tmp_p = dir.join("~rf77777_0_0.tmp");
        std::fs::write(&tmp_p, b"ARABIC-CONTENT").unwrap();
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let fid = capture_file_id_str(&tmp_p);
        let rnj = rec.join("rename-legacy-c0.rnj");
        {
            let mut w = rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["S", "0", "تقرير_١.txt", "~rf77777_0_0.tmp", &fid])
                .unwrap();
            w.record(&["S", "1", "~rf77777_0_0.tmp", "تقرير_٢.txt", &fid])
                .unwrap();
            w.record(&["C", "0"]).unwrap();
            w.sync().unwrap();
        }
        let out = rollback_rename_journal(&rnj);
        assert_eq!(out.restored, 1, "{out:?}");
        assert!(out.journal_removed, "{out:?}");
        assert_eq!(
            std::fs::read(dir.join("تقرير_١.txt")).unwrap(),
            b"ARABIC-CONTENT"
        );
        assert!(!tmp_p.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a07_v3_three_file_cycle_pure_rotation_breaks_cycle_with_durable_hold() {
        let (root, dir, rec) = mkroot("3cycle-hold");
        // Simulate a partially rotated 3-file cycle: A is at B, B is at C, C is at A (zero free slots!).
        std::fs::write(dir.join("A.txt"), b"DATA-C").unwrap();
        std::fs::write(dir.join("B.txt"), b"DATA-A").unwrap();
        std::fs::write(dir.join("C.txt"), b"DATA-B").unwrap();
        let fid_c = format_triple_id(file_id_of_handle(&dir.join("A.txt")).unwrap());
        let fid_a = format_triple_id(file_id_of_handle(&dir.join("B.txt")).unwrap());
        let fid_b = format_triple_id(file_id_of_handle(&dir.join("C.txt")).unwrap());
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let rnj = rec.join("rename-3cycle.rnj");
        {
            let mut w = rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["V", "2", "tx3"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["L", "0", "A.txt", "~rf1_0_0.tmp", "B.txt", &fid_a])
                .unwrap();
            w.record(&["L", "1", "B.txt", "~rf1_1_0.tmp", "C.txt", &fid_b])
                .unwrap();
            w.record(&["L", "2", "C.txt", "~rf1_2_0.tmp", "A.txt", &fid_c])
                .unwrap();
            w.record(&["P", "3"]).unwrap();
            w.sync().unwrap();
        }
        // First pass is NOT all_at_final (each file is at final — wait, let's verify: A->B has fid_a at B!).
        // If we instead place fid_a at tmp, fid_b at A, fid_c at B -> pure coordinated rollback restores A, B, C!
        std::fs::remove_file(&rnj).unwrap();
        std::fs::rename(dir.join("B.txt"), dir.join("~rf1_0_0.tmp")).unwrap();
        std::fs::write(dir.join("B.txt"), b"DATA-C").unwrap();
        let fid_c2 = format_triple_id(file_id_of_handle(&dir.join("B.txt")).unwrap());
        {
            let mut w = rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["V", "2", "tx3b"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["L", "0", "A.txt", "~rf1_0_0.tmp", "B.txt", &fid_a])
                .unwrap();
            w.record(&["L", "1", "B.txt", "~rf1_1_0.tmp", "C.txt", &fid_b])
                .unwrap();
            w.record(&["L", "2", "C.txt", "~rf1_2_0.tmp", "A.txt", &fid_c2])
                .unwrap();
            w.record(&["P", "3"]).unwrap();
            w.sync().unwrap();
        }
        // A is at ~rf1_0_0.tmp, B is at C.txt, C is at B.txt, while A.txt is occupied by unrelated -> must NOT overwrite!
        let out_conflict = rollback_rename_journal(&rnj);
        assert!(out_conflict.conflicts >= 1, "{out_conflict:?}");
        assert!(!out_conflict.journal_removed);
        assert_eq!(std::fs::read(dir.join("A.txt")).unwrap(), b"DATA-C");
        assert_eq!(std::fs::read(dir.join("~rf1_0_0.tmp")).unwrap(), b"DATA-A");
        // Remove unrelated A.txt blocker -> coordinated rollback restores all 3 files & cleans `.rnj`!
        std::fs::remove_file(dir.join("A.txt")).unwrap();
        std::fs::rename(dir.join("B.txt"), dir.join("B_hold")).unwrap();
        std::fs::rename(dir.join("B_hold"), dir.join("C_tmp")).unwrap();
        std::fs::remove_file(dir.join("C_tmp")).unwrap();
        std::fs::rename(dir.join("C.txt"), dir.join("B.txt")).unwrap();
        std::fs::write(dir.join("C.txt"), b"DATA-C").unwrap();
        let fid_c3 = format_triple_id(file_id_of_handle(&dir.join("C.txt")).unwrap());
        std::fs::remove_file(&rnj).unwrap();
        {
            let mut w = rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["V", "2", "tx3c"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["L", "0", "A.txt", "~rf1_0_0.tmp", "B.txt", &fid_a])
                .unwrap();
            w.record(&["L", "1", "B.txt", "-", "C.txt", &fid_b])
                .unwrap();
            w.record(&["L", "2", "C.txt", "-", "A.txt", &fid_c3])
                .unwrap();
            w.record(&["P", "3"]).unwrap();
            w.sync().unwrap();
        }
        let out_ok = rollback_rename_journal(&rnj);
        assert_eq!(out_ok.errors, Vec::<String>::new(), "{out_ok:?}");
        assert!(out_ok.journal_removed);
        assert_eq!(std::fs::read(dir.join("A.txt")).unwrap(), b"DATA-A");
        assert_eq!(std::fs::read(dir.join("B.txt")).unwrap(), b"DATA-B");
        assert_eq!(std::fs::read(dir.join("C.txt")).unwrap(), b"DATA-C");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[cfg(windows)]
    fn case_only_rename_journal_rollback_restores_original_casing() {
        let (root, dir, rec) = mkroot("case-only-rollback");
        let orig = dir.join("FOO.txt");
        std::fs::write(&orig, b"CASE-ONLY-PAYLOAD").unwrap();
        let fid = format_triple_id(file_id_of_handle(&orig).unwrap());
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let rnj = rec.join("rename-case-only.rnj");
        {
            let mut w = rf_win::journal::Writer::create(&rnj).unwrap();
            w.record(&["V", "2", "txcase"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["L", "0", "foo.txt", "~rf1_0_0.tmp", "FOO.txt", &fid])
                .unwrap();
            // Add a second incomplete item still at temp so `all_at_final` is false and rollback runs.
            let b_tmp = dir.join("~rf1_1_0.tmp");
            std::fs::write(&b_tmp, b"SECOND-FILE").unwrap();
            let fid2 = format_triple_id(file_id_of_handle(&b_tmp).unwrap());
            w.record(&["L", "1", "bar.txt", "~rf1_1_0.tmp", "baz.txt", &fid2])
                .unwrap();
            w.record(&["P", "2"]).unwrap();
            w.sync().unwrap();
        }
        let out = rollback_rename_journal(&rnj);
        assert_eq!(out.errors, Vec::<String>::new(), "{out:?}");
        assert_eq!(out.conflicts, 0, "{out:?}");
        assert!(out.journal_removed);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n == "foo.txt"),
            "expected exact original lowercase casing 'foo.txt', got {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "bar.txt"),
            "expected restored 'bar.txt', got {names:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a07_v3_fault_injection_every_boundary_journal_errors_and_idempotency() {
        for (tag, fault) in [
            ("before-intent", RenameFaultPoint::BeforeIntent),
            ("after-intent", RenameFaultPoint::AfterIntentBeforeRename),
            ("after-tmp", RenameFaultPoint::AfterTmpStage),
            ("during-fin", RenameFaultPoint::DuringFinalPublish),
            ("after-fin", RenameFaultPoint::AfterFinalBeforeCompletion),
            ("jrn-write", RenameFaultPoint::JournalWriteError),
            ("jrn-sync", RenameFaultPoint::JournalSyncError),
        ] {
            let (root, dir, rec) = mkroot(tag);
            std::fs::write(dir.join("alpha.txt"), b"AAA").unwrap();
            std::fs::write(dir.join("beta.txt"), b"BBB").unwrap();
            let mut fired = false;
            set_fault(Some(Box::new(move |pt, _ix| {
                if pt == fault && !fired {
                    fired = true;
                    Err(std::io::Error::other("injected fault"))
                } else {
                    Ok(())
                }
            })));
            let (errs, _) = execute_plan_with_recovery_dir(
                &dir,
                &[
                    ("alpha.txt".into(), "beta.txt".into()),
                    ("beta.txt".into(), "alpha.txt".into()),
                ],
                Some(&rec),
            );
            set_fault(None);
            assert!(!errs.is_empty(), "{tag}: fault must report error");
            // Recover any retained `.rnj` twice (idempotent consecutive recovery).
            for j in list_interrupted_renames(&rec) {
                let r1 = rollback_rename_journal(&j.journal);
                assert!(r1.errors.is_empty(), "{tag} rec1 failed: {r1:?}");
            }
            assert!(
                list_interrupted_renames(&rec).is_empty(),
                "{tag}: no unresolved .rnj may remain after clean recovery"
            );
            let a = std::fs::read(dir.join("alpha.txt")).unwrap();
            let b = std::fs::read(dir.join("beta.txt")).unwrap();
            assert!(
                (a == b"AAA" && b == b"BBB") || (a == b"BBB" && b == b"AAA"),
                "{tag}: original payloads lost or corrupted: a={a:?}, b={b:?}"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a07_v3_missing_id_and_access_denied_and_mixed_arabic_60_files() {
        let (root, dir, rec) = mkroot("mixed-60");
        // 1. Legacy record lacking verified identity must refuse moving and retain `.rnj`.
        let orphan_tmp = dir.join("~rf55555_0_0.tmp");
        std::fs::write(&orphan_tmp, b"NO-ID").unwrap();
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let no_id_rnj = rec.join("rename-noid.rnj");
        {
            let mut w = rnj_io::Writer::create(&no_id_rnj).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["S", "0", "orig.txt", "~rf55555_0_0.tmp", "-"])
                .unwrap();
            w.sync().unwrap();
        }
        let out_noid = rollback_rename_journal(&no_id_rnj);
        assert!(out_noid.conflicts >= 1 && !out_noid.journal_removed);
        assert!(orphan_tmp.is_file());
        std::fs::remove_file(&no_id_rnj).unwrap();

        // 2. Mixed Arabic/English 60-file batch with cyclic subset round-trips cleanly.
        let mut pairs = Vec::new();
        for i in 0..60usize {
            let src = format!("تقرير_report_{i:02}.txt");
            let dst = format!("تقرير_report_{:02}.txt", (i + 1) % 60);
            std::fs::write(dir.join(&src), format!("ملف-{i}")).unwrap();
            pairs.push((src, dst));
        }
        let (errs, done) = execute_plan_with_recovery_dir(&dir, &pairs, Some(&rec));
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(done.len(), 60);
        assert!(list_interrupted_renames(&rec).is_empty());
        assert_eq!(
            std::fs::read_to_string(dir.join("تقرير_report_01.txt")).unwrap(),
            "ملف-0"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a07_v3_interrupted_recovery_and_cleanup_fault_retains_rnj() {
        let (root, dir, rec) = mkroot("rec-interrupt");
        let tmp_p = dir.join("~rf66666_0_0.tmp");
        std::fs::write(&tmp_p, b"RECOVER-ME").unwrap();
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let fid = format_triple_id(file_id_of_handle(&tmp_p).unwrap());
        let rnj = rec.join("rename-rec-int.rnj");
        {
            let mut w = rnj_io::Writer::create(&rnj).unwrap();
            w.record(&["V", "2", "txrec"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&[
                "L",
                "0",
                "final_orig.txt",
                "~rf66666_0_0.tmp",
                "b.txt",
                &fid,
            ])
            .unwrap();
            w.record(&["P", "1"]).unwrap();
            w.sync().unwrap();
        }
        // Interrupt during recovery move -> retains `.rnj` and preserves tmp.
        set_fault(Some(Box::new(|pt, _| {
            if pt == RenameFaultPoint::DuringRecoveryMove {
                Err(std::io::Error::other("simulated recovery crash"))
            } else {
                Ok(())
            }
        })));
        let r_int = rollback_rename_journal(&rnj);
        set_fault(None);
        assert!(!r_int.journal_removed && rnj.is_file() && tmp_p.is_file());

        // Cleanup fault after restoring file -> retains `.rnj` safely.
        set_fault(Some(Box::new(|pt, _| {
            if pt == RenameFaultPoint::DuringJournalCleanup {
                Err(std::io::Error::other("cleanup failed"))
            } else {
                Ok(())
            }
        })));
        let r_clean = rollback_rename_journal(&rnj);
        set_fault(None);
        assert!(!r_clean.journal_removed && rnj.is_file());
        assert_eq!(
            std::fs::read(dir.join("final_orig.txt")).unwrap(),
            b"RECOVER-ME"
        );

        // Consecutive second recovery succeeds cleanly and removes `.rnj` (idempotent!).
        let r_final = rollback_rename_journal(&rnj);
        assert!(r_final.journal_removed && r_final.errors.is_empty());
        assert!(!rnj.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bulk_rename_rejects_path_traversal_journal_injection_and_duplicate_records() {
        // Verify IEEE CRC-32 test vector matches `crc32fast::hash` wire format.
        assert_eq!(rnj_io::crc32_ieee(b"123456789"), 0xcbf4_3926);

        let (root, dir, rec) = mkroot("sec-trav");
        let outside = root.join("outside.txt");
        std::fs::write(&outside, b"OUTSIDE-VICTIM").unwrap();
        std::fs::write(dir.join("safe.txt"), b"INSIDE").unwrap();
        let dir_id = format_triple_id(capture_dir_id(&dir).unwrap());
        let fid_safe = format_triple_id(file_id_of_handle(&dir.join("safe.txt")).unwrap());

        // 1. Direct plan execution must reject traversal, absolute paths, separators, and control chars.
        for bad_pair in [
            ("../outside.txt", "stolen.txt"),
            ("safe.txt", "../escaped.txt"),
            ("safe.txt", "/tmp/abs_escape.txt"),
            ("safe.txt", "sub/nested.txt"),
            ("safe.txt", r"sub\nested.txt"),
            ("safe.txt", "C:drive.txt"),
            ("safe.txt", "bad\tfield.txt"),
            ("safe.txt", "bad\nline.txt"),
            ("safe.txt", "bad\0nul.txt"),
            ("safe.txt", ".."),
            (".", "other.txt"),
        ] {
            let (errs, done) = execute_plan_with_recovery_dir(
                &dir,
                &[(bad_pair.0.to_string(), bad_pair.1.to_string())],
                Some(&rec),
            );
            assert!(!errs.is_empty(), "must reject unsafe pair {bad_pair:?}");
            assert!(done.is_empty());
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"OUTSIDE-VICTIM");
        assert!(dir.join("safe.txt").is_file());

        // 2. Crafted `.rnj` containing path traversal in `orig` or `final_name` MUST be rejected.
        let evil_rnj = rec.join("rename-evil-trav.rnj");
        {
            let mut w = rnj_io::Writer::create(&evil_rnj).unwrap();
            w.record(&["V", "2", "txevil"]).unwrap();
            w.record(&["D", &dir.to_string_lossy(), &dir_id]).unwrap();
            w.record(&["L", "0", "../outside.txt", "-", "safe.txt", &fid_safe])
                .unwrap();
            w.record(&["P", "1"]).unwrap();
            w.sync().unwrap();
        }
        let out_evil = rollback_rename_journal(&evil_rnj);
        assert!(!out_evil.errors.is_empty());
        assert!(!out_evil.journal_removed);
        assert_eq!(std::fs::read(&outside).unwrap(), b"OUTSIDE-VICTIM");
        assert!(dir.join("safe.txt").is_file());

        // 3. Duplicate `D` record or duplicate `L` item_id must be rejected by parser.
        let dup_d = vec![
            vec!["V".into(), "2".into(), "tx1".into()],
            vec!["D".into(), dir.to_string_lossy().into_owned(), dir_id.clone()],
            vec!["D".into(), root.to_string_lossy().into_owned(), dir_id.clone()],
        ];
        assert!(parse_rename_journal(&dup_d).is_err());

        let dup_id = vec![
            vec!["V".into(), "2".into(), "tx1".into()],
            vec!["D".into(), dir.to_string_lossy().into_owned(), dir_id.clone()],
            vec!["L".into(), "0".into(), "a.txt".into(), "-".into(), "b.txt".into(), fid_safe.clone()],
            vec!["L".into(), "0".into(), "c.txt".into(), "-".into(), "d.txt".into(), fid_safe],
        ];
        assert!(parse_rename_journal(&dup_id).is_err());

        // 4. Writer::record rejects control chars (\t, \n, \r, \0) preventing journal injection.
        let inj_rnj = rec.join("rename-inj.rnj");
        let mut w = rnj_io::Writer::create(&inj_rnj).unwrap();
        assert!(w.record(&["D", "a\tb", "1:2:3"]).is_err());
        assert!(w.record(&["D", "a\nb", "1:2:3"]).is_err());
        assert!(w.record(&["D", "a\0b", "1:2:3"]).is_err());
        drop(w);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn bulk_rename_unix_rejects_symlink_sources_dirs_journals_and_fifo_journals() {
        let (root, dir, rec) = mkroot("sec-unix");
        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"SECRET-VICTIM").unwrap();

        // 1. Symlink source inside target dir must be refused before any rename happens.
        let sym_src = dir.join("sym.txt");
        std::os::unix::fs::symlink(&victim, &sym_src).unwrap();
        let (errs, done) = execute_plan_with_recovery_dir(
            &dir,
            &[("sym.txt".into(), "renamed_sym.txt".into())],
            Some(&rec),
        );
        assert!(!errs.is_empty(), "symlink source must be rejected");
        assert!(done.is_empty());
        assert!(std::fs::symlink_metadata(&sym_src).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&victim).unwrap(), b"SECRET-VICTIM");
        std::fs::remove_file(&sym_src).unwrap();

        // 2. Symlink target directory must be rejected.
        let sym_dir = root.join("sym_work");
        std::os::unix::fs::symlink(&dir, &sym_dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"A").unwrap();
        let (errs, _) = execute_plan_with_recovery_dir(
            &sym_dir,
            &[("a.txt".into(), "b.txt".into())],
            Some(&rec),
        );
        assert!(!errs.is_empty(), "symlink target dir must be rejected");
        assert!(dir.join("a.txt").is_file());

        // 3. Symlink recovery directory must be rejected.
        let sym_rec = root.join("sym_rec");
        std::os::unix::fs::symlink(&rec, &sym_rec).unwrap();
        let (errs, _) = execute_plan_with_recovery_dir(
            &dir,
            &[("a.txt".into(), "b.txt".into())],
            Some(&sym_rec),
        );
        assert!(!errs.is_empty(), "symlink recovery dir must be rejected");
        assert!(dir.join("a.txt").is_file());
        assert!(list_interrupted_renames(&sym_rec).is_empty());

        // 4. Symlink `.rnj` journal and FIFO `.rnj` journal must be skipped / refused without hanging.
        let sym_rnj = rec.join("evil-link.rnj");
        std::os::unix::fs::symlink(&victim, &sym_rnj).unwrap();
        let fifo_rnj = rec.join("trap-fifo.rnj");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_rnj)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());

        assert!(
            list_interrupted_renames(&rec).is_empty(),
            "list_interrupted_renames must skip symlink and FIFO .rnj entries without blocking"
        );
        let out_sym = rollback_rename_journal(&sym_rnj);
        assert!(!out_sym.errors.is_empty() && !out_sym.journal_removed);
        let out_fifo = rollback_rename_journal(&fifo_rnj);
        assert!(!out_fifo.errors.is_empty() && !out_fifo.journal_removed);
        assert!(rnj_io::Writer::append(&sym_rnj).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"SECRET-VICTIM");

        // 5. Pre-placed predictable `~rf<pid>_0_0.tmp` symlink must not break swap or clobber victim.
        std::fs::write(dir.join("x.txt"), b"X-DATA").unwrap();
        std::fs::write(dir.join("y.txt"), b"Y-DATA").unwrap();
        let predictable_tmp = dir.join(format!("~rf{}_0_0.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &predictable_tmp).unwrap();
        let (errs, done) = execute_plan_with_recovery_dir(
            &dir,
            &[
                ("x.txt".into(), "y.txt".into()),
                ("y.txt".into(), "x.txt".into()),
            ],
            Some(&rec),
        );
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(done.len(), 2);
        assert_eq!(std::fs::read(dir.join("x.txt")).unwrap(), b"Y-DATA");
        assert_eq!(std::fs::read(dir.join("y.txt")).unwrap(), b"X-DATA");
        assert_eq!(std::fs::read(&victim).unwrap(), b"SECRET-VICTIM");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redteam_wave4_verbatim_unc_trailing_slash_and_locked_rollback() {
        for bad in [
            r"\\?\C:\dir\..\escape",
            r"\\evil\share\dir",
            "//evil/share/dir",
            r"/\evil\share",
            r"/tmp/ok/.. /escape",
            r"C:\ok\.. \escape",
            r"\??\C:\ok",
        ] {
            assert!(
                !is_safe_dir_path(std::path::Path::new(bad), false),
                "is_safe_dir_path must reject {bad:?}"
            );
        }
        assert!(is_safe_dir_path(std::path::Path::new("/tmp/safe_dir"), false));

        #[cfg(unix)]
        {
            let root = std::env::temp_dir().join(format!(
                "rf-bulkrename-w4-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            let real_dir = root.join("real");
            std::fs::create_dir_all(&real_dir).unwrap();
            let sym_dir = root.join("sym");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            let sym_with_slash = std::path::PathBuf::from(format!("{}/", sym_dir.display()));
            let sym_with_dot = std::path::PathBuf::from(format!("{}/.", sym_dir.display()));
            for sym_variant in [&sym_with_slash, &sym_with_dot] {
                match probe_recovery_path(sym_variant) {
                    ProbeState::Present { is_reparse, .. } => {
                        assert!(
                            is_reparse,
                            "trailing-slash or /. symlink dir {sym_variant:?} must report is_reparse=true"
                        );
                    }
                    other => panic!("expected Present(is_reparse=true) for {sym_variant:?}, got {other:?}"),
                }
            }

            // Locked .rnj journal must cause rollback_rename_journal to fail closed without renaming files.
            let rec = root.join("rec");
            std::fs::create_dir_all(&rec).unwrap();
            let f1 = real_dir.join("a.txt");
            let ftmp = real_dir.join("~rf_stage.tmp");
            std::fs::write(&ftmp, b"DATA").unwrap();
            let ProbeState::Present { id, .. } = probe_recovery_path(&ftmp) else {
                panic!("expected Present for ftmp");
            };
            let jp = rec.join("locked.rnj");
            let mut w = rnj_io::Writer::create(&jp).unwrap();
            w.record(&["V", "2", "tx1"]).unwrap();
            w.record(&["D", &real_dir.to_string_lossy(), &format!("{:x}:{:x}:{:x}", id.0, id.1, id.2)]).unwrap();
            w.record(&["L", "0", "a.txt", "b.txt", &format!("{:x}:{:x}:{:x}", id.0, id.1, id.2)]).unwrap();
            w.record(&["M", "0", "STG", "a.txt", "~rf_stage.tmp"]).unwrap();
            w.sync().unwrap();
            // Keep `w` alive (holding exclusive flock on `jp`) while attempting rollback.
            let out = rollback_rename_journal(&jp);
            assert!(!out.errors.is_empty(), "locked journal must fail closed");
            assert!(!out.journal_removed, "locked journal must not be deleted");
            assert!(ftmp.is_file() && !f1.exists(), "files must not move while journal is locked");
            drop(w);

            // Locked .rnj journal in `all_at_final` state must ALSO fail closed without unlinking the journal.
            let final_f = real_dir.join("final_only.txt");
            std::fs::write(&final_f, b"DONE").unwrap();
            let ProbeState::Present { id: fid, .. } = probe_recovery_path(&final_f) else {
                panic!("expected Present for final_f");
            };
            let jp_final = rec.join("locked-final.rnj");
            let mut wf = rnj_io::Writer::create(&jp_final).unwrap();
            wf.record(&["V", "2", "tx2"]).unwrap();
            wf.record(&["D", &real_dir.to_string_lossy(), &format!("{:x}:{:x}:{:x}", fid.0, fid.1, fid.2)]).unwrap();
            wf.record(&["L", "0", "orig_only.txt", "final_only.txt", &format!("{:x}:{:x}:{:x}", fid.0, fid.1, fid.2)]).unwrap();
            wf.sync().unwrap();
            let out_final = rollback_rename_journal(&jp_final);
            assert!(
                !out_final.errors.is_empty(),
                "locked all_at_final journal must fail closed"
            );
            assert!(
                !out_final.journal_removed && jp_final.is_file(),
                "locked all_at_final journal must NOT be unlinked"
            );
            drop(wf);

            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
