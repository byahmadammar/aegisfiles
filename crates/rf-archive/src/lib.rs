//! rf-archive: archive reading / extraction / creation / editing for the "Sıkıştır / Çıkar" actions
//! and for browsing archives like folders.
//!
//! Windows-only (ZIP timestamps go through the Windows time-zone APIs). Every function here is
//! blocking (disk + CPU): call off the UI thread. Rust / C dependencies: `zip`, `sevenz-rust2`,
//! `tar` + `flate2` / `zstd` / `lzma-rust2` / `bzip2` (libbz2-rs, pure Rust), our own `rarchive`
//! (RAR, and ZIP / 7z reading), `hadris-iso` / `hadris-udf` (pure Rust).
//!
//! | Format | List / extract | Create | Add / delete | Password |
//! |---|---|---|---|---|
//! | zip | yes | yes (deflate / store) | yes (raw copy of untouched entries) | read ZipCrypto + AES; write AES-256 |
//! | 7z | yes | yes (LZMA2 / copy) | yes (raw copy of untouched blocks) | read + write AES-256 (+ header encryption) |
//! | tar, tar.gz / tgz, tar.zst / tzst, tar.xz / txz, tar.bz2 / tbz2 | yes | tar.zst only | yes (same codec) | no |
//! | gz, xz, zst, bz2 (single file) | yes | no | no | no |
//! | rar 1.5 - 5 (incl. `.partN.rar`, `.r00` sets) | yes | no | no | read (RAR 3 - 5) |
//! | iso (ISO 9660 + Rock Ridge + Joliet, UDF 1.02 - 2.01) | yes | no | no | no |
//!
//! Split volumes (`name.7z.001`, `name.zip.001`, `name.tar.zst.001`, `name.001`, `name.iso.001`)
//! are read through one chained reader; give the first part (`.001`). The inner format comes from
//! the name before `.001` or from the magic bytes (zip / 7z). See [`volume_set`]. RAR sets are
//! followed by rarchive from any part's path.
//!
//! Known gaps:
//! * Creating RAR / ISO, creating tar.xz / tar.bz2 (zip, 7z, tar, tar.gz and tar.zst are written,
//!   optionally cut into `.001` parts).
//! * RAR 1.3 / 1.4, the RAR 1.5 / 2.0 encryption, a set with a part missing and RAR 7
//!   dictionaries over 4 GB are refused with a message saying why (nothing is written); RAR split
//!   as `x.rar.001` is not supported.
//! * UDF 2.50+ (metadata / virtual partitions: Blu-ray, rewritable media) and multi-session ISOs.
//! * Spanned zips in the `.z01` style (only 7-Zip style `.001` splits).
//! * Editing: tar entries other than files / dirs / links are dropped, non-UTF-8 tar names are
//!   rewritten lossily; archives are rewritten as a whole.
//!
//! # Passwords
//! [`list_with`], [`extract_with`], [`add`], [`delete`] take [`Options`]. A missing / wrong
//! password surfaces as a [`PasswordError`] inside the `anyhow::Error` (`downcast_ref`).
//! [`needs_password`] is a cheap probe. [`compress_with`] encrypts zip / 7z; tar.zst refuses.
//!
//! # Extraction policy
//! * Entry names are validated before anything is written to disk (zip / 7z) or when reached
//!   (tar streams): absolute paths and `..` components abort the whole extraction with an error
//!   (zip-slip protection). Characters Windows does not allow in a name (`< > : " | ? *`, control
//!   characters, a trailing dot or space) are written as `_`, as Explorer and 7-Zip do, which also
//!   leaves no drive prefix (`C:`) or alternate data stream (`file:stream`) to be written.
//! * **Existing files are never overwritten** unless [`Options::taken`] says so: a colliding file is auto-renamed to
//!   `name (2).ext`, `name (3).ext`, ... Directories merge into existing directories.
//! * Symbolic / hard links inside archives are skipped (counted in [`ExtractStats::skipped`]).
//! * File modification times are restored; directory times are not.

pub mod checksum;
mod convert;
mod edit;
mod iso;
mod names;
mod own;
mod pardeflate;
mod parwrite;
#[cfg(unix)]
pub(crate) mod posix_fs;
mod rar;
mod timeconv;
pub mod tr;
mod volume;
mod winrar;
mod zipwrite;

pub use edit::{EditStats, add, create_dir, delete, is_editable, rename};
pub use volume::volume_set;
use volume::{open_source, source_len};
pub use winrar::{compress_rar, rar_exe};

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};

const CHUNK: usize = 256 * 1024;
const REPARSE_POINT: u32 = 0x400;

/// Returned (inside `anyhow::Error`, detect with `downcast_ref::<Cancelled>()`) when the
/// `cancelled` callback fired.
#[derive(Debug, Clone, Copy)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("İptal edildi")
    }
}
impl std::error::Error for Cancelled {}

/// Returned (inside `anyhow::Error`, detect with `downcast_ref::<PasswordError>()`) when an
/// archive is encrypted and no password / a wrong password was supplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    /// The archive is encrypted and no password was given.
    Required,
    /// A password was given but it does not decrypt the archive.
    Wrong,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PasswordError::Required => crate::tr::tr("Bu arşiv parolalı"),
            PasswordError::Wrong => crate::tr::tr("Parola yanlış"),
        })
    }
}
impl std::error::Error for PasswordError {}

/// Per-job warning collector isolating metadata warnings across concurrent extractions (A09).
pub type WarningLog = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// Options for reading ([`list_with`], [`extract_with`], [`add`], [`delete`]).
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub password: Option<String>,
    /// Extraction only: paths inside the archive to write (a folder brings everything under
    /// it); empty = everything. Zip, 7z and RAR skip the other members without decoding them
    /// where the format allows; other formats read past them.
    pub only: Vec<String>,
    /// Extraction only: the most bytes written in all. A member whose stream turns out bigger than its header said stops the
    /// extraction with an error, whatever the header claimed (a private security report: a small crafted archive selected for the
    /// preview could fill the temp folder). `None`: no limit (an extraction the user asked for, with its progress and its Cancel).
    pub max_bytes: Option<u64>,
    /// Extraction only: what becomes of files whose names the destination has already, by their path in it. A file that is not in
    /// here keeps both.
    pub taken: HashMap<PathBuf, Taken>,
    /// Target `(volume_serial, file_index_high, file_index_low)` identities captured at conflict
    /// detection / user confirmation time. Required whenever an approved overwrite proceeds (A09).
    pub approved_targets: HashMap<PathBuf, (u32, u32, u32)>,
    /// Optional recovery directory for durable `.rfaside.rec` records during archive replacements.
    pub recovery_dir: Option<PathBuf>,
    /// Job-scoped metadata warning buffer (isolated per extraction job; never leaked globally).
    pub warnings: WarningLog,
}

/// What an extraction does with a file whose name the destination has already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// Both stay, the new one as `name (2).ext`.
    KeepBoth,
    /// Both stay, the new one under this name.
    As(String),
    Replace,
    Skip,
}

/// A file of an archive whose name the destination has already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    /// Its path in the archive, `/` separated.
    pub name: String,
    pub size: u64,
    /// Unix milliseconds, 0 when unknown.
    pub modified_ms: i64,
    /// The file that is there.
    pub there: PathBuf,
    /// Regular non-reparse file identity captured when the conflict was detected (A09).
    pub target_id: Option<(u32, u32, u32)>,
}

/// Where [`extract_asking`] puts what it extracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Into the folder given.
    Folder,
    /// Into a folder in it named after the archive.
    Named,
    /// Into one of the two, as [`smart_dest`] picks.
    Smart,
}

thread_local! {
    /// [`Options::max_bytes`] of the extraction running on this thread (the writers read it where the options do not reach).
    static MAX_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
    /// Compressed archive byte length for streaming decompression ratio-cap checks.
    static ARCHIVE_PACKED_LEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Whether the caller passed an explicit `opts.max_bytes` cap.
    static EXPLICIT_MAX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// `:Zone.Identifier:$DATA` bytes captured from the source archive on NTFS so extracted files preserve Mark-of-the-Web.
    static SOURCE_ZONE_ID: std::cell::RefCell<Option<std::sync::Arc<[u8]>>> = const { std::cell::RefCell::new(None) };
    /// Job-scoped warning collector for the extraction currently running on this thread (A09).
    static JOB_WARNINGS: std::cell::RefCell<Option<WarningLog>> = const { std::cell::RefCell::new(None) };
    /// Job-scoped approved overwrite target identities captured at confirmation time (A09).
    static JOB_APPROVED_TARGETS: std::cell::RefCell<Option<HashMap<PathBuf, (u32, u32, u32)>>> = const { std::cell::RefCell::new(None) };
    /// Job-scoped recovery directory for durable `.rfaside.rec` replacement journals (A09).
    static JOB_RECOVERY_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Deterministic fault-injection boundaries for A09 handle-bound `.rfaside` replacement tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveReplaceFault {
    AfterMoveAsideBeforePublish,
    PublishFails,
    RollbackFails,
    AttrRestoreFails,
    DuringRecoveryMove,
}

#[cfg(test)]
thread_local! {
    static ARCHIVE_REPLACE_FAULT_HOOK: std::cell::RefCell<
        Option<Box<dyn FnMut(ArchiveReplaceFault) -> io::Result<()>>>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn inject_archive_fault(point: ArchiveReplaceFault) -> io::Result<()> {
    ARCHIVE_REPLACE_FAULT_HOOK.with(|slot| {
        if let Some(cb) = slot.borrow_mut().as_mut() {
            cb(point)
        } else {
            Ok(())
        }
    })
}

#[cfg(not(test))]
#[inline]
fn inject_archive_fault(_point: ArchiveReplaceFault) -> io::Result<()> {
    Ok(())
}

/// Returns true when streamed extraction output exceeds either the explicit byte cap or the
/// default bomb-protection ratio cap (`> 64 MiB` extracted AND `> 1024:1` expansion ratio).
pub(crate) fn exceeds_stream_caps(
    written_total: u64,
    max_bytes: u64,
    packed_len: u64,
    explicit_max: bool,
) -> bool {
    if written_total > max_bytes {
        return true;
    }
    !explicit_max
        && packed_len > 0
        && written_total > (64 << 20)
        && written_total / packed_len.max(1) > 1024
}

pub(crate) fn current_zone_id() -> Option<std::sync::Arc<[u8]>> {
    SOURCE_ZONE_ID.with(|z| z.borrow().clone())
}

pub(crate) fn current_job_warnings() -> Option<WarningLog> {
    JOB_WARNINGS.with(|w| w.borrow().clone())
}

pub(crate) fn current_recovery_dir() -> Option<PathBuf> {
    JOB_RECOVERY_DIR.with(|r| r.borrow().clone())
}

pub(crate) fn current_approved_targets() -> Option<HashMap<PathBuf, (u32, u32, u32)>> {
    JOB_APPROVED_TARGETS.with(|m| m.borrow().clone())
}

pub(crate) fn lookup_approved_target_id_with(
    approved: Option<&HashMap<PathBuf, (u32, u32, u32)>>,
    parent_dir: Option<&ConfinedDir>,
    wanted: &Path,
) -> Result<(Option<(u32, u32, u32)>, bool)> {
    let from_map = approved.and_then(|map| {
        if map.is_empty() {
            None
        } else {
            Some(map.get(wanted).copied())
        }
    });
    match from_map {
        Some(Some(id)) => Ok((Some(id), true)),
        Some(None) => {
            // An approval map was populated for this extraction, yet `wanted` has NO approved
            // target identity (e.g., it was missing/directory/reparse at confirmation time).
            anyhow::bail!(
                "Overwrite target '{}' has no approved regular-file identity; replacement refused",
                wanted.display()
            );
        }
        None => {
            // Direct programmatic `extract_with` with `Taken::Replace` (no interactive approval map):
            // capture existing regular non-reparse file identity right before staging; refuse missing/dir/reparse.
            let id = capture_regular_file_id_in(parent_dir, wanted)?;
            Ok((id, false))
        }
    }
}

pub(crate) fn lookup_approved_target_id_in(
    parent_dir: Option<&ConfinedDir>,
    wanted: &Path,
) -> Result<(Option<(u32, u32, u32)>, bool)> {
    JOB_APPROVED_TARGETS
        .with(|m| lookup_approved_target_id_with(m.borrow().as_ref(), parent_dir, wanted))
}

#[allow(dead_code)]
pub(crate) fn lookup_approved_target_id(wanted: &Path) -> Result<(Option<(u32, u32, u32)>, bool)> {
    lookup_approved_target_id_in(None, wanted)
}

static METADATA_WARNINGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Records a metadata propagation warning into the active job's scoped `WarningLog` (A09).
/// Falls back to the legacy process buffer only when called outside an active `extract_with` job.
pub(crate) fn record_metadata_warning_to(target: Option<&WarningLog>, msg: String) {
    if let Some(log) = target {
        if let Ok(mut list) = log.lock()
            && list.len() < 64
            && !list.contains(&msg)
        {
            list.push(msg);
        }
        return;
    }
    let handled = JOB_WARNINGS.with(|slot| {
        if let Some(log) = slot.borrow().as_ref() {
            if let Ok(mut list) = log.lock()
                && list.len() < 64
                && !list.contains(&msg)
            {
                list.push(msg.clone());
            }
            true
        } else {
            false
        }
    });
    if !handled && let Ok(mut list) = METADATA_WARNINGS.lock() {
        if list.len() < 64 && !list.contains(&msg) {
            list.push(msg);
        }
    }
}

#[cfg(windows)]
pub(crate) fn record_metadata_warning(msg: String) {
    record_metadata_warning_to(None, msg);
}

/// Drains any metadata warnings accumulated in the legacy global buffer (prefer `Options::warnings`).
pub fn drain_metadata_warnings() -> Vec<String> {
    METADATA_WARNINGS
        .lock()
        .map(|mut l| std::mem::take(&mut *l))
        .unwrap_or_default()
}

/// Captures `(volume_serial, file_index_high, file_index_low)` for an existing regular file without
/// following symlinks/reparse points. Returns `Ok(None)` if the path does not exist.
#[cfg(windows)]
pub(crate) fn capture_regular_file_id(path: &Path) -> Result<Option<(u32, u32, u32)>> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };
    const FILE_READ_ATTRIBUTES_RAW: u32 = 0x0080;
    const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
    let f = match fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES_RAW)
        .share_mode(1 | 2 | 4)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("Cannot inspect target '{}'", path.display())));
        }
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }
        .map_err(|e| anyhow::anyhow!("Cannot inspect target identity '{}': {e}", path.display()))?;
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)) != 0
    {
        anyhow::bail!(
            "{}",
            crate::tr::tr("Yazılamadı: {path}").replace("{path}", &path.display().to_string())
        );
    }
    Ok(Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    )))
}

#[cfg(unix)]
pub(crate) fn capture_regular_file_id(path: &Path) -> Result<Option<(u32, u32, u32)>> {
    match posix_fs::capture_regular_file_id(path) {
        Ok(id) => Ok(id),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
            anyhow::bail!(
                "{}",
                crate::tr::tr("Yazılamadı: {path}").replace("{path}", &path.display().to_string())
            );
        }
        Err(e) => {
            Err(anyhow::Error::new(e)
                .context(format!("Cannot inspect target '{}'", path.display())))
        }
    }
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn capture_regular_file_id(_path: &Path) -> Result<Option<(u32, u32, u32)>> {
    Ok(None)
}

pub(crate) fn capture_regular_file_id_in(
    parent_dir: Option<&ConfinedDir>,
    path: &Path,
) -> Result<Option<(u32, u32, u32)>> {
    #[cfg(unix)]
    if let Some(dir) = parent_dir
        && let Some(leaf) = path.file_name()
    {
        return match posix_fs::capture_regular_file_id_in_dir(&dir.fd, path, leaf) {
            Ok(id) => Ok(id),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                anyhow::bail!(
                    "{}",
                    crate::tr::tr("Yazılamadı: {path}")
                        .replace("{path}", &path.display().to_string())
                );
            }
            Err(e) => Err(anyhow::Error::new(e)
                .context(format!("Cannot inspect target '{}'", path.display()))),
        };
    }
    #[cfg(not(unix))]
    let _ = parent_dir;
    capture_regular_file_id(path)
}

#[cfg(windows)]
fn read_zone_identifier(archive: &Path) -> Option<std::sync::Arc<[u8]>> {
    const MAX_ZONE_BYTES: usize = 64 * 1024;
    let mut ads = archive.as_os_str().to_owned();
    ads.push(":Zone.Identifier:$DATA");
    let f = match fs::File::open(Path::new(&ads)) {
        Ok(f) => f,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || matches!(e.raw_os_error(), Some(2 | 3 | 1 | 87)) =>
        {
            return None;
        }
        Err(e) => {
            record_metadata_warning(format!(
                "Failed reading Zone.Identifier on '{}': {e}",
                archive.display()
            ));
            return None;
        }
    };
    let mut buf = Vec::new();
    if let Err(e) = f.take((MAX_ZONE_BYTES + 1) as u64).read_to_end(&mut buf) {
        record_metadata_warning(format!(
            "Failed reading Zone.Identifier stream on '{}': {e}",
            archive.display()
        ));
        return None;
    }
    if buf.len() > MAX_ZONE_BYTES {
        record_metadata_warning(format!(
            "Zone.Identifier stream on '{}' exceeded 64 KiB and was NOT propagated",
            archive.display()
        ));
        return None;
    }
    (!buf.is_empty()).then(|| std::sync::Arc::from(buf))
}

#[cfg(not(windows))]
fn read_zone_identifier(_archive: &Path) -> Option<std::sync::Arc<[u8]>> {
    None
}

#[cfg(windows)]
pub(crate) fn write_zone_identifier(path: &Path, zone: &[u8]) -> Result<(), String> {
    let mut ads = path.as_os_str().to_owned();
    ads.push(":Zone.Identifier:$DATA");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(Path::new(&ads))
        .map_err(|e| {
            format!(
                "Zone.Identifier ADS could not be created on '{}': {e}",
                path.display()
            )
        })?;
    f.write_all(zone).map_err(|e| {
        format!(
            "Zone.Identifier ADS write failed on '{}': {e}",
            path.display()
        )
    })?;
    f.sync_data().map_err(|e| {
        format!(
            "Zone.Identifier ADS sync failed on '{}': {e}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn write_zone_identifier(_path: &Path, _zone: &[u8]) -> Result<(), String> {
    Ok(())
}

fn staging_rfpart_path(wanted: &Path, nonce: u64) -> PathBuf {
    let parent = wanted.parent().unwrap_or_else(|| Path::new("."));
    let name = wanted
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("entry");
    let trimmed = if name.len() > 80 {
        &name[..name.floor_char_boundary(80)]
    } else {
        name
    };
    parent.join(format!(
        ".{trimmed}.{}.{nonce:x}.rfpart",
        std::process::id()
    ))
}

pub(crate) fn next_part_nonce() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let ts = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    ts ^ NONCE
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Creates an exclusive hidden sibling `.<name>.<pid>.<nonce>.rfpart` file via `create_new(true)`.
/// On Unix, when `parent_dir` is supplied, opens strictly inside the pinned directory fd (`openat`
/// with `O_CREAT | O_EXCL | O_NOFOLLOW`) so intermediate-directory symlink swaps cannot escape.
pub(crate) fn create_staging_rfpart_in(
    parent_dir: Option<&ConfinedDir>,
    wanted: &Path,
) -> io::Result<(File, PathBuf)> {
    let mut part = staging_rfpart_path(wanted, next_part_nonce());
    let mut tries = 0u32;
    loop {
        #[cfg(unix)]
        let open_res = if let Some(dir) = parent_dir
            && let Some(leaf) = part.file_name()
        {
            posix_fs::create_new_nofollow_in_dir(&dir.fd, leaf)
        } else {
            posix_fs::create_new_nofollow(&part, None)
        };
        #[cfg(not(unix))]
        let open_res = {
            let _ = parent_dir;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&part)
        };
        match open_res {
            Ok(f) => return Ok((f, part)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 64 => {
                tries += 1;
                part = staging_rfpart_path(wanted, next_part_nonce());
            }
            Err(e) => return Err(e),
        }
    }
}

#[allow(dead_code)]
pub(crate) fn create_staging_rfpart(wanted: &Path) -> io::Result<(File, PathBuf)> {
    create_staging_rfpart_in(None, wanted)
}

/// Removes a staged `.rfpart` file strictly inside `parent_dir` when pinned (on Unix), or by path.
pub(crate) fn remove_staged_rfpart_in(parent_dir: Option<&ConfinedDir>, part: &Path) {
    #[cfg(unix)]
    if let Some(dir) = parent_dir
        && let Some(leaf) = part.file_name()
    {
        let _ = posix_fs::unlinkat_in_dir(&dir.fd, leaf);
        return;
    }
    #[cfg(not(unix))]
    let _ = parent_dir;
    let _ = fs::remove_file(part);
}

/// Commits a synced `.rfpart` staging file to `wanted`:
/// - Writes NTFS `:Zone.Identifier:$DATA` when `zone` is present (recording explicit warning on failure).
/// - When `over` is `true`, verifies target identity (`expected_id`) and type, clears `READONLY` only
///   for replace, restores `READONLY` if replace fails, and uses handle-bound replace-aside recovery.
/// - When `over` is `false`, uses non-replacing atomic rename (dirfd-pinned `renameat2(RENAME_NOREPLACE)`
///   when `parent_dir` is pinned on Unix) retrying with numbered siblings so existing files are NEVER
///   overwritten, followed by parent-directory `fsync`. Returns `Ok(renamed)`.
/// Removes `part` on any error.
#[allow(dead_code)]
pub(crate) fn commit_staged_rfpart_checked(
    part: &Path,
    wanted: &Path,
    over: bool,
    expected_id: Option<(u32, u32, u32)>,
    zone: Option<&[u8]>,
) -> Result<bool> {
    commit_staged_rfpart_in(None, part, wanted, over, expected_id, zone, None, None)
}

#[allow(dead_code)]
pub(crate) fn commit_staged_rfpart_with_ctx(
    part: &Path,
    wanted: &Path,
    over: bool,
    expected_id: Option<(u32, u32, u32)>,
    zone: Option<&[u8]>,
    recovery_dir: Option<&Path>,
    warnings: Option<&WarningLog>,
) -> Result<bool> {
    commit_staged_rfpart_in(
        None,
        part,
        wanted,
        over,
        expected_id,
        zone,
        recovery_dir,
        warnings,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_staged_rfpart_in(
    parent_dir: Option<&ConfinedDir>,
    part: &Path,
    wanted: &Path,
    over: bool,
    expected_id: Option<(u32, u32, u32)>,
    zone: Option<&[u8]>,
    recovery_dir: Option<&Path>,
    warnings: Option<&WarningLog>,
) -> Result<bool> {
    if let Some(bytes) = zone
        && let Err(warn) = write_zone_identifier(part, bytes)
    {
        record_metadata_warning_to(warnings, warn);
    }
    let res = if over {
        put_over_with_recovery_in(parent_dir, part, wanted, expected_id, recovery_dir, warnings)
            .map(|_| false)
    } else {
        #[cfg(unix)]
        if let Some(dir) = parent_dir
            && let (Some(part_leaf), Some(wanted_leaf_os)) = (part.file_name(), wanted.file_name())
        {
            let wanted_name = wanted_leaf_os.to_string_lossy().into_owned();
            let (stem, ext) = split_name(&wanted_name);
            let mut cand_leaf = wanted_leaf_os.to_os_string();
            let mut attempts = 0u32;
            let pinned_res = loop {
                match posix_fs::renameat_noreplace_in_dir(&dir.fd, part_leaf, &cand_leaf) {
                    Ok(()) => {
                        let _ = dir.fd.sync_all();
                        break Ok(cand_leaf.as_os_str() != wanted_leaf_os);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        attempts += 1;
                        if attempts >= 1000 {
                            break Err(anyhow::Error::new(e).context(
                                crate::tr::tr("Dosya oluşturulamadı: {path}")
                                    .replace("{path}", &wanted.display().to_string()),
                            ));
                        }
                        cand_leaf =
                            std::ffi::OsString::from(format!("{stem} ({}){ext}", attempts + 1));
                    }
                    Err(e) => {
                        break Err(anyhow::Error::new(e).context(
                            crate::tr::tr("Yazılamadı: {path}")
                                .replace("{path}", &wanted.display().to_string()),
                        ));
                    }
                }
            };
            if pinned_res.is_err() {
                remove_staged_rfpart_in(parent_dir, part);
            }
            return pinned_res;
        }
        #[cfg(not(unix))]
        let _ = parent_dir;

        let mut candidate = unique_path(wanted, true);
        let mut attempts = 0u32;
        loop {
            match move_file_ex(part, &candidate, false) {
                Ok(()) => {
                    #[cfg(unix)]
                    posix_fs::fsync_parent_dir(&candidate);
                    break Ok(candidate != wanted);
                }
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::AlreadyExists)
                        || matches!(e.raw_os_error(), Some(80 | 183)) =>
                {
                    attempts += 1;
                    if attempts >= 1000 {
                        break Err(anyhow::Error::new(e).context(
                            crate::tr::tr("Dosya oluşturulamadı: {path}")
                                .replace("{path}", &candidate.display().to_string()),
                        ));
                    }
                    let next = unique_path(wanted, true);
                    if next == candidate {
                        let alt_parent = wanted.parent().unwrap_or_else(|| Path::new("."));
                        let fname = wanted
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "file".to_string());
                        let (stem, ext) = split_name(&fname);
                        candidate = alt_parent.join(format!("{stem} ({}){ext}", attempts + 1));
                    } else {
                        candidate = next;
                    }
                }
                Err(e) => {
                    break Err(anyhow::Error::new(e).context(
                        crate::tr::tr("Yazılamadı: {path}")
                            .replace("{path}", &candidate.display().to_string()),
                    ));
                }
            }
        }
    };
    if res.is_err() {
        remove_staged_rfpart_in(parent_dir, part);
    }
    res
}

#[allow(dead_code)]
pub(crate) fn commit_staged_rfpart(
    part: &Path,
    wanted: &Path,
    over: bool,
    zone: Option<&[u8]>,
) -> Result<bool> {
    commit_staged_rfpart_checked(part, wanted, over, None, zone)
}

#[cfg(windows)]
fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    use windows::core::PCWSTR;
    let src: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let flags = if replace_existing {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_WRITE_THROUGH
    };
    unsafe { MoveFileExW(PCWSTR(src.as_ptr()), PCWSTR(dst.as_ptr()), flags) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

#[cfg(unix)]
fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()> {
    if !replace_existing {
        posix_fs::rename_noreplace(from, to)
    } else {
        fs::rename(from, to)
    }
}

#[cfg(not(any(windows, unix)))]
fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()> {
    if !replace_existing && fs::symlink_metadata(to).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "target exists",
        ));
    }
    fs::rename(from, to)
}

/// The error an extraction stops with when it writes more than [`Options::max_bytes`].
fn too_big() -> anyhow::Error {
    anyhow::anyhow!(crate::tr::tr(
        "Arşiv girdisi bildirdiğinden çok daha büyük açılıyor; durduruldu"
    ))
}

/// The most bytes [`list_with`] decodes to tell the size of a single compressed file (`.xz`, `.bz2`, `.zst`): a small crafted file
/// can decode to terabytes, and listing it read all of them (a private security report). Bigger is shown with no size.
const LIST_DECODE_MAX: u64 = 1 << 30;

/// The most members a tar listing reads.
const LIST_TAR_MAX: usize = 2_000_000;

/// The `Options::only` matcher, with the answers of `Options::taken`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Only(Vec<String>, HashMap<PathBuf, Taken>);

impl Only {
    pub(crate) fn new(opts: &Options) -> Only {
        Only(
            opts.only
                .iter()
                .map(|s| only_norm(s))
                .filter(|s| !s.is_empty())
                .collect(),
            opts.taken.clone(),
        )
    }

    /// Where the file `rel` is written when `at` is its place, and whether it replaces the one there.
    pub(crate) fn settle(&self, rel: &Path, at: PathBuf) -> (PathBuf, bool) {
        let over = self.1.get(rel) == Some(&Taken::Replace);
        (renamed_as(self.1.get(rel), at), over)
    }

    pub(crate) fn wants(&self, rel: &Path) -> bool {
        if self.1.get(rel) == Some(&Taken::Skip) {
            return false;
        }
        if self.0.is_empty() {
            return true;
        }
        let p = only_norm(&rel.to_string_lossy());
        self.0.iter().any(|s| {
            p == *s
                || (p.len() > s.len() && p.starts_with(s.as_str()) && p.as_bytes()[s.len()] == b'/')
        })
    }
}

fn only_norm(s: &str) -> String {
    s.replace('\\', "/").trim_matches('/').to_lowercase()
}

impl Options {
    /// The password, `None` when absent or empty.
    fn pw(&self) -> Option<&str> {
        self.password.as_deref().filter(|p| !p.is_empty())
    }
}

/// Options for creating archives ([`compress_with`]).
#[derive(Debug, Clone, Default)]
pub struct CompressOptions {
    /// Encrypts the archive: AES-256 for zip, AES-256 with header encryption for 7z.
    pub password: Option<String>,
    /// 7z only: the LZMA2 dictionary in bytes instead of the level's own (a bigger one finds
    /// repeats further apart and needs about 11 times its size in memory per thread).
    pub dict_size: Option<u64>,
    /// Writes the archive in parts of this many bytes (`name.zip.001`, `.002`, ..., as 7-Zip
    /// does); an archive that fits in one part stays one file.
    pub volume_size: Option<u64>,
}

/// One archive member as shown in the preview list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Name inside the archive, `/` separated, as stored (not sanitized; a tar's leading `./` is dropped).
    pub path: String,
    /// Uncompressed size (0 for directories).
    pub size: u64,
    /// Compressed size when the format records it per entry (zip, 7z); 0 = unknown (tar family).
    pub packed: u64,
    pub is_dir: bool,
    /// Unix milliseconds, 0 when unknown.
    pub modified_ms: i64,
    /// The member's content is encrypted (a password is needed to read it).
    pub encrypted: bool,
}

/// Progress report. For zip / 7z the unit is uncompressed bytes. For tar-family streams and
/// single-file gz / xz / zst the unit is *compressed* bytes consumed from the archive file
/// (the uncompressed total is not known without a full pass).
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub done_bytes: u64,
    pub total_bytes: u64,
    /// Entry currently being processed (archive-relative name).
    pub current: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Files that were auto-renamed because the name already existed.
    pub renamed: u64,
    /// Links / unsupported entry types that were skipped.
    pub skipped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Zip,
    SevenZ,
    TarZst,
    /// Plain tar: nothing is compressed.
    Tar,
    TarGz,
}

impl Format {
    /// Conventional file extension (without dot).
    pub fn extension(self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::SevenZ => "7z",
            Format::TarZst => "tar.zst",
            Format::Tar => "tar",
            Format::TarGz => "tar.gz",
        }
    }

    /// Whether [`CompressOptions::password`] can be used with it.
    pub fn encrypts(self) -> bool {
        matches!(self, Format::Zip | Format::SevenZ)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressStats {
    /// Final archive path (may differ from the requested one if that name was taken).
    pub path: PathBuf,
    pub files: u64,
    pub dirs: u64,
    /// Total uncompressed bytes added.
    pub bytes: u64,
    pub archive_bytes: u64,
}

// ---------------------------------------------------------------- format detection

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarZst,
    TarXz,
    TarBz2,
    Gz,
    Xz,
    Zst,
    Bz2,
    Rar,
    Iso,
}

/// (suffix, kind) — longest suffixes first.
const SUFFIXES: &[(&str, Kind)] = &[
    (".tar.gz", Kind::TarGz),
    (".tar.zst", Kind::TarZst),
    (".tar.xz", Kind::TarXz),
    (".tar.bz2", Kind::TarBz2),
    (".tbz2", Kind::TarBz2),
    (".tbz", Kind::TarBz2),
    (".tgz", Kind::TarGz),
    (".tzst", Kind::TarZst),
    (".txz", Kind::TarXz),
    (".zip", Kind::Zip),
    // zip files by another name, which the file list opens like folders: "Unsupported archive type" for a .jar (Discord, 2026-12-14)
    (".jar", Kind::Zip),
    (".apk", Kind::Zip),
    (".nupkg", Kind::Zip),
    (".vsix", Kind::Zip),
    (".rar", Kind::Rar),
    (".iso", Kind::Iso),
    (".7z", Kind::SevenZ),
    (".tar", Kind::Tar),
    (".gz", Kind::Gz),
    (".xz", Kind::Xz),
    (".zst", Kind::Zst),
    (".bz2", Kind::Bz2),
    // comic book archives
    (".cbz", Kind::Zip),
    (".cbr", Kind::Rar),
    (".cb7", Kind::SevenZ),
    (".cbt", Kind::Tar),
];

/// Extensions (without dot) that [`list`] / [`extract`] can read.
pub fn formats() -> &'static [&'static str] {
    &[
        "zip", "jar", "apk", "nupkg", "vsix", "7z", "rar", "iso", "tar", "tar.gz", "tgz",
        "tar.zst", "tzst", "tar.xz", "txz", "tar.bz2", "tbz2", "tbz", "gz", "xz", "zst", "bz2",
        "001", "cbz", "cbr", "cb7", "cbt",
    ]
}

/// Whether `path` has an extension we can read.
pub fn is_supported(path: &Path) -> bool {
    kind_of(path).is_some()
}

fn file_name_lower(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

// A browser can add a copy number before the final extension (issue 1973).
fn numbered_tar_kind(name: &str) -> Option<Kind> {
    let (stem, ext) = name.rsplit_once('.')?;
    let (tar, number) = stem.strip_suffix(')')?.rsplit_once(" (")?;
    if tar.strip_suffix(".tar")?.is_empty()
        || number.is_empty()
        || !number.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    match ext {
        "gz" => Some(Kind::TarGz),
        "zst" => Some(Kind::TarZst),
        "xz" => Some(Kind::TarXz),
        "bz2" => Some(Kind::TarBz2),
        _ => None,
    }
}

/// Whether a lowercase filename is a compressed tar archive with a download copy number.
pub fn is_numbered_tar_name(name: &str) -> bool {
    numbered_tar_kind(name).is_some()
}

fn kind_of_name(n: &str) -> Option<Kind> {
    if let Some(kind) = numbered_tar_kind(n) {
        return Some(kind);
    }
    if let Some(k) = SUFFIXES
        .iter()
        .find(|(s, _)| n.len() > s.len() && n.ends_with(s))
        .map(|(_, k)| *k)
    {
        return Some(k);
    }
    // Old-style RAR continuation volumes: x.r00, x.r01, ...
    let ext = n.rsplit_once('.').map(|(_, e)| e)?;
    let d = ext.strip_prefix('r')?;
    (d.len() >= 2 && d.bytes().all(|b| b.is_ascii_digit())).then_some(Kind::Rar)
}

/// Format of `path`: by (lowercase) name suffix; for a split set (`x.7z.001`, `x.001`) by the name
/// before `.001`, falling back to the magic bytes of the first part. Only the first part counts.
fn kind_of(path: &Path) -> Option<Kind> {
    let n = file_name_lower(path);
    if let Some((base, num)) = volume::split_number(&n) {
        if num != 1 {
            return None;
        }
        return kind_of_name(base).or_else(|| sniff_kind(path));
    }
    // Comic book archives are often misnamed (a zip called .cbr): trust the content.
    if [".cbz", ".cbr", ".cb7"].iter().any(|s| n.ends_with(s)) {
        if let Some(k) = sniff_kind(path) {
            return Some(k);
        }
    }
    kind_of_name(&n)
}

/// Verifies `path` is a regular file (without blocking on FIFOs on Unix) before passing it to
/// external archive readers such as `rarchive` that use blocking `File::open`.
pub(crate) fn ensure_regular_archive_source(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        posix_fs::open_regular_nonblock_read(path).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        let meta = fs::metadata(path)?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular archive '{}'", path.display()),
            ));
        }
        Ok(())
    }
}

/// Detects zip / 7z / rar by magic bytes.
fn sniff_kind(path: &Path) -> Option<Kind> {
    #[cfg(unix)]
    let mut f = posix_fs::open_regular_nonblock_read(path).ok()?;
    #[cfg(not(unix))]
    let mut f = File::open(path).ok()?;
    let mut b = [0u8; 6];
    f.read_exact(&mut b).ok()?;
    if &b == b"7z\xBC\xAF\x27\x1C" {
        Some(Kind::SevenZ)
    } else if b[0] == b'P' && b[1] == b'K' && matches!((b[2], b[3]), (3, 4) | (5, 6)) {
        Some(Kind::Zip)
    } else if &b == b"Rar!\x1a\x07" {
        Some(Kind::Rar)
    } else {
        None
    }
}

/// Splits `a.tar.gz` -> (`a`, `.tar.gz`); falls back to the last extension.
fn split_name(name: &str) -> (&str, &str) {
    if let Some((base, _)) = volume::split_number(name) {
        let (stem, _) = split_name(base);
        return (stem, &name[stem.len()..]);
    }
    // x.part1.rar -> stem "x"
    let lower_name = name.to_ascii_lowercase();
    if let Some(stem) = lower_name.strip_suffix(".rar") {
        if let Some(i) = stem.rfind(".part") {
            let digits = &stem[i + 5..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return (&name[..i], &name[i..]);
            }
        }
    }
    let lower = name.to_lowercase();
    for (s, _) in SUFFIXES {
        if lower.len() > s.len() && lower.ends_with(s) {
            // lowercasing can change byte lengths (İ): only cut on a real char boundary
            let cut = name.len().saturating_sub(s.len());
            if let (Some(a), Some(b)) = (name.get(..cut), name.get(cut..)) {
                return (a, b);
            }
        }
    }
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

/// First free `dir\name`, `dir\name (2)`, ... If `keep_ext`, the number goes before the
/// extension (`name (2).ext`, known archive suffixes such as `.tar.gz` count as one extension).
fn unique_path(p: &Path, keep_ext: bool) -> PathBuf {
    if fs::symlink_metadata(p).is_err() {
        return p.to_path_buf();
    }
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = if keep_ext {
        split_name(&name)
    } else {
        (name.as_str(), "")
    };
    let dir = p.parent().unwrap_or(Path::new(""));
    for n in 2..100_000u32 {
        let cand = dir.join(format!("{stem} ({n}){ext}"));
        if fs::symlink_metadata(&cand).is_err() {
            return cand;
        }
    }
    p.to_path_buf()
}

/// `rel` with every folder of it that a link already holds in `dest` made under a free name instead (`sub (2)`), the same name for
/// every member below it (`relinked` remembers them for one extraction). `last` says whether `rel`'s own last part is a folder to look at too (a folder member);
/// a file's last part is left to `create_new`, which never opens through a link.
///
/// WHY (a private security report): the member names are checked (no `..`, nothing absolute, no link
/// members), but the folders between `dest` and a member were not. An archive member `sub/x.txt` extracted into a folder that
/// holds a link `sub -> <somewhere else>` was written there: `create_dir_all` and `open` follow a link at any of them. "Extract
/// here" reached it, since an archive with one top folder is extracted straight into the current folder. Only a real link counts
/// (a symbolic link; on Windows a junction too): a OneDrive folder is a reparse point as well and must still be merged into.
/// `dest` itself is not looked at: the user chose it, and it may well be reached through a link.
pub(crate) fn unlinked(
    dest: &Path,
    rel: &Path,
    last: bool,
    relinked: &mut std::collections::HashMap<PathBuf, PathBuf>,
) -> Result<PathBuf> {
    let parts: Vec<_> = rel.components().collect();
    let checked = if last {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    let mut out = PathBuf::new();
    for (i, part) in parts.iter().enumerate() {
        out.push(part);
        if i >= checked {
            continue;
        }
        if let Some(moved) = relinked.get(&out) {
            out = moved.clone();
            continue;
        }
        let full = dest.join(&out);
        if fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_symlink()) {
            let free = unique_path(&full, false);
            let moved = free
                .strip_prefix(dest)
                .map(Path::to_path_buf)
                .unwrap_or_default();
            if free == full || moved.as_os_str().is_empty() {
                bail!(
                    crate::tr::tr("Güvensiz arşiv girdisi (bağlantı): {name}")
                        .replace("{name}", &rel.display().to_string())
                );
            }
            relinked.insert(out.clone(), moved.clone());
            out = moved;
        }
    }
    Ok(out)
}

/// Handle to a destination subdirectory pinned via `openat(..., O_DIRECTORY | O_NOFOLLOW)` on
/// Unix so staging/commit operations stay bound to the verified real directory inode even if an
/// attacker later swaps an intermediate directory component to a symlink.
pub(crate) struct ConfinedDir {
    #[cfg(unix)]
    fd: File,
}

/// Creates `target_dir` strictly inside `dest`, refusing to follow any symlink/reparse directory
/// at any component strictly below `dest` (using `mkdirat` + `openat(..., O_DIRECTORY | O_NOFOLLOW)`
/// on Unix) and returning a pinned [`ConfinedDir`] handle. `dest` itself may be reached through a
/// user-chosen symlink.
pub(crate) fn create_dir_all_confined(dest: &Path, target_dir: &Path) -> io::Result<ConfinedDir> {
    #[cfg(unix)]
    {
        posix_fs::create_dir_all_confined(dest, target_dir).map(|fd| ConfinedDir { fd })
    }
    #[cfg(not(unix))]
    {
        let rel = target_dir.strip_prefix(dest).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "path '{}' escapes destination '{}'",
                    target_dir.display(),
                    dest.display()
                ),
            )
        })?;
        if !dest.exists() {
            fs::create_dir_all(dest)?;
        }
        let mut cur = dest.to_path_buf();
        for comp in rel.components() {
            let std::path::Component::Normal(seg) = comp else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe directory component in '{}'", target_dir.display()),
                ));
            };
            cur.push(seg);
            match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "refusing symlink or non-directory inside destination '{}'",
                                cur.display()
                            ),
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ConfinedDir {})
    }
}

/// Verifies every directory component strictly inside `dest` down to `target_dir` is a real
/// non-symlink directory, returning a pinned [`ConfinedDir`] handle.
pub(crate) fn verify_confined_dir(dest: &Path, target_dir: &Path) -> io::Result<ConfinedDir> {
    #[cfg(unix)]
    {
        posix_fs::verify_confined_dir(dest, target_dir).map(|fd| ConfinedDir { fd })
    }
    #[cfg(not(unix))]
    {
        let rel = target_dir.strip_prefix(dest).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "path '{}' escapes destination '{}'",
                    target_dir.display(),
                    dest.display()
                ),
            )
        })?;
        let mut cur = dest.to_path_buf();
        for comp in rel.components() {
            let std::path::Component::Normal(seg) = comp else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsafe directory component in '{}'", target_dir.display()),
                ));
            };
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink or non-directory inside destination '{}'",
                        cur.display()
                    ),
                ));
            }
        }
        Ok(ConfinedDir {})
    }
}

/// Derives a traversal-safe, Windows-safe single path component from an archive's filename stem
/// (e.g. `photos.tar.gz` -> `photos`, while hostile names like `...zip` whose stem is `..` or
/// `CON.zip` fall back safely instead of escaping the destination directory).
pub(crate) fn safe_archive_stem(name: &str) -> String {
    let (stem, _) = split_name(name);
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.contains(['/', '\\', '\0'])
        || stem.trim_end_matches(['.', ' ']).is_empty()
    {
        return "Arşiv".to_string();
    }
    windows_safe(&legal_chars(stem))
}

/// Files' "Extract to <name>\" target: a folder next to the archive, named after it without the
/// archive extension (`photos.tar.gz` -> `photos`), made unique (`photos (2)`) if it exists.
pub fn smart_extract_dir(archive: &Path) -> PathBuf {
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = safe_archive_stem(&name);
    let dir = archive.parent().unwrap_or(Path::new("")).join(stem);
    unique_path(&dir, false)
}

/// The one top-level name everything in the archive is under (`photos/a.jpg`, `photos/b/c.jpg`
/// -> `photos`), when it is a folder. None for loose members, several top-level names, a
/// single file, unsafe/traversal names, or an empty archive.
pub fn single_root(entries: &[ArchiveEntry]) -> Option<String> {
    let mut root: Option<&str> = None;
    let mut is_dir = false;
    for e in entries {
        // Any hostile, absolute, UNC, NUL, drive-prefix, or traversal entry disqualifies unwrapping.
        let Ok(sanitized) = sanitize(&e.path) else {
            return None;
        };
        if sanitized.is_none() {
            continue;
        }
        let mut trimmed = e.path.trim_end_matches(|c| c == '/' || c == '\\');
        while let Some(rest) = trimmed
            .strip_prefix("./")
            .or_else(|| trimmed.strip_prefix(".\\"))
        {
            trimmed = rest.trim_start_matches(|c| c == '/' || c == '\\');
        }
        if trimmed.is_empty() {
            continue;
        }
        let (top, rest) = match trimmed.find(['/', '\\']) {
            Some(i) => (&trimmed[..i], true),
            None => (trimmed, false),
        };
        match root {
            None => root = Some(top),
            Some(r) if r.eq_ignore_ascii_case(top) => {}
            Some(_) => return None,
        }
        is_dir |= rest || e.is_dir;
    }
    root.filter(|_| is_dir).map(str::to_string)
}

/// Where a "smart" extraction into `into` writes, and the folder that then holds the result.
/// An archive whose members are all under one folder is extracted as is (no second wrapper
/// folder around it); one with a single file too; anything else goes into a new folder named
/// after the archive.
pub fn smart_dest(archive: &Path, into: &Path, entries: &[ArchiveEntry]) -> (PathBuf, PathBuf) {
    if let Some(root) = single_root(entries) {
        if let Ok(Some(safe_root)) = sanitize(&root)
            && safe_root.components().count() == 1
        {
            return (into.to_path_buf(), into.join(safe_root));
        }
    }
    let files = entries.iter().filter(|e| !e.is_dir).count();
    if files == 1
        && entries.iter().all(|e| match sanitize(&e.path) {
            Ok(Some(rel)) => rel.components().count() == 1,
            Ok(None) => true,
            Err(_) => false,
        })
    {
        return (into.to_path_buf(), into.to_path_buf());
    }
    let d = named_dir(archive, into);
    (d.clone(), d)
}

/// A new folder in `into` named after the archive (`photos.tar.gz` -> `photos`, `photos (2)`).
pub fn named_dir(archive: &Path, into: &Path) -> PathBuf {
    unique_path(&own_dir(archive, into), false)
}

/// [`named_dir`] without the number, whether it is there or not.
fn own_dir(archive: &Path, into: &Path) -> PathBuf {
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = safe_archive_stem(&name);
    into.join(stem)
}

// ---------------------------------------------------------------- name sanitizing

/// A device name of Windows (CON, NUL, COM1… with or without an extension) can't be a file:
/// written as is it vanishes (NUL) or fails. Such a member is kept as `NUL_.txt`.
fn windows_safe(comp: &str) -> String {
    let base = comp
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let reserved = matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((base.starts_with("COM") || base.starts_with("LPT"))
        && base.len() == 4
        && matches!(base.as_bytes()[3], b'0'..=b'9'))
        || ((base.starts_with("COM") || base.starts_with("LPT"))
            && ["¹", "²", "³"].iter().any(|s| base[3..] == **s));
    if !reserved {
        return comp.to_string();
    }
    match comp.find('.') {
        Some(i) => format!("{}_{}", &comp[..i], &comp[i..]),
        None => format!("{comp}_"),
    }
}

/// A name part with the characters Windows does not allow replaced by `_` (`< > : " | ? *`, control characters, and a dot or space
/// at the end, which Win32 would strip): Explorer and 7-Zip extract such members this way, where we stopped the whole extraction
/// on them (Discord #general, 2026-12-16). The separators are not here: a `/` or `\\` has split the name into parts already.
fn legal_chars(comp: &str) -> String {
    let mut out: String = comp
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let kept = out.trim_end_matches(['.', ' ']).len();
    if kept < out.len() {
        let tail = out.len() - kept;
        out.truncate(kept);
        out.push_str(&"_".repeat(tail));
    }
    out
}

/// Validates an archive member name and turns it into a relative path. `Ok(None)` for names
/// that denote the archive root (`./`, empty). Errors on anything that could escape the target.
fn sanitize(name: &str) -> Result<Option<PathBuf>> {
    if name.contains('\0') {
        bail!(
            crate::tr::tr("Güvensiz arşiv girdisi (yol geçişi): {name}").replace("{name}", name)
        );
    }
    let n = name.replace('\\', "/");
    if n.starts_with('/') {
        bail!(
            crate::tr::tr("Güvensiz arşiv girdisi (mutlak yol): {name}").replace("{name}", name)
        );
    }
    // Strip leading `./` / `.//` before checking for Windows drive-root prefixes (e.g. `./C:/evil`).
    let mut stripped = n.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest.trim_start_matches('/');
    }
    let bytes = stripped.as_bytes();
    let has_drive_root = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/');
    if has_drive_root {
        bail!(
            crate::tr::tr("Güvensiz arşiv girdisi (mutlak yol): {name}").replace("{name}", name)
        );
    }
    let mut out = PathBuf::new();
    for comp in n.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains('\0') {
            bail!(
                crate::tr::tr("Güvensiz arşiv girdisi (yol geçişi): {name}").replace("{name}", name)
            );
        }
        // Reject drive-relative traversal/dot components such as `C:../evil`, `C:..`, `C:.`.
        let cb = comp.as_bytes();
        if cb.len() >= 2
            && cb[0].is_ascii_alphabetic()
            && cb[1] == b':'
            && comp[2..].trim_end_matches(['.', ' ']).is_empty()
        {
            bail!(
                crate::tr::tr("Güvensiz arşiv girdisi (yol geçişi): {name}").replace("{name}", name)
            );
        }
        // Win32 strips trailing dots/spaces, so ".. " would resolve to "..".
        if comp.trim_end_matches(['.', ' ']).is_empty() {
            bail!(
                crate::tr::tr("Güvensiz arşiv girdisi (geçersiz ad): {name}")
                    .replace("{name}", name)
            );
        }
        out.push(windows_safe(&legal_chars(comp)));
    }
    Ok(if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    })
}

// ---------------------------------------------------------------- readers

struct Counting<R> {
    inner: R,
    n: Rc<Cell<u64>>,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n.set(self.n.get() + k as u64);
        Ok(k)
    }
}

/// Opens the (decompressed) byte stream of a tar / single-file archive.
fn open_stream(kind: Kind, path: &Path, counter: Rc<Cell<u64>>) -> Result<Box<dyn Read>> {
    let f = open_source(path).with_context(|| {
        crate::tr::tr("Arşiv açılamadı: {path}").replace("{path}", &path.display().to_string())
    })?;
    let raw = BufReader::with_capacity(
        CHUNK,
        Counting {
            inner: f,
            n: counter,
        },
    );
    Ok(match kind {
        Kind::Tar => Box::new(raw),
        Kind::TarGz | Kind::Gz => Box::new(BufReader::with_capacity(
            CHUNK,
            flate2::read::MultiGzDecoder::new(raw),
        )),
        Kind::TarZst | Kind::Zst => Box::new(BufReader::with_capacity(
            CHUNK,
            zstd::Decoder::with_buffer(raw)?,
        )),
        Kind::TarXz | Kind::Xz => Box::new(BufReader::with_capacity(
            CHUNK,
            lzma_rust2::XzReader::new(raw, true),
        )),
        Kind::TarBz2 | Kind::Bz2 => Box::new(BufReader::with_capacity(
            CHUNK,
            bzip2::read::MultiBzDecoder::new(raw),
        )),
        Kind::Zip | Kind::SevenZ | Kind::Rar | Kind::Iso => unreachable!("not a stream format"),
    })
}

fn is_tar(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Tar | Kind::TarGz | Kind::TarZst | Kind::TarXz | Kind::TarBz2
    )
}

fn mtime_ms(t: SystemTime) -> i64 {
    timeconv::unix_ms(t)
}

fn zip_mtime(dt: Option<zip::DateTime>) -> Option<SystemTime> {
    let d = dt?;
    timeconv::dos_local_to_systemtime(
        d.year(),
        d.month(),
        d.day(),
        d.hour(),
        d.minute(),
        d.second(),
    )
}

fn nt_mtime(e: &sevenz_rust2::ArchiveEntry) -> Option<SystemTime> {
    if !e.has_last_modified_date {
        return None;
    }
    let ticks: u64 = e.last_modified_date.into();
    // (from 2^63 on it is no date for Windows, and `SystemTime::from` panics)
    (1..=i64::MAX as u64)
        .contains(&ticks)
        .then(|| SystemTime::from(e.last_modified_date))
}

fn tar_mtime(secs: u64) -> Option<SystemTime> {
    // the tar reader gives a date before 1970 as the same 64 bits without their sign
    (secs != 0)
        .then(|| timeconv::from_unix_secs(secs as i64))
        .flatten()
}

fn sz_password(opts: &Options) -> sevenz_rust2::Password {
    match opts.pw() {
        Some(p) => sevenz_rust2::Password::new(p),
        None => sevenz_rust2::Password::empty(),
    }
}

/// Reads the 7z header. Header-encrypted archives need the password already here.
fn open_7z_archive(path: &Path, opts: &Options) -> Result<sevenz_rust2::Archive> {
    let mut src = BufReader::new(open_source(path).with_context(|| {
        crate::tr::tr("Arşiv açılamadı: {path}").replace("{path}", &path.display().to_string())
    })?);
    sevenz_rust2::Archive::read(&mut src, &sz_password(opts)).map_err(|e| map_7z_pw(e, opts))
}

/// Whether any block of the archive uses AES (content encrypted).
fn sz_is_encrypted(ar: &sevenz_rust2::Archive) -> bool {
    ar.blocks.iter().any(|b| {
        b.coders
            .iter()
            .any(|c| c.encoder_method_id() == sevenz_rust2::EncoderMethod::ID_AES256_SHA256)
    })
}

/// Maps a 7z error; password-related failures become [`PasswordError`].
fn map_7z_pw(e: sevenz_rust2::Error, opts: &Options) -> anyhow::Error {
    use sevenz_rust2::Error as E;
    match e {
        E::PasswordRequired => PasswordError::Required.into(),
        E::MaybeBadPassword(_) => if opts.pw().is_some() {
            PasswordError::Wrong
        } else {
            PasswordError::Required
        }
        .into(),
        // A wrong password on header-encrypted archives shows up as garbage in the header.
        E::NextHeaderCrcMismatch | E::ChecksumVerificationFailed if opts.pw().is_some() => {
            PasswordError::Wrong.into()
        }
        e => map_7z(e),
    }
}

// ---------------------------------------------------------------- list

/// Lists the archive contents for a preview. zip / 7z read only the central directory; tar
/// streams must be decompressed end to end (can be slow for huge archives).
pub fn list(path: &Path) -> Result<Vec<ArchiveEntry>> {
    list_with(path, &Options::default())
}

/// [`list`] with options (password). Zip names are never encrypted, so a zip lists without a
/// password; a 7z with encrypted headers fails with [`PasswordError`] when none / a wrong one is given.
pub fn list_with(path: &Path, opts: &Options) -> Result<Vec<ArchiveEntry>> {
    list_stored(path, opts).map(without_dot_root)
}

/// Drops the leading "./" of member names, and the bare "./" root entry. Windows' `tar -a -cf x.zip .` writes a zip whose every
/// name begins with "./", as tar does: the tar listing dropped it, the zip and 7z listings did not, so such a zip opened as a
/// lone folder named "." (extraction and editing already skip "." in a name).
fn without_dot_root(entries: Vec<ArchiveEntry>) -> Vec<ArchiveEntry> {
    entries
        .into_iter()
        .filter_map(|mut e| {
            let mut name = e.path.as_str();
            while let Some(rest) = name.strip_prefix("./").or_else(|| name.strip_prefix(".\\")) {
                name = rest;
            }
            if name.is_empty() || name == "." {
                return None;
            }
            if name.len() != e.path.len() {
                e.path = name.to_string();
            }
            Some(e)
        })
        .collect()
}

/// [`list_with`] with the names as the archive stores them.
fn list_stored(path: &Path, opts: &Options) -> Result<Vec<ArchiveEntry>> {
    let kind = kind_of(path).with_context(|| {
        crate::tr::tr("Desteklenmeyen arşiv türü: {path}")
            .replace("{path}", &path.display().to_string())
    })?;
    ensure_regular_archive_source(path).with_context(|| {
        crate::tr::tr("Arşiv açılamadı: {path}").replace("{path}", &path.display().to_string())
    })?;
    // opened once: each open reads the archive's whole directory
    let opened = match kind {
        Kind::Zip => rarchive::Archive::open(path).ok(),
        Kind::SevenZ => own_archive(path, opts)?,
        _ => None,
    };
    match kind {
        Kind::Zip if opened.is_some() => {
            // our own reader lists anything with a readable directory (split sets too)
            let a = opened.unwrap();
            Ok(a.entries()
                .iter()
                .map(|e| ArchiveEntry {
                    path: own::display_name(e),
                    size: e.size,
                    packed: e.packed_size,
                    is_dir: e.is_dir,
                    modified_ms: own::mtime(e).map_or(0, mtime_ms),
                    encrypted: e.encrypted,
                })
                .collect())
        }
        Kind::Zip => {
            let mut za = zip::ZipArchive::new(BufReader::new(open_source(path)?))
                .context(crate::tr::tr("Zip dosyası okunamadı"))?;
            let mut out = Vec::with_capacity(za.len());
            for i in 0..za.len() {
                let f = za
                    .by_index_raw(i)
                    .context(crate::tr::tr("Zip girdisi okunamadı"))?;
                out.push(ArchiveEntry {
                    path: f
                        .name()
                        .map(|n| names::entry_name(f.name_raw(), n).into_owned())
                        .unwrap_or_default(),
                    size: f.size(),
                    packed: f.compressed_size(),
                    is_dir: f.is_dir(),
                    modified_ms: zip_mtime(f.last_modified()).map_or(0, mtime_ms),
                    encrypted: f.encrypted(),
                });
            }
            Ok(out)
        }
        Kind::SevenZ if opened.is_some() => Ok(own_entries(&opened.unwrap())),
        Kind::SevenZ => {
            let ar = open_7z_archive(path, opts)?;
            Ok(ar
                .files
                .iter()
                .filter(|e| !e.is_anti_item)
                .map(|e| ArchiveEntry {
                    path: e.name.clone(),
                    size: if e.is_directory { 0 } else { e.size },
                    packed: e.compressed_size,
                    is_dir: e.is_directory,
                    modified_ms: nt_mtime(e).map_or(0, mtime_ms),
                    encrypted: false,
                })
                .collect())
        }
        Kind::Rar => rar::list(path, opts),
        Kind::Iso => iso::list(path, opts),
        k if is_tar(k) => {
            let mut out = Vec::new();
            let counter = Rc::new(Cell::new(0));
            let stream = open_stream(k, path, counter)?;
            let mut ar = tar::Archive::new(stream);
            for e in ar.entries().context(crate::tr::tr("Tar okunamadı"))? {
                let e = e.context(crate::tr::tr("Tar girdisi okunamadı"))?;
                anyhow::ensure!(
                    out.len() < LIST_TAR_MAX,
                    crate::tr::tr("Tar arşivinde çok fazla girdi var")
                );
                let h = e.header();
                let t = h.entry_type();
                if !(t.is_file() || t.is_dir() || t.is_contiguous()) {
                    continue;
                }
                // `tar -cf a.tar ./a.log` stores "./a.log" (and a bare "./" root entry): without the "./" the view
                // would show a folder named "." instead of the file
                let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
                let name = name.trim_start_matches("./");
                if name.is_empty() || name == "." {
                    continue;
                }
                out.push(ArchiveEntry {
                    path: name.to_string(),
                    size: if t.is_dir() { 0 } else { h.size().unwrap_or(0) },
                    packed: 0,
                    is_dir: t.is_dir(),
                    modified_ms: h.mtime().ok().and_then(tar_mtime).map_or(0, mtime_ms),
                    encrypted: false,
                });
            }
            Ok(out)
        }
        k => {
            // Single compressed file.
            let meta = fs::metadata(path)?;
            let packed = source_len(path)?;
            let size = match k {
                Kind::Gz => gzip_isize(path).unwrap_or(0),
                _ => {
                    let s = open_stream(k, path, Rc::new(Cell::new(0)))?;
                    let n = io::copy(&mut s.take(LIST_DECODE_MAX + 1), &mut io::sink())
                        .context(crate::tr::tr("Sıkıştırılmış dosya okunamadı"))?;
                    if n > LIST_DECODE_MAX { 0 } else { n }
                }
            };
            Ok(vec![ArchiveEntry {
                path: single_name(path),
                size,
                packed,
                is_dir: false,
                modified_ms: meta.modified().map_or(0, mtime_ms),
                encrypted: false,
            }])
        }
    }
}

/// Cheap probe: does reading this archive's content need a password? Zip: any encrypted entry
/// (central directory only); 7z: encrypted header or an AES coder. Other formats: `false`.
pub fn needs_password(path: &Path) -> Result<bool> {
    let kind = kind_of(path).with_context(|| {
        crate::tr::tr("Desteklenmeyen arşiv türü: {path}")
            .replace("{path}", &path.display().to_string())
    })?;
    ensure_regular_archive_source(path).with_context(|| {
        crate::tr::tr("Arşiv açılamadı: {path}").replace("{path}", &path.display().to_string())
    })?;
    let opened = if kind == Kind::Zip {
        own_zip(path, &Options::default())
    } else {
        None
    };
    match kind {
        Kind::Zip if opened.is_some() => Ok(opened.unwrap().needs_password()),
        Kind::Zip => {
            let mut za = zip::ZipArchive::new(BufReader::new(open_source(path)?))
                .context(crate::tr::tr("Zip dosyası okunamadı"))?;
            for i in 0..za.len() {
                if za
                    .by_index_raw(i)
                    .context(crate::tr::tr("Zip girdisi okunamadı"))?
                    .encrypted()
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Kind::SevenZ => match rarchive::Archive::open(path) {
            Err(rarchive::Error::NeedPassword) => Ok(true),
            Ok(a) if a.can_extract() => Ok(a.needs_password()),
            _ => match open_7z_archive(path, &Options::default()) {
                Ok(ar) => Ok(sz_is_encrypted(&ar)),
                Err(e) if e.downcast_ref::<PasswordError>().is_some() => Ok(true),
                Err(e) => Err(e),
            },
        },
        Kind::Rar => rar::needs_password(path),
        _ => Ok(false),
    }
}

/// Checks a password before anything is extracted: `Err(PasswordError::Wrong)` when it does
/// not open the archive. ZIP names are never encrypted, so a listing alone can't tell; this
/// decrypts the start of the first protected entry instead (AES has a verifier, ZipCrypto a
/// check byte — the rare false positive surfaces later as a CRC error mapped to `Wrong`).
pub fn check_password(path: &Path, opts: &Options) -> Result<()> {
    let kind = kind_of(path).with_context(|| {
        crate::tr::tr("Desteklenmeyen arşiv türü: {path}")
            .replace("{path}", &path.display().to_string())
    })?;
    match kind {
        Kind::Zip if own_zip(path, opts).is_some() => own_zip(path, opts)
            .unwrap()
            .verify_password()
            .map_err(own::map_err),
        Kind::Zip => {
            let Some(pw) = opts.password.as_deref() else {
                return Err(PasswordError::Required.into());
            };
            let mut za = zip::ZipArchive::new(BufReader::new(open_source(path)?))
                .context(crate::tr::tr("Zip dosyası okunamadı"))?;
            for i in 0..za.len() {
                if !za
                    .by_index_raw(i)
                    .context(crate::tr::tr("Zip girdisi okunamadı"))?
                    .encrypted()
                {
                    continue;
                }
                let mut f = match za.by_index_decrypt(i, pw.as_bytes()) {
                    Ok(f) => f,
                    Err(zip::result::ZipError::InvalidPassword) => {
                        return Err(PasswordError::Wrong.into());
                    }
                    Err(e) => return Err(e).context(crate::tr::tr("Zip girdisi okunamadı")),
                };
                let mut buf = [0u8; 4096];
                return match f.read(&mut buf) {
                    Ok(_) => Ok(()),
                    Err(_) => Err(PasswordError::Wrong.into()),
                };
            }
            Ok(())
        }
        Kind::Rar => rar::check_password(path, opts),
        Kind::SevenZ if own_archive(path, opts)?.is_some() => own_archive(path, opts)?
            .unwrap()
            .verify_password()
            .map_err(own::map_err),
        _ => list_with(path, opts).map(|_| ()),
    }
}

fn gzip_isize(path: &Path) -> Option<u64> {
    let mut f = open_source(path).ok()?;
    f.seek(SeekFrom::End(-4)).ok()?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b) as u64)
}

fn single_name(path: &Path) -> String {
    let n = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, _) = split_name(&n);
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.contains(['/', '\\', '\0'])
        || stem.trim_end_matches(['.', ' ']).is_empty()
    {
        "çıktı".to_string()
    } else {
        windows_safe(&legal_chars(stem))
    }
}

fn map_7z(e: sevenz_rust2::Error) -> anyhow::Error {
    anyhow::Error::new(e).context(crate::tr::tr("7z arşivi okunamadı"))
}

// ---------------------------------------------------------------- extract

struct Extractor<'a> {
    dest: &'a Path,
    progress: &'a mut dyn FnMut(Progress),
    cancelled: &'a dyn Fn() -> bool,
    total: u64,
    done: u64,
    /// When set, progress is measured in compressed bytes read from the archive file.
    packed: Option<Rc<Cell<u64>>>,
    stats: ExtractStats,
    buf: Vec<u8>,
    last_emit: u64,
    /// Set when reading from the archive (not writing to disk) failed.
    read_failed: bool,
    only: Only,
    /// [`Options::max_bytes`], and what the finished members wrote.
    max: u64,
    written_all: u64,
    /// A folder of the archive whose name was taken in the destination by a link, and the free name it is made under instead (both
    /// relative to `dest`): see [`Extractor::unlinked`].
    relinked: std::collections::HashMap<PathBuf, PathBuf>,
}

impl<'a> Extractor<'a> {
    fn new(
        dest: &'a Path,
        total: u64,
        packed: Option<Rc<Cell<u64>>>,
        progress: &'a mut dyn FnMut(Progress),
        cancelled: &'a dyn Fn() -> bool,
    ) -> Self {
        Extractor {
            dest,
            progress,
            cancelled,
            total,
            done: 0,
            packed,
            stats: ExtractStats::default(),
            buf: vec![0u8; CHUNK],
            last_emit: 0,
            read_failed: false,
            only: Only::default(),
            max: MAX_BYTES.with(|m| m.get()),
            written_all: 0,
            relinked: std::collections::HashMap::new(),
        }
    }

    /// `rel` with every folder that a link already holds in the destination made under a free name instead: see [`unlinked`].
    fn unlinked(&mut self, rel: &Path, last: bool) -> Result<PathBuf> {
        unlinked(self.dest, rel, last, &mut self.relinked)
    }

    fn only(mut self, only: Only) -> Self {
        self.only = only;
        self
    }

    fn emit(&mut self, current: &str, force: bool) {
        let done = self.packed.as_ref().map_or(self.done, |c| c.get());
        if force || done.saturating_sub(self.last_emit) >= 128 * 1024 || done >= self.total {
            self.last_emit = done;
            (self.progress)(Progress {
                done_bytes: done,
                total_bytes: self.total,
                current: current.to_string(),
            });
        }
    }

    fn check_cancel(&self) -> Result<()> {
        if (self.cancelled)() {
            Err(Cancelled.into())
        } else {
            Ok(())
        }
    }

    fn dir(&mut self, rel: &Path, display: &str) -> Result<()> {
        self.check_cancel()?;
        if !self.only.wants(rel) {
            return Ok(());
        }
        let target = self.dest.join(self.unlinked(rel, true)?);
        create_dir_all_confined(self.dest, &target).with_context(|| {
            crate::tr::tr("Klasör oluşturulamadı: {path}")
                .replace("{path}", &target.display().to_string())
        })?;
        self.stats.dirs += 1;
        self.emit(display, false);
        Ok(())
    }

    fn file(
        &mut self,
        rel: &Path,
        display: &str,
        r: &mut dyn Read,
        mtime: Option<SystemTime>,
    ) -> Result<()> {
        self.check_cancel()?;
        if !self.only.wants(rel) {
            // Read past it in chunks. Some readers expect each member to be consumed.
            // WHY (issue 1951): one copy to the sink never asked about cancel. Copying
            // one member out of a solid archive could decode a huge skipped member
            // first and both cancel buttons looked dead for all of it.
            loop {
                self.check_cancel()?;
                let k = r.read(&mut self.buf).with_context(|| {
                    crate::tr::tr("Arşiv girdisi okunamadı: {display}")
                        .replace("{display}", &display.to_string())
                })?;
                if k == 0 {
                    break;
                }
            }
            return Ok(());
        }
        let at = self.dest.join(self.unlinked(rel, false)?);
        let (wanted, over) = self.only.settle(rel, at);
        let pinned_parent = match wanted.parent() {
            Some(parent) => Some(create_dir_all_confined(self.dest, parent).with_context(|| {
                crate::tr::tr("Klasör oluşturulamadı: {path}")
                    .replace("{path}", &parent.display().to_string())
            })?),
            None => None,
        };
        // Always stage into an exclusive hidden sibling `.<name>.<pid>.<nonce>.rfpart` file first.
        // On Unix, staging and commit stay bound to `pinned_parent` (`openat` / `renameat2`) so an
        // intermediate-directory symlink swap cannot escape `self.dest`.
        let expected_id = if over {
            let (id, from_approval) =
                lookup_approved_target_id_in(pinned_parent.as_ref(), &wanted)?;
            if from_approval && id.is_none() {
                anyhow::bail!(
                    "Approved destination '{}' is missing; replacement aborted",
                    wanted.display()
                );
            }
            id
        } else {
            None
        };
        let (mut file, part) = create_staging_rfpart_in(pinned_parent.as_ref(), &wanted)
            .with_context(|| {
                crate::tr::tr("Dosya oluşturulamadı: {path}")
                    .replace("{path}", &wanted.display().to_string())
            })?;
        let packed_len = ARCHIVE_PACKED_LEN.with(|c| c.get());
        let explicit_max = EXPLICIT_MAX.with(|c| c.get());
        self.emit(display, true);
        let res = (|| -> Result<u64> {
            let mut w = BufWriter::with_capacity(CHUNK, &mut file);
            let mut n = 0u64;
            loop {
                self.check_cancel()?;
                let k = match r.read(&mut self.buf) {
                    Ok(k) => k,
                    Err(e) => {
                        self.read_failed = true;
                        return Err(anyhow::Error::new(e).context(
                            crate::tr::tr("Arşiv girdisi okunamadı: {display}")
                                .replace("{display}", &display.to_string()),
                        ));
                    }
                };
                if k == 0 {
                    break;
                }
                w.write_all(&self.buf[..k]).with_context(|| {
                    crate::tr::tr("Yazılamadı: {path}")
                        .replace("{path}", &part.display().to_string())
                })?;
                n += k as u64;
                self.done += k as u64;
                if exceeds_stream_caps(
                    self.written_all.saturating_add(n),
                    self.max,
                    packed_len,
                    explicit_max,
                ) {
                    return Err(too_big());
                }
                self.emit(display, false);
            }
            w.flush()?;
            drop(w);
            if let Some(t) = mtime {
                let _ = file.set_modified(t);
            }
            file.sync_data().with_context(|| {
                crate::tr::tr("Yazılamadı: {path}").replace("{path}", &part.display().to_string())
            })?;
            Ok(n)
        })();
        drop(file);
        let zone = current_zone_id();
        let rec_dir = current_recovery_dir();
        let job_warns = current_job_warnings();
        let commit = res.and_then(|n| {
            commit_staged_rfpart_in(
                pinned_parent.as_ref(),
                &part,
                &wanted,
                over,
                expected_id,
                zone.as_deref(),
                rec_dir.as_deref(),
                job_warns.as_ref(),
            )
            .map(|r| (n, r))
        });
        match commit {
            Ok((n, was_renamed)) => {
                if was_renamed {
                    self.stats.renamed += 1;
                }
                self.written_all = self.written_all.saturating_add(n);
                self.stats.files += 1;
                self.stats.bytes += n;
                Ok(())
            }
            Err(e) => {
                remove_staged_rfpart_in(pinned_parent.as_ref(), &part); // cleanup partial staging file; original target preserved
                Err(e)
            }
        }
    }
}

/// Extracts `archive` into `dest_dir` (created if missing). See the module docs for the
/// path-safety and existing-file policy. `progress` is invoked from the calling thread,
/// roughly every 128 KiB; `cancelled` is polled between chunks (partial file is removed and
/// an error downcastable to [`Cancelled`] is returned).
pub fn extract(
    archive: &Path,
    dest_dir: &Path,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    extract_with(archive, dest_dir, &Options::default(), progress, cancelled)
}

/// [`extract`] with options (password). Encrypted archives without / with a wrong password fail
/// with a [`PasswordError`] (the first encrypted entry is probed up front, so normally nothing
/// is written).
pub fn extract_with(
    archive: &Path,
    dest_dir: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    let kind = kind_of(archive).with_context(|| {
        crate::tr::tr("Desteklenmeyen arşiv türü: {path}")
            .replace("{path}", &archive.display().to_string())
    })?;
    fs::create_dir_all(dest_dir).with_context(|| {
        crate::tr::tr("Klasör oluşturulamadı: {path}")
            .replace("{path}", &dest_dir.display().to_string())
    })?;
    // the limit for this extraction's writers, put back however it ends
    struct Limit(u64);
    impl Drop for Limit {
        fn drop(&mut self) {
            MAX_BYTES.with(|m| m.set(self.0));
        }
    }
    let _limit = Limit(MAX_BYTES.with(|m| m.replace(opts.max_bytes.unwrap_or(u64::MAX))));
    struct RatioGuard(u64, bool);
    impl Drop for RatioGuard {
        fn drop(&mut self) {
            ARCHIVE_PACKED_LEN.with(|c| c.set(self.0));
            EXPLICIT_MAX.with(|c| c.set(self.1));
        }
    }
    let packed = source_len(archive).unwrap_or(0);
    let _ratio = RatioGuard(
        ARCHIVE_PACKED_LEN.with(|c| c.replace(packed)),
        EXPLICIT_MAX.with(|c| c.replace(opts.max_bytes.is_some())),
    );
    struct ZoneGuard(Option<std::sync::Arc<[u8]>>);
    impl Drop for ZoneGuard {
        fn drop(&mut self) {
            SOURCE_ZONE_ID.with(|z| z.replace(self.0.take()));
        }
    }
    struct WarningsGuard(Option<WarningLog>);
    impl Drop for WarningsGuard {
        fn drop(&mut self) {
            JOB_WARNINGS.with(|w| w.replace(self.0.take()));
        }
    }
    struct ApprovedGuard(Option<HashMap<PathBuf, (u32, u32, u32)>>);
    impl Drop for ApprovedGuard {
        fn drop(&mut self) {
            JOB_APPROVED_TARGETS.with(|m| m.replace(self.0.take()));
        }
    }
    struct RecoveryDirGuard(Option<PathBuf>);
    impl Drop for RecoveryDirGuard {
        fn drop(&mut self) {
            JOB_RECOVERY_DIR.with(|r| r.replace(self.0.take()));
        }
    }
    let _warnings = WarningsGuard(JOB_WARNINGS.with(|w| w.replace(Some(opts.warnings.clone()))));
    let _approved = ApprovedGuard(
        JOB_APPROVED_TARGETS.with(|m| m.replace(Some(opts.approved_targets.clone()))),
    );
    let _rec_dir =
        RecoveryDirGuard(JOB_RECOVERY_DIR.with(|r| r.replace(opts.recovery_dir.clone())));
    let _zone = ZoneGuard(SOURCE_ZONE_ID.with(|z| z.replace(read_zone_identifier(archive))));
    match kind {
        Kind::Zip => extract_zip(archive, dest_dir, opts, progress, cancelled),
        Kind::SevenZ => extract_7z(archive, dest_dir, opts, progress, cancelled),
        Kind::Rar => rar::extract(archive, dest_dir, opts, progress, cancelled),
        Kind::Iso => iso::extract(archive, dest_dir, opts, progress, cancelled),
        k if is_tar(k) => extract_tar(k, archive, dest_dir, opts, progress, cancelled),
        k => extract_single(k, archive, dest_dir, progress, cancelled),
    }
}

/// [`extract_with`] the smart way ([`smart_dest`]): returns the stats and the folder that then holds the result.
pub fn extract_smart_with(
    archive: &Path,
    into: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<(ExtractStats, PathBuf)> {
    extract_asking(
        archive,
        into,
        Place::Smart,
        opts,
        &mut keep_both,
        progress,
        cancelled,
    )
}

/// Asked about every file whose name is taken at once: an answer for each, or `None` to stop.
type Ask<'a> = &'a mut dyn FnMut(&[Clash]) -> Option<Vec<Taken>>;

fn keep_both(found: &[Clash]) -> Option<Vec<Taken>> {
    Some(vec![Taken::KeepBoth; found.len()])
}

/// Extracts `archive` into `into` as `place` says, and asks about the files whose names are taken there before it touches any of
/// them. Returns the stats and the folder that then holds the result.
pub fn extract_asking(
    archive: &Path,
    into: &Path,
    place: Place,
    opts: &Options,
    ask: Ask,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<(ExtractStats, PathBuf)> {
    let kind = kind_of(archive).with_context(|| {
        crate::tr::tr("Desteklenmeyen arşiv türü: {path}")
            .replace("{path}", &archive.display().to_string())
    })?;
    let own = own_dir(archive, into);
    let one_file = matches!(kind, Kind::Gz | Kind::Xz | Kind::Zst | Kind::Bz2);
    // nothing there that could hold a name: no need to look into the archive first
    let free = match place {
        Place::Named => fs::symlink_metadata(&own).is_err(),
        _ if one_file => fs::symlink_metadata(into.join(single_name(archive))).is_err(),
        Place::Folder => fs::read_dir(into).map_or(true, |mut d| d.next().is_none()),
        Place::Smart => false,
    };
    if free {
        let dest = if place == Place::Named {
            own
        } else {
            into.to_path_buf()
        };
        return Ok((
            extract_with(archive, &dest, opts, progress, cancelled)?,
            dest,
        ));
    }
    // a tar's listing decodes all of it: a second pass as long as the extraction, with no progress and no cancel
    if is_tar(kind) || one_file {
        return extract_aside(archive, into, place, opts, ask, progress, cancelled);
    }
    // (a wrong password and the like: the extraction below reports it)
    let entries = list_with(archive, opts).unwrap_or_default();
    let (dest, result) = match place {
        Place::Folder => (into.to_path_buf(), into.to_path_buf()),
        Place::Named => (own.clone(), own.clone()),
        Place::Smart => match smart_dest(archive, into, &entries) {
            (d, r) if d == into => (d, r),
            _ => (own.clone(), own.clone()),
        },
    };
    let found = if dest == own && !is_folder(&own) {
        Vec::new()
    } else {
        clashes(&dest, &entries, &Only::new(opts))
    };
    let (taken, approved_targets) = answers(found, ask)?;
    if dest == own && taken.is_empty() {
        let dest = named_dir(archive, into);
        return Ok((
            extract_with(archive, &dest, opts, progress, cancelled)?,
            dest,
        ));
    }
    Ok((
        extract_with(
            archive,
            &dest,
            &Options {
                taken,
                approved_targets,
                ..opts.clone()
            },
            progress,
            cancelled,
        )?,
        result,
    ))
}

/// A real folder, not a link to one.
fn is_folder(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// What `ask` says about the files found, returning BOTH per-relative-path dispositions AND the
/// exact approved target `NodeIdentity` map bound at user confirmation time (A09).
fn answers(
    found: Vec<(PathBuf, Clash)>,
    ask: Ask,
) -> Result<(HashMap<PathBuf, Taken>, HashMap<PathBuf, (u32, u32, u32)>)> {
    if found.is_empty() {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let (paths, clashes): (Vec<PathBuf>, Vec<Clash>) = found.into_iter().unzip();
    let given = ask(&clashes).ok_or(Cancelled)?;
    let mut taken = HashMap::new();
    let mut approved = HashMap::new();
    for ((rel, clash), ans) in paths.into_iter().zip(clashes).zip(given) {
        if ans == Taken::KeepBoth {
            continue;
        }
        if ans == Taken::Replace {
            let Some(tid) = clash.target_id else {
                anyhow::bail!(
                    "Cannot approve overwrite for '{}' because its regular-file identity could not be verified",
                    clash.there.display()
                );
            };
            approved.insert(clash.there, tid);
        }
        taken.insert(rel, ans);
    }
    Ok((taken, approved))
}

/// The files of a listing whose names `dest` has already, with their paths in it. What lies behind a link there is never written to
/// (see [`unlinked`]), and a name the archive holds twice would replace its own file: neither is asked about.
fn clashes(dest: &Path, entries: &[ArchiveEntry], only: &Only) -> Vec<(PathBuf, Clash)> {
    fn real(dest: &Path, dir: &Path, seen: &mut HashMap<PathBuf, bool>) -> bool {
        if dir.as_os_str().is_empty() {
            return true;
        }
        if let Some(&r) = seen.get(dir) {
            return r;
        }
        let r =
            real(dest, dir.parent().unwrap_or(Path::new("")), seen) && is_folder(&dest.join(dir));
        seen.insert(dir.to_path_buf(), r);
        r
    }
    let mut seen = HashMap::new();
    let mut names: HashMap<String, usize> = HashMap::new();
    for e in entries {
        *names.entry(only_norm(&e.path)).or_default() += 1;
    }
    let mut found = Vec::new();
    for e in entries
        .iter()
        .filter(|e| !e.is_dir && names[&only_norm(&e.path)] == 1)
    {
        let Ok(Some(rel)) = sanitize(&e.path) else {
            continue;
        };
        if !only.wants(&rel) || !real(dest, rel.parent().unwrap_or(Path::new("")), &mut seen) {
            continue;
        }
        let there = dest.join(&rel);
        if fs::symlink_metadata(&there).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            let target_id = capture_regular_file_id(&there).ok().flatten();
            found.push((
                rel,
                Clash {
                    name: e.path.clone(),
                    size: e.size,
                    modified_ms: e.modified_ms,
                    there,
                    target_id,
                },
            ));
        }
    }
    found
}

/// The files under `from` whose names `to` has already; `rel` is the way from the top to both.
fn clashes_under(
    from: &Path,
    to: &Path,
    rel: &Path,
    found: &mut Vec<(PathBuf, Clash)>,
) -> Result<()> {
    for (src, is_dir) in children(from)? {
        let name = src.file_name().unwrap_or_default();
        let (rel, there) = (rel.join(name), to.join(name));
        let Ok(old) = fs::symlink_metadata(&there) else {
            continue;
        };
        if is_dir && old.is_dir() {
            clashes_under(&src, &there, &rel, found)?;
        } else if !is_dir && old.is_file() && !old.file_type().is_symlink() {
            let new = fs::symlink_metadata(&src)?;
            let name = rel.to_string_lossy().replace('\\', "/");
            let target_id = capture_regular_file_id(&there).ok().flatten();
            found.push((
                rel,
                Clash {
                    name,
                    size: new.len(),
                    modified_ms: new.modified().map_or(0, mtime_ms),
                    there,
                    target_id,
                },
            ));
        }
    }
    Ok(())
}

/// The path with the name an answer gives it. A name that would leave the folder is not taken.
fn renamed_as(answer: Option<&Taken>, at: PathBuf) -> PathBuf {
    match answer {
        Some(Taken::As(name)) => match sanitize(name) {
            Ok(Some(n)) if n.components().count() == 1 => at.with_file_name(n),
            _ => at,
        },
        _ => at,
    }
}

/// Outcome of recovering interrupted `.rfaside.rec` archive replacement journals (A09).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveRecoveryOutcome {
    pub restored: usize,
    pub cleaned_superseded: usize,
    pub conflicts: usize,
    pub errors: Vec<String>,
    pub retained_records: usize,
}

#[cfg(windows)]
fn rename_handle_noreplace_win32(file: &fs::File, target: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{FileRenameInfo, SetFileInformationByHandle};

    #[repr(C)]
    struct RawFileRenameInfoHeader {
        flags_or_replace: u32,
        root_dir: *mut core::ffi::c_void,
        file_name_length: u32,
        file_name_first: u16,
    }
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()?.join(target)
    };
    let mut raw: Vec<u16> = abs_target.as_os_str().encode_wide().collect();
    for c in raw.iter_mut() {
        if *c == u16::from(b'/') {
            *c = u16::from(b'\\');
        }
    }
    let has_prefix = raw.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
    let is_unc = raw.starts_with(&[b'\\' as u16, b'\\' as u16]);
    let mut wide_nul: Vec<u16> = Vec::with_capacity(raw.len() + 9);
    if !has_prefix {
        if is_unc {
            wide_nul.extend(r"\\?\UNC".encode_utf16());
            wide_nul.extend_from_slice(&raw[1..]);
        } else {
            wide_nul.extend(r"\\?\".encode_utf16());
            wide_nul.extend_from_slice(&raw);
        }
    } else {
        wide_nul.extend_from_slice(&raw);
    }
    let chars_no_nul = wide_nul.len();
    if chars_no_nul == 0 {
        return Err(io::Error::from_raw_os_error(87));
    }
    wide_nul.push(0); // Kernelbase passes FileName as NUL-terminated PCWSTR to RtlDosPathNameToNtPathName_U!
    let name_offset = std::mem::offset_of!(RawFileRenameInfoHeader, file_name_first);
    let total_size =
        (name_offset + wide_nul.len() * 2).max(std::mem::size_of::<RawFileRenameInfoHeader>());
    let mut buf = vec![0u64; total_size.div_ceil(8)];
    unsafe {
        let ptr = buf.as_mut_ptr() as *mut RawFileRenameInfoHeader;
        (*ptr).flags_or_replace = 0; // ReplaceIfExists = FALSE (strict non-replacing!)
        (*ptr).root_dir = core::ptr::null_mut();
        (*ptr).file_name_length = (chars_no_nul * 2) as u32;
        let dst_chars = (buf.as_mut_ptr() as *mut u8).add(name_offset) as *mut u16;
        core::ptr::copy_nonoverlapping(wide_nul.as_ptr(), dst_chars, wide_nul.len());
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileRenameInfo,
            buf.as_ptr().cast(),
            total_size as u32,
        )
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
    }
}

#[cfg(windows)]
fn set_handle_attrs_win32(file: &fs::File, attrs: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FileBasicInfo, SetFileInformationByHandle,
    };
    let effective_attrs = if attrs == 0 {
        FILE_ATTRIBUTE_NORMAL.0
    } else {
        attrs
    };
    let basic = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: effective_attrs,
    };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileBasicInfo,
            (&basic as *const FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
    }
}

/// Single-handle TOCTOU-free disposal of a regular non-reparse file matching `expected_id`.
#[cfg(windows)]
fn dispose_verified_file_by_id_win32(path: &Path, expected_id: (u32, u32, u32)) -> io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };
    const ACCESS: u32 = 0x0001_0000 | 0x0080 | 0x0100 | 0x0010_0000;
    let file = match fs::OpenOptions::new()
        .access_mode(ACCESS)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0)) != 0
        || (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ) != expected_id
    {
        return Ok(false);
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let mut cleared = info.dwFileAttributes & !FILE_ATTRIBUTE_READONLY.0;
        if cleared == 0 {
            cleared = FILE_ATTRIBUTE_NORMAL.0;
        }
        set_handle_attrs_win32(&file, cleared)?;
    }
    dispose_handle_win32(&file)?;
    Ok(true)
}

#[cfg(windows)]
fn dispose_handle_win32(file: &fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let disp = FILE_DISPOSITION_INFO {
        DeleteFile: true.into(),
    };
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
    }
}

fn crc_line(fields: &[&str]) -> String {
    let payload = fields.join("\t");
    format!("{:08x}\t{payload}\n", crc32fast::hash(payload.as_bytes()))
}

fn read_crc_records(path: &Path) -> io::Result<(Vec<Vec<String>>, bool)> {
    const MAX_REC_BYTES: u64 = 1024 * 1024;
    #[cfg(unix)]
    let bytes = {
        let f = posix_fs::open_regular_nofollow_read(path)?;
        let mut buf = Vec::new();
        f.take(MAX_REC_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_REC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery record exceeds maximum size",
            ));
        }
        buf
    };
    #[cfg(windows)]
    let bytes = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
        let f = fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW)
            .open(path)?;
        let meta = f.metadata()?;
        if (meta.file_attributes() & REPARSE_POINT) != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing non-regular or reparse-point archive recovery record '{}'",
                    path.display()
                ),
            ));
        }
        if meta.len() > MAX_REC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery record exceeds maximum size",
            ));
        }
        let mut buf = Vec::new();
        f.take(MAX_REC_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_REC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery record exceeds maximum size",
            ));
        }
        buf
    };
    #[cfg(not(any(windows, unix)))]
    let bytes = {
        let meta = fs::symlink_metadata(path)?;
        if is_reparse(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular recovery record '{}'", path.display()),
            ));
        }
        if meta.len() > MAX_REC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recovery record exceeds maximum size",
            ));
        }
        fs::read(path)?
    };
    let mut records = Vec::new();
    let mut corrupt = false;
    let mut rest = &bytes[..];
    while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
        let (ln, tail) = rest.split_at(nl);
        rest = &tail[1..];
        let Ok(s) = std::str::from_utf8(ln) else {
            corrupt = true;
            break;
        };
        let Some((crc, payload)) = s.split_once('\t') else {
            corrupt = true;
            break;
        };
        if u32::from_str_radix(crc, 16).ok() != Some(crc32fast::hash(payload.as_bytes())) {
            corrupt = true;
            break;
        }
        records.push(payload.split('\t').map(str::to_string).collect());
    }
    if !corrupt && !rest.is_empty() {
        corrupt = true;
    }
    Ok((records, corrupt))
}

fn fmt_id(id: (u32, u32, u32)) -> String {
    format!("{}:{}:{}", id.0, id.1, id.2)
}

fn parse_id(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.split(':');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b, c))
}

fn write_aside_recovery_record(
    rec_path: &Path,
    tx_id: &str,
    wanted: &Path,
    aside: &Path,
    approved_id: (u32, u32, u32),
    orig_attrs: u32,
    part: &Path,
    part_id: (u32, u32, u32),
) -> io::Result<()> {
    let w_s = wanted.to_string_lossy();
    let a_s = aside.to_string_lossy();
    let p_s = part.to_string_lossy();
    if [tx_id, w_s.as_ref(), a_s.as_ref(), p_s.as_ref()]
        .iter()
        .any(|s| s.contains(['\t', '\n', '\r', '\0']))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recovery record path contains forbidden control character",
        ));
    }
    if let Some(parent) = rec_path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let mut f = posix_fs::create_new_nofollow(rec_path, Some(0o600))?;
    #[cfg(not(unix))]
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(rec_path)?;
    let id_s = fmt_id(approved_id);
    let pid_s = fmt_id(part_id);
    let attrs_s = orig_attrs.to_string();
    let write_res = (|| -> io::Result<()> {
        f.write_all(crc_line(&["V", "1", tx_id]).as_bytes())?;
        f.write_all(crc_line(&["R", &w_s, &a_s, &id_s, &attrs_s, &p_s, &pid_s]).as_bytes())?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(rec_path);
        return Err(e);
    }
    #[cfg(unix)]
    posix_fs::fsync_parent_dir(rec_path);
    Ok(())
}

fn unique_aside_path(wanted: &Path) -> Result<(String, PathBuf)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = wanted.parent().unwrap_or_else(|| Path::new("."));
    let raw_base = wanted
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let base = if raw_base.len() > 80 {
        &raw_base[..raw_base.floor_char_boundary(80)]
    } else {
        raw_base
    };
    let pid = std::process::id();
    for _ in 0..1024 {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = next_part_nonce();
        let tx_id = format!("rfaside-{pid}-{nonce:x}-{seq:x}");
        let cand = parent.join(format!(".{base}.{pid}.{nonce:x}.{seq:x}.rfaside"));
        if matches!(fs::symlink_metadata(&cand), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Ok((tx_id, cand));
        }
    }
    anyhow::bail!(
        "Could not allocate unique .rfaside staging path for '{}'",
        wanted.display()
    )
}

/// Replaces `old` with `new` using a handle-bound `.rfaside` replace-aside protocol (A09):
/// - NEVER uses `MOVEFILE_REPLACE_EXISTING` or blind sleep-retry loops.
/// - Requires verified regular non-reparse target identity matching `expected_id`.
/// - Persists and `sync_all()`s a CRC32-protected `.rfaside.rec` recovery record BEFORE clearing
///   attributes or moving `old` aside.
/// - Preserves full attribute bitmasks (`READONLY` + `HIDDEN` + `SYSTEM` + `ARCHIVE`) without
///   `.max(FILE_ATTRIBUTE_NORMAL)` corruption!
/// - Publishes `new` strictly non-replacing (`ReplaceIfExists = FALSE`), rolling `old` back
///   non-replacing and checking attribute restoration on any failure.
/// - Retains `.rfaside` + `.rfaside.rec` whenever rollback or attribute restoration fails.
pub(crate) fn put_over_with_recovery(
    new: &Path,
    old: &Path,
    expected_id: Option<(u32, u32, u32)>,
    recovery_dir: Option<&Path>,
    warnings: Option<&WarningLog>,
) -> Result<()> {
    put_over_with_recovery_in(None, new, old, expected_id, recovery_dir, warnings)
}

pub(crate) fn put_over_with_recovery_in(
    parent_dir: Option<&ConfinedDir>,
    new: &Path,
    old: &Path,
    expected_id: Option<(u32, u32, u32)>,
    recovery_dir: Option<&Path>,
    warnings: Option<&WarningLog>,
) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = parent_dir;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
            FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        const FILE_READ_ATTRIBUTES_RAW: u32 = 0x0080;
        const FILE_WRITE_ATTRIBUTES_RAW: u32 = 0x0100;
        const DELETE_RAW: u32 = 0x0001_0000;
        const SYNCHRONIZE_RAW: u32 = 0x0010_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;

        // 1. Open and lock the staged replacement file (`new`) first.
        let part_handle = fs::OpenOptions::new()
            .access_mode(DELETE_RAW | FILE_READ_ATTRIBUTES_RAW | SYNCHRONIZE_RAW)
            .share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW)
            .open(new)
            .with_context(|| {
                format!(
                    "Cannot open staged replacement '{}' exclusively",
                    new.display()
                )
            })?;
        let mut part_info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(part_handle.as_raw_handle()), &mut part_info) }
            .map_err(|e| {
                anyhow::anyhow!("Cannot inspect staged replacement '{}': {e}", new.display())
            })?;
        if (part_info.dwFileAttributes
            & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0))
            != 0
        {
            anyhow::bail!(
                "Staged replacement '{}' is not a regular file",
                new.display()
            );
        }
        let part_id = (
            part_info.dwVolumeSerialNumber,
            part_info.nFileIndexHigh,
            part_info.nFileIndexLow,
        );

        // 2. Open and lock the existing destination (`old`) exclusively (`FILE_SHARE_READ`).
        let orig_handle = match fs::OpenOptions::new()
            .access_mode(
                DELETE_RAW | FILE_READ_ATTRIBUTES_RAW | FILE_WRITE_ATTRIBUTES_RAW | SYNCHRONIZE_RAW,
            )
            .share_mode(1)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW)
            .open(old)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if expected_id.is_some() {
                    anyhow::bail!(
                        "Approved destination '{}' disappeared before replacement; aborted",
                        old.display()
                    );
                }
                // No pre-existing target and no prior identity approval: publish strictly non-replacing.
                return rename_handle_noreplace_win32(&part_handle, old).with_context(|| {
                    crate::tr::tr("Yazılamadı: {path}")
                        .replace("{path}", &old.display().to_string())
                });
            }
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "Cannot lock overwrite target '{}' exclusively; original preserved",
                    old.display()
                )));
            }
        };

        let mut orig_info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(orig_handle.as_raw_handle()), &mut orig_info) }
            .map_err(|e| {
                anyhow::anyhow!("Cannot inspect overwrite target '{}': {e}", old.display())
            })?;
        if (orig_info.dwFileAttributes
            & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0))
            != 0
        {
            anyhow::bail!(
                "{}",
                crate::tr::tr("Yazılamadı: {path}").replace("{path}", &old.display().to_string())
            );
        }
        let actual_id = (
            orig_info.dwVolumeSerialNumber,
            orig_info.nFileIndexHigh,
            orig_info.nFileIndexLow,
        );
        let Some(exp) = expected_id else {
            anyhow::bail!(
                "Refusing unapproved overwrite of existing file '{}' without verified target identity; original preserved",
                old.display()
            );
        };
        if actual_id != exp {
            anyhow::bail!(
                "Overwrite target '{}' changed identity before commit; original preserved",
                old.display()
            );
        }
        let orig_attrs = orig_info.dwFileAttributes;

        // 3. Allocate unique collision-safe `.rfaside` path and persist durable recovery intent
        //    BEFORE clearing READONLY or moving the original aside.
        let (tx_id, aside_path) = unique_aside_path(old)?;
        let rec_path = match recovery_dir {
            Some(rd) => rd.join(format!("{tx_id}.rfaside.rec")),
            None => old
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(".{tx_id}.rfaside.rec")),
        };
        write_aside_recovery_record(
            &rec_path,
            &tx_id,
            old,
            &aside_path,
            actual_id,
            orig_attrs,
            new,
            part_id,
        )
        .with_context(|| {
            format!(
                "Cannot write durable archive replacement recovery record '{}'; original preserved",
                rec_path.display()
            )
        })?;

        // 4. Clear ONLY `FILE_ATTRIBUTE_READONLY` (never `.max(NORMAL)` — preserves HIDDEN/SYSTEM!).
        let cleared_ro = (orig_attrs & FILE_ATTRIBUTE_READONLY.0) != 0;
        if cleared_ro {
            let mut cleared = orig_attrs & !FILE_ATTRIBUTE_READONLY.0;
            if cleared == 0 {
                cleared = FILE_ATTRIBUTE_NORMAL.0;
            }
            if let Err(e) = set_handle_attrs_win32(&orig_handle, cleared) {
                let _ = fs::remove_file(&rec_path);
                return Err(anyhow::Error::new(e).context(format!(
                    "Cannot clear READONLY on '{}' for replacement; original preserved",
                    old.display()
                )));
            }
        }

        // 5. Move approved original handle aside strictly non-replacing.
        if let Err(e) = rename_handle_noreplace_win32(&orig_handle, &aside_path) {
            let mut restore_note = String::new();
            if cleared_ro {
                if let Err(ae) = inject_archive_fault(ArchiveReplaceFault::AttrRestoreFails)
                    .and_then(|()| set_handle_attrs_win32(&orig_handle, orig_attrs))
                {
                    let msg = format!(
                        "Failed restoring original attributes ({orig_attrs:#x}) on '{}': {ae}",
                        old.display()
                    );
                    record_metadata_warning_to(warnings, msg.clone());
                    restore_note = format!("; {msg}");
                } else {
                    let _ = fs::remove_file(&rec_path);
                }
            } else {
                let _ = fs::remove_file(&rec_path);
            }
            anyhow::bail!(
                "Failed staging original '{}' aside to '{}': {e}{restore_note}",
                old.display(),
                aside_path.display()
            );
        }

        // Deterministic crash simulation hook right after moving original to `.rfaside`.
        if let Err(e) = inject_archive_fault(ArchiveReplaceFault::AfterMoveAsideBeforePublish) {
            // Intentional simulated crash: intentionally retain `.rfaside` + `.rfaside.rec`!
            anyhow::bail!(
                "Simulated interruption after moving '{}' to '{}' (recovery record '{}'): {e}",
                old.display(),
                aside_path.display(),
                rec_path.display()
            );
        }

        // 6. Publish staged replacement strictly non-replacing (`ReplaceIfExists = FALSE`).
        let pub_res = inject_archive_fault(ArchiveReplaceFault::PublishFails)
            .and_then(|()| rename_handle_noreplace_win32(&part_handle, old));
        if let Err(pub_err) = pub_res {
            // Roll the original handle back strictly non-replacing (NEVER overwrite an unrelated occupant!).
            let rb_res = inject_archive_fault(ArchiveReplaceFault::RollbackFails)
                .and_then(|()| rename_handle_noreplace_win32(&orig_handle, old));
            let attr_res = if cleared_ro {
                inject_archive_fault(ArchiveReplaceFault::AttrRestoreFails)
                    .and_then(|()| set_handle_attrs_win32(&orig_handle, orig_attrs))
            } else {
                Ok(())
            };
            if let Err(ref ae) = attr_res {
                record_metadata_warning_to(
                    warnings,
                    format!(
                        "Failed restoring original attributes ({orig_attrs:#x}) on '{}': {ae}",
                        old.display()
                    ),
                );
            }
            match (rb_res, attr_res) {
                (Ok(()), Ok(())) => {
                    let _ = fs::remove_file(&rec_path);
                    anyhow::bail!(
                        "Failed publishing replacement to '{}': {pub_err}; original restored intact",
                        old.display()
                    );
                }
                (Ok(()), Err(ae)) => {
                    // Original moved back, yet attribute restore failed -> surface error & keep recovery note.
                    anyhow::bail!(
                        "Replacement failed ({pub_err}) and original was restored to '{}', but restoring attributes failed ({ae}); recovery record retained at '{}'",
                        old.display(),
                        rec_path.display()
                    );
                }
                (Err(rbe), _) => {
                    // Rollback blocked (e.g., unrelated file raced into `old`): preserve BOTH files + `.rfaside.rec`!
                    anyhow::bail!(
                        "Replacement failed ({pub_err}) and non-replacing rollback to '{}' was blocked ({rbe}); original preserved at '{}' and recovery record retained at '{}'",
                        old.display(),
                        aside_path.display(),
                        rec_path.display()
                    );
                }
            }
        }

        // 7. Publication succeeded! Dispose superseded original handle at `.rfaside`.
        let disp_res = dispose_handle_win32(&orig_handle);
        drop(orig_handle);
        if let Err(e) = disp_res {
            // Single-handle verified fallback disposal if `aside_path` still matches `actual_id`.
            if dispose_verified_file_by_id_win32(&aside_path, actual_id).unwrap_or(false) {
                let _ = fs::remove_file(&rec_path);
            } else {
                record_metadata_warning_to(
                    warnings,
                    format!(
                        "Published '{}' but could not remove superseded backup '{}' ({e}); recovery record retained at '{}'",
                        old.display(),
                        aside_path.display(),
                        rec_path.display()
                    ),
                );
            }
        } else {
            let _ = fs::remove_file(&rec_path);
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let same_parent_dir = if let Some(dir) = parent_dir
            && new.parent() == old.parent()
            && new.file_name().is_some()
            && old.file_name().is_some()
        {
            Some(&dir.fd)
        } else {
            None
        };
        let open_in = |p: &Path| -> io::Result<File> {
            if let Some(dfd) = same_parent_dir
                && let Some(leaf) = p.file_name()
            {
                posix_fs::open_regular_nofollow_read_in_dir(dfd, p, leaf)
            } else {
                posix_fs::open_regular_nofollow_read(p)
            }
        };
        let capture_in = |p: &Path| -> Option<(u32, u32, u32)> {
            if let Some(dfd) = same_parent_dir
                && let Some(leaf) = p.file_name()
            {
                posix_fs::capture_regular_file_id_in_dir(dfd, p, leaf)
                    .ok()
                    .flatten()
            } else {
                capture_regular_file_id(p).ok().flatten()
            }
        };
        let rename_in = |from: &Path, to: &Path| -> io::Result<()> {
            if let Some(dfd) = same_parent_dir
                && let (Some(fl), Some(tl)) = (from.file_name(), to.file_name())
            {
                posix_fs::renameat_noreplace_in_dir(dfd, fl, tl)
            } else {
                posix_fs::rename_noreplace(from, to)
            }
        };
        let unlink_in = |p: &Path| -> io::Result<()> {
            if let Some(dfd) = same_parent_dir
                && let Some(leaf) = p.file_name()
            {
                posix_fs::unlinkat_in_dir(dfd, leaf)
            } else {
                fs::remove_file(p)
            }
        };
        let sync_target_dir = |p: &Path| {
            if let Some(dfd) = same_parent_dir {
                let _ = dfd.sync_all();
            } else {
                posix_fs::fsync_parent_dir(p);
            }
        };

        // 1. Open staged replacement (`new`) without following symlinks and verify regular file.
        let part_handle = open_in(new).with_context(|| {
            format!(
                "Cannot open staged replacement '{}' exclusively",
                new.display()
            )
        })?;
        let part_meta = part_handle.metadata().with_context(|| {
            format!("Cannot inspect staged replacement '{}'", new.display())
        })?;
        let part_id = posix_fs::file_id_from_meta(&part_meta);

        // 2. Open existing destination (`old`) without following symlinks and verify identity.
        let orig_handle = match open_in(old) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if expected_id.is_some() {
                    anyhow::bail!(
                        "Approved destination '{}' disappeared before replacement; aborted",
                        old.display()
                    );
                }
                if capture_in(new) != Some(part_id) {
                    anyhow::bail!(
                        "Staged replacement '{}' changed identity before publish",
                        new.display()
                    );
                }
                rename_in(new, old).with_context(|| {
                    crate::tr::tr("Yazılamadı: {path}")
                        .replace("{path}", &old.display().to_string())
                })?;
                sync_target_dir(old);
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                anyhow::bail!(
                    "{}",
                    crate::tr::tr("Yazılamadı: {path}")
                        .replace("{path}", &old.display().to_string())
                );
            }
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "Cannot lock overwrite target '{}' exclusively; original preserved",
                    old.display()
                )));
            }
        };

        let orig_meta = orig_handle
            .metadata()
            .with_context(|| format!("Cannot inspect overwrite target '{}'", old.display()))?;
        let actual_id = posix_fs::file_id_from_meta(&orig_meta);
        let Some(exp) = expected_id else {
            anyhow::bail!(
                "Refusing unapproved overwrite of existing file '{}' without verified target identity; original preserved",
                old.display()
            );
        };
        if actual_id != exp {
            anyhow::bail!(
                "Overwrite target '{}' changed identity before commit; original preserved",
                old.display()
            );
        }
        let orig_mode = orig_meta.mode() & 0o7777;

        // 3. Allocate unique collision-safe `.rfaside` path and persist durable recovery record
        //    BEFORE clearing readonly bits or moving the original aside.
        let (tx_id, aside_path) = unique_aside_path(old)?;
        let rec_path = match recovery_dir {
            Some(rd) => rd.join(format!("{tx_id}.rfaside.rec")),
            None => old
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(".{tx_id}.rfaside.rec")),
        };
        write_aside_recovery_record(
            &rec_path,
            &tx_id,
            old,
            &aside_path,
            actual_id,
            orig_mode,
            new,
            part_id,
        )
        .with_context(|| {
            format!(
                "Cannot write durable archive replacement recovery record '{}'; original preserved",
                rec_path.display()
            )
        })?;

        // 4. Preserve original POSIX mode bits; temporarily allow owner-write if readonly so
        //    permissions and rollback restoration match the handle-bound Windows contract.
        let cleared_ro = (orig_mode & 0o222) == 0;
        if cleared_ro {
            if let Err(e) =
                orig_handle.set_permissions(fs::Permissions::from_mode(orig_mode | 0o200))
            {
                let _ = fs::remove_file(&rec_path);
                return Err(anyhow::Error::new(e).context(format!(
                    "Cannot clear READONLY on '{}' for replacement; original preserved",
                    old.display()
                )));
            }
        }

        // 5. Move approved original aside strictly non-replacing (`RENAME_NOREPLACE`).
        if let Err(e) = rename_in(old, &aside_path) {
            let mut restore_note = String::new();
            if cleared_ro {
                if let Err(ae) = inject_archive_fault(ArchiveReplaceFault::AttrRestoreFails)
                    .and_then(|()| {
                        orig_handle.set_permissions(fs::Permissions::from_mode(orig_mode))
                    })
                {
                    let msg = format!(
                        "Failed restoring original attributes ({orig_mode:#o}) on '{}': {ae}",
                        old.display()
                    );
                    record_metadata_warning_to(warnings, msg.clone());
                    restore_note = format!("; {msg}");
                } else {
                    let _ = fs::remove_file(&rec_path);
                }
            } else {
                let _ = fs::remove_file(&rec_path);
            }
            anyhow::bail!(
                "Failed staging original '{}' aside to '{}': {e}{restore_note}",
                old.display(),
                aside_path.display()
            );
        }

        // Verify the file moved aside is indeed the pinned `actual_id` (defends against a swap race
        // between opening `old` and `renameat2`).
        if capture_in(&aside_path) != Some(actual_id) {
            let rb = rename_in(&aside_path, old);
            if cleared_ro {
                let _ = orig_handle.set_permissions(fs::Permissions::from_mode(orig_mode));
            }
            if rb.is_ok() {
                let _ = fs::remove_file(&rec_path);
            }
            anyhow::bail!(
                "Overwrite target '{}' changed identity before commit; original preserved",
                old.display()
            );
        }
        sync_target_dir(&aside_path);

        // Deterministic crash simulation hook right after moving original to `.rfaside`.
        if let Err(e) = inject_archive_fault(ArchiveReplaceFault::AfterMoveAsideBeforePublish) {
            anyhow::bail!(
                "Simulated interruption after moving '{}' to '{}' (recovery record '{}'): {e}",
                old.display(),
                aside_path.display(),
                rec_path.display()
            );
        }

        // 6. Publish staged replacement strictly non-replacing (`RENAME_NOREPLACE`).
        let pub_res = if capture_in(new) != Some(part_id) {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged replacement changed identity before publish",
            ))
        } else {
            inject_archive_fault(ArchiveReplaceFault::PublishFails)
                .and_then(|()| rename_in(new, old))
        };
        if let Err(pub_err) = pub_res {
            // Roll the original back strictly non-replacing (NEVER overwrite an unrelated occupant!).
            let rb_res = inject_archive_fault(ArchiveReplaceFault::RollbackFails)
                .and_then(|()| rename_in(&aside_path, old));
            let attr_res = if cleared_ro {
                inject_archive_fault(ArchiveReplaceFault::AttrRestoreFails).and_then(|()| {
                    orig_handle.set_permissions(fs::Permissions::from_mode(orig_mode))
                })
            } else {
                Ok(())
            };
            if let Err(ref ae) = attr_res {
                record_metadata_warning_to(
                    warnings,
                    format!(
                        "Failed restoring original attributes ({orig_mode:#o}) on '{}': {ae}",
                        old.display()
                    ),
                );
            }
            match (rb_res, attr_res) {
                (Ok(()), Ok(())) => {
                    sync_target_dir(old);
                    let _ = fs::remove_file(&rec_path);
                    posix_fs::fsync_parent_dir(&rec_path);
                    anyhow::bail!(
                        "Failed publishing replacement to '{}': {pub_err}; original restored intact",
                        old.display()
                    );
                }
                (Ok(()), Err(ae)) => {
                    sync_target_dir(old);
                    anyhow::bail!(
                        "Replacement failed ({pub_err}) and original was restored to '{}', but restoring attributes failed ({ae}); recovery record retained at '{}'",
                        old.display(),
                        rec_path.display()
                    );
                }
                (Err(rbe), _) => {
                    anyhow::bail!(
                        "Replacement failed ({pub_err}) and non-replacing rollback to '{}' was blocked ({rbe}); original preserved at '{}' and recovery record retained at '{}'",
                        old.display(),
                        aside_path.display(),
                        rec_path.display()
                    );
                }
            }
        }
        sync_target_dir(old);

        // 7. Publication succeeded! Verify `aside_path` still matches `actual_id` before unlinking.
        drop(orig_handle);
        drop(part_handle);
        if capture_in(&aside_path) == Some(actual_id) && unlink_in(&aside_path).is_ok() {
            sync_target_dir(&aside_path);
            let _ = fs::remove_file(&rec_path);
            posix_fs::fsync_parent_dir(&rec_path);
        } else {
            record_metadata_warning_to(
                warnings,
                format!(
                    "Published '{}' but could not remove superseded backup '{}'; recovery record retained at '{}'",
                    old.display(),
                    aside_path.display(),
                    rec_path.display()
                ),
            );
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (parent_dir, expected_id, recovery_dir, warnings);
        if let Ok(meta) = fs::symlink_metadata(old)
            && (meta.is_dir() || meta.file_type().is_symlink())
        {
            anyhow::bail!(
                "{}",
                crate::tr::tr("Yazılamadı: {path}").replace("{path}", &old.display().to_string())
            );
        }
        move_file_ex(new, old, true).with_context(|| {
            crate::tr::tr("Yazılamadı: {path}").replace("{path}", &old.display().to_string())
        })
    }
}

#[allow(dead_code)]
pub(crate) fn put_over_checked(
    new: &Path,
    old: &Path,
    expected_id: Option<(u32, u32, u32)>,
) -> Result<()> {
    put_over_with_recovery(
        new,
        old,
        expected_id,
        current_recovery_dir().as_deref(),
        current_job_warnings().as_ref(),
    )
}

#[allow(dead_code)]
pub(crate) fn put_over(new: &Path, old: &Path) -> Result<()> {
    put_over_checked(new, old, None)
}

/// Lists pending `.rfaside.rec` archive replacement recovery records in `rec_dir`.
pub fn list_pending_archive_replacements(rec_dir: &Path) -> Vec<PathBuf> {
    #[cfg(unix)]
    if posix_fs::open_dir_nofollow(rec_dir).is_err() {
        return Vec::new();
    }
    #[cfg(not(unix))]
    {
        let Ok(dir_meta) = fs::symlink_metadata(rec_dir) else {
            return Vec::new();
        };
        #[cfg(windows)]
        if (dir_meta.file_attributes() & REPARSE_POINT) != 0 || !dir_meta.is_dir() {
            return Vec::new();
        }
        #[cfg(not(windows))]
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Vec::new();
        }
    }
    let Ok(rd) = fs::read_dir(rec_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().ends_with(".rfaside.rec"))
        {
            out.push(p);
        }
    }
    out.sort();
    out
}

/// Idempotently recovers interrupted `.rfaside.rec` archive replacement records in `rec_dir` (A09).
/// Never overwrites an unrelated occupant at the destination; retains `.rfaside` + `.rfaside.rec`
/// on any conflict, identity mismatch, corrupt CRC record, or access error.
pub fn recover_archive_replacements_in_dir(rec_dir: &Path) -> ArchiveRecoveryOutcome {
    let mut out = ArchiveRecoveryOutcome::default();
    let records = list_pending_archive_replacements(rec_dir);
    for rec_path in records {
        let (rows, corrupt) = match read_crc_records(&rec_path) {
            Ok(x) => x,
            Err(e) => {
                out.errors.push(format!(
                    "failed reading archive recovery record '{}': {e}",
                    rec_path.display()
                ));
                out.retained_records += 1;
                continue;
            }
        };
        if corrupt {
            out.errors.push(format!(
                "corrupt/truncated archive recovery record '{}'; retained untouched",
                rec_path.display()
            ));
            out.retained_records += 1;
            continue;
        }
        let Some(r_row) = rows
            .iter()
            .find(|r| r.first().map(String::as_str) == Some("R") && r.len() == 7)
        else {
            out.errors.push(format!(
                "archive recovery record '{}' missing valid R entry; retained",
                rec_path.display()
            ));
            out.retained_records += 1;
            continue;
        };
        let wanted = PathBuf::from(&r_row[1]);
        let aside = PathBuf::from(&r_row[2]);
        let (Some(approved_id), Ok(orig_attrs), part, Some(part_id)) = (
            parse_id(&r_row[3]),
            r_row[4].parse::<u32>(),
            PathBuf::from(&r_row[5]),
            parse_id(&r_row[6]),
        ) else {
            out.errors.push(format!(
                "archive recovery record '{}' contains malformed fields; retained",
                rec_path.display()
            ));
            out.retained_records += 1;
            continue;
        };
        let has_parent_dir = |p: &Path| {
            p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        };
        let aside_is_valid_sibling = wanted.file_name().is_some()
            && !has_parent_dir(&wanted)
            && !has_parent_dir(&aside)
            && aside.parent() == wanted.parent()
            && aside != wanted
            && aside
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".rfaside"));
        if !aside_is_valid_sibling {
            out.errors.push(format!(
                "archive recovery record '{}' has invalid/non-sibling aside path '{}'; retained",
                rec_path.display(),
                aside.display()
            ));
            out.retained_records += 1;
            continue;
        }
        let part_is_valid_sibling = !has_parent_dir(&part)
            && part.parent() == wanted.parent()
            && part != wanted
            && part != aside
            && part
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".rfpart"));
        if !part_is_valid_sibling {
            out.errors.push(format!(
                "archive recovery record '{}' has invalid/non-sibling part path '{}'; retained",
                rec_path.display(),
                part.display()
            ));
            out.retained_records += 1;
            continue;
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
                FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
            };
            const ACCESS: u32 = 0x0001_0000 | 0x0080 | 0x0100 | 0x0010_0000;
            let aside_state = fs::OpenOptions::new()
                .access_mode(ACCESS)
                .share_mode(1)
                .custom_flags(0x0020_0000)
                .open(&aside);
            let wanted_id_res = capture_regular_file_id(&wanted);

            match aside_state {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Aside file already gone; verify wanted exists with known identity before cleaning record.
                    match wanted_id_res {
                        Ok(Some(wid)) if wid == approved_id => {
                            // Restore `orig_attrs` in case crash/failure occurred after clearing READONLY
                            // or after rollback rename failed attribute restoration.
                            let restore_res: io::Result<()> = (|| {
                                let wf = fs::OpenOptions::new()
                                    .access_mode(0x0080 | 0x0100)
                                    .share_mode(1)
                                    .custom_flags(0x0020_0000)
                                    .open(&wanted)?;
                                let mut winfo = BY_HANDLE_FILE_INFORMATION::default();
                                unsafe {
                                    GetFileInformationByHandle(
                                        HANDLE(wf.as_raw_handle()),
                                        &mut winfo,
                                    )
                                }
                                .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
                                if (winfo.dwFileAttributes
                                    & (FILE_ATTRIBUTE_DIRECTORY.0
                                        | FILE_ATTRIBUTE_REPARSE_POINT.0))
                                    != 0
                                    || (
                                        winfo.dwVolumeSerialNumber,
                                        winfo.nFileIndexHigh,
                                        winfo.nFileIndexLow,
                                    ) != approved_id
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "destination identity changed before attribute restoration",
                                    ));
                                }
                                if winfo.dwFileAttributes != orig_attrs {
                                    set_handle_attrs_win32(&wf, orig_attrs)?;
                                }
                                Ok(())
                            })();
                            if let Err(ae) = restore_res {
                                out.errors.push(format!(
                                    "failed restoring original attributes on '{}': {ae}; record retained",
                                    wanted.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            let _ = dispose_verified_file_by_id_win32(&part, part_id);
                            if fs::remove_file(&rec_path).is_err() {
                                out.retained_records += 1;
                            }
                        }
                        Ok(Some(wid)) if wid == part_id => {
                            let _ = dispose_verified_file_by_id_win32(&part, part_id);
                            if fs::remove_file(&rec_path).is_err() {
                                out.retained_records += 1;
                            }
                        }
                        _ => {
                            out.conflicts += 1;
                            out.errors.push(format!(
                                "aside backup '{}' missing and destination '{}' state is ambiguous; record retained",
                                aside.display(),
                                wanted.display()
                            ));
                            out.retained_records += 1;
                        }
                    }
                }
                Err(e) => {
                    out.errors.push(format!(
                        "cannot inspect aside backup '{}': {e}; record retained",
                        aside.display()
                    ));
                    out.retained_records += 1;
                }
                Ok(aside_file) => {
                    let mut info = BY_HANDLE_FILE_INFORMATION::default();
                    if unsafe {
                        GetFileInformationByHandle(HANDLE(aside_file.as_raw_handle()), &mut info)
                    }
                    .is_err()
                        || (info.dwFileAttributes
                            & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0))
                            != 0
                        || (
                            info.dwVolumeSerialNumber,
                            info.nFileIndexHigh,
                            info.nFileIndexLow,
                        ) != approved_id
                    {
                        out.conflicts += 1;
                        out.errors.push(format!(
                            "aside backup '{}' identity mismatch; preserved untouched",
                            aside.display()
                        ));
                        out.retained_records += 1;
                        continue;
                    }
                    match wanted_id_res {
                        Ok(None) => {
                            // `wanted` is absent: roll `aside` back non-replacing & restore original attrs!
                            if let Err(e) =
                                inject_archive_fault(ArchiveReplaceFault::DuringRecoveryMove)
                                    .and_then(|()| {
                                        rename_handle_noreplace_win32(&aside_file, &wanted)
                                    })
                            {
                                out.errors.push(format!(
                                    "failed restoring '{}' -> '{}': {e}; record retained",
                                    aside.display(),
                                    wanted.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            if let Err(e) = set_handle_attrs_win32(&aside_file, orig_attrs) {
                                out.errors.push(format!(
                                    "restored '{}' but failed restoring attributes ({orig_attrs:#x}): {e}",
                                    wanted.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            let _ = dispose_verified_file_by_id_win32(&part, part_id);
                            match fs::remove_file(&rec_path) {
                                Ok(()) => out.restored += 1,
                                Err(e) => {
                                    out.errors.push(format!(
                                        "failed removing '{}': {e}",
                                        rec_path.display()
                                    ));
                                    out.retained_records += 1;
                                }
                            }
                        }
                        Ok(Some(wid)) if wid == part_id => {
                            // New replacement was already published before crash; safely dispose verified aside.
                            if (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY.0) != 0 {
                                let mut cleared = info.dwFileAttributes & !FILE_ATTRIBUTE_READONLY.0;
                                if cleared == 0 {
                                    cleared = FILE_ATTRIBUTE_NORMAL.0;
                                }
                                if let Err(e) = set_handle_attrs_win32(&aside_file, cleared) {
                                    out.errors.push(format!(
                                        "failed clearing readonly on superseded aside '{}': {e}; record retained",
                                        aside.display()
                                    ));
                                    out.retained_records += 1;
                                    continue;
                                }
                            }
                            if let Err(e) = dispose_handle_win32(&aside_file) {
                                out.errors.push(format!(
                                    "failed disposing superseded aside '{}': {e}; record retained",
                                    aside.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            drop(aside_file);
                            match fs::remove_file(&rec_path) {
                                Ok(()) => out.cleaned_superseded += 1,
                                Err(e) => {
                                    out.errors.push(format!(
                                        "failed removing '{}': {e}",
                                        rec_path.display()
                                    ));
                                    out.retained_records += 1;
                                }
                            }
                        }
                        _ => {
                            // Unrelated occupant or unreadable state at `wanted`: preserve BOTH!
                            out.conflicts += 1;
                            out.errors.push(format!(
                                "destination '{}' is occupied by an unrelated file or unreadable; preserved both '{}' and '{}'",
                                wanted.display(),
                                wanted.display(),
                                aside.display()
                            ));
                            out.retained_records += 1;
                        }
                    }
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let aside_state = posix_fs::open_regular_nofollow_read(&aside);
            let wanted_id_res = capture_regular_file_id(&wanted);

            match aside_state {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match wanted_id_res {
                        Ok(Some(wid)) if wid == approved_id || wid == part_id => {
                            if capture_regular_file_id(&part).ok().flatten() == Some(part_id) {
                                let _ = fs::remove_file(&part);
                            }
                            if fs::remove_file(&rec_path).is_err() {
                                out.retained_records += 1;
                            } else {
                                posix_fs::fsync_parent_dir(&rec_path);
                            }
                        }
                        _ => {
                            out.conflicts += 1;
                            out.errors.push(format!(
                                "aside backup '{}' missing and destination '{}' state is ambiguous; record retained",
                                aside.display(),
                                wanted.display()
                            ));
                            out.retained_records += 1;
                        }
                    }
                }
                Err(e) => {
                    out.errors.push(format!(
                        "cannot inspect aside backup '{}': {e}; record retained",
                        aside.display()
                    ));
                    out.retained_records += 1;
                }
                Ok(aside_file) => {
                    let aside_meta_ok = aside_file
                        .metadata()
                        .ok()
                        .filter(|m| m.file_type().is_file())
                        .is_some_and(|m| posix_fs::file_id_from_meta(&m) == approved_id);
                    if !aside_meta_ok {
                        out.conflicts += 1;
                        out.errors.push(format!(
                            "aside backup '{}' identity mismatch; preserved untouched",
                            aside.display()
                        ));
                        out.retained_records += 1;
                        continue;
                    }
                    match wanted_id_res {
                        Ok(None) => {
                            // `wanted` is absent: roll `aside` back non-replacing & restore mode!
                            if let Err(e) =
                                inject_archive_fault(ArchiveReplaceFault::DuringRecoveryMove)
                                    .and_then(|()| posix_fs::rename_noreplace(&aside, &wanted))
                            {
                                out.errors.push(format!(
                                    "failed restoring '{}' -> '{}': {e}; record retained",
                                    aside.display(),
                                    wanted.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            if let Err(e) = aside_file
                                .set_permissions(fs::Permissions::from_mode(orig_attrs & 0o7777))
                            {
                                out.errors.push(format!(
                                    "restored '{}' but failed restoring attributes ({orig_attrs:#o}): {e}",
                                    wanted.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            posix_fs::fsync_parent_dir(&wanted);
                            if capture_regular_file_id(&part).ok().flatten() == Some(part_id) {
                                let _ = fs::remove_file(&part);
                            }
                            match fs::remove_file(&rec_path) {
                                Ok(()) => {
                                    posix_fs::fsync_parent_dir(&rec_path);
                                    out.restored += 1;
                                }
                                Err(e) => {
                                    out.errors.push(format!(
                                        "failed removing '{}': {e}",
                                        rec_path.display()
                                    ));
                                    out.retained_records += 1;
                                }
                            }
                        }
                        Ok(Some(wid)) if wid == part_id => {
                            // New replacement was already published before crash; safely unlink verified aside.
                            drop(aside_file);
                            if capture_regular_file_id(&aside).ok().flatten() != Some(approved_id) {
                                out.conflicts += 1;
                                out.errors.push(format!(
                                    "aside backup '{}' changed identity before disposal; record retained",
                                    aside.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            if let Err(e) = fs::remove_file(&aside) {
                                out.errors.push(format!(
                                    "failed disposing superseded aside '{}': {e}; record retained",
                                    aside.display()
                                ));
                                out.retained_records += 1;
                                continue;
                            }
                            posix_fs::fsync_parent_dir(&aside);
                            match fs::remove_file(&rec_path) {
                                Ok(()) => {
                                    posix_fs::fsync_parent_dir(&rec_path);
                                    out.cleaned_superseded += 1;
                                }
                                Err(e) => {
                                    out.errors.push(format!(
                                        "failed removing '{}': {e}",
                                        rec_path.display()
                                    ));
                                    out.retained_records += 1;
                                }
                            }
                        }
                        _ => {
                            out.conflicts += 1;
                            out.errors.push(format!(
                                "destination '{}' is occupied by an unrelated file or unreadable; preserved both '{}' and '{}'",
                                wanted.display(),
                                wanted.display(),
                                aside.display()
                            ));
                            out.retained_records += 1;
                        }
                    }
                }
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (wanted, aside, approved_id, orig_attrs, part, part_id);
            out.retained_records += 1;
        }
    }
    out
}

/// [`extract_asking`] for what has to be unpacked to be known: once into a work folder in `into` (same drive), then moved into place.
fn extract_aside(
    archive: &Path,
    into: &Path,
    place: Place,
    opts: &Options,
    ask: Ask,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<(ExtractStats, PathBuf)> {
    fs::create_dir_all(into).with_context(|| {
        crate::tr::tr("Klasör oluşturulamadı: {path}")
            .replace("{path}", &into.display().to_string())
    })?;
    let work = {
        let mut tries = 0u32;
        loop {
            let nonce = next_part_nonce();
            let w = into.join(format!(".rf-extract-{}-{nonce:x}", std::process::id()));
            match fs::create_dir(&w) {
                Ok(()) => break w,
                // (another archive being extracted into the same folder at the same moment)
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 1024 => {
                    tries += 1;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        crate::tr::tr("Klasör oluşturulamadı: {path}")
                            .replace("{path}", &w.display().to_string())
                    });
                }
            }
        }
    };
    let res = extract_with(archive, &work, opts, progress, cancelled).and_then(|mut stats| {
        let res = place_work(&work, archive, into, place, opts, ask, &mut stats.renamed);
        let result = res?;
        Ok((stats, result))
    });
    // stopped: where the result belongs is known only at the end, so what was written goes to the archive's own folder
    if res.is_err() && fs::remove_dir(&work).is_err() && work.exists() {
        let _ = place_dir(&work, &named_dir(archive, into), &mut 0);
    }
    res
}

/// Moves what `work` holds to where `place` puts it, after the question about names that are taken; returns the folder that holds the
/// result.
fn place_work(
    work: &Path,
    archive: &Path,
    into: &Path,
    place: Place,
    opts: &Options,
    ask: Ask,
    renamed: &mut u64,
) -> Result<PathBuf> {
    let top = children(work)?;
    let one_folder = top.len() == 1 && top[0].1;
    let one_file = top.iter().filter(|(_, dir)| !dir).count() == 1
        && top
            .iter()
            .all(|(p, dir)| !dir || children(p).is_ok_and(|c| c.is_empty()));
    let named = place == Place::Named || (place == Place::Smart && !one_folder && !one_file);
    let dest = if named {
        own_dir(archive, into)
    } else {
        into.to_path_buf()
    };
    let mut found = Vec::new();
    if !named || is_folder(&dest) {
        clashes_under(work, &dest, Path::new(""), &mut found)?;
    }
    let (taken, approved_targets): (HashMap<PathBuf, Taken>, HashMap<PathBuf, (u32, u32, u32)>) =
        match answers(found, ask) {
            Ok((a, ids)) => (
                a.into_iter().map(|(rel, a)| (dest.join(rel), a)).collect(),
                ids,
            ),
            // stopped at the question: nothing was put in place, and nothing stays behind
            Err(e) => {
                let _ = fs::remove_dir_all(work);
                return Err(e);
            }
        };
    if named && taken.is_empty() {
        return place_dir(work, &dest, renamed);
    }
    let placed = move_into(
        work,
        &dest,
        &taken,
        &approved_targets,
        opts.recovery_dir.as_deref(),
        Some(&opts.warnings),
        renamed,
    )?;
    let _ = fs::remove_dir(work);
    Ok(match placed.as_slice() {
        [folder] if place == Place::Smart && one_folder => folder.clone(),
        _ => dest,
    })
}

/// The items in `dir`, each with whether it is a folder.
fn children(dir: &Path) -> Result<Vec<(PathBuf, bool)>> {
    let read = || -> io::Result<Vec<(PathBuf, bool)>> {
        fs::read_dir(dir)?
            .map(|e| e.and_then(|e| Ok((e.path(), e.file_type()?.is_dir()))))
            .collect()
    };
    read().with_context(|| {
        crate::tr::tr("Klasör okunamadı: {path}").replace("{path}", &dir.display().to_string())
    })
}

/// Moves an already-extracted file from a temporary work dir into a unique sibling `.rfpart` next
/// to `dst` using atomic non-replacing rename so `.rfaside.rec` recovery records always reference
/// a `.rfpart` sibling inside `dst.parent()`.
fn move_to_sibling_rfpart(src: &Path, dst: &Path) -> Result<PathBuf> {
    for _ in 0..64 {
        let cand = staging_rfpart_path(dst, next_part_nonce());
        match rename_new(src, &cand) {
            Ok(()) => return Ok(cand),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow::Error::new(e).context(
                    crate::tr::tr("Dosya oluşturulamadı: {path}")
                        .replace("{path}", &dst.display().to_string()),
                ));
            }
        }
    }
    anyhow::bail!(
        "{}",
        crate::tr::tr("Dosya oluşturulamadı: {path}").replace("{path}", &dst.display().to_string())
    )
}

/// Moves everything in `from` into `to` as an extraction does: folders merge, a taken name gets a free one unless `taken` (by the
/// path in `to`) says otherwise, no link is followed.
fn move_into(
    from: &Path,
    to: &Path,
    taken: &HashMap<PathBuf, Taken>,
    approved_targets: &HashMap<PathBuf, (u32, u32, u32)>,
    recovery_dir: Option<&Path>,
    warnings: Option<&WarningLog>,
    renamed: &mut u64,
) -> Result<Vec<PathBuf>> {
    let mut placed = Vec::new();
    for (src, is_dir) in children(from)? {
        let dst = to.join(src.file_name().unwrap_or_default());
        let answer = taken.get(&dst);
        let at = if answer == Some(&Taken::Skip) {
            let _ = fs::remove_file(&src);
            continue;
        } else if answer == Some(&Taken::Replace) {
            let Some(&approved_id) = approved_targets.get(&dst) else {
                anyhow::bail!(
                    "Cannot replace '{}' without an approved target file identity",
                    dst.display()
                );
            };
            let staged_part = move_to_sibling_rfpart(&src, &dst)?;
            if let Err(e) = put_over_with_recovery(
                &staged_part,
                &dst,
                Some(approved_id),
                recovery_dir,
                warnings,
            ) {
                let _ = fs::remove_file(&staged_part);
                return Err(e);
            }
            dst
        } else if !is_dir {
            let dst = renamed_as(answer, dst);
            let at = rename_free(&src, &dst, true).with_context(|| {
                crate::tr::tr("Dosya oluşturulamadı: {path}")
                    .replace("{path}", &dst.display().to_string())
            })?;
            *renamed += u64::from(at != dst);
            at
        } else if fs::symlink_metadata(&dst)
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            move_into(
                &src,
                &dst,
                taken,
                approved_targets,
                recovery_dir,
                warnings,
                renamed,
            )?;
            let _ = fs::remove_dir(&src);
            dst
        } else {
            // (a file or a link holds the name: a free one)
            place_dir(&src, &dst, renamed)?
        };
        placed.push(at);
    }
    Ok(placed)
}

/// Puts the folder `from` at `to` or a free name after it; item by item when Windows refuses the rename (a file in it is open).
fn place_dir(from: &Path, to: &Path, renamed: &mut u64) -> Result<PathBuf> {
    if let Ok(at) = rename_free(from, to, false) {
        return Ok(at);
    }
    let at = unique_path(to, false);
    fs::create_dir(&at).with_context(|| {
        crate::tr::tr("Klasör oluşturulamadı: {path}").replace("{path}", &at.display().to_string())
    })?;
    let empty_ids = HashMap::new();
    move_into(from, &at, &HashMap::new(), &empty_ids, None, None, renamed)?;
    let _ = fs::remove_dir(from);
    Ok(at)
}

/// Renames `from` to `to`, or to the first free name after it (`a (2).txt`) when that is taken; never over anything.
pub(crate) fn rename_free(from: &Path, to: &Path, keep_ext: bool) -> io::Result<PathBuf> {
    let mut target = unique_path(to, keep_ext);
    loop {
        match rename_new(from, &target) {
            Ok(()) => return Ok(target),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // (taken since unique_path looked; the same name again would loop for ever)
                let next = unique_path(to, keep_ext);
                if next == target {
                    return Err(e);
                }
                target = next;
            }
            Err(e) => return Err(e),
        }
    }
}

/// `fs::rename`, failing with `AlreadyExists` where that would replace a file (on Windows it does).
#[cfg(windows)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::core::PCWSTR;
    // `\\?\` so a path past MAX_PATH works (Windows then takes the path as written: no `/`)
    let wide = |p: &Path| -> Vec<u16> {
        let s: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .map(|c| {
                if c == u16::from(b'/') {
                    u16::from(b'\\')
                } else {
                    c
                }
            })
            .collect();
        let (prefix, skip) = if !p.is_absolute() || s.starts_with(&[92, 92, 63, 92]) {
            ("", 0)
        } else if s.starts_with(&[92, 92]) {
            (r"\\?\UNC", 1)
        } else {
            (r"\\?\", 0)
        };
        prefix
            .encode_utf16()
            .chain(s[skip..].iter().copied())
            .chain([0])
            .collect()
    };
    let (a, b) = (wide(from), wide(to));
    let mut tries = 0;
    loop {
        // (no flags: never over an existing name, never a copy to another drive)
        match unsafe { MoveFileExW(PCWSTR(a.as_ptr()), PCWSTR(b.as_ptr()), MOVE_FILE_FLAGS(0)) } {
            Ok(()) => return Ok(()),
            // a file another program has open without letting it move (ERROR_SHARING_VIOLATION): again a moment later
            Err(e) if e.code().0 & 0xFFFF == 32 && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(io::Error::from_raw_os_error(e.code().0 & 0xFFFF)),
        }
    }
}

#[cfg(unix)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    posix_fs::rename_noreplace(from, to)
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}

fn extract_zip(
    archive: &Path,
    dest: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    // Our own decoder when it can do the whole archive: parallel, low priority.
    if let Some(a) = own_zip(archive, opts) {
        if a.needs_password() {
            a.verify_password().map_err(own::map_err)?;
        }
        return own::extract(a, dest, &Only::new(opts), progress, cancelled);
    }
    extract_zip_fallback(archive, dest, opts, progress, cancelled)
}

fn extract_zip_fallback(
    archive: &Path,
    dest: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    let mut za = zip::ZipArchive::new(BufReader::new(open_source(archive)?))
        .context(crate::tr::tr("Zip dosyası okunamadı"))?;
    // Validate every name first so a hostile archive writes nothing at all.
    let mut total = 0u64;
    let mut first_encrypted = None;
    for i in 0..za.len() {
        let f = za
            .by_index_raw(i)
            .context(crate::tr::tr("Zip girdisi okunamadı"))?;
        sanitize(&names::entry_name(
            f.name_raw(),
            f.name()
                .context(crate::tr::tr("Zip girdi adı çözülemedi"))?,
        ))?;
        if f.encrypted() && !f.is_dir() && first_encrypted.is_none() {
            first_encrypted = Some(i);
        }
        total = total.saturating_add(f.size());
    }
    let pw = opts.pw().map(|p| p.as_bytes());
    if let Some(i) = first_encrypted {
        // Up-front password probe: opening the entry verifies the password check value.
        let Some(pw) = pw else {
            return Err(PasswordError::Required.into());
        };
        zip_open(&mut za, i, Some(pw))?;
    }
    let mut ex = Extractor::new(dest, total, None, progress, cancelled).only(Only::new(opts));
    for i in 0..za.len() {
        let mut f = zip_open(&mut za, i, pw)?;
        let name = names::entry_name(
            f.name_raw(),
            f.name()
                .context(crate::tr::tr("Zip girdi adı çözülemedi"))?,
        )
        .into_owned();
        let Some(rel) = sanitize(&name)? else {
            continue;
        };
        let encrypted = f.encrypted();
        let is_unix_special = f.unix_mode().is_some_and(|m| {
            let ft = m & 0o170_000;
            ft != 0 && ft != 0o100_000 && ft != 0o040_000
        });
        let is_win_reparse = matches!(
            f.system(),
            zip::System::Dos | zip::System::WindowsNTFS | zip::System::VFAT
        ) && (f.external_attributes() & REPARSE_POINT) != 0;
        let r = if f.is_symlink() || is_unix_special || is_win_reparse {
            ex.stats.skipped += 1;
            Ok(())
        } else if f.is_dir() {
            ex.dir(&rel, &name)
        } else {
            let mt = zip_mtime(f.last_modified());
            ex.file(&rel, &name, &mut f, mt)
        };
        if let Err(e) = r {
            // ZipCrypto's check byte lets 1 in 256 wrong passwords through: the CRC then fails.
            return Err(if encrypted && ex.read_failed {
                PasswordError::Wrong.into()
            } else {
                e
            });
        }
    }
    ex.emit("", true);
    Ok(ex.stats)
}

/// The archive through our own decoder when it can do all of it; password problems come
/// back as [`PasswordError`] (archives with encrypted names need the password to open).
fn own_archive(path: &Path, opts: &Options) -> Result<Option<rarchive::Archive>> {
    ensure_regular_archive_source(path).with_context(|| {
        crate::tr::tr("Arşiv açılamadı: {path}").replace("{path}", &path.display().to_string())
    })?;
    match rarchive::Archive::open_with_password(path, opts.pw()) {
        Ok(a) if a.can_extract() => Ok(Some(a)),
        Err(e @ (rarchive::Error::NeedPassword | rarchive::Error::BadPassword)) => {
            Err(own::map_err(e))
        }
        _ => Ok(None),
    }
}

/// An archive's members as listed by our own reader.
fn own_entries(a: &rarchive::Archive) -> Vec<ArchiveEntry> {
    a.entries()
        .iter()
        .map(|e| ArchiveEntry {
            path: own::display_name(e),
            size: e.size,
            packed: e.packed_size,
            is_dir: e.is_dir,
            modified_ms: own::mtime(e).map_or(0, mtime_ms),
            encrypted: e.encrypted,
        })
        .collect()
}

/// The ZIP through our own decoder, when it can do all of it (split and spanned sets
/// included; unsupported methods / encryption go through the zip crate).
fn own_zip(path: &Path, opts: &Options) -> Option<rarchive::Archive> {
    ensure_regular_archive_source(path).ok()?;
    rarchive::Archive::open_with_password(path, opts.pw())
        .ok()
        .filter(|a| a.can_extract())
}

/// Opens one zip entry, decrypting when needed; password problems become [`PasswordError`].
fn zip_open<'a, R: Read + Seek>(
    za: &'a mut zip::ZipArchive<R>,
    i: usize,
    pw: Option<&[u8]>,
) -> Result<zip::read::ZipFile<'a, R>> {
    let res = match pw {
        Some(p) => za.by_index_decrypt(i, p),
        None => za.by_index(i),
    };
    res.map_err(|e| match e {
        zip::result::ZipError::InvalidPassword => PasswordError::Wrong.into(),
        zip::result::ZipError::UnsupportedArchive(m)
            if m == zip::result::ZipError::PASSWORD_REQUIRED =>
        {
            PasswordError::Required.into()
        }
        e => anyhow::Error::new(e).context(crate::tr::tr("Zip girdisi okunamadı")),
    })
}

fn extract_7z(
    archive: &Path,
    dest: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    if let Some(a) = own_archive(archive, opts)? {
        if a.needs_password() {
            a.verify_password().map_err(own::map_err)?;
        }
        return own::extract(a, dest, &Only::new(opts), progress, cancelled);
    }
    let ar = open_7z_archive(archive, opts)?;
    let encrypted = sz_is_encrypted(&ar);
    if encrypted && opts.pw().is_none() {
        return Err(PasswordError::Required.into());
    }
    let mut reader =
        sevenz_rust2::ArchiveReader::from_archive(ar, open_source(archive)?, sz_password(opts));
    let mut total = 0u64;
    for e in &reader.archive().files {
        sanitize(&e.name)?;
        if !e.is_directory {
            total = total.saturating_add(e.size);
        }
    }
    let mut ex = Extractor::new(dest, total, None, progress, cancelled).only(Only::new(opts));
    let mut failure: Option<anyhow::Error> = None;
    let res = reader.for_each_entries(|e, r| {
        let mut step = || -> Result<()> {
            if e.is_anti_item {
                return Ok(());
            }
            let Some(rel) = sanitize(&e.name)? else {
                return Ok(());
            };
            let unix_file_type = (e.windows_attributes >> 16) & 0o170_000;
            let is_unix_special = e.has_windows_attributes
                && unix_file_type != 0
                && unix_file_type != 0o100_000
                && unix_file_type != 0o040_000;
            if (e.has_windows_attributes && e.windows_attributes & REPARSE_POINT != 0)
                || is_unix_special
            {
                ex.stats.skipped += 1;
            } else if e.is_directory {
                ex.dir(&rel, &e.name)?;
            } else {
                ex.file(&rel, &e.name, r, nt_mtime(e))?;
            }
            Ok(())
        };
        match step() {
            Ok(()) => Ok(true),
            Err(err) => {
                failure = Some(err);
                Ok(false)
            }
        }
    });
    if let Some(e) = failure {
        return Err(if encrypted && ex.read_failed {
            PasswordError::Wrong.into()
        } else {
            e
        });
    }
    res.map_err(|e| map_7z_pw(e, opts))?;
    ex.emit("", true);
    Ok(ex.stats)
}

fn extract_tar(
    kind: Kind,
    archive: &Path,
    dest: &Path,
    opts: &Options,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    let total = source_len(archive)?;
    let counter = Rc::new(Cell::new(0u64));
    let mut ex = Extractor::new(dest, total, Some(counter.clone()), progress, cancelled)
        .only(Only::new(opts));
    let mut ar = tar::Archive::new(open_stream(kind, archive, counter)?);
    // small files are written by a pool while the stream keeps decoding (see parwrite)
    let pw = parwrite::ParWriter::new_with_warnings(
        dest.to_path_buf(),
        parwrite::threads(),
        current_zone_id(),
        current_job_warnings(),
    );
    let packed_len = ARCHIVE_PACKED_LEN.with(|c| c.get());
    let explicit_max = EXPLICIT_MAX.with(|c| c.get());
    // bytes of the small members already handed to the pool (those writers never see `Options`)
    let mut pooled = 0u64;
    let res = (|| -> Result<()> {
        for e in ar.entries().context(crate::tr::tr("Tar okunamadı"))? {
            let mut e = e.context(crate::tr::tr("Tar girdisi okunamadı"))?;
            pw.check()?;
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let t = e.header().entry_type();
            let mt = e.header().mtime().ok().and_then(tar_mtime);
            if t.is_dir() {
                if let Some(rel) = sanitize(&name)? {
                    ex.dir(&rel, &name)?;
                }
            } else if t.is_file() || t.is_contiguous() {
                let Some(rel) = sanitize(&name)? else {
                    continue;
                };
                let size = e.header().size().unwrap_or(u64::MAX);
                if !ex.only.wants(&rel) {
                    // not selected: the tar reader skips its data
                    continue;
                }
                // (one that replaces a file is written below: the pool only writes new ones)
                if size <= parwrite::SMALL && !ex.only.settle(&rel, PathBuf::new()).1 {
                    ex.check_cancel()?;
                    if exceeds_stream_caps(
                        ex.written_all.saturating_add(pooled).saturating_add(size),
                        ex.max,
                        packed_len,
                        explicit_max,
                    ) {
                        return Err(too_big());
                    }
                    let mut data = Vec::with_capacity(size as usize);
                    if let Err(err) = e.read_to_end(&mut data) {
                        ex.read_failed = true;
                        return Err(anyhow::Error::new(err).context(
                            crate::tr::tr("Arşiv girdisi okunamadı: {name}")
                                .replace("{name}", &name.to_string()),
                        ));
                    }
                    // the pool writes on other threads, so `max_bytes` (what keeps a crafted archive from filling TEMP for
                    // the preview) has to count these bytes here, together with the big members `Extractor` wrote itself
                    if exceeds_stream_caps(
                        ex.written_all
                            .saturating_add(pooled)
                            .saturating_add(data.len() as u64),
                        ex.max,
                        packed_len,
                        explicit_max,
                    ) {
                        return Err(too_big());
                    }
                    pooled += data.len() as u64;
                    ex.emit(&name, false);
                    let at = dest.join(ex.unlinked(&rel, false)?);
                    let (wanted, _) = ex.only.settle(&rel, at);
                    pw.submit(wanted, data, mt)?;
                } else {
                    ex.file(&rel, &name, &mut e, mt)?;
                }
            } else if t.is_symlink()
                || t.is_hard_link()
                || t.is_fifo()
                || t.is_character_special()
                || t.is_block_special()
            {
                sanitize(&name)?;
                ex.stats.skipped += 1;
            }
            // pax / GNU metadata entries are consumed by the tar crate itself.
        }
        Ok(())
    })();
    if res.is_err() {
        pw.abandon();
        drop(pw);
        return res.map(|_| ex.stats);
    }
    let (files, bytes, renamed) = pw.finish()?;
    ex.stats.files += files;
    ex.stats.bytes += bytes;
    ex.stats.renamed += renamed;
    ex.emit("", true);
    Ok(ex.stats)
}

fn extract_single(
    kind: Kind,
    archive: &Path,
    dest: &Path,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ExtractStats> {
    let meta = fs::metadata(archive)?;
    let counter = Rc::new(Cell::new(0u64));
    let mut ex = Extractor::new(
        dest,
        source_len(archive)?,
        Some(counter.clone()),
        progress,
        cancelled,
    );
    let mut s = open_stream(kind, archive, counter)?;
    let name = single_name(archive);
    let rel = sanitize(&name)?.context(crate::tr::tr("Geçersiz dosya adı"))?;
    ex.file(&rel, &name, &mut s, meta.modified().ok())?;
    ex.emit("", true);
    Ok(ex.stats)
}

// ---------------------------------------------------------------- compress

struct Item {
    path: PathBuf,
    name: String,
    is_dir: bool,
    size: u64,
    mtime: Option<SystemTime>,
}

#[cfg(windows)]
fn is_reparse(m: &fs::Metadata) -> bool {
    m.file_attributes() & REPARSE_POINT != 0
}

/// Off Windows the reparse-point counterpart is a symbolic link (callers pass `symlink_metadata`).
#[cfg(not(windows))]
fn is_reparse(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

fn collect(sources: &[PathBuf], skip: &[PathBuf]) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut used: HashSet<String> = HashSet::new();
    let skip_names: Vec<_> = skip
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_os_string()))
        .collect();
    let skip_canon: Vec<PathBuf> = skip
        .iter()
        .filter_map(|p| Some(fs::canonicalize(p.parent()?).ok()?.join(p.file_name()?)))
        .collect();
    let is_skipped = |p: &Path| -> bool {
        let Some(n) = p.file_name() else { return false };
        if !skip_names.iter().any(|s| s.eq_ignore_ascii_case(n)) {
            return false;
        }
        fs::canonicalize(p)
            .map(|c| {
                skip_canon
                    .iter()
                    .any(|s| s.as_os_str().eq_ignore_ascii_case(c.as_os_str()))
            })
            .unwrap_or(false)
    };

    fn walk(
        dir: &Path,
        prefix: &str,
        items: &mut Vec<Item>,
        is_skipped: &dyn Fn(&Path) -> bool,
    ) -> Result<()> {
        let mut children: Vec<_> = fs::read_dir(dir)
            .with_context(|| {
                crate::tr::tr("Klasör okunamadı: {path}")
                    .replace("{path}", &dir.display().to_string())
            })?
            .filter_map(|e| e.ok())
            .collect();
        children.sort_by_key(|e| e.file_name());
        for c in children {
            let p = c.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse(&m) || is_skipped(&p) {
                continue;
            }
            let name = format!("{prefix}/{}", c.file_name().to_string_lossy());
            if m.is_dir() {
                items.push(Item {
                    path: p.clone(),
                    name: name.clone(),
                    is_dir: true,
                    size: 0,
                    mtime: m.modified().ok(),
                });
                walk(&p, &name, items, is_skipped)?;
            } else if m.is_file() {
                items.push(Item {
                    path: p,
                    name,
                    is_dir: false,
                    size: m.len(),
                    mtime: m.modified().ok(),
                });
            }
        }
        Ok(())
    }

    for src in sources {
        let m = fs::symlink_metadata(src).with_context(|| {
            crate::tr::tr("Kaynak bulunamadı: {path}").replace("{path}", &src.display().to_string())
        })?;
        if is_reparse(&m) || is_skipped(src) {
            continue;
        }
        let base = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .context(crate::tr::tr("Geçersiz kaynak yolu"))?;
        // Unique top-level names so two sources called "a" do not collide inside the archive.
        let mut name = base.clone();
        let mut n = 2;
        while !used.insert(name.to_lowercase()) {
            let (stem, ext) = split_name(&base);
            name = format!("{stem} ({n}){ext}");
            n += 1;
        }
        if m.is_dir() {
            items.push(Item {
                path: src.clone(),
                name: name.clone(),
                is_dir: true,
                size: 0,
                mtime: m.modified().ok(),
            });
            walk(src, &name, &mut items, &is_skipped)?;
        } else if m.is_file() {
            items.push(Item {
                path: src.clone(),
                name,
                is_dir: false,
                size: m.len(),
                mtime: m.modified().ok(),
            });
        }
    }
    Ok(items)
}

struct CompressCtx<'a> {
    progress: &'a mut dyn FnMut(Progress),
    cancelled: &'a dyn Fn() -> bool,
    done: u64,
    total: u64,
    last_emit: u64,
    was_cancelled: bool,
    current: String,
}

impl CompressCtx<'_> {
    fn emit(&mut self, force: bool) {
        if force
            || self.done.saturating_sub(self.last_emit) >= 128 * 1024
            || self.done >= self.total
        {
            self.last_emit = self.done;
            (self.progress)(Progress {
                done_bytes: self.done,
                total_bytes: self.total,
                current: self.current.clone(),
            });
        }
    }
}

/// File reader that reports progress and honours cancellation.
struct Feed<'a, 'b> {
    file: File,
    ctx: &'a mut CompressCtx<'b>,
}

impl Read for Feed<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.ctx.cancelled)() {
            self.ctx.was_cancelled = true;
            return Err(io::Error::other("iptal"));
        }
        let n = self.file.read(buf)?;
        self.ctx.done += n as u64;
        self.ctx.emit(false);
        Ok(n)
    }
}

fn zstd_level(level: u32) -> i32 {
    [1, 3, 5, 7, 9, 11, 13, 15, 17, 19][level.min(9) as usize]
}

/// The zstd encoder a tar.zst is written through, for `level` 0 to 9.
fn zstd_encoder<W: Write>(out: W, level: u32) -> io::Result<zstd::Encoder<'static, W>> {
    let mut enc = zstd::Encoder::new(out, zstd_level(level))?;
    let _ = enc.long_distance_matching(level >= 7);
    // zstd's own worker threads (it compresses jobs of ~a few MB in parallel)
    let _ = enc.multithread(
        std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(1, 16) as u32,
    );
    Ok(enc)
}

/// Creates `dest_archive` from files / folders. `level` is 0 (store / fastest) to 9 (smallest);
/// 5 is a good default. Folders are added recursively under their own name; symlinks and
/// junctions are skipped. If `dest_archive` already exists a free name (`x (2).zip`) is used —
/// see [`CompressStats::path`]. The archive is written to `<name>.part` and renamed on success,
/// so cancellation or failure never leaves a truncated archive behind.
pub fn compress(
    sources: &[PathBuf],
    dest_archive: &Path,
    format: Format,
    level: u32,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<CompressStats> {
    compress_with(
        sources,
        dest_archive,
        format,
        level,
        &CompressOptions::default(),
        progress,
        cancelled,
    )
}

/// Turns `archive` into a new archive of `format` beside it (the converter's step 1e: zip, 7z, tar.zst into one another), named after
/// it (`photos.zip` -> `photos.7z`, `photos (2).7z` when that is taken: no file is ever replaced). Written to `<name>.part`, renamed
/// at the end. An archive with a password fails as its extraction does ([`PasswordError`]): it is not converted.
pub fn convert(
    archive: &Path,
    format: Format,
    level: u32,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<PathBuf> {
    convert::convert(archive, format, level, progress, cancelled)
}

/// [`compress`] with options. With a password zip uses AES-256 and 7z uses AES-256 plus
/// header encryption (file names hidden); tar.zst cannot be encrypted and fails with
/// "Bu biçim parolayı desteklemiyor".
pub fn compress_with(
    sources: &[PathBuf],
    dest_archive: &Path,
    format: Format,
    level: u32,
    opts: &CompressOptions,
    progress: &mut dyn FnMut(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<CompressStats> {
    if sources.is_empty() {
        bail!(crate::tr::tr("Sıkıştırılacak öğe yok"));
    }
    let password = opts.password.as_deref().filter(|p| !p.is_empty());
    if password.is_some() && !format.encrypts() {
        bail!(crate::tr::tr("Bu biçim parolayı desteklemiyor"));
    }
    let level = level.min(9);
    let volume = opts.volume_size.filter(|v| *v > 0);
    let final_path = match volume {
        Some(_) => unique_split_path(dest_archive),
        None => unique_path(dest_archive, true),
    };
    let part_path = {
        let mut s = final_path.clone().into_os_string();
        s.push(".part");
        PathBuf::from(s)
    };
    if let Some(parent) = final_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if volume.is_some() {
        volume::remove_leftover_parts(&final_path);
    }
    let items = collect(sources, &[final_path.clone(), part_path.clone()])?;
    let total: u64 = items.iter().map(|i| i.size).sum();
    let mut ctx = CompressCtx {
        progress,
        cancelled,
        done: 0,
        total,
        last_emit: 0,
        was_cancelled: false,
        current: String::new(),
    };

    let mut part = match volume {
        Some(v) => Part::Split(volume::VolumeWriter::new(&final_path, v)?),
        None => Part::One(
            create_part(&part_path).with_context(|| {
                crate::tr::tr("Oluşturulamadı: {path}")
                    .replace("{path}", &part_path.display().to_string())
            })?,
            part_path.clone(),
        ),
    };
    let res = match format {
        Format::Zip => write_zip(&items, &mut part, level, password, &mut ctx),
        Format::SevenZ => write_7z(&items, &mut part, level, password, opts.dict_size, &mut ctx),
        Format::TarZst => write_tar_zst(&items, &mut part, level, &mut ctx),
        Format::Tar => write_tar(&items, &mut part, &mut ctx),
        Format::TarGz => write_tar_gz(&items, &mut part, level, &mut ctx),
    };
    match res {
        Ok(()) => {
            let (path, archive_bytes) = match part {
                Part::One(file, _) => {
                    let sync_res = file.sync_all();
                    drop(file);
                    if let Err(e) = sync_res {
                        let _ = fs::remove_file(&part_path);
                        return Err(anyhow::Error::new(e).context(
                            crate::tr::tr("Arşiv kaydedilemedi: {path}")
                                .replace("{path}", &final_path.display().to_string()),
                        ));
                    }
                    let archive_bytes = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                    let placed = match rename_free(&part_path, &final_path, true) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = fs::remove_file(&part_path);
                            return Err(anyhow::Error::new(e).context(
                                crate::tr::tr("Arşiv kaydedilemedi: {path}")
                                    .replace("{path}", &final_path.display().to_string()),
                            ));
                        }
                    };
                    #[cfg(unix)]
                    posix_fs::fsync_parent_dir(&placed);
                    (placed, archive_bytes)
                }
                Part::Split(parts) => {
                    let archive_bytes = parts.len();
                    (parts.finish()?, archive_bytes)
                }
            };
            ctx.emit(true);
            Ok(CompressStats {
                path,
                files: items.iter().filter(|i| !i.is_dir).count() as u64,
                dirs: items.iter().filter(|i| i.is_dir).count() as u64,
                bytes: total,
                archive_bytes,
            })
        }
        Err(e) => {
            match part {
                Part::One(file, _) => {
                    drop(file);
                    let _ = fs::remove_file(&part_path);
                }
                Part::Split(parts) => parts.discard(),
            }
            if ctx.was_cancelled || (ctx.cancelled)() {
                Err(Cancelled.into())
            } else {
                Err(e)
            }
        }
    }
}

/// A free name for an archive that may be split: neither `x.zip` nor `x.zip.001` exists
/// (`x (2).zip` and so on otherwise).
fn unique_split_path(p: &Path) -> PathBuf {
    let first = |p: &Path| {
        let mut s = p.as_os_str().to_os_string();
        s.push(".001");
        PathBuf::from(s)
    };
    let free =
        |p: &Path| fs::symlink_metadata(p).is_err() && fs::symlink_metadata(first(p)).is_err();
    if free(p) {
        return p.to_path_buf();
    }
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = split_name(&name);
    let dir = p.parent().unwrap_or(Path::new(""));
    (2..100_000u32)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|c| free(c))
        .unwrap_or_else(|| p.to_path_buf())
}

fn feed<'a, 'b>(item: &Item, ctx: &'a mut CompressCtx<'b>) -> Result<Feed<'a, 'b>> {
    ctx.current = item.name.clone();
    ctx.emit(true);
    #[cfg(unix)]
    let open_res = posix_fs::open_regular_nofollow_read(&item.path);
    #[cfg(not(unix))]
    let open_res = File::open(&item.path);
    let file = open_res.with_context(|| {
        crate::tr::tr("Dosya açılamadı: {path}").replace("{path}", &item.path.display().to_string())
    })?;
    Ok(Feed { file, ctx })
}

/// The options the `zip` crate writes `item` with, before any encryption.
fn zip_options(item: &Item, level: u32) -> zip::write::SimpleFileOptions {
    use zip::write::SimpleFileOptions;
    let method = if level == 0 {
        zip::CompressionMethod::Stored
    } else {
        zip::CompressionMethod::Deflated
    };
    let mut opts = SimpleFileOptions::default().compression_method(method);
    if level > 0 {
        opts = opts.compression_level(Some(level as i64));
    }
    if let Some(dt) = item
        .mtime
        .and_then(timeconv::systemtime_to_local_fields)
        .and_then(|(y, mo, d, h, mi, s)| zip::DateTime::from_date_and_time(y, mo, d, h, mi, s).ok())
    {
        opts = opts.last_modified_time(dt);
    }
    if !item.is_dir {
        opts = opts.large_file(item.size >= 0xFFFF_0000);
    }
    opts
}

fn zip_put<W: Write + Seek>(
    zw: &mut zip::ZipWriter<W>,
    item: &Item,
    level: u32,
    password: Option<&str>,
    ctx: &mut CompressCtx,
) -> Result<()> {
    if (ctx.cancelled)() {
        ctx.was_cancelled = true;
        bail!("iptal");
    }
    let opts = zip_options(item, level);
    if item.is_dir {
        zw.add_directory(item.name.clone(), opts)?;
    } else {
        if let Some(pw) = password {
            let opts = opts.with_aes_encryption(zip::AesMode::Aes256, pw);
            zw.start_file(item.name.clone(), opts)?;
        } else {
            zw.start_file(item.name.clone(), opts)?;
        }
        let src = feed(item, ctx)?;
        io::copy(&mut BufReader::with_capacity(CHUNK, src), zw)
            .with_context(|| format!("Eklenemedi: {}", item.path.display()))?;
    }
    Ok(())
}

fn write_zip(
    items: &[Item],
    part: &mut Part,
    level: u32,
    password: Option<&str>,
    ctx: &mut CompressCtx,
) -> Result<()> {
    // our parallel writer; a password needs WinZip AES from the zip crate
    match password {
        None => zipwrite::write(items, part, level, ctx, false),
        Some(pw) => zipwrite::write_aes(items, part, level, pw, ctx),
    }
}

fn sz_content_methods(
    level: u32,
    password: Option<&str>,
) -> Vec<sevenz_rust2::EncoderConfiguration> {
    sz_content_methods_mt(level, password, false, None)
}

/// `mt`: LZMA2 in independent chunks on several threads (for big solid blocks).
fn sz_content_methods_mt(
    level: u32,
    password: Option<&str>,
    mt: bool,
    dict: Option<u64>,
) -> Vec<sevenz_rust2::EncoderConfiguration> {
    use sevenz_rust2::{EncoderConfiguration, EncoderMethod, encoder_options::*};
    let cfg = if level == 0 {
        EncoderConfiguration::new(EncoderMethod::COPY)
    } else {
        let dict = dict.map(|d| d.clamp(DICT_MIN, DICT_MAX));
        let mut opts = match sz_threads(level, dict) {
            (t, chunk) if mt && t > 1 => Lzma2Options::from_level_mt(level, t, chunk),
            _ => Lzma2Options::from_level(level),
        };
        if let Some(d) = dict {
            opts.set_dictionary_size(d as u32);
        }
        EncoderConfiguration::new(EncoderMethod::LZMA2).with_options(EncoderOptions::Lzma2(opts))
    };
    match password {
        // AES first, then the compressor (the order the sevenz-rust2 docs use); the header is
        // encrypted too (default), so names are hidden.
        Some(pw) => vec![AesEncoderOptions::new(pw.into()).into(), cfg],
        None => vec![cfg],
    }
}

fn sz_put<W: Write + Seek>(
    sw: &mut sevenz_rust2::ArchiveWriter<W>,
    item: &Item,
    ctx: &mut CompressCtx,
) -> Result<()> {
    use sevenz_rust2::ArchiveEntry;
    if (ctx.cancelled)() {
        ctx.was_cancelled = true;
        bail!("iptal");
    }
    let entry = ArchiveEntry::from_path(&item.path, item.name.clone());
    if item.is_dir {
        sw.push_archive_entry::<&[u8]>(entry, None)
            .map_err(|e| anyhow::Error::new(e).context("7z'ye eklenemedi"))?;
    } else {
        let src = feed(item, ctx)?;
        sw.push_archive_entry(entry, Some(src)).map_err(|e| {
            anyhow::Error::new(e).context(format!("7z'ye eklenemedi: {}", item.path.display()))
        })?;
    }
    Ok(())
}

/// A source file opened on its first read and closed at its end (a solid block takes the
/// readers of all its files up front: thousands of open handles otherwise). Reports
/// progress and honours cancellation from the calling thread.
struct LazySource<'a, 'b> {
    path: PathBuf,
    file: Option<File>,
    finished: bool,
    ctx: &'a std::cell::RefCell<&'a mut CompressCtx<'b>>,
}

impl Read for LazySource<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished {
            return Ok(0);
        }
        {
            let mut c = self.ctx.borrow_mut();
            if (c.cancelled)() {
                c.was_cancelled = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "iptal"));
            }
        }
        if self.file.is_none() {
            #[cfg(unix)]
            let open_res = posix_fs::open_regular_nofollow_read(&self.path);
            #[cfg(not(unix))]
            let open_res = File::open(&self.path);
            let f = open_res.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    crate::tr::tr("Dosya açılamadı: {path}: {error}")
                        .replace("{path}", &self.path.display().to_string())
                        .replace("{error}", &e.to_string()),
                )
            })?;
            self.file = Some(f);
            self.ctx.borrow_mut().current = self
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
        }
        let n = self.file.as_mut().unwrap().read(buf)?;
        if n == 0 {
            self.file = None;
            self.finished = true;
        }
        let mut c = self.ctx.borrow_mut();
        c.done += n as u64;
        c.emit(false);
        Ok(n)
    }
}

/// LZMA2 threads and chunk size: 7-Zip-style, each chunk (4 × the dictionary, 32 MB at
/// least) is compressed on its own thread. The encoder needs ~11 × the dictionary per thread,
/// so the thread count keeps that near 1 GB.
fn sz_threads(level: u32, dict: Option<u64>) -> (u32, u64) {
    let dict: u64 = dict.unwrap_or(
        [
            1 << 18,
            1 << 20,
            1 << 21,
            1 << 22,
            1 << 22,
            1 << 23,
            1 << 23,
            1 << 24,
            1 << 25,
            1 << 26,
        ][level.min(9) as usize],
    );
    let chunk = (dict * 4).max(32 << 20);
    let per_thread = dict * 11 + chunk;
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get()) as u64;
    let threads = cores.min((1u64 << 30) / per_thread).clamp(1, 32);
    (threads as u32, chunk)
}

/// The 7z dictionary sizes a caller may ask for ([`CompressOptions::dict_size`]).
pub const DICT_MIN: u64 = 64 << 10;
pub const DICT_MAX: u64 = 1 << 30;

/// Files per solid block at most (bytes): one damaged block or one file to extract never
/// means decoding everything.
const SOLID_BLOCK: u64 = 1 << 30;

/// Opens the file an archive is written into before it is renamed into place (`<archive>.part`). Its name can be known in advance, so
/// whoever can write to the folder could put a link there between our removal of a leftover and the open, and a plain create would
/// follow it and write over the file it points to (a private security report: a folder shared with others). A leftover (a crashed run's, or
/// such a link: removing a link removes the link, not what it points to) is removed, then the file is made new: an open that finds
/// anything at the name fails instead of following it.
pub(crate) fn create_part(part: &Path) -> std::io::Result<File> {
    let _ = fs::remove_file(part);
    #[cfg(unix)]
    {
        posix_fs::create_new_nofollow(part, None)
    }
    #[cfg(not(unix))]
    {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(part)
    }
}

/// What [`compress_with`] writes an archive into before it gets its name: its `.part` file, or the parts it is split into.
pub(crate) enum Part {
    One(File, PathBuf),
    Split(volume::VolumeWriter),
}

impl Part {
    /// The file's name for messages: the `.part` file's, or the archive's for its parts.
    pub(crate) fn path(&self) -> &Path {
        match self {
            Part::One(_, path) => path,
            Part::Split(v) => v.path(),
        }
    }
}

impl Write for Part {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Part::One(f, _) => f.write(buf),
            Part::Split(v) => v.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Part::One(f, _) => f.flush(),
            Part::Split(v) => v.flush(),
        }
    }
}

impl Seek for Part {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        match self {
            Part::One(f, _) => f.seek(from),
            Part::Split(v) => v.seek(from),
        }
    }
}

/// The archive file under a 7z writer, refusing to be written to once Cancel was pressed. The LZMA2 encoder keeps several
/// chunks of 32 MB and more in flight on its threads, so all the sources can be read (the card at 100 %) while the last chunks
/// are still compressed inside `finish`; the readers' cancel check is never reached again then, and Cancel did nothing until
/// the end (issue 4195). A refused write ends the encoder at its next finished chunk.
struct CancelOnWrite<'a> {
    inner: &'a mut Part,
    cancelled: &'a dyn Fn() -> bool,
}

impl Write for CancelOnWrite<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(io::Error::other("iptal"));
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for CancelOnWrite<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn write_7z(
    items: &[Item],
    part: &mut Part,
    level: u32,
    password: Option<&str>,
    dict: Option<u64>,
    ctx: &mut CompressCtx,
) -> Result<()> {
    use sevenz_rust2::{ArchiveEntry, SourceReader};
    let cancelled = ctx.cancelled;
    let out = CancelOnWrite {
        inner: part,
        cancelled,
    };
    let mut sw = sevenz_rust2::ArchiveWriter::new(out)
        .map_err(|e| anyhow::Error::new(e).context(crate::tr::tr("7z oluşturulamadı")))?;
    sw.set_content_methods(sz_content_methods_mt(level, password, true, dict));
    // folders and empty files carry no data
    for item in items.iter().filter(|i| i.is_dir || i.size == 0) {
        if (ctx.cancelled)() {
            ctx.was_cancelled = true;
            bail!("iptal");
        }
        let entry = ArchiveEntry::from_path(&item.path, item.name.clone());
        sw.push_archive_entry::<&[u8]>(entry, None)
            .map_err(|e| anyhow::Error::new(e).context("7z'ye eklenemedi"))?;
    }
    // the rest solid (like 7-Zip), in blocks; LZMA2 compresses each block on several threads
    let files: Vec<&Item> = items.iter().filter(|i| !i.is_dir && i.size > 0).collect();
    let cell = std::cell::RefCell::new(ctx);
    let mut start = 0;
    while start < files.len() {
        let mut end = start;
        let mut bytes = 0u64;
        while end < files.len() && (end == start || bytes + files[end].size <= SOLID_BLOCK) {
            bytes += files[end].size;
            end += 1;
        }
        let block = &files[start..end];
        let entries: Vec<ArchiveEntry> = block
            .iter()
            .map(|i| ArchiveEntry::from_path(&i.path, i.name.clone()))
            .collect();
        let readers: Vec<SourceReader<LazySource>> = block
            .iter()
            .map(|i| {
                SourceReader::new(LazySource {
                    path: i.path.clone(),
                    file: None,
                    finished: false,
                    ctx: &cell,
                })
            })
            .collect();
        let r = sw.push_archive_entries(entries, readers);
        if cell.borrow().was_cancelled {
            bail!("iptal");
        }
        r.map_err(|e| anyhow::Error::new(e).context("7z'ye eklenemedi"))?;
        start = end;
    }
    let finished = sw.finish();
    if cancelled() {
        cell.borrow_mut().was_cancelled = true;
        bail!("iptal");
    }
    finished?.flush()?;
    Ok(())
}

fn tar_put<W: Write>(tb: &mut tar::Builder<W>, item: &Item, ctx: &mut CompressCtx) -> Result<()> {
    if (ctx.cancelled)() {
        ctx.was_cancelled = true;
        bail!("iptal");
    }
    let mut h = tar::Header::new_gnu();
    if item.is_dir {
        let meta = fs::symlink_metadata(&item.path).with_context(|| {
            crate::tr::tr("Okunamadı: {path}").replace("{path}", &item.path.display().to_string())
        })?;
        if is_reparse(&meta) || !meta.is_dir() {
            bail!(
                "{}",
                crate::tr::tr("Okunamadı: {path}")
                    .replace("{path}", &item.path.display().to_string())
            );
        }
        h.set_metadata(&meta);
        h.set_entry_type(tar::EntryType::Directory);
        h.set_size(0);
        tb.append_data(&mut h, format!("{}/", item.name), io::empty())?;
    } else {
        let src = feed(item, ctx)?;
        let meta = src.file.metadata().with_context(|| {
            crate::tr::tr("Okunamadı: {path}").replace("{path}", &item.path.display().to_string())
        })?;
        h.set_metadata(&meta);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(meta.len());
        tb.append_data(&mut h, &item.name, BufReader::with_capacity(CHUNK, src))
            .with_context(|| format!("Eklenemedi: {}", item.path.display()))?;
    }
    Ok(())
}

fn write_tar_zst(items: &[Item], part: &mut Part, level: u32, ctx: &mut CompressCtx) -> Result<()> {
    let mut tb = tar::Builder::new(zstd_encoder(BufWriter::with_capacity(CHUNK, part), level)?);
    for item in items {
        tar_put(&mut tb, item, ctx)?;
    }
    let enc = tb.into_inner()?;
    enc.finish()?.flush()?;
    Ok(())
}

fn write_tar(items: &[Item], part: &mut Part, ctx: &mut CompressCtx) -> Result<()> {
    let mut tb = tar::Builder::new(BufWriter::with_capacity(CHUNK, part));
    for item in items {
        tar_put(&mut tb, item, ctx)?;
    }
    tb.into_inner()?.flush()?;
    Ok(())
}

fn write_tar_gz(items: &[Item], part: &mut Part, level: u32, ctx: &mut CompressCtx) -> Result<()> {
    let enc = pardeflate::ParGz::new(BufWriter::with_capacity(CHUNK, part), level.min(9))?;
    let mut tb = tar::Builder::new(enc);
    for item in items {
        tar_put(&mut tb, item, ctx)?;
    }
    tb.into_inner()?.finish()?.flush()?;
    Ok(())
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    #[test]
    fn numbered_tar_downloads_keep_the_compressed_tar_format() {
        assert_eq!(kind_of_name("project.tar (1).gz"), Some(Kind::TarGz));
        assert_eq!(kind_of_name("project.tar (12).xz"), Some(Kind::TarXz));
        assert_eq!(kind_of_name("project.tar (2).zst"), Some(Kind::TarZst));
        assert_eq!(kind_of_name("project.tar (3).bz2"), Some(Kind::TarBz2));
        assert_eq!(kind_of_name("notes (1).gz"), Some(Kind::Gz));
        assert_eq!(kind_of_name("project.tar (draft).gz"), Some(Kind::Gz));
    }

    /// A private security report: a link someone put at the `.part` name is never written through, and a name that is taken when the file is
    /// made fails instead of being opened (what closes the window between the removal and the open).
    #[test]
    fn the_part_file_never_writes_through_a_link_put_at_its_name() {
        let dir = std::env::temp_dir().join(format!("rf-part-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep me").unwrap();
        let part = dir.join("a.zip.part");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&victim, &part).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&victim, &part).is_ok();
        // (making links needs Developer Mode on Windows: without it the first half has nothing to try)
        if linked {
            let mut f = create_part(&part).unwrap();
            std::io::Write::write_all(&mut f, b"archive").unwrap();
            drop(f);
            assert_eq!(
                fs::read(&victim).unwrap(),
                b"keep me",
                "the link's target is untouched"
            );
            assert!(
                !fs::symlink_metadata(&part)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the part file is a file of its own"
            );
        }
        // anything at the name when it is made: an error, never an open
        fs::write(dir.join("taken"), b"x").unwrap();
        assert!(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join("taken"))
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn ent(path: &str, is_dir: bool) -> ArchiveEntry {
        ArchiveEntry {
            path: path.into(),
            size: 1,
            packed: 0,
            is_dir,
            modified_ms: 0,
            encrypted: false,
        }
    }

    #[test]
    fn smart_extraction_wraps_only_loose_members() {
        // everything under one folder: no wrapper
        let one = [
            ent("photos/", true),
            ent("photos/a.jpg", false),
            ent("photos/sub/b.jpg", false),
        ];
        assert_eq!(single_root(&one).as_deref(), Some("photos"));
        // (no directory entry of its own, back slashes)
        assert_eq!(
            single_root(&[ent(r"Photos\a.jpg", false), ent(r"photos\b.jpg", false)]).as_deref(),
            Some("Photos")
        );
        // loose members, a single file, nothing
        assert_eq!(
            single_root(&[ent("a.txt", false), ent("b/c.txt", false)]),
            None
        );
        assert_eq!(single_root(&[ent("a.txt", false)]), None);
        assert_eq!(single_root(&[]), None);

        let dir = std::env::temp_dir().join(format!("rf-smart-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let arc = dir.join("stuff.tar.gz");
        assert_eq!(
            smart_dest(&arc, &dir, &one),
            (dir.clone(), dir.join("photos"))
        );
        assert_eq!(
            smart_dest(&arc, &dir, &[ent("a.txt", false)]),
            (dir.clone(), dir.clone())
        );
        let loose = [ent("a.txt", false), ent("b.txt", false)];
        assert_eq!(
            smart_dest(&arc, &dir, &loose),
            (dir.join("stuff"), dir.join("stuff"))
        );
        // the name is taken: a new one
        fs::create_dir_all(dir.join("stuff")).unwrap();
        assert_eq!(smart_dest(&arc, &dir, &loose).0, dir.join("stuff (2)"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A tar.gz of `members` with their names as written (set_path would drop a "./"); a name ending in `/` is a folder.
    fn tgz(path: &Path, members: &[&str]) {
        let mut tb = tar::Builder::new(flate2::write::GzEncoder::new(
            File::create(path).unwrap(),
            flate2::Compression::fast(),
        ));
        for m in members {
            let dir = m.ends_with('/');
            let data = if dir { &b""[..] } else { m.as_bytes() };
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..m.len()].copy_from_slice(m.as_bytes());
            h.set_entry_type(if dir {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tb.append(&h, data).unwrap();
        }
        tb.into_inner().unwrap().finish().unwrap();
    }

    /// Every item under `d` (relative, `/`-separated) with a file's bytes; a link is listed, not followed.
    fn tree(d: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        fn walk(root: &Path, d: &Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
            for e in fs::read_dir(d).unwrap().flatten() {
                let p = e.path();
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let m = fs::symlink_metadata(&p).unwrap();
                if m.file_type().is_symlink() {
                    out.push((rel + " (link)", None));
                } else if m.is_dir() {
                    out.push((rel.clone() + "/", None));
                    walk(root, &p, out);
                } else {
                    out.push((rel, Some(fs::read(&p).unwrap())));
                }
            }
        }
        let mut out = Vec::new();
        walk(d, d, &mut out);
        out.sort();
        out
    }

    fn junction(link: &Path, target: &Path) -> bool {
        #[cfg(windows)]
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(target, link).is_ok();
        made
    }

    /// Each layout ends where a listing's decision ([`smart_dest`]) puts it, also where a folder, a file or a link takes the name.
    #[test]
    fn a_smart_tar_extraction_ends_where_its_listing_put_it() {
        let layouts: [&[&str]; 7] = [
            &["proje/", "proje/a.txt", "proje/sub/b.txt"],
            &["proje/a.txt", "proje/sub/b.txt"],
            &["a.txt", "b/c.txt"],
            &["only.txt"],
            &["e/", "only.txt"],
            &[],
            &["./", "./a.txt", "./b.txt"],
        ];
        let base = tmp("smart-tar");
        for (i, members) in layouts.iter().enumerate() {
            let arch = base.join(format!("stuff{i}.tar.gz"));
            tgz(&arch, members);
            for pass in ["empty", "taken", "link"] {
                let (old, new, outside) = (
                    base.join(format!("{i}-{pass}-old")),
                    base.join(format!("{i}-{pass}-new")),
                    base.join(format!("{i}-{pass}-outside")),
                );
                fs::create_dir_all(&outside).unwrap();
                for d in [&old, &new] {
                    fs::create_dir_all(d).unwrap();
                    if pass == "taken" {
                        fs::create_dir_all(d.join("proje")).unwrap();
                        fs::write(d.join("proje/a.txt"), b"old").unwrap();
                        fs::create_dir_all(d.join(format!("stuff{i}"))).unwrap();
                        fs::write(d.join("only.txt"), b"old").unwrap();
                    } else if pass == "link" {
                        assert!(
                            junction(&d.join("proje"), &outside),
                            "the link could be made"
                        );
                    }
                }
                // the reference: the listing decides, then one extraction
                let (dest, was) = smart_dest(&arch, &old, &list(&arch).unwrap());
                extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
                let (_, is) =
                    extract_smart_with(&arch, &new, &Options::default(), &mut |_| {}, &|| false)
                        .unwrap();
                let what = format!("{members:?}, {pass}");
                assert_eq!(tree(&old), tree(&new), "{what}");
                assert_eq!(
                    fs::read_dir(&outside).unwrap().count(),
                    0,
                    "{what}: nothing went through the link"
                );
                let (was, is) = (
                    was.strip_prefix(&old).unwrap().to_path_buf(),
                    is.strip_prefix(&new).unwrap().to_path_buf(),
                );
                // (the listing's answer is the link itself, not the folder the members went to)
                if pass == "link" && was == Path::new("proje") {
                    assert_eq!(is, Path::new("proje (2)"), "{what}");
                } else {
                    assert_eq!(was, is, "{what}");
                }
            }
        }
        // one folder named in two spellings (NTFS does not tell them apart)
        if cfg!(windows) {
            let case = base.join("case.tar.gz");
            tgz(&case, &["Proje/a.txt", "proje/b.txt"]);
            let into = base.join("case");
            let (_, is) =
                extract_smart_with(&case, &into, &Options::default(), &mut |_| {}, &|| false)
                    .unwrap();
            assert_eq!(children(&into).unwrap().len(), 1);
            assert!(
                is.join("a.txt").is_file() && is.join("b.txt").is_file(),
                "{}",
                is.display()
            );
        }
        // a file holding the top folder's name: the folder takes a free one
        let into = base.join("file-in-the-way");
        fs::create_dir_all(&into).unwrap();
        fs::write(into.join("proje"), b"a file").unwrap();
        let (_, is) = extract_smart_with(
            &base.join("stuff0.tar.gz"),
            &into,
            &Options::default(),
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(is, into.join("proje (2)"));
        assert_eq!(
            fs::read(into.join("proje (2)/sub/b.txt")).unwrap(),
            b"proje/sub/b.txt"
        );
        // other formats: a zip with one folder (listed first), a single compressed file (not listed)
        let zip = base.join("z.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&zip).unwrap());
            zw.start_file("proje/a.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"z").unwrap();
            zw.finish().unwrap();
        }
        let gz = base.join("not.txt.gz");
        {
            let mut e = flate2::write::GzEncoder::new(
                File::create(&gz).unwrap(),
                flate2::Compression::default(),
            );
            e.write_all(b"gz").unwrap();
            e.finish().unwrap();
        }
        let into = base.join("others");
        assert_eq!(
            extract_smart_with(&zip, &into, &Options::default(), &mut |_| {}, &|| false)
                .unwrap()
                .1,
            into.join("proje")
        );
        assert_eq!(
            extract_smart_with(&gz, &into, &Options::default(), &mut |_| {}, &|| false)
                .unwrap()
                .1,
            into
        );
        assert_eq!(fs::read(into.join("not.txt")).unwrap(), b"gz");
        let _ = fs::remove_dir_all(&base);
    }

    /// Cancelled or failed, what was written stays in the folder named after the archive, and no work folder is left.
    #[test]
    fn a_stopped_smart_tar_extraction_keeps_what_it_wrote_and_no_work_folder() {
        let base = tmp("smart-tar-stop");
        let arch = base.join("big.tar.gz");
        // bigger than parwrite::SMALL, so each member is written in the order it is read
        let data = vec![7u8; parwrite::SMALL as usize + 1];
        {
            let mut tb = tar::Builder::new(flate2::write::GzEncoder::new(
                File::create(&arch).unwrap(),
                flate2::Compression::fast(),
            ));
            for name in ["proje/one.bin", "proje/two.bin", "proje/three.bin"] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                tb.append_data(&mut h, name, &data[..]).unwrap();
            }
            tb.into_inner().unwrap().finish().unwrap();
        }
        let work_left = |d: &Path| {
            fs::read_dir(d)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".rf-extract"))
        };
        // cancelled as the second member begins
        let into = base.join("cancel");
        let stop = Cell::new(false);
        let err = extract_smart_with(
            &arch,
            &into,
            &Options::default(),
            &mut |p| stop.set(stop.get() || p.current.ends_with("two.bin")),
            &|| stop.get(),
        )
        .unwrap_err();
        assert!(err.downcast_ref::<Cancelled>().is_some(), "{err:#}");
        assert!(!work_left(&into));
        assert_eq!(fs::read(into.join("big/proje/one.bin")).unwrap(), data);
        assert!(!into.join("big/proje/two.bin").exists());
        // cancelled before anything was written: nothing at all
        let into = base.join("at-once");
        assert!(
            extract_smart_with(&arch, &into, &Options::default(), &mut |_| {}, &|| true).is_err()
        );
        assert_eq!(fs::read_dir(&into).unwrap().count(), 0);
        // a damaged archive: its error, and no work folder either
        let bytes = fs::read(&arch).unwrap();
        let cut = base.join("cut.tar.gz");
        fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
        let into = base.join("cut");
        let err = extract_smart_with(&cut, &into, &Options::default(), &mut |_| {}, &|| false)
            .unwrap_err();
        assert!(err.downcast_ref::<Cancelled>().is_none(), "{err:#}");
        assert!(!work_left(&into));
        let _ = fs::remove_dir_all(&base);
    }

    /// Files whose names are taken are asked about once, all together, and each answer holds; in every kind of archive.
    #[test]
    fn taken_names_are_asked_about_and_the_answers_hold() {
        let base = tmp("asking");
        let src = base.join("proje");
        fs::create_dir_all(src.join("sub")).unwrap();
        for f in ["a.txt", "b.txt", "c.txt", "sub/d.txt"] {
            fs::write(src.join(f), format!("new {f}")).unwrap();
        }
        // three of the four are there
        let there = |d: &Path| {
            fs::create_dir_all(d.join("proje/sub")).unwrap();
            for f in ["a.txt", "b.txt", "sub/d.txt"] {
                fs::write(d.join("proje").join(f), "old").unwrap();
            }
        };
        let files = |d: &Path| -> Vec<String> {
            tree(d)
                .into_iter()
                .filter_map(|(p, data)| Some(format!("{p}={}", String::from_utf8(data?).unwrap())))
                .collect()
        };
        for (name, format) in [
            ("x.zip", Format::Zip),
            ("x.7z", Format::SevenZ),
            ("x.tar.zst", Format::TarZst),
        ] {
            let arch = base.join(name);
            compress(
                std::slice::from_ref(&src),
                &arch,
                format,
                1,
                &mut |_| {},
                &|| false,
            )
            .unwrap();
            let run = |into: &Path, place: Place, ask: Ask| {
                extract_asking(
                    &arch,
                    into,
                    place,
                    &Options::default(),
                    ask,
                    &mut |_| {},
                    &|| false,
                )
            };

            let into = base.join(format!("{name}-each"));
            there(&into);
            let mut asked = Vec::new();
            let mut each = |found: &[Clash]| {
                asked.extend(
                    found
                        .iter()
                        .map(|c| (c.name.clone(), c.size, c.there.clone())),
                );
                Some(
                    found
                        .iter()
                        .map(|c| match &*c.name {
                            "proje/a.txt" => Taken::Replace,
                            "proje/b.txt" => Taken::Skip,
                            _ => Taken::As("e.txt".into()),
                        })
                        .collect(),
                )
            };
            let (_, at) = run(&into, Place::Smart, &mut each).unwrap();
            asked.sort();
            let want = |f: &str, size| (format!("proje/{f}"), size, into.join("proje").join(f));
            assert_eq!(
                asked,
                [want("a.txt", 9), want("b.txt", 9), want("sub/d.txt", 13)],
                "{name}"
            );
            assert_eq!(at, into.join("proje"), "{name}");
            let mut is = files(&into);
            is.sort();
            assert_eq!(
                is,
                [
                    "proje/a.txt=new a.txt",
                    "proje/b.txt=old",
                    "proje/c.txt=new c.txt",
                    "proje/sub/d.txt=old",
                    "proje/sub/e.txt=new sub/d.txt"
                ],
                "{name}"
            );

            // stopped at the question: as it was
            let into = base.join(format!("{name}-stop"));
            there(&into);
            let before = tree(&into);
            let err = run(&into, Place::Folder, &mut |_| None).unwrap_err();
            assert!(err.downcast_ref::<Cancelled>().is_some(), "{name}: {err:#}");
            assert_eq!(tree(&into), before, "{name}");

            // both kept: the number the writers always gave
            run(&into, Place::Folder, &mut keep_both).unwrap();
            assert_eq!(
                fs::read(into.join("proje/a (2).txt")).unwrap(),
                b"new a.txt",
                "{name}"
            );
            assert_eq!(
                fs::read(into.join("proje/a.txt")).unwrap(),
                b"old",
                "{name}"
            );

            // a folder of its own: the one that is there is used only to replace or to leave out
            let into = base.join(format!("{name}-named"));
            there(&into.join("x"));
            let (_, at) = run(&into, Place::Named, &mut keep_both).unwrap();
            assert_eq!(at, into.join("x (2)"), "{name}");
            assert_eq!(
                fs::read(into.join("x/proje/a.txt")).unwrap(),
                b"old",
                "{name}"
            );
            let (_, at) = run(&into, Place::Named, &mut |found| {
                Some(vec![Taken::Replace; found.len()])
            })
            .unwrap();
            assert_eq!(at, into.join("x"), "{name}");
            assert_eq!(files(&into.join("x")), files(&into.join("x (2)")), "{name}");
            assert_eq!(
                fs::read_dir(&into).unwrap().count(),
                2,
                "{name}: no work folder is left"
            );

            // behind a link nothing is asked about and nothing is written
            let (into, outside) = (
                base.join(format!("{name}-link")),
                base.join(format!("{name}-outside")),
            );
            fs::create_dir_all(&into).unwrap();
            there(&outside);
            assert!(
                junction(&into.join("proje"), &outside.join("proje")),
                "the link could be made"
            );
            let before = tree(&outside);
            run(&into, Place::Folder, &mut |_| panic!("{name}: asked")).unwrap();
            assert_eq!(tree(&outside), before, "{name}");
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// A file that is to be replaced is there until the new one is whole: a damaged archive leaves it as it was.
    #[test]
    fn a_damaged_member_does_not_replace_the_file() {
        let base = tmp("asking-damaged");
        let file = base.join("a.txt");
        let data = vec![b'n'; 200_000];
        fs::write(&file, &data).unwrap();
        let zip = base.join("z.zip");
        compress(
            std::slice::from_ref(&file),
            &zip,
            Format::Zip,
            0,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        let mut replace = |found: &[Clash]| Some(vec![Taken::Replace; found.len()]);
        let into = base.join("into");
        fs::create_dir_all(&into).unwrap();
        fs::write(into.join("a.txt"), b"old").unwrap();
        let bytes = fs::read(&zip).unwrap();
        let mut bad = bytes.clone();
        bad[100_000] ^= 1;
        fs::write(&zip, &bad).unwrap();
        assert!(
            extract_asking(
                &zip,
                &into,
                Place::Folder,
                &Options::default(),
                &mut replace,
                &mut |_| {},
                &|| false
            )
            .is_err()
        );
        assert_eq!(fs::read(into.join("a.txt")).unwrap(), b"old");
        assert_eq!(
            fs::read_dir(&into).unwrap().count(),
            1,
            "no part of the new one stays"
        );
        // the good one does, a read-only file too
        fs::write(&zip, &bytes).unwrap();
        let mut ro = fs::metadata(into.join("a.txt")).unwrap().permissions();
        ro.set_readonly(true);
        fs::set_permissions(into.join("a.txt"), ro).unwrap();
        extract_asking(
            &zip,
            &into,
            Place::Folder,
            &Options::default(),
            &mut replace,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(fs::read(into.join("a.txt")).unwrap(), data);
        let _ = fs::remove_dir_all(&base);
    }

    /// Windows refuses to rename a folder while a file in it is open: the folder is then placed item by item.
    #[test]
    fn a_folder_with_a_file_open_in_it_is_still_placed() {
        let base = tmp("place-open");
        let from = base.join("from");
        fs::create_dir_all(from.join("sub")).unwrap();
        fs::write(from.join("sub/f.txt"), b"f").unwrap();
        fs::write(from.join("g.txt"), b"g").unwrap();
        let open = File::open(from.join("sub/f.txt")).unwrap();
        #[cfg(windows)]
        assert!(
            rename_new(&from, &base.join("plain")).is_err(),
            "the folder itself cannot be renamed"
        );
        let at = place_dir(&from, &base.join("to"), &mut 0).unwrap();
        drop(open);
        assert_eq!(at, base.join("to"));
        assert_eq!(fs::read(at.join("sub/f.txt")).unwrap(), b"f");
        assert_eq!(fs::read(at.join("g.txt")).unwrap(), b"g");
        assert!(!from.exists());
        let _ = fs::remove_dir_all(&base);
    }

    use super::*;

    #[test]
    fn device_names_keep_their_data() {
        assert_eq!(windows_safe("NUL"), "NUL_");
        assert_eq!(windows_safe("con.txt"), "con_.txt");
        assert_eq!(windows_safe("COM1.tar.gz"), "COM1_.tar.gz");
        assert_eq!(windows_safe("Console.txt"), "Console.txt");
        assert_eq!(windows_safe("COM10"), "COM10");
        assert_eq!(
            sanitize("a/AUX/b.txt").unwrap(),
            Some(PathBuf::from("a/AUX_/b.txt"))
        );
    }
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    /// A fresh folder for a test, under one parent of the tests' own. The trees are not removed by the tests that make them (870
    /// `rf-archive-only-*` and 1730 `rf-archive-src-*` folders had piled up in %TEMP% by 2026-12-02), so the first call of a run
    /// removes those an earlier run left: every folder there older than an hour.
    #[test]
    fn an_archive_is_converted_beside_itself_and_nothing_is_replaced_or_left() {
        let base = tmp("convert");
        let src = base.join("src");
        fs::create_dir_all(src.join("alt")).unwrap();
        fs::write(src.join("a.txt"), b"bir").unwrap();
        fs::write(src.join("alt").join("b.txt"), b"iki").unwrap();
        let zip = base.join("photos.zip");
        compress(
            &[src.join("a.txt"), src.join("alt")],
            &zip,
            Format::Zip,
            5,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        fs::write(base.join("photos.7z"), b"already here").unwrap();
        let mut last = (0, 0);
        let made = convert(
            &zip,
            Format::SevenZ,
            5,
            &mut |p| last = (p.done_bytes, p.total_bytes),
            &|| false,
        )
        .unwrap();
        assert_eq!(
            made,
            base.join("photos (2).7z"),
            "the name that was taken is left alone"
        );
        assert_eq!(fs::read(base.join("photos.7z")).unwrap(), b"already here");
        let mut names: Vec<String> = list(&made)
            .unwrap()
            .into_iter()
            .map(|e| e.path.replace('\\', "/"))
            .collect();
        names.sort();
        assert!(
            names.contains(&"a.txt".to_string()) && names.contains(&"alt/b.txt".to_string()),
            "{names:?}"
        );
        assert!(
            last.0 >= last.1 / 2,
            "the progress reached the packing half: {last:?}"
        );
        let left: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".rf-convert"))
            .collect();
        assert!(left.is_empty(), "the work folder is gone");
        // a cancel ends it with nothing new and no work folder either
        let r = convert(&zip, Format::TarZst, 3, &mut |_| {}, &|| true);
        assert!(r.is_err());
        assert!(!base.join("photos.tar.zst").exists());
        assert!(
            !fs::read_dir(&base)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".rf-convert"))
        );
    }

    fn tmp(tag: &str) -> PathBuf {
        static SWEEP: std::sync::Once = std::sync::Once::new();
        let base = std::env::temp_dir().join("rf-archive-tests");
        SWEEP.call_once(|| {
            for e in fs::read_dir(&base).into_iter().flatten().flatten() {
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|a| a.as_secs() > 3600);
                if old {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        });
        let d = base.join(format!(
            "{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// root/{a.txt, big.bin, sub/b.txt, sub/deep/c.txt, empty/}
    fn make_tree() -> PathBuf {
        let root = tmp("src").join("proje");
        fs::create_dir_all(root.join("sub/deep")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("a.txt"), b"merhaba dunya").unwrap();
        fs::write(root.join("sub/b.txt"), b"ikinci").unwrap();
        fs::write(root.join("sub/deep/c.txt"), "çğüşiö unicode içerik").unwrap();
        let big: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(root.join("big.bin"), big).unwrap();
        root
    }

    fn assert_same(a: &Path, b: &Path) {
        for e in fs::read_dir(a).unwrap() {
            let e = e.unwrap();
            let other = b.join(e.file_name());
            assert!(other.exists(), "eksik: {}", other.display());
            if e.path().is_dir() {
                assert_same(&e.path(), &other);
            } else {
                assert_eq!(
                    fs::read(e.path()).unwrap(),
                    fs::read(&other).unwrap(),
                    "{}",
                    other.display()
                );
            }
        }
    }

    #[test]
    fn extracts_only_the_selected_entries() {
        for (format, name) in [
            (Format::Zip, "s.zip"),
            (Format::SevenZ, "s.7z"),
            (Format::TarZst, "s.tar.zst"),
        ] {
            let root = make_tree();
            let out = tmp("only");
            let arch = out.join(name);
            compress(&[root.clone()], &arch, format, 5, &mut |_| {}, &|| false).unwrap();

            // one file (case and separators don't matter)
            let dest = out.join("tek");
            let opts = Options {
                only: vec![r"Proje\SUB\b.txt".into()],
                ..Default::default()
            };
            let st = extract_with(&arch, &dest, &opts, &mut |_| {}, &|| false).unwrap();
            assert_eq!(st.files, 1, "{name}");
            assert_eq!(fs::read(dest.join("proje/sub/b.txt")).unwrap(), b"ikinci");
            assert!(
                !dest.join("proje/a.txt").exists() && !dest.join("proje/big.bin").exists(),
                "{name}"
            );

            // a folder brings everything under it, nothing else
            let dest = out.join("klasor");
            let opts = Options {
                only: vec!["proje/sub".into()],
                ..Default::default()
            };
            let st = extract_with(&arch, &dest, &opts, &mut |_| {}, &|| false).unwrap();
            assert_eq!(st.files, 2, "{name}");
            assert_same(&root.join("sub"), &dest.join("proje/sub"));
            assert!(
                !dest.join("proje/a.txt").exists() && !dest.join("proje/empty").exists(),
                "{name}"
            );
        }
    }

    fn roundtrip(format: Format, name: &str) {
        let root = make_tree();
        let out = tmp("out");
        let arch = out.join(name);
        let mut last = Progress::default();
        let st = compress(
            &[root.clone()],
            &arch,
            format,
            5,
            &mut |p| last = p,
            &|| false,
        )
        .unwrap();
        assert_eq!(st.path, arch);
        assert_eq!(st.files, 4);
        assert!(st.dirs >= 4); // proje, sub, deep, empty
        assert!(arch.exists() && !out.join(format!("{name}.part")).exists());
        assert_eq!(last.done_bytes, last.total_bytes);

        let listed = list(&arch).unwrap();
        assert!(
            listed
                .iter()
                .any(|e| e.path.trim_end_matches('/') == "proje/sub/deep/c.txt" && !e.is_dir),
            "{listed:?}"
        );
        let big = listed.iter().find(|e| e.path.ends_with("big.bin")).unwrap();
        assert_eq!(big.size, 700_000);

        let dest = smart_extract_dir(&arch);
        assert_eq!(
            dest.file_name().unwrap().to_string_lossy(),
            name.split('.').next().unwrap()
        );
        let mut prog = Vec::new();
        let es = extract(&arch, &dest, &mut |p| prog.push(p), &|| false).unwrap();
        assert_eq!(es.files, 4);
        assert_eq!(es.renamed, 0);
        assert!(!prog.is_empty());
        assert_same(&root, &dest.join("proje"));
        assert!(dest.join("proje/empty").is_dir());

        // mtime survives (seconds precision is enough; zip is 2 s)
        let m1 = fs::metadata(root.join("a.txt"))
            .unwrap()
            .modified()
            .unwrap();
        let m2 = fs::metadata(dest.join("proje/a.txt"))
            .unwrap()
            .modified()
            .unwrap();
        let diff = m1
            .duration_since(m2)
            .or_else(|e| Ok::<_, ()>(e.duration()))
            .unwrap();
        assert!(diff.as_secs() <= 2, "mtime kaydı: {diff:?}");

        // Second extraction into the same dir auto-renames instead of overwriting.
        let es2 = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es2.renamed, 4);
        assert!(dest.join("proje/a (2).txt").exists());
        assert_eq!(
            fs::read(dest.join("proje/a (2).txt")).unwrap(),
            b"merhaba dunya"
        );
        assert_eq!(
            smart_extract_dir(&arch)
                .file_name()
                .unwrap()
                .to_string_lossy(),
            format!("{} (2)", name.split('.').next().unwrap())
        );

        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn zip_roundtrip() {
        roundtrip(Format::Zip, "proje.zip");
    }

    #[test]
    fn sevenz_roundtrip() {
        roundtrip(Format::SevenZ, "proje.7z");
    }

    #[test]
    fn tar_zst_roundtrip() {
        roundtrip(Format::TarZst, "proje.tar.zst");
    }

    #[test]
    fn tar_and_tar_gz_roundtrip() {
        roundtrip(Format::Tar, "proje.tar");
        roundtrip(Format::TarGz, "proje.tar.gz");
    }

    /// An archive cut into parts reads back like the whole one; one that fits stays one file.
    #[test]
    fn split_volumes_roundtrip() {
        for (format, name) in [(Format::Zip, "proje.zip"), (Format::SevenZ, "proje.7z")] {
            let root = make_tree();
            let out = tmp("split");
            // (the name is taken by a part of an older set: a new name is used)
            fs::write(out.join(format!("{name}.001")), b"x").unwrap();
            let opts = CompressOptions {
                volume_size: Some(100_000),
                dict_size: Some(1 << 20),
                ..Default::default()
            };
            let st = compress_with(
                &[root.clone()],
                &out.join(name),
                format,
                0,
                &opts,
                &mut |_| {},
                &|| false,
            )
            .unwrap();
            let first = st.path.clone();
            let fname = first.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                fname.starts_with("proje (2).") && fname.ends_with(".001"),
                "{fname}"
            );
            let parts: Vec<_> = fs::read_dir(&out)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("proje (2)."))
                .collect();
            assert!(parts.len() >= 7, "{} parts", parts.len());
            assert!(parts.iter().all(|e| e.metadata().unwrap().len() <= 100_000));
            assert_eq!(
                parts
                    .iter()
                    .map(|e| e.metadata().unwrap().len())
                    .sum::<u64>(),
                st.archive_bytes
            );
            let dest = out.join("back");
            let es = extract(&first, &dest, &mut |_| {}, &|| false).unwrap();
            assert_eq!(es.files, 4);
            assert_same(&root, &dest.join("proje"));

            let big = CompressOptions {
                volume_size: Some(1 << 30),
                ..Default::default()
            };
            let st = compress_with(
                &[root.clone()],
                &out.join("tek.zip"),
                Format::Zip,
                5,
                &big,
                &mut |_| {},
                &|| false,
            )
            .unwrap();
            assert_eq!(st.path, out.join("tek.zip"));
            let _ = fs::remove_dir_all(&out);
            let _ = fs::remove_dir_all(&root);
        }
    }

    /// Every format, straight into its parts. Parts of 10 KB make the 700 KB file span more parts than stay open, so the headers
    /// zip and 7z fill in at the end go into reopened parts.
    #[test]
    fn every_format_is_written_into_its_parts() {
        let root = make_tree();
        let pw = "gizli-şifre";
        let cases = [
            (Format::Zip, "a.zip", None),
            (Format::Zip, "p.zip", Some(pw)),
            (Format::SevenZ, "a.7z", None),
            (Format::SevenZ, "p.7z", Some(pw)),
            (Format::Tar, "a.tar", None),
            (Format::TarGz, "a.tar.gz", None),
            (Format::TarZst, "a.tar.zst", None),
        ];
        for (format, name, password) in cases {
            let out = tmp("parts");
            let opts = CompressOptions {
                password: password.map(str::to_string),
                volume_size: Some(10_000),
                ..Default::default()
            };
            let st = compress_with(
                &[root.clone()],
                &out.join(name),
                format,
                0,
                &opts,
                &mut |_| {},
                &|| false,
            )
            .unwrap();
            let parts: Vec<PathBuf> = fs::read_dir(&out)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .collect();
            assert!(
                parts
                    .iter()
                    .all(|p| p.extension().is_none_or(|e| e != "part")),
                "{name}: {parts:?}"
            );
            assert!(
                parts
                    .iter()
                    .all(|p| fs::metadata(p).unwrap().len() <= 10_000),
                "{name}"
            );
            assert_eq!(
                parts
                    .iter()
                    .map(|p| fs::metadata(p).unwrap().len())
                    .sum::<u64>(),
                st.archive_bytes,
                "{name}"
            );
            if st.archive_bytes > 10_000 {
                assert_eq!(st.path, out.join(format!("{name}.001")), "{name}");
                assert_eq!(
                    parts.len() as u64,
                    st.archive_bytes.div_ceil(10_000),
                    "{name}"
                );
            } else {
                assert_eq!(st.path, out.join(name), "{name}");
            }
            if format == Format::Zip && password.is_none() {
                let whole = out.join("whole").join(name);
                compress_with(
                    &[root.clone()],
                    &whole,
                    format,
                    0,
                    &CompressOptions::default(),
                    &mut |_| {},
                    &|| false,
                )
                .unwrap();
                let mut joined = Vec::new();
                volume::VolumeReader::open(&volume_set(&st.path))
                    .unwrap()
                    .read_to_end(&mut joined)
                    .unwrap();
                assert!(
                    joined == fs::read(&whole).unwrap(),
                    "{name}: the parts differ from the archive written whole"
                );
            }
            let o = Options {
                password: password.map(str::to_string),
                ..Default::default()
            };
            let dest = out.join("back");
            let es = extract_with(&st.path, &dest, &o, &mut |_| {}, &|| false).unwrap();
            assert_eq!(es.files, 4, "{name}");
            assert_same(&root, &dest.join("proje"));
            let _ = fs::remove_dir_all(&out);
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Cancelled halfway, an archive being split leaves none of its parts behind.
    #[test]
    fn a_cancelled_split_archive_leaves_no_part() {
        let root = make_tree();
        let out = tmp("parts-cancel");
        let opts = CompressOptions {
            volume_size: Some(10_000),
            ..Default::default()
        };
        let parts_made = || fs::read_dir(&out).map_or(0, |d| d.count());
        let e = compress_with(
            &[root.clone()],
            &out.join("c.zip"),
            Format::Zip,
            0,
            &opts,
            &mut |_| {},
            &|| parts_made() >= 3,
        )
        .unwrap_err();
        assert!(e.downcast_ref::<Cancelled>().is_some(), "{e:#}");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&root);
    }

    /// A part that a run which stopped halfway left in the folder being packed is not packed into the new archive.
    #[test]
    fn a_leftover_part_is_not_packed() {
        let root = make_tree();
        fs::write(root.join("proje.zip.001.part"), b"left behind").unwrap();
        let opts = CompressOptions {
            volume_size: Some(10_000),
            ..Default::default()
        };
        let st = compress_with(
            &[root.clone()],
            &root.join("proje.zip"),
            Format::Zip,
            0,
            &opts,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        let entries = list(&st.path).unwrap();
        assert!(
            !entries.iter().any(|e| e.path.contains("proje.zip")),
            "{:?}",
            entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
        assert_eq!(entries.iter().filter(|e| !e.is_dir).count(), 4);
        let _ = fs::remove_dir_all(&root);
    }

    /// A tar's small files go through the writer pool; `Options::max_bytes` must count those too, or a crafted `.tar.gz`
    /// of many small files fills TEMP for the preview (the pool once wrote them without looking at the limit).
    #[test]
    fn a_limit_stops_small_tar_members_written_by_the_pool() {
        let out = tmp("tar-bomb");
        let arch = out.join("bomb.tar");
        {
            let mut tb = tar::Builder::new(File::create(&arch).unwrap());
            for name in ["one.bin", "two.bin"] {
                let mut h = tar::Header::new_gnu();
                h.set_size(3 << 20);
                h.set_mode(0o644);
                tb.append_data(&mut h, name, vec![0u8; (3 << 20) as usize].as_slice())
                    .unwrap();
            }
            tb.finish().unwrap();
        }
        let dest = out.join("capped");
        let opts = Options {
            max_bytes: Some(4 << 20),
            ..Default::default()
        };
        let err = extract_with(&arch, &dest, &opts, &mut |_| {}, &|| false).unwrap_err();
        assert!(format!("{err:#}").contains("büyük"), "{err:#}");
        let free = out.join("free");
        let st = extract_with(&arch, &free, &Options::default(), &mut |_| {}, &|| false).unwrap();
        assert_eq!((st.files, st.bytes), (2, 6 << 20));
        let _ = fs::remove_dir_all(&out);
    }

    /// A member that writes more than the extraction may (a private security report: a small archive decoding to gigabytes for the
    /// preview) stops it, and leaves no half file; the same archive extracts without a limit.
    #[test]
    fn a_limit_on_the_bytes_written_stops_the_extraction() {
        let out = tmp("bomb");
        let arch = out.join("bomb.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("big.bin", o).unwrap();
            zw.write_all(&vec![0u8; 4 << 20]).unwrap();
            zw.finish().unwrap();
        }
        let dest = out.join("capped");
        let opts = Options {
            max_bytes: Some(1 << 20),
            ..Default::default()
        };
        let err = extract_with(&arch, &dest, &opts, &mut |_| {}, &|| false).unwrap_err();
        assert!(format!("{err:#}").contains("büyük"), "{err:#}");
        assert!(!dest.join("big.bin").exists(), "no half file");
        let free = out.join("free");
        extract_with(&arch, &free, &Options::default(), &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::metadata(free.join("big.bin")).unwrap().len(), 4 << 20);
        let _ = fs::remove_dir_all(&out);
    }

    /// Packs `files` into one solid 7z (its small members are written by the pool).
    fn solid_7z(out: &Path, files: &[(String, Vec<u8>)]) -> PathBuf {
        let src = out.join("src");
        for (name, data) in files {
            let p = src.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, data).unwrap();
            File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
                .unwrap();
        }
        let top: Vec<PathBuf> = fs::read_dir(&src)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        let arch = out.join("solid.7z");
        compress(&top, &arch, Format::SevenZ, 1, &mut |_| {}, &|| false).unwrap();
        assert!(rarchive::Archive::open(&arch).unwrap().is_solid());
        arch
    }

    #[test]
    fn a_solid_7z_gives_every_file_its_content_date_and_a_free_name() {
        let out = tmp("solid-all");
        let mut files: Vec<(String, Vec<u8>)> = (0..300)
            .map(|i| {
                (
                    format!("d{}/f{i}.txt", i % 7),
                    format!("file {i} ").repeat(i).into_bytes(),
                )
            })
            .collect();
        files.push((
            "d1/big.bin".into(),
            (0..5_000_000u32).map(|i| (i % 253) as u8).collect(),
        ));
        let arch = solid_7z(&out, &files);
        let dest = out.join("dest");
        for old in ["d3/f10.txt", "d1/big.bin"] {
            fs::create_dir_all(dest.join(old).parent().unwrap()).unwrap();
            fs::write(dest.join(old), b"was here").unwrap();
        }
        let st = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(
            (st.files, st.bytes, st.renamed),
            (301, files.iter().map(|f| f.1.len() as u64).sum(), 2)
        );
        for (name, data) in &files {
            let got = match name.as_str() {
                "d3/f10.txt" => dest.join("d3/f10 (2).txt"),
                "d1/big.bin" => dest.join("d1/big (2).bin"),
                n => dest.join(n),
            };
            assert!(fs::read(&got).unwrap() == *data, "{name}");
            assert_eq!(
                fs::metadata(&got)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                1_700_000_000,
                "{name}"
            );
        }
        assert_eq!(fs::read(dest.join("d3/f10.txt")).unwrap(), b"was here");
        assert_eq!(fs::read(dest.join("d1/big.bin")).unwrap(), b"was here");
        let _ = fs::remove_dir_all(&out);
    }

    /// Issue 4195: Cancel on a 7z of one file. The cancel is asked for after the first megabyte is read; the
    /// compression has to end soon after, as cancelled, and leave no archive.
    #[test]
    fn a_single_file_7z_stops_soon_after_a_cancel() {
        let out = tmp("7z-cancel-one");
        let src = out.join("big.bin");
        // (not all zeros: the encoder must have real work, as a picture or a video gives it)
        let mut data = vec![0u8; 64 << 20];
        let mut x: u32 = 2463534242;
        for b in data.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        fs::write(&src, &data).unwrap();
        let read = std::cell::Cell::new(0u64);
        let begun = std::time::Instant::now();
        let r = compress(
            &[src.clone()],
            &out.join("big.7z"),
            Format::SevenZ,
            5,
            &mut |p| read.set(p.done_bytes),
            &|| read.get() > 1 << 20,
        );
        // (only the early cancel is timed: the late one below reads the whole file first, which takes long on a slow runner)
        let took = begun.elapsed();
        // and when every byte was read already: the encoder is still at work on its last chunks (the card shows 100 %)
        // (the first check after the last byte is the readers' own, at the end of the file: Cancel is pressed after it, as on the card)
        read.set(0);
        let checks_after_full = std::cell::Cell::new(0u32);
        let late_cancel = || {
            if read.get() < 64 << 20 {
                return false;
            }
            checks_after_full.set(checks_after_full.get() + 1);
            checks_after_full.get() > 1
        };
        let r2 = compress(
            &[src.clone()],
            &out.join("late.7z"),
            Format::SevenZ,
            5,
            &mut |p| read.set(p.done_bytes),
            &late_cancel,
        );
        let late = r2.expect_err("a cancel after the last read still ends the compression");
        assert!(late.downcast_ref::<Cancelled>().is_some(), "{late:#}");
        assert!(!out.join("late.7z").exists(), "no archive is left");
        let err = r.expect_err("a cancelled compression ends with an error");
        assert!(
            err.downcast_ref::<Cancelled>().is_some() || format!("{err:#}").contains("iptal"),
            "{err:#}"
        );
        assert!(
            took < std::time::Duration::from_secs(10),
            "the cancel took {took:?}"
        );
        assert!(!out.join("big.7z").exists(), "no archive is left");
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn a_limit_a_failed_write_and_a_cancel_stop_a_solid_7z() {
        let out = tmp("solid-stop");
        let arch = solid_7z(
            &out,
            &[
                ("a/one.bin".into(), vec![0; 3 << 20]),
                ("b/two.bin".into(), vec![1; 3 << 20]),
            ],
        );
        let opts = Options {
            max_bytes: Some(4 << 20),
            ..Default::default()
        };
        let err =
            extract_with(&arch, &out.join("capped"), &opts, &mut |_| {}, &|| false).unwrap_err();
        assert!(format!("{err:#}").contains("büyük"), "{err:#}");
        // a folder can't be made where a file is: the pool fails on the last member, after the decoder is done
        let blocked = out.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(blocked.join("b"), b"a file").unwrap();
        let opts = Options {
            only: vec!["a/one.bin".into(), "b/two.bin".into()],
            ..Default::default()
        };
        let err = extract_with(&arch, &blocked, &opts, &mut |_| {}, &|| false).unwrap_err();
        assert!(
            format!("{err:#}").contains("Klasör oluşturulamadı"),
            "{err:#}"
        );
        let dest = out.join("cancelled");
        let err = extract(&arch, &dest, &mut |_| {}, &|| true).unwrap_err();
        assert!(err.downcast_ref::<Cancelled>().is_some(), "{err:#}");
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&out);
    }

    /// A private security report: a folder of the archive whose name a link already holds in the destination is
    /// made under a free name instead; nothing is written through the link. A junction on Windows (no Developer Mode needed), a
    /// symbolic link elsewhere.
    #[test]
    fn extraction_never_writes_through_a_link_already_in_the_destination() {
        let out = tmp("link-in-dest");
        let outside = out.join("outside");
        let dest = out.join("work");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&dest).unwrap();
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dest.join("sub"))
            .arg(&outside)
            .output()
            .is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, dest.join("sub")).is_ok();
        assert!(linked, "the link could be made");
        let arch = out.join("a.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            let o = zip::write::SimpleFileOptions::default();
            zw.add_directory("sub/", o).unwrap();
            zw.start_file("sub/x.txt", o).unwrap();
            zw.write_all(b"data").unwrap();
            zw.start_file("sub/deep/y.txt", o).unwrap();
            zw.write_all(b"data2").unwrap();
            zw.finish().unwrap();
        }
        extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "nothing was written through the link"
        );
        assert_eq!(
            fs::read(dest.join("sub (2)").join("x.txt")).unwrap(),
            b"data"
        );
        assert_eq!(
            fs::read(dest.join("sub (2)").join("deep").join("y.txt")).unwrap(),
            b"data2"
        );
        // a tar.gz goes another way (its small members are written by a pool, `parwrite`)
        let tgz = out.join("a.tar.gz");
        {
            let enc = flate2::write::GzEncoder::new(
                File::create(&tgz).unwrap(),
                flate2::Compression::default(),
            );
            let mut tb = tar::Builder::new(enc);
            for (name, data) in [
                ("sub/t.txt", &b"tar1"[..]),
                ("sub/deep/u.txt", &b"tar2"[..]),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                tb.append_data(&mut h, name, data).unwrap();
            }
            tb.into_inner().unwrap().finish().unwrap();
        }
        extract(&tgz, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "nothing was written through the link (tar)"
        );
        assert!(
            dest.join("sub (3)").join("t.txt").is_file()
                || dest.join("sub (2)").join("t.txt").is_file(),
            "the tar's members are inside the destination"
        );
        // so do a solid 7z's
        let sz = solid_7z(
            &out,
            &[
                ("sub/s.txt".into(), b"7z1".to_vec()),
                ("sub/deep/v.txt".into(), b"7z2".to_vec()),
            ],
        );
        extract(&sz, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "nothing was written through the link (7z)"
        );
        let _ = fs::remove_dir(dest.join("sub"));
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn zip_slip_rejected() {
        let out = tmp("slip");
        let arch = out.join("kotu.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            let o = zip::write::SimpleFileOptions::default();
            zw.start_file("iyi.txt", o).unwrap();
            zw.write_all(b"ok").unwrap();
            zw.start_file("../evil.txt", o).unwrap();
            zw.write_all(b"pwn").unwrap();
            zw.finish().unwrap();
        }
        let dest = out.join("hedef");
        let err = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap_err();
        assert!(err.to_string().contains("Güvensiz"), "{err}");
        assert!(!out.join("evil.txt").exists());
        assert!(
            !dest.join("iyi.txt").exists(),
            "doğrulama yazmadan önce yapılmalı"
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn a_zip_whose_names_begin_with_dot_slash_lists_its_items_not_a_dot_folder() {
        // what Windows' `tar -a -c -f x.zip .` writes
        let out = tmp("dotroot");
        let arch = out.join("nokta.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            let o = zip::write::SimpleFileOptions::default();
            zw.add_directory("./", o).unwrap();
            zw.start_file("./a.txt", o).unwrap();
            zw.write_all(b"a").unwrap();
            zw.add_directory("./sub/", o).unwrap();
            zw.start_file("./sub/b.txt", o).unwrap();
            zw.write_all(b"b").unwrap();
            zw.finish().unwrap();
        }
        let names: Vec<String> = list(&arch)
            .unwrap()
            .into_iter()
            .map(|e| e.path.trim_end_matches('/').to_string())
            .collect();
        assert_eq!(names, ["a.txt", "sub", "sub/b.txt"]);
        // a listed name is what extraction takes
        let dest = out.join("hedef");
        let o = Options {
            only: vec!["sub/b.txt".into()],
            ..Default::default()
        };
        extract_with(&arch, &dest, &o, &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::read(dest.join("sub").join("b.txt")).unwrap(), b"b");
        assert!(!dest.join("a.txt").exists());
        let _ = fs::remove_dir_all(&out);
    }

    /// A zip whose members have names Windows does not allow is extracted with those characters written as `_`, as Explorer does,
    /// not stopped on (Discord #general, 2026-12-16).
    #[test]
    fn a_zip_with_names_windows_does_not_allow_extracts_with_underscores() {
        let out = tmp("badnames");
        let arch = out.join("bad.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            let o = zip::write::SimpleFileOptions::default();
            for (name, data) in [
                ("a:b.txt", "1"),
                ("what?.txt", "2"),
                ("dir<x>/q|r*.txt", "3"),
                ("ends.", "4"),
            ] {
                zw.start_file(name, o).unwrap();
                zw.write_all(data.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }
        let dest = out.join("dest");
        extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::read(dest.join("a_b.txt")).unwrap(), b"1");
        assert_eq!(fs::read(dest.join("what_.txt")).unwrap(), b"2");
        assert_eq!(
            fs::read(dest.join("dir_x_").join("q_r_.txt")).unwrap(),
            b"3"
        );
        assert_eq!(fs::read(dest.join("ends_")).unwrap(), b"4");
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn characters_windows_does_not_allow_are_written_as_underscores() {
        assert_eq!(legal_chars("a<b>c:d\"e|f?g*h"), "a_b_c_d_e_f_g_h");
        assert_eq!(legal_chars("ad\u{1}\u{1f}"), "ad__");
        assert_eq!(legal_chars("son."), "son_");
        assert_eq!(legal_chars("son . "), "son___");
        assert_eq!(
            legal_chars("Şirket ürün.txt"),
            "Şirket ürün.txt",
            "nothing else is touched"
        );
        assert_eq!(
            sanitize("dir/ya: da?/ad*.txt.").unwrap().unwrap(),
            PathBuf::from("dir").join("ya_ da_").join("ad_.txt_")
        );
        // (a device name stays handled after the characters)
        assert_eq!(
            sanitize("a/NUL:x").unwrap().unwrap(),
            PathBuf::from("a").join("NUL_x")
        );
        // (still refused: leaving the target, and parts of nothing but dots and spaces)
        assert!(sanitize("a/../b").is_err());
        assert!(sanitize("a/ . /b").is_err());
        assert!(sanitize("a\0b").is_err());
    }

    #[test]
    fn sanitize_cases() {
        assert!(sanitize("../x").is_err());
        assert!(sanitize("a/../../x").is_err());
        assert!(sanitize("/etc/passwd").is_err());
        assert!(sanitize("a\\..\\b").is_err());
        assert!(sanitize(".. /x").is_err());
        // Drive-root absolute paths must be rejected outright, while relative names with colons sanitize to '_'
        assert!(sanitize("C:/Windows/x").is_err());
        assert!(sanitize("C:\\Windows\\System32\\x").is_err());
        assert_eq!(
            sanitize("file.txt:stream").unwrap().unwrap(),
            PathBuf::from("file.txt_stream")
        );
        assert_eq!(
            sanitize("./a//b/").unwrap().unwrap(),
            PathBuf::from("a").join("b")
        );
        assert_eq!(sanitize("./").unwrap(), None);
    }

    #[test]
    fn cancel_cleans_up() {
        let root = make_tree();
        let out = tmp("cancel");
        let arch = out.join("x.zip");
        let err = compress(&[root.clone()], &arch, Format::Zip, 5, &mut |_| {}, &|| {
            true
        })
        .unwrap_err();
        assert!(err.downcast_ref::<Cancelled>().is_some());
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn gz_and_tar_gz_read() {
        let out = tmp("gz");
        // single .gz
        let gz = out.join("not.txt.gz");
        {
            let mut e = flate2::write::GzEncoder::new(
                File::create(&gz).unwrap(),
                flate2::Compression::default(),
            );
            e.write_all(b"gz icerik").unwrap();
            e.finish().unwrap();
        }
        let l = list(&gz).unwrap();
        assert_eq!((l[0].path.as_str(), l[0].size), ("not.txt", 9));
        let dest = out.join("d");
        extract(&gz, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::read(dest.join("not.txt")).unwrap(), b"gz icerik");

        // tar.gz
        let tgz = out.join("p.tar.gz");
        {
            let enc = flate2::write::GzEncoder::new(
                File::create(&tgz).unwrap(),
                flate2::Compression::default(),
            );
            let mut tb = tar::Builder::new(enc);
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o644);
            tb.append_data(&mut h, "k/x.txt", &b"abc"[..]).unwrap();
            tb.into_inner().unwrap().finish().unwrap();
        }
        assert_eq!(list(&tgz).unwrap()[0].path, "k/x.txt");
        let dest = smart_extract_dir(&tgz);
        assert_eq!(dest.file_name().unwrap(), "p");
        extract(&tgz, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::read(dest.join("k/x.txt")).unwrap(), b"abc");
        let _ = fs::remove_dir_all(&out);
    }

    /// A date outside the system's range closed the whole app (issue 5394): the entry is shown and extracted without one. A date
    /// before 1970, which tar stores as a negative number, is a real one and is kept.
    #[test]
    fn dates_out_of_range_do_not_stop_an_archive() {
        let d = tmp("tardates");
        let tgz = d.join("a.tar.gz");
        let enc = flate2::write::GzEncoder::new(
            File::create(&tgz).unwrap(),
            flate2::Compression::default(),
        );
        let mut tb = tar::Builder::new(enc);
        for (name, secs) in [
            ("far.txt", i64::MAX),
            ("long_ago.txt", i64::MIN),
            ("1969.txt", -86_400),
            ("2020.txt", 1_600_000_000),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o644);
            // GNU tar's binary form, two's complement: twelve bytes, the first with its high bit set
            h.as_old_mut().mtime[..4].fill(if secs < 0 { 0xff } else { 0 });
            h.as_old_mut().mtime[0] |= 0x80;
            h.as_old_mut().mtime[4..].copy_from_slice(&secs.to_be_bytes());
            tb.append_data(&mut h, name, &b"abc"[..]).unwrap();
        }
        tb.into_inner().unwrap().finish().unwrap();
        let dates: Vec<i64> = list(&tgz).unwrap().iter().map(|e| e.modified_ms).collect();
        assert_eq!(dates, [0, 0, -86_400_000, 1_600_000_000_000]);
        let out = d.join("out");
        extract(&tgz, &out, &mut |_| {}, &|| false).unwrap();
        for e in list(&tgz).unwrap() {
            let f = out.join(&e.path);
            assert_eq!(fs::read(&f).unwrap(), b"abc", "{}", e.path);
            if e.modified_ms != 0 {
                assert_eq!(
                    mtime_ms(fs::metadata(&f).unwrap().modified().unwrap()),
                    e.modified_ms,
                    "{}",
                    e.path
                );
            }
        }

        // ISO and tar share `from_unix_secs`: year 9999 fits, anything beyond is dropped
        assert!(timeconv::from_unix_secs(253_402_300_799).is_some());
        assert_eq!(timeconv::from_unix_secs(253_402_300_800), None);
        assert_eq!(timeconv::from_unix_secs(i64::MAX), None);
        assert_eq!(timeconv::from_unix_secs(i64::MIN), None);

        // a 7z stores Windows file times: 64 bits, and only half of them are dates
        let mut e = sevenz_rust2::ArchiveEntry::new_file("a.txt");
        e.has_last_modified_date = true;
        e.last_modified_date = u64::MAX.into();
        assert_eq!(nt_mtime(&e), None);
        let _ = fs::remove_dir_all(&d);
    }

    /// `tar -cf a.tar ./a.log` stores the names with a leading "./", plus a "./" root entry: the listing must not show a "." folder.
    #[test]
    fn tar_listing_drops_dot_slash() {
        let d = tmp("tardot");
        let arch = d.join("a.tar");
        let mut tb = tar::Builder::new(File::create(&arch).unwrap());
        // the names are written into the header as they are (set_path would drop the "./")
        let mut put = |name: &str, dir: bool, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_entry_type(if dir {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tb.append(&h, data).unwrap();
        };
        put("./", true, b"");
        put("./a.log", false, b"abc");
        put("./sub/b.log", false, b"de");
        tb.finish().unwrap();
        let mut paths: Vec<String> = list(&arch).unwrap().into_iter().map(|e| e.path).collect();
        paths.sort();
        assert_eq!(paths, ["a.log", "sub/b.log"]);
        let _ = fs::remove_dir_all(&d);
    }

    fn pw_opts(p: &str) -> Options {
        Options {
            password: Some(p.to_string()),
            ..Default::default()
        }
    }

    fn is_pw(e: &anyhow::Error, want: PasswordError) -> bool {
        e.downcast_ref::<PasswordError>() == Some(&want)
    }

    fn password_roundtrip(format: Format, name: &str) {
        let root = make_tree();
        let out = tmp("pw");
        let arch = out.join(name);
        let co = CompressOptions {
            password: Some("gizli-şifre 1".into()),
            ..Default::default()
        };
        compress_with(&[root.clone()], &arch, format, 5, &co, &mut |_| {}, &|| {
            false
        })
        .unwrap();
        assert!(needs_password(&arch).unwrap());

        // no password / wrong password: typed errors, nothing written
        let dest = out.join("d");
        let e = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap_err();
        assert!(is_pw(&e, PasswordError::Required), "{e:?}");
        let e = extract_with(&arch, &dest, &pw_opts("yanlis"), &mut |_| {}, &|| false).unwrap_err();
        assert!(is_pw(&e, PasswordError::Wrong), "{e:?}");
        assert!(!dest.join("proje/a.txt").exists());

        // listing: zip names are public; 7z hides them behind the header encryption
        match format {
            Format::Zip => {
                let l = list(&arch).unwrap();
                assert!(l.iter().any(|e| e.path.ends_with("a.txt")));
                // members are marked encrypted (the list shows a lock); folders are not
                assert!(l.iter().filter(|e| !e.is_dir).all(|e| e.encrypted), "{l:?}");
            }
            _ => {
                let e = list(&arch).unwrap_err();
                assert!(is_pw(&e, PasswordError::Required), "{e:?}");
                let e = list_with(&arch, &pw_opts("yanlis")).unwrap_err();
                assert!(is_pw(&e, PasswordError::Wrong), "{e:?}");
            }
        }
        let l = list_with(&arch, &pw_opts("gizli-şifre 1")).unwrap();
        assert!(
            l.iter()
                .any(|e| e.path.trim_end_matches('/') == "proje/sub/deep/c.txt"),
            "{l:?}"
        );

        let es = extract_with(
            &arch,
            &dest,
            &pw_opts("gizli-şifre 1"),
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(es.files, 4);
        assert_same(&root, &dest.join("proje"));
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn zip_password_roundtrip() {
        password_roundtrip(Format::Zip, "p.zip");
    }

    #[test]
    fn sevenz_password_roundtrip() {
        password_roundtrip(Format::SevenZ, "p.7z");
    }

    /// A 7z with only its content encrypted (7-Zip without "Encrypt file names"): the names list
    /// without a password, marked encrypted, and the probe asks for one.
    #[test]
    fn sevenz_content_only_encrypted() {
        let out = tmp("7zcontent");
        let arch = out.join("c.7z");
        let mut sw = sevenz_rust2::ArchiveWriter::create(&arch).unwrap();
        sw.set_content_methods(sz_content_methods(5, Some("gizli")));
        sw.set_encrypt_header(false);
        sw.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("a.txt"),
            Some(&b"merhaba"[..]),
        )
        .unwrap();
        sw.finish().unwrap();
        assert!(needs_password(&arch).unwrap());
        let l = list(&arch).unwrap();
        assert!(l.iter().any(|e| e.path == "a.txt" && e.encrypted), "{l:?}");
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn zip_zipcrypto_read() {
        // Legacy ZipCrypto archive (what older tools write).
        let out = tmp("zc");
        let arch = out.join("z.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&arch).unwrap());
            use zip::unstable::write::FileOptionsExt;
            let o = zip::write::SimpleFileOptions::default()
                .with_deprecated_encryption(b"pw")
                .unwrap();
            zw.start_file("x.txt", o).unwrap();
            zw.write_all(b"zipcrypto icerik").unwrap();
            zw.finish().unwrap();
        }
        assert!(needs_password(&arch).unwrap());
        let e = extract(&arch, &out.join("d"), &mut |_| {}, &|| false).unwrap_err();
        assert!(is_pw(&e, PasswordError::Required));
        let e = extract_with(
            &arch,
            &out.join("d"),
            &pw_opts("nope"),
            &mut |_| {},
            &|| false,
        )
        .unwrap_err();
        assert!(is_pw(&e, PasswordError::Wrong), "{e:?}");
        extract_with(&arch, &out.join("d"), &pw_opts("pw"), &mut |_| {}, &|| {
            false
        })
        .unwrap();
        assert_eq!(fs::read(out.join("d/x.txt")).unwrap(), b"zipcrypto icerik");
        let _ = fs::remove_dir_all(&out);
    }

    /// The password is checked up front (ZIP lists fine without one, so a listing can't tell).
    #[test]
    fn check_password_zip_and_7z() {
        let root = make_tree();
        for (fmt, name) in [(Format::Zip, "c.zip"), (Format::SevenZ, "c.7z")] {
            let out = tmp("chk");
            let arch = out.join(name);
            let co = CompressOptions {
                password: Some("doğru".into()),
                ..Default::default()
            };
            compress_with(&[root.clone()], &arch, fmt, 5, &co, &mut |_| {}, &|| false).unwrap();
            check_password(&arch, &pw_opts("doğru")).unwrap();
            let e = check_password(&arch, &pw_opts("yanlış")).unwrap_err();
            assert!(is_pw(&e, PasswordError::Wrong), "{name}: {e:?}");
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn password_unsupported_for_tar_zst_and_plain_probe() {
        let root = make_tree();
        let out = tmp("pwz");
        let co = CompressOptions {
            password: Some("x".into()),
            ..Default::default()
        };
        let e = compress_with(
            &[root.clone()],
            &out.join("a.tar.zst"),
            Format::TarZst,
            5,
            &co,
            &mut |_| {},
            &|| false,
        )
        .unwrap_err();
        assert!(e.to_string().contains("parolayı desteklemiyor"));
        assert!(!out.join("a.tar.zst").exists());
        compress(
            &[root.clone()],
            &out.join("a.7z"),
            Format::SevenZ,
            3,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        compress(
            &[root.clone()],
            &out.join("a.zip"),
            Format::Zip,
            3,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert!(
            !needs_password(&out.join("a.7z")).unwrap()
                && !needs_password(&out.join("a.zip")).unwrap()
        );
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    /// Splits `file` into `n` parts `<stem>.001`, `.002`, ... in `dir`; returns the first part.
    fn split_into(file: &Path, dir: &Path, stem: &str, n: usize) -> PathBuf {
        let data = fs::read(file).unwrap();
        let chunk = data.len().div_ceil(n);
        for (i, c) in data.chunks(chunk).enumerate() {
            fs::write(dir.join(format!("{stem}.{:03}", i + 1)), c).unwrap();
        }
        dir.join(format!("{stem}.001"))
    }

    fn split_roundtrip(format: Format, name: &str, split_stem: &str, password: Option<&str>) {
        let root = make_tree();
        let out = tmp("split");
        let arch = out.join(name);
        let co = CompressOptions {
            password: password.map(str::to_string),
            ..Default::default()
        };
        compress_with(&[root.clone()], &arch, format, 0, &co, &mut |_| {}, &|| {
            false
        })
        .unwrap();
        let parts = out.join("parts");
        fs::create_dir_all(&parts).unwrap();
        let first = split_into(&arch, &parts, split_stem, 3);
        assert_eq!(volume_set(&first).len(), 3);
        assert_eq!(
            volume_set(&parts.join(format!("{split_stem}.002"))).len(),
            3
        );
        assert!(is_supported(&first), "{first:?}");
        assert!(!is_supported(&parts.join(format!("{split_stem}.002"))));
        let opts = Options {
            password: password.map(str::to_string),
            ..Default::default()
        };
        let l = list_with(&first, &opts).unwrap();
        assert!(
            l.iter()
                .any(|e| e.path.trim_end_matches('/') == "proje/sub/b.txt"),
            "{l:?}"
        );
        let dest = out.join("d");
        let es = extract_with(&first, &dest, &opts, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es.files, 4);
        assert_same(&root, &dest.join("proje"));
        assert_eq!(needs_password(&first).unwrap(), password.is_some());
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn split_7z_volumes() {
        split_roundtrip(Format::SevenZ, "a.7z", "a.7z", None);
    }

    #[test]
    fn split_zip_volumes() {
        split_roundtrip(Format::Zip, "a.zip", "a.zip", None);
    }

    #[test]
    fn split_name_without_inner_extension_uses_magic() {
        split_roundtrip(Format::SevenZ, "a.7z", "yedek", None);
        split_roundtrip(Format::Zip, "a.zip", "yedek", None);
    }

    #[test]
    fn split_encrypted_volumes() {
        split_roundtrip(Format::SevenZ, "a.7z", "s.7z", Some("pw 1"));
        split_roundtrip(Format::Zip, "a.zip", "s.zip", Some("pw 1"));
    }

    #[test]
    fn split_tar_zst_volumes_and_extract_dir_name() {
        let root = make_tree();
        let out = tmp("splittar");
        let arch = out.join("t.tar.zst");
        compress(
            &[root.clone()],
            &arch,
            Format::TarZst,
            3,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        let first = split_into(&arch, &out, "t.tar.zst", 2);
        assert_eq!(
            smart_extract_dir(&first)
                .file_name()
                .unwrap()
                .to_string_lossy(),
            "t"
        );
        let dest = out.join("d");
        assert_eq!(
            extract(&first, &dest, &mut |_| {}, &|| false)
                .unwrap()
                .files,
            4
        );
        assert_same(&root, &dest.join("proje"));
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn volume_reader_seek_and_read() {
        let out = tmp("vr");
        fs::write(out.join("x.001"), b"0123").unwrap();
        fs::write(out.join("x.002"), b"").unwrap();
        fs::write(out.join("x.003"), b"456789").unwrap();
        let set = volume_set(&out.join("x.001"));
        assert_eq!(set.len(), 3);
        let mut r = volume::VolumeReader::open(&set).unwrap();
        let mut all = Vec::new();
        r.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"0123456789");
        r.seek(SeekFrom::Start(3)).unwrap();
        let mut b = [0u8; 3];
        r.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"345");
        assert_eq!(r.seek(SeekFrom::End(-2)).unwrap(), 8);
        let mut t = Vec::new();
        r.read_to_end(&mut t).unwrap();
        assert_eq!(t, b"89");
        let _ = fs::remove_dir_all(&out);
    }

    // RAR fixtures are generated by the tiny RAR 5 "store" writer in rar::fixture (no UnRAR
    // binary / network needed). Encrypted RAR cannot be generated here, so password handling
    // for RAR is covered only by the error mapping, not by a round trip.
    #[test]
    fn rar_list_extract_single_volume() {
        use rar::fixture::{Item, volume};
        let out = tmp("rar");
        let arch = out.join("proje.rar");
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(
            &arch,
            volume(
                &[
                    Item::Dir("proje"),
                    Item::File("proje/a.txt", b"merhaba rar"),
                    Item::Dir("proje/sub"),
                    Item::File("proje/sub/b\u{15f}.bin", &big),
                ],
                0,
                false,
            ),
        )
        .unwrap();
        assert!(is_supported(&arch));
        assert!(!needs_password(&arch).unwrap());
        let l = list(&arch).unwrap();
        assert_eq!(l.len(), 4, "{l:?}");
        assert!(l.iter().any(|e| e.path == "proje" && e.is_dir));
        let b = l
            .iter()
            .find(|e| e.path == "proje/sub/b\u{15f}.bin")
            .unwrap();
        assert_eq!((b.size, b.is_dir), (300_000, false));

        let dest = smart_extract_dir(&arch);
        assert_eq!(dest.file_name().unwrap(), "proje");
        let es = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es.files, 2);
        assert_eq!(fs::read(dest.join("proje/a.txt")).unwrap(), b"merhaba rar");
        assert_eq!(fs::read(dest.join("proje/sub/b\u{15f}.bin")).unwrap(), big);
        // never overwrite
        let es = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es.renamed, 2);
        assert!(dest.join("proje/a (2).txt").exists());
        // cancellation leaves no temp / partial files
        let c = extract(&arch, &out.join("c"), &mut |_| {}, &|| true).unwrap_err();
        assert!(c.downcast_ref::<Cancelled>().is_some(), "{c:?}");
        let _ = fs::remove_dir_all(&out);
    }

    fn archive_test_data(rel: &str) -> PathBuf {
        std::env::var_os("RUSTYFILES_TEST_REPO_ROOT")
            .map(|r| PathBuf::from(r).join("crates/rf-archive").join(rel))
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
    }

    /// Real WinRAR archives (CC0 corpus in rarchive's tests) through our own decoder: contents,
    /// times, and the solid / compressed paths.
    #[test]
    fn rar_winrar_archives_via_rarchive() {
        // third-party (CC0) archives: not in the repository, see rarchive's tests/data/winrar
        let corpus = archive_test_data("tests/data/winrar");
        if !corpus.join("testfile.rar5.rar").exists() {
            eprintln!("[SKIPPED_EXTERNAL_CORPUS: tests/data/winrar not present in repository]");
            return;
        }
        // RAR 5 and RAR 3.x (WinRAR's own), plain, solid, with recovery record, locked
        for name in [
            "testfile.rar5.rar",
            "testfile.rar5.solid.cbr",
            "testfile.rar5.rr.cbr",
            "testfile.rar3.solid.rar",
            "testfile.rar3.rr.rar",
            "testfile.rar3.locked.rar",
            "testfile.rar3.av.rar",
        ] {
            let out = tmp("rarw");
            let es = extract(&corpus.join(name), &out, &mut |_| {}, &|| false).unwrap();
            assert!(es.files >= 1, "{name}");
            for e in list(&corpus.join(name)).unwrap() {
                let got = fs::read(out.join(&e.path)).unwrap();
                assert_eq!(
                    got,
                    fs::read(corpus.join(&e.path)).unwrap(),
                    "{name}: {}",
                    e.path
                );
                assert!(
                    e.modified_ms > 946_684_800_000,
                    "{name}: {} has no time",
                    e.path
                );
                // the stored time lands on the file
                let mt = fs::metadata(out.join(&e.path)).unwrap().modified().unwrap();
                assert_eq!(
                    mtime_ms(mt) / 1000,
                    e.modified_ms / 1000,
                    "{name}: {}",
                    e.path
                );
            }
            let _ = fs::remove_dir_all(&out);
        }
    }

    /// Encrypted RAR 4 through rarchive: there is no check value, yet a wrong password is still
    /// refused up front (a small member is decoded to tell) and nothing gets written.
    #[test]
    fn rar4_encrypted_via_rarchive() {
        // made by the rars crate, checked with UnRAR (rarchive's tests/data/rar4/enc.rar)
        let arch = archive_test_data("tests/data/rar4-enc.rar");
        let pw = |p: &str| Options {
            password: Some(p.into()),
            ..Default::default()
        };
        assert!(needs_password(&arch).unwrap());
        let e = check_password(&arch, &pw("yanlış")).unwrap_err();
        assert_eq!(
            e.downcast_ref::<PasswordError>(),
            Some(&PasswordError::Wrong),
            "{e:?}"
        );
        let out = tmp("rar4enc");
        let e = extract_with(&arch, &out, &pw("yanlış"), &mut |_| {}, &|| false).unwrap_err();
        assert_eq!(
            e.downcast_ref::<PasswordError>(),
            Some(&PasswordError::Wrong),
            "{e:?}"
        );
        assert!(
            fs::read_dir(&out).map_or(true, |mut d| d.next().is_none()),
            "nothing written"
        );
        check_password(&arch, &pw("parola ✓ 123")).unwrap();
        let es = extract_with(&arch, &out, &pw("parola ✓ 123"), &mut |_| {}, &|| false).unwrap();
        assert!(es.files >= 1);
        let _ = fs::remove_dir_all(&out);
    }

    /// Encrypted RAR 5 through rarchive: password asked, checked up front, contents right.
    #[test]
    fn rar_encrypted_via_rarchive() {
        let corpus = archive_test_data("tests/data/generated");
        let pw = |p: &str| Options {
            password: Some(p.into()),
            ..Default::default()
        };
        for name in ["enc-files.rar", "enc-solid-headers.rar"] {
            let arch = corpus.join(name);
            assert!(needs_password(&arch).unwrap(), "{name}");
            let out = tmp("rarenc");
            let e =
                extract_with(&arch, &out, &Options::default(), &mut |_| {}, &|| false).unwrap_err();
            assert_eq!(
                e.downcast_ref::<PasswordError>(),
                Some(&PasswordError::Required),
                "{name}: {e:?}"
            );
            let e = check_password(&arch, &pw("yanlış")).unwrap_err();
            assert_eq!(
                e.downcast_ref::<PasswordError>(),
                Some(&PasswordError::Wrong),
                "{name}: {e:?}"
            );
            let e = extract_with(&arch, &out, &pw("yanlış"), &mut |_| {}, &|| false).unwrap_err();
            assert_eq!(
                e.downcast_ref::<PasswordError>(),
                Some(&PasswordError::Wrong),
                "{name}: {e:?}"
            );
            assert!(
                fs::read_dir(&out).map_or(true, |mut d| d.next().is_none()),
                "{name}: wrote files with a wrong password"
            );
            check_password(&arch, &pw("şifre 123")).unwrap();
            let es = extract_with(&arch, &out, &pw("şifre 123"), &mut |_| {}, &|| false).unwrap();
            assert_eq!(es.files, 3, "{name}");
            for f in ["a.txt", "klasör/b.bin", "klasör/boş.txt"] {
                assert_eq!(
                    fs::read(out.join(f)).unwrap(),
                    fs::read(corpus.join("src").join(f)).unwrap(),
                    "{name}: {f}"
                );
            }
            let _ = fs::remove_dir_all(&out);
        }
    }

    /// Members split across volumes (and an encrypted set) through rarchive, from a middle volume.
    #[test]
    fn rar_split_volumes_via_rarchive() {
        let vols = archive_test_data("tests/data/volumes");
        for (open, pw) in [
            ("vol.part2.rar", None),
            ("vol-solid.r00", None),
            ("vol-enc.part3.rar", Some("parça şifresi")),
        ] {
            let out = tmp("rarvol");
            let opts = Options {
                password: pw.map(Into::into),
                ..Default::default()
            };
            let es = extract_with(&vols.join(open), &out, &opts, &mut |_| {}, &|| false).unwrap();
            assert_eq!(es.files, 3, "{open}");
            for f in ["gürültü.bin", "metin.txt", "küçük.txt"] {
                assert_eq!(
                    fs::read(out.join(f)).unwrap(),
                    fs::read(vols.join("src").join(f)).unwrap(),
                    "{open}: {f}"
                );
            }
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn rar_multi_volume_part_naming() {
        use rar::fixture::{Item, volume};
        let out = tmp("rarmv");
        fs::write(
            out.join("m.part1.rar"),
            volume(&[Item::File("bir.txt", b"1")], 0, true),
        )
        .unwrap();
        fs::write(
            out.join("m.part2.rar"),
            volume(&[Item::File("iki.txt", b"22")], 1, false),
        )
        .unwrap();
        for open in ["m.part1.rar", "m.part2.rar"] {
            let p = out.join(open);
            assert!(is_supported(&p));
            let names: Vec<String> = list(&p).unwrap().into_iter().map(|e| e.path).collect();
            assert_eq!(names, ["bir.txt", "iki.txt"], "{open}");
        }
        assert_eq!(volume_set(&out.join("m.part2.rar")).len(), 2);
        assert_eq!(
            smart_extract_dir(&out.join("m.part1.rar"))
                .file_name()
                .unwrap(),
            "m"
        );
        let dest = out.join("d");
        assert_eq!(
            extract(&out.join("m.part2.rar"), &dest, &mut |_| {}, &|| false)
                .unwrap()
                .files,
            2
        );
        assert_eq!(fs::read(dest.join("iki.txt")).unwrap(), b"22");
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn rar_old_style_volume_names() {
        use rar::fixture::{Item, volume};
        let out = tmp("rarold");
        fs::write(
            out.join("o.rar"),
            volume(&[Item::File("a.txt", b"a")], 0, true),
        )
        .unwrap();
        fs::write(
            out.join("o.r00"),
            volume(&[Item::File("b.txt", b"b")], 1, false),
        )
        .unwrap();
        assert_eq!(volume_set(&out.join("o.r00")).len(), 2);
        assert_eq!(volume_set(&out.join("o.rar")).len(), 2);
        assert!(is_supported(&out.join("o.r00")));
        let names: Vec<String> = list(&out.join("o.r00"))
            .unwrap()
            .into_iter()
            .map(|e| e.path)
            .collect();
        assert_eq!(names, ["a.txt", "b.txt"]);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn rar_garbage_is_an_error_not_a_panic() {
        let out = tmp("rarbad");
        fs::write(out.join("kotu.rar"), b"bu bir rar degil").unwrap();
        assert!(list(&out.join("kotu.rar")).is_err());
        let e = extract(&out.join("kotu.rar"), &out.join("d"), &mut |_| {}, &|| {
            false
        })
        .unwrap_err();
        assert!(e.to_string().contains("arşiv değil"), "{e}");
        let _ = fs::remove_dir_all(&out);
    }

    /// What can't be opened says why, in the user's words, and writes nothing.
    #[test]
    fn rar_refusals_explain_themselves() {
        let out = tmp("rarwhy");
        // a set with its last part missing
        let vols = archive_test_data("tests/data/volumes");
        for f in ["vol.part1.rar", "vol.part2.rar"] {
            fs::copy(vols.join(f), out.join(f)).unwrap();
        }
        let dest = out.join("d");
        let e = extract(&out.join("vol.part1.rar"), &dest, &mut |_| {}, &|| false).unwrap_err();
        assert!(e.to_string().contains("parçası eksik"), "{e}");
        assert!(
            !dest.exists() || fs::read_dir(&dest).unwrap().next().is_none(),
            "nothing written"
        );
        // the names still list
        assert!(!list(&out.join("vol.part1.rar")).unwrap().is_empty());

        // RAR 1.3 / 1.4 (signature "RE~^")
        let mut old = b"RE~^".to_vec();
        old.extend_from_slice(&[0u8; 64]);
        fs::write(out.join("eski.rar"), &old).unwrap();
        let e = extract(&out.join("eski.rar"), &out.join("d2"), &mut |_| {}, &|| {
            false
        })
        .unwrap_err();
        assert!(e.to_string().contains("RAR 1.3/1.4"), "{e}");
        let _ = fs::remove_dir_all(&out);
    }

    /// Builds a tiny ISO with hadris-iso's writer (dev-dependency only).
    fn make_iso(path: &Path, joliet: bool, rock_ridge: bool) -> Vec<u8> {
        use hadris_fs::{Content, Node, Tree};
        use hadris_iso::{IsoId, IsoOptions};
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 253) as u8).collect();
        let mut tree = Tree::new();
        tree.insert("readme.txt", Node::file(Content::bytes("merhaba iso")))
            .unwrap();
        tree.insert("docs/big.bin", Node::file(Content::bytes(big.clone())))
            .unwrap();
        tree.insert(
            "docs/T\u{fc}rk\u{e7}e uzun dosya ad\u{131}.txt",
            Node::file(Content::bytes("uzun ad")),
        )
        .unwrap();
        tree.insert("bos", Node::dir()).unwrap();
        tree.insert("a/b/c/derin.txt", Node::file(Content::bytes("derin")))
            .unwrap();
        let mut o = IsoOptions::default().with_id(IsoId::Volume, "TEST");
        if joliet {
            o = o.with_joliet();
        }
        if rock_ridge {
            o = o.with_rock_ridge();
        }
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        hadris_iso::sync::write(
            hadris_storage::host::FileDevice::new(file).unwrap(),
            &tree,
            &o,
        )
        .unwrap();
        big
    }

    fn check_iso(first: &Path, big: &[u8], long_names: bool) {
        let l = list(first).unwrap();
        let find = |n: &str| l.iter().find(|e| e.path.eq_ignore_ascii_case(n));
        assert!(find("docs").is_some_and(|e| e.is_dir), "{l:?}");
        assert!(find("bos").is_some_and(|e| e.is_dir), "{l:?}");
        assert_eq!(
            find("docs/big.bin").map(|e| (e.size, e.is_dir)),
            Some((100_000, false)),
            "{l:?}"
        );
        assert!(find("a/b/c/derin.txt").is_some(), "{l:?}");
        let long = "docs/T\u{fc}rk\u{e7}e uzun dosya ad\u{131}.txt";
        assert_eq!(find(long).is_some(), long_names, "{l:?}");
        assert!(l.iter().all(|e| !e.path.contains(';')), "{l:?}");

        let out = first.parent().unwrap().join("cikti");
        let es = extract(first, &out, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es.files, if long_names { 4 } else { 3 + 1 });
        let docs = fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_lowercase())
            .collect::<Vec<_>>();
        assert!(docs.contains(&"docs".to_string()), "{docs:?}");
        let docs_dir = fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("docs")
            })
            .unwrap();
        let bigf = fs::read_dir(&docs_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("big.bin")
            })
            .unwrap();
        assert_eq!(fs::read(bigf).unwrap(), big);
        // never overwrite
        let es2 = extract(first, &out, &mut |_| {}, &|| false).unwrap();
        assert_eq!(es2.renamed, es.files);
    }

    #[test]
    fn iso_joliet_and_rock_ridge_and_primary() {
        for (joliet, rr, long) in [
            (true, false, true),
            (true, true, true),
            (false, false, false),
        ] {
            let out = tmp("iso");
            let iso = out.join("disk.iso");
            let big = make_iso(&iso, joliet, rr);
            assert!(is_supported(&iso));
            check_iso(&iso, &big, long);
            if joliet && !rr {
                // exact long Unicode name survives
                let l = list(&iso).unwrap();
                assert!(
                    l.iter()
                        .any(|e| e.path == "docs/T\u{fc}rk\u{e7}e uzun dosya ad\u{131}.txt"),
                    "{l:?}"
                );
            }
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn iso_split_volumes() {
        let out = tmp("isosplit");
        let iso = out.join("disk.iso");
        let big = make_iso(&iso, true, false);
        let parts = out.join("p");
        fs::create_dir_all(&parts).unwrap();
        let first = split_into(&iso, &parts, "disk.iso", 3);
        check_iso(&first, &big, true);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn udf_only_image_in_iso_file() {
        use hadris_fs::{Content, Node, Tree};
        use hadris_udf::{UdfId, UdfOptions};
        let out = tmp("udf");
        let mut tree = Tree::new();
        tree.insert(
            "Windows Kurulum/sources/install.wim",
            Node::file(Content::bytes(vec![9u8; 50_000])),
        )
        .unwrap();
        tree.insert("T\u{fc}rk\u{e7}e.txt", Node::file(Content::bytes("udf")))
            .unwrap();
        let o = UdfOptions::default().with_id(UdfId::Volume, "UDFTEST");
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(out.join("w.iso"))
            .unwrap();
        hadris_udf::sync::write(
            hadris_storage::host::FileDevice::new(file).unwrap(),
            &tree,
            &o,
        )
        .unwrap();
        let l = list(&out.join("w.iso")).unwrap();
        assert!(
            l.iter()
                .any(|e| e.path == "Windows Kurulum/sources/install.wim" && e.size == 50_000),
            "{l:?}"
        );
        assert!(l.iter().any(|e| e.path == "T\u{fc}rk\u{e7}e.txt"), "{l:?}");
        let es = extract(&out.join("w.iso"), &out.join("d"), &mut |_| {}, &|| false).unwrap();
        assert_eq!(es.files, 2);
        assert_eq!(
            fs::read(out.join("d/Windows Kurulum/sources/install.wim")).unwrap(),
            vec![9u8; 50_000]
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn iso_garbage_is_an_error() {
        let out = tmp("isobad");
        fs::write(out.join("x.iso"), vec![7u8; 100_000]).unwrap();
        assert!(list(&out.join("x.iso")).is_err());
        let _ = fs::remove_dir_all(&out);
    }

    // ------------------------------------------------------------ editing

    fn make_tar_variant(path: &Path, kind: &str, root: &Path) {
        let items = collect(&[root.to_path_buf()], &[]).unwrap();
        let mut sink = |_: Progress| {};
        let mut ctx = CompressCtx {
            progress: &mut sink,
            cancelled: &|| false,
            done: 0,
            total: 0,
            last_emit: 0,
            was_cancelled: false,
            current: String::new(),
        };
        let f = BufWriter::new(File::create(path).unwrap());
        macro_rules! fill {
            ($w:expr) => {{
                let mut tb = tar::Builder::new($w);
                for i in &items {
                    tar_put(&mut tb, i, &mut ctx).unwrap();
                }
                tb.into_inner().unwrap()
            }};
        }
        match kind {
            "tar" => fill!(f).flush().unwrap(),
            "tar.gz" => fill!(flate2::write::GzEncoder::new(
                f,
                flate2::Compression::new(3)
            ))
            .finish()
            .unwrap()
            .flush()
            .unwrap(),
            "tar.xz" => {
                fill!(lzma_rust2::XzWriter::new(f, lzma_rust2::XzOptions::with_preset(1)).unwrap())
                    .finish()
                    .unwrap()
                    .flush()
                    .unwrap()
            }
            _ => unreachable!(),
        }
    }

    fn paths_of(arch: &Path, opts: &Options) -> Vec<String> {
        let mut v: Vec<String> = list_with(arch, opts)
            .unwrap()
            .into_iter()
            .map(|e| e.path.trim_end_matches('/').to_string())
            .collect();
        v.sort();
        v
    }

    /// Creates an archive from the sample tree (plus an empty file), then exercises add / delete.
    fn edit_roundtrip(name: &str, make: &dyn Fn(&Path, &Path), opts: &Options) {
        let root = make_tree();
        fs::write(root.join("sifir.txt"), b"").unwrap();
        let out = tmp("edit");
        let arch = out.join(name);
        make(&arch, &root);
        assert!(is_editable(&arch), "{name}");
        let before = paths_of(&arch, opts);

        // sources: folder "ek" (x.txt, a.txt), file "b.txt" (collides with proje/sub/b.txt)
        let src = tmp("editsrc");
        fs::create_dir_all(src.join("ek")).unwrap();
        fs::write(src.join("ek/x.txt"), "yeni x").unwrap();
        fs::write(src.join("ek/a.txt"), "yeni a").unwrap();
        fs::write(src.join("b.txt"), "yeni b").unwrap();

        // 1. add into a sub folder; collision gets "(2)"
        let st = add(
            &arch,
            &[src.join("ek"), src.join("b.txt")],
            "proje/sub",
            opts,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(
            (st.added_files, st.added_dirs, st.renamed),
            (3, 1, 1),
            "{st:?}"
        );
        let after = paths_of(&arch, opts);
        for want in [
            "proje/sub/ek",
            "proje/sub/ek/x.txt",
            "proje/sub/ek/a.txt",
            "proje/sub/b (2).txt",
            "proje/sub/b.txt",
            "proje/a.txt",
            "proje/sifir.txt",
        ] {
            assert!(
                after.iter().any(|p| p == want),
                "{name}: {want} yok: {after:?}"
            );
        }
        assert_eq!(after.len(), before.len() + 4, "{name}");
        assert!(!out.join(format!("{name}.part")).exists());

        // 2. adding the same folder again renames the folder, not the files
        let st = add(
            &arch,
            &[src.join("ek")],
            "proje/sub",
            opts,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(st.renamed, 1);
        assert!(
            paths_of(&arch, opts)
                .iter()
                .any(|p| p == "proje/sub/ek (2)/x.txt")
        );

        // 3. add at the root
        add(&arch, &[src.join("b.txt")], "", opts, &mut |_| {}, &|| {
            false
        })
        .unwrap();
        assert!(paths_of(&arch, opts).iter().any(|p| p == "b.txt"));

        // 4. content survives the rewrite
        let dest = out.join("d1");
        extract_with(&arch, &dest, opts, &mut |_| {}, &|| false).unwrap();
        assert_eq!(
            fs::read(dest.join("proje/sub/ek/x.txt")).unwrap(),
            b"yeni x"
        );
        assert_eq!(
            fs::read(dest.join("proje/sub/b (2).txt")).unwrap(),
            b"yeni b"
        );
        assert_eq!(fs::read(dest.join("proje/sub/b.txt")).unwrap(), b"ikinci");
        assert_eq!(
            fs::read(dest.join("proje/big.bin")).unwrap(),
            fs::read(root.join("big.bin")).unwrap()
        );
        assert_eq!(fs::read(dest.join("proje/sifir.txt")).unwrap(), b"");
        assert_eq!(
            fs::read(dest.join("proje/sub/deep/c.txt")).unwrap(),
            "çğüşiö unicode içerik".as_bytes()
        );
        assert!(dest.join("proje/empty").is_dir());

        // 5. delete a folder (everything below) and a file
        let bytes_before = fs::read(&arch).unwrap();
        let st = delete(
            &arch,
            &["proje/sub".into(), "proje/a.txt".into()],
            opts,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert!(st.removed >= 6, "{name}: {st:?}");
        let left = paths_of(&arch, opts);
        assert!(
            !left
                .iter()
                .any(|p| p.starts_with("proje/sub") || p == "proje/a.txt"),
            "{name}: {left:?}"
        );
        assert!(
            left.iter().any(|p| p == "proje/big.bin") && left.iter().any(|p| p == "b.txt"),
            "{name}: {left:?}"
        );
        let dest = out.join("d2");
        extract_with(&arch, &dest, opts, &mut |_| {}, &|| false).unwrap();
        assert!(!dest.join("proje/sub").exists() && !dest.join("proje/a.txt").exists());
        assert_eq!(fs::read(dest.join("proje/big.bin")).unwrap().len(), 700_000);
        assert_ne!(fs::read(&arch).unwrap(), bytes_before);

        // 6. nothing matches: archive untouched, no .part
        let same = fs::read(&arch).unwrap();
        let st = delete(
            &arch,
            &["yok/boyle/bir/yol".into()],
            opts,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(st.removed, 0);
        assert_eq!(fs::read(&arch).unwrap(), same);

        // 7. cancellation keeps the original and leaves no .part
        let e = add(&arch, &[src.join("ek")], "", opts, &mut |_| {}, &|| true).unwrap_err();
        assert!(e.downcast_ref::<Cancelled>().is_some(), "{name}: {e:?}");
        let e = delete(&arch, &["proje".into()], opts, &mut |_| {}, &|| true).unwrap_err();
        assert!(e.downcast_ref::<Cancelled>().is_some(), "{name}: {e:?}");
        assert_eq!(fs::read(&arch).unwrap(), same);
        assert!(!out.join(format!("{name}.part")).exists());
        assert_eq!(
            fs::read_dir(&out)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().path().is_file())
                .count(),
            1
        );

        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&src);
        let _ = fs::remove_dir_all(&out);
    }

    fn make_with(format: Format) -> impl Fn(&Path, &Path) {
        move |arch, root| {
            compress(&[root.to_path_buf()], arch, format, 3, &mut |_| {}, &|| {
                false
            })
            .unwrap();
        }
    }

    #[test]
    fn edit_zip() {
        edit_roundtrip("e.zip", &make_with(Format::Zip), &Options::default());
    }

    #[test]
    fn edit_7z() {
        edit_roundtrip("e.7z", &make_with(Format::SevenZ), &Options::default());
    }

    #[test]
    fn edit_tar_zst() {
        edit_roundtrip("e.tar.zst", &make_with(Format::TarZst), &Options::default());
    }

    /// tar.bz2 (we don't create it): made here with the tar + bzip2 crates, then the same
    /// list / extract / add / delete round trip as the others.
    #[test]
    fn edit_tar_bz2() {
        let make = |arch: &Path, root: &Path| {
            let f = fs::File::create(arch).unwrap();
            let enc = bzip2::write::BzEncoder::new(f, bzip2::Compression::new(6));
            let mut b = tar::Builder::new(enc);
            let name = root.file_name().unwrap().to_string_lossy().into_owned();
            b.append_dir_all(&name, root).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        };
        edit_roundtrip("e.tar.bz2", &make, &Options::default());
    }

    #[test]
    fn single_bz2_file() {
        let d = tmp("bz2one");
        let arch = d.join("not defteri.txt.bz2");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 97) as u8).collect();
        let mut enc = bzip2::write::BzEncoder::new(
            fs::File::create(&arch).unwrap(),
            bzip2::Compression::new(9),
        );
        std::io::Write::write_all(&mut enc, &data).unwrap();
        enc.finish().unwrap();
        assert!(is_supported(&arch));
        let out = d.join("çıktı");
        extract(&arch, &out, &mut |_| {}, &|| false).unwrap();
        assert_eq!(fs::read(out.join("not defteri.txt")).unwrap(), data);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn edit_tar_family() {
        for (name, kind) in [
            ("e.tar", "tar"),
            ("e.tar.gz", "tar.gz"),
            ("e.tar.xz", "tar.xz"),
        ] {
            edit_roundtrip(
                name,
                &|arch, root| make_tar_variant(arch, kind, root),
                &Options::default(),
            );
        }
    }

    #[test]
    fn edit_encrypted_archives_keep_protection() {
        let pw = Options {
            password: Some("edit-pw".into()),
            ..Default::default()
        };
        for (name, format) in [("p.zip", Format::Zip), ("p.7z", Format::SevenZ)] {
            let co = CompressOptions {
                password: Some("edit-pw".into()),
                ..Default::default()
            };
            edit_roundtrip(
                name,
                &|arch, root| {
                    compress_with(
                        &[root.to_path_buf()],
                        arch,
                        format,
                        3,
                        &co,
                        &mut |_| {},
                        &|| false,
                    )
                    .unwrap();
                },
                &pw,
            );

            // protection state survives an edit; wrong password leaves the archive alone
            let root = make_tree();
            let out = tmp("editpw");
            let arch = out.join(name);
            compress_with(&[root.clone()], &arch, format, 3, &co, &mut |_| {}, &|| {
                false
            })
            .unwrap();
            let src = out.join("n.txt");
            fs::write(&src, "gizli ek").unwrap();
            let orig = fs::read(&arch).unwrap();
            let bad = Options {
                password: Some("yanlis".into()),
                ..Default::default()
            };
            if format == Format::SevenZ {
                let e = add(&arch, &[src.clone()], "", &bad, &mut |_| {}, &|| false).unwrap_err();
                assert!(is_pw(&e, PasswordError::Wrong), "{e:?}");
                let e = add(
                    &arch,
                    &[src.clone()],
                    "",
                    &Options::default(),
                    &mut |_| {},
                    &|| false,
                )
                .unwrap_err();
                assert!(is_pw(&e, PasswordError::Required), "{e:?}");
                assert_eq!(fs::read(&arch).unwrap(), orig);
            }
            add(&arch, &[src.clone()], "proje", &pw, &mut |_| {}, &|| false).unwrap();
            assert!(needs_password(&arch).unwrap(), "{name}");
            let dest = out.join("d");
            let e = extract(&arch, &dest, &mut |_| {}, &|| false).unwrap_err();
            assert!(is_pw(&e, PasswordError::Required), "{name}: {e:?}");
            extract_with(&arch, &dest, &pw, &mut |_| {}, &|| false).unwrap();
            assert_eq!(fs::read(dest.join("proje/n.txt")).unwrap(), b"gizli ek");
            assert_eq!(
                fs::read(dest.join("proje/a.txt")).unwrap(),
                b"merhaba dunya"
            );
            let _ = fs::remove_dir_all(root.parent().unwrap());
            let _ = fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn edit_unprotected_archive_stays_unprotected() {
        let root = make_tree();
        let out = tmp("editnopw");
        let pw = Options {
            password: Some("x".into()),
            ..Default::default()
        };
        for (name, format) in [("a.zip", Format::Zip), ("a.7z", Format::SevenZ)] {
            let arch = out.join(name);
            compress(&[root.clone()], &arch, format, 3, &mut |_| {}, &|| false).unwrap();
            add(&arch, &[root.join("a.txt")], "", &pw, &mut |_| {}, &|| {
                false
            })
            .unwrap();
            assert!(!needs_password(&arch).unwrap(), "{name}");
        }
        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn edit_rejects_unsupported_formats() {
        let out = tmp("editno");
        let gz = out.join("not.txt.gz");
        {
            let mut e = flate2::write::GzEncoder::new(
                File::create(&gz).unwrap(),
                flate2::Compression::default(),
            );
            e.write_all(b"x").unwrap();
            e.finish().unwrap();
        }
        fs::write(
            out.join("r.rar"),
            rar::fixture::volume(&[rar::fixture::Item::File("a", b"a")], 0, false),
        )
        .unwrap();
        fs::write(out.join("d.iso"), b"x").unwrap();
        fs::write(out.join("s.zip.001"), b"PK\x03\x04").unwrap();
        let src = out.join("n.txt");
        fs::write(&src, "x").unwrap();
        for f in ["not.txt.gz", "r.rar", "d.iso", "s.zip.001", "yok.docx"] {
            let p = out.join(f);
            assert!(!is_editable(&p), "{f}");
            let e = add(
                &p,
                &[src.clone()],
                "",
                &Options::default(),
                &mut |_| {},
                &|| false,
            )
            .unwrap_err();
            assert!(e.to_string().contains("düzenlenemez"), "{f}: {e}");
            let e = delete(&p, &["a".into()], &Options::default(), &mut |_| {}, &|| {
                false
            })
            .unwrap_err();
            assert!(e.to_string().contains("düzenlenemez"), "{f}: {e}");
        }
        assert!(
            is_editable(Path::new("x.zip"))
                && is_editable(Path::new("x.TAR.XZ"))
                && is_editable(Path::new("x.7z"))
        );
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn edit_never_adds_archive_to_itself() {
        let root = make_tree();
        let arch = root.join("kendi.zip");
        compress(
            &[root.join("a.txt")],
            &arch,
            Format::Zip,
            3,
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        // adding the folder that contains the archive must skip the archive itself
        add(
            &arch,
            &[root.clone()],
            "",
            &Options::default(),
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        let l = paths_of(&arch, &Options::default());
        assert!(!l.iter().any(|p| p.ends_with("kendi.zip")), "{l:?}");
        assert!(l.iter().any(|p| p == "proje/sub/b.txt"), "{l:?}");
        let _ = fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn formats_listed() {
        assert!(formats().contains(&"7z") && formats().contains(&"tar.zst"));
        assert!(is_supported(Path::new("a.TAR.GZ")) && !is_supported(Path::new("a.docx")));
        for zip in ["burp.jar", "app.APK", "pkg.1.0.nupkg", "ext.vsix"] {
            assert_eq!(kind_of(Path::new(zip)), Some(Kind::Zip), "{zip}");
        }
    }

    #[test]
    fn atomic_rfpart_extraction_respects_conflict_policy_and_never_leaves_partials() {
        let root = make_tree();
        let arch = root.join("safe.zip");
        compress(
            &[root.join("a.txt")],
            &arch,
            Format::Zip,
            3,
            &mut |_| {},
            &|| false,
        )
        .unwrap();

        let out = tmp("rfpart-conflict");
        let existing = out.join("a.txt");
        fs::write(&existing, b"EXISTING-DO-NOT-CLOBBER").unwrap();

        // 1. Default / KeepBoth uses non-replacing rename: original untouched, new copy numbered.
        let stats = extract_with(&arch, &out, &Options::default(), &mut |_| {}, &|| false).unwrap();
        assert_eq!(stats.files, 1);
        assert_eq!(stats.renamed, 1);
        assert_eq!(fs::read(&existing).unwrap(), b"EXISTING-DO-NOT-CLOBBER");
        // No leftover `.rfpart` staging files.
        let leftover: Vec<_> = fs::read_dir(&out)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rfpart"))
            .collect();
        assert!(leftover.is_empty(), "leftover .rfpart files: {leftover:?}");

        // 2. Explicit Overwrite (`Taken::Replace`) replaces file cleanly.
        let mut opts = Options::default();
        opts.taken.insert(PathBuf::from("a.txt"), Taken::Replace);
        let stats2 = extract_with(&arch, &out, &opts, &mut |_| {}, &|| false).unwrap();
        assert_eq!(stats2.files, 1);
        assert_eq!(
            fs::read(&existing).unwrap(),
            fs::read(root.join("a.txt")).unwrap()
        );

        // 3. Explicit Overwrite refuses to replace a directory that unexpectedly appeared at `wanted`.
        let out_dir_clash = tmp("rfpart-dir-clash");
        fs::create_dir_all(out_dir_clash.join("a.txt")).unwrap();
        let mut opts_dir = Options::default();
        opts_dir
            .taken
            .insert(PathBuf::from("a.txt"), Taken::Replace);
        assert!(extract_with(&arch, &out_dir_clash, &opts_dir, &mut |_| {}, &|| false).is_err());
        assert!(out_dir_clash.join("a.txt").is_dir());

        let _ = fs::remove_dir_all(root.parent().unwrap());
        let _ = fs::remove_dir_all(&out);
        let _ = fs::remove_dir_all(&out_dir_clash);
    }

    #[test]
    fn parwrite_and_ratio_cap_behave_safely() {
        let dir = tmp("parwrite-rfpart");
        let existing = dir.join("keep.txt");
        fs::write(&existing, b"KEEP-ORIGINAL").unwrap();
        let made = std::sync::Mutex::new(HashSet::new());
        let renamed = parwrite::write_new(&existing, b"NEW-CONTENT", None, &made, None).unwrap();
        assert!(renamed, "parwrite must not overwrite existing target");
        assert_eq!(fs::read(&existing).unwrap(), b"KEEP-ORIGINAL");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rfpart"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "parwrite left .rfpart files: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&dir);

        // Ratio cap triggers when > 64 MiB AND > 1024:1 expansion with no explicit max_bytes.
        assert!(!exceeds_stream_caps(64 << 20, u64::MAX, 1024, false));
        assert!(exceeds_stream_caps((64 << 20) + 1, u64::MAX, 1024, false));
        assert!(!exceeds_stream_caps((64 << 20) + 1, u64::MAX, 1024, true));
        assert!(exceeds_stream_caps(100, 99, 0, true));
    }

    #[test]
    fn a09_put_over_checks_identity_restores_readonly_and_warns_on_large_zone_id() {
        let dir = tmp("a09-overwrite");
        let target = dir.join("target.txt");
        fs::write(&target, b"OLD-TARGET").unwrap();
        let orig_id = capture_regular_file_id(&target).unwrap().unwrap();

        // 1. Target swapped to a different inode -> commit MUST fail and preserve substitute!
        fs::remove_file(&target).unwrap();
        fs::write(&target, b"SWAPPED-TARGET").unwrap();
        let staged = dir.join(".target.rfpart");
        fs::write(&staged, b"NEW-ARCHIVE-DATA").unwrap();
        let err = commit_staged_rfpart_checked(&staged, &target, true, Some(orig_id), None)
            .expect_err("swapped overwrite target must be rejected");
        assert!(err.to_string().contains("changed identity"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), b"SWAPPED-TARGET");
        assert!(!staged.exists(), ".rfpart must be cleaned up on failure");

        // 2. Read-only target where replacement fails (staging locked / missing) -> READONLY restored!
        let ro_target = dir.join("ro.txt");
        fs::write(&ro_target, b"READONLY-DATA").unwrap();
        let mut perms = fs::metadata(&ro_target).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_target, perms).unwrap();
        let ro_id = capture_regular_file_id(&ro_target).unwrap().unwrap();
        let missing_stage = dir.join(".missing.rfpart");
        assert!(put_over_checked(&missing_stage, &ro_target, Some(ro_id)).is_err());
        assert!(
            fs::metadata(&ro_target).unwrap().permissions().readonly(),
            "READONLY attribute MUST be restored when overwrite replace fails"
        );
        let mut p_clear = fs::metadata(&ro_target).unwrap().permissions();
        p_clear.set_readonly(false);
        let _ = fs::set_permissions(&ro_target, p_clear);

        // 3. Oversized > 64 KiB Zone.Identifier emits explicit metadata warning instead of silently dropping!
        #[cfg(windows)]
        {
            let _ = drain_metadata_warnings();
            let arch = dir.join("bigzone.zip");
            fs::write(&arch, b"dummy").unwrap();
            let mut ads = arch.as_os_str().to_owned();
            ads.push(":Zone.Identifier:$DATA");
            fs::write(Path::new(&ads), vec![b'Z'; 70 * 1024]).unwrap();
            assert!(read_zone_identifier(&arch).is_none());
            let warns = drain_metadata_warnings();
            assert!(
                warns.iter().any(|w| w.contains("exceeded 64 KiB")),
                "{warns:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a03_rar_tracked_repo_fixtures_via_rarchive() {
        let base = archive_test_data("tests/data");
        let solid = base.join("volumes/vol-solid.rar");
        if !solid.exists() {
            eprintln!("[SKIPPED_TRACKED_FIXTURE: {}]", solid.display());
            return;
        }
        let listed = list(&solid).expect("tracked solid RAR must list cleanly");
        assert!(!listed.is_empty(), "tracked solid RAR must contain entries");
        let enc = base.join("rar4-enc.rar");
        assert!(enc.exists(), "tracked encrypted RAR fixture must exist");
        let enc_entries = list(&enc).expect("non-header-encrypted RAR4 fixture lists entries");
        assert!(
            !enc_entries.is_empty() && enc_entries.iter().all(|e| e.encrypted),
            "every entry in rar4-enc.rar must report encrypted=true: {enc_entries:?}"
        );
        let tmp_dir = std::env::temp_dir().join(format!("rf-rar4-enc-a03-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let err = extract(&enc, &tmp_dir, &mut |_| {}, &|| false).unwrap_err();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(
            err.downcast_ref::<PasswordError>().is_some()
                || err.to_string().to_lowercase().contains("parola")
                || err.to_string().to_lowercase().contains("password"),
            "unexpected error for encrypted rar4 fixture: {err:?}"
        );
    }

    #[test]
    fn tar_small_file_honors_taken_as_rename() {
        let root = tmp("tar-taken-as");
        let src = root.join("src");
        let dest = root.join("dest");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::write(src.join("note.txt"), b"from-tar").unwrap();

        let archive = root.join("bundle.tar");
        compress(
            &[src.join("note.txt")],
            &archive,
            Format::Tar,
            0,
            &mut |_| {},
            &|| false,
        )
        .unwrap();

        fs::write(dest.join("note.txt"), b"keep-existing").unwrap();
        let mut opts = Options::default();
        opts.taken.insert(
            PathBuf::from("note.txt"),
            Taken::As("renamed-note.txt".into()),
        );
        extract_with(&archive, &dest, &opts, &mut |_| {}, &|| false).unwrap();

        assert_eq!(fs::read(dest.join("note.txt")).unwrap(), b"keep-existing");
        assert_eq!(
            fs::read(dest.join("renamed-note.txt")).unwrap(),
            b"from-tar"
        );
        assert!(!dest.join("note (2).txt").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn compress_with_preserves_raced_destination_and_cleans_part() {
        let root = tmp("compress-race");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha-payload").unwrap();

        let target = root.join("out.zip");
        let mut raced = false;
        let stats = compress_with(
            &[src.join("a.txt")],
            &target,
            Format::Zip,
            1,
            &CompressOptions::default(),
            &mut |_| {
                if !raced {
                    raced = true;
                    // Simulate another process creating `out.zip` while compression is in flight.
                    fs::write(&target, b"PREEXISTING-SENTINEL").unwrap();
                }
            },
            &|| false,
        )
        .unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"PREEXISTING-SENTINEL");
        assert_ne!(stats.path, target);
        assert!(stats.path.exists());
        assert!(!root.join("out.zip.part").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn edit_rewrite_preserves_unrelated_part_file_and_updates_archive() {
        let root = tmp("edit-part");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"one").unwrap();
        fs::write(src.join("b.txt"), b"two").unwrap();

        let archive = root.join("work.zip");
        compress(
            &[src.join("a.txt"), src.join("b.txt")],
            &archive,
            Format::Zip,
            1,
            &mut |_| {},
            &|| false,
        )
        .unwrap();

        let unrelated_part = root.join("work.zip.part");
        fs::write(&unrelated_part, b"keep-me").unwrap();

        edit::delete(
            &archive,
            &["a.txt".into()],
            &Options::default(),
            &mut |_| {},
            &|| false,
        )
        .unwrap();

        assert_eq!(fs::read(&unrelated_part).unwrap(), b"keep-me");
        let names: Vec<String> = list(&archive).unwrap().into_iter().map(|e| e.path).collect();
        assert_eq!(names, ["b.txt"]);
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod a09_v3_tests {
    use super::*;

    fn set_fault(f: Option<Box<dyn FnMut(ArchiveReplaceFault) -> io::Result<()>>>) {
        ARCHIVE_REPLACE_FAULT_HOOK.with(|slot| *slot.borrow_mut() = f);
    }

    #[cfg(windows)]
    fn attrs_of(p: &Path) -> u32 {
        use std::os::windows::fs::MetadataExt;
        fs::metadata(p).unwrap().file_attributes()
    }

    #[cfg(windows)]
    fn set_attrs(p: &Path, attrs: u32) {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, SetFileAttributesW};
        use windows::core::PCWSTR;
        let w: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            SetFileAttributesW(PCWSTR(w.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(attrs)).unwrap();
        }
    }

    #[test]
    fn a09_v3_readonly_hidden_preserved_and_rollback_and_crash_recovery() {
        let root = std::env::temp_dir().join(format!("rf-a09-v3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rec = root.join("Recovery");
        fs::create_dir_all(&rec).unwrap();

        #[cfg(windows)]
        {
            const RO: u32 = 0x01;
            const HIDDEN: u32 = 0x02;
            const ARCHIVE: u32 = 0x20;
            let orig = root.join("secret_ro_hidden.txt");
            fs::write(&orig, b"ORIGINAL-RO-HIDDEN").unwrap();
            set_attrs(&orig, RO | HIDDEN | ARCHIVE);
            let orig_id = capture_regular_file_id(&orig).unwrap().unwrap();
            let part = root.join(".secret.rfpart");
            fs::write(&part, b"NEW-CONTENT").unwrap();
            let warns: WarningLog = Default::default();

            // 1. Publication failure rolls back byte-identical original AND preserves HIDDEN + READONLY!
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::PublishFails {
                    Err(io::Error::other("injected publish failure"))
                } else {
                    Ok(())
                }
            })));
            let err = put_over_with_recovery(&part, &orig, Some(orig_id), Some(&rec), Some(&warns))
                .unwrap_err();
            set_fault(None);
            assert!(err.to_string().contains("original restored"), "{err}");
            assert_eq!(fs::read(&orig).unwrap(), b"ORIGINAL-RO-HIDDEN");
            let after_attrs = attrs_of(&orig);
            assert_ne!(
                after_attrs & RO,
                0,
                "READONLY must be restored: {after_attrs:#x}"
            );
            assert_ne!(
                after_attrs & HIDDEN,
                0,
                "HIDDEN must NOT be wiped by .max(NORMAL): {after_attrs:#x}"
            );
            assert!(
                list_pending_archive_replacements(&rec).is_empty(),
                "clean rollback removes .rfaside.rec"
            );

            // 2. AttrRestoreFails surfaces explicit warning/error and keeps recovery record.
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::PublishFails
                    || pt == ArchiveReplaceFault::AttrRestoreFails
                {
                    Err(io::Error::other("injected fault"))
                } else {
                    Ok(())
                }
            })));
            let err2 =
                put_over_with_recovery(&part, &orig, Some(orig_id), Some(&rec), Some(&warns))
                    .unwrap_err();
            set_fault(None);
            assert!(err2.to_string().contains("restoring attributes"), "{err2}");
            assert!(!warns.lock().unwrap().is_empty());
            for r in list_pending_archive_replacements(&rec) {
                let _ = fs::remove_file(r);
            }
            set_attrs(&orig, RO | HIDDEN | ARCHIVE);

            // 3. Simulated crash after moving original to `.rfaside` -> idempotent recovery restores!
            let orig_id2 = capture_regular_file_id(&orig).unwrap().unwrap();
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::AfterMoveAsideBeforePublish {
                    Err(io::Error::other("simulated power loss"))
                } else {
                    Ok(())
                }
            })));
            assert!(
                put_over_with_recovery(&part, &orig, Some(orig_id2), Some(&rec), Some(&warns))
                    .is_err()
            );
            set_fault(None);
            assert!(!orig.exists());
            assert_eq!(list_pending_archive_replacements(&rec).len(), 1);
            // If an unrelated file occupies `orig` during recovery, BOTH are preserved!
            fs::write(&orig, b"UNRELATED-RACER").unwrap();
            let rec_conf = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_conf.conflicts, 1);
            assert_eq!(rec_conf.retained_records, 1);
            assert_eq!(fs::read(&orig).unwrap(), b"UNRELATED-RACER");
            // Remove unrelated racer -> recovery restores original + attributes, repeated run is no-op!
            fs::remove_file(&orig).unwrap();
            let rec_ok = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_ok.restored, 1, "{rec_ok:?}");
            assert_eq!(fs::read(&orig).unwrap(), b"ORIGINAL-RO-HIDDEN");
            assert_ne!(attrs_of(&orig) & HIDDEN, 0);
            assert_ne!(attrs_of(&orig) & RO, 0);
            let rec_noop = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_noop.restored, 0);
            assert_eq!(rec_noop.retained_records, 0);
            set_attrs(&orig, ARCHIVE);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let orig = root.join("secret_ro_unix.txt");
            fs::write(&orig, b"ORIGINAL-RO-UNIX").unwrap();
            fs::set_permissions(&orig, fs::Permissions::from_mode(0o440)).unwrap();
            let orig_id = capture_regular_file_id(&orig).unwrap().unwrap();
            let part = root.join(".secret.rfpart");
            fs::write(&part, b"NEW-CONTENT").unwrap();
            let warns: WarningLog = Default::default();

            // 1. Publication failure rolls back byte-identical original AND preserves exact POSIX mode 0o440!
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::PublishFails {
                    Err(io::Error::other("injected publish failure"))
                } else {
                    Ok(())
                }
            })));
            let err = put_over_with_recovery(&part, &orig, Some(orig_id), Some(&rec), Some(&warns))
                .unwrap_err();
            set_fault(None);
            assert!(err.to_string().contains("original restored"), "{err}");
            assert_eq!(fs::read(&orig).unwrap(), b"ORIGINAL-RO-UNIX");
            assert_eq!(
                fs::metadata(&orig).unwrap().mode() & 0o7777,
                0o440,
                "POSIX readonly mode bits must be restored intact"
            );
            assert!(
                list_pending_archive_replacements(&rec).is_empty(),
                "clean rollback removes .rfaside.rec"
            );

            // 2. AttrRestoreFails surfaces explicit warning/error and keeps recovery record.
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::PublishFails
                    || pt == ArchiveReplaceFault::AttrRestoreFails
                {
                    Err(io::Error::other("injected fault"))
                } else {
                    Ok(())
                }
            })));
            let err2 =
                put_over_with_recovery(&part, &orig, Some(orig_id), Some(&rec), Some(&warns))
                    .unwrap_err();
            set_fault(None);
            assert!(err2.to_string().contains("restoring attributes"), "{err2}");
            assert!(!warns.lock().unwrap().is_empty());
            for r in list_pending_archive_replacements(&rec) {
                let _ = fs::remove_file(r);
            }
            fs::set_permissions(&orig, fs::Permissions::from_mode(0o440)).unwrap();

            // 3. Simulated crash after moving original to `.rfaside` -> idempotent recovery restores!
            let orig_id2 = capture_regular_file_id(&orig).unwrap().unwrap();
            set_fault(Some(Box::new(|pt| {
                if pt == ArchiveReplaceFault::AfterMoveAsideBeforePublish {
                    Err(io::Error::other("simulated power loss"))
                } else {
                    Ok(())
                }
            })));
            assert!(
                put_over_with_recovery(&part, &orig, Some(orig_id2), Some(&rec), Some(&warns))
                    .is_err()
            );
            set_fault(None);
            assert!(!orig.exists());
            assert_eq!(list_pending_archive_replacements(&rec).len(), 1);
            // Unrelated occupant during recovery -> BOTH preserved!
            fs::write(&orig, b"UNRELATED-RACER").unwrap();
            let rec_conf = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_conf.conflicts, 1);
            assert_eq!(rec_conf.retained_records, 1);
            assert_eq!(fs::read(&orig).unwrap(), b"UNRELATED-RACER");
            // Remove unrelated racer -> recovery restores original + exact 0o440 mode, repeat is no-op!
            fs::remove_file(&orig).unwrap();
            let rec_ok = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_ok.restored, 1, "{rec_ok:?}");
            assert_eq!(fs::read(&orig).unwrap(), b"ORIGINAL-RO-UNIX");
            assert_eq!(fs::metadata(&orig).unwrap().mode() & 0o7777, 0o440);
            let rec_noop = recover_archive_replacements_in_dir(&rec);
            assert_eq!(rec_noop.restored, 0);
            assert_eq!(rec_noop.retained_records, 0);
            fs::set_permissions(&orig, fs::Permissions::from_mode(0o644)).unwrap();
        }

        // 4. Disappeared target after approval MUST fail!
        let vanished = root.join("vanished.txt");
        let vp = root.join(".v.rfpart");
        fs::write(&vp, b"X").unwrap();
        assert!(put_over_with_recovery(&vp, &vanished, Some((1, 2, 3)), Some(&rec), None).is_err());
        assert!(!vanished.exists());

        // 5. Concurrent job-scoped metadata warning isolation (zero cross-job leakage!).
        let w1: WarningLog = Default::default();
        let w2: WarningLog = Default::default();
        let (wc1, wc2) = (w1.clone(), w2.clone());
        let t1 = std::thread::spawn(move || {
            record_metadata_warning_to(Some(&wc1), "JOB1-ADS-FAIL".into());
        });
        let t2 = std::thread::spawn(move || {
            record_metadata_warning_to(Some(&wc2), "JOB2-ADS-FAIL".into());
        });
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(w1.lock().unwrap().as_slice(), ["JOB1-ADS-FAIL"]);
        assert_eq!(w2.lock().unwrap().as_slice(), ["JOB2-ADS-FAIL"]);

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod redteam_tests {
    use super::*;

    fn rt_tmp(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join("rf-archive-tests").join(format!(
            "redteam-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn redteam_path_traversal_all_vectors_and_extractors() {
        // 1. Every hostile escape vector must be rejected by `sanitize()`.
        for hostile in [
            "../evil.txt",
            "..\\evil.txt",
            "foo/..\\bar",
            "foo\\../bar",
            "/etc/passwd",
            "\\windows\\win.ini",
            "C:\\evil.txt",
            "C:/evil.txt",
            "C:",
            "./C:/evil.txt",
            "./C:\\evil.txt",
            ".//./C:/evil.txt",
            "C:..",
            "C:../evil.txt",
            "C:..\\evil.txt",
            "C:.",
            "C:./evil.txt",
            "\\\\server\\share\\x.txt",
            "\\\\?\\C:\\evil.txt",
            "\\??\\C:\\evil.txt",
            "a\0b.txt",
            "dir/a\0b/c.txt",
            "a/.. /b",
            "a/.../b",
            "a/   /b",
        ] {
            assert!(
                sanitize(hostile).is_err(),
                "expected sanitize() to reject hostile vector {hostile:?}"
            );
        }

        // 2. Windows reserved devices (including COM0/LPT0, superscripts, space before dot) and ADS
        //    are safely neutralized without leaving colons or bare device names.
        for (input, forbidden_stem) in [
            ("CON", "CON"),
            ("PRN", "PRN"),
            ("AUX", "AUX"),
            ("NUL", "NUL"),
            ("CON.txt", "CON"),
            ("CON .txt", "CON"),
            ("COM0", "COM0"),
            ("COM1.bin", "COM1"),
            ("COM9", "COM9"),
            ("LPT0", "LPT0"),
            ("LPT1.log", "LPT1"),
            ("LPT9", "LPT9"),
            ("COM¹", "COM¹"),
            ("COM².txt", "COM²"),
            ("COM³", "COM³"),
            ("LPT¹", "LPT¹"),
            ("LPT²", "LPT²"),
            ("LPT³.dat", "LPT³"),
        ] {
            let clean = sanitize(input).unwrap().unwrap();
            let s = clean.to_string_lossy();
            let stem = s.split('.').next().unwrap().trim_end_matches(' ');
            assert!(
                !stem.eq_ignore_ascii_case(forbidden_stem),
                "device name {input:?} was not neutralized: got {s:?}"
            );
        }
        let ads = sanitize("file:stream").unwrap().unwrap();
        assert!(!ads.to_string_lossy().contains(':'));
        let drive_rel = sanitize("C:foo").unwrap().unwrap();
        assert_eq!(drive_rel, PathBuf::from("C_foo"));

        // 3. `single_root`, `smart_dest`, `safe_archive_stem`, `smart_extract_dir`, and `own_dir`
        //    never escape parent directories on hostile archive names or entries.
        let mk_entry = |p: &str| ArchiveEntry {
            path: p.into(),
            size: 1,
            packed: 0,
            is_dir: false,
            modified_ms: 0,
            encrypted: false,
        };
        assert_eq!(single_root(&[mk_entry("../evil/a.txt")]), None);
        assert_eq!(single_root(&[mk_entry("C:/Windows/a.txt")]), None);
        assert_eq!(single_root(&[mk_entry(".../a.txt")]), None);
        assert_eq!(single_root(&[mk_entry("bad\0root/a.txt")]), None);

        let base = rt_tmp("stem-escape");
        let into = base.join("into");
        fs::create_dir_all(&into).unwrap();
        for bad_arch in ["...zip", "..zip", "....tar.gz", "CON.zip"] {
            let arch_path = base.join(bad_arch);
            let extract_dir = smart_extract_dir(&arch_path);
            assert!(
                extract_dir.starts_with(&base) && extract_dir != base,
                "smart_extract_dir escaped for {bad_arch}: {}",
                extract_dir.display()
            );
            let (_, smart_out) = smart_dest(&arch_path, &into, &[mk_entry("../evil/a.txt")]);
            assert!(
                smart_out.starts_with(&into) && smart_out != into,
                "smart_dest escaped for {bad_arch}: {}",
                smart_out.display()
            );
        }

        // 4. End-to-end TAR-slip and 7z-slip extraction tests: nothing written outside `dest`.
        let tar_slip = base.join("slip.tar");
        {
            let mut tb = tar::Builder::new(File::create(&tar_slip).unwrap());
            let mut h = tar::Header::new_gnu();
            let raw_name = b"../tar_pwned.txt";
            h.as_old_mut().name[..raw_name.len()].copy_from_slice(raw_name);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(3);
            h.set_mode(0o644);
            h.set_cksum();
            tb.append(&h, &b"pwn"[..]).unwrap();
            tb.finish().unwrap();
        }
        let dest_tar = base.join("dest_tar");
        assert!(extract(&tar_slip, &dest_tar, &mut |_| {}, &|| false).is_err());
        assert!(!base.join("tar_pwned.txt").exists());

        let sz_slip = base.join("slip.7z");
        {
            let mut sw = sevenz_rust2::ArchiveWriter::create(&sz_slip).unwrap();
            sw.push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("sub/../../7z_pwned.txt"),
                Some(&b"pwn"[..]),
            )
            .unwrap();
            sw.finish().unwrap();
        }
        let dest_7z = base.join("dest_7z");
        assert!(extract(&sz_slip, &dest_7z, &mut |_| {}, &|| false).is_err());
        assert!(!base.join("7z_pwned.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn redteam_two_stage_symlink_attack_zip_tar_7z() {
        let base = rt_tmp("two-stage");
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();

        // 1. Two-stage ZIP symlink attack: authentic Unix symlink `sub -> <outside>` then `sub/pwned.txt`.
        let zip_path = base.join("twostage.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&zip_path).unwrap());
            zw.add_symlink(
                "sub",
                outside.to_string_lossy(),
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            let file_opts = zip::write::SimpleFileOptions::default().unix_permissions(0o644);
            zw.start_file("sub/pwned.txt", file_opts).unwrap();
            zw.write_all(b"escaped?").unwrap();
            zw.finish().unwrap();
        }
        let dest_zip = base.join("dest_zip");
        let st_zip = extract(&zip_path, &dest_zip, &mut |_| {}, &|| false).unwrap();
        assert_eq!(st_zip.skipped, 1, "ZIP symlink member must be skipped");
        assert!(!outside.join("pwned.txt").exists());
        assert_eq!(
            fs::read(dest_zip.join("sub").join("pwned.txt")).unwrap(),
            b"escaped?"
        );

        // 2. Two-stage TAR symlink + hardlink + FIFO attack.
        let tar_path = base.join("twostage.tar");
        {
            let mut tb = tar::Builder::new(File::create(&tar_path).unwrap());
            let mut h_sym = tar::Header::new_gnu();
            h_sym.set_entry_type(tar::EntryType::Symlink);
            h_sym.set_size(0);
            h_sym.set_mode(0o777);
            tb.append_link(&mut h_sym, "sub", &outside).unwrap();

            let mut h_hard = tar::Header::new_gnu();
            h_hard.set_entry_type(tar::EntryType::Link);
            h_hard.set_size(0);
            h_hard.set_mode(0o644);
            tb.append_link(&mut h_hard, "hard.txt", outside.join("victim.txt"))
                .unwrap();

            let mut h_fifo = tar::Header::new_gnu();
            h_fifo.set_entry_type(tar::EntryType::Fifo);
            h_fifo.set_size(0);
            h_fifo.set_mode(0o644);
            tb.append_data(&mut h_fifo, "pipe.fifo", io::empty())
                .unwrap();

            let mut h_file = tar::Header::new_gnu();
            h_file.set_entry_type(tar::EntryType::Regular);
            h_file.set_size(4);
            h_file.set_mode(0o644);
            tb.append_data(&mut h_file, "sub/pwned.txt", &b"safe"[..])
                .unwrap();
            tb.finish().unwrap();
        }
        let dest_tar = base.join("dest_tar");
        let st_tar = extract(&tar_path, &dest_tar, &mut |_| {}, &|| false).unwrap();
        assert_eq!(st_tar.skipped, 3, "symlink + hardlink + FIFO must be skipped");
        assert!(!outside.join("pwned.txt").exists());
        assert!(!dest_tar.join("hard.txt").exists());
        assert!(!dest_tar.join("pipe.fifo").exists());
        assert_eq!(
            fs::read(dest_tar.join("sub").join("pwned.txt")).unwrap(),
            b"safe"
        );

        // 3. 7z POSIX symlink (S_IFLNK in upper 16 bits without Windows REPARSE_POINT) skipped!
        let sz_path = base.join("posix_link.7z");
        {
            let mut sw = sevenz_rust2::ArchiveWriter::create(&sz_path).unwrap();
            let mut link_entry = sevenz_rust2::ArchiveEntry::new_file("sub");
            link_entry.has_windows_attributes = true;
            link_entry.windows_attributes = (0o120_777u32 << 16) | 0x8000;
            sw.push_archive_entry(link_entry, Some(outside.to_string_lossy().as_bytes()))
                .unwrap();
            sw.push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("sub/inside.txt"),
                Some(&b"safe7z"[..]),
            )
            .unwrap();
            sw.finish().unwrap();
        }
        let dest_7z = base.join("dest_7z");
        let st_7z = extract(&sz_path, &dest_7z, &mut |_| {}, &|| false).unwrap();
        assert_eq!(st_7z.skipped, 1, "7z POSIX symlink must be skipped");
        assert!(!outside.join("inside.txt").exists());
        assert_eq!(
            fs::read(dest_7z.join("sub").join("inside.txt")).unwrap(),
            b"safe7z"
        );

        // 4. Direct confined directory creation rejects pre-existing intermediate symlink!
        #[cfg(unix)]
        {
            let dest_conf = base.join("confined");
            fs::create_dir_all(&dest_conf).unwrap();
            std::os::unix::fs::symlink(&outside, dest_conf.join("hop")).unwrap();
            assert!(
                create_dir_all_confined(&dest_conf, &dest_conf.join("hop/nested")).is_err(),
                "create_dir_all_confined MUST reject symlink hop inside dest"
            );
            assert!(!outside.join("nested").exists());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn redteam_atomic_noreplace_race_and_special_targets() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Barrier};

        let base = rt_tmp("atomic-unix");

        // 1. Both native `rename_new` (SYS_renameat2) and `rename_noreplace_fallback` refuse
        //    existing regular files, directories, live symlinks, and DANGLING symlinks.
        let existing = base.join("existing.txt");
        fs::write(&existing, b"KEEP").unwrap();
        let existing_dir = base.join("existing_dir");
        fs::create_dir_all(&existing_dir).unwrap();
        let live_sym = base.join("live_sym");
        std::os::unix::fs::symlink(&existing, &live_sym).unwrap();
        let dangling_sym = base.join("dangling_sym");
        std::os::unix::fs::symlink(base.join("does_not_exist"), &dangling_sym).unwrap();

        for (label, fn_under_test) in [
            ("rename_new", rename_new as fn(&Path, &Path) -> io::Result<()>),
            ("fallback", posix_fs::rename_noreplace_fallback as fn(&Path, &Path) -> io::Result<()>),
        ] {
            for target in [&existing, &existing_dir, &live_sym, &dangling_sym] {
                let src = base.join(format!("src-{label}.tmp"));
                fs::write(&src, b"CLOBBER").unwrap();
                let err = fn_under_test(&src, target).expect_err("must not overwrite");
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::AlreadyExists,
                    "{label} against {}: {err}",
                    target.display()
                );
                assert!(src.exists(), "source must remain intact on EEXIST");
                fs::remove_file(&src).unwrap();
            }
            assert_eq!(fs::read(&existing).unwrap(), b"KEEP");
            assert!(fs::symlink_metadata(&dangling_sym).unwrap().file_type().is_symlink());
            assert!(!base.join("does_not_exist").exists());
        }

        // 2. Concurrent race test: 16 threads race `rename_new` to the SAME target -> EXACTLY 1 wins!
        let n_threads = 16usize;
        let race_target = Arc::new(base.join("race_winner.txt"));
        let barrier = Arc::new(Barrier::new(n_threads));
        let mut handles = Vec::new();
        for i in 0..n_threads {
            let src = base.join(format!("racer-{i}.tmp"));
            fs::write(&src, format!("racer-{i}")).unwrap();
            let target = race_target.clone();
            let bar = barrier.clone();
            handles.push(std::thread::spawn(move || {
                bar.wait();
                match rename_new(&src, &target) {
                    Ok(()) => true,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        let _ = fs::remove_file(&src);
                        false
                    }
                    Err(e) => panic!("unexpected rename_new error: {e}"),
                }
            }));
        }
        let winners: usize = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&won| won)
            .count();
        assert_eq!(winners, 1, "atomic RENAME_NOREPLACE must yield exactly 1 winner");
        assert!(race_target.exists());

        // 3. `capture_regular_file_id` rejects symlinks (live & dangling), dirs, and FIFOs (non-blocking),
        //    and inspects both 0o444 and 0o000 regular files cleanly.
        assert!(capture_regular_file_id(&live_sym).is_err());
        assert!(capture_regular_file_id(&dangling_sym).is_err());
        assert!(capture_regular_file_id(&existing_dir).is_err());
        assert_eq!(capture_regular_file_id(&base.join("absent.txt")).unwrap(), None);

        let fifo = base.join("id.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            capture_regular_file_id(&fifo).is_err(),
            "capture_regular_file_id must reject FIFO immediately without hanging"
        );

        let zero_mode = base.join("mode000.txt");
        fs::write(&zero_mode, b"secret").unwrap();
        fs::set_permissions(&zero_mode, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            capture_regular_file_id(&zero_mode).unwrap().is_some(),
            "Linux O_PATH|O_NOFOLLOW should capture identity even on 0o000 regular files"
        );
        fs::set_permissions(&zero_mode, fs::Permissions::from_mode(0o644)).unwrap();

        // 4. `put_over_with_recovery` refuses unapproved overwrite, symlink/dir/FIFO targets, and
        //    symlink staged `.rfpart`, and retains corrupt/symlink `.rfaside.rec` records safely.
        let rec_dir = base.join("rec");
        fs::create_dir_all(&rec_dir).unwrap();
        let staged = base.join(".ok.rfpart");
        fs::write(&staged, b"NEW").unwrap();
        assert!(put_over_with_recovery(&staged, &existing, None, Some(&rec_dir), None).is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"KEEP");
        assert!(put_over_with_recovery(&staged, &live_sym, Some((1, 2, 3)), Some(&rec_dir), None).is_err());
        assert!(put_over_with_recovery(&staged, &existing_dir, Some((1, 2, 3)), Some(&rec_dir), None).is_err());
        assert!(put_over_with_recovery(&staged, &fifo, Some((1, 2, 3)), Some(&rec_dir), None).is_err());
        assert!(put_over_with_recovery(&live_sym, &existing, capture_regular_file_id(&existing).unwrap(), Some(&rec_dir), None).is_err());

        // Corrupt CRC record and rogue symlink/FIFO record in `rec_dir` must be retained / rejected safely.
        fs::write(rec_dir.join("bad.rfaside.rec"), b"deadbeef\tR\tcorrupt\n").unwrap();
        std::os::unix::fs::symlink(&existing, rec_dir.join("sym.rfaside.rec")).unwrap();
        let fifo_rec = rec_dir.join("fifo.rfaside.rec");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo_rec)
                .status()
                .unwrap()
                .success()
        );
        let outcome = recover_archive_replacements_in_dir(&rec_dir);
        assert_eq!(outcome.retained_records, 3);
        assert_eq!(outcome.restored, 0);
        assert_eq!(outcome.errors.len(), 3);

        // Superseded backup cleanup when `wanted` already holds `part_id`:
        let rec_sup = base.join("rec_sup");
        fs::create_dir_all(&rec_sup).unwrap();
        let sup_wanted = base.join("sup_wanted.txt");
        let sup_aside = base.join(".sup_wanted.rfaside");
        let sup_part = base.join(".sup_wanted.rfpart");
        fs::write(&sup_wanted, b"ALREADY-PUBLISHED").unwrap();
        fs::write(&sup_aside, b"OLD-BACKUP").unwrap();
        let wid = capture_regular_file_id(&sup_wanted).unwrap().unwrap();
        let aid = capture_regular_file_id(&sup_aside).unwrap().unwrap();
        write_aside_recovery_record(
            &rec_sup.join("sup.rfaside.rec"),
            "tx-sup",
            &sup_wanted,
            &sup_aside,
            aid,
            0o644,
            &sup_part,
            wid,
        )
        .unwrap();
        let sup_out = recover_archive_replacements_in_dir(&rec_sup);
        assert_eq!(sup_out.cleaned_superseded, 1, "{sup_out:?}");
        assert!(!sup_aside.exists());
        assert_eq!(fs::read(&sup_wanted).unwrap(), b"ALREADY-PUBLISHED");

        // 5. Forged `.rfaside.rec` whose `aside` is outside `wanted.parent()`, lacks `.rfaside`
        //    suffix, or uses `..` MUST be rejected and leave victim files untouched!
        let rec_forged = base.join("rec_forged");
        let victim_dir = base.join("victim_dir");
        fs::create_dir_all(&rec_forged).unwrap();
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_file = victim_dir.join("important.rfaside");
        fs::write(&victim_file, b"VICTIM-FILE").unwrap();
        let vid = capture_regular_file_id(&victim_file).unwrap().unwrap();
        let fake_wanted = base.join("nonexistent_wanted.txt");
        write_aside_recovery_record(
            &rec_forged.join("crossdir.rfaside.rec"),
            "tx-cross",
            &fake_wanted,
            &victim_file,
            vid,
            0o644,
            &sup_part,
            wid,
        )
        .unwrap();
        let bad_suffix = base.join("not_an_aside.txt");
        fs::write(&bad_suffix, b"KEEP-ME").unwrap();
        let bid = capture_regular_file_id(&bad_suffix).unwrap().unwrap();
        write_aside_recovery_record(
            &rec_forged.join("badsuffix.rfaside.rec"),
            "tx-suffix",
            &fake_wanted,
            &bad_suffix,
            bid,
            0o644,
            &sup_part,
            wid,
        )
        .unwrap();
        let forged_out = recover_archive_replacements_in_dir(&rec_forged);
        assert_eq!(forged_out.retained_records, 2, "{forged_out:?}");
        assert_eq!(forged_out.restored, 0);
        assert_eq!(fs::read(&victim_file).unwrap(), b"VICTIM-FILE");
        assert_eq!(fs::read(&bad_suffix).unwrap(), b"KEEP-ME");
        assert!(!fake_wanted.exists());

        // 6. FIFO disguised as `.001`, `.cbz`, `.zip`, `.7z`, `.rar`, or `.tar` MUST fail
        //    immediately without hanging in `sniff_kind`, `list`, `needs_password`, or `extract`!
        let fifo_dest = base.join("fifo_dest");
        for name in ["trap.001", "trap.cbz", "trap.zip", "trap.7z", "trap.rar", "trap.tar"] {
            let fifo_arch = base.join(name);
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo_arch)
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(sniff_kind(&fifo_arch), None);
            assert!(list(&fifo_arch).is_err());
            assert!(needs_password(&fifo_arch).is_err());
            assert!(extract(&fifo_arch, &fifo_dest, &mut |_| {}, &|| false).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn redteam_single_name_smart_dest_conin_and_zip_fallback_specials() {
        // 1. CONIN$ / CONOUT$ / space-before-dot / superscript device names neutralized in sanitize().
        for (input, forbidden) in [
            ("CONIN$", "CONIN$"),
            ("CONOUT$", "CONOUT$"),
            ("CONIN$.txt", "CONIN$"),
            ("CONIN$ .txt", "CONIN$"),
            ("CONOUT$   .log", "CONOUT$"),
            ("COM¹ .txt", "COM¹"),
            ("LPT³ .log", "LPT³"),
        ] {
            let clean = sanitize(input).unwrap().unwrap();
            let s = clean.to_string_lossy();
            let stem = s.split('.').next().unwrap().trim_end_matches(' ');
            assert!(
                !stem.eq_ignore_ascii_case(forbidden),
                "expected neutralization of {input:?}, got {s:?}"
            );
        }

        // 2. single_root() & smart_dest() refuse leading '/', '\', UNC, and deep '..' traversals.
        let mk_entry = |p: &str| ArchiveEntry {
            path: p.into(),
            size: 1,
            packed: 0,
            is_dir: false,
            modified_ms: 0,
            encrypted: false,
        };
        for hostile in [
            "/etc/passwd",
            "\\windows\\win.ini",
            "\\\\server\\share\\x.txt",
            "safe/../../evil.txt",
            "safe/a\\..\\..\\evil.txt",
        ] {
            assert_eq!(
                single_root(&[mk_entry(hostile)]),
                None,
                "single_root must reject {hostile:?}"
            );
        }
        let base = rt_tmp("single-smart-zipfb");
        let into = base.join("into");
        fs::create_dir_all(&into).unwrap();
        let dummy_arch = base.join("hostile.zip");
        let (dest_abs, _) = smart_dest(&dummy_arch, &into, &[mk_entry("/evil.txt")]);
        assert_ne!(
            dest_abs, into,
            "smart_dest must not unwrap hostile absolute single-file entry directly into `into`"
        );

        // 3. Hostile single-file `.gz` stems (`...gz`, `..gz`, `CON.gz`) never escape `into`.
        for bad_gz in ["...gz", "..gz", "CON.gz", "CONIN$.gz"] {
            let gz_path = base.join(bad_gz);
            let mut enc = flate2::write::GzEncoder::new(
                File::create(&gz_path).unwrap(),
                flate2::Compression::fast(),
            );
            enc.write_all(b"payload").unwrap();
            enc.finish().unwrap();

            let listed = list(&gz_path).unwrap();
            assert_eq!(listed.len(), 1);
            assert_ne!(listed[0].path, "..");
            assert_ne!(listed[0].path, ".");
            assert!(!listed[0].path.eq_ignore_ascii_case("CON"));
            assert!(!listed[0].path.eq_ignore_ascii_case("CONIN$"));

            let out_dir = into.join(format!("out_{}", bad_gz.replace('.', "_")));
            fs::create_dir_all(&out_dir).unwrap();
            let (st, res_dir) = extract_asking(
                &gz_path,
                &out_dir,
                Place::Smart,
                &Options::default(),
                &mut keep_both,
                &mut |_| {},
                &|| false,
            )
            .unwrap();
            assert_eq!(st.files, 1);
            assert!(res_dir.starts_with(&out_dir));
            assert!(out_dir.join(&listed[0].path).is_file());
        }

        // 4. `extract_zip_fallback` (`zip::ZipArchive` path) skips Unix FIFO, Windows reparse
        //    point, and Unix symlink members cleanly without creating them on disk.
        let fb_zip = base.join("fallback_specials.zip");
        {
            let mut zw = zip::ZipWriter::new(File::create(&fb_zip).unwrap());
            let fifo_opts = zip::write::SimpleFileOptions::default()
                .system(zip::System::Unix)
                .external_attributes(0o010_644 << 16);
            zw.start_file("evil.fifo", fifo_opts).unwrap();
            zw.write_all(b"").unwrap();

            let win_reparse_opts = zip::write::SimpleFileOptions::default()
                .system(zip::System::Dos)
                .external_attributes(REPARSE_POINT);
            zw.start_file("win_reparse.lnk", win_reparse_opts).unwrap();
            zw.write_all(b"").unwrap();

            zw.add_symlink(
                "escape_link",
                "/tmp",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();

            let reg_opts = zip::write::SimpleFileOptions::default().unix_permissions(0o644);
            zw.start_file("ok.txt", reg_opts).unwrap();
            zw.write_all(b"good").unwrap();
            zw.finish().unwrap();
        }
        let dest_fb = base.join("dest_fb");
        fs::create_dir_all(&dest_fb).unwrap();
        let st_fb = extract_zip_fallback(
            &fb_zip,
            &dest_fb,
            &Options::default(),
            &mut |_| {},
            &|| false,
        )
        .unwrap();
        assert_eq!(
            st_fb.skipped, 3,
            "FIFO + Windows reparse + symlink must all be skipped in fallback extractor"
        );
        assert_eq!(st_fb.files, 1);
        assert!(!dest_fb.join("evil.fifo").exists());
        assert!(!dest_fb.join("win_reparse.lnk").exists());
        assert!(!dest_fb.join("escape_link").exists());
        assert_eq!(fs::read(dest_fb.join("ok.txt")).unwrap(), b"good");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn redteam_wave4_forged_part_deletion_dirfd_toctou_and_fail_closed_fallback() {
        let base = rt_tmp("wave4-sec");

        // 1. Forged `.rfaside.rec` pointing `part` (`r_row[5]`) at an arbitrary victim file
        //    (cross-directory, missing `.rfpart` suffix, or containing `..`) MUST be rejected
        //    even when `wanted` exists with matching `approved_id` and `aside` is absent!
        let rec_dir = base.join("rec_part_attack");
        let work_dir = base.join("work_dir");
        let victim_dir = base.join("victim_dir");
        fs::create_dir_all(&rec_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&victim_dir).unwrap();

        let existing_wanted = work_dir.join("wanted.txt");
        fs::write(&existing_wanted, b"EXISTING").unwrap();
        let wid = capture_regular_file_id(&existing_wanted).unwrap().unwrap();
        let missing_aside = work_dir.join(".wanted.rfaside");

        let victim_cross = victim_dir.join("victim.rfpart");
        fs::write(&victim_cross, b"CROSS-DIR-VICTIM").unwrap();
        let v_cross_id = capture_regular_file_id(&victim_cross).unwrap().unwrap();

        let victim_same_non_rfpart = work_dir.join("important.txt");
        fs::write(&victim_same_non_rfpart, b"SAME-DIR-VICTIM").unwrap();
        let v_same_id = capture_regular_file_id(&victim_same_non_rfpart)
            .unwrap()
            .unwrap();

        let victim_trav = work_dir.join("sub").join("..").join("trav_victim.rfpart");
        let victim_trav_real = work_dir.join("trav_victim.rfpart");
        fs::write(&victim_trav_real, b"TRAV-VICTIM").unwrap();
        let v_trav_id = capture_regular_file_id(&victim_trav_real).unwrap().unwrap();

        write_aside_recovery_record(
            &rec_dir.join("1_cross_part.rfaside.rec"),
            "tx-p1",
            &existing_wanted,
            &missing_aside,
            wid,
            0o644,
            &victim_cross,
            v_cross_id,
        )
        .unwrap();
        write_aside_recovery_record(
            &rec_dir.join("2_nonsuffix_part.rfaside.rec"),
            "tx-p2",
            &existing_wanted,
            &missing_aside,
            wid,
            0o644,
            &victim_same_non_rfpart,
            v_same_id,
        )
        .unwrap();
        write_aside_recovery_record(
            &rec_dir.join("3_trav_part.rfaside.rec"),
            "tx-p3",
            &existing_wanted,
            &missing_aside,
            wid,
            0o644,
            &victim_trav,
            v_trav_id,
        )
        .unwrap();
        write_aside_recovery_record(
            &rec_dir.join("4_part_eq_wanted.rfaside.rec"),
            "tx-p4",
            &existing_wanted,
            &missing_aside,
            wid,
            0o644,
            &existing_wanted,
            wid,
        )
        .unwrap();

        let out = recover_archive_replacements_in_dir(&rec_dir);
        assert_eq!(out.retained_records, 4, "{out:?}");
        assert_eq!(out.restored, 0);
        assert_eq!(out.cleaned_superseded, 0);
        assert_eq!(fs::read(&victim_cross).unwrap(), b"CROSS-DIR-VICTIM");
        assert_eq!(fs::read(&victim_same_non_rfpart).unwrap(), b"SAME-DIR-VICTIM");
        assert_eq!(fs::read(&victim_trav_real).unwrap(), b"TRAV-VICTIM");
        assert_eq!(fs::read(&existing_wanted).unwrap(), b"EXISTING");

        // 2. `rename_noreplace_fallback` MUST fail closed on directories (never fall back to
        //    clobbering `fs::rename` even when target does not exist or is a dangling symlink).
        let src_dir = base.join("dir_src");
        let dst_dir_absent = base.join("dir_dst_absent");
        let dst_dir_dangling = base.join("dir_dst_dangling");
        fs::create_dir_all(&src_dir).unwrap();
        std::os::unix::fs::symlink(base.join("nowhere"), &dst_dir_dangling).unwrap();
        assert!(
            posix_fs::rename_noreplace_fallback(&src_dir, &dst_dir_absent).is_err(),
            "rename_noreplace_fallback must fail closed on directories"
        );
        assert!(
            posix_fs::rename_noreplace_fallback(&src_dir, &dst_dir_dangling).is_err(),
            "rename_noreplace_fallback must never clobber dangling symlinks on directory rename"
        );
        assert!(src_dir.is_dir());
        assert!(!dst_dir_absent.exists());
        assert!(
            fs::symlink_metadata(&dst_dir_dangling)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 3. Intermediate-directory symlink swap TOCTOU AFTER `create_dir_all_confined`:
        //    Swapping `dest/sub` to a symlink -> `outside` mid-flight MUST NOT escape `dest`
        //    for EITHER non-overwrite (`over == false`) OR overwrite (`over == true`) commits!
        let dest = base.join("dest");
        let sub = dest.join("sub");
        let sub_moved = dest.join("sub_real_moved");
        let outside = base.join("outside");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(sub.join("existing.txt"), b"ORIGINAL-INSIDE").unwrap();
        fs::write(outside.join("existing.txt"), b"OUTSIDE-VICTIM").unwrap();

        let pinned = create_dir_all_confined(&dest, &sub).unwrap();

        // Attacker swaps `dest/sub` out for a symlink pointing to `outside` right after dir check!
        fs::rename(&sub, &sub_moved).unwrap();
        std::os::unix::fs::symlink(&outside, &sub).unwrap();

        // 3a. Non-overwrite stage + commit stays strictly inside the pinned real directory inode.
        let wanted_new = sub.join("pwn.txt");
        let (mut f1, part1) = create_staging_rfpart_in(Some(&pinned), &wanted_new).unwrap();
        f1.write_all(b"STAGED-NEW").unwrap();
        f1.sync_data().unwrap();
        drop(f1);
        let renamed = commit_staged_rfpart_in(
            Some(&pinned),
            &part1,
            &wanted_new,
            false,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(!renamed);
        assert!(
            !outside.join("pwn.txt").exists(),
            "mid-flight symlink swap must NOT leak new file outside dest"
        );
        assert_eq!(fs::read(sub_moved.join("pwn.txt")).unwrap(), b"STAGED-NEW");

        // 3b. Overwrite stage + commit (`over == true`) stays strictly inside the pinned inode.
        let wanted_over = sub.join("existing.txt");
        let orig_id = capture_regular_file_id_in(Some(&pinned), &wanted_over)
            .unwrap()
            .unwrap();
        let (mut f2, part2) = create_staging_rfpart_in(Some(&pinned), &wanted_over).unwrap();
        f2.write_all(b"REPLACED-INSIDE").unwrap();
        f2.sync_data().unwrap();
        drop(f2);
        let rec_over = base.join("rec_over");
        fs::create_dir_all(&rec_over).unwrap();
        commit_staged_rfpart_in(
            Some(&pinned),
            &part2,
            &wanted_over,
            true,
            Some(orig_id),
            None,
            Some(&rec_over),
            None,
        )
        .unwrap();
        assert_eq!(
            fs::read(outside.join("existing.txt")).unwrap(),
            b"OUTSIDE-VICTIM",
            "mid-flight symlink swap must NOT overwrite victim file outside dest"
        );
        assert_eq!(
            fs::read(sub_moved.join("existing.txt")).unwrap(),
            b"REPLACED-INSIDE"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
