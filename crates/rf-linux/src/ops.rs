//! Copy, move and permanent delete on Linux, behind `fileops`, `fastcopy` and `fastdelete` (issue 2: they were stubs that
//! failed with "not implemented"). Plain `std::fs` plus `renameat2`: there is no shell engine to hand the work to, so this is
//! the whole engine. It keeps the contract the app relies on with the Windows engine: undo pairs in `tracker.results`,
//! progress through `on_progress` and `bytes`, `Ok(false)` when the user cancelled, pause and the speed limit honoured,
//! and the conflicts asked in one list through `tracker.ask`.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::fastcopy::{Conflict, Resolve};
use crate::fileops::{Tracker, Transfer};

// ---------------------------------------------------------------------------------------------------------------------
// Copy and move
// ---------------------------------------------------------------------------------------------------------------------

/// What the walk found: files (and links) to count, bytes to show.
#[derive(Default)]
struct Totals {
    items: u32,
    bytes: u64,
}

fn measure(p: &Path, t: &mut Totals) {
    let clean = strip_trailing_slashes(p);
    let Ok(md) = std::fs::symlink_metadata(&clean) else {
        return;
    };
    if md.is_dir() {
        t.items += 1;
        if let Ok(rd) = std::fs::read_dir(&clean) {
            for e in rd.flatten() {
                measure(&e.path(), t);
            }
        }
    } else {
        t.items += 1;
        t.bytes += md.len();
    }
}

struct Run<'a> {
    tracker: &'a Tracker,
    done_items: u32,
    total_items: u32,
    done_bytes: u64,
    total_bytes: u64,
    errors: Vec<String>,
}

impl Run<'_> {
    fn cancelled(&self) -> bool {
        // a paused operation waits here (the Status Center's pause button)
        while self.tracker.paused.load(Ordering::Relaxed)
            && !self.tracker.cancel.load(Ordering::Relaxed)
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.tracker.cancel.load(Ordering::Relaxed)
    }
    fn step(&mut self, name: &Path) {
        self.done_items = (self.done_items + 1).min(self.total_items.max(1));
        let label = name.file_name().map(|n| n.to_string_lossy().into_owned());
        (self.tracker.on_progress)(self.done_items, self.total_items.max(1), label);
    }
    fn add_bytes(&mut self, n: u64) {
        self.done_bytes += n;
        self.tracker.bytes.set(self.done_bytes, self.total_bytes);
    }
    /// Bytes that will not go through the engine after all (an item renamed instead of copied):
    /// they leave the total, so the bar stays right without the speed meter seeing them arrive at
    /// once (issue 1292: the "1.29GB/s" of a move inside one file system).
    fn drop_bytes(&mut self, n: u64) {
        self.total_bytes = self.total_bytes.saturating_sub(n).max(self.done_bytes);
        self.tracker.bytes.set(self.done_bytes, self.total_bytes);
    }
    fn fail(&mut self, p: &Path, e: &std::io::Error) {
        self.tracker
            .failures
            .lock()
            .unwrap()
            .push((e.raw_os_error().unwrap_or(-1), Some(p.to_path_buf())));
        self.errors.push(format!("{}: {e}", p.display()));
    }
}

/// `name (2).ext`, `name (3).ext`… the first one free in `dir`.
fn keep_both_name(dir: &Path, name: &str, is_dir: bool) -> PathBuf {
    free_name(dir, name, is_dir, &[])
}

/// The same, also skipping the names `taken` already has: a plan can send several sources of one
/// name to one folder before any of them is on disk (issue 2536).
fn free_name(dir: &Path, name: &str, is_dir: bool, taken: &[PathBuf]) -> PathBuf {
    let (stem, ext) = if is_dir { (name, "") } else { split_ext(name) };
    for n in 2..100_000 {
        let candidate = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        let p = dir.join(candidate);
        if std::fs::symlink_metadata(&p).is_err() && !taken.contains(&p) {
            return p;
        }
    }
    dir.join(name)
}

fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i + 1..]),
        _ => (name, ""),
    }
}

/// Strips trailing `/` and `/.` segments (preserving bare `"/"` and `"."`, normalizing `"/."` -> `"/"`),
/// preventing Linux `lstat("/link/")`, `lstat("/link/.")`, and `open("/link/.", O_DIRECTORY | O_NOFOLLOW)`
/// from dereferencing a symlink through its trailing slash or dot component.
pub(crate) fn strip_trailing_slashes(p: &Path) -> PathBuf {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bytes = p.as_os_str().as_bytes();
    let mut end = bytes.len();
    loop {
        let before = end;
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        if end >= 2 && bytes[end - 2] == b'/' && bytes[end - 1] == b'.' {
            end -= 1;
            if end > 1 {
                end -= 1;
            }
        }
        if end == before {
            break;
        }
    }
    if end == bytes.len() {
        p.to_path_buf()
    } else {
        PathBuf::from(OsStr::from_bytes(&bytes[..end]))
    }
}

fn exists(p: &Path) -> bool {
    let p = strip_trailing_slashes(p);
    std::fs::symlink_metadata(&p).is_ok()
}

/// True ONLY for a real directory, NEVER for a symlink pointing to a directory (even with trailing `/`).
fn is_real_dir(p: &Path) -> bool {
    let p = strip_trailing_slashes(p);
    std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
}

fn is_valid_single_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
        && !name.chars().any(|c| (c as u32) < 32 || c == '\x7f')
}

/// Opens a directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (strips trailing `/`
/// so a symlinked directory path with a trailing slash is NEVER dereferenced).
pub(crate) fn open_dir_fd_nofollow(p: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let clean = strip_trailing_slashes(p);
    let c = CString::new(clean.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
    })?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

fn open_dir_fd_at(
    parent_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

fn fstatat_nofollow(
    parent_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

fn cstring_from_os(name: &std::ffi::OsStr) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL byte")
    })
}

/// Reads child entry names from an already-opened directory fd (no symlink-swap TOCTOU) and
/// explicitly clears/checks `errno` around `readdir` so I/O errors never silently truncate entries.
pub(crate) fn read_dir_names_fd(
    dir_fd: std::os::fd::OwnedFd,
) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::ffi::{CStr, OsStr, OsString};
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStrExt;
    let raw = dir_fd.into_raw_fd();
    let dirp = unsafe { libc::fdopendir(raw) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(raw) };
        return Err(err);
    }
    let mut names = Vec::new();
    let mut read_err: Option<std::io::Error> = None;
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            let err_no = unsafe { *libc::__errno_location() };
            if err_no != 0 {
                read_err = Some(std::io::Error::from_raw_os_error(err_no));
            }
            break;
        }
        let cname = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsString::from(OsStr::from_bytes(bytes)));
    }
    unsafe { libc::closedir(dirp) };
    if let Some(err) = read_err {
        return Err(err);
    }
    Ok(names)
}

fn read_dir_names_dup(parent_fd: std::os::fd::RawFd) -> std::io::Result<Vec<std::ffi::OsString>> {
    use std::os::fd::FromRawFd;
    let dup_fd = unsafe { libc::fcntl(parent_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    read_dir_names_fd(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) })
}

fn fchmod_fd_safe(fd: std::os::fd::RawFd, mode: u32) -> std::io::Result<()> {
    let rc = unsafe { libc::fchmod(fd, (mode & 0o0777) as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn fsync_fd(fd: std::os::fd::RawFd) {
    let _ = unsafe { libc::fsync(fd) };
}

/// Atomically renames `tmp_name` -> `dst_name` inside `dir_fd`, optionally refusing to replace any
/// existing entry (including a dangling symlink). Never falls back to clobbering `renameat`.
fn renameat_in_dir(
    dir_fd: std::os::fd::RawFd,
    tmp_name: &std::ffi::CStr,
    dst_name: &std::ffi::CStr,
    replace: bool,
) -> std::io::Result<()> {
    if replace {
        let rc = unsafe { libc::renameat(dir_fd, tmp_name.as_ptr(), dir_fd, dst_name.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dir_fd as libc::c_long,
            tmp_name.as_ptr(),
            dir_fd as libc::c_long,
            dst_name.as_ptr(),
            libc::RENAME_NOREPLACE as libc::c_long,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) {
        // Atomic non-clobbering fallback for non-directories via `linkat(..., 0)` + `unlinkat`.
        let st = fstatat_nofollow(dir_fd, tmp_name)?;
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            return Err(err);
        }
        let lrc = unsafe { libc::linkat(dir_fd, tmp_name.as_ptr(), dir_fd, dst_name.as_ptr(), 0) };
        if lrc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::unlinkat(dir_fd, tmp_name.as_ptr(), 0) } != 0 {
            let uerr = std::io::Error::last_os_error();
            let _ = unsafe { libc::unlinkat(dir_fd, dst_name.as_ptr(), 0) };
            return Err(uerr);
        }
        return Ok(());
    }
    Err(err)
}

/// Reads the target of a symlink anchored at `(dir_fd, name)` via `readlinkat`.
fn readlinkat_os(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<std::ffi::CString> {
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            libc::readlinkat(
                dir_fd,
                name.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = n as usize;
        if n < buf.len() {
            buf.truncate(n);
            return std::ffi::CString::new(buf).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "symlink target contains NUL byte",
                )
            });
        }
        if cap >= 1 << 20 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symlink target exceeds maximum length",
            ));
        }
        cap *= 2;
    }
}

/// Atomically creates a symlink inside `dst_dir_fd` via an unpredictable temp symlink + rename.
fn copy_symlink_at(
    target: &std::ffi::CStr,
    dst_dir_fd: std::os::fd::RawFd,
    dst_name: &std::ffi::CStr,
    replace: bool,
) -> std::io::Result<()> {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    let pid = std::process::id();
    let mut tmp_name = None;
    for seq in 0..64u64 {
        let rand = RandomState::new().hash_one((pid, seq));
        let cand = std::ffi::CString::new(format!(".rf-link-{pid}-{rand:016x}")).unwrap();
        let rc = unsafe { libc::symlinkat(target.as_ptr(), dst_dir_fd, cand.as_ptr()) };
        if rc == 0 {
            tmp_name = Some(cand);
            break;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(e);
    }
    let tmp_name = tmp_name.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary symlink",
        )
    })?;
    if let Err(e) = renameat_in_dir(dst_dir_fd, &tmp_name, dst_name, replace) {
        unsafe { libc::unlinkat(dst_dir_fd, tmp_name.as_ptr(), 0) };
        return Err(e);
    }
    fsync_fd(dst_dir_fd);
    Ok(())
}

/// Opens a regular file anchored at `(dir_fd, name)` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`
/// and verifies `fstat` reports `S_IFREG` (never follows symlinks, never blocks on FIFOs/devices).
fn open_regular_read_at(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<(std::fs::File, libc::stat)> {
    use std::os::fd::FromRawFd;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read non-regular file (FIFO, socket, device, or directory)",
        ));
    }
    Ok((file, st))
}

/// Creates a unique exclusive regular temp file (`O_CREAT | O_EXCL | O_NOFOLLOW | 0o600`) inside `dir_fd`.
fn create_unique_temp_at(
    dir_fd: std::os::fd::RawFd,
    prefix: &str,
) -> std::io::Result<(std::fs::File, std::ffi::CString)> {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::os::fd::FromRawFd;
    let pid = std::process::id();
    for seq in 0..64u64 {
        let rand = RandomState::new().hash_one((pid, seq));
        let cname = std::ffi::CString::new(format!(".{prefix}-{pid}-{rand:016x}.tmp")).unwrap();
        let fd = unsafe {
            libc::openat(
                dir_fd,
                cname.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            return Ok((unsafe { std::fs::File::from_raw_fd(fd) }, cname));
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(e);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file in directory",
    ))
}

/// Copies one non-directory entry from `(src_dir_fd, src_name)` to `(dst_dir_fd, dst_name)`
/// entirely via pinned directory fds (`openat`, `O_NOFOLLOW | O_NONBLOCK`, `O_EXCL` staging,
/// SUID/SGID stripping, `sync_all`, atomic `renameat`/`renameat2`, parent `fsync`).
fn copy_file_at(
    src_dir_fd: std::os::fd::RawFd,
    src_name: &std::ffi::CStr,
    dst_dir_fd: std::os::fd::RawFd,
    dst_name: &std::ffi::CStr,
    replace: bool,
    run: Option<&mut Run>,
) -> std::io::Result<bool> {
    let st = fstatat_nofollow(src_dir_fd, src_name)?;
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        let target = readlinkat_os(src_dir_fd, src_name)?;
        copy_symlink_at(&target, dst_dir_fd, dst_name, replace)?;
        return Ok(true);
    }
    let (mut from, from_st) = open_regular_read_at(src_dir_fd, src_name)?;
    let from_md = from.metadata()?;
    let (mut to, tmp_name) = create_unique_temp_at(dst_dir_fd, "rf-part")?;
    let mut buf = vec![0u8; 1 << 20];
    let limit = run
        .as_ref()
        .map_or(0, |r| r.tracker.limit.load(Ordering::Relaxed));
    let started = std::time::Instant::now();
    let mut copied: u64 = 0;

    let mut run_opt = run;
    let copy_res: std::io::Result<bool> = (|| {
        loop {
            if run_opt.as_ref().is_some_and(|r| r.cancelled()) {
                return Ok(false);
            }
            let n = match from.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if n == 0 {
                break;
            }
            to.write_all(&buf[..n])?;
            copied += n as u64;
            if let Some(r) = run_opt.as_deref_mut() {
                r.add_bytes(n as u64);
            }
            // the speed limit from Settings (bytes per second, 0 = none)
            if limit > 0 {
                let should = Duration::from_secs_f64(copied as f64 / limit as f64);
                if let Some(wait) = should.checked_sub(started.elapsed()) {
                    std::thread::sleep(wait);
                }
            }
        }
        // Strip SUID/SGID/sticky bits (0o7000) when copying files.
        to.set_permissions(std::fs::Permissions::from_mode(
            (from_st.st_mode as u32) & 0o0777,
        ))?;
        if let (Ok(a), Ok(m)) = (from_md.accessed(), from_md.modified()) {
            let _ = to.set_times(std::fs::FileTimes::new().set_accessed(a).set_modified(m));
        }
        to.flush()?;
        to.sync_all()?;
        Ok(true)
    })();
    drop(to);

    match copy_res {
        Ok(false) => {
            unsafe { libc::unlinkat(dst_dir_fd, tmp_name.as_ptr(), 0) };
            return Ok(false);
        }
        Err(e) => {
            unsafe { libc::unlinkat(dst_dir_fd, tmp_name.as_ptr(), 0) };
            return Err(e);
        }
        Ok(true) => {}
    }

    if let Err(e) = renameat_in_dir(dst_dir_fd, &tmp_name, dst_name, replace) {
        unsafe { libc::unlinkat(dst_dir_fd, tmp_name.as_ptr(), 0) };
        return Err(e);
    }
    fsync_fd(dst_dir_fd);
    Ok(true)
}

/// Ensures `(dst_parent_fd, dst_name)` is a real directory (NEVER following a symlink) and returns
/// its pinned `OwnedFd` opened with `O_DIRECTORY | O_NOFOLLOW`.
fn ensure_real_dir_at(
    dst_parent_fd: std::os::fd::RawFd,
    dst_name: &std::ffi::CStr,
    replace: bool,
) -> std::io::Result<std::os::fd::OwnedFd> {
    match fstatat_nofollow(dst_parent_fd, dst_name) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                if !replace {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "destination exists and is not a real directory",
                    ));
                }
                if unsafe { libc::unlinkat(dst_parent_fd, dst_name.as_ptr(), 0) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if unsafe { libc::mkdirat(dst_parent_fd, dst_name.as_ptr(), 0o700) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            open_dir_fd_at(dst_parent_fd, dst_name)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if unsafe { libc::mkdirat(dst_parent_fd, dst_name.as_ptr(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            open_dir_fd_at(dst_parent_fd, dst_name)
        }
        Err(e) => Err(e),
    }
}

/// Recursively copies every entry from pinned `src_dir_fd` into pinned `dst_dir_fd` without ever
/// descending through a path lookup (immune to mid-copy symlink-swap TOCTOU races).
fn copy_dir_contents_at(
    src_dir_fd: std::os::fd::RawFd,
    dst_dir_fd: std::os::fd::RawFd,
    src_path: &Path,
    dst_path: &Path,
    replace: bool,
    run: &mut Run,
) -> bool {
    use std::os::fd::AsRawFd;
    let names = match read_dir_names_dup(src_dir_fd) {
        Ok(n) => n,
        Err(e) => {
            run.fail(src_path, &e);
            return true;
        }
    };
    for name in names {
        if run.cancelled() {
            return false;
        }
        let child_src = src_path.join(&name);
        let child_dst = dst_path.join(&name);
        let cname = match cstring_from_os(&name) {
            Ok(c) => c,
            Err(e) => {
                run.fail(&child_src, &e);
                continue;
            }
        };
        let st = match fstatat_nofollow(src_dir_fd, &cname) {
            Ok(st) => st,
            Err(e) => {
                run.fail(&child_src, &e);
                continue;
            }
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let child_src_fd = match open_dir_fd_at(src_dir_fd, &cname) {
                Ok(fd) => fd,
                Err(e) => {
                    run.fail(&child_src, &e);
                    continue;
                }
            };
            let child_dst_fd = match ensure_real_dir_at(dst_dir_fd, &cname, replace) {
                Ok(fd) => fd,
                Err(e) => {
                    run.fail(&child_dst, &e);
                    continue;
                }
            };
            run.step(&child_src);
            if !copy_dir_contents_at(
                child_src_fd.as_raw_fd(),
                child_dst_fd.as_raw_fd(),
                &child_src,
                &child_dst,
                replace,
                run,
            ) {
                return false;
            }
            let _ = fchmod_fd_safe(child_dst_fd.as_raw_fd(), st.st_mode as u32);
            fsync_fd(child_dst_fd.as_raw_fd());
        } else {
            // If destination is a real directory and source is a non-symlink file, handle replace/conflict.
            if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK
                && let Ok(dst_st) = fstatat_nofollow(dst_dir_fd, &cname)
                && (dst_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            {
                if !replace {
                    run.fail(
                        &child_dst,
                        &std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "destination directory already exists",
                        ),
                    );
                    continue;
                }
                match open_dir_fd_at(dst_dir_fd, &cname).and_then(|fd| {
                    clear_dir_fd_nofollow(fd)?;
                    if unsafe { libc::unlinkat(dst_dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR) } != 0
                    {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                }) {
                    Ok(()) => {}
                    Err(e) => {
                        run.fail(&child_dst, &e);
                        continue;
                    }
                }
            }
            match copy_file_at(src_dir_fd, &cname, dst_dir_fd, &cname, replace, Some(run)) {
                Ok(true) => run.step(&child_src),
                Ok(false) => return false,
                Err(e) => run.fail(&child_src, &e),
            }
        }
    }
    fsync_fd(dst_dir_fd);
    true
}

fn split_parent_and_leaf(p: &Path) -> std::io::Result<(PathBuf, std::ffi::CString)> {
    let clean = strip_trailing_slashes(p);
    let leaf = clean.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path has no leaf name: {}", clean.display()),
        )
    })?;
    let parent = clean
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((parent.to_path_buf(), cstring_from_os(leaf)?))
}

/// Copies `src` (file or folder) to `dst`, pinning directory fds at every level so symlinks swapped
/// into `dst` (or `src`) mid-operation can never redirect writes. `Ok(false)`: cancelled.
fn copy_tree(src: &Path, dst: &Path, replace: bool, run: &mut Run) -> bool {
    use std::os::fd::AsRawFd;
    if run.cancelled() {
        return false;
    }
    let src_clean = strip_trailing_slashes(src);
    let dst_clean = strip_trailing_slashes(dst);
    let (src_parent, src_leaf) = match split_parent_and_leaf(&src_clean) {
        Ok(x) => x,
        Err(e) => {
            run.fail(&src_clean, &e);
            return true;
        }
    };
    let (dst_parent, dst_leaf) = match split_parent_and_leaf(&dst_clean) {
        Ok(x) => x,
        Err(e) => {
            run.fail(&dst_clean, &e);
            return true;
        }
    };
    let src_parent_fd = match open_dir_fd_nofollow(&src_parent) {
        Ok(fd) => fd,
        Err(e) => {
            run.fail(&src_clean, &e);
            return true;
        }
    };
    let dst_parent_fd = match open_dir_fd_nofollow(&dst_parent) {
        Ok(fd) => fd,
        Err(e) => {
            run.fail(&dst_clean, &e);
            return true;
        }
    };
    let st = match fstatat_nofollow(src_parent_fd.as_raw_fd(), &src_leaf) {
        Ok(st) => st,
        Err(e) => {
            run.fail(&src_clean, &e);
            return true;
        }
    };
    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        let src_fd = match open_dir_fd_at(src_parent_fd.as_raw_fd(), &src_leaf) {
            Ok(fd) => fd,
            Err(e) => {
                run.fail(&src_clean, &e);
                return true;
            }
        };
        let dst_fd = match ensure_real_dir_at(dst_parent_fd.as_raw_fd(), &dst_leaf, replace) {
            Ok(fd) => fd,
            Err(e) => {
                run.fail(&dst_clean, &e);
                return true;
            }
        };
        run.step(&src_clean);
        if !copy_dir_contents_at(
            src_fd.as_raw_fd(),
            dst_fd.as_raw_fd(),
            &src_clean,
            &dst_clean,
            replace,
            run,
        ) {
            return false;
        }
        let _ = fchmod_fd_safe(dst_fd.as_raw_fd(), st.st_mode as u32);
        fsync_fd(dst_fd.as_raw_fd());
        fsync_fd(dst_parent_fd.as_raw_fd());
        true
    } else {
        if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK
            && let Ok(dst_st) = fstatat_nofollow(dst_parent_fd.as_raw_fd(), &dst_leaf)
            && (dst_st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        {
            if !replace {
                run.fail(
                    &dst_clean,
                    &std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "destination directory already exists",
                    ),
                );
                return true;
            }
            if let Err(e) = open_dir_fd_at(dst_parent_fd.as_raw_fd(), &dst_leaf).and_then(|fd| {
                clear_dir_fd_nofollow(fd)?;
                if unsafe {
                    libc::unlinkat(
                        dst_parent_fd.as_raw_fd(),
                        dst_leaf.as_ptr(),
                        libc::AT_REMOVEDIR,
                    )
                } != 0
                {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }) {
                run.fail(&dst_clean, &e);
                return true;
            }
        }
        match copy_file_at(
            src_parent_fd.as_raw_fd(),
            &src_leaf,
            dst_parent_fd.as_raw_fd(),
            &dst_leaf,
            replace,
            Some(run),
        ) {
            Ok(true) => {
                run.step(&src_clean);
                true
            }
            Ok(false) => false,
            Err(e) => {
                run.fail(&src_clean, &e);
                true
            }
        }
    }
}

/// Safe cross-filesystem single-entry copy without replacing `dst` (used by `recycle` on `EXDEV`):
/// opens regular files with `O_NOFOLLOW | O_NONBLOCK`, strips `0o7000` SUID/SGID/sticky bits,
/// stages via unique temp file/dir, commits atomically via `renameat2(RENAME_NOREPLACE)`.
pub(crate) fn copy_entry_no_replace(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    let src_clean = strip_trailing_slashes(src);
    let dst_clean = strip_trailing_slashes(dst);
    let (src_parent, src_leaf) = split_parent_and_leaf(&src_clean)?;
    let (dst_parent, dst_leaf) = split_parent_and_leaf(&dst_clean)?;
    let src_parent_fd = open_dir_fd_nofollow(&src_parent)?;
    let dst_parent_fd = open_dir_fd_nofollow(&dst_parent)?;
    let st = fstatat_nofollow(src_parent_fd.as_raw_fd(), &src_leaf)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        copy_file_at(
            src_parent_fd.as_raw_fd(),
            &src_leaf,
            dst_parent_fd.as_raw_fd(),
            &dst_leaf,
            false,
            None,
        )?;
        return Ok(());
    }
    // For directories: stage into an exclusive unpredictable temp dir in `dst_parent_fd`, copy via
    // pinned dirfds, then publish atomically via `renameat2(RENAME_NOREPLACE)`.
    let src_fd = open_dir_fd_at(src_parent_fd.as_raw_fd(), &src_leaf)?;
    let pid = std::process::id();
    let mut stage_name = None;
    for seq in 0..64u64 {
        let rand = RandomState::new().hash_one((pid, seq));
        let cand = std::ffi::CString::new(format!(".rf-restore-{pid}-{rand:016x}")).unwrap();
        if unsafe { libc::mkdirat(dst_parent_fd.as_raw_fd(), cand.as_ptr(), 0o700) } == 0 {
            stage_name = Some(cand);
            break;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(e);
    }
    let stage_name = stage_name.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate staging directory for cross-device restore",
        )
    })?;
    let stage_fd = open_dir_fd_at(dst_parent_fd.as_raw_fd(), &stage_name)?;
    let tracker = Tracker::new(Box::new(|_, _, _| {}), Arc::new(AtomicBool::new(false)));
    let mut run = Run {
        tracker: &tracker,
        done_items: 0,
        total_items: 1,
        done_bytes: 0,
        total_bytes: 0,
        errors: Vec::new(),
    };
    let stage_path = dst_parent.join(stage_name.to_string_lossy().as_ref());
    let ok = copy_dir_contents_at(
        src_fd.as_raw_fd(),
        stage_fd.as_raw_fd(),
        &src_clean,
        &stage_path,
        false,
        &mut run,
    );
    let _ = fchmod_fd_safe(stage_fd.as_raw_fd(), st.st_mode as u32);
    fsync_fd(stage_fd.as_raw_fd());
    drop(stage_fd);
    if !ok || !run.errors.is_empty() {
        if let Ok(fd) = open_dir_fd_at(dst_parent_fd.as_raw_fd(), &stage_name) {
            let _ = clear_dir_fd_nofollow(fd);
        }
        unsafe { libc::unlinkat(dst_parent_fd.as_raw_fd(), stage_name.as_ptr(), libc::AT_REMOVEDIR) };
        return Err(std::io::Error::other(run.errors.join("; ")));
    }
    if let Err(e) = renameat_in_dir(dst_parent_fd.as_raw_fd(), &stage_name, &dst_leaf, false) {
        if let Ok(fd) = open_dir_fd_at(dst_parent_fd.as_raw_fd(), &stage_name) {
            let _ = clear_dir_fd_nofollow(fd);
        }
        unsafe { libc::unlinkat(dst_parent_fd.as_raw_fd(), stage_name.as_ptr(), libc::AT_REMOVEDIR) };
        return Err(e);
    }
    fsync_fd(dst_parent_fd.as_raw_fd());
    Ok(())
}

/// Recursively deletes all entries inside an already-opened directory fd using `openat(O_NOFOLLOW)`
/// and `unlinkat`, making it immune to symlink-swap TOCTOU races.
fn clear_dir_fd_nofollow(dir_fd: std::os::fd::OwnedFd) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
    use std::os::unix::ffi::OsStrExt;
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let names = read_dir_names_fd(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) })?;
    let raw_parent = dir_fd.as_raw_fd();
    for name in names {
        let cname = CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL byte")
        })?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                raw_parent,
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(e);
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFDIR {
            let child_fd = unsafe {
                libc::openat(
                    raw_parent,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            clear_dir_fd_nofollow(unsafe { std::os::fd::OwnedFd::from_raw_fd(child_fd) })?;
            if unsafe { libc::unlinkat(raw_parent, cname.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        } else if unsafe { libc::unlinkat(raw_parent, cname.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    let _ = dir_fd.into_raw_fd();
    // Note: close original fd cleanly!
    unsafe { libc::close(raw_parent) };
    Ok(())
}

pub(crate) fn remove_any(p: &Path) -> std::io::Result<()> {
    let clean = strip_trailing_slashes(p);
    let md = std::fs::symlink_metadata(&clean)?;
    if md.is_dir() {
        let fd = open_dir_fd_nofollow(&clean)?;
        clear_dir_fd_nofollow(fd)?;
        std::fs::remove_dir(&clean)
    } else {
        std::fs::remove_file(&clean)
    }
}

/// True when `a` and `b` name the exact same directory entry (including via symlinked parent dirs,
/// `..` segments, or trailing slashes), or the exact same real directory `(dev, ino)`.
fn same_entry(a: &Path, b: &Path) -> bool {
    let ca = strip_trailing_slashes(a);
    let cb = strip_trailing_slashes(b);
    if ca == cb {
        return true;
    }
    if rf_core::addrcmd::normalize_lexical(&ca) == rf_core::addrcmd::normalize_lexical(&cb) {
        return true;
    }
    if let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(&ca), std::fs::symlink_metadata(&cb)) {
        // Directories cannot be hard-linked on Linux: identical (dev, ino) always means same dir.
        if ma.is_dir() && mb.is_dir() && ma.dev() == mb.dev() && ma.ino() == mb.ino() {
            return true;
        }
        // For files/symlinks, compare resolved parent directory `(dev, ino)` AND leaf name so two
        // distinct hard links in different folders are NOT treated as the same entry, while
        // `/tmp/a/f` and `/tmp/sym_a/f` (or `/tmp/a/sub/../f`) ARE recognized as the same entry!
        if ca.file_name() == cb.file_name()
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            let pa = ca
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let pb = cb
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if let (Ok(pma), Ok(pmb)) = (std::fs::metadata(pa), std::fs::metadata(pb))
                && pma.dev() == pmb.dev()
                && pma.ino() == pmb.ino()
            {
                return true;
            }
        }
    }
    false
}

fn dest_is_inside_src(dest_dir: &Path, src: &Path) -> bool {
    let clean_src = strip_trailing_slashes(src);
    let clean_dst = strip_trailing_slashes(dest_dir);
    let norm_src = rf_core::addrcmd::normalize_lexical(&clean_src);
    let norm_dst = rf_core::addrcmd::normalize_lexical(&clean_dst);
    if norm_dst.starts_with(&norm_src) {
        return true;
    }
    if let (Ok(cs), Ok(cd)) = (
        std::fs::canonicalize(&clean_src),
        std::fs::canonicalize(&clean_dst),
    ) && cd.starts_with(&cs)
    {
        return true;
    }
    if let Ok(sm) = std::fs::symlink_metadata(&clean_src)
        && sm.is_dir()
    {
        let (sdev, sino) = (sm.dev(), sm.ino());
        let mut cur = std::fs::canonicalize(&clean_dst).ok();
        while let Some(c) = cur {
            if let Ok(cm) = std::fs::symlink_metadata(&c)
                && cm.dev() == sdev
                && cm.ino() == sino
            {
                return true;
            }
            cur = c.parent().map(Path::to_path_buf);
        }
    }
    false
}

/// Copy or move `sources` into `dest_dir`. Returns like `fileops::transfer_tracked`.
pub fn transfer(
    kind: Transfer,
    sources: &[PathBuf],
    dest_dir: &Path,
    tracker: &Tracker,
) -> anyhow::Result<bool> {
    transfer_opts(kind, sources, dest_dir, tracker, false)
}

/// Copy or move `sources` into `dest_dir`, honoring `rename_on_collision` when `tracker.ask` is `None`.
pub fn transfer_opts(
    kind: Transfer,
    sources: &[PathBuf],
    dest_dir: &Path,
    tracker: &Tracker,
    rename_on_collision: bool,
) -> anyhow::Result<bool> {
    let dest_dir_buf = strip_trailing_slashes(dest_dir);
    let dest_dir = dest_dir_buf.as_path();
    std::fs::create_dir_all(dest_dir)?;
    let normalized_sources: Vec<PathBuf> = sources
        .iter()
        .map(|s| strip_trailing_slashes(s))
        .collect();
    // A source inside another source (a folder and something in it, from a search result or on
    // the shelf) is moved with it: left in the list, its turn comes after the folder has taken it
    // away and the move fails with "path not found" (issue 2498).
    let mut kept: Vec<PathBuf> = Vec::with_capacity(normalized_sources.len());
    if kind == Transfer::Move {
        for (i, s) in normalized_sources.iter().enumerate() {
            let nested = normalized_sources
                .iter()
                .enumerate()
                .any(|(j, o)| j != i && o != s && s.starts_with(o));
            if !nested {
                kept.push(s.clone());
            }
        }
    } else {
        kept.extend_from_slice(&normalized_sources);
    }
    let sources = kept;
    // what goes where; a copy into its own folder keeps both without asking (Explorer's "- Copy")
    // Each entry is `(src, dst, replace_allowed)`.
    let mut plan: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut conflicts: Vec<Conflict> = Vec::new();
    for src in &sources {
        let Some(name) = src.file_name() else {
            continue;
        };
        let dst = dest_dir.join(name);
        if same_entry(&dst, src) {
            if kind == Transfer::Move {
                continue;
            }
            let is_dir = is_real_dir(src);
            plan.push((
                src.clone(),
                keep_both_name(dest_dir, &name.to_string_lossy(), is_dir),
                false,
            ));
            continue;
        }
        if is_real_dir(src) && dest_is_inside_src(dest_dir, src) {
            anyhow::bail!("cannot put a folder inside itself: {}", src.display());
        }
        if exists(&dst) {
            let (sm, dm) = (
                std::fs::symlink_metadata(src).ok(),
                std::fs::symlink_metadata(&dst).ok(),
            );
            conflicts.push(Conflict {
                src: src.clone(),
                dst: dst.clone(),
                src_dir: sm.as_ref().is_some_and(|m| m.is_dir()),
                dst_dir: dm.as_ref().is_some_and(|m| m.is_dir()),
                src_size: sm.as_ref().map_or(0, |m| m.len()),
                dst_size: dm.as_ref().map_or(0, |m| m.len()),
                src_time: sm.and_then(|m| m.modified().ok()),
                dst_time: dm.and_then(|m| m.modified().ok()),
            });
        }
        plan.push((src.clone(), dst, false));
    }
    // the conflicts in one question (no question asked: Replace unless rename_on_collision is set)
    if !conflicts.is_empty() {
        let answers = match &tracker.ask {
            Some(ask) => match ask(&conflicts) {
                Some(a) => a,
                None => return Ok(false),
            },
            None if rename_on_collision => vec![Resolve::KeepBoth; conflicts.len()],
            None => vec![Resolve::Replace; conflicts.len()],
        };
        for (c, r) in conflicts.iter().zip(answers) {
            let Some(i) = plan.iter().position(|(s, d, _)| *s == c.src && *d == c.dst) else {
                continue;
            };
            match r {
                Resolve::Replace => {
                    plan[i].2 = true;
                    // a folder over a folder merges; anything else is replaced
                    if c.src_dir != c.dst_dir {
                        if let Err(e) = remove_any(&c.dst) {
                            anyhow::bail!("{}: {e}", c.dst.display());
                        }
                    }
                }
                Resolve::Skip => {
                    plan.remove(i);
                }
                Resolve::KeepBoth => {
                    let name = c
                        .dst
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned();
                    plan[i].1 = keep_both_name(dest_dir, &name, c.src_dir);
                    plan[i].2 = false;
                }
                Resolve::As(name) => {
                    anyhow::ensure!(
                        is_valid_single_name(&name),
                        "invalid target name: {name:?}"
                    );
                    plan[i].1 = dest_dir.join(name);
                    plan[i].2 = false;
                }
            }
        }
    }

    // Two sources of one name must not end at one path: the second copy would write over the
    // first, and a move then deletes both sources (issue 2536). The first keeps the name; the
    // others are kept beside it, as "Keep both" does.
    let mut taken: Vec<PathBuf> = Vec::new();
    for (src, dst, replace) in plan.iter_mut() {
        if taken.contains(dst) {
            let name = dst
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            *dst = free_name(dest_dir, &name, is_real_dir(src), &taken);
            *replace = false;
        }
        taken.push(dst.clone());
    }

    let mut totals = Totals::default();
    for (src, _, _) in &plan {
        measure(src, &mut totals);
    }
    let mut run = Run {
        tracker,
        done_items: 0,
        total_items: totals.items,
        done_bytes: 0,
        total_bytes: totals.bytes,
        errors: Vec::new(),
    };
    tracker.bytes.set(0, totals.bytes);
    (tracker.on_progress)(0, totals.items.max(1), None);

    for (src, dst, replace) in &plan {
        let replace = *replace;
        if run.cancelled() {
            return Ok(false);
        }
        // Belt-and-suspenders self-move guard: NEVER merge an entry onto itself and then remove `src`.
        if kind == Transfer::Move && same_entry(src, dst) {
            continue;
        }
        if kind == Transfer::Move {
            // the same file system: a rename, at once (into an existing real folder of the same name: merged below)
            if !is_real_dir(dst) || !is_real_dir(src) {
                // A file renamed over a file replaces it in one step on Linux when `replace` is true,
                // so a rename that fails leaves the old file as it was; only a folder where a file
                // goes (or the other way) has to go first when `replace` is true.
                if replace && exists(dst) && is_real_dir(dst) != is_real_dir(src) {
                    if let Err(e) = remove_any(dst) {
                        run.fail(dst, &e);
                        continue;
                    }
                }
                let rename_res = if replace {
                    std::fs::rename(src, dst).inspect(|()| {
                        let _ = rf_core::sec::sync_parent_dir(dst);
                    })
                } else {
                    crate::fileops::rename_no_replace(src, dst)
                };
                match rename_res {
                    Ok(()) => {
                        let mut t = Totals::default();
                        measure(dst, &mut t);
                        run.drop_bytes(t.bytes);
                        run.done_items = run.done_items.saturating_add(t.items.saturating_sub(1));
                        run.step(dst);
                        tracker
                            .results
                            .lock()
                            .unwrap()
                            .push((src.clone(), dst.clone()));
                        continue;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
                    Err(e) => {
                        run.fail(src, &e);
                        continue;
                    }
                }
            }
        }
        let before = run.errors.len();
        if !copy_tree(src, dst, replace, &mut run) {
            return Ok(false);
        }
        tracker
            .results
            .lock()
            .unwrap()
            .push((src.clone(), dst.clone()));
        // a move across file systems removes the source only when all of it arrived
        if kind == Transfer::Move && run.errors.len() == before {
            if let Err(e) = remove_any(src) {
                run.fail(src, &e);
            }
        }
    }
    if !run.errors.is_empty() {
        anyhow::bail!(
            "{} item(s) failed:\n{}",
            run.errors.len(),
            run.errors.join("\n")
        );
    }
    Ok(true)
}

// ---------------------------------------------------------------------------------------------------------------------
// Delete and trash
// ---------------------------------------------------------------------------------------------------------------------

/// Deletes all children inside `dir_fd` using `openat(O_NOFOLLOW | O_DIRECTORY)` and `unlinkat`,
/// reporting progress and honoring cancellation without ever following a symlink swapped in mid-walk.
fn delete_dir_contents_nofollow(
    dir_path: &Path,
    dir_fd: std::os::fd::OwnedFd,
    run: &mut Run,
) -> bool {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        run.fail(dir_path, &std::io::Error::last_os_error());
        return true;
    }
    let names = match read_dir_names_fd(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup_fd) }) {
        Ok(n) => n,
        Err(e) => {
            run.fail(dir_path, &e);
            return true;
        }
    };
    let raw_parent = dir_fd.as_raw_fd();
    for name in names {
        if run.cancelled() {
            return false;
        }
        let child_path = dir_path.join(&name);
        let Ok(cname) = CString::new(name.as_bytes()) else {
            run.fail(
                &child_path,
                &std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL byte"),
            );
            continue;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                raw_parent,
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                run.fail(&child_path, &e);
            }
            continue;
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFDIR {
            let child_fd = unsafe {
                libc::openat(
                    raw_parent,
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                run.fail(&child_path, &std::io::Error::last_os_error());
                run.step(&child_path);
                continue;
            }
            if !delete_dir_contents_nofollow(
                &child_path,
                unsafe { std::os::fd::OwnedFd::from_raw_fd(child_fd) },
                run,
            ) {
                return false;
            }
            if unsafe { libc::unlinkat(raw_parent, cname.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::NotFound {
                    run.fail(&child_path, &e);
                }
            }
        } else if unsafe { libc::unlinkat(raw_parent, cname.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                run.fail(&child_path, &e);
            }
        } else {
            run.add_bytes(st.st_size.max(0) as u64);
        }
        run.step(&child_path);
    }
    true
}

fn delete_tree(p: &Path, run: &mut Run) -> bool {
    if run.cancelled() {
        return false;
    }
    let clean = strip_trailing_slashes(p);
    let p = clean.as_path();
    let md = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                run.fail(p, &e);
            }
            return true;
        }
    };
    if md.is_dir() {
        match open_dir_fd_nofollow(p) {
            Ok(fd) => {
                if !delete_dir_contents_nofollow(p, fd, run) {
                    return false;
                }
                if let Err(e) = std::fs::remove_dir(p) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        run.fail(p, &e);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => run.fail(p, &e),
        }
    } else if let Err(e) = std::fs::remove_file(p) {
        if e.kind() != std::io::ErrorKind::NotFound {
            run.fail(p, &e);
        }
    } else {
        run.add_bytes(md.len());
    }
    run.step(p);
    true
}

pub fn delete_permanent(paths: &[PathBuf], tracker: &Tracker) -> anyhow::Result<bool> {
    let mut totals = Totals::default();
    for p in paths {
        measure(p, &mut totals);
    }
    let mut run = Run {
        tracker,
        done_items: 0,
        total_items: totals.items,
        done_bytes: 0,
        total_bytes: totals.bytes,
        errors: Vec::new(),
    };
    for p in paths {
        if !delete_tree(p, &mut run) {
            return Ok(false);
        }
    }
    if !run.errors.is_empty() {
        anyhow::bail!(
            "{} item(s) could not be deleted:\n{}",
            run.errors.len(),
            run.errors.join("\n")
        );
    }
    Ok(true)
}

/// Moves `paths` into `trash` (rf-core's freedesktop implementation), reporting each one like
/// [`delete_permanent`] does and remembering where each went in `tracker.results` (the undo record).
fn trash_into(
    trash: &rf_core::freedesktop_trash::Trash,
    paths: &[PathBuf],
    tracker: &Tracker,
) -> anyhow::Result<bool> {
    let mut totals = Totals::default();
    for p in paths {
        measure(p, &mut totals);
    }
    let mut run = Run {
        tracker,
        done_items: 0,
        total_items: totals.items,
        done_bytes: 0,
        total_bytes: totals.bytes,
        errors: Vec::new(),
    };
    tracker.bytes.set(0, totals.bytes);
    (tracker.on_progress)(0, totals.items.max(1), None);
    for p in paths {
        if run.cancelled() {
            return Ok(false);
        }
        let mut one = Totals::default();
        measure(p, &mut one);
        // one path at a time: the operation can be cancelled between two of them
        match trash.trash(std::slice::from_ref(p)).pop() {
            Some((_, Ok(dest))) => {
                tracker.results.lock().unwrap().push((p.clone(), dest));
                run.done_items = run.done_items.saturating_add(one.items.saturating_sub(1));
                run.add_bytes(one.bytes);
                run.step(p);
            }
            Some((_, Err(e))) => {
                run.fail(p, &e);
                run.step(p);
            }
            None => {}
        }
    }
    if !run.errors.is_empty() {
        anyhow::bail!(
            "{} item(s) could not be moved to the trash:\n{}",
            run.errors.len(),
            run.errors.join("\n")
        );
    }
    Ok(true)
}

pub fn delete_tracked(
    paths: &[PathBuf],
    permanent: bool,
    tracker: &Tracker,
) -> anyhow::Result<bool> {
    if permanent {
        return delete_permanent(paths, tracker);
    }
    let Some(trash) = rf_core::freedesktop_trash::Trash::from_env() else {
        anyhow::bail!("no home folder: the trash cannot be found");
    };
    trash_into(&trash, paths, tracker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn tracker() -> Tracker {
        Tracker::new(Box::new(|_, _, _| {}), Arc::new(Default::default()))
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rf-linux-ops-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn copy_into_same_folder_keeps_both() {
        let d = scratch("same");
        std::fs::write(d.join("a.txt"), b"x").unwrap();
        let t = tracker();
        assert!(transfer(Transfer::Copy, &[d.join("a.txt")], &d, &t).unwrap());
        assert_eq!(std::fs::read(d.join("a (2).txt")).unwrap(), b"x");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn copy_and_move_a_tree_with_a_link() {
        let d = scratch("tree");
        std::fs::create_dir_all(d.join("src/inner")).unwrap();
        std::fs::write(d.join("src/inner/f"), b"hello").unwrap();
        std::os::unix::fs::symlink("inner/f", d.join("src/link")).unwrap();
        std::fs::create_dir(d.join("out")).unwrap();
        let t = tracker();
        assert!(transfer(Transfer::Copy, &[d.join("src")], &d.join("out"), &t).unwrap());
        assert_eq!(std::fs::read(d.join("out/src/inner/f")).unwrap(), b"hello");
        assert_eq!(
            std::fs::read_link(d.join("out/src/link")).unwrap(),
            PathBuf::from("inner/f")
        );
        assert_eq!(t.results.lock().unwrap().len(), 1);
        std::fs::create_dir(d.join("moved")).unwrap();
        assert!(
            transfer(
                Transfer::Move,
                &[d.join("src")],
                &d.join("moved"),
                &tracker()
            )
            .unwrap()
        );
        assert!(!d.join("src").exists());
        assert!(d.join("moved/src/inner/f").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Issue 1292: a move inside one file system is a rename, so no byte goes through the engine.
    /// Counting them as done at once makes the speed read as gigabytes a second.
    #[test]
    fn a_move_by_rename_reports_no_bytes_arriving_at_once() {
        let d = scratch("rename-bytes");
        std::fs::create_dir(d.join("out")).unwrap();
        std::fs::write(d.join("big.bin"), vec![0u8; 2 * 1024 * 1024]).unwrap();
        let t = tracker();
        assert!(transfer(Transfer::Move, &[d.join("big.bin")], &d.join("out"), &t).unwrap());
        assert!(d.join("out/big.bin").exists());
        let (done, total) = t.bytes.get();
        assert_eq!(
            (done, total),
            (0, 0),
            "a rename writes nothing: neither the speed nor the bytes left may count it"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn conflicts_are_asked_and_skip_is_kept() {
        let d = scratch("conflict");
        std::fs::create_dir(d.join("out")).unwrap();
        std::fs::write(d.join("a"), b"new").unwrap();
        std::fs::write(d.join("out/a"), b"old").unwrap();
        let mut t = tracker();
        t.ask = Some(Box::new(|c| {
            assert_eq!(c.len(), 1);
            Some(vec![Resolve::Skip])
        }));
        assert!(transfer(Transfer::Copy, &[d.join("a")], &d.join("out"), &t).unwrap());
        assert_eq!(std::fs::read(d.join("out/a")).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_conflict_kept_under_a_typed_name_leaves_the_old_file() {
        let d = scratch("as");
        std::fs::create_dir(d.join("out")).unwrap();
        std::fs::write(d.join("a"), b"new").unwrap();
        std::fs::write(d.join("out/a"), b"old").unwrap();
        let mut t = tracker();
        t.ask = Some(Box::new(|_| Some(vec![Resolve::As("b".into())])));
        assert!(transfer(Transfer::Move, &[d.join("a")], &d.join("out"), &t).unwrap());
        assert_eq!(std::fs::read(d.join("out/a")).unwrap(), b"old");
        assert_eq!(std::fs::read(d.join("out/b")).unwrap(), b"new");
        assert!(!d.join("a").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn delete_permanent_removes_a_tree() {
        let d = scratch("del");
        std::fs::create_dir_all(d.join("x/y")).unwrap();
        std::fs::write(d.join("x/y/z"), b"1").unwrap();
        assert!(delete_permanent(&[d.join("x")], &tracker()).unwrap());
        assert!(!d.join("x").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Issue 2536: two sources of one name must not end at one path. Without a
    /// clash question the second copy wrote over the first.
    #[test]
    fn two_sources_of_one_name_both_arrive() {
        let d = scratch("twice");
        for sub in ["a", "b", "out"] {
            std::fs::create_dir(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("a/report.txt"), b"first").unwrap();
        std::fs::write(d.join("b/report.txt"), b"second").unwrap();
        let sources = [d.join("a/report.txt"), d.join("b/report.txt")];
        assert!(transfer(Transfer::Copy, &sources, &d.join("out"), &tracker()).unwrap());
        assert_eq!(std::fs::read(d.join("out/report.txt")).unwrap(), b"first");
        assert_eq!(
            std::fs::read(d.join("out/report (2).txt")).unwrap(),
            b"second"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Issue 2536: "Replace" answered for both sources of one name wrote both to
    /// one path, and the move then deleted both sources: one file was lost.
    #[test]
    fn replacing_twice_keeps_the_second_file_beside_the_first() {
        let d = scratch("twice-replace");
        for sub in ["a", "b", "out"] {
            std::fs::create_dir(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("a/report.txt"), b"first").unwrap();
        std::fs::write(d.join("b/report.txt"), b"second").unwrap();
        std::fs::write(d.join("out/report.txt"), b"old").unwrap();
        let mut t = tracker();
        t.ask = Some(Box::new(|c| {
            assert_eq!(c.len(), 2, "one clash for each source");
            Some(vec![Resolve::Replace; c.len()])
        }));
        let sources = [d.join("a/report.txt"), d.join("b/report.txt")];
        assert!(transfer(Transfer::Move, &sources, &d.join("out"), &t).unwrap());
        assert_eq!(std::fs::read(d.join("out/report.txt")).unwrap(), b"first");
        assert_eq!(
            std::fs::read(d.join("out/report (2).txt")).unwrap(),
            b"second"
        );
        assert!(
            !d.join("a/report.txt").exists() && !d.join("b/report.txt").exists(),
            "both sources moved"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A deleted file goes to the freedesktop trash, not away for good, and where it went is
    /// remembered for the undo record (the same as the Recycle Bin on Windows).
    #[test]
    fn trashing_a_file_moves_it_to_the_trash_and_records_it() {
        let d = scratch("trash");
        let trash = rf_core::freedesktop_trash::Trash::new(d.join("Trash"));
        let f = d.join("notes.txt");
        std::fs::write(&f, b"hello").unwrap();
        let t = tracker();
        assert!(trash_into(&trash, &[f.clone()], &t).unwrap());
        assert!(!f.exists(), "the deleted file left its folder");
        let items = trash.list().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].original_path, f);
        assert_eq!(items[0].deletion_date.len(), 19, "YYYY-MM-DDTHH:MM:SS");
        let results = t.results.lock().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], (f, items[0].trashed_path.clone()));
        assert!(t.failures.lock().unwrap().is_empty());
        drop(results);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One path that cannot go does not stop the rest: the failure is recorded in the tracker and
    /// said in the error the app shows, and the file after it is still trashed.
    #[test]
    fn a_file_that_cannot_be_trashed_is_reported_and_the_rest_goes() {
        let d = scratch("trash-fail");
        let trash = rf_core::freedesktop_trash::Trash::new(d.join("Trash"));
        let ok = d.join("ok.txt");
        std::fs::write(&ok, b"x").unwrap();
        let missing = d.join("gone.txt");
        let t = tracker();
        let err = trash_into(&trash, &[missing.clone(), ok.clone()], &t).unwrap_err();
        assert!(err.to_string().contains("gone.txt"), "{err}");
        assert!(!ok.exists());
        assert_eq!(t.results.lock().unwrap().len(), 1);
        assert_eq!(t.failures.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Issue 2498: a folder and something inside it (both rows of a search result, or on the
    /// shelf) are moved once. The child goes with its folder; left in the list its turn comes
    /// after the folder has taken it away and the move fails with "path not found".
    #[test]
    fn a_folder_and_a_file_inside_it_are_moved_once() {
        let d = scratch("nested");
        std::fs::create_dir_all(d.join("src/sub")).unwrap();
        std::fs::write(d.join("src/sub/f.txt"), b"x").unwrap();
        std::fs::create_dir(d.join("out")).unwrap();
        // the file first and the folder first: either order is one move
        for sources in [
            [d.join("src/sub/f.txt"), d.join("src")],
            [d.join("src"), d.join("src/sub/f.txt")],
        ] {
            assert!(
                transfer(Transfer::Move, &sources, &d.join("out"), &tracker()).unwrap(),
                "{sources:?}"
            );
            assert_eq!(std::fs::read(d.join("out/src/sub/f.txt")).unwrap(), b"x");
            std::fs::rename(d.join("out/src"), d.join("src")).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A move that fails must not take the file it would have replaced: a file renamed over a
    /// file replaces it in one step on Linux, so the destination is only removed first when it is
    /// of another kind (a folder where a file goes, or the other way).
    #[test]
    fn a_failed_move_keeps_the_file_it_would_have_replaced() {
        let d = scratch("move-fails");
        std::fs::create_dir(d.join("out")).unwrap();
        std::fs::write(d.join("a"), b"new").unwrap();
        std::fs::write(d.join("out/a"), b"old").unwrap();
        let src = d.join("a");
        let vanish = src.clone();
        let mut t = tracker();
        // the source is gone by the time the move runs, as when another program deletes it
        t.ask = Some(Box::new(move |_| {
            std::fs::remove_file(&vanish).unwrap();
            Some(vec![Resolve::Replace])
        }));
        assert!(transfer(Transfer::Move, &[src], &d.join("out"), &t).is_err());
        assert_eq!(
            std::fs::read(d.join("out/a")).unwrap(),
            b"old",
            "a failed move leaves the destination as it was"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn adversarial_ops_defeats_symlink_clobber_dir_hijack_fifo_suid_and_traversal() {
        let d = scratch("adv-sec");

        // 1. Pre-planted `.file.rf-part` symlink must NOT be followed/clobbered during copy.
        let victim = d.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let src_dir = d.join("src");
        let out_dir = d.join("out");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        let src_file = src_dir.join("hello.txt");
        std::fs::write(&src_file, b"payload").unwrap();
        std::os::unix::fs::symlink(&victim, out_dir.join(".hello.txt.rf-part")).unwrap();
        assert!(transfer(Transfer::Copy, &[src_file.clone()], &out_dir, &tracker()).unwrap());
        assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"payload");
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"untouched",
            "pre-planted .rf-part symlink must not be clobbered"
        );

        // 2. SUID/SGID bits (0o6755) on copied files must be stripped (0o0755).
        let suid_src = src_dir.join("tool.sh");
        std::fs::write(&suid_src, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&suid_src, std::fs::Permissions::from_mode(0o6755)).unwrap();
        let out2 = d.join("out2");
        std::fs::create_dir_all(&out2).unwrap();
        assert!(transfer(Transfer::Copy, &[suid_src], &out2, &tracker()).unwrap());
        let dst_mode = std::fs::symlink_metadata(out2.join("tool.sh"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(dst_mode & 0o7000, 0, "SUID/SGID/sticky bits must be stripped");
        assert_eq!(dst_mode & 0o0777, 0o0755);

        // 3. Symlink-to-directory at dst during copy_tree must NEVER be traversed into.
        let target_secret = d.join("secret_dir");
        std::fs::create_dir_all(&target_secret).unwrap();
        std::fs::write(target_secret.join("keep.txt"), b"secret").unwrap();
        let tree_src = d.join("tree_src");
        std::fs::create_dir_all(tree_src.join("sub")).unwrap();
        std::fs::write(tree_src.join("sub/pwn.txt"), b"evil").unwrap();
        let tree_out = d.join("tree_out");
        std::fs::create_dir_all(tree_out.join("tree_src")).unwrap();
        std::os::unix::fs::symlink(&target_secret, tree_out.join("tree_src/sub")).unwrap();
        // With Replace, symlink is unlinked and replaced by a real dir (never written into target_secret!).
        assert!(transfer(Transfer::Copy, &[tree_src], &tree_out, &tracker()).unwrap());
        assert!(
            !target_secret.join("pwn.txt").exists(),
            "copy_tree must never follow symlink-to-dir at destination"
        );
        assert_eq!(
            std::fs::read(tree_out.join("tree_src/sub/pwn.txt")).unwrap(),
            b"evil"
        );
        assert!(
            !std::fs::symlink_metadata(tree_out.join("tree_src/sub"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 4. Resolve::As with traversal or NUL must be rejected.
        let clash_src = d.join("c.txt");
        let clash_out = d.join("clash_out");
        std::fs::create_dir_all(&clash_out).unwrap();
        std::fs::write(&clash_src, b"new").unwrap();
        std::fs::write(clash_out.join("c.txt"), b"old").unwrap();
        for bad in ["", ".", "..", "../escape.txt", "/etc/evil", "sub/a.txt", "a\0b"] {
            let mut t = tracker();
            let bad_owned = bad.to_string();
            t.ask = Some(Box::new(move |_| Some(vec![Resolve::As(bad_owned.clone())])));
            assert!(
                transfer(Transfer::Copy, &[clash_src.clone()], &clash_out, &t).is_err(),
                "Resolve::As({bad:?}) must be rejected"
            );
        }

        // 5. FIFO as copy source must fail immediately without blocking.
        let fifo = d.join("pipe.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let fifo_out = d.join("fifo_out");
        std::fs::create_dir_all(&fifo_out).unwrap();
        assert!(transfer(Transfer::Copy, &[fifo], &fifo_out, &tracker()).is_err());

        // 6. delete_permanent on a directory containing a symlink-to-directory must NOT touch target_secret.
        let del_root = d.join("del_root");
        std::fs::create_dir_all(&del_root).unwrap();
        std::os::unix::fs::symlink(&target_secret, del_root.join("link_to_secret")).unwrap();
        assert!(delete_permanent(&[del_root.clone()], &tracker()).unwrap());
        assert!(!del_root.exists());
        assert_eq!(
            std::fs::read(target_secret.join("keep.txt")).unwrap(),
            b"secret",
            "delete_permanent must never descend into symlinked directories"
        );

        // 7. Copying a folder into a symlink pointing back inside itself must be rejected.
        let self_dir = d.join("self_dir");
        std::fs::create_dir_all(self_dir.join("inner")).unwrap();
        let sym_into_self = d.join("sym_into_self");
        std::os::unix::fs::symlink(self_dir.join("inner"), &sym_into_self).unwrap();
        assert!(transfer(Transfer::Copy, &[self_dir], &sym_into_self, &tracker()).is_err());

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn adversarial_wave4_self_move_trailing_slash_and_rename_on_collision() {
        let d = scratch("wave4-sec");
        let a = d.join("a");
        let dir = a.join("precious_dir");
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("nested/data.txt"), b"must-survive").unwrap();
        std::fs::create_dir_all(a.join("sub")).unwrap();

        // 1. Self-move via symlinked parent `/tmp/.../sym_a -> a`: MUST NOT wipe `precious_dir`!
        let sym_a = d.join("sym_a");
        std::os::unix::fs::symlink(&a, &sym_a).unwrap();
        assert!(transfer(Transfer::Move, &[dir.clone()], &sym_a, &tracker()).unwrap());
        assert_eq!(
            std::fs::read(dir.join("nested/data.txt")).unwrap(),
            b"must-survive",
            "self-move through symlinked parent must never destroy source directory"
        );

        // 2. Self-move via `..` parent `/tmp/.../a/sub/..`: MUST NOT wipe `precious_dir`!
        let dotdot_a = a.join("sub/..");
        assert!(transfer(Transfer::Move, &[dir.clone()], &dotdot_a, &tracker()).unwrap());
        assert_eq!(
            std::fs::read(dir.join("nested/data.txt")).unwrap(),
            b"must-survive",
            "self-move through .. parent must never destroy source directory"
        );

        // 3. Trailing-slash symlink attack: `/tmp/.../sym_dir/` must unlink ONLY the symlink,
        // NEVER descending into `victim_target`!
        let victim_target = d.join("victim_target");
        std::fs::create_dir_all(&victim_target).unwrap();
        std::fs::write(victim_target.join("secret.txt"), b"keep-me").unwrap();
        let sym_dir = d.join("sym_dir");
        std::os::unix::fs::symlink(&victim_target, &sym_dir).unwrap();
        let trailing = PathBuf::from(format!("{}/", sym_dir.display()));
        assert!(
            open_dir_fd_nofollow(&trailing).is_err(),
            "open_dir_fd_nofollow must refuse trailing-slash symlink"
        );
        assert!(delete_permanent(&[trailing], &tracker()).unwrap());
        assert!(
            std::fs::symlink_metadata(&sym_dir).is_err(),
            "symlink itself should be removed"
        );
        assert_eq!(
            std::fs::read(victim_target.join("secret.txt")).unwrap(),
            b"keep-me",
            "trailing-slash delete_permanent must never follow symlink into target directory"
        );

        // 3b. Trailing `/.` and `/./` symlink attack: `/tmp/.../sym_dir/.` must unlink ONLY the
        // symlink, NEVER dereferencing through `.` to wipe `victim_target`!
        assert_eq!(strip_trailing_slashes(Path::new("/")), PathBuf::from("/"));
        assert_eq!(strip_trailing_slashes(Path::new("/.")), PathBuf::from("/"));
        assert_eq!(strip_trailing_slashes(Path::new("/./.")), PathBuf::from("/"));
        assert_eq!(strip_trailing_slashes(Path::new(".")), PathBuf::from("."));
        assert_eq!(strip_trailing_slashes(Path::new("./.")), PathBuf::from("."));
        assert_eq!(
            strip_trailing_slashes(Path::new("/a/b/././")),
            PathBuf::from("/a/b")
        );
        let sym_dot = d.join("sym_dot");
        std::os::unix::fs::symlink(&victim_target, &sym_dot).unwrap();
        let trailing_dot = PathBuf::from(format!("{}/.", sym_dot.display()));
        let trailing_dot_slash = PathBuf::from(format!("{}/./.", sym_dot.display()));
        assert!(
            open_dir_fd_nofollow(&trailing_dot).is_err(),
            "open_dir_fd_nofollow must refuse trailing `/.` symlink"
        );
        assert!(
            open_dir_fd_nofollow(&trailing_dot_slash).is_err(),
            "open_dir_fd_nofollow must refuse trailing `/./.` symlink"
        );
        assert!(delete_permanent(&[trailing_dot], &tracker()).unwrap());
        assert!(
            std::fs::symlink_metadata(&sym_dot).is_err(),
            "symlink itself should be removed on trailing `/.`"
        );
        assert_eq!(
            std::fs::read(victim_target.join("secret.txt")).unwrap(),
            b"keep-me",
            "trailing `/.` delete_permanent must never follow symlink into target directory"
        );

        // 4. `transfer_opts(..., rename_on_collision = true)` with `ask = None` must auto-rename
        // instead of clobbering an existing destination file.
        let src_dir = d.join("col_src");
        let dst_dir = d.join("col_dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src_f = src_dir.join("note.txt");
        let dst_f = dst_dir.join("note.txt");
        std::fs::write(&src_f, b"incoming").unwrap();
        std::fs::write(&dst_f, b"existing-do-not-clobber").unwrap();
        assert!(transfer_opts(Transfer::Copy, &[src_f], &dst_dir, &tracker(), true).unwrap());
        assert_eq!(std::fs::read(&dst_f).unwrap(), b"existing-do-not-clobber");
        assert_eq!(std::fs::read(dst_dir.join("note (2).txt")).unwrap(), b"incoming");

        // 5. `copy_entry_no_replace` strips SUID/SGID and refuses dangling symlink destinations.
        let suid_src = d.join("suid_bin");
        std::fs::write(&suid_src, b"bin").unwrap();
        std::fs::set_permissions(&suid_src, std::fs::Permissions::from_mode(0o6755)).unwrap();
        let dangling_dst = d.join("dangling_dst");
        let absent_target = d.join("absent_target");
        std::os::unix::fs::symlink(&absent_target, &dangling_dst).unwrap();
        assert!(copy_entry_no_replace(&suid_src, &dangling_dst).is_err());
        assert!(!absent_target.exists());
        let clean_dst = d.join("clean_dst");
        copy_entry_no_replace(&suid_src, &clean_dst).unwrap();
        let mode = std::fs::symlink_metadata(&clean_dst).unwrap().mode() & 0o7777;
        assert_eq!(mode & 0o7000, 0);
        assert_eq!(mode & 0o0777, 0o0755);

        let _ = std::fs::remove_dir_all(&d);
    }
}
