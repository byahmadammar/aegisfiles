//! POSIX / Unix handle-bound and race-resistant filesystem primitives for `rf-archive`.
//!
//! Uses direct C-library symbols linked by `std` on Unix so `rf-archive` keeps its exact locked
//! dependency graph while getting true kernel-level `O_NOFOLLOW`, `O_NONBLOCK`, `O_DIRECTORY`,
//! `openat` / `mkdirat` confinement, and atomic `RENAME_NOREPLACE` (`SYS_renameat2` on Linux,
//! `renamex_np` on macOS, with an atomic `hard_link` + `unlink` fallback).

use std::ffi::{CString, OsStr, c_char, c_int, c_uint};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::ffi::c_long;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
type ModeT = u16;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly"
)))]
type ModeT = u32;

// ---------------------------------------------------------------- platform constants

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use std::ffi::{c_int, c_long};

    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;
    pub const O_CREAT: c_int = 0o100;
    pub const O_EXCL: c_int = 0o200;
    pub const O_CLOEXEC: c_int = 0o2_000_000;
    pub const O_NONBLOCK: c_int = 0o4_000;
    pub const O_PATH: c_int = 0o10_000_000;

    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))]
    pub const O_NOFOLLOW: c_int = 0o100_000;
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )))]
    pub const O_NOFOLLOW: c_int = 0o400_000;

    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))]
    pub const O_DIRECTORY: c_int = 0o40_000;
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )))]
    pub const O_DIRECTORY: c_int = 0o200_000;

    pub const AT_FDCWD: c_int = -100;
    pub const RENAME_NOREPLACE: u32 = 1;

    pub const ELOOP: c_int = 40;
    pub const ENOTDIR: c_int = 20;
    pub const ENOSYS: c_int = 38;
    pub const EOPNOTSUPP: c_int = 95;

    #[cfg(target_arch = "x86_64")]
    pub const SYS_RENAMEAT2: c_long = 316;
    #[cfg(target_arch = "x86")]
    pub const SYS_RENAMEAT2: c_long = 353;
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64"
    ))]
    pub const SYS_RENAMEAT2: c_long = 276;
    #[cfg(target_arch = "arm")]
    pub const SYS_RENAMEAT2: c_long = 382;
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    pub const SYS_RENAMEAT2: c_long = 357;
    #[cfg(target_arch = "s390x")]
    pub const SYS_RENAMEAT2: c_long = 347;
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod sys {
    use std::ffi::c_int;

    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;
    pub const O_CREAT: c_int = 0x0200;
    pub const O_EXCL: c_int = 0x0800;
    pub const O_CLOEXEC: c_int = 0x0100_0000;
    pub const O_NONBLOCK: c_int = 0x0004;
    pub const O_NOFOLLOW: c_int = 0x0100;
    pub const O_DIRECTORY: c_int = 0x0010_0000;
    pub const ELOOP: c_int = 62;
    pub const ENOTDIR: c_int = 20;
    #[cfg(target_os = "macos")]
    pub const RENAME_EXCL: u32 = 0x0000_0004;
    #[cfg(target_os = "macos")]
    pub const ENOSYS: c_int = 78;
    #[cfg(target_os = "macos")]
    pub const ENOTSUP: c_int = 45;
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
mod sys {
    use std::ffi::c_int;

    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;
    pub const O_CREAT: c_int = 0x0200;
    pub const O_EXCL: c_int = 0x0800;
    #[cfg(target_os = "openbsd")]
    pub const O_CLOEXEC: c_int = 0x0001_0000;
    #[cfg(target_os = "netbsd")]
    pub const O_CLOEXEC: c_int = 0x0040_0000;
    #[cfg(not(any(target_os = "openbsd", target_os = "netbsd")))]
    pub const O_CLOEXEC: c_int = 0x0010_0000;
    pub const O_NONBLOCK: c_int = 0x0004;
    pub const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "netbsd")]
    pub const O_DIRECTORY: c_int = 0x0020_0000;
    #[cfg(not(target_os = "netbsd"))]
    pub const O_DIRECTORY: c_int = 0x0002_0000;
    pub const ELOOP: c_int = 62;
    pub const ENOTDIR: c_int = 20;
}

unsafe extern "C" {
    fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
    fn mkdirat(dirfd: c_int, path: *const c_char, mode: ModeT) -> c_int;
    fn renameat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
    ) -> c_int;
    fn linkat(
        olddirfd: c_int,
        oldpath: *const c_char,
        newdirfd: c_int,
        newpath: *const c_char,
        flags: c_int,
    ) -> c_int;
    fn unlinkat(dirfd: c_int, path: *const c_char, flags: c_int) -> c_int;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn syscall(num: c_long, ...) -> c_long;
    #[cfg(target_os = "macos")]
    fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    #[cfg(target_os = "macos")]
    fn renameatx_np(
        fromfd: c_int,
        from: *const c_char,
        tofd: c_int,
        to: *const c_char,
        flags: c_uint,
    ) -> c_int;
}

// ---------------------------------------------------------------- helpers

fn cstring_from_os(s: &OsStr, label: &str) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} contains NUL byte"),
        )
    })
}

/// Returns true if `path` ends with `/` (which on POSIX forces symlink resolution in `open`/`lstat`).
pub(crate) fn has_trailing_slash(path: &Path) -> bool {
    path.as_os_str().as_bytes().last() == Some(&b'/')
}

/// Returns true if `path` ends with `/`, `/.`, `/..`, or is literally `.` or `..`
/// (which either force POSIX directory symlink dereference or confuse `Path::file_name()`).
pub(crate) fn has_trailing_slash_or_dot(path: &Path) -> bool {
    let b = path.as_os_str().as_bytes();
    b.last() == Some(&b'/')
        || b == b"."
        || b == b".."
        || b.ends_with(b"/.")
        || b.ends_with(b"/..")
}

/// Strips trailing `/` bytes while preserving `"/"` so `O_NOFOLLOW` cannot be bypassed by a
/// trailing slash on a directory symlink (e.g. `symlink/`).
pub(crate) fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    PathBuf::from(OsStr::from_bytes(&bytes[..end]))
}

/// Encodes a 96-bit handle-bound identity fingerprint from `(dev, ino, size, mtime, mtime_nsec)`
/// into the crate's `(u32, u32, u32)` tuple.
///
/// Unlike NTFS (which embeds an MFT reuse sequence number in its 64-bit File ID), Linux/POSIX
/// filesystems (ext4, overlayfs, tmpfs) aggressively reuse freed inode numbers immediately after
/// `unlink` + `create`. Mixing `size` and nanosecond `mtime` alongside `(dev, ino)` defeats
/// unlink+recreate inode-reuse swaps AND in-place modifications between approval and commit, while
/// remaining strictly invariant across `fchmod` and `rename` (which only update `ctime`).
pub(crate) fn file_id_from_meta(meta: &fs::Metadata) -> (u32, u32, u32) {
    let mix64 = |mut x: u64| -> u64 {
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    };
    let dev = meta.dev();
    let ino = meta.ino();
    let size = meta.len();
    let mtime_s = meta.mtime() as u64;
    let mtime_ns = meta.mtime_nsec() as u64;
    let h1 = mix64(dev ^ mix64(size ^ mix64(mtime_s ^ mix64(mtime_ns))));
    let h2 = mix64(ino ^ h1);
    ((h1 as u32) ^ ((h1 >> 32) as u32), (h2 >> 32) as u32, h2 as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnixHandleIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

pub(crate) fn query_handle_identity(file: &File, path: &Path) -> io::Result<UnixHandleIdentity> {
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file '{}'", path.display()),
        ));
    }
    Ok(UnixHandleIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

/// Captures `(dev_folded, ino_hi, ino_lo)` via an `O_NOFOLLOW` open handle + `fstat`, returning
/// `Ok(None)` if `path` does not exist and `Err` for symlinks, directories, FIFOs, devices, or
/// sockets. On Linux uses `O_PATH | O_NOFOLLOW` so even `0o000` regular files can be inspected
/// without triggering FIFO/device open side effects.
pub(crate) fn capture_regular_file_id(path: &Path) -> io::Result<Option<(u32, u32, u32)>> {
    if has_trailing_slash(path) {
        let trimmed = strip_trailing_slashes(path);
        return match fs::symlink_metadata(&trimmed) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing directory or symlink path '{}'", path.display()),
            )),
        };
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let open_res = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_PATH | sys::O_NOFOLLOW)
        .open(path);

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let open_res = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_NOFOLLOW | sys::O_NONBLOCK)
        .open(path);

    let file = match open_res {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(sys::ELOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse/symlink path '{}'", path.display()),
            ));
        }
        Err(e) => return Err(e),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular or symlink path '{}'", path.display()),
        ));
    }
    Ok(Some(file_id_from_meta(&meta)))
}

/// Opens an existing regular file for reading with `O_NOFOLLOW | O_NONBLOCK`, then verifies
/// `fstat` reports a regular file (`S_IFREG`). Never follows symlinks and never blocks on FIFOs.
pub(crate) fn open_regular_nofollow_read(path: &Path) -> io::Result<File> {
    if has_trailing_slash(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular or symlink path '{}'", path.display()),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_NOFOLLOW | sys::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(sys::ELOOP) {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing reparse/symlink path '{}'", path.display()),
                )
            } else {
                e
            }
        })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file '{}'", path.display()),
        ));
    }
    Ok(file)
}

/// Opens an existing regular file for reading with `O_NONBLOCK` (allowing user-chosen symlinks
/// to regular archives, while immediately rejecting FIFOs, devices, sockets, and directories).
pub(crate) fn open_regular_nonblock_read(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file '{}'", path.display()),
        ));
    }
    Ok(file)
}

/// Opens an existing regular file for writing with `O_NOFOLLOW | O_NONBLOCK`, then verifies
/// `fstat` reports a regular file (`S_IFREG`). Used when reopening closed `.part` volumes.
pub(crate) fn open_regular_nofollow_write_existing(path: &Path) -> io::Result<File> {
    if has_trailing_slash(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular or symlink path '{}'", path.display()),
        ));
    }
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(sys::O_NOFOLLOW | sys::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(sys::ELOOP) {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing reparse/symlink path '{}'", path.display()),
                )
            } else {
                e
            }
        })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file '{}'", path.display()),
        ));
    }
    Ok(file)
}

/// Creates a brand-new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`), failing if anything
/// (including a dangling symlink) already occupies `path`.
pub(crate) fn create_new_nofollow(path: &Path, mode: Option<u32>) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .custom_flags(sys::O_NOFOLLOW);
    if let Some(m) = mode {
        opts.mode(m);
    }
    opts.open(path)
}

/// Creates a brand-new file exclusively inside an already-pinned directory fd (`openat` with
/// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`).
pub(crate) fn create_new_nofollow_in_dir(dir_fd: &File, leaf: &OsStr) -> io::Result<File> {
    let c_leaf = cstring_from_os(leaf, "filename")?;
    let flags = sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL | sys::O_NOFOLLOW | sys::O_CLOEXEC;
    let fd = unsafe { openat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), flags, 0o666 as c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created, open, owned file descriptor returned by `openat`.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(File::from(owned))
}

/// Verifies that `leaf` inside an already-pinned directory fd either does not exist or is a
/// regular non-symlink file. Rejects live symlinks, dangling symlinks, directories, FIFOs,
/// sockets, and devices without following symlinks or blocking.
pub(crate) fn verify_absent_or_regular_in_dir(
    dir_fd: &File,
    display_path: &Path,
    leaf: &OsStr,
) -> io::Result<()> {
    let c_leaf = cstring_from_os(leaf, "filename")?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = sys::O_RDONLY | sys::O_PATH | sys::O_NOFOLLOW | sys::O_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK | sys::O_CLOEXEC;

    let fd = unsafe { openat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        if err.raw_os_error() == Some(sys::ELOOP) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to overwrite non-regular or reparse sidecar '{}'",
                    display_path.display()
                ),
            ));
        }
        return Err(err);
    }
    // SAFETY: `fd` is a newly opened, owned file descriptor returned by `openat`.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to overwrite non-regular or reparse sidecar '{}'",
                display_path.display()
            ),
        ));
    }
    Ok(())
}

/// Atomically renames `from_leaf` to `to_leaf` strictly within the pinned directory `dir_fd`.
pub(crate) fn renameat_in_dir(dir_fd: &File, from_leaf: &OsStr, to_leaf: &OsStr) -> io::Result<()> {
    let c_from = cstring_from_os(from_leaf, "source filename")?;
    let c_to = cstring_from_os(to_leaf, "destination filename")?;
    let dfd = dir_fd.as_raw_fd();
    let rc = unsafe { renameat(dfd, c_from.as_ptr(), dfd, c_to.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Unlinks `leaf` strictly within the pinned directory `dir_fd`.
pub(crate) fn unlinkat_in_dir(dir_fd: &File, leaf: &OsStr) -> io::Result<()> {
    let c_leaf = cstring_from_os(leaf, "filename")?;
    let rc = unsafe { unlinkat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens `dir` as a directory fd without following a symlink at `dir` (even if `dir` ends with `/`).
pub(crate) fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    let clean = strip_trailing_slashes(dir);
    OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_DIRECTORY | sys::O_NOFOLLOW)
        .open(&clean)
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == sys::ELOOP => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse/symlink directory '{}'", dir.display()),
            ),
            // On Linux, `open(..., O_DIRECTORY | O_NOFOLLOW)` returns `ENOTDIR` for a symlink.
            Some(code) if code == sys::ENOTDIR => {
                if fs::symlink_metadata(&clean).is_ok_and(|m| m.file_type().is_symlink()) {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing reparse/symlink directory '{}'", dir.display()),
                    )
                } else {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("base path is not a directory '{}'", dir.display()),
                    )
                }
            }
            _ => e,
        })
}

fn openat_file(dir_fd: c_int, seg: &OsStr, flags: c_int) -> io::Result<File> {
    let c_seg = cstring_from_os(seg, "path component")?;
    let fd = unsafe { openat(dir_fd, c_seg.as_ptr(), flags | sys::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly created, open, owned file descriptor returned by `openat`.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(File::from(owned))
}

/// Walks `rel_path` strictly inside an already-pinned `base_dir_fd` using `openat` with
/// `O_DIRECTORY | O_NOFOLLOW` for every intermediate segment and `O_NOFOLLOW | O_NONBLOCK` + `fstat`
/// regular-file verification for the final leaf. Zero intermediate-symlink TOCTOU.
pub(crate) fn open_regular_under_dir_fd(
    base_dir_fd: &File,
    base_dir: &Path,
    rel_path: &Path,
) -> io::Result<(File, PathBuf)> {
    let components: Vec<_> = rel_path.components().collect();
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }

    let mut cur_path = base_dir.to_path_buf();
    let mut owned_dir: Option<File> = None;

    for (idx, comp) in components.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing non-normal path component in '{}'",
                    rel_path.display()
                ),
            ));
        };
        cur_path.push(seg);
        let parent_fd = owned_dir
            .as_ref()
            .map_or(base_dir_fd.as_raw_fd(), |f| f.as_raw_fd());
        let is_last = idx + 1 == components.len();
        if !is_last {
            let next_dir = openat_file(
                parent_fd,
                seg,
                sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
            )
            .map_err(|e| match e.raw_os_error() {
                Some(code) if code == sys::ELOOP => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing reparse/symlink path component '{}'",
                        cur_path.display()
                    ),
                ),
                // Linux returns `ENOTDIR` when both `O_DIRECTORY` and `O_NOFOLLOW` hit a symlink.
                Some(code) if code == sys::ENOTDIR => {
                    if fs::symlink_metadata(&cur_path).is_ok_and(|m| m.file_type().is_symlink()) {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "refusing reparse/symlink path component '{}'",
                                cur_path.display()
                            ),
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "intermediate component is not a directory '{}'",
                                cur_path.display()
                            ),
                        )
                    }
                }
                _ => e,
            })?;
            owned_dir = Some(next_dir);
        } else {
            let file = openat_file(
                parent_fd,
                seg,
                sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK,
            )
            .map_err(|e| match e.raw_os_error() {
                Some(code) if code == sys::ELOOP => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing reparse/symlink path component '{}'",
                        cur_path.display()
                    ),
                ),
                _ => e,
            })?;
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("target is not a regular file '{}'", cur_path.display()),
                ));
            }
            return Ok((file, cur_path));
        }
    }

    unreachable!("components was checked non-empty")
}

/// Pins `sidecar_path`'s parent directory (`O_DIRECTORY | O_NOFOLLOW`) and opens `sidecar_path`'s
/// leaf via `openat` (`O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file check).
pub(crate) fn open_sidecar_and_base_dir_nofollow(
    sidecar_path: &Path,
) -> io::Result<(File, File, PathBuf)> {
    if has_trailing_slash_or_dot(sidecar_path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing non-regular or symlink sidecar '{}'",
                sidecar_path.display()
            ),
        ));
    }
    let leaf = sidecar_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar path has no filename '{}'", sidecar_path.display()),
        )
    })?;
    let base_dir = sidecar_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let dir_fd = open_dir_nofollow(&base_dir)?;
    let sidecar_file = openat_file(
        dir_fd.as_raw_fd(),
        leaf,
        sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK,
    )
    .map_err(|e| match e.raw_os_error() {
        Some(code) if code == sys::ELOOP => io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing reparse/symlink sidecar '{}'",
                sidecar_path.display()
            ),
        ),
        _ => e,
    })?;
    let meta = sidecar_file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar is not a regular file '{}'", sidecar_path.display()),
        ));
    }
    Ok((dir_fd, sidecar_file, base_dir))
}

/// Creates `target_dir` strictly inside `dest` by stepping component-by-component with `mkdirat`
/// and `openat(..., O_DIRECTORY | O_NOFOLLOW)`, returning the pinned directory `File` handle for
/// `target_dir` so callers can stage and commit via `openat`/`renameat2` with zero intermediate-dir
/// symlink TOCTOU. `dest` itself may be reached through a user-chosen symlink (e.g. `/tmp` ->
/// `/private/tmp`), while every component strictly inside `dest` MUST be a real non-symlink dir.
pub(crate) fn create_dir_all_confined(dest: &Path, target_dir: &Path) -> io::Result<File> {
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
    let mut cur = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_DIRECTORY)
        .open(dest)?;
    let mut cur_path = dest.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe directory component in '{}'", target_dir.display()),
            ));
        };
        cur_path.push(seg);
        let c_seg = cstring_from_os(seg, "directory component")?;
        let rc = unsafe { mkdirat(cur.as_raw_fd(), c_seg.as_ptr(), 0o777 as ModeT) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
        cur = openat_file(
            cur.as_raw_fd(),
            seg,
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        )
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == sys::ELOOP => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing symlink directory inside destination '{}'",
                    cur_path.display()
                ),
            ),
            Some(code)
                if code == sys::ENOTDIR
                    && fs::symlink_metadata(&cur_path)
                        .is_ok_and(|m| m.file_type().is_symlink()) =>
            {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink directory inside destination '{}'",
                        cur_path.display()
                    ),
                )
            }
            _ => e,
        })?;
    }
    Ok(cur)
}

/// Verifies every directory component between `dest` and `target_dir` is a real non-symlink
/// directory using `openat(..., O_DIRECTORY | O_NOFOLLOW)`, returning the pinned directory `File`.
pub(crate) fn verify_confined_dir(dest: &Path, target_dir: &Path) -> io::Result<File> {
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
    let mut cur = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_DIRECTORY)
        .open(dest)?;
    let mut cur_path = dest.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsafe directory component in '{}'", target_dir.display()),
            ));
        };
        cur_path.push(seg);
        cur = openat_file(
            cur.as_raw_fd(),
            seg,
            sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
        )
        .map_err(|e| match e.raw_os_error() {
            Some(code) if code == sys::ELOOP => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing symlink directory inside destination '{}'",
                    cur_path.display()
                ),
            ),
            Some(code)
                if code == sys::ENOTDIR
                    && fs::symlink_metadata(&cur_path)
                        .is_ok_and(|m| m.file_type().is_symlink()) =>
            {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink directory inside destination '{}'",
                        cur_path.display()
                    ),
                )
            }
            _ => e,
        })?;
    }
    Ok(cur)
}

/// Opens an existing regular file strictly inside `dir_fd` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
/// + `fstat` `S_IFREG`). Zero intermediate-directory symlink TOCTOU.
pub(crate) fn open_regular_nofollow_read_in_dir(
    dir_fd: &File,
    display_path: &Path,
    leaf: &OsStr,
) -> io::Result<File> {
    let file = openat_file(
        dir_fd.as_raw_fd(),
        leaf,
        sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK,
    )
    .map_err(|e| {
        if e.raw_os_error() == Some(sys::ELOOP) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse/symlink path '{}'", display_path.display()),
            )
        } else {
            e
        }
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular file '{}'", display_path.display()),
        ));
    }
    Ok(file)
}

/// Captures `(dev_folded, ino_hi, ino_lo)` for `leaf` strictly inside `dir_fd`, returning
/// `Ok(None)` if absent and `Err(InvalidInput)` for symlinks/dirs/FIFOs/devices/sockets.
pub(crate) fn capture_regular_file_id_in_dir(
    dir_fd: &File,
    display_path: &Path,
    leaf: &OsStr,
) -> io::Result<Option<(u32, u32, u32)>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = sys::O_RDONLY | sys::O_PATH | sys::O_NOFOLLOW;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK;

    let file = match openat_file(dir_fd.as_raw_fd(), leaf, flags) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(sys::ELOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse/symlink path '{}'", display_path.display()),
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing non-regular or symlink path '{}'",
                display_path.display()
            ),
        ));
    }
    Ok(Some(file_id_from_meta(&meta)))
}

/// Atomic dirfd-pinned `linkat(..., 0)` + `unlinkat` non-replacing move for filesystems lacking
/// `renameat2(RENAME_NOREPLACE)`. Fails closed on any `linkat` error (never clobbers).
fn linkat_unlinkat_noreplace_in_dir(
    dir_fd: &File,
    c_from: &CString,
    c_to: &CString,
) -> io::Result<()> {
    let dfd = dir_fd.as_raw_fd();
    let rc = unsafe { linkat(dfd, c_from.as_ptr(), dfd, c_to.as_ptr(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let urc = unsafe { unlinkat(dfd, c_from.as_ptr(), 0) };
    if urc != 0 {
        let err = io::Error::last_os_error();
        let _ = unsafe { unlinkat(dfd, c_to.as_ptr(), 0) };
        return Err(err);
    }
    Ok(())
}

/// Atomically renames `from_leaf` to `to_leaf` strictly inside `dir_fd`, failing with
/// `AlreadyExists` (`EEXIST`) if `to_leaf` already exists (including regular files, directories,
/// and dangling symlinks). Zero intermediate-directory symlink TOCTOU and zero clobber fallback.
pub(crate) fn renameat_noreplace_in_dir(
    dir_fd: &File,
    from_leaf: &OsStr,
    to_leaf: &OsStr,
) -> io::Result<()> {
    let c_from = cstring_from_os(from_leaf, "source filename")?;
    let c_to = cstring_from_os(to_leaf, "destination filename")?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let dfd = dir_fd.as_raw_fd() as c_long;
        let rc = unsafe {
            syscall(
                sys::SYS_RENAMEAT2,
                dfd,
                c_from.as_ptr(),
                dfd,
                c_to.as_ptr(),
                sys::RENAME_NOREPLACE as c_long,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == sys::ENOSYS || code == sys::EOPNOTSUPP
        ) {
            return linkat_unlinkat_noreplace_in_dir(dir_fd, &c_from, &c_to);
        }
        return Err(err);
    }

    #[cfg(target_os = "macos")]
    {
        let dfd = dir_fd.as_raw_fd();
        let rc = unsafe {
            renameatx_np(dfd, c_from.as_ptr(), dfd, c_to.as_ptr(), sys::RENAME_EXCL)
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == sys::ENOSYS || code == sys::ENOTSUP
        ) {
            return linkat_unlinkat_noreplace_in_dir(dir_fd, &c_from, &c_to);
        }
        return Err(err);
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        linkat_unlinkat_noreplace_in_dir(dir_fd, &c_from, &c_to)
    }
}

/// Atomically renames `from` to `to`, failing with `AlreadyExists` (`EEXIST`) if `to` already
/// exists (including a regular file, directory, or dangling symlink).
///
/// Uses `SYS_renameat2(..., RENAME_NOREPLACE)` on Linux/Android and `renamex_np(..., RENAME_EXCL)`
/// on macOS, falling back strictly to atomic `hard_link` + `unlink` ONLY when the kernel/FS
/// reports `ENOSYS` / `EOPNOTSUPP` (`ENOTSUP` on macOS). Never falls back to clobbering `rename`.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let src = cstring_from_os(from.as_os_str(), "source path")?;
    let dst = cstring_from_os(to.as_os_str(), "destination path")?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let rc = unsafe {
            syscall(
                sys::SYS_RENAMEAT2,
                sys::AT_FDCWD as c_long,
                src.as_ptr(),
                sys::AT_FDCWD as c_long,
                dst.as_ptr(),
                sys::RENAME_NOREPLACE as c_long,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == sys::ENOSYS || code == sys::EOPNOTSUPP
        ) {
            return rename_noreplace_fallback(from, to);
        }
        return Err(err);
    }

    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), sys::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == sys::ENOSYS || code == sys::ENOTSUP
        ) {
            return rename_noreplace_fallback(from, to);
        }
        return Err(err);
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (src, dst);
        rename_noreplace_fallback(from, to)
    }
}

/// Strictly atomic `hard_link` + `unlink` fallback for filesystems/kernels lacking
/// `renameat2(RENAME_NOREPLACE)`. Fails closed on any `hard_link` error (directories, non-hardlink
/// filesystems, `EPERM`/`EMLINK`) rather than falling back to a racy clobbering `fs::rename`.
/// Exposed `pub(crate)` so adversarial unit tests can exercise the fallback path directly too.
pub(crate) fn rename_noreplace_fallback(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)?;
    if let Err(e) = fs::remove_file(from) {
        // Best-effort undo so we do not leave duplicated directory entries on unlink failure.
        let _ = fs::remove_file(to);
        return Err(e);
    }
    Ok(())
}

/// Best-effort `fsync` of `path`'s parent directory so renames/creates survive sudden power loss.
pub(crate) fn fsync_parent_dir(path: &Path) {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(dir) = OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_DIRECTORY)
        .open(parent)
    {
        let _ = dir.sync_all();
    }
}
