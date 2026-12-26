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

/// Shared cross-platform security primitives for constant-time digest verification,
/// symlink/reparse-safe handle-bound file reads, and crash-safe atomic file writes.
pub mod sec {
    use std::collections::hash_map::RandomState;
    use std::fs::{File, OpenOptions};
    use std::hash::BuildHasher;
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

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

    #[cfg(windows)]
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    #[cfg(windows)]
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    /// Constant-time byte-slice comparison (no early exit on content mismatch).
    pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    /// Strictly decodes a 64-character ASCII hex SHA-256 digest (case-insensitive, no whitespace).
    pub fn decode_sha256_hex(hex: &str) -> Option<[u8; 32]> {
        let bytes = hex.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = hex_nibble(bytes[2 * i])?;
            let lo = hex_nibble(bytes[2 * i + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Some(out)
    }

    /// Encodes bytes as lowercase hexadecimal.
    pub fn encode_hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Compares a 32-byte SHA-256 digest against a strictly formatted 64-hex-char string in constant time.
    /// Returns `None` if `expected_hex` is not a valid 64-char ASCII hex string.
    pub fn ct_eq_sha256_hex(actual: &[u8; 32], expected_hex: &str) -> Option<bool> {
        let expected = decode_sha256_hex(expected_hex)?;
        Some(ct_eq_bytes(actual, &expected))
    }

    /// Compares two 64-char ASCII hex SHA-256 strings in constant time (case-insensitive).
    /// Returns `None` if either input is not valid 64-char ASCII hex.
    pub fn ct_eq_sha256_hex_pair(a_hex: &str, b_hex: &str) -> Option<bool> {
        let a = decode_sha256_hex(a_hex)?;
        let b = decode_sha256_hex(b_hex)?;
        Some(ct_eq_bytes(&a, &b))
    }

    /// On Unix, strips trailing `/` and `/.` segments (preserving bare `/` and `.`, normalizing
    /// `/.` -> `/`) so `lstat` / `O_NOFOLLOW` inspects the symlink itself instead of resolving through it.
    pub fn strip_trailing_slashes_unix(path: &Path) -> std::borrow::Cow<'_, Path> {
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let bytes = path.as_os_str().as_bytes();
            let mut end = bytes.len();
            loop {
                let before = end;
                while end > 1 && bytes[end - 1] == b'/' {
                    end -= 1;
                }
                if end >= 2 && bytes[end - 2] == b'/' && bytes[end - 1] == b'.' {
                    end = if end == 2 { 1 } else { end - 2 };
                }
                if end == before {
                    break;
                }
            }
            if end != bytes.len() {
                return std::borrow::Cow::Owned(PathBuf::from(OsStr::from_bytes(&bytes[..end])));
            }
        }
        std::borrow::Cow::Borrowed(path)
    }

    /// Returns true if `path` is a symlink or (on Windows) a reparse point / junction.
    pub fn is_symlink_or_reparse(path: &Path) -> io::Result<bool> {
        let target = strip_trailing_slashes_unix(path);
        let meta = std::fs::symlink_metadata(target.as_ref())?;
        if meta.file_type().is_symlink() {
            return Ok(true);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Opens `path` read-only without following a symlink/reparse point at the final component,
    /// without blocking on FIFOs (`O_NONBLOCK`), and verifies on the opened handle (`fstat`)
    /// that the target is a plain regular file.
    pub fn open_regular_read_nofollow(path: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to read symlink",
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to read reparse point",
                ));
            }
        }
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a regular file",
            ));
        }
        Ok(file)
    }

    /// Opens `path` read-only, allowing symlinks to regular files (e.g. user dotfiles),
    /// while using `O_NONBLOCK` on Unix and checking `fstat` on the open handle so FIFOs,
    /// device nodes, sockets, and directories are rejected without hanging.
    pub fn open_regular_read_follow(path: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NONBLOCK);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a regular file",
            ));
        }
        Ok(file)
    }

    /// Handle-bound regular-file read refusing symlinks/reparse points and FIFOs/devices.
    /// If `max_bytes` is set, returns `InvalidData` when the file exceeds `max_bytes`.
    pub fn read_regular_to_vec_nofollow(path: &Path, max_bytes: Option<u64>) -> io::Result<Vec<u8>> {
        let mut file = open_regular_read_nofollow(path)?;
        if let Some(limit) = max_bytes {
            let meta = file.metadata()?;
            if meta.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("file exceeds maximum allowed size of {limit} bytes"),
                ));
            }
            let mut buf = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
            let mut limited = file.take(limit.saturating_add(1));
            limited.read_to_end(&mut buf)?;
            if buf.len() as u64 > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("file exceeds maximum allowed size of {limit} bytes"),
                ));
            }
            Ok(buf)
        } else {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            Ok(buf)
        }
    }

    /// Handle-bound UTF-8 regular-file read refusing symlinks/reparse points and FIFOs/devices.
    pub fn read_regular_to_string_nofollow(
        path: &Path,
        max_bytes: Option<u64>,
    ) -> io::Result<String> {
        let bytes = read_regular_to_vec_nofollow(path, max_bytes)?;
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Best-effort fsync of directory `dir` itself so renames/unlinks inside it are crash-durable on POSIX.
    pub fn sync_dir(dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let target = strip_trailing_slashes_unix(dir);
            let mut opts = OpenOptions::new();
            opts.read(true);
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
            }
            let handle = opts.open(target.as_ref())?;
            if let Err(e) = handle.sync_all() {
                // Some pseudo/network filesystems return EINVAL/EBADF/EROFS on directory fsync.
                if !matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput
                        | io::ErrorKind::Unsupported
                        | io::ErrorKind::PermissionDenied
                ) {
                    return Err(e);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
        }
        Ok(())
    }

    /// Best-effort fsync of the parent directory of `path` so renames/unlinks are crash-durable on POSIX.
    pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        sync_dir(parent)
    }

    /// Generates an unpredictable 64-bit value mixing PID, monotonic sequence, timestamp, and RandomState entropy.
    pub fn next_entropy_u64() -> u64 {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        RandomState::new().hash_one((std::process::id(), seq, nanos))
    }

    /// Creates a new uniquely named temporary file inside `dir` using `create_new(true)` (`O_CREAT|O_EXCL`),
    /// guaranteeing it never follows a pre-existing symlink or clobbers an existing file.
    pub fn create_unique_temp_file(dir: &Path, prefix: &str) -> io::Result<(File, PathBuf)> {
        let safe_prefix: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
            .take(40)
            .collect();
        let safe_prefix = if safe_prefix.is_empty() {
            "tmp"
        } else {
            safe_prefix.as_str()
        };
        let pid = std::process::id();
        for _ in 0..64 {
            let rand = next_entropy_u64();
            let candidate = dir.join(format!(".{safe_prefix}.{pid}.{rand:016x}.tmp"));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => return Ok((file, candidate)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        ))
    }

    /// Atomically writes `data` to `path` via an unpredictable `create_new(true)` temporary file
    /// in the same parent directory, `flush()` + `sync_all()`, atomic `rename`, and parent-dir sync.
    pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if parent != Path::new(".") {
            std::fs::create_dir_all(parent)?;
        }
        let prefix = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let (mut file, tmp_path) = create_unique_temp_file(parent, prefix)?;
        let write_res = (|| -> io::Result<()> {
            file.write_all(data)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        let mut rename_err = None;
        #[cfg(windows)]
        let attempts = 4;
        #[cfg(not(windows))]
        let attempts = 1;
        for attempt in 0..attempts {
            match std::fs::rename(&tmp_path, path) {
                Ok(()) => {
                    rename_err = None;
                    break;
                }
                Err(e) => {
                    let retryable = cfg!(windows)
                        && attempt + 1 < attempts
                        && e.kind() == io::ErrorKind::PermissionDenied;
                    rename_err = Some(e);
                    if retryable {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    } else {
                        break;
                    }
                }
            }
        }
        if let Some(e) = rename_err {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        let _ = sync_parent_dir(path);
        Ok(())
    }

    /// Like [`atomic_write_bytes`], but also refuses to overwrite if `path` is currently
    /// a symlink, reparse point, directory, FIFO, socket, device, or any non-regular file.
    pub fn atomic_write_bytes_nofollow(path: &Path, data: &[u8]) -> io::Result<()> {
        let target = strip_trailing_slashes_unix(path);
        match std::fs::symlink_metadata(target.as_ref()) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to overwrite symlink or non-regular file",
                    ));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "refusing to overwrite reparse point",
                        ));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        atomic_write_bytes(target.as_ref(), data)
    }
}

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

/// Renames an unreadable settings/data file to `<name>.bozuk-<ms>-<pid>-<seq>-<rand>` without
/// overwriting any existing backup (including dangling symlinks). Fails closed (`Err`) if the
/// move fails so callers can abort overwriting the corrupt file on disk (Codex A11).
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
    let src_meta = std::fs::symlink_metadata(path)?;
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();

    let can_hard_link =
        cfg!(not(windows)) && src_meta.is_file() && !src_meta.file_type().is_symlink();
    for attempt in 0..1024u32 {
        let rand = sec::next_entropy_u64();
        let mut name = base_name.clone();
        if attempt == 0 {
            name.push(format!(".bozuk-{ms}-{pid}-{seq}-{rand:08x}"));
        } else {
            name.push(format!(".bozuk-{ms}-{pid}-{seq}-{rand:08x}-{attempt}"));
        }
        let dest = path.with_file_name(name);

        if can_hard_link {
            match std::fs::hard_link(path, &dest) {
                Ok(()) => {
                    if let Err(e) = std::fs::remove_file(path) {
                        let _ = std::fs::remove_file(&dest);
                        return Err(e);
                    }
                    let _ = sec::sync_parent_dir(&dest);
                    return Ok(dest);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    // Filesystem may not support hard links (e.g. FAT32/FUSE); fall back to
                    // non-clobber check + rename_no_replace below.
                }
            }
        }

        if std::fs::symlink_metadata(&dest).is_ok() {
            continue;
        }
        match rename_no_replace(path, &dest) {
            Ok(()) => {
                let _ = sec::sync_parent_dir(&dest);
                return Ok(dest);
            }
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
/// Uses `O_NONBLOCK` + handle-bound regular-file verification so FIFOs, sockets, device nodes,
/// and directories are rejected without hanging.
pub fn read_config(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut last = None;
    for attempt in 0..3 {
        let res = sec::open_regular_read_follow(path).and_then(|mut file| {
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            Ok(text)
        });
        match res {
            Ok(t) => return Ok(t),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::InvalidData
                    || e.kind() == std::io::ErrorKind::InvalidInput =>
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

#[cfg(test)]
mod sec_tests {
    use super::*;
    use std::path::PathBuf;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rf-core-sec-{name}-{}-{}",
            std::process::id(),
            sec::next_entropy_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ct_eq_and_sha256_hex_validation_adversarial() {
        let digest = [0xab_u8; 32];
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        let mixed = "aB".repeat(32);
        assert_eq!(sec::ct_eq_sha256_hex(&digest, &lower), Some(true));
        assert_eq!(sec::ct_eq_sha256_hex(&digest, &upper), Some(true));
        assert_eq!(sec::ct_eq_sha256_hex(&digest, &mixed), Some(true));

        let mut wrong = digest;
        wrong[31] ^= 1;
        assert_eq!(sec::ct_eq_sha256_hex(&wrong, &lower), Some(false));

        // Reject empty, whitespace-padded, wrong length, non-hex, NUL.
        assert_eq!(sec::decode_sha256_hex(""), None);
        assert_eq!(sec::decode_sha256_hex(&" ".repeat(64)), None);
        assert_eq!(sec::decode_sha256_hex(&format!(" {lower}")), None);
        assert_eq!(sec::decode_sha256_hex(&format!("{lower}\n")), None);
        assert_eq!(sec::decode_sha256_hex(&"a".repeat(63)), None);
        assert_eq!(sec::decode_sha256_hex(&"a".repeat(65)), None);
        assert_eq!(sec::decode_sha256_hex(&format!("{}g", "a".repeat(63))), None);
        assert_eq!(sec::decode_sha256_hex(&format!("{}\0", "a".repeat(63))), None);
    }

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_tmp() {
        let dir = test_dir("atomic");
        let target = dir.join("state.json");
        sec::atomic_write_bytes(&target, b"first").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        sec::atomic_write_bytes(&target, b"second").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second");
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1, "no orphan temp files should remain");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_read_nofollow_rejects_symlink_dir_and_fifo_without_blocking() {
        let dir = test_dir("nofollow");
        let real = dir.join("real.txt");
        std::fs::write(&real, b"secret").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(
            sec::open_regular_read_nofollow(&link).is_err(),
            "O_NOFOLLOW must reject symlink"
        );
        assert!(
            sec::open_regular_read_nofollow(&dir).is_err(),
            "directory must be rejected as non-regular file"
        );
        assert!(
            sec::atomic_write_bytes_nofollow(&link, b"evil").is_err(),
            "atomic_write_bytes_nofollow must refuse symlink target"
        );
        assert_eq!(std::fs::read(&real).unwrap(), b"secret");

        // Create a FIFO and verify neither open_regular_read_nofollow nor read_config hangs.
        let fifo = dir.join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());
        assert!(sec::open_regular_read_nofollow(&fifo).is_err());
        assert!(read_config(&fifo).is_err());
        assert!(
            sec::atomic_write_bytes_nofollow(&fifo, b"overwrite").is_err(),
            "atomic_write_bytes_nofollow must refuse overwriting an existing FIFO"
        );
        // Verify FIFO is still a FIFO (not replaced by a regular file).
        assert!(
            !std::fs::symlink_metadata(&fifo).unwrap().is_file(),
            "FIFO must remain intact after refused atomic_write_bytes_nofollow"
        );

        // Trailing slash and trailing `/.` on a symlinked directory must still be detected as a symlink.
        let sub = dir.join("real_sub");
        std::fs::create_dir_all(&sub).unwrap();
        let sym_sub = dir.join("sym_sub");
        std::os::unix::fs::symlink(&sub, &sym_sub).unwrap();
        let sym_sub_slash = std::path::PathBuf::from(format!("{}/", sym_sub.display()));
        let sym_sub_dot = std::path::PathBuf::from(format!("{}/.", sym_sub.display()));
        let sym_sub_dot_slash = std::path::PathBuf::from(format!("{}/././", sym_sub.display()));
        assert_eq!(sec::is_symlink_or_reparse(&sym_sub_slash).unwrap(), true);
        assert_eq!(sec::is_symlink_or_reparse(&sym_sub_dot).unwrap(), true);
        assert_eq!(sec::is_symlink_or_reparse(&sym_sub_dot_slash).unwrap(), true);
        assert_eq!(
            sec::strip_trailing_slashes_unix(std::path::Path::new("/.")).as_ref(),
            std::path::Path::new("/")
        );
        assert_eq!(
            sec::strip_trailing_slashes_unix(std::path::Path::new("/")).as_ref(),
            std::path::Path::new("/")
        );
        assert_eq!(
            sec::strip_trailing_slashes_unix(std::path::Path::new(".")).as_ref(),
            std::path::Path::new(".")
        );
        assert!(sec::sync_dir(&sub).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn backup_corrupt_checked_preserves_file_and_never_clobbers_dangling_symlink() {
        assert_eq!(
            backup_corrupt_checked(std::path::Path::new(""))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            backup_corrupt_checked(std::path::Path::new("/"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let dir = test_dir("bozuk");
        let broken = dir.join("settings.toml");
        std::fs::write(&broken, b"not = [valid").unwrap();
        let backed = backup_corrupt_checked(&broken).unwrap();
        assert!(!broken.exists());
        assert!(backed.file_name().unwrap().to_string_lossy().contains(".bozuk-"));
        assert_eq!(std::fs::read(&backed).unwrap(), b"not = [valid");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

