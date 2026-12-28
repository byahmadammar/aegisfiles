//! Handle-bound streaming SHA-256 / CRC32 digests and traversal-safe `.sha256` sidecar verification.
//!
//! Uses workspace `sha2::Sha256` (hardware SHA-NI / AVX2 accelerated) paired with
//! `crc32fast::Hasher` and fixed 64 KiB streaming buffers (`O(1)` memory on multi-GB files).

use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(not(unix))]
use std::fs::{self, OpenOptions};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};

const STREAM_BUF_LEN: usize = 64 * 1024;
const MAX_SIDECAR_BYTES: u64 = 16 * 1024 * 1024;
/// FIPS 180-4 maximum SHA-256 input length: 2^64 - 1 bits = 2^61 - 1 bytes.
const MAX_SHA256_BYTES: u64 = (1u64 << 61) - 1;
#[cfg(windows)]
const REPARSE_POINT_ATTR: u32 = 0x0400;

/// Optional resource bounds for `.sha256` manifest verification (used by MCP to prevent DoS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyLimits {
    /// Maximum number of entries permitted in a single `.sha256` manifest.
    pub max_entries: Option<usize>,
    /// Maximum cumulative bytes allowed to be hashed across all entries in a single verification.
    pub max_total_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDigest {
    pub sha256: String,
    pub crc32: String,
    pub bytes_read: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarVerifyEntry {
    pub relative_path: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub crc32: Option<String>,
    pub bytes_read: Option<u64>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarVerifyReport {
    pub base_dir: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub all_ok: bool,
    pub entries: Vec<SidecarVerifyEntry>,
}

/// FIPS 180-4 streaming SHA-256 wrapper backed by workspace `sha2::Sha256`.
#[derive(Clone)]
struct Sha256State {
    hasher: Sha256,
    total_bytes: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            total_bytes: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .checked_add(data.len() as u64)
            .filter(|&n| n <= MAX_SHA256_BYTES)
            .expect("sha256 message length exceeds FIPS 180-4 2^64-1 bit limit");
        self.hasher.update(data);
    }

    fn finalize_hex(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

/// Streams `reader` using a fixed 64 KiB buffer and returns lowercase hex SHA-256, CRC32, and byte count,
/// aborting immediately with `InvalidData` if `max_bytes` is exceeded.
pub fn stream_reader_digests_with_limit(
    reader: &mut dyn Read,
    max_bytes: Option<u64>,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    let mut sha = Sha256State::new();
    let mut crc = crc32fast::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_LEN];
    let mut bytes_read = 0u64;

    loop {
        if cancel() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "checksum cancelled",
            ));
        }
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        bytes_read = bytes_read
            .checked_add(n as u64)
            .filter(|&total| total <= MAX_SHA256_BYTES)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "byte count overflow"))?;
        if let Some(cap) = max_bytes
            && bytes_read > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hashed bytes exceeded maximum limit of {cap} bytes"),
            ));
        }
        let chunk = &buf[..n];
        sha.update(chunk);
        crc.update(chunk);
    }

    Ok(FileDigest {
        sha256: sha.finalize_hex(),
        crc32: format!("{:08x}", crc.finalize()),
        bytes_read,
    })
}

/// Streams `reader` using a fixed 64 KiB buffer and returns lowercase hex SHA-256, CRC32, and byte count.
pub fn stream_reader_digests(
    reader: &mut dyn Read,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    stream_reader_digests_with_limit(reader, None, cancel)
}

#[cfg(not(unix))]
fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & REPARSE_POINT_ATTR) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(windows)]
fn to_extended_win_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") || raw.len() < 240 {
        return path.to_path_buf();
    }
    if raw.split(['\\', '/']).any(|seg| seg == "." || seg == "..") {
        return path.to_path_buf();
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let normalized = raw.replace('/', "\\");
        return PathBuf::from(format!(r"\\?\{normalized}"));
    }
    path.to_path_buf()
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HandleIdentity {
    vol: u32,
    index_high: u32,
    index_low: u32,
    size: u64,
    mtime_high: u32,
    mtime_low: u32,
}

#[cfg(windows)]
fn query_handle_identity_with_links(file: &File, path: &Path) -> io::Result<(HandleIdentity, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(
        |e| {
            io::Error::other(format!(
                "GetFileInformationByHandle '{}': {e}",
                path.display()
            ))
        },
    )?;

    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing reparse point '{}'", path.display()),
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing directory '{}'", path.display()),
        ));
    }

    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    Ok((
        HandleIdentity {
            vol: info.dwVolumeSerialNumber,
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
            size,
            mtime_high: info.ftLastWriteTime.dwHighDateTime,
            mtime_low: info.ftLastWriteTime.dwLowDateTime,
        },
        info.nNumberOfLinks,
    ))
}

#[cfg(windows)]
fn query_handle_identity(file: &File, path: &Path) -> io::Result<HandleIdentity> {
    query_handle_identity_with_links(file, path).map(|(id, _)| id)
}

#[cfg(windows)]
fn open_regular_non_reparse_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
    const FILE_FLAG_SEQUENTIAL_SCAN_RAW: u32 = 0x0800_0000;
    const FILE_SHARE_READ_RAW: u32 = 0x0000_0001;

    let open_path = to_extended_win_path(path);
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_RAW)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW | FILE_FLAG_SEQUENTIAL_SCAN_RAW)
        .open(&open_path)
}

#[cfg(unix)]
fn open_regular_non_reparse_read(path: &Path) -> io::Result<File> {
    crate::posix_fs::open_regular_nofollow_read(path)
}

#[cfg(not(any(windows, unix)))]
fn open_regular_non_reparse_read(path: &Path) -> io::Result<File> {
    let lmeta = fs::symlink_metadata(path)?;
    if is_reparse_metadata(&lmeta) || !lmeta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-regular or symlink path '{}'", path.display()),
        ));
    }
    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("opened path '{}' is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn final_path_of_handle_raw(file: &File, label: &Path) -> io::Result<(String, String)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    };
    let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_DOS.0 | FILE_NAME_NORMALIZED.0);
    let mut buf = vec![0u16; 512];
    let mut len = unsafe {
        GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, flags)
    } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= buf.len() {
        buf.resize(len + 2, 0);
        len = unsafe {
            GetFinalPathNameByHandleW(HANDLE(file.as_raw_handle()), &mut buf, flags)
        } as usize;
        if len == 0 || len >= buf.len() {
            return Err(io::Error::other(format!(
                "GetFinalPathNameByHandleW failed for '{}'",
                label.display()
            )));
        }
    }
    let raw = String::from_utf16(&buf[..len])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut trimmed_raw = raw.trim_end_matches('\\').to_string();
    let lower = trimmed_raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&trimmed_raw)
        .trim_end_matches('\\')
        .to_lowercase();
    if trimmed_raw.ends_with(':') {
        trimmed_raw.push('\\');
    }
    Ok((trimmed_raw, lower))
}

#[cfg(windows)]
fn final_path_of_handle(file: &File, label: &Path) -> io::Result<String> {
    final_path_of_handle_raw(file, label).map(|(_, lower)| lower)
}

#[cfg(windows)]
struct PinnedNonReparseDir {
    _handle: File,
    raw_extended: String,
    final_lower: String,
    vol: u32,
}

#[cfg(windows)]
fn open_pinned_non_reparse_dir(dir: &Path) -> io::Result<PinnedNonReparseDir> {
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
    // Omit `FILE_SHARE_DELETE` (4) so the pinned directory cannot be renamed, unlinked, or
    // swapped with an NTFS junction while this handle stays open.
    const SHARE_NO_DELETE: u32 = 1 | 2;
    let clean = strip_trailing_separators(dir);
    let open_path = to_extended_win_path(&clean);
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES_RAW)
        .share_mode(SHARE_NO_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS_RAW | FILE_FLAG_OPEN_REPARSE_POINT_RAW)
        .open(&open_path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(
        |e| {
            io::Error::other(format!(
                "GetFileInformationByHandle '{}': {e}",
                dir.display()
            ))
        },
    )?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing reparse directory '{}'", dir.display()),
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("base path is not a directory '{}'", dir.display()),
        ));
    }
    let (raw_extended, final_lower) = final_path_of_handle_raw(&file, dir)?;
    Ok(PinnedNonReparseDir {
        _handle: file,
        raw_extended,
        final_lower,
        vol: info.dwVolumeSerialNumber,
    })
}

#[cfg(windows)]
fn stream_file_digests_within_base(
    pinned_base: &PinnedNonReparseDir,
    rel_path: &Path,
    max_bytes: Option<u64>,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    let comps: Vec<_> = rel_path.components().collect();
    if comps.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }
    let (dir_comps, leaf_comp) = comps.split_at(comps.len() - 1);
    let leaf = leaf_comp[0].as_os_str();

    // Pin every intermediate directory from `pinned_base` down to the leaf's parent without
    // `FILE_SHARE_DELETE`. NTFS directories cannot be hard-linked, so `final_lower` on every
    // directory handle is exact and deterministic, eliminating intermediate-junction TOCTOU.
    let mut pinned_ancestors: Vec<PinnedNonReparseDir> = Vec::with_capacity(dir_comps.len());
    let mut cur_raw = PathBuf::from(&pinned_base.raw_extended);
    let mut expected_dir_lower = pinned_base.final_lower.clone();
    for comp in dir_comps {
        cur_raw.push(comp.as_os_str());
        expected_dir_lower.push('\\');
        expected_dir_lower.push_str(&comp.as_os_str().to_string_lossy().to_lowercase());
        let pinned_dir = open_pinned_non_reparse_dir(&cur_raw)?;
        if pinned_dir.final_lower != expected_dir_lower {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing redirected directory '{}' (resolved outside base directory)",
                    cur_raw.display()
                ),
            ));
        }
        cur_raw = PathBuf::from(&pinned_dir.raw_extended);
        pinned_ancestors.push(pinned_dir);
    }

    let parent_vol = pinned_ancestors
        .last()
        .map_or(pinned_base.vol, |d| d.vol);
    let leaf_path = cur_raw.join(leaf);
    let mut file = open_regular_non_reparse_read(&leaf_path)?;
    let (before, n_links) = query_handle_identity_with_links(&file, &leaf_path)?;
    if let Some(cap) = max_bytes
        && before.size > cap
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' size ({} bytes) exceeds remaining byte limit ({cap} bytes)",
                leaf_path.display(),
                before.size
            ),
        ));
    }

    let expected_final = format!(
        "{}\\{}",
        expected_dir_lower,
        leaf.to_string_lossy().to_lowercase()
    );
    let actual_final = final_path_of_handle(&file, &leaf_path)?;
    // On NTFS hard-linked files (`n_links > 1`), `GetFinalPathNameByHandleW` may report any
    // link path for the same MFT entry. Since every ancestor directory up to the leaf parent is
    // pinned open non-reparse without `FILE_SHARE_DELETE`, the leaf was opened directly inside
    // that pinned parent with `FILE_FLAG_OPEN_REPARSE_POINT`, and `before` proved non-reparse
    // regular file on the same volume, allow genuine same-volume NTFS hard links cleanly.
    if actual_final != expected_final && !(n_links > 1 && before.vol == parent_vol) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing redirected path '{}' (resolved outside base directory)",
                leaf_path.display()
            ),
        ));
    }

    // Keep ancestor handles pinned until after the leaf has been opened and identity-bound.
    drop(pinned_ancestors);

    let digest = stream_reader_digests_with_limit(&mut file, max_bytes, cancel)?;
    let after = query_handle_identity(&file, &leaf_path)?;
    if before != after || digest.bytes_read != before.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' mutated while hashing (before={before:?}, after={after:?}, bytes_read={})",
                leaf_path.display(),
                digest.bytes_read
            ),
        ));
    }
    Ok(digest)
}

fn stream_open_file_digests_bound_with_limit(
    mut file: File,
    path: &Path,
    max_bytes: Option<u64>,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    #[cfg(windows)]
    {
        let before = query_handle_identity(&file, path)?;
        if let Some(cap) = max_bytes
            && before.size > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "file '{}' size ({} bytes) exceeds remaining byte limit ({cap} bytes)",
                    path.display(),
                    before.size
                ),
            ));
        }
        let digest = stream_reader_digests_with_limit(&mut file, max_bytes, cancel)?;
        let after = query_handle_identity(&file, path)?;
        if before != after || digest.bytes_read != before.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "file '{}' mutated while hashing (before={before:?}, after={after:?}, bytes_read={})",
                    path.display(),
                    digest.bytes_read
                ),
            ));
        }
        Ok(digest)
    }
    #[cfg(unix)]
    {
        let before = crate::posix_fs::query_handle_identity(&file, path)?;
        if let Some(cap) = max_bytes
            && before.size > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "file '{}' size ({} bytes) exceeds remaining byte limit ({cap} bytes)",
                    path.display(),
                    before.size
                ),
            ));
        }
        let digest = stream_reader_digests_with_limit(&mut file, max_bytes, cancel)?;
        let after = crate::posix_fs::query_handle_identity(&file, path)?;
        if before != after || digest.bytes_read != before.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "file '{}' mutated while hashing (before={before:?}, after={after:?}, bytes_read={})",
                    path.display(),
                    digest.bytes_read
                ),
            ));
        }
        Ok(digest)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let before = file.metadata()?;
        if let Some(cap) = max_bytes
            && before.len() > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "file '{}' size ({} bytes) exceeds remaining byte limit ({cap} bytes)",
                    path.display(),
                    before.len()
                ),
            ));
        }
        let digest = stream_reader_digests_with_limit(&mut file, max_bytes, cancel)?;
        let after = file.metadata()?;
        if before.len() != after.len()
            || before.modified().ok() != after.modified().ok()
            || digest.bytes_read != before.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("file '{}' mutated while hashing", path.display()),
            ));
        }
        Ok(digest)
    }
}

fn stream_open_file_digests_bound(
    file: File,
    path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    stream_open_file_digests_bound_with_limit(file, path, None, cancel)
}

/// Opens `path` without following reparse points, pins its identity before reading, streams with
/// a fixed 64 KiB buffer, and re-verifies identity/size/mtime on the same open handle after EOF.
pub fn stream_file_digests_handle_bound(
    path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    let file = open_regular_non_reparse_read(path)?;
    stream_open_file_digests_bound(file, path, cancel)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn is_windows_reserved_name(component: &str) -> bool {
    // Win32 strips trailing spaces before the first dot (e.g. `CON .txt` -> `CON`).
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if let Some(suffix) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        return matches!(
            suffix,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        );
    }
    false
}

/// Validates a relative path from a `.sha256` sidecar manifest, rejecting traversal, absolute
/// paths, drive prefixes, UNC paths, ADS `:`, control chars, wildcards, trailing dots/spaces,
/// and Windows reserved device names.
pub fn validate_sidecar_relative_path(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sidecar path is empty",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar path must be relative: '{raw}'"),
        ));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar path contains control character: '{raw}'"),
        ));
    }
    if raw.contains(':') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar path contains forbidden ':' (drive or ADS): '{raw}'"),
        ));
    }
    if raw
        .chars()
        .any(|c| matches!(c, '*' | '?' | '<' | '>' | '"' | '|'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sidecar path contains wildcard or forbidden character: '{raw}'"),
        ));
    }

    let mut out = PathBuf::new();
    let mut parts = 0usize;
    for part in raw.split(['/', '\\']) {
        if part.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sidecar path contains empty segment: '{raw}'"),
            ));
        }
        if part == "." || part == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sidecar path contains traversal segment '{part}': '{raw}'"),
            ));
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sidecar path segment has trailing dot or space: '{raw}'"),
            ));
        }
        if is_windows_reserved_name(part) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sidecar path segment uses reserved Windows device name: '{raw}'"),
            ));
        }
        out.push(part);
        parts += 1;
    }

    if parts == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sidecar path has no segments",
        ));
    }
    Ok(out)
}

#[cfg(not(unix))]
fn strip_trailing_separators(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return path.to_path_buf();
    }
    let bare = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if bare.len() == 2 && bare.as_bytes()[0].is_ascii_alphabetic() && bare.as_bytes()[1] == b':' {
        return PathBuf::from(format!("{trimmed}\\"));
    }
    PathBuf::from(trimmed)
}

#[cfg(not(any(unix, windows)))]
fn ensure_non_reparse_dir(dir: &Path) -> io::Result<()> {
    let clean = strip_trailing_separators(dir);
    let meta = fs::symlink_metadata(&clean)?;
    if is_reparse_metadata(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing reparse directory '{}'", dir.display()),
        ));
    }
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("base path is not a directory '{}'", dir.display()),
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn resolve_checked_target(base_dir: &Path, rel_path: &Path) -> io::Result<PathBuf> {
    let mut cur = base_dir.to_path_buf();
    let components: Vec<_> = rel_path.components().collect();
    if components.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }
    for (idx, comp) in components.iter().enumerate() {
        cur.push(comp.as_os_str());
        let meta = fs::symlink_metadata(&cur)?;
        if is_reparse_metadata(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing reparse path component '{}'", cur.display()),
            ));
        }
        let is_last = idx + 1 == components.len();
        if !is_last && !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "intermediate component is not a directory '{}'",
                    cur.display()
                ),
            ));
        }
        if is_last && !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("target is not a regular file '{}'", cur.display()),
            ));
        }
    }
    Ok(cur)
}

/// Computes handle-bound SHA-256 + CRC32 for `target_file` and atomically writes
/// `<target_file>.sha256` with `<sha256>  <leaf_filename>\n`.
pub fn generate_sha256_sidecar(
    target_file: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<(PathBuf, FileDigest)> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if cancel() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "checksum cancelled",
        ));
    }

    #[cfg(unix)]
    {
        if crate::posix_fs::has_trailing_slash_or_dot(target_file) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "target '{}' is not a regular non-reparse file",
                    target_file.display()
                ),
            ));
        }

        let leaf = target_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "target '{}' does not have a valid UTF-8 filename",
                        target_file.display()
                    ),
                )
            })?;
        let _ = validate_sidecar_relative_path(leaf)?;

        let explicit_parent = target_file.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = explicit_parent.unwrap_or_else(|| Path::new("."));
        // Pin parent directory once via `O_DIRECTORY | O_NOFOLLOW` so every subsequent open,
        // temp create, sidecar check, rename, unlink, and fsync stays bound to the same directory.
        let parent_fd = crate::posix_fs::open_dir_nofollow(parent)?;
        let (target_fd, full_target) =
            crate::posix_fs::open_regular_under_dir_fd(&parent_fd, parent, Path::new(leaf))?;
        let digest = stream_open_file_digests_bound(target_fd, &full_target, cancel)?;

        let sidecar_leaf = format!("{leaf}.sha256");
        let sidecar_path = match explicit_parent {
            Some(p) => p.join(&sidecar_leaf),
            None => PathBuf::from(&sidecar_leaf),
        };

        crate::posix_fs::verify_absent_or_regular_in_dir(
            &parent_fd,
            &sidecar_path,
            OsStr::new(&sidecar_leaf),
        )?;

        let content = format!("{}  {}\n", digest.sha256, leaf);
        let mut tries = 0u32;
        let (mut tmp, tmp_leaf) = loop {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u64, |d| d.as_nanos() as u64);
            let nonce = ts ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let cand_leaf = format!("{sidecar_leaf}.{}.{nonce:x}.tmp", std::process::id());
            match crate::posix_fs::create_new_nofollow_in_dir(&parent_fd, OsStr::new(&cand_leaf)) {
                Ok(f) => break (f, cand_leaf),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 64 => {
                    tries += 1;
                }
                Err(e) => return Err(e),
            }
        };

        let write_res = tmp
            .write_all(content.as_bytes())
            .and_then(|_| tmp.flush())
            .and_then(|_| tmp.sync_all());
        drop(tmp);
        if let Err(e) = write_res {
            let _ = crate::posix_fs::unlinkat_in_dir(&parent_fd, OsStr::new(&tmp_leaf));
            return Err(e);
        }

        if let Err(e) = crate::posix_fs::verify_absent_or_regular_in_dir(
            &parent_fd,
            &sidecar_path,
            OsStr::new(&sidecar_leaf),
        ) {
            let _ = crate::posix_fs::unlinkat_in_dir(&parent_fd, OsStr::new(&tmp_leaf));
            return Err(e);
        }

        if let Err(e) = crate::posix_fs::renameat_in_dir(
            &parent_fd,
            OsStr::new(&tmp_leaf),
            OsStr::new(&sidecar_leaf),
        ) {
            let _ = crate::posix_fs::unlinkat_in_dir(&parent_fd, OsStr::new(&tmp_leaf));
            return Err(e);
        }
        let _ = parent_fd.sync_all();

        Ok((sidecar_path, digest))
    }

    #[cfg(not(unix))]
    {
        let explicit_parent = target_file.parent().filter(|p| !p.as_os_str().is_empty());
        let parent = explicit_parent.unwrap_or_else(|| Path::new("."));
        #[cfg(windows)]
        let pinned_parent = open_pinned_non_reparse_dir(parent)?;
        #[cfg(not(windows))]
        ensure_non_reparse_dir(parent)?;

        let leaf = target_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "target '{}' does not have a valid UTF-8 filename",
                        target_file.display()
                    ),
                )
            })?;
        let _ = validate_sidecar_relative_path(leaf)?;

        #[cfg(windows)]
        let (target_open_path, sidecar_open_path) = {
            let base = PathBuf::from(&pinned_parent.raw_extended);
            (base.join(leaf), base.join(format!("{leaf}.sha256")))
        };
        #[cfg(not(windows))]
        let (target_open_path, sidecar_open_path) = {
            let mut sc = target_file.as_os_str().to_os_string();
            sc.push(".sha256");
            (target_file.to_path_buf(), PathBuf::from(sc))
        };

        let meta = fs::symlink_metadata(&target_open_path)?;
        if is_reparse_metadata(&meta) || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "target '{}' is not a regular non-reparse file",
                    target_file.display()
                ),
            ));
        }

        let digest = stream_file_digests_handle_bound(&target_open_path, cancel)?;

        let mut sidecar_os = target_file.as_os_str().to_os_string();
        sidecar_os.push(".sha256");
        let sidecar_path = PathBuf::from(sidecar_os);

        if let Ok(existing) = fs::symlink_metadata(&sidecar_open_path) {
            if is_reparse_metadata(&existing) || !existing.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to overwrite non-regular or reparse sidecar '{}'",
                        sidecar_path.display()
                    ),
                ));
            }
        }

        let content = format!("{}  {}\n", digest.sha256, leaf);
        let mut tries = 0u32;
        let (mut tmp, tmp_path) = loop {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u64, |d| d.as_nanos() as u64);
            let nonce = ts ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut tmp_os = sidecar_open_path.as_os_str().to_os_string();
            tmp_os.push(format!(".{}.{nonce:x}.tmp", std::process::id()));
            let cand = PathBuf::from(tmp_os);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
                opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW);
            }
            match opts.open(&cand) {
                Ok(f) => break (f, cand),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 64 => {
                    tries += 1;
                }
                Err(e) => return Err(e),
            }
        };
        let write_res = tmp
            .write_all(content.as_bytes())
            .and_then(|_| tmp.flush())
            .and_then(|_| tmp.sync_all());
        drop(tmp);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Ok(existing) = fs::symlink_metadata(&sidecar_open_path) {
            if is_reparse_metadata(&existing) || !existing.is_file() {
                let _ = fs::remove_file(&tmp_path);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to overwrite non-regular or reparse sidecar '{}'",
                        sidecar_path.display()
                    ),
                ));
            }
        }

        if let Err(e) = fs::rename(&tmp_path, &sidecar_open_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        #[cfg(windows)]
        drop(pinned_parent);

        Ok((sidecar_path, digest))
    }
}

/// Parses a GNU-style `.sha256` manifest (`<64-hex>  <relpath>` or `<64-hex> *<relpath>`).
/// Strips an optional UTF-8 BOM, skips blank/`#` lines, validates hex & relative paths, and rejects
/// empty manifests or case-folded duplicate paths.
pub fn parse_sha256_manifest(text: &str) -> io::Result<Vec<(String, PathBuf)>> {
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut entries = Vec::new();
    let mut seen_folded = HashSet::new();

    for (line_idx, raw_line) in trimmed.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() < 67 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed sha256 line {}: too short", line_idx + 1),
            ));
        }
        let hex_part = &line.as_bytes()[..64];
        if !hex_part.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "malformed sha256 line {}: invalid 64-hex digest",
                    line_idx + 1
                ),
            ));
        }
        let sep = &line.as_bytes()[64..66];
        if sep != b"  " && sep != b" *" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "malformed sha256 line {}: expected two spaces or ' *' separator",
                    line_idx + 1
                ),
            ));
        }
        let hex_str = std::str::from_utf8(hex_part).expect("ASCII hex digits are valid UTF-8");
        let raw_path = &line[66..];
        let rel_path = validate_sidecar_relative_path(raw_path).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid path on sha256 line {}: {e}", line_idx + 1),
            )
        })?;
        let canonical_key = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            .collect::<Vec<_>>()
            .join("/");
        if !seen_folded.insert(canonical_key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "duplicate case-folded path on sha256 line {}: '{raw_path}'",
                    line_idx + 1
                ),
            ));
        }
        entries.push((hex_str.to_ascii_lowercase(), rel_path));
    }

    if entries.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sha256 manifest contains no entries",
        ));
    }
    Ok(entries)
}

fn is_byte_budget_error(err: &io::Error, limits: &VerifyLimits) -> bool {
    limits.max_total_bytes.is_some()
        && err.kind() == io::ErrorKind::InvalidData
        && {
            let msg = err.to_string();
            msg.contains("exceeds remaining byte limit") || msg.contains("exceeded maximum limit")
        }
}

#[cfg(unix)]
fn verify_sha256_manifest_in_dir_fd_with_limits(
    base_dir_fd: &File,
    base_dir: &Path,
    manifest_text: &str,
    limits: &VerifyLimits,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    let parsed = parse_sha256_manifest(manifest_text)?;
    if let Some(max_entries) = limits.max_entries
        && parsed.len() > max_entries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "sha256 manifest contains {} entries, exceeding maximum allowed limit of {max_entries}",
                parsed.len()
            ),
        ));
    }

    let mut entries = Vec::with_capacity(parsed.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut hashed_total: u64 = 0;

    for (expected_sha256, rel_path) in parsed {
        if cancel() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "verification cancelled",
            ));
        }
        let remaining_bytes = limits
            .max_total_bytes
            .map(|cap| cap.saturating_sub(hashed_total));
        let rel_display = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        let verified = crate::posix_fs::open_regular_under_dir_fd(base_dir_fd, base_dir, &rel_path)
            .and_then(|(file, full)| {
                stream_open_file_digests_bound_with_limit(file, &full, remaining_bytes, cancel)
            });

        match verified {
            Ok(digest) if ct_eq_bytes(digest.sha256.as_bytes(), expected_sha256.as_bytes()) => {
                hashed_total = hashed_total.saturating_add(digest.bytes_read);
                passed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: Some(digest.sha256),
                    crc32: Some(digest.crc32),
                    bytes_read: Some(digest.bytes_read),
                    ok: true,
                    error: None,
                });
            }
            Ok(digest) => {
                hashed_total = hashed_total.saturating_add(digest.bytes_read);
                failed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: Some(digest.sha256),
                    crc32: Some(digest.crc32),
                    bytes_read: Some(digest.bytes_read),
                    ok: false,
                    error: Some("sha256 mismatch".to_string()),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) if is_byte_budget_error(&e, limits) => return Err(e),
            Err(e) => {
                failed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: None,
                    crc32: None,
                    bytes_read: None,
                    ok: false,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    let total = entries.len();
    Ok(SidecarVerifyReport {
        base_dir: base_dir.display().to_string(),
        total,
        passed,
        failed,
        all_ok: failed == 0 && total > 0,
        entries,
    })
}

#[cfg(windows)]
fn verify_sha256_manifest_in_pinned_dir_with_limits(
    pinned_base: &PinnedNonReparseDir,
    base_dir: &Path,
    manifest_text: &str,
    limits: &VerifyLimits,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    let parsed = parse_sha256_manifest(manifest_text)?;
    if let Some(max_entries) = limits.max_entries
        && parsed.len() > max_entries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "sha256 manifest contains {} entries, exceeding maximum allowed limit of {max_entries}",
                parsed.len()
            ),
        ));
    }

    let mut entries = Vec::with_capacity(parsed.len());
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut hashed_total: u64 = 0;

    for (expected_sha256, rel_path) in parsed {
        if cancel() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "verification cancelled",
            ));
        }
        let remaining_bytes = limits
            .max_total_bytes
            .map(|cap| cap.saturating_sub(hashed_total));
        let rel_display = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        let verified = stream_file_digests_within_base(pinned_base, &rel_path, remaining_bytes, cancel);

        match verified {
            Ok(digest) if ct_eq_bytes(digest.sha256.as_bytes(), expected_sha256.as_bytes()) => {
                hashed_total = hashed_total.saturating_add(digest.bytes_read);
                passed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: Some(digest.sha256),
                    crc32: Some(digest.crc32),
                    bytes_read: Some(digest.bytes_read),
                    ok: true,
                    error: None,
                });
            }
            Ok(digest) => {
                hashed_total = hashed_total.saturating_add(digest.bytes_read);
                failed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: Some(digest.sha256),
                    crc32: Some(digest.crc32),
                    bytes_read: Some(digest.bytes_read),
                    ok: false,
                    error: Some("sha256 mismatch".to_string()),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) if is_byte_budget_error(&e, limits) => return Err(e),
            Err(e) => {
                failed += 1;
                entries.push(SidecarVerifyEntry {
                    relative_path: rel_display,
                    expected_sha256,
                    actual_sha256: None,
                    crc32: None,
                    bytes_read: None,
                    ok: false,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    let total = entries.len();
    Ok(SidecarVerifyReport {
        base_dir: base_dir.display().to_string(),
        total,
        passed,
        failed,
        all_ok: failed == 0 && total > 0,
        entries,
    })
}

/// Verifies every entry in `manifest_text` relative to `base_dir` subject to `limits`.
pub fn verify_sha256_manifest_in_dir_with_limits(
    base_dir: &Path,
    manifest_text: &str,
    limits: &VerifyLimits,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    #[cfg(unix)]
    {
        let base_dir_fd = crate::posix_fs::open_dir_nofollow(base_dir)?;
        verify_sha256_manifest_in_dir_fd_with_limits(
            &base_dir_fd,
            base_dir,
            manifest_text,
            limits,
            cancel,
        )
    }
    #[cfg(windows)]
    {
        let pinned_base = open_pinned_non_reparse_dir(base_dir)?;
        verify_sha256_manifest_in_pinned_dir_with_limits(
            &pinned_base,
            base_dir,
            manifest_text,
            limits,
            cancel,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        ensure_non_reparse_dir(base_dir)?;
        let parsed = parse_sha256_manifest(manifest_text)?;
        if let Some(max_entries) = limits.max_entries
            && parsed.len() > max_entries
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sha256 manifest contains {} entries, exceeding maximum allowed limit of {max_entries}",
                    parsed.len()
                ),
            ));
        }

        let mut entries = Vec::with_capacity(parsed.len());
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut hashed_total: u64 = 0;

        for (expected_sha256, rel_path) in parsed {
            if cancel() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "verification cancelled",
                ));
            }
            let remaining_bytes = limits
                .max_total_bytes
                .map(|cap| cap.saturating_sub(hashed_total));
            let rel_display = rel_path
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");

            let verified = resolve_checked_target(base_dir, &rel_path).and_then(|full| {
                let file = open_regular_non_reparse_read(&full)?;
                stream_open_file_digests_bound_with_limit(file, &full, remaining_bytes, cancel)
            });

            match verified {
                Ok(digest) if ct_eq_bytes(digest.sha256.as_bytes(), expected_sha256.as_bytes()) => {
                    hashed_total = hashed_total.saturating_add(digest.bytes_read);
                    passed += 1;
                    entries.push(SidecarVerifyEntry {
                        relative_path: rel_display,
                        expected_sha256,
                        actual_sha256: Some(digest.sha256),
                        crc32: Some(digest.crc32),
                        bytes_read: Some(digest.bytes_read),
                        ok: true,
                        error: None,
                    });
                }
                Ok(digest) => {
                    hashed_total = hashed_total.saturating_add(digest.bytes_read);
                    failed += 1;
                    entries.push(SidecarVerifyEntry {
                        relative_path: rel_display,
                        expected_sha256,
                        actual_sha256: Some(digest.sha256),
                        crc32: Some(digest.crc32),
                        bytes_read: Some(digest.bytes_read),
                        ok: false,
                        error: Some("sha256 mismatch".to_string()),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
                Err(e) if is_byte_budget_error(&e, limits) => return Err(e),
                Err(e) => {
                    failed += 1;
                    entries.push(SidecarVerifyEntry {
                        relative_path: rel_display,
                        expected_sha256,
                        actual_sha256: None,
                        crc32: None,
                        bytes_read: None,
                        ok: false,
                        error: Some(e.to_string()),
                    });
                }
            }
        }

        let total = entries.len();
        Ok(SidecarVerifyReport {
            base_dir: base_dir.display().to_string(),
            total,
            passed,
            failed,
            all_ok: failed == 0 && total > 0,
            entries,
        })
    }
}

/// Verifies every entry in `manifest_text` relative to `base_dir`, enforcing non-reparse checks on
/// `base_dir` and every intermediate component plus handle-bound streaming digests.
pub fn verify_sha256_manifest_in_dir(
    base_dir: &Path,
    manifest_text: &str,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    verify_sha256_manifest_in_dir_with_limits(base_dir, manifest_text, &VerifyLimits::default(), cancel)
}

/// Reads a non-reparse `.sha256` sidecar file and verifies every listed entry against its parent
/// directory subject to `limits`.
pub fn verify_sha256_sidecar_file_with_limits(
    sidecar_path: &Path,
    limits: &VerifyLimits,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    if cancel() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "verification cancelled",
        ));
    }
    #[cfg(unix)]
    {
        let (base_dir_fd, mut file, base_dir) =
            crate::posix_fs::open_sidecar_and_base_dir_nofollow(sidecar_path)?;
        let before = crate::posix_fs::query_handle_identity(&file, sidecar_path)?;
        if before.size > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' exceeds maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }

        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_SIDECAR_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' grew past maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }
        let after = crate::posix_fs::query_handle_identity(&file, sidecar_path)?;
        if before != after || raw.len() as u64 != before.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' mutated while reading",
                    sidecar_path.display()
                ),
            ));
        }

        let text = String::from_utf8(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sidecar is not valid UTF-8: {e}"),
            )
        })?;
        verify_sha256_manifest_in_dir_fd_with_limits(&base_dir_fd, &base_dir, &text, limits, cancel)
    }
    #[cfg(windows)]
    {
        let base_dir = sidecar_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let sidecar_leaf = sidecar_path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sidecar path '{}' has no filename", sidecar_path.display()),
            )
        })?;
        // Pin `base_dir` once without `FILE_SHARE_DELETE` across BOTH sidecar reading and manifest
        // entry verification, closing the Windows base-directory TOCTOU window.
        let pinned_base = open_pinned_non_reparse_dir(base_dir)?;
        let pinned_sidecar = PathBuf::from(&pinned_base.raw_extended).join(sidecar_leaf);
        let mut file = open_regular_non_reparse_read(&pinned_sidecar)?;
        let before = query_handle_identity(&file, sidecar_path)?;
        if before.size > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' exceeds maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }

        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_SIDECAR_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' grew past maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }
        let after = query_handle_identity(&file, sidecar_path)?;
        if before != after || raw.len() as u64 != before.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' mutated while reading",
                    sidecar_path.display()
                ),
            ));
        }
        drop(file);

        let text = String::from_utf8(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sidecar is not valid UTF-8: {e}"),
            )
        })?;
        verify_sha256_manifest_in_pinned_dir_with_limits(
            &pinned_base,
            base_dir,
            &text,
            limits,
            cancel,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let base_dir = sidecar_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_non_reparse_dir(base_dir)?;

        let mut file = open_regular_non_reparse_read(sidecar_path)?;
        let sidecar_size = file.metadata()?.len();
        if sidecar_size > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' exceeds maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }

        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(MAX_SIDECAR_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "sidecar file '{}' grew past maximum allowed size",
                    sidecar_path.display()
                ),
            ));
        }

        let text = String::from_utf8(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sidecar is not valid UTF-8: {e}"),
            )
        })?;
        verify_sha256_manifest_in_dir_with_limits(base_dir, &text, limits, cancel)
    }
}

/// Reads a non-reparse `.sha256` sidecar file and verifies every listed entry against its parent directory.
pub fn verify_sha256_sidecar_file(
    sidecar_path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    verify_sha256_sidecar_file_with_limits(sidecar_path, &VerifyLimits::default(), cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    use std::io::Cursor;

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rf-archive-checksum-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fips_180_4_known_vectors_and_padding_boundaries() {
        let cases: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (input, expected) in cases {
            let mut cur = Cursor::new(*input);
            let digest = stream_reader_digests(&mut cur, &|| false).unwrap();
            assert_eq!(digest.sha256, *expected);
            assert_eq!(digest.bytes_read, input.len() as u64);
        }

        // Verify SHA-256 block-padding boundaries (55, 56, 63, 64, 65 bytes) match one-shot vs chunked updates.
        for len in [55usize, 56, 63, 64, 65] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut one_shot = Sha256State::new();
            one_shot.update(&payload);
            let h1 = one_shot.finalize_hex();

            let mut byte_by_byte = Sha256State::new();
            for chunk in payload.chunks(3) {
                byte_by_byte.update(chunk);
            }
            let h2 = byte_by_byte.finalize_hex();
            assert_eq!(h1, h2, "padding boundary mismatch for len={len}");
        }

        // Multi-chunk streaming (2.5 MiB) matches direct in-memory hash and CRC32.
        let mut big = vec![0u8; 2 * 1024 * 1024 + 512 * 1024 + 13];
        let mut lfsr = 0x1357_9BDFu32;
        for b in &mut big {
            lfsr ^= lfsr << 13;
            lfsr ^= lfsr >> 17;
            lfsr ^= lfsr << 5;
            *b = (lfsr & 0xFF) as u8;
        }
        let mut direct_sha = Sha256State::new();
        direct_sha.update(&big);
        let expected_sha = direct_sha.finalize_hex();
        let mut direct_crc = crc32fast::Hasher::new();
        direct_crc.update(&big);
        let expected_crc = format!("{:08x}", direct_crc.finalize());

        let mut cur = Cursor::new(&big);
        let streamed = stream_reader_digests(&mut cur, &|| false).unwrap();
        assert_eq!(streamed.sha256, expected_sha);
        assert_eq!(streamed.crc32, expected_crc);
        assert_eq!(streamed.bytes_read, big.len() as u64);
    }

    #[test]
    fn sidecar_generate_verify_arabic_utf8_and_tamper_detection() {
        let dir = temp_dir("arabic-sidecar");
        let file = dir.join("تقرير_الأمان_2026.txt");
        let content = "محتوى تجريبي للتحقق من البصمة".as_bytes();
        fs::write(&file, content).unwrap();

        let (sidecar, digest) = generate_sha256_sidecar(&file, &|| false).unwrap();
        assert_eq!(
            sidecar.file_name().unwrap().to_string_lossy(),
            "تقرير_الأمان_2026.txt.sha256"
        );

        let ok_report = verify_sha256_sidecar_file(&sidecar, &|| false).unwrap();
        assert!(ok_report.all_ok);
        assert_eq!(ok_report.total, 1);
        assert_eq!(ok_report.passed, 1);
        assert_eq!(ok_report.failed, 0);
        assert_eq!(
            ok_report.entries[0].actual_sha256.as_deref(),
            Some(digest.sha256.as_str())
        );
        assert_eq!(
            ok_report.entries[0].crc32.as_deref(),
            Some(digest.crc32.as_str())
        );

        // Tamper 1 byte -> verification must fail cleanly with ok == false.
        let mut tampered = content.to_vec();
        tampered[0] ^= 0x01;
        fs::write(&file, tampered).unwrap();
        let bad_report = verify_sha256_sidecar_file(&sidecar, &|| false).unwrap();
        assert!(!bad_report.all_ok);
        assert_eq!(bad_report.passed, 0);
        assert_eq!(bad_report.failed, 1);
        assert!(!bad_report.entries[0].ok);

        // Superscript COM/LPT and trailing-space stem device names must be rejected.
        for bad_name in ["COM¹.txt", "LPT².bin", "NUL .txt", "CONIN$.log"] {
            assert!(
                validate_sidecar_relative_path(bad_name).is_err(),
                "expected reserved device name rejection for {bad_name:?}"
            );
        }
        assert_eq!(
            bad_report.entries[0].error.as_deref(),
            Some("sha256 mismatch")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_rejects_traversal_reserved_ads_and_duplicate_paths() {
        let zero_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        for bad in [
            "",
            "   ",
            "../evil.txt",
            "sub/../../evil.txt",
            "..\\evil.txt",
            "/etc/passwd",
            "\\windows\\win.ini",
            "C:\\evil.txt",
            "\\\\server\\share\\x.txt",
            "a.txt:ads",
            "sub/./file.txt",
            "file*.txt",
            "file?.txt",
            "file|.txt",
            "file\"name.txt",
            "file<>.txt",
            "bad\0name.txt",
            "bad\nname.txt",
            "trailing.",
            "trailing ",
            "sub/trailing./ok.txt",
            "sub/trailing /ok.txt",
            "CON",
            "CONIN$",
            "conout$.txt",
            "sub/CONIN$.sha256",
            "prn.txt",
            "sub/NUL.bin",
            "COM1",
            "LPT9.log",
            "a//b.txt",
            "a/",
        ] {
            assert!(
                validate_sidecar_relative_path(bad).is_err(),
                "expected rejection for path {bad:?}"
            );
        }

        // Empty manifest rejected.
        assert!(parse_sha256_manifest("\u{feff}\n# comment only\n").is_err());

        // Case-folded duplicate paths rejected.
        let dup = format!("{zero_sha}  sub/File.txt\n{zero_sha} *sub\\file.txt\n");
        assert!(parse_sha256_manifest(&dup).is_err());

        // Valid BOM + comment + binary mode accepted.
        let ok = format!("\u{feff}# header\n{zero_sha} *sub/ok.txt\n");
        let parsed = parse_sha256_manifest(&ok).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, zero_sha);
        assert_eq!(parsed[0].1, PathBuf::from("sub").join("ok.txt"));

        // Constant-time digest comparison helper sanity checks.
        assert!(ct_eq_bytes(zero_sha.as_bytes(), zero_sha.as_bytes()));
        assert!(!ct_eq_bytes(
            zero_sha.as_bytes(),
            b"f3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        assert!(!ct_eq_bytes(b"abc", b"abcd"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_junction_escape_is_rejected() {
        let root = temp_dir("junction");
        let base = root.join("base");
        let outside = root.join("outside");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret = outside.join("secret.txt");
        fs::write(&secret, b"outside secret").unwrap();
        let digest = stream_file_digests_handle_bound(&secret, &|| false).unwrap();

        let junction = base.join("escape");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed in temp dir");

        let manifest = format!("{}  escape/secret.txt\n", digest.sha256);
        let report = verify_sha256_manifest_in_dir(&base, &manifest, &|| false).unwrap();
        assert!(!report.all_ok, "junction escape must fail verification");
        assert_eq!(report.failed, 1);
        assert!(
            report.entries[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("reparse")),
            "expected reparse error, got {:?}",
            report.entries[0].error
        );

        // Also reject when base_dir itself is a junction.
        let base_junc = root.join("base_junc");
        let st2 = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &base_junc.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(st2.success());
        assert!(verify_sha256_manifest_in_dir(&base_junc, &manifest, &|| false).is_err());

        // Remove junctions before recursive cleanup so outside dir is not traversed unexpectedly.
        let _ = std::process::Command::new("cmd")
            .args(["/c", "rmdir", &junction.to_string_lossy()])
            .status();
        let _ = std::process::Command::new("cmd")
            .args(["/c", "rmdir", &base_junc.to_string_lossy()])
            .status();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn redteam_sha256_nist_kats_and_boundary_streaming() {
        let kats: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (input, expected) in kats {
            let mut cur = Cursor::new(*input);
            let d = stream_reader_digests(&mut cur, &|| false).unwrap();
            assert_eq!(d.sha256, *expected);
            assert_eq!(d.bytes_read, input.len() as u64);
        }

        // NIST 1,000,000 repetitions of 'a'.
        let million_a = vec![b'a'; 1_000_000];
        let mut cur = Cursor::new(&million_a);
        let d_1m = stream_reader_digests(&mut cur, &|| false).unwrap();
        assert_eq!(
            d_1m.sha256,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(d_1m.bytes_read, 1_000_000);

        // External ground-truth KATs across exact 55/56/63/64/65-byte padding boundaries and odd chunking.
        let boundary_kats: &[(usize, &str)] = &[
            (
                55,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            (
                56,
                "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a",
            ),
            (
                63,
                "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
            ),
            (
                64,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
            (
                65,
                "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0",
            ),
        ];
        for &(len, expected) in boundary_kats {
            let payload = vec![b'a'; len];
            for chunk_sz in [1usize, 2, 7, 55, 56, 63, 64, 65, 128] {
                let mut st = Sha256State::new();
                for c in payload.chunks(chunk_sz) {
                    st.update(c);
                }
                assert_eq!(
                    st.finalize_hex(),
                    expected,
                    "KAT mismatch at len={len}, chunk={chunk_sz}"
                );
            }
        }
    }

    #[test]
    fn redteam_manifest_parser_adversarial_cases() {
        let zero = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let upper_zero = zero.to_ascii_uppercase();
        let bad_digest = "0000000000000000000000000000000000000000000000000000000000000000";

        // Malformed / wrong-length hex, wrong separators, BSD format, GNU escaped lines.
        for bad_manifest in [
            format!("{}  file.txt\n", &zero[..63]),
            format!("{zero}a  file.txt\n"),
            format!("{}g  file.txt\n", &zero[..63]),
            format!("{zero} file.txt\n"),
            format!("{zero}\tfile.txt\n"),
            format!("{zero}  \n"),
            format!("SHA256 (file.txt) = {zero}\n"),
            format!("\\{zero}  foo\\\\bar.txt\n"),
            format!("\\{zero}  foo\\nbar.txt\n"),
            format!("{zero}  good.txt\r{zero}  injected.txt\n"),
            // Duplicate path with one valid and one tampered hash MUST be rejected.
            format!("{zero}  same.txt\n{bad_digest}  same.txt\n"),
            format!("{zero}  Dir/File.txt\n{bad_digest} *dir\\file.txt\n"),
        ] {
            assert!(
                parse_sha256_manifest(&bad_manifest).is_err(),
                "expected manifest rejection for {bad_manifest:?}"
            );
        }

        // Windows reserved device bypass attempts (space before dot, COM0/LPT0, superscripts) + DEL/C1 control.
        for bad_path in [
            "CON .txt",
            "NUL   .sha256",
            "AUX .log",
            "COM1 .txt",
            "COM0",
            "COM0.txt",
            "LPT0",
            "COM¹",
            "COM².txt",
            "COM³ .log",
            "LPT¹",
            "LPT².bin",
            "LPT³",
            "del\x7fname.txt",
            "c1\u{0085}name.txt",
        ] {
            assert!(
                validate_sidecar_relative_path(bad_path).is_err(),
                "expected rejection for hostile sidecar path {bad_path:?}"
            );
        }

        // Uppercase hex is normalized and accepted; missing target file fails report.
        let dir = temp_dir("redteam-manifest");
        fs::write(dir.join("present.txt"), b"").unwrap();
        let manifest = format!("{upper_zero}  present.txt\n{zero}  missing.txt\n");
        let report = verify_sha256_manifest_in_dir(&dir, &manifest, &|| false).unwrap();
        assert!(!report.all_ok);
        assert_eq!((report.total, report.passed, report.failed), (2, 1, 1));
        assert!(report.entries[0].ok);
        assert!(!report.entries[1].ok);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn redteam_unix_symlink_trailing_slash_and_fifo_rejection() {
        let root = temp_dir("unix-redteam");
        let base = root.join("base");
        let outside = root.join("outside");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret = outside.join("secret.txt");
        fs::write(&secret, b"outside secret").unwrap();
        let secret_digest = stream_file_digests_handle_bound(&secret, &|| false).unwrap();

        // 1. Direct symlink, directory, and FIFO rejected by open_regular_non_reparse_read (FIFO must NOT hang!).
        let direct_link = base.join("link.txt");
        std::os::unix::fs::symlink(&secret, &direct_link).unwrap();
        assert!(stream_file_digests_handle_bound(&direct_link, &|| false).is_err());
        assert!(stream_file_digests_handle_bound(&base, &|| false).is_err());

        let fifo = base.join("pipe.fifo");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        assert!(mkfifo_ok, "mkfifo must succeed in temp dir");
        assert!(
            stream_file_digests_handle_bound(&fifo, &|| false).is_err(),
            "FIFO must fail immediately via O_NONBLOCK + fstat without hanging"
        );

        // 2. Intermediate directory symlink rejected by verify_sha256_manifest_in_dir (openat O_NOFOLLOW).
        let sub_link = base.join("escape");
        std::os::unix::fs::symlink(&outside, &sub_link).unwrap();
        let manifest_escape = format!("{}  escape/secret.txt\n", secret_digest.sha256);
        let rep = verify_sha256_manifest_in_dir(&base, &manifest_escape, &|| false).unwrap();
        assert!(!rep.all_ok);
        assert_eq!(rep.failed, 1);
        assert!(
            rep.entries[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("symlink") || e.contains("reparse")),
            "unexpected error: {:?}",
            rep.entries[0].error
        );

        // 3. Leaf symlink, leaf FIFO, and leaf directory fail entry verification without hanging.
        let sub_dir = base.join("realdir");
        fs::create_dir_all(&sub_dir).unwrap();
        let manifest_specials = format!(
            "{h}  link.txt\n{h}  pipe.fifo\n{h}  realdir\n",
            h = secret_digest.sha256
        );
        let rep2 = verify_sha256_manifest_in_dir(&base, &manifest_specials, &|| false).unwrap();
        assert!(!rep2.all_ok);
        assert_eq!((rep2.total, rep2.passed, rep2.failed), (3, 0, 3));

        // 4. Symlink base_dir rejected BOTH without and WITH trailing slash (closing lstat("link/") bypass!).
        let base_link = root.join("base_link");
        std::os::unix::fs::symlink(&outside, &base_link).unwrap();
        let manifest_direct = format!("{}  secret.txt\n", secret_digest.sha256);
        assert!(verify_sha256_manifest_in_dir(&base_link, &manifest_direct, &|| false).is_err());
        let base_link_slash = PathBuf::from(format!("{}/", base_link.display()));
        assert!(
            verify_sha256_manifest_in_dir(&base_link_slash, &manifest_direct, &|| false).is_err(),
            "trailing slash on symlink base_dir MUST NOT bypass O_NOFOLLOW"
        );

        // 5. verify_sha256_sidecar_file rejects symlink sidecar, FIFO sidecar, and symlink parent dir.
        let real_sidecar = outside.join("secret.txt.sha256");
        fs::write(&real_sidecar, &manifest_direct).unwrap();
        let link_sidecar = base.join("linked.sha256");
        std::os::unix::fs::symlink(&real_sidecar, &link_sidecar).unwrap();
        assert!(verify_sha256_sidecar_file(&link_sidecar, &|| false).is_err());
        assert!(verify_sha256_sidecar_file(&fifo, &|| false).is_err());
        assert!(verify_sha256_sidecar_file(&base_link.join("secret.txt.sha256"), &|| false).is_err());

        // 6. generate_sha256_sidecar refuses symlink target, FIFO target, symlink parent, and existing symlink sidecar.
        assert!(generate_sha256_sidecar(&direct_link, &|| false).is_err());
        assert!(generate_sha256_sidecar(&fifo, &|| false).is_err());
        assert!(generate_sha256_sidecar(&base_link.join("secret.txt"), &|| false).is_err());

        let victim = outside.join("victim.txt");
        fs::write(&victim, b"DO-NOT-CLOBBER").unwrap();
        let regular = base.join("regular.txt");
        fs::write(&regular, b"hello").unwrap();
        let poison_sidecar = base.join("regular.txt.sha256");
        std::os::unix::fs::symlink(&victim, &poison_sidecar).unwrap();
        assert!(generate_sha256_sidecar(&regular, &|| false).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"DO-NOT-CLOBBER");

        // Dangling symlink, directory, and FIFO at `<target>.sha256` must also be refused.
        fs::remove_file(&poison_sidecar).unwrap();
        std::os::unix::fs::symlink(outside.join("dangling.txt"), &poison_sidecar).unwrap();
        assert!(generate_sha256_sidecar(&regular, &|| false).is_err());
        assert!(!outside.join("dangling.txt").exists());

        fs::remove_file(&poison_sidecar).unwrap();
        fs::create_dir(&poison_sidecar).unwrap();
        assert!(generate_sha256_sidecar(&regular, &|| false).is_err());
        fs::remove_dir(&poison_sidecar).unwrap();

        let mk_sidecar_fifo = std::process::Command::new("mkfifo")
            .arg(&poison_sidecar)
            .status()
            .is_ok_and(|s| s.success());
        assert!(mk_sidecar_fifo);
        assert!(generate_sha256_sidecar(&regular, &|| false).is_err());
        fs::remove_file(&poison_sidecar).unwrap();

        // Generating and regenerating over an existing regular sidecar succeeds cleanly,
        // and cancellation aborts immediately with Interrupted.
        let (sc1, d1) = generate_sha256_sidecar(&regular, &|| false).unwrap();
        assert_eq!(sc1, poison_sidecar);
        fs::write(&regular, b"hello-v2").unwrap();
        let (sc2, d2) = generate_sha256_sidecar(&regular, &|| false).unwrap();
        assert_eq!(sc2, poison_sidecar);
        assert_ne!(d1.sha256, d2.sha256);
        let rep_ok = verify_sha256_sidecar_file(&sc2, &|| false).unwrap();
        assert!(rep_ok.all_ok);

        assert_eq!(
            generate_sha256_sidecar(&regular, &|| true).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            verify_sha256_sidecar_file(&sc2, &|| true).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn redteam_sha256_bit_length_overflow_and_extra_dir_files() {
        // Reaching exact FIPS 180-4 2^61-1 byte boundary does not overflow `total_bytes * 8`;
        // exceeding it panics deterministically rather than silently wrapping to a colliding length.
        let mut at_limit = Sha256State::new();
        at_limit.total_bytes = MAX_SHA256_BYTES;
        let hex = at_limit.finalize_hex();
        assert_eq!(hex.len(), 64);

        let panicked = std::panic::catch_unwind(|| {
            let mut over = Sha256State::new();
            over.total_bytes = MAX_SHA256_BYTES;
            over.update(b"x");
        })
        .is_err();
        assert!(panicked, "exceeding 2^61-1 bytes must not silently wrap");

        // Extra untracked files in base_dir do not break verification of listed files, and
        // `CONIN$ .txt` / `CONOUT$ .txt` / `C:foo` are rejected by `validate_sidecar_relative_path`.
        for bad in ["CONIN$ .txt", "CONOUT$   .log", "C:foo", "sub/C:bar"] {
            assert!(
                validate_sidecar_relative_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let dir = temp_dir("extra-files");
        fs::write(dir.join("tracked.txt"), b"ok").unwrap();
        fs::write(dir.join("untracked_extra.txt"), b"extra").unwrap();
        let (sc, _) = generate_sha256_sidecar(&dir.join("tracked.txt"), &|| false).unwrap();
        let rep = verify_sha256_sidecar_file(&sc, &|| false).unwrap();
        assert!(rep.all_ok);
        assert_eq!((rep.total, rep.passed, rep.failed), (1, 1, 0));

        // Trailing `/.` or `/..` MUST be rejected rather than returning a bogus `..sha256` path.
        #[cfg(unix)]
        {
            let tracked = dir.join("tracked.txt");
            let with_dot = PathBuf::from(format!("{}/.", tracked.display()));
            assert!(
                generate_sha256_sidecar(&with_dot, &|| false).is_err(),
                "trailing `/.` must be rejected by generate_sha256_sidecar"
            );
            assert!(
                verify_sha256_sidecar_file(&PathBuf::from(format!("{}/.", sc.display())), &|| false)
                    .is_err(),
                "trailing `/.` must be rejected by verify_sha256_sidecar_file"
            );
        }

        // `EINTR` (`ErrorKind::Interrupted`) from underlying `Read` MUST be retried, not misclassified as cancel.
        struct EintrReader<'a> {
            data: &'a [u8],
            pos: usize,
            calls: usize,
        }
        impl Read for EintrReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls % 2 == 1 {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "simulated EINTR"));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = (self.data.len() - self.pos).min(buf.len()).min(2);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }
        let mut r = EintrReader {
            data: b"abc",
            pos: 0,
            calls: 0,
        };
        let d = stream_reader_digests(&mut r, &|| false).unwrap();
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(d.bytes_read, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_limits_enforce_entry_count_and_total_bytes_and_allow_hard_links() {
        let dir = temp_dir("limits-and-hardlink");
        let base = dir.join("base");
        let other = dir.join("other");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&other).unwrap();

        let orig = other.join("shared.bin");
        fs::write(&orig, vec![b'z'; 100]).unwrap();
        let hlink = base.join("linked.bin");
        fs::hard_link(&orig, &hlink).unwrap();
        let d_link = stream_file_digests_handle_bound(&hlink, &|| false).unwrap();

        let f2 = base.join("second.bin");
        fs::write(&f2, vec![b'y'; 100]).unwrap();
        let d2 = stream_file_digests_handle_bound(&f2, &|| false).unwrap();

        let manifest = format!("{}  linked.bin\n{}  second.bin\n", d_link.sha256, d2.sha256);

        // Hard-linked file inside base verifies cleanly.
        let ok = verify_sha256_manifest_in_dir_with_limits(
            &base,
            &manifest,
            &VerifyLimits {
                max_entries: Some(2),
                max_total_bytes: Some(200),
            },
            &|| false,
        )
        .unwrap();
        assert!(ok.all_ok);
        assert_eq!((ok.total, ok.passed, ok.failed), (2, 2, 0));

        // Exceeding entry cap fails closed immediately.
        let err_entries = verify_sha256_manifest_in_dir_with_limits(
            &base,
            &manifest,
            &VerifyLimits {
                max_entries: Some(1),
                max_total_bytes: Some(1024),
            },
            &|| false,
        )
        .unwrap_err();
        assert_eq!(err_entries.kind(), io::ErrorKind::InvalidData);

        // Exceeding cumulative hashed-bytes cap fails closed immediately.
        let err_bytes = verify_sha256_manifest_in_dir_with_limits(
            &base,
            &manifest,
            &VerifyLimits {
                max_entries: Some(10),
                max_total_bytes: Some(150),
            },
            &|| false,
        )
        .unwrap_err();
        assert_eq!(err_bytes.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&dir);
    }
}
