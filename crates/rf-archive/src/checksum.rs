//! Handle-bound streaming SHA-256 / CRC32 digests and traversal-safe `.sha256` sidecar verification.
//!
//! Pure Rust FIPS 180-4 / RFC 6234 SHA-256 implementation (zero extra crate dependencies) paired
//! with `crc32fast::Hasher` and fixed 64 KiB streaming buffers (`O(1)` memory on multi-GB files).

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const STREAM_BUF_LEN: usize = 64 * 1024;
const MAX_SIDECAR_BYTES: u64 = 16 * 1024 * 1024;
const REPARSE_POINT_ATTR: u32 = 0x0400;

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

/// FIPS 180-4 / RFC 6234 streaming SHA-256 hasher.
#[derive(Clone)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256State {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.h, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice length is 64");
            Self::compress(&mut self.h, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.h, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.h, &self.buf);

        let mut out = String::with_capacity(64);
        for word in self.h {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

/// Streams `reader` using a fixed 64 KiB buffer and returns lowercase hex SHA-256, CRC32, and byte count.
pub fn stream_reader_digests(
    reader: &mut dyn Read,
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
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha.update(chunk);
        crc.update(chunk);
        bytes_read = bytes_read
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "byte count overflow"))?;
    }

    Ok(FileDigest {
        sha256: sha.finalize_hex(),
        crc32: format!("{:08x}", crc.finalize()),
        bytes_read,
    })
}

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
fn query_handle_identity(file: &File, path: &Path) -> io::Result<HandleIdentity> {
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
    Ok(HandleIdentity {
        vol: info.dwVolumeSerialNumber,
        index_high: info.nFileIndexHigh,
        index_low: info.nFileIndexLow,
        size,
        mtime_high: info.ftLastWriteTime.dwHighDateTime,
        mtime_low: info.ftLastWriteTime.dwLowDateTime,
    })
}

#[cfg(windows)]
fn open_regular_non_reparse_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT_RAW: u32 = 0x0020_0000;
    const FILE_FLAG_SEQUENTIAL_SCAN_RAW: u32 = 0x0800_0000;
    const FILE_SHARE_READ_RAW: u32 = 0x0000_0001;

    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ_RAW)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_RAW | FILE_FLAG_SEQUENTIAL_SCAN_RAW)
        .open(path)
}

#[cfg(not(windows))]
fn open_regular_non_reparse_read(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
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
    #[cfg(unix)]
    if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "path '{}' changed identity between symlink check and open",
                path.display()
            ),
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn final_path_of_handle(file: &File, label: &Path) -> io::Result<String> {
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
    Ok(raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&raw)
        .trim_end_matches('\\')
        .to_lowercase())
}

#[cfg(windows)]
fn open_pinned_non_reparse_dir(dir: &Path) -> io::Result<(File, String)> {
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
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES_RAW)
        .share_mode(1 | 2 | 4)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS_RAW | FILE_FLAG_OPEN_REPARSE_POINT_RAW)
        .open(dir)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|e| io::Error::other(format!("GetFileInformationByHandle '{}': {e}", dir.display())))?;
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
    let final_path = final_path_of_handle(&file, dir)?;
    Ok((file, final_path))
}

#[cfg(windows)]
fn stream_file_digests_within_base(
    path: &Path,
    base_final_lower: &str,
    rel_path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    let mut file = open_regular_non_reparse_read(path)?;
    let before = query_handle_identity(&file, path)?;
    // Verify the opened handle's kernel-resolved final path stays strictly under the pinned
    // `base_dir` AND ends with the expected relative path, eliminating intermediate-junction TOCTOU.
    let actual_final = final_path_of_handle(&file, path)?;
    let expected_suffix = rel_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect::<Vec<_>>()
        .join("\\");
    let expected_final = format!("{base_final_lower}\\{expected_suffix}");
    if actual_final != expected_final {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing redirected path '{}' (resolved outside base directory)",
                path.display()
            ),
        ));
    }
    let digest = stream_reader_digests(&mut file, cancel)?;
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

/// Opens `path` without following reparse points, pins its identity before reading, streams with
/// a fixed 64 KiB buffer, and re-verifies identity/size/mtime on the same open handle after EOF.
pub fn stream_file_digests_handle_bound(
    path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<FileDigest> {
    #[cfg(windows)]
    {
        let mut file = open_regular_non_reparse_read(path)?;
        let before = query_handle_identity(&file, path)?;
        let digest = stream_reader_digests(&mut file, cancel)?;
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
    #[cfg(not(windows))]
    {
        let mut file = open_regular_non_reparse_read(path)?;
        let before = file.metadata()?;
        let digest = stream_reader_digests(&mut file, cancel)?;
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

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_windows_reserved_name(component: &str) -> bool {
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
    let chars: Vec<char> = upper.chars().collect();
    chars.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && matches!(chars[3], '1'..='9' | '¹' | '²' | '³')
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
    if raw.bytes().any(|b| b < 0x20) {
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

fn ensure_non_reparse_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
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

    let meta = fs::symlink_metadata(target_file)?;
    if is_reparse_metadata(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "target '{}' is not a regular non-reparse file",
                target_file.display()
            ),
        ));
    }

    if let Some(parent) = target_file.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_non_reparse_dir(parent)?;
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

    let digest = stream_file_digests_handle_bound(target_file, cancel)?;

    let mut sidecar_os = target_file.as_os_str().to_os_string();
    sidecar_os.push(".sha256");
    let sidecar_path = PathBuf::from(sidecar_os);

    if let Ok(existing) = fs::symlink_metadata(&sidecar_path) {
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
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = sidecar_path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.{}.tmp", std::process::id(), seq));
    let tmp_path = PathBuf::from(tmp_os);

    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    let write_res = tmp
        .write_all(content.as_bytes())
        .and_then(|_| tmp.flush())
        .and_then(|_| tmp.sync_all());
    drop(tmp);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, &sidecar_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok((sidecar_path, digest))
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

/// Verifies every entry in `manifest_text` relative to `base_dir`, enforcing non-reparse checks on
/// `base_dir` and every intermediate component plus handle-bound streaming digests.
pub fn verify_sha256_manifest_in_dir(
    base_dir: &Path,
    manifest_text: &str,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    #[cfg(windows)]
    let (_pinned_base, base_final_lower) = open_pinned_non_reparse_dir(base_dir)?;
    #[cfg(not(windows))]
    ensure_non_reparse_dir(base_dir)?;
    let parsed = parse_sha256_manifest(manifest_text)?;

    let mut entries = Vec::with_capacity(parsed.len());
    let mut passed = 0usize;
    let mut failed = 0usize;

    for (expected_sha256, rel_path) in parsed {
        if cancel() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "verification cancelled",
            ));
        }
        let rel_display = rel_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");

        #[cfg(windows)]
        let verified = resolve_checked_target(base_dir, &rel_path).and_then(|full| {
            stream_file_digests_within_base(&full, &base_final_lower, &rel_path, cancel)
        });
        #[cfg(not(windows))]
        let verified = resolve_checked_target(base_dir, &rel_path)
            .and_then(|full| stream_file_digests_handle_bound(&full, cancel));

        match verified {
            Ok(digest) if ct_eq_bytes(digest.sha256.as_bytes(), expected_sha256.as_bytes()) => {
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

/// Reads a non-reparse `.sha256` sidecar file and verifies every listed entry against its parent directory.
pub fn verify_sha256_sidecar_file(
    sidecar_path: &Path,
    cancel: &dyn Fn() -> bool,
) -> io::Result<SidecarVerifyReport> {
    let mut file = open_regular_non_reparse_read(sidecar_path)?;
    #[cfg(windows)]
    let before = query_handle_identity(&file, sidecar_path)?;
    #[cfg(windows)]
    let sidecar_size = before.size;
    #[cfg(not(windows))]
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
    #[cfg(windows)]
    {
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
    }

    let text = String::from_utf8(raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sidecar is not valid UTF-8: {e}"),
        )
    })?;
    let base_dir = sidecar_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    verify_sha256_manifest_in_dir(base_dir, &text, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
