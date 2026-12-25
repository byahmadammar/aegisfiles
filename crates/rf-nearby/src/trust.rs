//! The devices this one trusts: paired once (both sides confirmed the same code), then known by their certificate's fingerprint.
//! Kept as a small JSON file in the state folder.

use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const FILE: &str = "trusted.json";
const MAX_TRUST_STORE_BYTES: u64 = 4 * 1024 * 1024;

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

/// Constant-time byte-slice comparison (no early exit on mismatch).
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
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

/// Strictly decodes a 64-character ASCII hex digest (SHA-256 / BLAKE3).
pub(crate) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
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

/// Constant-time comparison of two strict 64-char ASCII hex digests (case-insensitive).
pub(crate) fn ct_eq_hex_32(a_hex: &str, b_hex: &str) -> bool {
    let (Some(a), Some(b)) = (decode_hex_32(a_hex), decode_hex_32(b_hex)) else {
        return false;
    };
    ct_eq_bytes(&a, &b)
}

/// Constant-time fingerprint match: decodes 64-char hex digests when both are valid 64-hex
/// (case-insensitive), otherwise falls back to constant-time ASCII byte equality for short test keys.
fn ct_eq_fingerprint(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a.len() == 64 && b.len() == 64 {
        ct_eq_hex_32(a, b)
    } else {
        ct_eq_bytes(a.as_bytes(), b.as_bytes())
    }
}

pub(crate) fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Opens `path` read-only with `O_NOFOLLOW | O_NONBLOCK` (or `FILE_FLAG_OPEN_REPARSE_POINT` on Windows)
/// and verifies on the open handle that it is a plain regular file.
pub(crate) fn open_regular_read_nofollow(path: &Path) -> io::Result<File> {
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
    if is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to open non-regular file or symlink",
        ));
    }
    Ok(file)
}

/// Opens `path` for read+write (creating if `create` is true) without following symlinks/reparse
/// points and without blocking on FIFOs, verifying the opened handle is a plain regular file.
pub(crate) fn open_regular_rw_nofollow(path: &Path, create: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write non-regular file or symlink",
        ));
    }
    Ok(file)
}

pub(crate) fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = File::open(parent)?;
        if let Err(e) = dir.sync_all() {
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
        let _ = path;
    }
    Ok(())
}

fn next_entropy_u64() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    RandomState::new().hash_one((std::process::id(), seq, nanos))
}

/// Crash-safe atomic write with `create_new(true)` (`0o600` on Unix), `flush` + `sync_all`,
/// symlink/reparse/directory clobber refusal, atomic `rename`, and parent-dir fsync.
pub(crate) fn atomic_write_bytes_nofollow_private(path: &Path, data: &[u8]) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse_meta(&meta) || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to overwrite symlink, reparse point, or non-regular file",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        std::fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let mut created = None;
    for _ in 0..64 {
        let rand = next_entropy_u64();
        let candidate = parent.join(format!(".trusted.{pid}.{rand:016x}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((file, candidate));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (mut file, tmp_path) = created.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        )
    })?;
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    /// The last speed measured with it, or of the last transfer with it (bytes a second; 0: none yet).
    #[serde(default)]
    pub speed_bps: u64,
    /// `speed_bps` came from a speed test (else from a transfer).
    #[serde(default)]
    pub speed_measured: bool,
}

pub struct TrustStore {
    path: PathBuf,
    devices: Vec<TrustedDevice>,
}

impl TrustStore {
    pub fn load(dir: &Path) -> TrustStore {
        let path = dir.join(FILE);
        let devices = open_regular_read_nofollow(&path)
            .and_then(|file| {
                let mut buf = Vec::new();
                file.take(MAX_TRUST_STORE_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)?;
                if buf.len() as u64 > MAX_TRUST_STORE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trust store exceeds maximum size",
                    ));
                }
                Ok(buf)
            })
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        TrustStore { path, devices }
    }

    pub fn devices(&self) -> &[TrustedDevice] {
        &self.devices
    }

    /// Whether a peer that proved this fingerprint is trusted (constant-time scan).
    pub fn trusts(&self, fingerprint: &str) -> bool {
        if fingerprint.is_empty() {
            return false;
        }
        let mut matched = 0u8;
        for d in &self.devices {
            matched |= u8::from(ct_eq_fingerprint(&d.fingerprint, fingerprint));
        }
        std::hint::black_box(matched) != 0
    }

    pub fn is_trusted_id(&self, id: &str) -> bool {
        if id.is_empty() {
            return false;
        }
        let mut matched = 0u8;
        for d in &self.devices {
            matched |= u8::from(ct_eq_bytes(d.id.as_bytes(), id.as_bytes()));
        }
        std::hint::black_box(matched) != 0
    }

    /// Adds (or renames) a device and writes the file.
    pub fn add(&mut self, device: TrustedDevice) -> std::io::Result<()> {
        self.devices
            .retain(|d| !ct_eq_fingerprint(&d.fingerprint, &device.fingerprint));
        self.devices.push(device);
        self.save()
    }

    /// Keeps the speed seen with a trusted device. Nothing for a device that is not trusted.
    pub fn set_speed(&mut self, id: &str, bps: u64, measured: bool) -> std::io::Result<()> {
        let Some(d) = self.devices.iter_mut().find(|d| d.id == id) else {
            return Ok(());
        };
        d.speed_bps = bps;
        d.speed_measured = measured;
        self.save()
    }

    /// Forgets a device by id. False when it was not there.
    pub fn remove(&mut self, id: &str) -> std::io::Result<bool> {
        let before = self.devices.len();
        self.devices.retain(|d| d.id != id);
        if self.devices.len() == before {
            return Ok(false);
        }
        self.save().map(|_| true)
    }

    fn save(&self) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.devices).map_err(io::Error::other)?;
        atomic_write_bytes_nofollow_private(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_devices_are_kept_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = TrustStore::load(dir.path());
        s.add(TrustedDevice {
            id: "a1".into(),
            name: "Desk".into(),
            fingerprint: "ff".into(),
            ..Default::default()
        })
        .unwrap();
        let s2 = TrustStore::load(dir.path());
        assert!(s2.trusts("ff") && s2.is_trusted_id("a1"));
        assert!(s.remove("a1").unwrap());
        assert!(!TrustStore::load(dir.path()).trusts("ff"));
    }

    #[test]
    fn adversarial_ct_fingerprint_and_hex_validation() {
        let fp = "ab".repeat(32);
        let fp_upper = "AB".repeat(32);
        let mut fp_wrong = fp.clone();
        fp_wrong.replace_range(62..64, "ac");

        let dir = tempfile::tempdir().unwrap();
        let mut s = TrustStore::load(dir.path());
        s.add(TrustedDevice {
            id: fp[..20].to_string(),
            name: "Peer".into(),
            fingerprint: fp.clone(),
            ..Default::default()
        })
        .unwrap();
        assert!(s.trusts(&fp));
        assert!(s.trusts(&fp_upper));
        assert!(!s.trusts(&fp_wrong));
        assert!(!s.trusts(""));
        assert!(!s.trusts(&format!(" {fp}")));
        assert!(!s.trusts(&format!("{fp}\n")));
        assert!(!ct_eq_hex_32(&fp, &format!("{}g", "a".repeat(63))));
        assert!(!ct_eq_hex_32(&fp, ""));
    }

    #[cfg(unix)]
    #[test]
    fn adversarial_trust_store_perms_symlink_and_fifo_protection() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let mut s = TrustStore::load(dir.path());
        s.add(TrustedDevice {
            id: "id1".into(),
            name: "Safe".into(),
            fingerprint: "aa".repeat(32),
            ..Default::default()
        })
        .unwrap();

        let store_path = dir.path().join(FILE);
        let mode = std::fs::symlink_metadata(&store_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "trusted.json must be owner-only (0600)");
        // No orphan temp files remain
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);

        // Symlink attack on trusted.json: load must refuse following symlink, save must refuse clobber.
        let dir2 = tempfile::tempdir().unwrap();
        let evil_target = dir2.path().join("evil.json");
        std::fs::write(
            &evil_target,
            r#"[{"id":"evil","name":"Attacker","fingerprint":"ff"}]"#,
        )
        .unwrap();
        let link = dir2.path().join(FILE);
        std::os::unix::fs::symlink(&evil_target, &link).unwrap();

        let mut loaded = TrustStore::load(dir2.path());
        assert!(
            !loaded.trusts("ff"),
            "load must never follow symlinked trusted.json"
        );
        let err = loaded
            .add(TrustedDevice {
                id: "new".into(),
                name: "N".into(),
                fingerprint: "ee".into(),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            std::fs::read_to_string(&evil_target)
                .unwrap()
                .contains("Attacker")
        );

        // FIFO at trusted.json must not block load or save.
        let dir3 = tempfile::tempdir().unwrap();
        let fifo = dir3.path().join(FILE);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let mut loaded_fifo = TrustStore::load(dir3.path());
        assert!(loaded_fifo.devices().is_empty());
        assert!(
            loaded_fifo
                .add(TrustedDevice {
                    id: "x".into(),
                    name: "X".into(),
                    fingerprint: "bb".into(),
                    ..Default::default()
                })
                .is_err()
        );
    }
}
