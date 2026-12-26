use crate::Error;
use rand::distr::{Alphanumeric, SampleString};
use sha2::Digest;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::thread;
use std::time::Duration;

pub fn retry_io<F, T, E>(op: F) -> Result<T, E>
where
    F: Fn() -> Result<T, E>,
    E: std::fmt::Debug,
{
    match op() {
        Ok(val) => return Ok(val),
        Err(e) => warn!("Retrying operation in 333ms... (error was: {:?})", e),
    }
    thread::sleep(Duration::from_millis(333));

    match op() {
        Ok(val) => return Ok(val),
        Err(e) => warn!("Retrying operation in 666ms... (error was: {:?})", e),
    }
    thread::sleep(Duration::from_millis(666));

    match op() {
        Ok(val) => return Ok(val),
        Err(e) => warn!("Retrying operation in 1000ms... (error was: {:?})", e),
    }
    thread::sleep(Duration::from_millis(1000));

    op()
}

pub fn random_string(len: usize) -> String {
    Alphanumeric.sample_string(&mut rand::rng(), len)
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        use std::fmt::Write;
        write!(s, "{:02X}", b).unwrap();
        s
    })
}

/// Constant-time byte slice comparison (no early exit on content mismatch).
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

/// Opens `path` read-only without following symlinks/reparse points and without blocking on FIFOs,
/// verifying via handle-bound metadata (`fstat`) that the target is a regular file.
pub fn open_regular_read_nofollow(path: &Path) -> Result<File, Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read symlink",
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to read reparse point",
            )));
        }
    }
    if !meta.is_file() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target is not a regular file",
        )));
    }
    Ok(file)
}

/// Computes `(bytes_read, sha1_upper_hex, sha256_bytes)` in a single handle-bound pass
/// refusing symlinks, reparse points, directories, and FIFOs (no TOCTOU between stat and hash).
pub fn calculate_sha1_sha256_and_size<P: AsRef<Path>>(file: P) -> Result<(u64, String, [u8; 32]), Error> {
    let file = open_regular_read_nofollow(file.as_ref())?;
    let mut reader = BufReader::new(file);

    let mut sha256 = sha2::Sha256::new();
    let mut sha1 = sha1::Sha1::new();
    let mut total: u64 = 0;

    let mut buffer = [0u8; 64 * 1024];
    loop {
        let bytes_read = match reader.read(&mut buffer) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        if bytes_read == 0 {
            break;
        }
        total = total
            .checked_add(bytes_read as u64)
            .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, "file size overflow")))?;
        sha256.update(&buffer[..bytes_read]);
        sha1.update(&buffer[..bytes_read]);
    }

    let sha256_bytes: [u8; 32] = sha256.finalize().into();
    let sha1_hash = to_hex(&sha1.finalize());

    Ok((total, sha1_hash, sha256_bytes))
}

pub fn calculate_sha1_sha256<P: AsRef<Path>>(file: P) -> Result<(String, String), Error> {
    let (_size, sha1_hash, sha256_bytes) = calculate_sha1_sha256_and_size(file)?;
    Ok((sha1_hash, to_hex(&sha256_bytes)))
}

#[cfg(target_os = "windows")]
pub fn is_directory_writable<P1: AsRef<Path>>(path: P1) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    let path = path.as_ref();
    let path = path.join(".velopack_dir_test");
    let result = std::fs::File::options()
        .create(true)
        .truncate(true)
        .write(true)
        .custom_flags(0x04000000) // FILE_FLAG_DELETE_ON_CLOSE
        .open(&path);

    if let Err(e) = result {
        warn!("Failed to open directory for writing {:?}: {}", path, e);
        return false;
    }

    result.is_ok()
}

fn normalize_lexical_parts(raw: &str) -> Option<(String, Vec<String>)> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let normalized = raw.replace('\\', "/");
    // Reject Win32 device namespace (`\\.\...`) and NT object manager (`\??\...`) outright.
    if normalized.starts_with("//./") || normalized.starts_with("/??/") {
        return None;
    }

    let (is_unc, rest) = if let Some(after) = normalized.strip_prefix("//?/") {
        if after.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("unc/")) {
            (true, &after[4..])
        } else {
            (false, after)
        }
    } else if let Some(after) = normalized.strip_prefix("//") {
        (true, after)
    } else {
        (false, normalized.as_str())
    };

    let (root, body, win_style) = if is_unc {
        // Pin `//server/share` as an immutable root so `..` can NEVER pop across shares/servers.
        let mut iter = rest.split('/').filter(|s| !s.is_empty());
        let server = iter.next()?;
        let share = iter.next()?;
        let bad_part = |s: &str| {
            let trimmed = s.trim_end_matches([' ', '.']);
            trimmed.is_empty() || s == "." || s == ".." || s.trim_end_matches(' ') == ".."
        };
        if bad_part(server) || bad_part(share) {
            return None;
        }
        // Slice remaining tail after `server` and `share`.
        let after_server = rest.trim_start_matches('/').strip_prefix(server)?;
        let after_share = after_server.trim_start_matches('/').strip_prefix(share)?;
        let tail = after_share.trim_start_matches('/');
        (
            format!("//{}/{}", server.to_ascii_lowercase(), share.to_ascii_lowercase()),
            tail,
            true,
        )
    } else if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_alphabetic() && rest.as_bytes()[1] == b':' {
        // Require a separator immediately after `C:` — reject drive-relative paths like `C:app\sub`.
        if rest.as_bytes().get(2) != Some(&b'/') {
            return None;
        }
        let drive = format!("{}:", rest.as_bytes()[0].to_ascii_lowercase() as char);
        let tail = rest[2..].trim_start_matches('/');
        (drive, tail, true)
    } else if let Some(tail) = rest.strip_prefix('/') {
        ("/".to_string(), tail, cfg!(windows))
    } else {
        ("".to_string(), rest, cfg!(windows))
    };

    let mut comps: Vec<String> = Vec::new();
    for seg in body.split('/') {
        if seg.is_empty() {
            continue;
        }
        // Win32 strips trailing spaces/dots on resolution, so `".. "` / `". "` / `"..."` act as traversal or invalid names.
        let space_trimmed = seg.trim_end_matches(' ');
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if comps.pop().is_none() {
                // Escaped above root or relative base -> fail closed.
                return None;
            }
            continue;
        }
        if space_trimmed == ".."
            || space_trimmed == "."
            || seg.trim_end_matches([' ', '.']).is_empty()
        {
            // Fail closed on Win32 trailing-space/dot dot-segments (`.. `, `. `, `...`).
            return None;
        }
        if win_style {
            comps.push(seg.trim_end_matches([' ', '.']).to_ascii_lowercase());
        } else {
            comps.push(seg.to_string());
        }
    }
    Some((root, comps))
}

/// Check if a path is a strict lexical descendant of a parent directory, normalizing separators and `..`.
pub fn is_sub_path<P1: AsRef<Path>, P2: AsRef<Path>>(path: P1, parent: P2) -> bool {
    let path_str = path.as_ref().to_string_lossy();
    let parent_str = parent.as_ref().to_string_lossy();
    let (Some((p_root, p_comps)), Some((parent_root, parent_comps))) =
        (normalize_lexical_parts(&path_str), normalize_lexical_parts(&parent_str))
    else {
        return false;
    };
    if p_root != parent_root {
        return false;
    }
    if p_root.is_empty() && parent_comps.is_empty() {
        return false;
    }
    if p_comps.len() <= parent_comps.len() {
        return false;
    }
    p_comps[..parent_comps.len()] == parent_comps[..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_to_hex() {
        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00]), "00");
        assert_eq!(to_hex(&[0xff]), "FF");
        assert_eq!(to_hex(&[0xde, 0xad, 0xbe, 0xef]), "DEADBEEF");
    }

    #[test]
    fn test_calculate_sha1_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.txt");
        let mut f = File::create(&path).unwrap();
        f.write_all(b"hello world").unwrap();
        drop(f);

        let (sha1, sha256) = calculate_sha1_sha256(&path).unwrap();

        // known hashes for "hello world"
        assert_eq!(sha1, "2AAE6C35C94FCFB415DBE95F408B9CE91EE846ED");
        assert_eq!(sha256, "B94D27B9934D3E08A52E52D7DA7DABFAC484EFE37A5380EE9088F7ACE2EFCDE9");

        // verify they are uppercase hex (consistent with C# BitConverter.ToString)
        assert!(sha1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        assert!(sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[test]
    fn test_is_sub_path_rejects_traversal_and_prefix_confusion() {
        assert!(is_sub_path("/opt/app/bin/tool", "/opt/app"));
        assert!(is_sub_path("/opt/app/./sub/file", "/opt/app/"));
        assert!(!is_sub_path("/opt/app", "/opt/app"));
        assert!(!is_sub_path("/opt/app2/bin", "/opt/app"));
        assert!(!is_sub_path("/opt/app/../etc/passwd", "/opt/app"));
        assert!(!is_sub_path("/opt/app/sub/../../outside", "/opt/app"));
        assert!(!is_sub_path(r"C:\app\..\other\file", r"C:\app"));
        assert!(is_sub_path(r"C:\app\sub\file", r"C:\app"));
        assert!(!is_sub_path("", "/opt/app"));
        assert!(!is_sub_path("/opt/app/a\0b", "/opt/app"));
        // Wave 4 adversarial cases: trailing-space `.. `, drive-relative, UNC cross-share, mixed-case `\\?\Unc\`, `\\.\`
        assert!(!is_sub_path(r"C:\app\.. \evil.exe", r"C:\app"));
        assert!(!is_sub_path(r"C:\app\.. \..\Windows\System32", r"C:\app"));
        assert!(!is_sub_path(r"C:\app\. \evil.exe", r"C:\app"));
        assert!(!is_sub_path(r"C:app\sub", r"C:\app"));
        assert!(!is_sub_path(r"\\other\x\..\..\server\share\sub", r"\\server\share"));
        assert!(is_sub_path(r"\\server\share\sub", r"\\server\share"));
        assert!(is_sub_path(r"\\?\Unc\server\share\sub", r"\\server\share"));
        assert!(!is_sub_path(r"\\.\PhysicalDrive0\sub", r"\\.\PhysicalDrive0"));
        assert!(!is_sub_path(r"\??\C:\app\sub", r"C:\app"));
    }

    #[test]
    fn test_decode_sha256_hex_and_ct_eq_adversarial() {
        let valid_lower = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let valid_upper = valid_lower.to_ascii_uppercase();
        let a = decode_sha256_hex(valid_lower).unwrap();
        let b = decode_sha256_hex(&valid_upper).unwrap();
        assert!(ct_eq_bytes(&a, &b));
        let mut c = a;
        c[0] ^= 1;
        assert!(!ct_eq_bytes(&a, &c));

        assert!(decode_sha256_hex("").is_none());
        assert!(decode_sha256_hex(&format!(" {valid_lower}")).is_none());
        assert!(decode_sha256_hex(&format!("{valid_lower}\n")).is_none());
        assert!(decode_sha256_hex(&"0".repeat(63)).is_none());
        assert!(decode_sha256_hex(&"0".repeat(65)).is_none());
        assert!(decode_sha256_hex(&format!("{}z", "0".repeat(63))).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_calculate_sha1_sha256_rejects_symlink_and_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.bin");
        std::fs::write(&real, b"payload").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(calculate_sha1_sha256_and_size(&link).is_err());

        let fifo = dir.path().join("trap.fifo");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert!(calculate_sha1_sha256_and_size(&fifo).is_err());
    }
}

