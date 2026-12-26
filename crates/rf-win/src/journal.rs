//! A crash-safe, append-only record file: one record per line, `crc32<TAB>fields…`, where the
//! fields are separated by tabs (Windows paths can't contain tabs or line breaks). A line whose
//! checksum doesn't match, and everything after it, is ignored on reading, so a record torn by a
//! crash or a power cut is dropped instead of trusted.
//!
//! Durability: [`Writer::sync`] flushes to the disk (`FlushFileBuffers`). Callers sync what must
//! not be lost (the plan of a copy, before the first byte is copied) and batch the rest.
//!
//! The file is opened without write sharing, so another process can tell a running job (open)
//! from an interrupted one (the writer died): [`in_use`].

use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufWriter, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FILE_SHARE_READ: u32 = 1;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const ERROR_SHARING_VIOLATION: i32 = 32;

static REWRITE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct Writer {
    out: BufWriter<File>,
}

fn verify_plain_file(f: &File, path: &Path) -> io::Result<()> {
    let meta = f.metadata()?;
    if !meta.is_file()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink, reparse-point, or non-regular journal '{}'",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn is_plain_file_if_present(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m)
            if !m.is_file()
                || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || m.file_type().is_symlink() =>
        {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing symlink, reparse-point, or non-regular journal target '{}'",
                    path.display()
                ),
            ))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn validate_fields(fields: &[&str]) -> io::Result<()> {
    if fields
        .iter()
        .any(|f| f.contains(['\t', '\n', '\r', '\0']))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal field contains forbidden delimiter or control character",
        ));
    }
    Ok(())
}

fn line(fields: &[&str]) -> io::Result<String> {
    validate_fields(fields)?;
    let payload = fields.join("\t");
    Ok(format!(
        "{:08x}\t{payload}\n",
        crc32fast::hash(payload.as_bytes())
    ))
}

impl Writer {
    /// A new journal file (fails if it exists; never follows reparse points).
    pub fn create(path: &Path) -> io::Result<Self> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if let Err(e) = verify_plain_file(&f, path) {
            drop(f);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Ok(Self {
            out: BufWriter::with_capacity(64 << 10, f),
        })
    }

    /// An existing journal, appended to (resuming a job; refuses symlinks/reparse points).
    pub fn append(path: &Path) -> io::Result<Self> {
        let f = OpenOptions::new()
            .append(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        verify_plain_file(&f, path)?;
        Ok(Self {
            out: BufWriter::with_capacity(64 << 10, f),
        })
    }

    pub fn record(&mut self, fields: &[&str]) -> io::Result<()> {
        let encoded = line(fields)?;
        self.out.write_all(encoded.as_bytes())
    }

    /// Everything written so far is on the disk when this returns.
    pub fn sync(&mut self) -> io::Result<()> {
        self.out.flush()?;
        self.out.get_ref().sync_data()
    }
}

/// Result of reading a journal file with explicit corruption/truncation detection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadReport {
    pub records: Vec<Vec<String>>,
    /// True when the file contained a trailing unterminated line, invalid UTF-8, missing separator,
    /// malformed CRC32, or a CRC32 checksum mismatch.
    pub has_corrupt_tail: bool,
}

fn parse_journal_bytes(bytes: &[u8]) -> ReadReport {
    let mut records = Vec::new();
    let mut has_corrupt_tail = false;
    let mut rest = bytes;
    while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
        let (ln, tail) = rest.split_at(nl);
        rest = &tail[1..];
        let Ok(s) = std::str::from_utf8(ln) else {
            has_corrupt_tail = true;
            break;
        };
        let Some((crc, payload)) = s.split_once('\t') else {
            has_corrupt_tail = true;
            break;
        };
        if crc.len() != 8
            || !crc.bytes().all(|b| b.is_ascii_hexdigit())
            || u32::from_str_radix(crc, 16).ok() != Some(crc32fast::hash(payload.as_bytes()))
        {
            has_corrupt_tail = true;
            break;
        }
        records.push(payload.split('\t').map(str::to_string).collect());
    }
    if !has_corrupt_tail && !rest.is_empty() {
        has_corrupt_tail = true;
    }
    ReadReport {
        records,
        has_corrupt_tail,
    }
}

/// Reads all intact prefix records of a journal without following reparse points and explicitly
/// reports whether a corrupt or truncated tail followed them. Never silently treats a torn/corrupt
/// journal as clean.
pub fn read_checked(path: &Path) -> io::Result<ReadReport> {
    let mut f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | 2)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    verify_plain_file(&f, path)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    Ok(parse_journal_bytes(&bytes))
}

/// The intact records of a journal, in order: reading stops at the first line that is torn or
/// fails its checksum.
pub fn read(path: &Path) -> io::Result<Vec<Vec<String>>> {
    read_checked(path).map(|r| r.records)
}

fn create_unique_rewrite_tmp(path: &Path) -> io::Result<(PathBuf, Writer)> {
    for _ in 0..32 {
        let seq = REWRITE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut h = RandomState::new().build_hasher();
        h.write_u64(seq);
        h.write_u32(std::process::id());
        let nonce = h.finish();
        let mut tmp_os = path.as_os_str().to_owned();
        tmp_os.push(format!(".{}-{nonce:016x}-{seq:x}.jrn-new", std::process::id()));
        let tmp = PathBuf::from(tmp_os);
        match Writer::create(&tmp) {
            Ok(w) => return Ok((tmp, w)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique journal rewrite temp file",
    ))
}

/// Replaces the journal with exactly `records` (dropping a corrupt tail before more is appended)
/// and returns a writer that appends to it. The new file is created with an unpredictable unique
/// name (`create_new`), synced before it takes the old one's place, and refuses symlink targets.
pub fn rewrite(path: &Path, records: &[Vec<String>]) -> io::Result<Writer> {
    is_plain_file_if_present(path)?;
    let (tmp, mut w) = create_unique_rewrite_tmp(path)?;
    let write_res = (|| -> io::Result<()> {
        for r in records {
            w.record(&r.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        w.sync()?;
        Ok(())
    })();
    drop(w);
    let commit_res = write_res.and_then(|()| {
        is_plain_file_if_present(path)?;
        std::fs::rename(&tmp, path)
    });
    if let Err(e) = commit_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Writer::append(path)
}

/// True while a writer has the journal open (its job is running, maybe in another process).
/// Only `ERROR_SHARING_VIOLATION` counts as active; read-only or ACL-denied journals are NOT
/// misclassified as running so discovery still surfaces them cleanly.
pub fn in_use(path: &Path) -> bool {
    match OpenOptions::new()
        .append(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(ERROR_SHARING_VIOLATION),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rf-journal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        d
    }

    #[test]
    fn torn_and_corrupt_tails_are_dropped() {
        let p = tmp("torn");
        {
            let mut w = Writer::create(&p).unwrap();
            w.record(&["B", "c", r"C:\a b\ç.txt"]).unwrap();
            w.record(&["F", "0"]).unwrap();
            w.sync().unwrap();
            assert!(in_use(&p), "an open writer marks the job as running");
        }
        assert!(!in_use(&p));
        // a torn record (no newline) and garbage after a crash
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(line(&["F", "1"]).unwrap().as_bytes()).unwrap();
        f.write_all(b"deadbeef\tF\t2\n").unwrap();
        f.write_all(line(&["F", "3"]).unwrap().as_bytes()).unwrap();
        f.write_all(b"0123").unwrap();
        drop(f);
        let r = read(&p).unwrap();
        assert_eq!(
            r,
            vec![
                vec!["B".to_string(), "c".into(), r"C:\a b\ç.txt".into()],
                vec!["F".into(), "0".into()],
                vec!["F".into(), "1".into()]
            ]
        );
        // appending after a reopen keeps the earlier records
        let mut w = Writer::append(&p).unwrap();
        w.record(&["F", "9"]).unwrap();
        w.sync().unwrap();
        drop(w);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn redteam_rejects_delimiter_injection_and_malformed_crc_formats() {
        // 1. Delimiter/control-character injection into fields must be rejected before writing.
        for bad in [
            &["E", "C:\\a", "bad\ninjected"][..],
            &["E", "C:\\a", "bad\rinjected"][..],
            &["E", "C:\\a", "bad\tcol"][..],
            &["E", "C:\\a", "bad\0nul"][..],
        ] {
            assert!(validate_fields(bad).is_err(), "must reject {bad:?}");
        }

        // 2. Non-canonical CRC prefixes (`+` sign or short hex) must be flagged as corrupt tail.
        let payload = "F\t0";
        let crc = crc32fast::hash(payload.as_bytes());
        let plus_signed = format!("+{crc:07x}\t{payload}\n");
        let rep_plus = parse_journal_bytes(plus_signed.as_bytes());
        assert!(rep_plus.records.is_empty() && rep_plus.has_corrupt_tail);

        let short_hex = format!("{crc:x}\t{payload}\n");
        if short_hex.split_once('\t').unwrap().0.len() != 8 {
            let rep_short = parse_journal_bytes(short_hex.as_bytes());
            assert!(rep_short.records.is_empty() && rep_short.has_corrupt_tail);
        }

        // Valid 8-hex CRC parses cleanly.
        let good = line(&["F", "0"]).unwrap();
        let rep_good = parse_journal_bytes(good.as_bytes());
        assert_eq!(rep_good.records, vec![vec!["F".to_string(), "0".into()]]);
        assert!(!rep_good.has_corrupt_tail);
    }

    #[test]
    fn record_rejects_tabs_newlines_and_readonly_is_not_in_use() {
        let p = tmp("sanitize-ro");
        {
            let mut w = Writer::create(&p).unwrap();
            for bad in ["a\tb", "a\nb", "a\rb", "a\0b"] {
                let err = w.record(&["E", "x", bad]).expect_err("must reject delimiter");
                assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            }
            w.record(&["B", "c", "0", "0", r"C:\dst", r"C:\src"]).unwrap();
            w.sync().unwrap();
            assert!(in_use(&p));
        }
        assert!(!in_use(&p));
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&p, perms).unwrap();
        assert!(
            !in_use(&p),
            "read-only journal must not be misclassified as actively in_use"
        );
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&p, perms).unwrap();
        let _ = std::fs::remove_file(&p);
    }
}
