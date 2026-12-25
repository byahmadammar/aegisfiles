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

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const FILE_SHARE_READ: u32 = 1;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const ERROR_SHARING_VIOLATION: i32 = 32;

pub struct Writer {
    out: BufWriter<File>,
}

fn line(fields: &[&str]) -> std::io::Result<String> {
    for field in fields {
        if field.contains(['\t', '\n', '\r']) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "journal record field contains disallowed tab or newline",
            ));
        }
    }
    let payload = fields.join("\t");
    Ok(format!(
        "{:08x}\t{payload}\n",
        crc32fast::hash(payload.as_bytes())
    ))
}

fn reject_reparse_handle(file: &File, path: &Path) -> std::io::Result<()> {
    let meta = file.metadata()?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing reparse-point journal '{}'", path.display()),
        ));
    }
    Ok(())
}

impl Writer {
    /// A new journal file (fails if it exists).
    pub fn create(path: &Path) -> std::io::Result<Self> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        reject_reparse_handle(&f, path)?;
        Ok(Self {
            out: BufWriter::with_capacity(64 << 10, f),
        })
    }

    /// An existing journal, appended to (resuming a job).
    pub fn append(path: &Path) -> std::io::Result<Self> {
        let f = OpenOptions::new()
            .append(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        reject_reparse_handle(&f, path)?;
        Ok(Self {
            out: BufWriter::with_capacity(64 << 10, f),
        })
    }

    pub fn record(&mut self, fields: &[&str]) -> std::io::Result<()> {
        let encoded = line(fields)?;
        self.out.write_all(encoded.as_bytes())
    }

    /// Everything written so far is on the disk when this returns.
    pub fn sync(&mut self) -> std::io::Result<()> {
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

/// Reads all intact prefix records of a journal and explicitly reports whether a corrupt or
/// truncated tail followed them. Never silently treats a torn/corrupt journal as clean.
pub fn read_checked(path: &Path) -> std::io::Result<ReadReport> {
    let mut f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | 2)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    reject_reparse_handle(&f, path)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    let mut records = Vec::new();
    let mut has_corrupt_tail = false;
    let mut rest = &bytes[..];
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
        if u32::from_str_radix(crc, 16).ok() != Some(crc32fast::hash(payload.as_bytes())) {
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

/// The intact records of a journal, in order: reading stops at the first line that is torn or
/// fails its checksum.
pub fn read(path: &Path) -> std::io::Result<Vec<Vec<String>>> {
    read_checked(path).map(|r| r.records)
}

/// Replaces the journal with exactly `records` (dropping a corrupt tail before more is appended)
/// and returns a writer that appends to it. The new file is synced before it takes the old one's
/// place, so a crash here leaves either the old journal or the new one, never neither.
pub fn rewrite(path: &Path, records: &[Vec<String>]) -> std::io::Result<Writer> {
    static REWRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing reparse-point journal '{}'", path.display()),
        ));
    }
    let seq = REWRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "journal".into());
    let tmp = path.with_file_name(format!("{stem}.new-{}-{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut w = Writer::create(&tmp)?;
        for r in records {
            w.record(&r.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        w.sync()
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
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
    fn record_rejects_tabs_newlines_and_readonly_is_not_in_use() {
        let p = tmp("sanitize-ro");
        {
            let mut w = Writer::create(&p).unwrap();
            for bad in ["a\tb", "a\nb", "a\rb"] {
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
