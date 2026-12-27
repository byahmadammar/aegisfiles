//! 1-Click Privacy Reset (Override #1 & Codex A10).
//!
//! Clears browsing/search/recent history, logs, and rebuildable cache files while **strictly protecting**
//! the durable `Recovery\` directory whenever unresolved `.jrn` or `.rnj` recovery journals exist OR
//! inspection fails closed. Deleting verified settings backups is strictly opt-in (`delete_backups`).

use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivacyResetOutcome {
    pub cleared_files: usize,
    pub cleared_dirs: usize,
    pub cleared_backups: usize,
    /// True when `Recovery\` contained unresolved records (or inspection failed closed) and was preserved.
    pub recovery_preserved: bool,
    pub unresolved_recovery_count: usize,
    pub errors: Vec<String>,
}

const HISTORY_FILES: &[&str] = &[
    "folder_history.json",
    "foldersizes.bin",
    "hyperdownload-history.json",
    "hd_history.json",
    "quicksearch.json",
    "quicksearch-picks.json",
    "rustyfiles.log",
    "rustyfiles.log.old",
    "crash.log",
    "network-last.txt",
    "arrivals.json",
    "dock-recents.json",
];

const CACHE_DIRS: &[&str] = &["thumbs", "thumbcache", "cache", "index", "logs"];

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn is_calendar_cache_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "calendar.ics" || (lower.starts_with("calendar-") && lower.ends_with(".ics"))
}

fn remove_dir_contents_no_reparse(dir: &Path, recovery_dir: &Path, errors: &mut Vec<String>) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut all_removed = true;
    for entry in rd.flatten() {
        let p = entry.path();
        if p == recovery_dir {
            all_removed = false;
            continue;
        }
        if is_reparse_point(&p) {
            errors.push(format!("Refused symlink/reparse point: {}", p.display()));
            all_removed = false;
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            if remove_dir_contents_no_reparse(&p, recovery_dir, errors) {
                if let Err(e) = std::fs::remove_dir(&p) {
                    errors.push(format!("{}: {e}", p.display()));
                    all_removed = false;
                }
            } else {
                all_removed = false;
            }
        } else if let Err(e) = std::fs::remove_file(&p) {
            errors.push(format!("{}: {e}", p.display()));
            all_removed = false;
        }
    }
    all_removed
}

/// Runs a privacy reset strictly inside `app_dir` and `local_dir` (identical in Portable mode).
/// Unresolved recovery records in `recovery_dir` are NEVER deleted.
/// Settings backups in `app_dir\backups` are deleted ONLY when `delete_backups == true` AND
/// only verified `RustyFilesCE` snapshot folders are removed.
pub fn reset_privacy_dirs_ex(
    app_dir: &Path,
    local_dir: &Path,
    recovery_dir: &Path,
    delete_backups: bool,
) -> PrivacyResetOutcome {
    let mut out = PrivacyResetOutcome::default();
    match rf_win::fastcopy::unresolved_recovery_count_strict(recovery_dir) {
        Ok(unresolved) => {
            out.unresolved_recovery_count = unresolved;
            out.recovery_preserved = unresolved > 0;
        }
        Err(e) => {
            out.unresolved_recovery_count = 1;
            out.recovery_preserved = true;
            out.errors.push(format!(
                "Recovery inspection failed closed (preserved intact): {e}"
            ));
        }
    }

    // Deduplicate when app_dir == local_dir (Portable Mode) and refuse symlinks/junctions.
    let mut bases: Vec<&Path> = vec![app_dir];
    if local_dir != app_dir {
        bases.push(local_dir);
    }

    for base in bases {
        if is_reparse_point(base) {
            out.errors.push(format!(
                "Refused symlink/reparse point base directory: {}",
                base.display()
            ));
            continue;
        }
        for name in HISTORY_FILES {
            let p = base.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_point(&p) {
                out.errors.push(format!("Refused symlink/reparse point: {}", p.display()));
                continue;
            }
            if meta.is_file() {
                match std::fs::remove_file(&p) {
                    Ok(()) => out.cleared_files += 1,
                    Err(e) => out.errors.push(format!("{}: {e}", p.display())),
                }
            }
        }
        // Clear cached private calendar feeds (`calendar.ics`, `calendar-<hash>.ics`).
        if let Ok(rd) = std::fs::read_dir(base) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !is_calendar_cache_name(&name) {
                    continue;
                }
                if is_reparse_point(&p) {
                    out.errors.push(format!("Refused symlink/reparse point: {}", p.display()));
                    continue;
                }
                if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    match std::fs::remove_file(&p) {
                        Ok(()) => out.cleared_files += 1,
                        Err(e) => out.errors.push(format!("{}: {e}", p.display())),
                    }
                }
            }
        }
        for name in CACHE_DIRS {
            if name.eq_ignore_ascii_case("Recovery") {
                continue;
            }
            let d = base.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&d) else {
                continue;
            };
            if is_reparse_point(&d) {
                out.errors.push(format!("Refused symlink/reparse point: {}", d.display()));
                continue;
            }
            if meta.is_dir() && d != recovery_dir {
                if remove_dir_contents_no_reparse(&d, recovery_dir, &mut out.errors) {
                    match std::fs::remove_dir(&d) {
                        Ok(()) => out.cleared_dirs += 1,
                        Err(e) => out.errors.push(format!("{}: {e}", d.display())),
                    }
                }
            }
        }
    }

    if delete_backups {
        let backups_dir = app_dir.join("backups");
        for snap in crate::backups::list_snapshots(&backups_dir) {
            match crate::backups::remove_verified_snapshot(&snap) {
                Ok(()) => out.cleared_backups += 1,
                Err(e) => out.errors.push(format!("{}: {e}", snap.display())),
            }
        }
    }

    out
}

pub fn reset_privacy_dirs(
    app_dir: &Path,
    local_dir: &Path,
    recovery_dir: &Path,
) -> PrivacyResetOutcome {
    reset_privacy_dirs_ex(app_dir, local_dir, recovery_dir, false)
}

/// Runs 1-Click Privacy Reset against the active app/local/recovery directories.
pub fn run_privacy_reset_ex(delete_backups: bool) -> PrivacyResetOutcome {
    let (Some(app), Some(local), Some(rec)) = (
        crate::settings::app_dir(),
        crate::settings::local_data_dir(),
        crate::settings::recovery_dir(),
    ) else {
        return PrivacyResetOutcome::default();
    };
    reset_privacy_dirs_ex(&app, &local, &rec, delete_backups)
}

#[allow(dead_code)]
pub fn run_privacy_reset() -> PrivacyResetOutcome {
    run_privacy_reset_ex(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_reset_preserves_unresolved_recovery_journals_and_gates_backup_deletion() {
        let root = std::env::temp_dir().join(format!("rf-privacy-reset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let recovery = root.join("Recovery");
        let thumbs = root.join("thumbs");
        let logs = root.join("logs");
        let backups = root.join("backups");
        std::fs::create_dir_all(&recovery).unwrap();
        std::fs::create_dir_all(&thumbs).unwrap();
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(root.join("settings.toml"), "theme = \"dark\"\n").unwrap();
        std::fs::write(root.join("folder_history.json"), "[]").unwrap();
        std::fs::write(root.join("hyperdownload-history.json"), "[]").unwrap();
        std::fs::write(root.join("quicksearch-picks.json"), "{}").unwrap();
        std::fs::write(root.join("calendar.ics"), "BEGIN:VCALENDAR\nEND:VCALENDAR\n").unwrap();
        std::fs::write(root.join("rustyfiles.log"), "secret path").unwrap();
        std::fs::write(root.join("rustyfiles.log.old"), "old log").unwrap();
        std::fs::write(thumbs.join("a.bin"), b"thumb").unwrap();
        std::fs::write(logs.join("old.log"), b"log").unwrap();
        let snap = crate::backups::snapshot_into(&root, &backups, "keep", 5)
            .unwrap()
            .unwrap();
        let jrn = recovery.join("active-job.jrn");
        let rnj = recovery.join("rename-123.rnj");
        std::fs::write(&jrn, b"B\tc\t0\t0\tdst\tsrc\n").unwrap();
        std::fs::write(&rnj, b"R\told\tnew\n").unwrap();

        let out = reset_privacy_dirs_ex(&root, &root, &recovery, false);
        assert!(out.recovery_preserved);
        assert_eq!(out.unresolved_recovery_count, 2);
        assert_eq!(out.cleared_backups, 0);
        assert!(
            snap.is_dir(),
            "backups must survive unless explicitly requested"
        );
        assert!(jrn.is_file());
        assert!(rnj.is_file());
        assert!(!root.join("folder_history.json").exists());
        assert!(!root.join("hyperdownload-history.json").exists());
        assert!(!root.join("quicksearch-picks.json").exists());
        assert!(!root.join("calendar.ics").exists());
        assert!(!root.join("rustyfiles.log").exists());
        assert!(!root.join("rustyfiles.log.old").exists());
        assert!(!thumbs.exists());
        assert!(!logs.exists());

        // Explicit opt-in removes verified snapshot backups while still protecting Recovery\.
        let out2 = reset_privacy_dirs_ex(&root, &root, &recovery, true);
        assert_eq!(out2.cleared_backups, 1);
        assert!(!snap.exists());
        assert!(jrn.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }
}
