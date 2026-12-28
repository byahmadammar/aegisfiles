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

fn is_reparse_point(path: &Path) -> bool {
    crate::ce_doctor::is_reparse_point_fail_closed(path)
}

fn is_calendar_cache_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "calendar.ics" || (lower.starts_with("calendar-") && lower.ends_with(".ics"))
}

fn strip_search_history_in_settings(safe_app_dir: &Path, errors: &mut Vec<String>) {
    let settings_path = safe_app_dir.join("settings.toml");
    let meta = match std::fs::symlink_metadata(&settings_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("{}: {e}", settings_path.display()));
            return;
        }
    };
    if is_reparse_point(&settings_path) {
        errors.push(format!(
            "Refused symlink/reparse point: {}",
            settings_path.display()
        ));
        return;
    }
    if !meta.is_file() {
        return;
    }
    let text = match rf_core::sec::read_regular_to_string_nofollow(
        &settings_path,
        Some(16 * 1024 * 1024),
    ) {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("{}: {e}", settings_path.display()));
            return;
        }
    };
    let Ok(baseline) = toml::from_str::<toml::Table>(text.trim_start_matches('\u{feff}')) else {
        // Leave broken/unparseable user config files intact.
        return;
    };
    if !baseline.contains_key("search_history") {
        return;
    }
    let mut stripped = baseline.clone();
    stripped.remove("search_history");
    match crate::settings_merge::save_with(&settings_path, &baseline, &stripped) {
        crate::settings_merge::Saved::Wrote
        | crate::settings_merge::Saved::Nothing
        | crate::settings_merge::Saved::ReplacedBroken => {}
        crate::settings_merge::Saved::Unreadable | crate::settings_merge::Saved::Failed => {
            errors.push(format!(
                "Failed stripping search_history from {}",
                settings_path.display()
            ));
        }
    }
}

fn remove_dir_contents_no_reparse(dir: &Path, recovery_dir: &Path, errors: &mut Vec<String>) -> bool {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(e) => {
            errors.push(format!("{}: {e}", dir.display()));
            return false;
        }
    };
    let mut all_removed = true;
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{}: {e}", dir.display()));
                all_removed = false;
                continue;
            }
        };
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
    let safe_app_dir = crate::ce_doctor::resolve_safe_base_dir(app_dir);
    let safe_local_dir = if local_dir == app_dir {
        safe_app_dir.clone()
    } else {
        crate::ce_doctor::resolve_safe_base_dir(local_dir)
    };
    match &safe_local_dir {
        Ok(safe_local) => {
            let effective_recovery_for_check =
                crate::ce_doctor::rebase_path_under_base(recovery_dir, local_dir, safe_local);
            match rf_win::fastcopy::unresolved_recovery_count_strict(&effective_recovery_for_check)
            {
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
        }
        Err(_) => {
            // Fail closed without traversing `recovery_dir` across an unverified/spoofed base junction.
            out.unresolved_recovery_count = 1;
            out.recovery_preserved = true;
        }
    }

    // Deduplicate when app_dir == local_dir (Portable Mode) and resolve verified Scoop top-level
    // persist junctions once while rejecting all unverified symlinks/junctions fail-closed.
    let mut raw_bases: Vec<(&Path, Result<std::path::PathBuf, String>)> =
        vec![(app_dir, safe_app_dir.clone())];
    if local_dir != app_dir {
        raw_bases.push((local_dir, safe_local_dir));
    }

    let mut seen_safe_bases: Vec<std::path::PathBuf> = Vec::new();
    for (orig_base, resolved) in raw_bases {
        let safe_base = match resolved {
            Ok(b) => b,
            Err(e) => {
                out.errors.push(e);
                continue;
            }
        };
        if seen_safe_bases.iter().any(|prev| prev == &safe_base) {
            continue;
        }
        seen_safe_bases.push(safe_base.clone());
        let eff_recovery =
            crate::ce_doctor::rebase_path_under_base(recovery_dir, orig_base, &safe_base);

        for name in HISTORY_FILES {
            let p = safe_base.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if is_reparse_point(&p) {
                out.errors
                    .push(format!("Refused symlink/reparse point: {}", p.display()));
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
        if let Ok(rd) = std::fs::read_dir(&safe_base) {
            for entry in rd.flatten() {
                let p = entry.path();
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !is_calendar_cache_name(&name) {
                    continue;
                }
                if is_reparse_point(&p) {
                    out.errors
                        .push(format!("Refused symlink/reparse point: {}", p.display()));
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
            let d = safe_base.join(name);
            let Ok(meta) = std::fs::symlink_metadata(&d) else {
                continue;
            };
            if is_reparse_point(&d) {
                out.errors
                    .push(format!("Refused symlink/reparse point: {}", d.display()));
                continue;
            }
            if meta.is_dir() && d != eff_recovery {
                if remove_dir_contents_no_reparse(&d, &eff_recovery, &mut out.errors) {
                    match std::fs::remove_dir(&d) {
                        Ok(()) => out.cleared_dirs += 1,
                        Err(e) => out.errors.push(format!("{}: {e}", d.display())),
                    }
                }
            }
        }
    }

    // Strip persisted `search_history` in `settings.toml` (covers headless `--ce-privacy-reset`
    // on non-portable installs where GUI settings save did not run).
    if let Ok(ref safe_app) = safe_app_dir {
        strip_search_history_in_settings(safe_app, &mut out.errors);
    }

    if delete_backups && let Ok(ref safe_app) = safe_app_dir {
        let backups_dir = safe_app.join("backups");
        if is_reparse_point(&backups_dir) {
            out.errors.push(format!(
                "Refused symlink/reparse point: {}",
                backups_dir.display()
            ));
        } else {
            for snap in crate::backups::list_snapshots(&backups_dir) {
                match crate::backups::remove_verified_snapshot(&snap) {
                    Ok(()) => out.cleared_backups += 1,
                    Err(e) => out.errors.push(format!("{}: {e}", snap.display())),
                }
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
        std::fs::write(
            root.join("settings.toml"),
            "theme = \"dark\"\nsearch_history = [\"secret query\", \"private.pdf\"]\n",
        )
        .unwrap();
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
        assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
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

        // `search_history` must be stripped from `settings.toml` while other settings stay intact.
        let settings_after = std::fs::read_to_string(root.join("settings.toml")).unwrap();
        assert!(
            !settings_after.contains("search_history") && !settings_after.contains("secret query"),
            "search_history must be stripped on headless reset: {settings_after}"
        );
        assert!(
            settings_after.contains("theme = \"dark\""),
            "unrelated settings must be preserved: {settings_after}"
        );

        // Explicit opt-in removes verified snapshot backups while still protecting Recovery\.
        let out2 = reset_privacy_dirs_ex(&root, &root, &recovery, true);
        assert_eq!(out2.cleared_backups, 1);
        assert!(!snap.exists());
        assert!(jrn.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn privacy_reset_supports_scoop_persist_junction_and_rejects_inner_reparse() {
        fn make_dir_link(link: &Path, target: &Path) {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(target, link).unwrap();
            }
            #[cfg(windows)]
            {
                let status = std::process::Command::new("cmd")
                    .args([
                        "/c",
                        "mklink",
                        "/J",
                        &link.to_string_lossy(),
                        &target.to_string_lossy(),
                    ])
                    .status()
                    .expect("spawn cmd mklink /J");
                assert!(status.success(), "mklink /J failed");
            }
        }
        fn remove_dir_link(link: &Path) {
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(link);
            }
            #[cfg(windows)]
            {
                let _ = std::fs::remove_dir(link);
            }
        }

        let scoop = std::env::temp_dir().join(format!("rf-privacy-scoop-{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("rf-privacy-scoop-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scoop);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("must_survive.bin");
        std::fs::write(&victim, b"precious").unwrap();

        let ver_dir = scoop.join("apps").join("aegisfiles").join("1.3.2");
        let current_link = scoop.join("apps").join("aegisfiles").join("current");
        let persist_data = scoop.join("persist").join("aegisfiles").join("data");
        std::fs::create_dir_all(&ver_dir).unwrap();
        std::fs::create_dir_all(persist_data.join("cache")).unwrap();
        std::fs::create_dir_all(persist_data.join("Recovery")).unwrap();
        std::fs::write(
            persist_data.join("settings.toml"),
            "theme = \"dark\"\nsearch_history = [\"scoop-secret\"]\n",
        )
        .unwrap();
        std::fs::write(persist_data.join("folder_history.json"), "[]").unwrap();
        std::fs::write(persist_data.join("cache").join("c1.bin"), b"cache").unwrap();
        std::fs::write(
            persist_data.join("Recovery").join("pending.jrn"),
            b"B\tc\t0\t0\tdst\tsrc\n",
        )
        .unwrap();

        let data_link = ver_dir.join("data");
        make_dir_link(&data_link, &persist_data);
        make_dir_link(&current_link, &ver_dir);
        let current_data = current_link.join("data");
        let rec = current_data.join("Recovery");

        let out = reset_privacy_dirs_ex(&current_data, &current_data, &rec, false);
        assert!(out.errors.is_empty(), "Scoop persist reset failed: {:?}", out.errors);
        assert!(out.recovery_preserved);
        assert_eq!(out.cleared_files, 1);
        assert_eq!(out.cleared_dirs, 1);
        assert!(!persist_data.join("folder_history.json").exists());
        assert!(!persist_data.join("cache").exists());
        assert!(persist_data.join("Recovery").join("pending.jrn").is_file());
        let settings_after = std::fs::read_to_string(persist_data.join("settings.toml")).unwrap();
        assert!(!settings_after.contains("search_history"));
        assert!(settings_after.contains("theme = \"dark\""));

        // Inner symlink/junction inside Scoop persist `data/` MUST be rejected.
        let evil_cache = persist_data.join("cache");
        make_dir_link(&evil_cache, &outside);
        let out_inner = reset_privacy_dirs_ex(&current_data, &current_data, &rec, false);
        assert!(victim.is_file(), "inner junction target must survive");
        assert!(!out_inner.errors.is_empty());
        remove_dir_link(&evil_cache);

        // Spoofed top-level Scoop `data` junction pointing outside `persist/aegisfiles/data` MUST fail
        // closed without traversing `outside/Recovery` or deleting anything in `outside`.
        std::fs::create_dir_all(outside.join("Recovery")).unwrap();
        std::fs::write(
            outside.join("Recovery").join("secret.jrn"),
            b"B\tc\t0\t0\tdst\tsrc\n",
        )
        .unwrap();
        remove_dir_link(&data_link);
        make_dir_link(&data_link, &outside);
        let out_spoof =
            reset_privacy_dirs_ex(&data_link, &data_link, &data_link.join("Recovery"), false);
        assert!(victim.is_file(), "spoofed base target must survive");
        assert!(out_spoof.recovery_preserved);
        assert_eq!(out_spoof.unresolved_recovery_count, 1);
        assert!(
            out_spoof
                .errors
                .iter()
                .any(|e| e.contains("Refused junction/reparse point base directory")),
            "expected base directory rejection error: {:?}",
            out_spoof.errors
        );
        assert!(
            !out_spoof
                .errors
                .iter()
                .any(|e| e.contains("Recovery inspection failed")),
            "spoofed base must fail closed before calling unresolved_recovery_count_strict: {:?}",
            out_spoof.errors
        );

        remove_dir_link(&data_link);
        remove_dir_link(&current_link);
        let _ = std::fs::remove_dir_all(&scoop);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
