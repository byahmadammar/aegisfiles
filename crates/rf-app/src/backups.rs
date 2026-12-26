//! 5-slot rolling local snapshot backup ring with manifest verification (Codex A10).
//!
//! Snapshots `settings.toml`, `bookmarks.json`, and `tags.json` under `<app_dir>\backups\`,
//! writing a SHA-256 `backup_manifest.json` **last** after syncing every copied file.
//! Rotation (`prune`) ONLY counts and deletes directories carrying a valid complete
//! `RustyFilesCE` manifest — foreign or incomplete folders are never touched.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SLOTS: usize = 5;
pub const MANIFEST_FILE: &str = "backup_manifest.json";
const APP_TAG: &str = "RustyFilesCE";
const TRACKED_FILES: &[&str] = &["settings.toml", "bookmarks.json", "tags.json"];
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_TRACKED_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub app: String,
    pub schema_version: u32,
    pub created_unix_ms: u128,
    pub label: String,
    pub complete: bool,
    pub files: Vec<ManifestFileEntry>,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    rf_core::sec::encode_hex_lower(&sha256_bytes(bytes))
}

fn ensure_plain_dir_if_exists(dir: &Path, label: &str) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{label} '{}' is not a plain directory", dir.display()),
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if (meta.file_attributes() & 0x0400) != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{label} '{}' is a reparse point", dir.display()),
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Verifies that `slot` holds a complete, unmodified `RustyFilesCE` backup manifest, contains NO
/// foreign/untracked files, subdirectories, or reparse points, and every referenced file matches
/// its recorded byte length and SHA-256 hash using handle-bound `O_NOFOLLOW` reads and
/// constant-time digest comparison (A10).
pub fn verify_snapshot(slot: &Path) -> Result<BackupManifest, String> {
    let slot_meta = std::fs::symlink_metadata(slot)
        .map_err(|e| format!("cannot stat snapshot dir '{}': {e}", slot.display()))?;
    if !slot_meta.is_dir() || slot_meta.file_type().is_symlink() {
        return Err("snapshot path is not a plain directory".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (slot_meta.file_attributes() & 0x0400) != 0 {
            return Err("snapshot directory is a reparse point".into());
        }
    }
    let mp = slot.join(MANIFEST_FILE);
    let raw = rf_core::sec::read_regular_to_string_nofollow(&mp, Some(MAX_MANIFEST_BYTES))
        .map_err(|e| format!("missing/unreadable manifest: {e}"))?;
    let m: BackupManifest =
        serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    if m.app != APP_TAG || m.schema_version != 1 || !m.complete || m.files.is_empty() {
        return Err("manifest is not a complete RustyFilesCE v1 snapshot".into());
    }
    let mut allowed: std::collections::HashSet<&str> = std::collections::HashSet::new();
    allowed.insert(MANIFEST_FILE);
    for entry in &m.files {
        if !TRACKED_FILES.contains(&entry.name.as_str()) {
            return Err(format!(
                "unexpected file in backup manifest: {}",
                entry.name
            ));
        }
        if !allowed.insert(entry.name.as_str()) {
            return Err(format!(
                "duplicate file entry in backup manifest: {}",
                entry.name
            ));
        }
        let Some(expected_digest) = rf_core::sec::decode_sha256_hex(&entry.sha256) else {
            return Err(format!(
                "invalid SHA-256 digest format in manifest for '{}'",
                entry.name
            ));
        };
        let fp = slot.join(&entry.name);
        let bytes = rf_core::sec::read_regular_to_vec_nofollow(&fp, Some(MAX_TRACKED_FILE_BYTES))
            .map_err(|e| format!("invalid/missing backup file '{}': {e}", entry.name))?;
        let actual_digest = sha256_bytes(&bytes);
        if bytes.len() as u64 != entry.bytes
            || !rf_core::sec::ct_eq_bytes(&actual_digest, &expected_digest)
        {
            return Err(format!("backup integrity mismatch for '{}'", entry.name));
        }
    }
    // Fail closed if ANY untracked/foreign file or subdirectory sits inside `slot`!
    let rd = std::fs::read_dir(slot)
        .map_err(|e| format!("cannot enumerate snapshot dir '{}': {e}", slot.display()))?;
    for entry in rd {
        let e = entry
            .map_err(|e| format!("failed enumerating snapshot dir '{}': {e}", slot.display()))?;
        let fname = e.file_name();
        let Some(name_str) = fname.to_str() else {
            return Err("snapshot contains non-UTF-8 foreign entry".into());
        };
        if !allowed.contains(name_str) {
            return Err(format!(
                "snapshot contains untracked/foreign entry '{name_str}'; preserved untouched"
            ));
        }
        let epath = e.path();
        let emeta = std::fs::symlink_metadata(&epath)
            .map_err(|err| format!("cannot stat snapshot entry '{name_str}': {err}"))?;
        if !emeta.is_file()
            || emeta.file_type().is_symlink()
            || rf_core::sec::is_symlink_or_reparse(&epath).unwrap_or(true)
        {
            return Err(format!(
                "snapshot entry '{name_str}' is not a regular file; preserved untouched"
            ));
        }
    }
    Ok(m)
}

/// Safely removes a verified `RustyFilesCE` snapshot directory by unlinking ONLY the verified
/// manifest and tracked files, then calling non-recursive `remove_dir` (NEVER `remove_dir_all`, A10).
pub fn remove_verified_snapshot(slot: &Path) -> Result<(), String> {
    let manifest = verify_snapshot(slot)?;
    for entry in &manifest.files {
        std::fs::remove_file(slot.join(&entry.name))
            .map_err(|e| format!("failed removing snapshot file '{}': {e}", entry.name))?;
    }
    std::fs::remove_file(slot.join(MANIFEST_FILE))
        .map_err(|e| format!("failed removing snapshot manifest: {e}"))?;
    std::fs::remove_dir(slot).map_err(|e| {
        format!(
            "failed removing empty snapshot dir '{}': {e}",
            slot.display()
        )
    })?;
    let _ = rf_core::sec::sync_parent_dir(slot);
    Ok(())
}

/// Creates a new manifest-verified rolling snapshot inside `backups_dir` copying any existing
/// tracked files from `data_dir`, then prunes older verified snapshots so at most `max_slots` remain
/// (never evicting `pinned` if provided, A10).
pub fn snapshot_into_with_pin(
    data_dir: &Path,
    backups_dir: &Path,
    label: &str,
    max_slots: usize,
    pinned: Option<&Path>,
) -> std::io::Result<Option<PathBuf>> {
    ensure_plain_dir_if_exists(data_dir, "data_dir")?;
    ensure_plain_dir_if_exists(backups_dir, "backups_dir")?;

    // Handle-bound O_NOFOLLOW read of every present tracked config file in a single pass (no TOCTOU).
    let mut payloads: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for &name in TRACKED_FILES {
        let p = data_dir.join(name);
        match rf_core::sec::read_regular_to_vec_nofollow(&p, Some(MAX_TRACKED_FILE_BYTES)) {
            Ok(bytes) => payloads.push((name, bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(std::io::Error::new(
                    if e.kind() == std::io::ErrorKind::InvalidData {
                        std::io::ErrorKind::InvalidData
                    } else {
                        std::io::ErrorKind::InvalidInput
                    },
                    format!("tracked config path '{}' cannot be snapshotted safely: {e}", p.display()),
                ));
            }
        }
    }
    if payloads.is_empty() {
        return Ok(None);
    }
    std::fs::create_dir_all(backups_dir)?;
    ensure_plain_dir_if_exists(backups_dir, "backups_dir")?;
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let safe_label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let suffix = if safe_label.is_empty() {
        "auto"
    } else {
        &safe_label
    };
    // Atomically allocate a fresh snapshot directory via `create_dir` (never follows symlinks or reuses existing dirs).
    let mut slot = None;
    for n in 0u32..1024 {
        let candidate = if n == 0 {
            backups_dir.join(format!("snap-{ms}-{suffix}"))
        } else {
            backups_dir.join(format!("snap-{ms}-{suffix}-{n}"))
        };
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                slot = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let slot = slot.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique snapshot directory",
        )
    })?;
    let write_res = (|| -> std::io::Result<Vec<ManifestFileEntry>> {
        let mut manifest_files = Vec::new();
        for (name, bytes) in &payloads {
            let dst = slot.join(name);
            rf_core::sec::atomic_write_bytes_nofollow(&dst, bytes)?;
            manifest_files.push(ManifestFileEntry {
                name: (*name).to_string(),
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
            });
        }
        let manifest = BackupManifest {
            app: APP_TAG.to_string(),
            schema_version: 1,
            created_unix_ms: ms,
            label: suffix.to_string(),
            complete: true,
            files: manifest_files.clone(),
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest).map_err(std::io::Error::other)?;
        rf_core::sec::atomic_write_bytes_nofollow(&slot.join(MANIFEST_FILE), &manifest_json)?;
        let _ = rf_core::sec::sync_parent_dir(&slot);
        Ok(manifest_files)
    })();
    if let Err(e) = write_res {
        // Clean up only files we may have created inside the failed slot (non-recursive).
        for (name, _) in &payloads {
            let _ = std::fs::remove_file(slot.join(name));
        }
        let _ = std::fs::remove_file(slot.join(MANIFEST_FILE));
        let _ = std::fs::remove_dir(&slot);
        return Err(e);
    }
    prune_snapshots_with_pin(backups_dir, max_slots.max(1), pinned);
    Ok(Some(slot))
}

pub fn snapshot_into(
    data_dir: &Path,
    backups_dir: &Path,
    label: &str,
    max_slots: usize,
) -> std::io::Result<Option<PathBuf>> {
    snapshot_into_with_pin(data_dir, backups_dir, label, max_slots, None)
}

/// Convenience wrapper targeting the active app/backups directories.
pub fn snapshot_now(label: &str) -> std::io::Result<Option<PathBuf>> {
    let (Some(data_dir), Some(backups_dir)) =
        (crate::settings::app_dir(), crate::settings::backups_dir())
    else {
        return Ok(None);
    };
    snapshot_into(&data_dir, &backups_dir, label, MAX_SLOTS)
}

/// Lists ONLY manifest-verified complete `RustyFilesCE` snapshot directories sorted newest-first.
pub fn list_snapshots(backups_dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(backups_dir) else {
        return Vec::new();
    };
    let mut slots: Vec<(u128, PathBuf)> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            std::fs::symlink_metadata(p)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        })
        .filter_map(|p| verify_snapshot(&p).ok().map(|m| (m.created_unix_ms, p)))
        .collect();
    slots.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.file_name().cmp(&a.1.file_name()))
    });
    slots.into_iter().map(|(_, p)| p).collect()
}

/// Deletes ONLY old manifest-verified `RustyFilesCE` snapshots beyond `keep`, skipping `pinned`
/// so an active restore cannot evict the snapshot it is reading from (A10).
fn prune_snapshots_with_pin(backups_dir: &Path, keep: usize, pinned: Option<&Path>) {
    let pinned_canon = pinned.and_then(|p| std::fs::canonicalize(p).ok());
    let slots = list_snapshots(backups_dir);
    let mut kept = 0usize;
    for slot in slots {
        let is_pinned = pinned.is_some_and(|p| {
            p == slot
                || p.file_name() == slot.file_name()
                || (pinned_canon.is_some() && std::fs::canonicalize(&slot).ok() == pinned_canon)
        });
        if is_pinned {
            continue;
        }
        if kept < keep {
            kept += 1;
            continue;
        }
        if let Err(e) = remove_verified_snapshot(&slot) {
            log::warn!("backups prune preserved '{}': {e}", slot.display());
        }
    }
}

/// Verifies `slot`, pins it so the 5-slot rotation cannot evict it, takes a `"pre-restore"`
/// snapshot, re-reads all verified bytes with `O_NOFOLLOW` + constant-time SHA-256 verification
/// before writing, and atomically restores every file via `create_new(true)` + `sync_all()` + rename.
pub fn restore_snapshot(slot: &Path, data_dir: &Path, backups_dir: &Path) -> Result<usize, String> {
    ensure_plain_dir_if_exists(data_dir, "data_dir").map_err(|e| e.to_string())?;
    let manifest = verify_snapshot(slot)?;
    let _ = snapshot_into_with_pin(data_dir, backups_dir, "pre-restore", MAX_SLOTS, Some(slot))
        .map_err(|e| format!("failed creating pre-restore safety snapshot: {e}"))?;
    // Re-verify & load all payloads into memory with O_NOFOLLOW + constant-time SHA-256 before mutating `data_dir`.
    let mut payloads = Vec::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        let Some(expected_digest) = rf_core::sec::decode_sha256_hex(&entry.sha256) else {
            return Err(format!(
                "invalid SHA-256 digest format in manifest for '{}'",
                entry.name
            ));
        };
        let src = slot.join(&entry.name);
        let bytes = rf_core::sec::read_regular_to_vec_nofollow(&src, Some(MAX_TRACKED_FILE_BYTES))
            .map_err(|e| format!("failed reading '{}': {e}", entry.name))?;
        let actual_digest = sha256_bytes(&bytes);
        if bytes.len() as u64 != entry.bytes
            || !rf_core::sec::ct_eq_bytes(&actual_digest, &expected_digest)
        {
            return Err(format!("backup integrity mismatch for '{}'", entry.name));
        }
        payloads.push((entry.name.clone(), bytes));
    }
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    ensure_plain_dir_if_exists(data_dir, "data_dir").map_err(|e| e.to_string())?;
    let mut restored = 0usize;
    for (name, bytes) in payloads {
        let dst = data_dir.join(&name);
        rf_core::sec::atomic_write_bytes_nofollow(&dst, &bytes).map_err(|e| e.to_string())?;
        restored += 1;
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_ring_keeps_at_most_five_newest_verified_slots_and_preserves_foreign_dirs() {
        let root = std::env::temp_dir().join(format!("rf-backups-ring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        let backups = data.join("backups");
        let foreign = backups.join("snap-0000-foreign-user-folder");
        let incomplete = backups.join("snap-0001-incomplete");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::create_dir_all(&incomplete).unwrap();
        std::fs::write(foreign.join("notes.txt"), b"KEEP ME").unwrap();
        std::fs::write(incomplete.join("settings.toml"), b"partial").unwrap();
        std::fs::write(data.join("settings.toml"), "theme = \"dark\"\n").unwrap();
        std::fs::write(data.join("bookmarks.json"), "[]").unwrap();

        for i in 0..8 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let made = snapshot_into(&data, &backups, &format!("s{i}"), MAX_SLOTS).unwrap();
            assert!(made.is_some());
        }
        let slots = list_snapshots(&backups);
        assert_eq!(
            slots.len(),
            MAX_SLOTS,
            "ring must retain exactly 5 newest verified slots"
        );
        assert!(verify_snapshot(&slots[0]).is_ok());
        assert!(
            foreign.join("notes.txt").is_file(),
            "foreign folder must never be pruned"
        );
        assert!(
            incomplete.join("settings.toml").is_file(),
            "incomplete folder must never be pruned"
        );

        // Verify restore_snapshot takes a pre-restore snapshot and restores original contents.
        std::fs::write(data.join("settings.toml"), "theme = \"corrupted-new\"\n").unwrap();
        let restored = restore_snapshot(&slots[0], &data, &backups).unwrap();
        assert_eq!(restored, 2);
        assert_eq!(
            std::fs::read_to_string(data.join("settings.toml")).unwrap(),
            "theme = \"dark\"\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a10_v3_foreign_file_in_snapshot_is_rejected_and_preserved() {
        let root =
            std::env::temp_dir().join(format!("rf-backups-a10-foreign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        let backups = data.join("backups");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("settings.toml"), "theme = \"dark\"\n").unwrap();

        let slot = snapshot_into(&data, &backups, "s1", MAX_SLOTS)
            .unwrap()
            .unwrap();
        assert!(verify_snapshot(&slot).is_ok());

        // User drops a foreign file inside an otherwise valid snapshot directory.
        let foreign = slot.join("personal_notes.txt");
        std::fs::write(&foreign, b"DO NOT DELETE").unwrap();

        let err = verify_snapshot(&slot).unwrap_err();
        assert!(
            err.contains("untracked") || err.contains("foreign"),
            "unexpected error: {err}"
        );
        assert!(
            remove_verified_snapshot(&slot).is_err(),
            "must refuse removing snapshot containing foreign file"
        );
        assert!(foreign.is_file(), "foreign file must remain intact");
        assert_eq!(std::fs::read(&foreign).unwrap(), b"DO NOT DELETE");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a10_v3_oldest_of_five_snapshots_is_pinned_during_restore() {
        let root = std::env::temp_dir().join(format!("rf-backups-a10-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        let backups = data.join("backups");
        std::fs::create_dir_all(&data).unwrap();

        let mut created = Vec::new();
        for i in 0..MAX_SLOTS {
            std::thread::sleep(std::time::Duration::from_millis(5));
            std::fs::write(data.join("settings.toml"), format!("step = {i}\n")).unwrap();
            let slot = snapshot_into(&data, &backups, &format!("s{i}"), MAX_SLOTS)
                .unwrap()
                .unwrap();
            created.push(slot);
        }
        let oldest = &created[0];
        assert!(verify_snapshot(oldest).is_ok());

        // Modify live settings, then restore the OLDEST of the 5 slots.
        std::fs::write(data.join("settings.toml"), "step = 999\n").unwrap();
        let restored = restore_snapshot(oldest, &data, &backups).unwrap();
        assert_eq!(restored, 1);
        assert!(
            verify_snapshot(oldest).is_ok(),
            "pinned oldest snapshot must survive pre-restore 5-slot rotation"
        );
        assert_eq!(
            std::fs::read_to_string(data.join("settings.toml")).unwrap(),
            "step = 0\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a10_v3_corrupt_manifest_missing_file_and_recovery_preserved_on_reset() {
        let root =
            std::env::temp_dir().join(format!("rf-backups-a10-edges-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        let local = root.join("local");
        let recovery = local.join("Recovery");
        let backups = data.join("backups");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&recovery).unwrap();
        std::fs::write(data.join("settings.toml"), "live = true\n").unwrap();

        // 1. Missing tracked file in snapshot aborts restore before touching live data.
        let slot_missing = snapshot_into(&data, &backups, "miss", MAX_SLOTS)
            .unwrap()
            .unwrap();
        std::fs::remove_file(slot_missing.join("settings.toml")).unwrap();
        std::fs::write(data.join("settings.toml"), "live = \"keep\"\n").unwrap();
        assert!(restore_snapshot(&slot_missing, &data, &backups).is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("settings.toml")).unwrap(),
            "live = \"keep\"\n"
        );

        // 2. Corrupt manifest is rejected and preserved.
        let corrupt_slot = backups.join("snap-corrupt");
        std::fs::create_dir_all(&corrupt_slot).unwrap();
        std::fs::write(corrupt_slot.join(MANIFEST_FILE), b"{not-json").unwrap();
        assert!(verify_snapshot(&corrupt_slot).is_err());
        assert!(corrupt_slot.join(MANIFEST_FILE).is_file());

        // 3. Unresolved `.jrn`, `.rnj`, and `.rfaside.rec` survive privacy reset even with delete_backups=true.
        std::fs::write(recovery.join("op1.jrn"), b"pending").unwrap();
        std::fs::write(recovery.join("op2.rnj"), b"pending").unwrap();
        std::fs::write(recovery.join("op3.rfaside.rec"), b"pending").unwrap();
        let outcome = crate::privacy_reset::reset_privacy_dirs_ex(&data, &local, &recovery, true);
        assert!(outcome.recovery_preserved);
        assert!(outcome.unresolved_recovery_count >= 3);
        assert!(recovery.join("op1.jrn").is_file());
        assert!(recovery.join("op2.rnj").is_file());
        assert!(recovery.join("op3.rfaside.rec").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn redteam_backups_rejects_symlinks_fifos_and_restore_tmp_trap() {
        let root = std::env::temp_dir().join(format!(
            "rf-backups-redteam-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        let backups = root.join("backups");
        let outside = root.join("outside");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        std::fs::write(&victim, b"UNTOUCHED").unwrap();
        std::fs::write(data.join("settings.toml"), "theme = \"dark\"\n").unwrap();

        let slot = snapshot_into(&data, &backups, "base", MAX_SLOTS)
            .unwrap()
            .unwrap();

        // 1. Pre-planted predictable `.restore-tmp` symlink must NOT be followed or clobber victim.
        let trap_tmp = data.join("settings.toml.restore-tmp");
        std::os::unix::fs::symlink(&victim, &trap_tmp).unwrap();
        std::fs::write(data.join("settings.toml"), "theme = \"changed\"\n").unwrap();
        assert_eq!(restore_snapshot(&slot, &data, &backups).unwrap(), 1);
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");
        let _ = std::fs::remove_file(&trap_tmp);

        // 2. Symlinked backup_manifest.json is rejected BEFORE parsing.
        let sym_slot = backups.join("snap-sym-manifest");
        std::fs::create_dir_all(&sym_slot).unwrap();
        std::os::unix::fs::symlink(slot.join(MANIFEST_FILE), sym_slot.join(MANIFEST_FILE)).unwrap();
        std::fs::copy(slot.join("settings.toml"), sym_slot.join("settings.toml")).unwrap();
        assert!(verify_snapshot(&sym_slot).is_err());

        // 3. FIFO at backup_manifest.json must fail cleanly without hanging.
        let fifo_slot = backups.join("snap-fifo");
        std::fs::create_dir_all(&fifo_slot).unwrap();
        let fifo = fifo_slot.join(MANIFEST_FILE);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(verify_snapshot(&fifo_slot).is_err());

        // 4. Symlink at live data_dir/settings.toml must be refused by snapshot and restore.
        std::fs::remove_file(data.join("settings.toml")).unwrap();
        std::os::unix::fs::symlink(&victim, data.join("settings.toml")).unwrap();
        assert!(snapshot_into(&data, &backups, "sym-live", MAX_SLOTS).is_err());
        assert!(restore_snapshot(&slot, &data, &backups).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"UNTOUCHED");

        // 5. Malformed / whitespace-padded SHA-256 in manifest is rejected.
        let bad_hex_slot = backups.join("snap-bad-hex");
        std::fs::create_dir_all(&bad_hex_slot).unwrap();
        std::fs::copy(slot.join("settings.toml"), bad_hex_slot.join("settings.toml")).unwrap();
        let mut m: BackupManifest =
            serde_json::from_str(&std::fs::read_to_string(slot.join(MANIFEST_FILE)).unwrap())
                .unwrap();
        m.files[0].sha256 = format!(" {} ", m.files[0].sha256);
        std::fs::write(
            bad_hex_slot.join(MANIFEST_FILE),
            serde_json::to_vec(&m).unwrap(),
        )
        .unwrap();
        assert!(verify_snapshot(&bad_hex_slot).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
