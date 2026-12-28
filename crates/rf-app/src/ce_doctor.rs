//! Portable Health Doctor & Cache Trimmer (`AegisFiles`).
//!
//! Provides read-only diagnostics of Portable Edition isolation, unresolved durable
//! recovery journals (`Recovery\`), configuration file readability/syntax sanity,
//! Everything IPC health, and Windows Media Foundation DLL availability (N/KN safe).
//!
//! Optional transient cache trimming removes **only** rebuildable cache directories
//! (`thumbs`, `thumbcache`, `cache`) and rotated `*.log.old` / `*.old.log` files while
//! strictly rejecting NTFS junctions/reparse points and never touching `Recovery\`,
//! `.jrn`/`.rnj`/`.rfaside*`/`.rfstage*`, configuration files, `backups\`, `themes\`,
//! or `addons\`.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const CACHE_DIR_NAMES: &[&str] = &["thumbs", "thumbcache", "cache"];
const PROTECTED_DIR_NAMES: &[&str] = &["recovery", "backups", "themes", "addons"];
const CONFIG_FILE_NAMES: &[&str] = &[
    "settings.toml",
    "bookmarks.json",
    "tags.json",
    "folder_history.json",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryHealth {
    pub pending_jrn: usize,
    pub pending_rnj: usize,
    pub pending_rfaside_rec: usize,
    pub total_unresolved: usize,
    pub inspection_ok: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigFileStatus {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub readable: bool,
    pub size_bytes: u64,
    pub looks_valid_syntax: bool,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct EverythingHealth {
    pub available: bool,
    pub latency_ms: Option<f64>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaFoundationHealth {
    pub mfplat_available: bool,
    pub mf_available: bool,
    pub mfreadwrite_available: bool,
    pub n_kn_fallback_active: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheTrimReport {
    pub cache_bytes_before: u64,
    pub cache_files_before: usize,
    pub trimmed: bool,
    pub freed_bytes: u64,
    pub removed_files: usize,
    pub preserved_recovery: bool,
    pub preserved_configs: bool,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PortableHealthReport {
    pub ce_version: String,
    pub commit: String,
    pub portable_mode: bool,
    pub portable_root: Option<String>,
    pub app_dir: Option<String>,
    pub local_data_dir: Option<String>,
    pub recovery_dir: Option<String>,
    pub isolation_ok: bool,
    pub isolation_notes: Vec<String>,
    pub recovery: RecoveryHealth,
    pub configs: Vec<ConfigFileStatus>,
    pub everything_ipc: EverythingHealth,
    pub media_foundation: MediaFoundationHealth,
    pub transient_cache: CacheTrimReport,
    pub overall_healthy: bool,
}

impl PortableHealthReport {
    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }

    pub fn to_text_summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "AegisFiles Portable Health Doctor ({}, commit {})",
            self.ce_version, self.commit
        ));
        lines.push(format!(
            "Overall: {}",
            if self.overall_healthy {
                "HEALTHY"
            } else {
                "ATTENTION REQUIRED"
            }
        ));
        lines.push(format!(
            "Portable mode: {} | Isolation OK: {}",
            self.portable_mode, self.isolation_ok
        ));
        if let Some(root) = &self.portable_root {
            lines.push(format!("Portable data root: {root}"));
        }
        if let Some(app) = &self.app_dir {
            lines.push(format!("App dir: {app}"));
        }
        if let Some(local) = &self.local_data_dir {
            lines.push(format!("Local data dir: {local}"));
        }
        if let Some(rec) = &self.recovery_dir {
            lines.push(format!("Recovery dir: {rec}"));
        }
        for note in &self.isolation_notes {
            lines.push(format!("  - Isolation note: {note}"));
        }
        lines.push(format!(
            "Recovery: unresolved={} (jrn={}, rnj={}, rfaside.rec={}) | inspection_ok={}",
            self.recovery.total_unresolved,
            self.recovery.pending_jrn,
            self.recovery.pending_rnj,
            self.recovery.pending_rfaside_rec,
            self.recovery.inspection_ok
        ));
        if let Some(err) = &self.recovery.error {
            lines.push(format!("  - Recovery error: {err}"));
        }
        for cfg in &self.configs {
            let state = if !cfg.exists {
                "missing"
            } else if !cfg.readable {
                "unreadable"
            } else if !cfg.looks_valid_syntax {
                "invalid syntax"
            } else {
                "ok"
            };
            lines.push(format!(
                "Config {}: {} ({} bytes)",
                cfg.name, state, cfg.size_bytes
            ));
        }
        match self.everything_ipc.latency_ms {
            Some(ms) => lines.push(format!(
                "Everything IPC: available={} ({ms:.2} ms) — {}",
                self.everything_ipc.available, self.everything_ipc.detail
            )),
            None => lines.push(format!(
                "Everything IPC: available={} — {}",
                self.everything_ipc.available, self.everything_ipc.detail
            )),
        }
        lines.push(format!(
            "Media Foundation: mfplat={}, mf={}, mfreadwrite={}, n_kn_fallback_active={}",
            self.media_foundation.mfplat_available,
            self.media_foundation.mf_available,
            self.media_foundation.mfreadwrite_available,
            self.media_foundation.n_kn_fallback_active
        ));
        lines.push(format!(
            "Transient cache: before={} bytes ({} files), trimmed={}, freed={} bytes ({} files), errors={}",
            self.transient_cache.cache_bytes_before,
            self.transient_cache.cache_files_before,
            self.transient_cache.trimmed,
            self.transient_cache.freed_bytes,
            self.transient_cache.removed_files,
            self.transient_cache.errors.len()
        ));
        for err in &self.transient_cache.errors {
            lines.push(format!("  - Cache note: {err}"));
        }
        lines.join("\n")
    }
}

/// Returns `true` if `path` is a symlink/reparse point OR if `symlink_metadata` fails with any
/// error other than `NotFound` (fail-closed).
pub(crate) fn is_reparse_point_fail_closed(path: &Path) -> bool {
    match rf_core::sec::is_symlink_or_reparse(path) {
        Ok(is_rep) => is_rep,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn is_reparse_point(path: &Path) -> bool {
    is_reparse_point_fail_closed(path)
}

/// Recognizes a legitimate Scoop `"persist": "data"` top-level junction/symlink at
/// `<scoop>\apps\aegisfiles\<ver|current>\data` pointing to a real, non-reparse sibling
/// directory `<scoop>\persist\aegisfiles\data` on a local volume.
///
/// Reparse points *inside* `data\` (`cache\`, `thumbs\`, `Recovery\`, config files) are NEVER
/// allowed by this helper. Returns `Some(canonical_target)` only when every structural and
/// local-volume invariant holds.
pub(crate) fn verify_scoop_persist_data_junction(path: &Path) -> Option<PathBuf> {
    if has_raw_parent_dir(path) {
        return None;
    }
    let clean = rf_core::sec::strip_trailing_slashes_unix(path);
    let clean = clean.as_ref();

    // Must actually be a symlink / reparse point at `data`.
    if !matches!(rf_core::sec::is_symlink_or_reparse(clean), Ok(true)) {
        return None;
    }

    let leaf = clean.file_name()?.to_str()?;
    if !leaf.eq_ignore_ascii_case("data") {
        return None;
    }

    let ver_dir = clean.parent()?;
    let ver_name = ver_dir.file_name()?.to_str()?;
    if ver_name.is_empty() || ver_name == "." || ver_name == ".." {
        return None;
    }

    let app_parent = ver_dir.parent()?;
    let app_name = app_parent.file_name()?.to_str()?;
    if !app_name.eq_ignore_ascii_case("aegisfiles") {
        return None;
    }

    let apps_dir = app_parent.parent()?;
    if !apps_dir
        .file_name()?
        .to_str()?
        .eq_ignore_ascii_case("apps")
    {
        return None;
    }

    let scoop_root = apps_dir.parent()?;
    if scoop_root.as_os_str().is_empty() {
        return None;
    }

    let is_real_non_reparse_dir = |p: &Path| -> bool {
        matches!(rf_core::sec::is_symlink_or_reparse(p), Ok(false))
            && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
    };

    if !is_real_non_reparse_dir(scoop_root)
        || !is_real_non_reparse_dir(apps_dir)
        || !is_real_non_reparse_dir(app_parent)
    {
        return None;
    }

    // `<ver>` must be a real non-reparse directory, OR `<scoop>\apps\aegisfiles\current`
    // pointing to a direct real non-reparse child directory under `<scoop>\apps\aegisfiles`.
    if is_reparse_point_fail_closed(ver_dir) {
        if !ver_name.eq_ignore_ascii_case("current") {
            return None;
        }
        let ver_canon =
            rf_win::drives::validate_local_disk_path(&ver_dir.to_string_lossy()).ok()?;
        let app_canon =
            rf_win::drives::validate_local_disk_path(&app_parent.to_string_lossy()).ok()?;
        if !is_real_non_reparse_dir(&ver_canon) {
            return None;
        }
        let ver_parent = ver_canon.parent()?;
        if normalize_path_cmp(ver_parent) != normalize_path_cmp(&app_canon) {
            return None;
        }
    } else if !is_real_non_reparse_dir(ver_dir) {
        return None;
    }

    let persist_dir = scoop_root.join("persist");
    let persist_app = persist_dir.join(app_name);
    let expected_target = persist_app.join("data");
    if !is_real_non_reparse_dir(&persist_dir)
        || !is_real_non_reparse_dir(&persist_app)
        || !is_real_non_reparse_dir(&expected_target)
    {
        return None;
    }

    let actual_canon =
        rf_win::drives::validate_local_disk_path(&clean.to_string_lossy()).ok()?;
    let expected_canon =
        rf_win::drives::validate_local_disk_path(&expected_target.to_string_lossy()).ok()?;
    if !is_real_non_reparse_dir(&actual_canon) {
        return None;
    }
    let actual_norm = normalize_path_cmp(&actual_canon);
    let expected_norm = normalize_path_cmp(&expected_canon);
    if actual_norm.is_empty() || actual_norm != expected_norm {
        return None;
    }

    Some(actual_canon)
}

/// Resolves a top-level application/portable base directory safely:
/// - Regular (or not-yet-created) non-reparse paths return `Ok(base.to_path_buf())`.
/// - A verified Scoop `"persist": "data"` top-level junction resolves once to its canonical
///   non-reparse `<scoop>\persist\aegisfiles\data` target.
/// - Any other symlink/reparse point or non-`NotFound` metadata error fails closed.
pub(crate) fn resolve_safe_base_dir(base: &Path) -> Result<PathBuf, String> {
    if !is_reparse_point_fail_closed(base) {
        return Ok(base.to_path_buf());
    }
    if let Some(resolved) = verify_scoop_persist_data_junction(base) {
        return Ok(resolved);
    }
    Err(format!(
        "Refused junction/reparse point base directory: {}",
        base.display()
    ))
}

/// If `path` lies lexically beneath `old_base` and `safe_base` is a distinct canonicalized base
/// (e.g. a verified Scoop persist target), rebases `path`'s relative suffix onto `safe_base`.
pub(crate) fn rebase_path_under_base(path: &Path, old_base: &Path, safe_base: &Path) -> PathBuf {
    if normalize_path_cmp(old_base) == normalize_path_cmp(safe_base)
        || !path_is_within(path, old_base)
    {
        return path.to_path_buf();
    }
    let Some((_, base_comps)) = normalize_lexical_components(old_base) else {
        return path.to_path_buf();
    };
    let clean_path = rf_core::sec::strip_trailing_slashes_unix(path);
    let raw_normals: Vec<&std::ffi::OsStr> = clean_path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if raw_normals.len() < base_comps.len() {
        return path.to_path_buf();
    }
    let mut rebased = safe_base.to_path_buf();
    for seg in &raw_normals[base_comps.len()..] {
        rebased.push(seg);
    }
    rebased
}

fn is_protected_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PROTECTED_DIR_NAMES.iter().any(|p| lower == *p) || lower.starts_with(".rfstage-")
}

fn is_protected_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if CONFIG_FILE_NAMES.iter().any(|c| lower == *c) {
        return true;
    }
    lower.ends_with(".jrn")
        || lower.ends_with(".rnj")
        || lower.ends_with(".rec")
        || lower.ends_with(".rfaside")
        || lower.contains(".rfaside.")
        || lower.ends_with(".rfstage")
        || lower.contains(".rfstage.")
        || lower.contains(".rfstage-")
}

fn is_rotated_log_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".log.old") || lower.ends_with(".old.log")
}

fn normalize_lexical_components(path: &Path) -> Option<(String, Vec<String>)> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let normalized = raw.replace('\\', "/");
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
        let mut iter = rest.split('/').filter(|s| !s.is_empty());
        let server = iter.next()?;
        let share = iter.next()?;
        let bad = |s: &str| {
            let t = s.trim_end_matches([' ', '.']);
            t.is_empty() || s == "." || s == ".." || s.trim_end_matches(' ') == ".."
        };
        if bad(server) || bad(share) {
            return None;
        }
        let after_server = rest.trim_start_matches('/').strip_prefix(server)?;
        let after_share = after_server.trim_start_matches('/').strip_prefix(share)?;
        (
            format!(
                "//{}/{}",
                server.to_ascii_lowercase(),
                share.to_ascii_lowercase()
            ),
            after_share.trim_start_matches('/'),
            true,
        )
    } else if rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
    {
        // Require an explicit separator immediately after `C:` (reject drive-relative `C:Portable\data`).
        if rest.as_bytes().get(2) != Some(&b'/') {
            return None;
        }
        let drive = format!("{}:", rest.as_bytes()[0].to_ascii_lowercase() as char);
        let tail = rest[2..].trim_start_matches('/');
        (drive, tail, true)
    } else if let Some(tail) = rest.strip_prefix('/') {
        ("/".to_string(), tail, cfg!(windows))
    } else {
        (String::new(), rest, cfg!(windows))
    };

    let mut comps = Vec::new();
    for seg in body.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if comps.pop().is_none() {
                // Traversal escaped above root or relative base -> fail closed.
                return None;
            }
            continue;
        }
        let space_trimmed = seg.trim_end_matches(' ');
        if space_trimmed == ".."
            || space_trimmed == "."
            || seg.trim_end_matches([' ', '.']).is_empty()
        {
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

fn normalize_path_cmp(path: &Path) -> String {
    let Some((root, comps)) = normalize_lexical_components(path) else {
        return String::new();
    };
    if comps.is_empty() {
        root
    } else if root == "/" {
        format!("/{}", comps.join("/"))
    } else if root.is_empty() {
        comps.join("/")
    } else {
        format!("{root}/{}", comps.join("/"))
    }
}

fn has_raw_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || path
            .to_string_lossy()
            .split(['/', '\\'])
            .any(|seg| seg == ".." || seg.trim_end_matches(' ') == "..")
}

fn path_is_within(child: &Path, parent: &Path) -> bool {
    if has_raw_parent_dir(child) || has_raw_parent_dir(parent) {
        return false;
    }
    let (Some((c_root, c_comps)), Some((p_root, p_comps))) = (
        normalize_lexical_components(child),
        normalize_lexical_components(parent),
    ) else {
        return false;
    };
    if c_root != p_root {
        return false;
    }
    if p_root.is_empty() && p_comps.is_empty() {
        return false;
    }
    c_comps.len() >= p_comps.len() && c_comps[..p_comps.len()] == p_comps[..]
}

/// Checks `dir` AND every raw intermediate prefix strictly inside `root` for `..` traversal,
/// symlinks / reparse points, and canonical escapes (catches `<root>/sublink/NonExistentRecovery`
/// and `<root>/sublink/../Recovery` without breaking early on lexical `at_root`).
fn find_symlink_escape_within(
    dir: &Path,
    root: &Path,
    canon_root: Option<&Path>,
    allow_verified_root_junction: bool,
) -> Option<String> {
    let raw_dir = dir.to_string_lossy();
    if raw_dir.split(['/', '\\']).any(|seg| {
        let trimmed = seg.trim_end_matches(' ');
        seg == ".."
            || trimmed == ".."
            || (seg != "." && !seg.is_empty() && seg.trim_end_matches([' ', '.']).is_empty())
    }) {
        return Some(format!(
            "'{}' contains raw parent-directory traversal component inside '{}'",
            dir.display(),
            root.display()
        ));
    }

    // Walk every raw cumulative prefix from top to bottom, checking every prefix at or beneath `root`.
    let clean_dir = rf_core::sec::strip_trailing_slashes_unix(dir);
    let root_norm = normalize_path_cmp(root);
    let mut prefix = PathBuf::new();
    for comp in clean_dir.components() {
        prefix.push(comp.as_os_str());
        if !path_is_within(&prefix, root) {
            continue;
        }
        let at_verified_root =
            allow_verified_root_junction && normalize_path_cmp(&prefix) == root_norm;
        if !at_verified_root && is_reparse_point(&prefix) {
            return Some(format!(
                "'{}' has symlink/reparse point component '{}' inside '{}'",
                dir.display(),
                prefix.display(),
                root.display()
            ));
        }
        if let (Some(cr), Ok(ca)) = (canon_root, std::fs::canonicalize(&prefix))
            && !path_is_within(&ca, cr)
        {
            return Some(format!(
                "'{}' resolves outside '{}' via '{}'",
                dir.display(),
                root.display(),
                prefix.display()
            ));
        }
    }
    None
}

fn check_isolation(
    portable_root: Option<&Path>,
    app_dir: Option<&Path>,
    local_dir: Option<&Path>,
    recovery_dir: Option<&Path>,
) -> (bool, Vec<String>) {
    let config_override = std::env::var_os("RUSTYFILES_CONFIG_DIR").is_some_and(|v| !v.is_empty());
    check_isolation_with_override(portable_root, app_dir, local_dir, recovery_dir, config_override)
}

fn check_isolation_with_override(
    portable_root: Option<&Path>,
    app_dir: Option<&Path>,
    local_dir: Option<&Path>,
    recovery_dir: Option<&Path>,
    config_override: bool,
) -> (bool, Vec<String>) {
    let mut ok = true;
    let mut notes = Vec::new();

    let (Some(app), Some(local), Some(rec)) = (app_dir, local_dir, recovery_dir) else {
        return (
            false,
            vec!["Could not resolve app/local/recovery data directories".to_string()],
        );
    };

    if let Some(root) = portable_root {
        if config_override {
            notes.push("RUSTYFILES_CONFIG_DIR override is active".to_string());
        }
        let scoop_resolved_root = if is_reparse_point(root) {
            match verify_scoop_persist_data_junction(root) {
                Some(resolved) => {
                    notes.push(format!(
                        "Verified Scoop persist data junction '{}' -> '{}'",
                        root.display(),
                        resolved.display()
                    ));
                    Some(resolved)
                }
                None => {
                    ok = false;
                    notes.push(format!(
                        "portable_root '{}' is a symlink/reparse point",
                        root.display()
                    ));
                    None
                }
            }
        } else {
            None
        };
        let allow_root_scoop = scoop_resolved_root.is_some();
        let canon_root = scoop_resolved_root
            .clone()
            .or_else(|| std::fs::canonicalize(root).ok());
        for (label, dir) in [
            ("app_dir", app),
            ("local_data_dir", local),
            ("recovery_dir", rec),
        ] {
            let within_root = path_is_within(dir, root);
            let within_scoop_target = scoop_resolved_root
                .as_deref()
                .is_some_and(|sr| path_is_within(dir, sr));
            if !within_root && !within_scoop_target {
                ok = false;
                if config_override {
                    notes.push(format!(
                        "RUSTYFILES_CONFIG_DIR redirects {label} '{}' outside portable data root '{}'",
                        dir.display(),
                        root.display()
                    ));
                } else {
                    notes.push(format!(
                        "{label} '{}' escapes portable data root '{}'",
                        dir.display(),
                        root.display()
                    ));
                }
            } else if within_root {
                if let Some(msg) = find_symlink_escape_within(
                    dir,
                    root,
                    canon_root.as_deref(),
                    allow_root_scoop,
                ) {
                    ok = false;
                    notes.push(format!("{label}: {msg}"));
                }
            } else if let Some(sr) = scoop_resolved_root.as_deref()
                && let Some(msg) =
                    find_symlink_escape_within(dir, sr, canon_root.as_deref(), false)
            {
                ok = false;
                notes.push(format!("{label}: {msg}"));
            }
        }
    } else if !config_override {
        // Non-portable CE installs must still stay isolated in RustyFilesCE, never upstream RustyFiles.
        for (label, dir) in [
            ("app_dir", app),
            ("local_data_dir", local),
            ("recovery_dir", rec),
        ] {
            if let Some((_, comps)) = normalize_lexical_components(dir)
                && comps.iter().any(|c| c.eq_ignore_ascii_case("rustyfiles"))
            {
                ok = false;
                notes.push(format!(
                    "{label} '{}' collides with upstream RustyFiles profile directory",
                    dir.display()
                ));
            }
        }
    }

    let local_scoop_resolved = if is_reparse_point(local) {
        verify_scoop_persist_data_junction(local)
    } else {
        None
    };
    if !path_is_within(rec, local) {
        ok = false;
        notes.push(format!(
            "recovery_dir '{}' is outside local_data_dir '{}'",
            rec.display(),
            local.display()
        ));
    } else {
        let canon_local = local_scoop_resolved
            .clone()
            .or_else(|| std::fs::canonicalize(local).ok());
        if let Some(msg) = find_symlink_escape_within(
            rec,
            local,
            canon_local.as_deref(),
            local_scoop_resolved.is_some(),
        ) {
            ok = false;
            notes.push(format!("recovery_dir: {msg}"));
        }
    }

    if notes.is_empty() {
        notes.push(if portable_root.is_some() {
            "All settings, caches, and Recovery journals are isolated under portable data\\"
                .to_string()
        } else {
            "All settings, caches, and Recovery journals are isolated under AegisFiles profile"
                .to_string()
        });
    }

    (ok, notes)
}

/// Scans `recovery_dir` strictly without modifying anything.
pub fn inspect_recovery_dir(recovery_dir: &Path) -> RecoveryHealth {
    let mut health = RecoveryHealth {
        inspection_ok: true,
        ..Default::default()
    };

    // Strip trailing `/` and `/.` on Unix before `symlink_metadata` so symlinks with trailing
    // slashes or `/.` cannot dereference into their targets, and dangling symlinks cannot bypass checks.
    let clean_rec = rf_core::sec::strip_trailing_slashes_unix(recovery_dir);
    let meta = match std::fs::symlink_metadata(clean_rec.as_ref()) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return health,
        Err(e) => {
            health.inspection_ok = false;
            health.total_unresolved = 1;
            health.error = Some(format!(
                "Failed to inspect Recovery directory '{}': {e}",
                recovery_dir.display()
            ));
            return health;
        }
    };

    if is_reparse_point(clean_rec.as_ref()) {
        health.inspection_ok = false;
        health.total_unresolved = 1;
        health.error = Some(format!(
            "Recovery directory is a reparse point/junction: {}",
            recovery_dir.display()
        ));
        return health;
    }
    if !meta.is_dir() {
        health.inspection_ok = false;
        health.total_unresolved = 1;
        health.error = Some(format!(
            "Recovery path is not a directory: {}",
            recovery_dir.display()
        ));
        return health;
    }

    let entries = match std::fs::read_dir(recovery_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return health,
        Err(e) => {
            health.inspection_ok = false;
            health.total_unresolved = 1;
            health.error = Some(format!(
                "Failed to read Recovery directory '{}': {e}",
                recovery_dir.display()
            ));
            return health;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                health.inspection_ok = false;
                health.error = Some(format!("Failed reading Recovery entry: {e}"));
                continue;
            }
        };
        let path = entry.path();
        if is_reparse_point(&path) {
            health.inspection_ok = false;
            health.error = Some(format!(
                "Skipped reparse point inside Recovery: {}",
                path.display()
            ));
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                health.inspection_ok = false;
                health.error = Some(format!(
                    "Failed reading metadata for '{}': {e}",
                    path.display()
                ));
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".jrn") {
            health.pending_jrn += 1;
        } else if name.ends_with(".rnj") {
            health.pending_rnj += 1;
        } else if name.ends_with(".rfaside.rec") || name.ends_with(".rec") {
            health.pending_rfaside_rec += 1;
        }
    }

    let local_total = health.pending_jrn + health.pending_rnj + health.pending_rfaside_rec;
    #[cfg(windows)]
    match rf_win::fastcopy::unresolved_recovery_count_strict(recovery_dir) {
        Ok(strict) => {
            health.total_unresolved = local_total.max(strict);
        }
        Err(e) => {
            health.inspection_ok = false;
            health.total_unresolved = local_total.max(1);
            health.error = Some(e);
        }
    }
    #[cfg(not(windows))]
    {
        health.total_unresolved = local_total;
    }
    health
}

fn inspect_config_file(base_dir: &Path, name: &str) -> ConfigFileStatus {
    let raw_path = base_dir.join(name);
    let mut status = ConfigFileStatus {
        name: name.to_string(),
        path: raw_path.display().to_string(),
        ..Default::default()
    };

    let safe_base = match resolve_safe_base_dir(base_dir) {
        Ok(b) => b,
        Err(e) => {
            status.note = Some(e);
            return status;
        }
    };
    let path = safe_base.join(name);

    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return status,
        Err(e) => {
            status.note = Some(format!("stat failed: {e}"));
            return status;
        }
    };
    status.exists = true;
    status.size_bytes = meta.len();

    if is_reparse_point(&path) {
        status.note = Some("reparse point/symlink rejected".to_string());
        return status;
    }
    if !meta.is_file() {
        status.note = Some("non-regular config path rejected".to_string());
        return status;
    }

    let content = match rf_core::sec::read_regular_to_string_nofollow(&path, Some(16 * 1024 * 1024))
    {
        Ok(s) => s,
        Err(e) => {
            status.note = Some(format!("read failed: {e}"));
            return status;
        }
    };
    status.readable = true;

    if name.ends_with(".json") {
        match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(_) => status.looks_valid_syntax = true,
            Err(e) => status.note = Some(format!("invalid JSON: {e}")),
        }
    } else if name.ends_with(".toml") {
        match toml::from_str::<toml::Value>(&content) {
            Ok(_) => status.looks_valid_syntax = true,
            Err(e) => status.note = Some(format!("invalid TOML: {e}")),
        }
    } else {
        status.looks_valid_syntax = true;
    }
    status
}

#[cfg(windows)]
fn probe_system_dll(name: windows::core::PCWSTR) -> bool {
    match rf_win::dll_guard::load_system(name) {
        Ok(h) => {
            if !h.is_invalid() {
                unsafe {
                    let _ = windows::Win32::Foundation::FreeLibrary(h);
                }
            }
            true
        }
        Err(_) => false,
    }
}

pub fn probe_media_foundation() -> MediaFoundationHealth {
    #[cfg(windows)]
    {
        let mfplat_available = probe_system_dll(windows::core::w!("mfplat.dll"));
        let mf_available = probe_system_dll(windows::core::w!("mf.dll"));
        let mfreadwrite_available = probe_system_dll(windows::core::w!("mfreadwrite.dll"));
        let n_kn_fallback_active = !(mfplat_available && mf_available && mfreadwrite_available);
        MediaFoundationHealth {
            mfplat_available,
            mf_available,
            mfreadwrite_available,
            n_kn_fallback_active,
        }
    }
    #[cfg(not(windows))]
    {
        MediaFoundationHealth {
            mfplat_available: false,
            mf_available: false,
            mfreadwrite_available: false,
            n_kn_fallback_active: true,
        }
    }
}

pub fn probe_everything_ipc() -> EverythingHealth {
    #[cfg(windows)]
    let (available, latency_ms, detail) = rf_win::everything::probe_ipc_health();
    #[cfg(not(windows))]
    let (available, latency_ms, detail) = (
        false,
        None,
        "Everything IPC is only available on Windows".to_string(),
    );
    EverythingHealth {
        available,
        latency_ms,
        detail,
    }
}

fn unique_bases(app_dir: &Path, local_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for dir in [app_dir, local_dir] {
        let key = normalize_path_cmp(dir);
        if !key.is_empty() && seen.insert(key) {
            out.push(dir.to_path_buf());
        }
    }
    out
}

fn walk_cache_dir(
    dir: &Path,
    recovery_dir: &Path,
    delete: bool,
    bytes: &mut u64,
    files: &mut usize,
    errors: &mut Vec<String>,
) {
    if is_reparse_point(dir) {
        errors.push(format!(
            "Refused junction/reparse point cache root or subdir: {}",
            dir.display()
        ));
        return;
    }
    if path_is_within(dir, recovery_dir) {
        errors.push(format!("Refused Recovery path: {}", dir.display()));
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("{}: {e}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{}: {e}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if is_reparse_point(&path) {
            errors.push(format!(
                "Refused junction/reparse point entry: {}",
                path.display()
            ));
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        if meta.is_dir() {
            if is_protected_dir_name(&name)
                || path_is_within(&path, recovery_dir)
                || path_is_within(recovery_dir, &path)
            {
                continue;
            }
            walk_cache_dir(&path, recovery_dir, delete, bytes, files, errors);
            if delete && !is_reparse_point(&path) {
                let _ = std::fs::remove_dir(&path);
            }
        } else if meta.is_file() {
            if is_protected_file_name(&name) {
                continue;
            }
            let len = meta.len();
            if delete {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        *bytes += len;
                        *files += 1;
                    }
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            } else {
                *bytes += len;
                *files += 1;
            }
        }
    }
}

fn scan_or_trim_rotated_logs(
    base: &Path,
    delete: bool,
    bytes: &mut u64,
    files: &mut usize,
    errors: &mut Vec<String>,
) {
    if is_reparse_point(base) {
        errors.push(format!(
            "Refused junction/reparse point base directory: {}",
            base.display()
        ));
        return;
    }
    let rd = match std::fs::read_dir(base) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("{}: {e}", base.display()));
            return;
        }
    };
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{}: {e}", base.display()));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_rotated_log_file(&name) || is_protected_file_name(&name) {
            continue;
        }
        if is_reparse_point(&path) {
            errors.push(format!(
                "Refused junction/reparse point rotated log: {}",
                path.display()
            ));
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("Failed reading metadata for '{}': {e}", path.display()));
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        let len = meta.len();
        if delete {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    *bytes += len;
                    *files += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        } else {
            *bytes += len;
            *files += 1;
        }
    }
}

fn snapshot_recovery_files(recovery_dir: &Path) -> (Vec<PathBuf>, bool) {
    match std::fs::symlink_metadata(recovery_dir) {
        Ok(meta) => {
            if is_reparse_point(recovery_dir) || !meta.is_dir() {
                return (Vec::new(), false);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (Vec::new(), true),
        Err(_) => return (Vec::new(), false),
    }
    let Ok(rd) = std::fs::read_dir(recovery_dir) else {
        return (Vec::new(), false);
    };
    let mut files = Vec::new();
    let mut ok = true;
    for entry in rd {
        match entry {
            Ok(e) => {
                let path = e.path();
                if is_reparse_point(&path) {
                    ok = false;
                    continue;
                }
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    files.push(path);
                }
            }
            Err(_) => ok = false,
        }
    }
    (files, ok)
}

fn snapshot_config_files(app_dir: &Path, local_dir: &Path) -> (Vec<PathBuf>, bool) {
    let mut files = Vec::new();
    let mut seen_bases = HashSet::new();
    let mut ok = true;
    for base in unique_bases(app_dir, local_dir) {
        let safe_base = match resolve_safe_base_dir(&base) {
            Ok(b) => b,
            Err(_) => {
                ok = false;
                continue;
            }
        };
        let key = normalize_path_cmp(&safe_base);
        if key.is_empty() || !seen_bases.insert(key) {
            continue;
        }
        match std::fs::symlink_metadata(&safe_base) {
            Ok(_) if is_reparse_point(&safe_base) => {
                ok = false;
                continue;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                ok = false;
                continue;
            }
        }
        for name in CONFIG_FILE_NAMES {
            let p = safe_base.join(name);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if !is_reparse_point(&p) && m.is_file() => files.push(p),
                Ok(_) => ok = false,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => ok = false,
            }
        }
    }
    (files, ok)
}

fn verify_files_still_present(files: &[PathBuf]) -> bool {
    files
        .iter()
        .all(|p| !is_reparse_point(p) && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
}

fn compute_overall_healthy(
    isolation_ok: bool,
    recovery_ok: bool,
    cache_errors: &[String],
    configs: &[ConfigFileStatus],
) -> bool {
    let configs_healthy = configs
        .iter()
        .all(|c| !c.exists || (c.readable && c.looks_valid_syntax));
    isolation_ok && recovery_ok && cache_errors.is_empty() && configs_healthy
}

/// Measures rebuildable transient caches without deleting anything.
pub fn measure_transient_caches_in(
    app_dir: &Path,
    local_dir: &Path,
    recovery_dir: &Path,
) -> (u64, usize, Vec<String>) {
    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut errors = Vec::new();
    let mut seen_bases = HashSet::new();
    for base in unique_bases(app_dir, local_dir) {
        let safe_base = match resolve_safe_base_dir(&base) {
            Ok(b) => b,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let key = normalize_path_cmp(&safe_base);
        if key.is_empty() || !seen_bases.insert(key) {
            continue;
        }
        let eff_recovery = rebase_path_under_base(recovery_dir, &base, &safe_base);
        for sub in CACHE_DIR_NAMES {
            let dir = safe_base.join(sub);
            match std::fs::symlink_metadata(&dir) {
                Ok(_) => {
                    walk_cache_dir(
                        &dir,
                        &eff_recovery,
                        false,
                        &mut bytes,
                        &mut files,
                        &mut errors,
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => errors.push(format!("{}: {e}", dir.display())),
            }
        }
        scan_or_trim_rotated_logs(&safe_base, false, &mut bytes, &mut files, &mut errors);
    }
    (bytes, files, errors)
}

/// Trims ONLY rebuildable transient caches (`thumbs`, `thumbcache`, `cache`) and rotated
/// `*.log.old` / `*.old.log` files while rejecting junctions/reparse points and preserving
/// `Recovery\`, `.jrn`/`.rnj`/`.rfaside*`/`.rfstage*`, configs, `backups\`, `themes\`, `addons\`.
pub fn trim_transient_caches_in(
    app_dir: &Path,
    local_dir: &Path,
    recovery_dir: &Path,
) -> CacheTrimReport {
    let (rec_before, rec_snap_ok) = match resolve_safe_base_dir(local_dir) {
        Ok(safe_local) => {
            let safe_rec = rebase_path_under_base(recovery_dir, local_dir, &safe_local);
            snapshot_recovery_files(&safe_rec)
        }
        Err(_) => (Vec::new(), false),
    };
    let (cfg_before, cfg_snap_ok) = snapshot_config_files(app_dir, local_dir);
    let (before_bytes, before_files, mut measure_errors) =
        measure_transient_caches_in(app_dir, local_dir, recovery_dir);
    let mut freed_bytes = 0u64;
    let mut removed_files = 0usize;
    let mut errors = Vec::new();
    let mut seen_bases = HashSet::new();

    for base in unique_bases(app_dir, local_dir) {
        let safe_base = match resolve_safe_base_dir(&base) {
            Ok(b) => b,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let key = normalize_path_cmp(&safe_base);
        if key.is_empty() || !seen_bases.insert(key) {
            continue;
        }
        let eff_recovery = rebase_path_under_base(recovery_dir, &base, &safe_base);
        for sub in CACHE_DIR_NAMES {
            let dir = safe_base.join(sub);
            match std::fs::symlink_metadata(&dir) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            }
            if is_reparse_point(&dir) {
                errors.push(format!(
                    "Refused junction/reparse point cache root: {}",
                    dir.display()
                ));
                continue;
            }
            if path_is_within(&dir, &eff_recovery) {
                errors.push(format!("Refused Recovery path: {}", dir.display()));
                continue;
            }
            walk_cache_dir(
                &dir,
                &eff_recovery,
                true,
                &mut freed_bytes,
                &mut removed_files,
                &mut errors,
            );
            let _ = std::fs::remove_dir(&dir);
        }
        scan_or_trim_rotated_logs(
            &safe_base,
            true,
            &mut freed_bytes,
            &mut removed_files,
            &mut errors,
        );
    }

    // Deduplicate identical errors already captured during measurement.
    for e in measure_errors.drain(..) {
        if !errors.contains(&e) {
            errors.push(e);
        }
    }

    let preserved_recovery = rec_snap_ok && verify_files_still_present(&rec_before);
    let preserved_configs = cfg_snap_ok && verify_files_still_present(&cfg_before);

    CacheTrimReport {
        cache_bytes_before: before_bytes,
        cache_files_before: before_files,
        trimmed: true,
        freed_bytes,
        removed_files,
        preserved_recovery,
        preserved_configs,
        errors,
    }
}

fn build_health_report(
    portable_root: Option<PathBuf>,
    app_dir: Option<PathBuf>,
    local_dir: Option<PathBuf>,
    recovery_dir: Option<PathBuf>,
    trim_cache: bool,
) -> PortableHealthReport {
    let (isolation_ok, isolation_notes) = check_isolation(
        portable_root.as_deref(),
        app_dir.as_deref(),
        local_dir.as_deref(),
        recovery_dir.as_deref(),
    );

    let safe_portable_root = portable_root.as_deref().map(resolve_safe_base_dir);
    let safe_app_dir = app_dir.as_deref().map(resolve_safe_base_dir);
    let safe_local_dir = local_dir.as_deref().map(resolve_safe_base_dir);
    let portable_root_err = safe_portable_root.as_ref().and_then(|r| r.as_ref().err()).cloned();

    let recovery = match (recovery_dir.as_deref(), local_dir.as_deref(), &safe_local_dir) {
        (None, _, _) => RecoveryHealth {
            inspection_ok: false,
            error: Some("recovery_dir could not be resolved".to_string()),
            ..Default::default()
        },
        (Some(_), _, _) if portable_root_err.is_some() => RecoveryHealth {
            inspection_ok: false,
            total_unresolved: 1,
            error: portable_root_err.clone(),
            ..Default::default()
        },
        (Some(_), _, Some(Err(e))) => RecoveryHealth {
            inspection_ok: false,
            total_unresolved: 1,
            error: Some(e.clone()),
            ..Default::default()
        },
        (Some(rec), Some(raw_local), Some(Ok(safe_local))) => {
            let safe_rec = rebase_path_under_base(rec, raw_local, safe_local);
            inspect_recovery_dir(&safe_rec)
        }
        (Some(rec), _, _) => inspect_recovery_dir(rec),
    };

    let configs: Vec<ConfigFileStatus> = match (app_dir.as_deref(), &safe_app_dir) {
        (Some(base), _) if portable_root_err.is_some() => CONFIG_FILE_NAMES
            .iter()
            .map(|name| ConfigFileStatus {
                name: (*name).to_string(),
                path: base.join(name).display().to_string(),
                note: portable_root_err.clone(),
                ..Default::default()
            })
            .collect(),
        (Some(base), Some(Err(e))) => CONFIG_FILE_NAMES
            .iter()
            .map(|name| ConfigFileStatus {
                name: (*name).to_string(),
                path: base.join(name).display().to_string(),
                note: Some(e.clone()),
                ..Default::default()
            })
            .collect(),
        (Some(base), Some(Ok(safe_app))) => CONFIG_FILE_NAMES
            .iter()
            .map(|name| {
                let mut st = inspect_config_file(safe_app, name);
                st.path = base.join(name).display().to_string();
                st
            })
            .collect(),
        _ => Vec::new(),
    };

    let everything_ipc = probe_everything_ipc();
    let media_foundation = probe_media_foundation();

    let transient_cache = match (
        app_dir.as_deref(),
        local_dir.as_deref(),
        recovery_dir.as_deref(),
    ) {
        (Some(app), Some(local), Some(rec)) if trim_cache => {
            trim_transient_caches_in(app, local, rec)
        }
        (Some(app), Some(local), Some(rec)) => {
            let (_, rec_snap_ok) = match (&portable_root_err, &safe_local_dir) {
                (None, Some(Ok(safe_local))) => {
                    let safe_rec = rebase_path_under_base(rec, local, safe_local);
                    snapshot_recovery_files(&safe_rec)
                }
                _ => (Vec::new(), false),
            };
            let (_, cfg_snap_ok) = snapshot_config_files(app, local);
            let (before_bytes, before_files, errors) = measure_transient_caches_in(app, local, rec);
            CacheTrimReport {
                cache_bytes_before: before_bytes,
                cache_files_before: before_files,
                trimmed: false,
                freed_bytes: 0,
                removed_files: 0,
                preserved_recovery: rec_snap_ok,
                preserved_configs: cfg_snap_ok,
                errors,
            }
        }
        _ => CacheTrimReport {
            preserved_recovery: false,
            preserved_configs: false,
            errors: vec!["Could not resolve directories for cache inspection".to_string()],
            ..Default::default()
        },
    };

    let overall_healthy = compute_overall_healthy(
        isolation_ok,
        recovery.inspection_ok && recovery.total_unresolved == 0,
        &transient_cache.errors,
        &configs,
    );

    PortableHealthReport {
        ce_version: crate::installer::CE_APP_VERSION.to_string(),
        commit: env!("RUSTYFILES_COMMIT").to_string(),
        portable_mode: portable_root.is_some(),
        portable_root: portable_root.map(|p| p.display().to_string()),
        app_dir: app_dir.map(|p| p.display().to_string()),
        local_data_dir: local_dir.map(|p| p.display().to_string()),
        recovery_dir: recovery_dir.map(|p| p.display().to_string()),
        isolation_ok,
        isolation_notes,
        recovery,
        configs,
        everything_ipc,
        media_foundation,
        transient_cache,
        overall_healthy,
    }
}

/// Resolves portable/app/local/recovery directories for `exe` strictly read-only
/// (never calling `create_dir_all` via `rf_win::portable::data_dir()` or `set_recovery_dirs`).
pub(crate) fn collect_health_report_for_exe_readonly(exe: &Path) -> PortableHealthReport {
    let portable_root = rf_win::portable::data_dir_for(exe, &|p| p.is_file());
    let env_override = std::env::var_os("RUSTYFILES_CONFIG_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from);
    let app_dir = env_override
        .clone()
        .or_else(|| portable_root.clone())
        .or_else(|| dirs::config_dir().map(|d| d.join("RustyFilesCE")));
    let local_dir = env_override
        .or_else(|| portable_root.clone())
        .or_else(|| dirs::data_local_dir().map(|d| d.join("RustyFilesCE")));
    let recovery_dir = local_dir.as_ref().map(|d| d.join("Recovery"));
    build_health_report(portable_root, app_dir, local_dir, recovery_dir, false)
}

/// Strictly read-only Portable Health Doctor report: resolves the portable data directory
/// via `rf_win::portable::data_dir_for` without calling `create_dir_all` and hard-codes
/// `trim_cache = false`, causing zero filesystem writes even on a freshly extracted portable dir.
pub fn collect_health_report_readonly() -> PortableHealthReport {
    match std::env::current_exe() {
        Ok(exe) => collect_health_report_for_exe_readonly(&exe),
        Err(_) => {
            let env_override = std::env::var_os("RUSTYFILES_CONFIG_DIR")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from);
            let app_dir = env_override
                .clone()
                .or_else(|| dirs::config_dir().map(|d| d.join("RustyFilesCE")));
            let local_dir =
                env_override.or_else(|| dirs::data_local_dir().map(|d| d.join("RustyFilesCE")));
            let recovery_dir = local_dir.as_ref().map(|d| d.join("Recovery"));
            build_health_report(None, app_dir, local_dir, recovery_dir, false)
        }
    }
}

/// Collects a full Portable Health Doctor report for the running instance.
pub fn collect_health_report(trim_cache: bool) -> PortableHealthReport {
    let portable_root = rf_win::portable::data_dir();
    let app_dir = crate::settings::app_dir();
    let local_dir = crate::settings::local_data_dir();
    let recovery_dir = crate::settings::recovery_dir();

    #[cfg(windows)]
    if let Some(rec) = &recovery_dir {
        rf_win::fastcopy::set_recovery_dirs(rec.clone(), crate::settings::legacy_ce_journal_dirs());
    }

    build_health_report(portable_root, app_dir, local_dir, recovery_dir, trim_cache)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rf-ce-doctor-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn portable_isolation_verifies_paths_inside_data_dir() {
        let root = Path::new(r"C:\Portable\RustyFilesCE\data");
        let rec = root.join("Recovery");
        let (ok, notes) = check_isolation(Some(root), Some(root), Some(root), Some(&rec));
        assert!(ok, "expected isolated portable layout: {notes:?}");

        let leaked = Path::new(r"C:\Users\me\AppData\Local\RustyFilesCE");
        let (ok2, notes2) = check_isolation(Some(root), Some(root), Some(leaked), Some(&rec));
        assert!(!ok2, "expected leaked local_data_dir to fail: {notes2:?}");
    }

    #[test]
    fn recovery_scan_detects_jrn_rnj_and_rfaside_rec() {
        let root = temp_root("recovery");
        let rec = root.join("Recovery");
        std::fs::create_dir_all(&rec).unwrap();
        std::fs::write(rec.join("copy-1.jrn"), b"B\tc\t0\t0\ta\tb\n").unwrap();
        std::fs::write(rec.join("rename-1.rnj"), b"R\ta\tb\n").unwrap();
        std::fs::write(rec.join("old.rfaside.rec"), b"aside").unwrap();
        std::fs::write(rec.join("notes.txt"), b"ignored").unwrap();

        let health = inspect_recovery_dir(&rec);
        assert!(health.inspection_ok);
        assert_eq!(health.pending_jrn, 1);
        assert_eq!(health.pending_rnj, 1);
        assert_eq!(health.pending_rfaside_rec, 1);
        assert!(health.total_unresolved >= 3);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn trim_frees_cache_bytes_and_preserves_recovery_configs_and_backups() {
        let root = temp_root("trim");
        let rec = root.join("Recovery");
        let thumbs = root.join("thumbs");
        let cache = root.join("cache");
        let backups = root.join("backups");
        let themes = root.join("themes");
        std::fs::create_dir_all(&rec).unwrap();
        std::fs::create_dir_all(&thumbs).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&backups).unwrap();
        std::fs::create_dir_all(&themes).unwrap();

        std::fs::write(root.join("settings.toml"), "auto_update = false\n").unwrap();
        std::fs::write(root.join("bookmarks.json"), "[]").unwrap();
        std::fs::write(root.join("tags.json"), "{}").unwrap();
        std::fs::write(root.join("folder_history.json"), "[]").unwrap();
        std::fs::write(root.join("rustyfiles.log.old"), vec![b'x'; 128]).unwrap();
        std::fs::write(thumbs.join("t1.bin"), vec![b'a'; 256]).unwrap();
        std::fs::write(cache.join("c1.bin"), vec![b'b'; 512]).unwrap();
        std::fs::write(cache.join("keep.jrn"), b"journal").unwrap();
        std::fs::write(rec.join("pending.jrn"), b"pending").unwrap();
        std::fs::write(backups.join("snap.toml"), b"backup").unwrap();
        std::fs::write(themes.join("my.toml"), b"theme").unwrap();

        let rep = trim_transient_caches_in(&root, &root, &rec);
        assert!(rep.trimmed);
        assert_eq!(rep.freed_bytes, 128 + 256 + 512);
        assert_eq!(rep.removed_files, 3);
        assert!(rep.preserved_recovery);
        assert!(rep.preserved_configs);

        assert!(root.join("settings.toml").is_file());
        assert!(root.join("bookmarks.json").is_file());
        assert!(root.join("tags.json").is_file());
        assert!(root.join("folder_history.json").is_file());
        assert!(rec.join("pending.jrn").is_file());
        assert!(cache.join("keep.jrn").is_file());
        assert!(backups.join("snap.toml").is_file());
        assert!(themes.join("my.toml").is_file());
        assert!(!root.join("rustyfiles.log.old").exists());
        assert!(!thumbs.join("t1.bin").exists());
        assert!(!cache.join("c1.bin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn trim_rejects_windows_junction_reparse_point() {
        let root = temp_root("junction");
        let rec = root.join("Recovery");
        let outside = temp_root("outside");
        let victim = outside.join("must_survive.bin");
        let cache = root.join("cache");
        std::fs::create_dir_all(&rec).unwrap();
        std::fs::write(&victim, b"precious-external-data").unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &cache.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .expect("spawn cmd mklink /J");
        assert!(status.success(), "mklink /J failed");

        let rep = trim_transient_caches_in(&root, &root, &rec);
        assert!(
            victim.is_file(),
            "junction target file must NEVER be deleted"
        );
        assert_eq!(rep.removed_files, 0);
        assert!(
            !rep.errors.is_empty(),
            "junction rejection must be reported in errors"
        );

        let _ = std::fs::remove_dir(&cache);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(windows)]
    #[test]
    fn trim_rejects_windows_junction_base_directory() {
        let holder = temp_root("base-holder");
        let base_link = holder.join("data-link");
        let outside = temp_root("base-outside");
        let outside_cache = outside.join("cache");
        std::fs::create_dir_all(&outside_cache).unwrap();
        let victim_cache = outside_cache.join("must_survive.bin");
        let victim_log = outside.join("rustyfiles.log.old");
        std::fs::write(&victim_cache, b"external-cache").unwrap();
        std::fs::write(&victim_log, b"external-log").unwrap();
        let rec = holder.join("Recovery");
        std::fs::create_dir_all(&rec).unwrap();

        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &base_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .expect("spawn cmd mklink /J");
        assert!(status.success(), "mklink /J failed");

        let (m_bytes, m_files, m_errors) =
            measure_transient_caches_in(&base_link, &base_link, &rec);
        assert_eq!(m_bytes, 0);
        assert_eq!(m_files, 0);
        assert!(
            !m_errors.is_empty(),
            "measure must refuse junction base dir"
        );

        let rep = trim_transient_caches_in(&base_link, &base_link, &rec);
        assert!(victim_cache.is_file(), "external cache file must survive");
        assert!(victim_log.is_file(), "external rotated log must survive");
        assert_eq!(rep.removed_files, 0);
        assert!(
            !rep.preserved_configs,
            "junction base must not report configs preserved"
        );
        assert!(
            !rep.errors.is_empty(),
            "trim must report junction base refusal"
        );

        let _ = std::fs::remove_dir(&base_link);
        let _ = std::fs::remove_dir_all(&holder);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn overall_healthy_flags_unreadable_or_corrupt_existing_configs() {
        let root = temp_root("configs");
        std::fs::write(root.join("settings.toml"), "this is = [not valid toml").unwrap();
        std::fs::write(root.join("bookmarks.json"), "{broken json").unwrap();
        let bad_toml = inspect_config_file(&root, "settings.toml");
        let bad_json = inspect_config_file(&root, "bookmarks.json");
        let missing = inspect_config_file(&root, "tags.json");

        assert!(bad_toml.exists && bad_toml.readable && !bad_toml.looks_valid_syntax);
        assert!(bad_json.exists && bad_json.readable && !bad_json.looks_valid_syntax);
        assert!(!missing.exists);

        // Missing config alone keeps overall_healthy true.
        assert!(compute_overall_healthy(true, true, &[], &[missing.clone()]));
        // Corrupt existing TOML or JSON flips overall_healthy false.
        assert!(!compute_overall_healthy(true, true, &[], &[bad_toml]));
        assert!(!compute_overall_healthy(true, true, &[], &[bad_json]));
        // Unreadable existing config flips overall_healthy false.
        let unreadable = ConfigFileStatus {
            name: "settings.toml".to_string(),
            path: root.join("settings.toml").display().to_string(),
            exists: true,
            readable: false,
            size_bytes: 12,
            looks_valid_syntax: false,
            note: Some("locked".to_string()),
        };
        assert!(!compute_overall_healthy(true, true, &[], &[unreadable]));
        // Valid existing config keeps overall_healthy true.
        std::fs::write(root.join("tags.json"), "{}").unwrap();
        let ok_json = inspect_config_file(&root, "tags.json");
        assert!(compute_overall_healthy(
            true,
            true,
            &[],
            &[ok_json, missing]
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn report_json_and_text_summaries_include_key_fields() {
        let rep = PortableHealthReport {
            ce_version: crate::installer::CE_APP_VERSION.to_string(),
            commit: "abc1234".to_string(),
            portable_mode: true,
            portable_root: Some(r"C:\p\data".to_string()),
            app_dir: Some(r"C:\p\data".to_string()),
            local_data_dir: Some(r"C:\p\data".to_string()),
            recovery_dir: Some(r"C:\p\data\Recovery".to_string()),
            isolation_ok: true,
            isolation_notes: vec!["isolated".to_string()],
            recovery: RecoveryHealth {
                inspection_ok: true,
                ..Default::default()
            },
            configs: Vec::new(),
            everything_ipc: EverythingHealth {
                available: false,
                latency_ms: None,
                detail: "not running".to_string(),
            },
            media_foundation: MediaFoundationHealth {
                mfplat_available: false,
                mf_available: false,
                mfreadwrite_available: false,
                n_kn_fallback_active: true,
            },
            transient_cache: CacheTrimReport::default(),
            overall_healthy: true,
        };
        let json = rep.to_json_pretty();
        assert!(json.contains("\"portable_mode\": true"));
        assert!(json.contains("\"isolation_ok\": true"));
        assert!(json.contains("\"n_kn_fallback_active\": true"));
        assert!(json.contains(crate::installer::CE_APP_VERSION));
        let text = rep.to_text_summary();
        assert!(text.contains("AegisFiles Portable Health Doctor"));
        assert!(!text.contains("RustyFiles CE"));
        assert!(text.contains("HEALTHY"));
        assert!(text.contains("Media Foundation"));
    }

    #[cfg(windows)]
    #[test]
    fn readonly_health_report_creates_zero_dirs_on_fresh_portable_extract() {
        let root = temp_root("readonly-fresh");
        let current = root.join("current");
        std::fs::create_dir_all(&current).unwrap();
        std::fs::write(root.join(".portable"), b"").unwrap();
        let exe = current.join("rustyfiles.exe");
        std::fs::write(&exe, b"").unwrap();
        let data_dir = root.join("data");
        assert!(!data_dir.exists());

        let rep = collect_health_report_for_exe_readonly(&exe);
        assert!(rep.portable_mode);
        assert!(!rep.transient_cache.trimmed);
        assert_eq!(rep.transient_cache.freed_bytes, 0);
        assert_eq!(rep.transient_cache.removed_files, 0);
        assert!(
            !data_dir.exists(),
            "readonly doctor must NOT create portable data\\ directory"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redteam_path_is_within_rejects_traversal_prefix_confusion_and_nul() {
        assert!(path_is_within(Path::new("/tmp/foo/bar"), Path::new("/tmp/foo")));
        assert!(path_is_within(Path::new("/tmp/foo"), Path::new("/tmp/foo")));
        assert!(path_is_within(Path::new("/"), Path::new("/")));
        assert!(path_is_within(
            Path::new(r"C:\Portable\data\Recovery"),
            Path::new(r"C:\Portable\data")
        ));

        // Prefix confusion & traversal attacks must be rejected.
        assert!(!path_is_within(Path::new("/tmp/foobar"), Path::new("/tmp/foo")));
        assert!(!path_is_within(
            Path::new("/tmp/foo/../foobar"),
            Path::new("/tmp/foo")
        ));
        assert!(!path_is_within(
            Path::new("/tmp/foo/sub/../../outside"),
            Path::new("/tmp/foo")
        ));
        assert!(!path_is_within(
            Path::new(r"C:\Portable\data\..\escape"),
            Path::new(r"C:\Portable\data")
        ));
        assert!(!path_is_within(
            Path::new("/tmp/foo/a\0b"),
            Path::new("/tmp/foo")
        ));
        #[cfg(unix)]
        assert!(
            !path_is_within(Path::new("/Tmp/Foo/bar"), Path::new("/tmp/foo")),
            "POSIX paths are case-sensitive"
        );
    }

    #[cfg(unix)]
    #[test]
    fn redteam_doctor_detects_posix_symlinks_dangling_recovery_and_fifos() {
        let root = temp_root("redteam-posix");
        let outside = temp_root("redteam-posix-outside");
        let victim = outside.join("must_survive.bin");
        std::fs::write(&victim, b"precious").unwrap();

        // 1. Dangling symlink at Recovery must be rejected (must NOT bypass via exists() == false).
        let dangling_rec = root.join("Recovery");
        std::os::unix::fs::symlink(outside.join("does-not-exist"), &dangling_rec).unwrap();
        let health = inspect_recovery_dir(&dangling_rec);
        assert!(
            !health.inspection_ok,
            "dangling symlink Recovery must fail inspection"
        );
        assert!(health.total_unresolved >= 1);

        // 2. Live symlink Recovery pointing outside portable root must fail check_isolation.
        std::fs::remove_file(&dangling_rec).unwrap();
        std::os::unix::fs::symlink(&outside, &dangling_rec).unwrap();
        let (iso_ok, _notes) =
            check_isolation(Some(&root), Some(&root), Some(&root), Some(&dangling_rec));
        assert!(
            !iso_ok,
            "symlinked Recovery escaping portable root must fail isolation"
        );

        // 3. POSIX symlink at cache/ must NOT delete outside victim file.
        std::fs::remove_file(&dangling_rec).unwrap();
        std::fs::create_dir_all(&dangling_rec).unwrap();
        let sym_cache = root.join("cache");
        std::os::unix::fs::symlink(&outside, &sym_cache).unwrap();
        let rep = trim_transient_caches_in(&root, &root, &dangling_rec);
        assert!(victim.is_file(), "symlinked cache target must survive");
        assert_eq!(rep.removed_files, 0);
        assert!(!rep.errors.is_empty());

        // 4. FIFO at settings.toml must NOT hang inspect_config_file.
        let fifo = root.join("settings.toml");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let cfg = inspect_config_file(&root, "settings.toml");
        assert!(cfg.exists && !cfg.readable);

        // 5. Non-existent Recovery behind an intermediate symlink escaping portable root MUST fail isolation!
        let sublink = root.join("sublink");
        std::os::unix::fs::symlink(&outside, &sublink).unwrap();
        let non_existent_rec = sublink.join("Recovery");
        let (iso_ancestor_ok, _) =
            check_isolation(Some(&root), Some(&root), Some(&root), Some(&non_existent_rec));
        assert!(
            !iso_ancestor_ok,
            "non-existent Recovery under symlinked intermediate dir must fail check_isolation"
        );

        // 6. Wave 5: trailing `/` and `/.` on symlinks must NOT dereference, and
        // `<portable>/dangling_sub/../Recovery` must fail isolation instead of breaking early on `at_root`.
        let sublink_slash = std::path::PathBuf::from(format!("{}/", sublink.display()));
        let sublink_dot = std::path::PathBuf::from(format!("{}/.", sublink.display()));
        assert!(is_reparse_point(&sublink_slash));
        assert!(is_reparse_point(&sublink_dot));
        assert!(!inspect_recovery_dir(&sublink_slash).inspection_ok);
        assert!(!inspect_recovery_dir(&sublink_dot).inspection_ok);

        let dangling_sub = root.join("dangling_sub");
        std::os::unix::fs::symlink(outside.join("missing"), &dangling_sub).unwrap();
        let dotdot_rec = dangling_sub.join("..").join("Recovery");
        let (iso_dotdot_ok, _) =
            check_isolation(Some(&root), Some(&root), Some(&root), Some(&dotdot_rec));
        assert!(
            !iso_dotdot_ok,
            "<portable>/dangling_sub/../Recovery must fail check_isolation"
        );

        // Drive-relative and mixed-case \\?\Unc\ edge cases.
        assert!(!path_is_within(
            Path::new(r"C:Portable\data"),
            Path::new(r"C:\Portable\data")
        ));
        assert!(path_is_within(
            Path::new(r"\\?\Unc\server\share\sub"),
            Path::new(r"\\server\share")
        ));
        assert!(!path_is_within(
            Path::new(r"\\other\x\..\..\server\share\sub"),
            Path::new(r"\\server\share")
        ));

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn portable_config_dir_override_outside_root_fails_isolation() {
        let root = Path::new(r"C:\Portable\AegisFiles\data");
        let rec = root.join("Recovery");
        let escaped = Path::new(r"C:\Temp\EscapedProfile");
        let escaped_rec = escaped.join("Recovery");

        let (ok, notes) = check_isolation_with_override(
            Some(root),
            Some(escaped),
            Some(escaped),
            Some(&escaped_rec),
            true,
        );
        assert!(
            !ok,
            "RUSTYFILES_CONFIG_DIR escaping portable_root must fail isolation_ok: {notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.contains("RUSTYFILES_CONFIG_DIR") && n.contains("outside")),
            "expected explicit RUSTYFILES_CONFIG_DIR escape diagnostic: {notes:?}"
        );

        let (ok_inside, notes_inside) =
            check_isolation_with_override(Some(root), Some(root), Some(root), Some(&rec), true);
        assert!(
            ok_inside,
            "RUSTYFILES_CONFIG_DIR pointing within portable_root should remain isolated: {notes_inside:?}"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn scoop_persist_data_junction_allowed_while_inner_and_spoofed_reparse_rejected() {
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

        let scoop = temp_root("scoop-layout");
        let outside = temp_root("scoop-outside");
        let victim = outside.join("must_survive.bin");
        std::fs::write(&victim, b"precious").unwrap();

        let ver_dir = scoop.join("apps").join("aegisfiles").join("1.3.2");
        let current_link = scoop.join("apps").join("aegisfiles").join("current");
        let persist_data = scoop.join("persist").join("aegisfiles").join("data");
        std::fs::create_dir_all(&ver_dir).unwrap();
        std::fs::create_dir_all(persist_data.join("cache")).unwrap();
        std::fs::create_dir_all(persist_data.join("Recovery")).unwrap();
        std::fs::write(ver_dir.join(".portable"), b"").unwrap();
        std::fs::write(persist_data.join("settings.toml"), "auto_update = false\n").unwrap();
        std::fs::write(persist_data.join("cache").join("c1.bin"), vec![b'a'; 64]).unwrap();
        std::fs::write(persist_data.join("rustyfiles.log.old"), vec![b'b'; 32]).unwrap();
        std::fs::write(
            persist_data.join("Recovery").join("pending.jrn"),
            b"B\tc\t0\t0\ta\tb\n",
        )
        .unwrap();

        let data_link = ver_dir.join("data");
        make_dir_link(&data_link, &persist_data);
        make_dir_link(&current_link, &ver_dir);
        let current_data = current_link.join("data");

        // 1. Both `<scoop>/apps/aegisfiles/<ver>/data` and `.../current/data` pass isolation & trim.
        for candidate in [&data_link, &current_data] {
            let rec = candidate.join("Recovery");
            let (iso_ok, notes) = check_isolation_with_override(
                Some(candidate),
                Some(candidate),
                Some(candidate),
                Some(&rec),
                false,
            );
            assert!(
                iso_ok,
                "legitimate Scoop persist junction '{}' must pass isolation: {notes:?}",
                candidate.display()
            );
            assert!(verify_scoop_persist_data_junction(candidate).is_some());
        }

        let rec_via_current = current_data.join("Recovery");
        let full_scoop_rep = build_health_report(
            Some(current_data.clone()),
            Some(current_data.clone()),
            Some(current_data.clone()),
            Some(rec_via_current.clone()),
            false,
        );
        assert!(
            full_scoop_rep.isolation_ok,
            "legitimate Scoop build_health_report must pass isolation: {:?}",
            full_scoop_rep.isolation_notes
        );
        assert!(full_scoop_rep.recovery.inspection_ok);
        assert_eq!(full_scoop_rep.recovery.pending_jrn, 1);
        assert!(
            full_scoop_rep
                .configs
                .iter()
                .any(|c| c.name == "settings.toml" && c.exists && c.readable && c.looks_valid_syntax),
            "legitimate Scoop settings.toml must be inspected cleanly: {:?}",
            full_scoop_rep.configs
        );

        let (m_bytes, m_files, m_errors) =
            measure_transient_caches_in(&current_data, &current_data, &rec_via_current);
        assert!(m_errors.is_empty(), "unexpected measure errors: {m_errors:?}");
        assert_eq!(m_bytes, 96);
        assert_eq!(m_files, 2);

        let rep = trim_transient_caches_in(&current_data, &current_data, &rec_via_current);
        assert!(rep.errors.is_empty(), "unexpected trim errors: {:?}", rep.errors);
        assert_eq!(rep.removed_files, 2);
        assert_eq!(rep.freed_bytes, 96);
        assert!(rep.preserved_recovery);
        assert!(rep.preserved_configs);
        assert!(persist_data.join("settings.toml").is_file());
        assert!(persist_data.join("Recovery").join("pending.jrn").is_file());

        // 2. Inner symlink/junction inside Scoop persist `data/` MUST still be rejected!
        let evil_cache = persist_data.join("cache");
        let _ = std::fs::remove_dir_all(&evil_cache);
        make_dir_link(&evil_cache, &outside);
        let rep_inner = trim_transient_caches_in(&current_data, &current_data, &rec_via_current);
        assert!(victim.is_file(), "inner junction target must NEVER be deleted");
        assert!(
            !rep_inner.errors.is_empty(),
            "inner junction inside Scoop data\\ must be rejected"
        );
        remove_dir_link(&evil_cache);

        // 3. Inner symlink/junction at `Recovery` inside Scoop persist `data/` fails isolation!
        let _ = std::fs::remove_dir_all(persist_data.join("Recovery"));
        make_dir_link(&persist_data.join("Recovery"), &outside);
        let (iso_inner_rec, _) = check_isolation_with_override(
            Some(&current_data),
            Some(&current_data),
            Some(&current_data),
            Some(&rec_via_current),
            false,
        );
        assert!(
            !iso_inner_rec,
            "reparse Recovery inside Scoop persist data\\ must fail isolation"
        );
        remove_dir_link(&persist_data.join("Recovery"));

        // 4. Spoofed Scoop `data` junction pointing outside `persist\aegisfiles\data` MUST fail
        // closed without reading `<outside>/settings.toml` or traversing `<outside>/Recovery`!
        std::fs::write(outside.join("settings.toml"), "broken = [invalid\n").unwrap();
        std::fs::create_dir_all(outside.join("Recovery")).unwrap();
        std::fs::write(
            outside.join("Recovery").join("secret.jrn"),
            b"B\tc\t0\t0\ta\tb\n",
        )
        .unwrap();
        remove_dir_link(&data_link);
        make_dir_link(&data_link, &outside);
        assert!(
            verify_scoop_persist_data_junction(&data_link).is_none(),
            "spoofed Scoop data junction pointing outside persist\\aegisfiles\\data must be rejected"
        );
        let (iso_spoof, _) = check_isolation_with_override(
            Some(&data_link),
            Some(&data_link),
            Some(&data_link),
            Some(&data_link.join("Recovery")),
            false,
        );
        assert!(!iso_spoof, "spoofed Scoop junction must fail isolation");

        let spoof_rep = build_health_report(
            Some(data_link.clone()),
            Some(data_link.clone()),
            Some(data_link.clone()),
            Some(data_link.join("Recovery")),
            false,
        );
        assert!(!spoof_rep.overall_healthy);
        assert!(!spoof_rep.isolation_ok);
        assert!(!spoof_rep.recovery.inspection_ok);
        assert_eq!(spoof_rep.recovery.total_unresolved, 1);
        assert_eq!(
            spoof_rep.recovery.pending_jrn, 0,
            "spoofed base junction must NOT traverse outside/Recovery"
        );
        assert!(
            spoof_rep.configs.iter().all(|c| !c.exists
                && !c.readable
                && c.note
                    .as_deref()
                    .is_some_and(|n| n.contains("Refused junction/reparse point"))),
            "spoofed base junction must NOT read outside/settings.toml: {:?}",
            spoof_rep.configs
        );
        let direct_cfg = inspect_config_file(&data_link, "settings.toml");
        assert!(!direct_cfg.exists && !direct_cfg.readable);
        assert!(
            direct_cfg
                .note
                .as_deref()
                .is_some_and(|n| n.contains("Refused junction/reparse point"))
        );

        remove_dir_link(&data_link);
        remove_dir_link(&current_link);
        let _ = std::fs::remove_dir_all(&scoop);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
