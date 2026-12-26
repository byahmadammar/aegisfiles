//! Measured cold/warm startup and shutdown stage instrumentation (`RUSTYFILES_TIMING_JSON`).
//!
//! Records honest wall-clock timings for each lifecycle milestone without abandoning background
//! workers or skipping journal flushes. When `RUSTYFILES_TIMING_JSON` is set, writes an atomic
//! JSON summary on clean shutdown for Sandbox and QA benchmarking.

use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

static ORIGIN: OnceLock<Instant> = OnceLock::new();
static COLD_MODE: AtomicBool = AtomicBool::new(true);
static SETTINGS_LOAD_MS: AtomicU64 = AtomicU64::new(0);
static GPU_INIT_MS: AtomicU64 = AtomicU64::new(0);
static HWND_CREATE_MS: AtomicU64 = AtomicU64::new(0);
static INDEX_SYNC_MS: AtomicU64 = AtomicU64::new(0);
static WORKER_TEARDOWN_MS: AtomicU64 = AtomicU64::new(0);
static TOTAL_STARTUP_MS: AtomicU64 = AtomicU64::new(0);
static TOTAL_SHUTDOWN_MS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize)]
pub struct LifecycleTimingReport {
    pub cold_or_warm: &'static str,
    pub settings_load_ms: u64,
    pub gpu_init_ms: u64,
    pub hwnd_create_ms: u64,
    pub index_sync_ms: u64,
    pub worker_teardown_ms: u64,
    pub total_startup_ms: u64,
    pub total_shutdown_ms: u64,
}

fn origin() -> Instant {
    *ORIGIN.get_or_init(Instant::now)
}

pub fn mark_start(is_cold: bool) {
    let _ = origin();
    COLD_MODE.store(is_cold, Ordering::Relaxed);
}

pub fn now_instant() -> Instant {
    Instant::now()
}

pub fn record_settings_load(ms: u64) {
    SETTINGS_LOAD_MS.store(ms, Ordering::Relaxed);
}

pub fn record_gpu_init(ms: u64) {
    GPU_INIT_MS.store(ms, Ordering::Relaxed);
}

pub fn record_hwnd_create(ms: u64) {
    HWND_CREATE_MS.store(ms, Ordering::Relaxed);
    TOTAL_STARTUP_MS.store(origin().elapsed().as_millis() as u64, Ordering::Relaxed);
}

pub fn record_index_sync(ms: u64) {
    INDEX_SYNC_MS.store(ms, Ordering::Relaxed);
}

pub fn record_worker_teardown(ms: u64) {
    WORKER_TEARDOWN_MS.store(ms, Ordering::Relaxed);
}

pub fn record_total_shutdown(ms: u64) {
    TOTAL_SHUTDOWN_MS.store(ms, Ordering::Relaxed);
}

pub fn snapshot() -> LifecycleTimingReport {
    LifecycleTimingReport {
        cold_or_warm: if COLD_MODE.load(Ordering::Relaxed) {
            "cold"
        } else {
            "warm"
        },
        settings_load_ms: SETTINGS_LOAD_MS.load(Ordering::Relaxed),
        gpu_init_ms: GPU_INIT_MS.load(Ordering::Relaxed),
        hwnd_create_ms: HWND_CREATE_MS.load(Ordering::Relaxed),
        index_sync_ms: INDEX_SYNC_MS.load(Ordering::Relaxed),
        worker_teardown_ms: WORKER_TEARDOWN_MS.load(Ordering::Relaxed),
        total_startup_ms: TOTAL_STARTUP_MS.load(Ordering::Relaxed),
        total_shutdown_ms: TOTAL_SHUTDOWN_MS.load(Ordering::Relaxed),
    }
}

/// Writes the current timing snapshot atomically to `RUSTYFILES_TIMING_JSON` when configured.
pub fn write_if_configured() {
    let Some(target) = std::env::var_os("RUSTYFILES_TIMING_JSON").filter(|s| !s.is_empty()) else {
        return;
    };
    let _ = write_to_path(Path::new(&target), &snapshot());
}

pub fn write_to_path(path: &Path, report: &LifecycleTimingReport) -> std::io::Result<()> {
    if path.as_os_str().is_empty()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || path.file_name().is_none()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid timing report output path",
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || rf_core::sec::is_symlink_or_reparse(path)?
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to overwrite symlink or non-regular file",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let json = serde_json::to_vec_pretty(report)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    rf_core::sec::atomic_write_bytes_nofollow(path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> LifecycleTimingReport {
        LifecycleTimingReport {
            cold_or_warm: "cold",
            settings_load_ms: 12,
            gpu_init_ms: 48,
            hwnd_create_ms: 110,
            index_sync_ms: 9,
            worker_teardown_ms: 18,
            total_startup_ms: 170,
            total_shutdown_ms: 25,
        }
    }

    #[test]
    fn writes_atomic_timing_json_report() {
        let dir = std::env::temp_dir().join(format!("rf-timing-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("timing.json");
        let report = sample_report();
        write_to_path(&out, &report).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("\"cold_or_warm\": \"cold\""));
        assert!(text.contains("\"worker_teardown_ms\": 18"));
        assert!(!out.with_extension("json.tmp").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timing_write_rejects_empty_path_and_directory() {
        let dir = std::env::temp_dir().join(format!("rf-timing-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let report = sample_report();
        assert!(write_to_path(Path::new(""), &report).is_err());
        assert!(write_to_path(&dir, &report).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn timing_write_rejects_symlink_fifo_and_ignores_preplaced_tmp_symlink() {
        let dir = std::env::temp_dir().join(format!("rf-timing-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let report = sample_report();

        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"DO-NOT-CLOBBER").unwrap();

        // 1. Symlink at target path must be refused and victim left intact.
        let link = dir.join("timing_link.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(write_to_path(&link, &report).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO-NOT-CLOBBER");

        // 2. Pre-placed legacy predictable `.json.tmp` symlink must not be clobbered.
        let out = dir.join("timing.json");
        let legacy_tmp = out.with_extension("json.tmp");
        std::os::unix::fs::symlink(&victim, &legacy_tmp).unwrap();
        write_to_path(&out, &report).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO-NOT-CLOBBER");
        assert!(std::fs::read_to_string(&out).unwrap().contains("\"cold\""));

        // 3. FIFO at target path must be rejected without hanging.
        let fifo = dir.join("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success());
        assert!(write_to_path(&fifo, &report).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
