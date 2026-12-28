//! rustyfiles-launcher: put at the root of the install folder and of the portable zip as `rustyfiles.exe`, in place of Velopack's
//! execution stub. Defender (Trojan:Win32/Wacatac !ml, issues 1200 and 1507) and other engines flag that stub: it is Velopack's
//! prebuilt binary with the app's icon and version written into it while packing, a new unsigned file every release. This one is
//! built from our source and says what it is.
//!
//! It does exactly what Velopack's stub does: start `Update.exe start -- <the arguments it was given>` next to itself, which starts
//! the current version (`current\rustyfiles.exe`), finishing a pending update first. Shortcuts, the Run entry and the folder
//! association point at `current\rustyfiles.exe` itself; this only serves whoever starts the root file (the portable zip, the folder).
//!
//! The release workflow swaps it in through `vpk pack --signTemplate` (scripts/vpk-sign.ps1): every file Velopack would sign passes
//! through that script, and what the script leaves there is what goes into the packages.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, ExitCode, Stdio};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    fn SetDllDirectoryW(path_name: *const u16) -> i32;
}

/// Whether a single argument requests a headless AegisFiles `--ce-*` CLI command
/// (e.g. `--ce-doctor`, `--ce-mcp`, `--ce-verify-sha256=...`, `--ce-version`) that must run
/// synchronously with inherited stdio and forward its exit code.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_ce_headless_arg(arg: Option<&OsStr>) -> bool {
    arg.and_then(OsStr::to_str)
        .is_some_and(|s| s.starts_with("--ce-"))
}

/// Whether ANY argument in `args` requests a headless AegisFiles `--ce-*` CLI command
/// (handles e.g. `--json --ce-doctor` and `--trim-cache --ce-doctor` in addition to `--ce-doctor --json`).
#[cfg_attr(not(windows), allow(dead_code))]
fn has_ce_headless_arg<S: AsRef<OsStr>>(args: &[S]) -> bool {
    args.iter().any(|a| is_ce_headless_arg(Some(a.as_ref())))
}

/// Returns `true` iff `path` exists as a plain regular file and is NOT a symlink or Windows reparse point.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_regular_non_reparse_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    meta.is_file()
}

/// Returns `true` iff `path` exists as a plain directory and is NOT a symlink or Windows reparse point.
#[cfg(windows)]
fn is_non_reparse_dir(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && meta.is_dir()
}

/// Resolves the direct target executable for portable / Inno Setup layouts and synchronous
/// `--ce-*` CLI pass-through: prefers `<root>\current\rustyfiles.exe`, then
/// `<root>\current\<same-name>`, then sibling `rustyfiles.exe` (never self-exec, never reparse).
#[cfg(windows)]
fn resolve_direct_target(me: &Path) -> Option<PathBuf> {
    let current_dir = me
        .parent()
        .map(|d| d.join("current"))
        .filter(|d| is_non_reparse_dir(d));
    let current_rusty = current_dir.as_ref().map(|d| d.join("rustyfiles.exe"));
    let current_same = current_dir
        .as_ref()
        .and_then(|d| me.file_name().map(|n| d.join(n)));
    let sibling_rusty = me.with_file_name("rustyfiles.exe");
    current_rusty
        .filter(|p| is_regular_non_reparse_file(p) && p != me)
        .or_else(|| current_same.filter(|p| is_regular_non_reparse_file(p) && p != me))
        .or_else(|| {
            (is_regular_non_reparse_file(&sibling_rusty) && sibling_rusty != me)
                .then_some(sibling_rusty)
        })
}

#[cfg(windows)]
fn main() -> ExitCode {
    unsafe {
        const EMPTY: [u16; 1] = [0];
        if SetDllDirectoryW(EMPTY.as_ptr()) == 0 || SetDefaultDllDirectories(0x0000_0800) == 0 {
            eprintln!("rustyfiles-launcher: fatal DLL search-order hardening failure");
            return ExitCode::FAILURE;
        }
    }
    let Ok(me) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let args: Vec<_> = std::env::args_os().skip(1).collect();

    // Headless `--ce-*` CLI commands run synchronously with inherited stdio and forward exit code.
    if has_ce_headless_arg(&args) {
        let Some(target) = resolve_direct_target(&me) else {
            return ExitCode::FAILURE;
        };
        return match Command::new(&target)
            .args(&args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
        {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(_) => ExitCode::FAILURE,
        };
    }

    let update = me.with_file_name("Update.exe");
    // (no console window for Update.exe: it is a console program)
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let child = if is_regular_non_reparse_file(&update) {
        Command::new(&update)
            .arg("start")
            .arg("--")
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
    } else {
        let Some(target) = resolve_direct_target(&me) else {
            return ExitCode::FAILURE;
        };
        Command::new(&target).args(&args).spawn()
    };
    match child {
        Ok(child) => {
            // the app's window may come to the front: it was the user who started this
            let _ = unsafe {
                windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(child.id())
            };
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(not(windows))]
fn main() {}

#[cfg(test)]
mod tests {
    use super::{has_ce_headless_arg, is_ce_headless_arg, is_regular_non_reparse_file};
    use std::ffi::OsStr;

    #[test]
    fn recognizes_ce_headless_flags_in_any_position() {
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-doctor"))));
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-mcp"))));
        assert!(is_ce_headless_arg(Some(OsStr::new(
            "--ce-verify-sha256=test.sha256"
        ))));
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-version"))));
        assert!(!is_ce_headless_arg(None));
        assert!(!is_ce_headless_arg(Some(OsStr::new("--pick"))));
        assert!(!is_ce_headless_arg(Some(OsStr::new(r"C:\Users"))));

        // Non-first position `--ce-*` flags must still trigger headless pass-through.
        assert!(has_ce_headless_arg(&["--json", "--ce-doctor"]));
        assert!(has_ce_headless_arg(&["--trim-cache", "--ce-doctor"]));
        assert!(has_ce_headless_arg(&["--ce-doctor", "--json"]));
        assert!(!has_ce_headless_arg(&["--pick", r"C:\Users"]));
        assert!(!has_ce_headless_arg::<&str>(&[]));
    }

    #[test]
    fn rejects_non_regular_and_symlink_targets_in_non_reparse_check() {
        let dir = std::env::temp_dir().join(format!("rf-launcher-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("rustyfiles.exe");
        std::fs::write(&real, b"bin").unwrap();

        assert!(is_regular_non_reparse_file(&real));
        assert!(!is_regular_non_reparse_file(&dir));
        assert!(!is_regular_non_reparse_file(&dir.join("missing.exe")));

        #[cfg(unix)]
        {
            let link = dir.join("link.exe");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(!is_regular_non_reparse_file(&link));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
