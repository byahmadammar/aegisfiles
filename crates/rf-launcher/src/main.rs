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

/// Whether the first argument requests a headless AegisFiles `--ce-*` CLI command
/// (e.g. `--ce-doctor`, `--ce-mcp`, `--ce-verify-sha256=...`, `--ce-version`) that must run
/// synchronously with inherited stdio and forward its exit code.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_ce_headless_arg(first: Option<&OsStr>) -> bool {
    first
        .and_then(OsStr::to_str)
        .is_some_and(|s| s.starts_with("--ce-"))
}

/// Resolves the direct target executable for portable / Inno Setup layouts and synchronous
/// `--ce-*` CLI pass-through: prefers `<root>\current\rustyfiles.exe`, then
/// `<root>\current\<same-name>`, then sibling `rustyfiles.exe` (never self-exec).
#[cfg(windows)]
fn resolve_direct_target(me: &Path) -> Option<PathBuf> {
    let current_dir = me.parent().map(|d| d.join("current"));
    let current_rusty = current_dir.as_ref().map(|d| d.join("rustyfiles.exe"));
    let current_same = current_dir
        .as_ref()
        .and_then(|d| me.file_name().map(|n| d.join(n)));
    let sibling_rusty = me.with_file_name("rustyfiles.exe");
    current_rusty
        .filter(|p| p.is_file() && p != me)
        .or_else(|| current_same.filter(|p| p.is_file() && p != me))
        .or_else(|| (sibling_rusty.is_file() && sibling_rusty != me).then_some(sibling_rusty))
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
    if is_ce_headless_arg(args.first().map(|a| a.as_os_str())) {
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
    let child = if update.is_file() {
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
    use super::is_ce_headless_arg;
    use std::ffi::OsStr;

    #[test]
    fn recognizes_ce_headless_flags_only() {
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-doctor"))));
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-mcp"))));
        assert!(is_ce_headless_arg(Some(OsStr::new(
            "--ce-verify-sha256=test.sha256"
        ))));
        assert!(is_ce_headless_arg(Some(OsStr::new("--ce-version"))));
        assert!(!is_ce_headless_arg(None));
        assert!(!is_ce_headless_arg(Some(OsStr::new("--pick"))));
        assert!(!is_ce_headless_arg(Some(OsStr::new(r"C:\Users"))));
    }
}
