# AegisFiles Packaging Notes

**AegisFiles** (`byahmadammar/aegisfiles`) is an independent, unofficial crash-hardened Portable Windows x64 distribution built on the MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) engine (Copyright (c) 2026 Özer Güzel; Copyright (c) 2026 Ahmed Ammar `@byahmadammar`).

This document explains how AegisFiles packages its binaries, why internal binary names remain compatible with upstream `rustyfiles`, which binary hardening invariants are enforced in CI and release gates, and why inherited upstream packaging files are kept untouched.

---

## 1. Binary Naming Compatibility (`current\`)

AegisFiles ships six compiled Windows x64 binaries inside `current\`:

| Binary | Workspace Crate | Role in AegisFiles Portable |
|---|---|---|
| `rustyfiles.exe` | `crates/rf-app` | Main GPUI + Direct3D 11 file manager engine & headless CLI (`--ce-doctor`, `--ce-write-sha256`, `--ce-verify-sha256`, `--ce-version`) |
| `directlook.exe` | `crates/rf-app` | Spacebar Quick-Look preview companion process |
| `rustyfiles-launcher.exe` | `crates/rf-launcher` | DLL search-order hardened entry stub (`SetDllDirectoryW("")` + `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`) spawning `current\rustyfiles.exe` |
| `rustyfiles-elevated.exe` | `crates/rf-elevate` | Optional administrator helper (off by default) |
| `rustyfiles-shellguard.exe` | `crates/rf-shellguard` | Optional taskbar/shell guard (off by default) |
| `rustyfiles_dialog.dll` | `crates/rf-dialog` | Optional Open/Save COM dialog server DLL (off by default) |

### Why Upstream Binary Names Are Preserved

1. **Cross-binary lookup and process contracts**: `rustyfiles-launcher.exe`, `rustyfiles.exe`, `directlook.exe`, helper hooks, and `rf-win` utilities expect sibling binaries by their canonical upstream target names (`rustyfiles.exe`, `directlook.exe`, `rustyfiles-elevated.exe`, `rustyfiles-shellguard.exe`, `rustyfiles_dialog.dll`).
2. **Minimal upstream diff**: Keeping Cargo `[[bin]]` / `[lib]` target names aligned with `gelenmedya/rustyfiles` eliminates invasive churn across `Cargo.toml`, `build.rs`, `.rc` resource scripts, and launcher paths when rebasing or cherry-picking upstream fixes.
3. **Clear AegisFiles user-facing entrypoints**: End users interact with AegisFiles through `Launch_AegisFiles_Portable.cmd` (Portable ZIP), the `aegisfiles` CLI shim (Scoop), and the `AegisFiles` Start Menu shortcut (Scoop).

---

## 2. Scoop Packaging & Shim Mapping (`packaging/scoop/aegisfiles.json`)

The primary package-manager channel for AegisFiles is the Scoop manifest in [`packaging/scoop/aegisfiles.json`](scoop/aegisfiles.json), distributed via the `byahmadammar` Scoop bucket:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles
```

Key manifest mappings:

- **CLI shim (`aegisfiles` -> `current\rustyfiles-launcher.exe`)**:
  - `"bin": [["current\\rustyfiles-launcher.exe", "aegisfiles"]]` exposes `aegisfiles` on `PATH` while routing every launch through `rustyfiles-launcher.exe` so startup DLL search-order hardening runs before launching `current\rustyfiles.exe`.
- **Start Menu shortcut**:
  - `"shortcuts": [["current\\rustyfiles-launcher.exe", "AegisFiles"]]` creates a per-user Start Menu entry pointing at the hardened launcher.
- **Portable state persistence**:
  - `"persist": "data"` preserves `<PortableRoot>\data\` (`settings.toml`, bookmarks, tags, caches, logs, and `data\Recovery\` crash-recovery journals) across `scoop update aegisfiles` upgrades while keeping `0` Registry writes and `0` `%APPDATA%` / `%LOCALAPPDATA%` writes.
- **Hash verification & unsigned disclosure**:
  - Scoop validates the release ZIP SHA-256 against `architecture.64bit.hash` (updated from the release `.sha256` sidecar when each tagged Portable ZIP is sealed).
  - AegisFiles binaries are currently unsigned (`Authenticode: NotSigned`); HTTPS + SHA-256 verifies archive integrity against the published manifest rather than commercial Authenticode publisher identity.

---

## 3. PE `/DELAYLOAD` & Binary Hardening Invariants

Every AegisFiles Windows x64 release build enforces these binary invariants:

1. **Zero Static Media Foundation Imports (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`)**:
   - `crates/rf-app/build.rs` emits `delayimp.lib` and `/DELAYLOAD:` linker arguments for Media Foundation (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`) and non-core Win32 DLLs on **both** `rustyfiles.exe` and `directlook.exe`.
   - This guarantees clean startup on **Windows 10/11 N and KN** editions (which ship without the Media Feature Pack) instead of crashing before `main` with `0xC0000135` (`STATUS_DLL_NOT_FOUND`).
   - Enforced automatically on every CI run (`.github/workflows/ci.yml`) and release build by `scripts/verify_pe_delayload.ps1`, which inspects the PE32+ (`0x020B`) Import Directory (`IMAGE_DIRECTORY_ENTRY_IMPORT`) vs Delay-Import Directory (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`) across all 6 shipped binaries and fails closed if any binary has a direct static import of `mfplat.dll`, `mf.dll`, or `mfreadwrite.dll`.
2. **Static MSVC C Runtime (`+crt-static`)**:
   - `.cargo/config.toml` sets `-C target-feature=+crt-static` for `x86_64-pc-windows-msvc` (and `aarch64-pc-windows-msvc`), removing runtime dependence on external Visual C++ Redistributable DLLs (`vcruntime140.dll`).
3. **Startup DLL Search-Order Hardening**:
   - Executables call `SetDllDirectoryW("")` and `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` early during initialization to prevent DLL search-order hijacking from working directories.
4. **MPL-2.0 Corresponding Source Parity**:
   - Sealed Portable ZIP releases include unmodified `.crate` corresponding source archives for all shipped `MPL-2.0` Rust crates under `third_party_source/mpl-2.0/`, verified against `Cargo.lock` by `scripts/verify_license_inventory.ps1`.

---

## 4. Inherited Upstream & Legacy Packaging Files (Kept Unmodified)

To maintain a clean, auditable, minimal diff against upstream [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles), several inherited upstream packaging directories and scripts remain in the repository **unmodified** and are **not** used to build or ship AegisFiles Portable releases:

| Path | Upstream Role | AegisFiles Status |
|---|---|---|
| `packaging/msix/` (and `scripts/msix-pack.ps1`) | Official upstream Microsoft Store MSIX package manifest (`AppxManifest.xml`) and tile assets | **Unused in AegisFiles.** Kept unmodified to avoid merge conflicts when syncing with upstream `gelenmedya/rustyfiles`. AegisFiles does not publish Store/MSIX packages. |
| `packaging/linux/` | Upstream AppImage, `.deb`, `.rpm`, desktop entry, and spec scripts | **Unused in AegisFiles releases.** Kept unmodified for minimal upstream diff while `.github/workflows/ci.yml` keeps `check-linux` (`rf-linux`) intact. |
| `scripts/install.ps1` | Upstream per-user non-portable installer (`%LOCALAPPDATA%\Programs\rustyfiles`, optional HKCU `-Default` takeover) | **Unused in AegisFiles Portable.** AegisFiles strictly targets zero-Registry / zero-`AppData` Portable execution (`Launch_AegisFiles_Portable.cmd` + `.portable` or Scoop). Retained unmodified for minimal upstream diff. |
| `packaging/inno/rustyfiles-ce.iss` | Legacy experimental per-user Inno Setup script from early CE work | **Reference only; not part of the Portable ZIP or Scoop release channel.** |
| `.github/workflows/{badges,cache,moderate,release,sign-test,virustotal}.yml` | Inherited upstream automation, signing, badge, and external upload workflows | **Intentionally disabled (fail-closed stubs: `permissions: {}`, `if: ${{ false }}`).** Preserved as disabled stubs so upstream merges remain transparent and accidental external releases or uploads cannot occur. |
