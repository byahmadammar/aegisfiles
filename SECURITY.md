# Security Policy (`RustyFiles Community Enhanced`)

> **Important Scope Notice**  
> This document applies to **RustyFiles Community Enhanced (`rustyfiles-ce`)**, an independent, unofficial MIT-licensed fork of [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (`v1.3.1`, Copyright (c) 2026 Özer Güzel).  
> Do **not** submit fork-specific issues or custom binary reports to the upstream maintainer unless you have reproduced the vulnerability on an unmodified official release of `gelenmedya/rustyfiles`.

---

## 1. Supported Versions & Release Classification

| Version / Branch | Classification | Notes |
|---|---|---|
| `v1.3.1-ce.1` (`ce-v1.3.1-stable`) | **GitHub Stable Release (Hardened Portable Edition — v1.3.1-ce.1)** | Built on official upstream `v1.3.1` (`cf1e6f4d`) + safe `1.3.2` fixes (incl. PR #4236 unreadable `tags.json` & `fd9e88c1` pipe owner-SID verification), handle-bound streaming `.sha256` sidecar verifier (`--ce-write-sha256` / `--ce-verify-sha256`), Smart Arabic Search normalization, Portable Health Doctor & reparse-safe cache trim (`--ce-doctor`), dynamic Windows N/KN Media Foundation delay-load verification, and Portable privacy isolation (`Authenticode: NotSigned`) |
| `v1.3.0-ce.2` (`ce-1.3.0-beta.2` / `ce-stable-development`) | **Superseded Pre-release** | Earlier `v1.3.0`-based Portable Beta 2; superseded by `v1.3.1-ce.1` |
| `v1.3.0-ce.1` (published `ce-1.3.0-beta.1`) | **Superseded Beta** | Earlier portable beta |
| `v1.2.2-ce.1` (`community-enhanced`) | **Historical Baseline** | Earlier `v1.2.2` baseline |
| Older / unverified commits | Unsupported | Rebuild from audited source with `--locked --offline` |

### Update & Workflow Policy

- **Manual opt-in updates only**: `auto_update = false` by default. Manual checks parse CE SemVer (`1.3.1-ce.x` / `1.3.0-ce.x` / `ce-*-beta.x`) strictly, reject malformed tags/leading zeros, and never silently download or execute unsigned binaries. **HTTPS plus SHA-256 verifies transport and archive integrity against a manifest, not cryptographic publisher Authenticode identity.**
- **Inherited upstream publishing workflows are disabled**: Upstream release, WinGet, SignPath, VirusTotal upload, Linux package upload, badge force-push, and automated issue workflows are fail-closed in `.github/workflows/`.

---

## 2. Reporting a Vulnerability

1. **Report Privately**: Use GitHub's **Private Vulnerability Reporting** (`Security › Advisories › Report a vulnerability`) on [`byahmadammar/rustyfiles-ce`](https://github.com/byahmadammar/rustyfiles-ce/security/advisories/new) rather than opening a public issue with exploit details.
2. **Upstream Overlap**: If the issue also affects unmodified upstream [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles), report it privately to [`gelenmedya/rustyfiles/security/advisories/new`](https://github.com/gelenmedya/rustyfiles/security/advisories/new) for coordinated remediation.
3. **Include Reproducible Evidence**:
   - Exact source commit / build provenance from `BUILD_MANIFEST.json` or `rustyfiles.exe --ce-version`.
   - Minimal reproduction steps using **synthetic data inside Windows Sandbox** or a disposable VM.

---

## 3. Security & Data-Integrity Architecture

### Least Privilege, Opt-In Integrations & Portable Isolation
- The main UI (`rustyfiles.exe`) and previewer (`directlook.exe`) run under a **standard user token**.
- Optional high-impact integrations — **Ferry** LAN sharing, **Default File Manager** takeover, **Open/Save Dialog** COM registration, **Shell Dock**, **`Seer`** IPC, **USB stop hotkey**, **browser bookmark search**, **remote add-on/theme catalogues**, and the **Administrator Helper** task — are **off by default**.
- **Portable Mode (`.portable`)**: Stores application-owned state under `<PortableRoot>\data\` and recovery journals under `<PortableRoot>\data\Recovery\` without auto-importing `%APPDATA%\rustyfiles`, `%LOCALAPPDATA%\rustyfiles`, `%LOCALAPPDATA%\RustyFilesCE`, or sibling Portable profiles.

### Recovery, Ownership & Archive Safety
- **Transactional Batch Rename (`.rnj` v2)**: Tracks durable transaction IDs, original/temp/final paths, file identity, and `R_HOLD` state for cyclic swaps; probes paths without conflating access errors with `NotFound`; preserves legacy v1 records and ambiguous journals.
- **Copy/Move Journals (`.jrn`)**: Strictly validates `B`/`P`/arity/ordering/CRC32/staging structure before recovery and never silently discards failed or ambiguous journals.
- **Exact Copy Undo Ownership**: Tracks published artifacts directly from the copy worker (identity, size, mtime, optional SHA-256, `created_dir`, `overwrote_existing`); verifies exact open handles before moving to Windows Recycle Bin and never silently falls back to permanent deletion.
- **Archive Extraction (`.rfpart` / `.rfaside`)**: Binds overwrite approval to target file identity, writes CRC32-protected `.rfaside.rec` records before clearing `READONLY`, preserves `READONLY`/`HIDDEN` bitmasks, uses non-replacing publish/rollback renames, surfaces startup recovery prompts, and scopes ADS/metadata warnings per extraction job.
- **Bounded Shutdown Flush**: Active journals coordinate bounded durable sync barriers during exit and surface unresolved flush failures.
- **Handle-Bound Streaming `.sha256` Verifier (`rf-archive::checksum`)**: Opens targets with `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points/symlinks, verifies pre-/post-read `BY_HANDLE_FILE_INFORMATION` `{vol, index, size, mtime}` on the same open handle, and rejects traversal (`../`), drive/UNC/ADS paths, reserved device names, trailing dots/spaces, and case-folded duplicates in `.sha256` manifests.
- **Reparse-Safe Portable Health Doctor (`--ce-doctor [--json] [--trim-cache]`)**: Inspects isolation, unresolved recovery records, read-only configs, Everything IPC health, and Media Foundation availability; cache trimming refuses to descend into or delete any reparse point/junction and never touches `Recovery\`, configs, or `backups\`.
- **Named Pipe Client Owner-SID Verification (`fd9e88c1`)**: Verifies the serving process owner SID before sending messages to single-instance/handover/dock Named Pipes, preventing cross-account pipe spoofing alongside CE's explicit server DACLs and `rustyfiles-ce-*` namespaces.

### Remote Privacy, Path Guards & Binary Hardening
- Remote **Move** defaults to Copy-only (preserving local sources with explicit Arabic/English notice); uploads stream directly from open handles without global `%TEMP%` full-content staging; embedded URL credentials (including special characters in slash-only authority boundaries) are redacted from error messages and debug output.
- SFTP uses atomic `CREATE | EXCLUDE` staging + non-clobbering rename. Standard WinINet FTP stages to `.rfstage-*.part` and checks remote existence before and after upload prior to `RNFR`/`RNTO` rename; see Residual Risks below for RFC 959's narrow protocol-level TOCTOU window.
- Local path/theme validators check lexical syntax first (rejecting UNC, extended UNC, device, and relative paths), drive types, and reparse points.
- Communicates with user-installed external `Everything` strictly via local `WM_COPYDATA` IPC (`0` bundled Everything files), verifies single-signer Authenticode & `(HWND, PID, creation_time)` binding, authorizes candidate paths under the caller token, and falls back conservatively on incomplete coverage or enumeration/metadata errors.
- Enforces `SetDllDirectoryW("")` + `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` at startup across executables, delays Media Foundation OS DLL imports (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`), links the MSVC CRT statically (`+crt-static`), and uses explicit Named Pipe security descriptors.

---

## 4. Known Residual Risks & Verification Boundaries

No software can guarantee 100% security or zero risk of data loss. Reviewers and users should note:

1. **Unsigned Executables (`Authenticode: NotSigned`)**: Community builds carry **no commercial Authenticode signature**. Windows SmartScreen may warn about an unknown publisher. **HTTPS plus `SHA256.txt` verifies archive integrity against the published checksum, not cryptographic publisher identity.** Verify digests or compile from audited `--locked --offline` source. Never disable Microsoft Defender, SmartScreen, or UAC.
2. **RFC 959 FTP Protocol-Level `RNFR`/`RNTO` TOCTOU Window**: Plain RFC 959 FTP lacks a guaranteed server-side atomic no-replace rename primitive. Under concurrent writers targeting the exact same remote filename, a narrow protocol-level TOCTOU window remains between existence check and `RNFR`/`RNTO`. Prefer **SFTP (`CREATE | EXCLUDE`)** or exclusive single-writer destination directories when strict non-replacement is required.
3. **Normal Windows OS-Level Execution Metadata**: This project does **not** claim an "absolute zero OS footprint." Windows naturally records standard execution metadata outside application control (including `Prefetch`, `Explorer` shell caches, Defender/AMSI scans, DWM/GPU shader caches, and Windows Event Logs).
4. **Same-User Malware Out of Scope**: As a standard-user desktop app, RustyFiles CE cannot protect against malicious code already running under the same Windows user SID or with Administrator/kernel privileges.
5. **Archive & Media Preview Complexity**: Opening untrusted archives, PDFs, images, or media parses complex binary formats; keep Defender enabled when inspecting untrusted files.
6. **Filesystem & Verification Boundaries**: Non-NTFS volumes (`FAT32`/`exFAT`) cannot store NTFS `$DATA` Alternate Data Streams or `Zone.Identifier`. Automated testing runs inside an offline, single-volume Windows 11 x64 Sandbox using synthetic data only (including dirty-journal stress testing and simulated Windows N/KN Media-Foundation-absent launch checks). Physical multi-disk / removable-media power-loss tests, real-machine installer / reboot `ShellGuard` lifecycles, physical `3840 × 2160` 4K profiling, Standard-User-to-Elevated-Everything UIPI, and live unmodified upstream coexistence remain outside the single-volume Sandbox harness. Always verify exact tested commit provenance and counts in `BUILD_MANIFEST.json`.
