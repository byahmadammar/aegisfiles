# Security Policy (`AegisFiles`)

> **Important Scope & Upstream Attribution Notice**  
> This document applies to **AegisFiles** (`byahmadammar/aegisfiles`), an independent, unofficial MIT-licensed crash-hardened Portable distribution built on [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (`v1.3.1`, Copyright (c) 2026 Özer Güzel; Copyright (c) 2026 Ahmed Ammar `@byahmadammar`).  
> Do **not** submit AegisFiles-specific issues or custom Portable binary reports to the upstream maintainer unless you have reproduced the vulnerability on an unmodified official release of `gelenmedya/rustyfiles`.

---

## 1. Supported Versions & Release Classification

| Version / Branch | Classification | Notes |
|---|---|---|
| `v1.3.3` (`main`) | **GitHub Stable Release (`AegisFiles v1.3.3` — Hardened Portable Edition)** | Built on official upstream `gelenmedya/rustyfiles` with built-in zero-footprint `aegis-native` & `graphite` themes (9-surface WCAG AA+/AAA audit across all 16 first-party themes), URI/SSRF/`%2e%2e` traversal & `ShellExecuteExW` dangerous-scheme/UNC blocking, BiDi/control-char dialog sanitization, UTF-8 pairing-code fix, surgical `v1.3.2`–`v1.3.4` crash/security/RTL fixes, strictly read-only MCP stdio server (`--ce-mcp`), handle-bound streaming `.sha256` sidecar verifier, and SACL-audited Portable isolation (`Authenticode: NotSigned`) |
| `v1.3.2` & older | Unsupported | Always upgrade to the latest release or rebuild from audited source with `--locked --offline` |

### Update & Workflow Policy

- **Manual opt-in updates only**: `auto_update = false` by default. Manual checks never silently download or execute unsigned binaries. **HTTPS plus SHA-256 verifies transport and archive integrity against the published checksum manifest, not cryptographic publisher Authenticode identity.**
- **Read-only CI, fork-safe Portable release workflow & fail-closed upstream stubs**: `.github/workflows/ci.yml` runs automatically on `main` pushes and pull requests under least-privilege `permissions: contents: read` (`persist-credentials: false`, SHA-pinned actions). `.github/workflows/portable-release.yml` publishes only the locked x64 Portable ZIP and SHA-256 manifests to `byahmadammar/aegisfiles` GitHub Releases on `v*.*.*` tags. Inherited upstream publishing workflows (WinGet, SignPath, VirusTotal upload, Linux package upload, badge force-push, moderation, cache warming) remain fail-closed (`permissions: {}`, `if: ${{ false }}`).

### Release Verification Procedure

1. **Verify Release Archive (`.sha256`):**
   ```powershell
   $expected = (Get-Content .\AegisFiles-v1.3.3-win-x64-Portable.zip.sha256).Split(' ')[0].Trim().ToLowerInvariant()
   $actual = (Get-FileHash .\AegisFiles-v1.3.3-win-x64-Portable.zip -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($actual -ne $expected) { throw "SHA-256 mismatch: $actual != $expected" }
   ```
2. **Verify Internal Files (`SHA256.txt` & `--ce-verify-sha256`):** After extraction, verify every file listed in `SHA256.txt` (via PowerShell `Get-FileHash` or `current\rustyfiles-launcher.exe --ce-verify-sha256=SHA256.txt`) and cross-check commit provenance in `BUILD_MANIFEST.json`.
3. **Optional Local SBOM & License Audit:** Run `scripts/verify_license_inventory.ps1 -OutSbom SBOM.cdx.json` against a locked checkout to generate a CycloneDX 1.5 dependency inventory and verify `Cargo.lock` crate parity.

---

## 2. Reporting a Vulnerability

1. **Report Privately**: Use GitHub's **Private Vulnerability Reporting** (`Security › Advisories › Report a vulnerability`) on [`byahmadammar/aegisfiles`](https://github.com/byahmadammar/aegisfiles/security/advisories/new) rather than opening a public issue with exploit details.
2. **Upstream Overlap**: If the issue also affects unmodified upstream [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles), report it privately to [`gelenmedya/rustyfiles/security/advisories/new`](https://github.com/gelenmedya/rustyfiles/security/advisories/new) for coordinated remediation.
3. **Include Reproducible Evidence**:
   - Exact source commit / build provenance from `BUILD_MANIFEST.json` or `current\rustyfiles.exe --ce-version`.
   - Minimal reproduction steps using **synthetic data inside Windows Sandbox** or a disposable VM.

---

## 3. Security & Data-Integrity Architecture

### Least Privilege, Opt-In Integrations & Portable Isolation
- The main application (`current\rustyfiles.exe`) and previewer (`current\directlook.exe`) run under a **standard user token**.
- Optional high-impact integrations — **Ferry** LAN sharing, **Default File Manager** takeover, **Open/Save Dialog** COM registration, **Shell Dock**, **`Seer`** IPC, **USB stop hotkey**, **browser bookmark search**, **remote add-on/theme catalogues**, and the **Administrator Helper** task — are **off by default**.
- **Portable Mode (`.portable`)**: Launched via `Launch_AegisFiles_Portable.cmd`, stores application-owned state under `<PortableRoot>\data\` and recovery journals under `<PortableRoot>\data\Recovery\` without auto-importing `%APPDATA%\rustyfiles`, `%LOCALAPPDATA%\rustyfiles`, `%LOCALAPPDATA%\RustyFilesCE`, or sibling Portable profiles.

### Recovery, Ownership & Archive Safety
- **Transactional Batch Rename (`.rnj` v2)**: Tracks durable transaction IDs, original/temp/final paths, file identity, and `R_HOLD` state for cyclic swaps; probes paths without conflating access errors with `NotFound`; preserves legacy v1 records and ambiguous journals.
- **Copy/Move Journals (`.jrn`)**: Strictly validates `B`/`P`/arity/ordering/CRC32/staging structure before recovery and never silently discards failed or ambiguous journals.
- **Exact Copy Undo Ownership**: Tracks published artifacts directly from the copy worker (identity, size, mtime, optional SHA-256, `created_dir`, `overwrote_existing`); verifies exact open handles before moving to Windows Recycle Bin and never silently falls back to permanent deletion.
- **Archive Extraction (`.rfpart` / `.rfaside`)**: Binds overwrite approval to target file identity, writes CRC32-protected `.rfaside.rec` records before clearing `READONLY`, preserves `READONLY`/`HIDDEN` bitmasks, uses non-replacing publish/rollback renames, surfaces startup recovery prompts, and scopes ADS/metadata warnings per extraction job.
- **Bounded Shutdown Flush**: Active journals coordinate bounded durable sync barriers during exit and surface unresolved flush failures.
- **Handle-Bound Streaming `.sha256` Verifier (`rf-archive::checksum`)**: Opens targets with `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points/symlinks, verifies pre-/post-read `BY_HANDLE_FILE_INFORMATION` `{vol, index, size, mtime}` on the same open handle, performs constant-time digest comparison, and rejects traversal (`../`), drive/UNC/ADS paths, reserved device names (`CONIN$`, `CONOUT$`, `NUL`, etc.), trailing dots/spaces, and case-folded duplicates in `.sha256` manifests.
- **Reparse-Safe Portable Health Doctor (`--ce-doctor [--json] [--trim-cache]`)**: Inspects isolation, unresolved recovery records, read-only configs, Everything IPC health, and Media Foundation availability; cache trimming refuses to descend into or delete any reparse point/junction and never touches `Recovery\`, configs, or `backups\`.
- **Named Pipe Client Owner-SID Verification (`fd9e88c1`)**: Verifies the serving process owner SID before sending messages to single-instance/handover/dock Named Pipes, preventing cross-account pipe spoofing alongside explicit server DACLs.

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
3. **Normal Windows OS-Level Execution Metadata**: "Zero-footprint Portable" means zero application-initiated Registry/COM registrations and zero `%APPDATA%` / `%LOCALAPPDATA%` profile writes. Windows naturally records standard OS execution metadata outside application control (including `Prefetch`, `Explorer` shell caches, Defender/AMSI scans, DWM/GPU shader caches, and Windows Event Logs).
4. **Same-User Malware Out of Scope**: As a standard-user desktop app, AegisFiles cannot protect against malicious code already running under the same Windows user SID or with Administrator/kernel privileges.
5. **Archive & Media Preview Complexity**: Opening untrusted archives, PDFs, images, or media parses complex binary formats; keep Microsoft Defender enabled when inspecting untrusted files.
6. **Filesystem & Verification Boundaries**: Non-NTFS volumes (`FAT32`/`exFAT`) cannot store NTFS `$DATA` Alternate Data Streams or `Zone.Identifier`. Automated testing runs inside an offline, single-volume Windows 11 x64 Sandbox using synthetic data only (including dirty-journal stress testing and dynamic Windows N/KN Media-Foundation-absent launch checks). Always verify exact tested commit provenance and counts in `BUILD_MANIFEST.json`.
