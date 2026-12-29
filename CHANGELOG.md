# Changelog — AegisFiles

All notable security, data-integrity, privacy, search, localization, and usability changes in **AegisFiles** (standalone hardened Portable distribution built on [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles)) are documented in this file.

---

## [1.3.3] - 2026-12-29

Hardened Portable release for **AegisFiles `v1.3.3`** (`byahmadammar/aegisfiles`), built on MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (Copyright (c) 2026 Özer Güzel) alongside Ahmed Ammar (`@byahmadammar`). Ships built-in zero-footprint **Windows 11 Light** (`aegis-native`) and **Aegis Graphite Dark** (`graphite`) themes, enforces a 9-surface WCAG AA+/AAA contrast audit across all 16 first-party themes, replaces the legacy Three.js bloom splash with a deterministic Canvas2D brand lockup (`-78%` combined asset size), lands comprehensive URI/SSRF/`ShellExecuteExW`/BiDi/UTF-8 red-team security hardening, and adds a fork-safe Portable release workflow.

### Built-In Aegis Native Themes, 9-Surface WCAG Audit & Anti-Slop Brand Splash
- **Zero-Footprint Compiled Themes (`crates/rf-app/src/themes.rs`, `themes/aegis-native/theme.toml`, `themes/graphite/theme.toml`)**:
  - Compiled **Windows 11 Light** (`aegis-native`: `#F6F8FB` chrome, `#FFFFFF` cards, `#0067C0` accent; primary `#0F172A` `>= 16.78:1`, secondary `#3E4C5E` `>= 8.22:1`, tertiary `#556478` `>= 5.67:1`) and **Aegis Graphite Dark** (`graphite`: `#111318` canvas, `#181B22` elevated surfaces, `#3B82F6` Aegis Blue accent; primary `#F1F5F9` `>= 15.73:1`, secondary `#B4C0D0` `>= 9.35:1`, tertiary `#8D9BB0` `>= 6.11:1`) directly into `rf-app` for offline `.portable` availability while keeping the Windows 11 Explorer workspace geometry and Mica/Fluent layout intact.
  - Added complete English (`_source.json`, `en-GB.json`, `i18n_en.rs`) and Arabic (`ar.json`) localization strings for the built-in themes and UI security indicators.
- **9-Surface WCAG AA+/AAA Audit Across All 16 First-Party Themes (`themes/*/theme.toml`, `themes.json`, `crates/rf-app/src/themes.rs`)**:
  - Audited all 32 dark/light variants across 9 rendered surfaces, remediated sub-`4.5:1` `[dark].text_tertiary` contrast across 12 first-party dark themes (`carbon`, `charcoal`, `espresso`, `fjord`, `ink`, `obsidian`, `onyx`, `paper`, `sage`, `smoke`, `storm`, `vampire`), refreshed SHA-256 digests in `themes.json`, and enforced automated contrast regression tests (`>= 7.0:1` primary ink, `>= 4.5:1` secondary/tertiary/accent-button ink).
- **Self-Contained Canvas2D Brand Splash (`tools/splash/scene.html`, `tools/splash/make_splash.py`, `crates/rf-app/assets/splash.{webp,gif}`)**:
  - Replaced the legacy Three.js `UnrealBloomPass` neon-orange splash with a deterministic, offline HTML5 Canvas2D AegisFiles Native lockup (`#111318` / `#181B22` / `#3B82F6`, `v1.3.3` badge), reducing combined `splash.webp` + `splash.gif` size from `2,135 KB` to `478 KB` (`-78%`) and showcasing `docs/screenshots/08_aegis_native_splash_v133.png`.

### Red-Team URI, `ShellExecuteExW`, BiDi & UTF-8 Security Hardening
- **Remote Theme URI, SSRF & `%2e%2e` Traversal Guard (`crates/rf-app/src/themes_market.rs`)**:
  - Enforced strict HTTPS repository prefix and suffix allowlisting (`is_trusted_remote_theme_manifest_url`, `is_trusted_remote_theme_file_url`) in `fetch_list` and `install_in` prior to network I/O or temporary file allocation, blocking plaintext `http://`, arbitrary SSRF hosts, local/UNC path smuggling (`C:\...`, `\\host\share`), and percent-encoded traversal (`%2e%2e`, `%2f`, `%5c`).
- **`ShellExecuteExW` Dangerous-Scheme & Remote UNC Execution Blocking (`bookmarks_bar.rs`, `look/viewers/{rtl_markdown.rs,text.rs}`, `quick_search.rs`, `addons_page.rs`, `bench_view.rs`)**:
  - Blocked dangerous URI schemes (`ms-msdt:`, `search-ms:`, `ms-appinstaller:`, `ms-word:`, `javascript:`, `vbscript:`, `data:`, `mhtml:`) across DirectLook (`open_link`) and UI link handlers, restricted non-path bookmarks and external manifest links strictly to `safe_external_web_url` (`https://`/`http://`), and blocked direct execution of remote UNC SMB file targets from imported Netscape `bookmarks.html` files.
- **Dialog-Wide BiDi Trojan-Source & Control-Character Sanitization (`rtl.rs`, `conflict_dialog.rs`, `archive_dialog.rs`, `hash_panel.rs`, `command_palette.rs`, `prompt.rs`, `tc_confirm.rs`, `status_center.rs`, `transfer_view.rs`, `properties_view.rs`)**:
  - Added `sanitize_filename_controls`, `display_path`, `sanitize_single_line_display`, `sanitize_multiline_display`, `is_blocked_dangerous_uri_scheme`, and `safe_external_web_url`, neutralizing BiDi overrides/isolates (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+061C`, `U+200F`), deprecated annotation controls (`U+206A..=U+206F`, `U+FFF9..=U+FFFB`, `U+FEFF`), and NUL/C0/C1/ANSI/LS/PS characters while preserving Persian ZWNJ (`U+200C`) and emoji ZWJ (`U+200D`).
  - Added explicit `[!BiDi]` spoofing warnings across file dialogs/bookmarks/Ferry transfers, blocked reserved Windows device names (`CON`, `NUL`, `LPT1`, etc.) in `archive_dialog::check`, hardened `command_palette::as_path` against `"::"` false path detection, and guarded `status_center::short_name(.., 0)` against underflow.
- **UTF-8 Pairing-Code Boundary Fix (`crates/rf-app/src/ferry.rs`)**:
  - Replaced raw byte-index slicing (`&code[..3.min(code.len())]`) with Unicode scalar boundary splitting (`char_indices().nth(3)`), eliminating non-ASCII UTF-8 boundary panics and sanitizing unauthenticated LAN peer names and filenames.

### Release Engineering & Versioning
- **Fork-Safe Portable Release Workflow (`.github/workflows/portable-release.yml`)**:
  - Added a least-privilege, SHA-pinned Windows x64 Portable release workflow triggered strictly on `v*.*.*` tags and `workflow_dispatch` — with zero upstream WinGet/SignPath/VirusTotal/Linux side effects (leaving `.github/workflows/release.yml` fail-closed and untouched) and publishing exclusively to `byahmadammar/aegisfiles` GitHub Releases (`AegisFiles-v${VERSION}-win-x64-Portable.zip`, `.zip.sha256`, and `SHA256SUMS.txt`).
- **Workspace & Runtime Version Bump (`1.3.2` -> `1.3.3`)**:
  - Updated `[workspace.package] version` in `Cargo.toml`, internal workspace entries in `Cargo.lock` (`0` external crate changes), and `CE_APP_VERSION` in `crates/rf-app/src/{installer.rs,linux_stubs.rs}` (`"1.3.3"`).

---

## [1.3.2] - 2026-12-25

Hardened Portable release for **AegisFiles `v1.3.2`** (`byahmadammar/aegisfiles`), built on MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (Copyright (c) 2026 Özer Güzel) alongside Ahmed Ammar (`@byahmadammar`). Integrates 11 surgical security, crash-safety, and RTL fixes from upstream `v1.3.2`–`v1.3.4` without invasive GPUI churn, introduces a strictly read-only MCP stdio server (`--ce-mcp`), enforces literal zero-write Portable diagnostics, and upgrades CI & Scoop packaging.

### Strictly Read-Only MCP Server & Headless Launcher (`--ce-mcp`, `--ce-doctor`)
- **Strictly Read-Only MCP Stdio Server (`crates/rf-app/src/ce_mcp.rs`)**:
  - Launches via `aegisfiles --ce-mcp` (or `current\rustyfiles.exe --ce-mcp`) with zero new crate dependencies.
  - Supports both newline-delimited JSON-RPC 2.0 and `Content-Length: N\r\n\r\n` stdio framing with a strict `16 MiB` frame cap enforced before allocation.
  - Negotiates MCP protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (default fallback `2025-11-25`).
  - Exposes ONLY 3 strictly read-only tools (`search_everything`, `ce_doctor`, `verify_sha256`), each annotated with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`. Never spawns `Everything.exe` and never mutates files, Registry, or `%APPDATA%`.
- **Literal Zero-Write Portable Health Doctor (`crates/rf-app/src/ce_doctor.rs`)**:
  - Added `collect_health_report_readonly()` using `rf_win::portable::data_dir_for` so `--ce-doctor [--json]` and MCP `ce_doctor` perform `0` directory creations or disk writes even on a freshly extracted portable folder with an empty `data\` directory.
- **Synchronous Launcher `--ce-*` Stdio Pass-Through (`crates/rf-launcher/src/main.rs`)**:
  - When invoked with any `--ce-*` flag (such as Scoop's `aegisfiles --ce-doctor --json`, `aegisfiles --ce-verify-sha256=...`, or `aegisfiles --ce-mcp`), `rustyfiles-launcher.exe` inherits stdin/stdout/stderr, waits synchronously, and forwards the exact exit code while preserving `SetDllDirectoryW("")` / `LOAD_LIBRARY_SEARCH_SYSTEM32` startup hardening.
- **Standalone Release Feed & Version (`crates/rf-app/src/installer.rs`)**:
  - Updated `CE_APP_VERSION` to `"1.3.2"` and pointed the opt-in manual update check (`auto_update = false` by default) to `byahmadammar/aegisfiles`.

### Surgical Upstream `v1.3.2`–`v1.3.4` Security, Crash & RTL Ports (`gelenmedya/rustyfiles`)
- **PDF Shell COM Crash Avoidance (`529abb241`, `crates/rf-win/src/thumbs.rs`)**: Avoids third-party PDF shell COM thumbnail handlers that can crash or destabilize the process.
- **Checked Archive Timestamps (`5be46a1c8`, `crates/rf-archive/src/{timeconv.rs,lib.rs,iso.rs}`)**: Replaces unchecked timestamp conversions with overflow-safe helpers to prevent DoS panics on untrusted or malformed archives.
- **Oversize Recycle Bin Safety (`fe8d7422c` + `535acf0d9`, `crates/rf-win/src/{fastrecycle.rs,fileops.rs}`)**: Pre-partitions items that exceed Recycle Bin capacity and guards empty passes so oversize items are never silently permanently deleted.
- **COM Context-Menu Re-Entrancy Fix (`e5062cbfc`, `crates/rf-win/src/ctxmenu.rs`)**: Releases the `SESSIONS` `RefCell` borrow before invoking external COM shell handlers.
- **Window Hide GPUI Re-Entrancy Fix (`885ad0761`, `crates/rf-win/src/window.rs`)**: Uses `SetWindowPos` with `SWP_HIDEWINDOW` to avoid synchronous `WM_SIZE` re-entrancy crashes on window hide.
- **Async STA Menu Thread Startup (`576f0eec4`, `crates/rf-win/src/sta.rs`)**: Prevents UI stalls when initializing the Win32 STA context-menu worker.
- **Sandboxie Git Status Guard (`3ce812533`, `crates/rf-win/src/git.rs`)**: Skips `git status` probing inside Sandboxie container paths.
- **Cut-Temp Sentinel Data-Loss Protection (`7095c3a45`, `crates/rf-app/src/{archive_view.rs,shell_view.rs}`)**: Uses `.rustyfiles-cut-waits` sentinel tracking to prevent premature deletion of cut archive temp files.
- **Elevated USB Confirmation & Helper Protocol v8 (`d74be9e40`, `crates/rf-elevate` + `crates/rf-app`)**: Adds an explicit confirmation `MessageBoxW` before elevated USB operations and bumps `HELPER_VERSION` (`7 -> 8`).
- **GPUI Picker Window Re-Entrancy & Render I/O Fixes (`c4cd4e2eb`, `e060e5ac9`, `2ffd60ff4`, `199522472`)**: Fixes first-frame picker window re-entrancy (`PickerWindows`), removes synchronous `is_dir()` calls during properties render, and stops background place-watcher loops cleanly on window close.
- **Arabic/RTL F2 Rename Hygiene (`88cf086a8`, `crates/rf-app/src/rtl.rs`)**: Strips invisible Unicode isolate marks (`U+2067` / `U+2069`) during F2 inline rename so filenames never acquire stray BiDi control characters.

### CI, Verification & Binary Invariants
- **Hardened Automated Read-Only CI (`.github/workflows/ci.yml`)**:
  - Enabled automatic `push` and `pull_request` verification targeting `main` (plus `workflow_dispatch`) under strict top-level `permissions: contents: read`, PR-scoped `concurrency`, and SHA-pinned GitHub Actions (`actions/checkout`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`).
  - Runs safe, zero-Registry / zero-GUI `--locked` unit test suites on `windows-latest` across `rf-core`, `rf-archive`, `rf-startup`, `rf-convert`, `rf-shellguard`, `rf-elevate`, scoped `rf-win` modules (`portable::`, `everything::`, `fastcopy::`, `ownfolder::`), and scoped `rf-app` modules (`ce_doctor::`, `ce_mcp::`, `rtl::`, `installer::`, `bookmarks::`, `archive_view::`, `shell_view::`).
  - Compiles full workspace test binaries (`cargo test --workspace --locked --no-run`), builds all locked x64 release binaries (`rf-app`, `rf-dialog`, `rf-shellguard`, `rf-elevate`, `rf-launcher`), and runs `scripts/verify_pe_delayload.ps1` to enforce `0` static `mfplat.dll` / `mf.dll` / `mfreadwrite.dll` imports.
  - Preserves `check-linux` (`rf-linux` check & test) and informational `check-linux-app`, while keeping inherited upstream publishing/signing/VirusTotal/badge workflow stubs fail-closed and disabled.

### Governance & Packaging Hygiene
- **Workspace Version Bump (`Cargo.toml`)**: Bumped `[workspace.package] version` from `1.3.1` to `1.3.2` with zero unapproved dependency or `[patch.crates-io]` changes.
- **AegisFiles Issue & PR Templates**: Updated `.github/ISSUE_TEMPLATE/bug_report.yml` and `.github/pull_request_template.md` for AegisFiles Portable diagnostics (`--ce-version`, `--ce-doctor --json`, Windows Sandbox verification, PII redaction, and upstream attribution), and added `.github/ISSUE_TEMPLATE/feature_request.yml`.
- **Packaging Documentation (`packaging/PACKAGING_NOTES.md`)**: Documented AegisFiles binary-naming compatibility (`current\rustyfiles*.exe` / `directlook.exe` / `rustyfiles_dialog.dll`), the Scoop `aegisfiles` shim mapping to `current\rustyfiles-launcher.exe`, PE `/DELAYLOAD` and static CRT invariants, and why inherited upstream files (`packaging/msix/`, `packaging/linux/`, `scripts/install.ps1`) remain unmodified for minimal upstream merge diffs.
- **Scoop Manifest (`packaging/scoop/aegisfiles.json`)**: Updated version, release ZIP URL, and `extract_dir` to `1.3.2` (`AegisFiles-v1.3.2-win-x64-Portable.zip` / `AegisFiles-v1.3.2-Portable`); final SHA-256 digest is stamped when the release ZIP is sealed.

---

## [v1.3.1] — 2026-12-21 — AegisFiles v1.3.1 (Standalone Hardened Portable Release)

- **Standalone Flagship Launch (`byahmadammar/aegisfiles`)**: Packaged the verified `df0f81d00c74e5818a016da920c8628f7d57911c` (`tree 3f5a4363225a8a40bf05c7b2a4778b5d27d2bacd`) release binaries byte-for-byte as **`AegisFiles-v1.3.1-win-x64-Portable.zip`** with `Launch_AegisFiles_Portable.cmd`, dual-copyright MIT `LICENSE` (`Özer Güzel / gelenmedya` & `Ahmed Ammar / @byahmadammar`), `14/14` bundled MPL-2.0 `.crate` corresponding sources, `34/34` `SHA256.txt` verification, `0` PII, and Microsoft Defender `exit 0`.

---

## [v1.3.1-ce.1] — 2026-12-19 — Hardened Stable Portable Baseline (`df0f81d0`)

Unsigned Windows x64 **Hardened Stable Portable Edition** rebased directly onto official upstream **`gelenmedya/rustyfiles` `v1.3.1`** (`cf1e6f4d2c095ae1126db73103535cc452da8bcd`). Exact tested commit/tree SHA, binary digests, `rustc` version, `Cargo.lock` SHA-256, and dynamic license inventory counts are recorded in `BUILD_MANIFEST.json` and `SHA256.txt`.

### Rebase onto Official Upstream `v1.3.1` (`cf1e6f4d`)
- **Upstream Fixes & Features Included**:
  - New workspace crate `rf-startup` (total `Cargo.lock` packages: `1065`; upstream `v1.3.0` had `1066` before removing duplicate `typed-path@0.12.4` and `zip@8.6.0` and adding `rf-startup@1.3.1`).
  - Reserved Windows device-name rename guards (`CONIN$`, `COM¹`, etc.), RTL search folding optimization (`shared folding`), rename box isolate-mark preservation, `search-ms` single decoding, pre-1970 date handling, broken iCal feed panic fix, symlink-safe settings handling, tag tracking across folder renames, elevated `Win+Shift+S` snip support, `Ctrl+Shift+Esc` HyperTask integration, Dock taskbar pin preservation, and updated translations across all 47 languages.
  - Built-in interface font **Inal Sans** (`Cal Sans UI 1.500`, `SIL OFL 1.1`, documented in `THIRD_PARTY_NOTICES.md`).
  - Merged upstream `v1.3.1` CI check (`check-linux-app`, `continue-on-error: true`) into manual opt-in read-only `.github/workflows/ci.yml` while keeping `.github/workflows/release.yml` fail-closed (`permissions: {}`, `if: ${{ false }}`).

### Three New CE Features in `v1.3.1-ce.1`
1. **Handle-Bound Streaming `SHA-256` / `CRC32` & Traversal-Safe `.sha256` Sidecar Verifier (`crates/rf-archive/src/checksum.rs`)**:
   - Fixed 64 KiB streaming FIPS 180-4 SHA-256 + `crc32fast` CRC32 (`O(1)` memory on multi-GB files) with zero new dependencies.
   - Pre-/post-read `BY_HANDLE_FILE_INFORMATION` mutation guard on the same open handle, rejecting reparse points, symlinks, `../` traversal, drive/UNC/ADS paths, reserved device names, trailing dots/spaces, and duplicate case-folded manifest entries.
   - Headless CLI: `--ce-write-sha256=<path>` and `--ce-verify-sha256=<sidecar_path>`.
2. **Smart Arabic Search Normalization (`rf-core::entry`, `rf-win::{everything,search}`)**:
   - Normalizes Arabic hamza variants (`أ/إ/آ/ٱ -> ا`), `ة <-> ه`, `ى/ی <-> ي`, `ک <-> ك`, tatweel (`ـ`), and Arabic diacritics/combining marks (`\u{0610}..=\u{061A}`, `\u{064B}..=\u{065F}`, `\u{0670}`, `\u{06D6}..=\u{06ED}`) across BOTH `Everything` IPC (dynamic PCRE `regex:` token expansion) and Native search fallback without altering strict non-Arabic `fold_case` behavior (e.g., Turkish `Şeker`/`sek`).
3. **Portable Health Doctor & Reparse-Safe Transient Cache Trim (`crates/rf-app/src/ce_doctor.rs`)**:
   - Reports Portable isolation, unresolved `Recovery\` counts, read-only config integrity, live `Everything` IPC health/latency (`probe_ipc_health`), Windows N/KN Media Foundation availability (`n_kn_fallback_active`), and transient cache size.
   - Selectively trims only `thumbs`, `thumbcache`, `cache`, and rotated `*.log.old` / `*.old.log` files while strictly refusing reparse points/junctions and preserving `Recovery\`, configs, and `backups\`.
   - Available via Settings UI (*"Portable Health Doctor"* / `فاحص صحة النسخة المحمولة`) and headless CLI: `--ce-doctor [--json] [--trim-cache]` / `--ce-doctor-json`.

### Selected Safe Upstream `1.3.2` Fixes Integrated
- **`776c2293` / PR #4236**: Unreadable `tags.json` protection combined with CE's unloaded-locked-file guard and `backup_corrupt_checked` (`TagStore::default()` in `sort_ext.rs`).
- **`fd9e88c1`**: Named Pipe client-side owner-SID verification preventing cross-account pipe spoofing across `dock/startuser.rs`, `handover.rs`, and CE's `single_instance.rs`.
- **`3f479d48` + `630f72ef`**: Cancel stops a 7z archive while final chunks compress (+ test timing fix).
- **`4e45d786`**: Unknown date in rename pattern stays empty.
- **`63fe43af`**: Turkish ANSI CSV preserves euro sign and curly quotes.
- **`77c966b6`**: Converting files with very long names succeeds across audio/video/lib.
- **`37ddbf08` + `07f7860a`**: ICO convert dialog offers only icon sizes and drops old rows.
- **`964e0fa3`**: F5 refresh keeps selection and scroll position in a folder.
- **`8a4b444c`**: Dropdown menus close when page scrolls or moves.
- **`d2609b1f`**: Back and Forward toolbar buttons step through Disk usage folders.
- **`44793e3a`**: Community add-on author notice displayed before install.
- **`9aebb74b`**: Scrollbar added to Start's app list.
- **`d3d9c4db`**: Installed themes appear first in Add-ons theme list.
- **`2d969d77` + `383a4824`**: Empty green video thumbnail left to Windows.
- **`110fb2b5`**: USB drive shared by a router no longer destabilizes the router probe (`netprobe.rs`).
- **`9dbc3703`**: A disk started from its root can be ejected cleanly while RustyFiles is running (`rf-win` + `rf-app/src/look`).

### CE Hardening & Security Carry-Forward (`v1.3.0-ce.2` + `v1.3.1-ce.1`)
- **P1-01 Slash-Only Authority Boundary Credential Redaction**: Redacts embedded FTP/SFTP URL credentials containing special characters across slash-only authority boundaries in error messages and debug output.
- **Transactional Recovery, Handle-Bound Undo & Archive Safety**: Full carry-forward of `.rnj` v2 batch rename recovery, strict `.jrn` validation, worker-captured handle-bound Copy Undo ownership (Recycle Bin only, zero silent permanent delete), `.rfaside` / `.rfaside.rec` CRC32-protected archive publication with `READONLY`/`HIDDEN` bitmask preservation, job-scoped metadata warnings, and bounded durable shutdown sync hooks.
- **Remote Copy-Only Policy & Zero `%TEMP%` Full Staging**: Preserves local source files on remote Move, streams FTP/SFTP uploads directly from open handles, uses SFTP `CREATE | EXCLUDE` + non-clobbering rename, and transparently discloses RFC 959 FTP's narrow `RNFR`/`RNTO` TOCTOU window.
- **Backup Rotation, Unreadable Configs & Local Path Guards**: Snapshot foreign-file rejection, active snapshot pinning during restore, non-destructive `NotFound` vs corrupt vs locked error handling across settings/bookmarks/tags/history, and lexical-first local path/reparse-point validation.
- **Honest Release Disclosures**: `Authenticode: NotSigned` (HTTPS+SHA-256 verifies archive integrity, not publisher identity), RFC 959 FTP TOCTOU disclosure, and normal Windows OS-level execution metadata disclosure (no "absolute zero OS footprint" claim).

### Packaging, Sandbox & Verification Harness (`sandbox_kit_v131_ce1_stable`)
- **Expanded Air-Gapped Sandbox Suite**: Adds live application dirty-journal crash-recovery stress testing (`.jrn`, `.rnj` v2, `.rfaside.rec` preserved across startup `offer_resume`, `--ce-check-unresolved-recovery`, and `--ce-privacy-reset`) and dynamic Windows N/KN Media-Foundation-absent launch checks (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll` temporarily blocked inside disposable Sandbox guest only, verified via Win32 `LoadLibraryExW` positive control, then restored in `finally`).
- **Offline License & MPL-2.0 Parity**: Reconciles `THIRD_PARTY_NOTICES.md` (`1065` `Cargo.lock` packages, `14/14` unmodified shipped MPL-2.0 `.crate` archives verified byte-for-byte under `third_party_source/mpl-2.0/`, plus `Inal Sans` SIL OFL 1.1 notice).

---

## [v1.3.0-ce.2] — 2026-12-19 — GitHub Pre-release (Portable Beta 2 — v1.3.0-ce.2 / ce-1.3.0-beta.2)

Unsigned Windows x64 Portable Beta pre-release addressing the Portable data-integrity, privacy, recovery, and QA findings from independent reviews (superseded by `v1.3.1-ce.1`).

### Data Integrity, Recovery & Undo (`A05`, `A07`, `A08`, `A09`, `A17`)
- **Transactional Batch Rename Recovery (`A07`)**: Upgraded `.rnj` batch rename journaling to transaction-level `v2` records (`D`, `L`, `P`, `I`, `K`, `R_HOLD`, `R`, `TX_DONE`, `TX_RECOVERED`) with backward-compatible legacy `v1` linking, error-class-aware path probing (`Absent` vs `Present` vs `Inaccessible`), coordinated cyclic rollback, and honest async Undo/Redo outcome aggregation in `status_center.rs` and `undo.rs`.
- **Exact Handle-Bound Copy Undo Ownership (`A08`)**: Replaced post-copy recursive directory inference with worker-recorded `CommittedCopyArtifact` tracking (identity, size, mtime, streaming SHA-256, `created_dir`, `overwrote_existing`) and handle-bound Recycle Bin recycling (`recycle_verified_file_handle_bound`, `remove_verified_empty_dir_handle_bound`) with zero silent permanent-delete fallback.
- **Conflict-Safe Archive Publication & Metadata Warnings (`A09`)**: Bound overwrite approval to target file identity, implemented handle-bound `.rfaside` replace-aside publication with CRC32-protected `.rfaside.rec` recovery records, fixed `READONLY`/`HIDDEN` attribute bitmask preservation (removed `.max(FILE_ATTRIBUTE_NORMAL)`), wired startup recovery prompts in `status_center.rs:offer_resume`, and scoped ADS/metadata warnings per extraction job (reported on both success and failure).
- **Strict Journal Validation & Durable Shutdown Flush (`A05`, `A17`)**: Added structural `.jrn` validation before recovery (no destructive auto-discard on failure), included `.rec` in strict unresolved recovery checks, and upgraded journal sync hooks to bounded `register_durable_sync_hook` shutdown barriers that surface unresolved flush failures.

### Remote Privacy, Config/Backup Safety & Path Validation (`A04`, `A10`, `A11`, `A14`)
- **FTP/SFTP Copy-Only Streaming & Credential Redaction (`A04`)**: Preserved Copy-only remote Move policy (never auto-deleting local sources), removed global `%TEMP%` full-content upload/hash staging in favor of direct WinINet / SFTP handle streaming, stripped embedded `user:pass@` URL credentials from remote error messages and `FtpUrl` debug output, implemented atomic `CREATE | EXCLUDE` + non-clobbering rename on SFTP, and used staged `.rfstage-*.part` uploads with pre- and post-upload existence checks before `RNFR`/`RNTO` rename on standard WinINet FTP.
- **Snapshot Ownership & Privacy Reset (`A10`)**: Rejected foreign/untracked files, subdirectories, and reparse points inside backup snapshots; used non-recursive `remove_verified_snapshot`; pinned active snapshots during restore so 5-slot rotation cannot evict them; aborted settings import when mandatory pre-import backup fails; preserved unresolved `.jrn`/`.rnj`/`.rfaside.rec` records during Privacy Reset.
- **Unreadable Config Preservation (`A11`)**: Distinguished `NotFound`, corrupt JSON/TOML, and access/sharing/I/O errors across bookmarks, tags, folder history, and settings so unreadable existing files are never silently overwritten as empty.
- **Local Path Validation (`A14`)**: Implemented lexical-first validation (allowing valid local drive and `\\?\C:\...` extended paths while rejecting UNC, extended UNC, device, and relative paths), drive-type checking before metadata reads, and `FSCTL_GET_REPARSE_POINT` inspection for imported settings and local theme resources; routed archive preview cache under `<PortableRoot>\data\cache\archive_preview\` in Portable Mode.

### Tooling, Versioning & Search Coverage (`A03`, `A15`, `A18`, `portable.rs`)
- **Outermost Libtest Parser (`A03`)**: Added `scripts/parse_libtest_results.ps1` with nested-output depth tracking and `(binary, fq_name)` deduplication.
- **CE SemVer & Offline Release Feed Evaluator (`A15`)**: Exposed `CE_APP_VERSION = "1.3.0-ce.2"`, rejected leading zeros and malformed tags, normalized `ce-1.3.0-beta.N` == `1.3.0-ce.N`, and wired channel-aware manual update evaluation.
- **Conservative Everything Coverage (`A18`)**: Treated enumeration/metadata failures and unverified roots as non-`Complete`, triggering automatic Native fallback and case-insensitive deduplication.
- **Portable Isolation & Opt-In Defaults (`portable.rs`)**: Prevented cross-profile auto-import across `AppData`, `LocalAppData`, `RustyFilesCE`, and sibling Portable instances; skipped host `Recent` / `Dropbox\info.json` scraping; stripped `search_history` on save; kept `auto_update = false`, `addons_auto_update = false`, `quick_search_bookmarks = false`, and `web_search = Off`.

---

## [v1.3.0-ce.1] (published tag `ce-1.3.0-beta.1`) — 2026-12-18 — Initial Unsigned Portable Beta (Superseded)

Initial unofficial MIT-licensed community fork release rebased onto upstream [`gelenmedya/rustyfiles` `v1.3.0`](https://github.com/gelenmedya/rustyfiles/releases/tag/v1.3.0) (`e8df0b4388445d16aad6bc0143b88ce3465b6105`).

### Fork Governance, Security Hardening & Supply-Chain Integrity
- **Offline Opt-In Defaults & Workflow Isolation**: Disabled automatic background updates (`auto_update = false`), background add-on/theme catalogue checks (`addons_auto_update = false`), HyperSearch web search, and inherited upstream release/WinGet/SignPath/VirusTotal/badge workflows.
- **Portable Mode Isolation (`.portable`)**: Added strict Portable isolation so running with `.portable` stores user settings, logs, caches, and indexes under `<PortableRoot>\data\` without automatically reading or migrating profiles from `%APPDATA%\rustyfiles`, `%LOCALAPPDATA%\rustyfiles`, `%LOCALAPPDATA%\RustyFilesCE`, or sibling `.portable` directories.
- **Binary & DLL Hardening**: Applied `SetDllDirectoryW("")` + `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, static CRT (`+crt-static`), delayed Media Foundation imports (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`), and explicit Named Pipe ACL security descriptors.
- **MPL-2.0 Source Availability**: Identified the `14` shipped `MPL-2.0` Rust crates (`option-ext@0.2.0` and 13 `symphonia*@0.5.5` crates), bundled their exact `.crate` source archives under `third_party_source/mpl-2.0/` in the Portable distribution, and documented retrieval instructions in `THIRD_PARTY_NOTICES.md` and `README.md`.

### File Integrity, Archive Safety & Registry Rollback
- **Handle-Pinned `.rfstage-*` Transfers & Crash-Recovery Journals**: Ported `OwnedPartHandle` (`FILE_SHARE_READ`), `CopyFile2` `COPYFILE2_CALLBACK_STREAM_STARTED` destination MFT inode pinning, `FlushFileBuffers`-synced `"T"`/`"TR"`/`"RA"`/`"RC"`/`"F"` journals, NTFS named `$DATA` Alternate Data Stream preservation and verification, read-only directory survival checks, and structured `PartialUndoError` manifests to `v1.3.0`.
- **Archive & Audio Safety (`rf-archive`, `rf-convert`)**: Ported archive path-traversal/symlink guards and FLAC encoder bounds validation.
- **Typed HKCU Registry Ownership & Rollback**: Adapted typed Registry value snapshots (`REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_BINARY`, and `v1.3.0` `RecycleBin` / `ThisPc` CLSID shell verbs) across `default_fm`, `dialog_reg`, and `installer` cleanup state machines.

### Everything Local IPC Search & Coverage-Aware Fallback
- **Scope-Coverage Classification (`ScopeCoverage`)**: Added `Complete`, `PartiallyIndexed`, and `Unindexed` drive/folder coverage detection against Everything's active indexed roots so searches inside unindexed folders automatically fall back to RustyFiles Native Search (`SearchAnsweredBy::NativeFallback`) and partially indexed scopes deduplicate Everything + Native results case-insensitively.
- **Live 120 ms Search-As-You-Type & Provenance Badges**: Added non-blocking 120 ms debounced live folder/drive search with monotonic cancellation tokens, persistent Omnibar scope & engine provenance pills (`Everything · Ready` / `Native Fallback` / `Native`), and `SearchEnginePref` enforcement across Quick Jump (including `search_with_hidden`).

### Arabic (`العربية`), DirectWrite RTL Multi-Line Layout & 4K Contrast
- **Unlocked Complete Arabic Locale**: Enabled `"ar"` (`العربية`) in `i18n.rs`, completed `locales/ar.json`, and added live `set_placeholder` updates when switching UI languages.
- **DirectWrite Multi-Line RTL Word-Wrapping & Mirrored Cards**: Added `rtl_multiline_block` (`wrap_rtl_lines` measured via GPUI `shape_line`) and mirrored RTL Settings cards across `settings_view.rs`, `desktop_page.rs`, `dock_page.rs`, and `addons_page.rs`.
- **DirectWrite `LRM`/`RLM` BiDi Reinforcement**: Reinforced `display_filename`, `format_mixed_rtl_message`, `drive_display_label`, and Dual-Pane secondary breadcrumb steps (`workspace.rs`) with Unicode 1.1 strong directional marks (`\u{200E}` / `\u{200F}`) and directional isolates, plus `[!BiDi]` override-spoofing badges and WCAG 2.2 AA `text_tertiary` contrast.
