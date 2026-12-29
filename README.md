<div align="center">

<p>
  <img src="assets/banner.svg" alt="AegisFiles - Crash-Hardened Portable File Manager for Windows 11" width="100%" />
</p>


# AegisFiles

### Crash-Hardened, Zero-Footprint Portable File Manager for Windows 11

**Direct3D 11 + GPUI speed · `~1 ms` Everything IPC + Smart Arabic/RTL search · Transactional Crash Recovery & Handle-Bound Copy Undo · Built-in Streaming `SHA-256` Verifier · Strictly Read-Only MCP Server (`--ce-mcp`) · `0` Registry / `0` `AppData` Portable Isolation**

[![CI](https://github.com/byahmadammar/aegisfiles/actions/workflows/ci.yml/badge.svg)](https://github.com/byahmadammar/aegisfiles/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/byahmadammar/aegisfiles?label=Latest%20Release&style=flat-square&color=2ea043)](https://github.com/byahmadammar/aegisfiles/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/byahmadammar/aegisfiles/total?label=Downloads&style=flat-square&color=0969da)](https://github.com/byahmadammar/aegisfiles/releases/latest)
[![Platform](https://img.shields.io/badge/Windows%2010%2F11-x64%20Portable-0078d4?style=flat-square)](#30-second-quick-start)
[![MCP: Read-Only](https://img.shields.io/badge/MCP-Strictly%20Read--Only-10b981?style=flat-square)](#read-only-mcp-server---ce-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](LICENSE)

[**Download `AegisFiles-v1.3.3-win-x64-Portable.zip`**](https://github.com/byahmadammar/aegisfiles/releases/latest) · [**Scoop Install**](#or-install-via-scoop-automatic-sha-256-verification--persistent-data) · [**Read-Only MCP Setup**](#read-only-mcp-server---ce-mcp) · [**Security**](SECURITY.md) · [**Privacy**](PRIVACY.md) · [**العربية**](#ملخص-aegisfiles-بالعربية)

<br/>

![AegisFiles v1.3.3 Live Demo — Dark Workspace, Dual-Pane Archives, Everything IPC, Native Fallback & Arabic RTL](docs/screenshots/aegisfiles-demo.gif)

</div>

---

## Why AegisFiles?

Windows 11 File Explorer pauses to draw tabs, can overwrite edited files on `Ctrl+Z`, and spreads state across the Registry and `AppData`. Most portable alternatives bundle third-party search executables, abort on Windows N/KN workstations missing Media Foundation, or leave half-renamed folders behind after a crash.

**AegisFiles** builds transparently on the MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) Direct3D 11 + GPUI engine by **Özer Güzel (`gelenmedya`)** and hardens destructive file operations, remote transfers, UI rendering, and portable startup with handle-bound Win32 identity checks, durable recovery journals, BiDi/URI spoofing guards, and strict `.portable` isolation.

### What's New in `v1.3.3`

- **Built-In Zero-Footprint Aegis Native Themes (`aegis-native` & `graphite`):** Compiled directly into `rf-app` for offline `.portable` availability — **Windows 11 Light** (`aegis-native`: `#F6F8FB` chrome, `#FFFFFF` surfaces, `#0067C0` accent; `>= 16.78:1` primary contrast) and **Aegis Graphite Dark** (`graphite`: `#111318` canvas, `#181B22` elevated cards, `#3B82F6` Aegis Blue accent; `>= 15.73:1` primary contrast), preserving the native Windows 11 Explorer workspace geometry and Mica/Fluent layout.
- **9-Surface WCAG AA+/AAA Contrast Audit Across All 16 First-Party Themes:** Audited and hardened all 32 dark/light variants across 9 UI surfaces, lifting every variant to `>= 7.0:1` primary ink (WCAG AAA) and `>= 4.5:1` secondary, tertiary, and accent-button ink (WCAG AA+) with refreshed `SHA-256` digests in `themes.json`.
- **Self-Contained Canvas2D Brand Splash (`-78%` Combined Asset Size):** Replaced the legacy Three.js bloom splash with a deterministic, offline HTML5 Canvas2D AegisFiles Native lockup (`tools/splash/scene.html` → `splash.webp` + `splash.gif`), cutting combined splash assets from `2,135 KB` to `478 KB` (`-78%`).
- **Red-Team URI, `ShellExecuteExW`, BiDi & UTF-8 Security Hardening:**
  - **URI, SSRF & `%2e%2e` Traversal Guard (`themes_market.rs`):** Enforces strict HTTPS repository prefix/suffix allowlisting (`is_trusted_remote_theme_manifest_url`, `is_trusted_remote_theme_file_url`), rejecting plaintext `http://`, SSRF hosts, local/UNC path smuggling, and percent-encoded `%2e%2e` / `%2f` / `%5c` traversal before network or temp-file allocation.
  - **`ShellExecuteExW` Dangerous-Scheme & Remote UNC Blocking:** Blocks exploit URI schemes (`ms-msdt:`, `search-ms:`, `ms-appinstaller:`, `ms-word:`, `javascript:`, `vbscript:`, `data:`, `mhtml:`), restricts external links to `safe_external_web_url` (`https://`/`http://`), and blocks direct execution of remote UNC SMB targets from imported Netscape `bookmarks.html` files.
  - **Dialog-Wide BiDi & Control-Char Sanitization (`rtl.rs` & dialogs):** Neutralizes Trojan-Source BiDi overrides/isolates (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+061C`, `U+200F`), deprecated annotation controls, and NUL/C0/C1/ANSI/LS/PS sequences across prompts, conflict/archive/hash/transfer/properties dialogs, bookmarks, and Ferry LAN notifications with `[!BiDi]` spoofing badges (while preserving Persian ZWNJ `U+200C` and emoji ZWJ `U+200D`), plus reserved Windows device-name checks (`CON`, `NUL`, `LPT1`) in archive creation.
  - **UTF-8 Pairing-Code Boundary Fix (`ferry.rs`):** Splits Ferry pairing codes on Unicode scalar boundaries (`char_indices().nth(3)`) instead of raw byte offsets.
- **Fork-Safe Portable Release Workflow & `v1.3.2` Foundation:** Adds SHA-pinned `.github/workflows/portable-release.yml` publishing exclusively to `byahmadammar/aegisfiles` GitHub Releases (with zero upstream WinGet/SignPath/VirusTotal/Linux pushes), building on `v1.3.2`'s strictly read-only MCP stdio server (`--ce-mcp`), literal zero-write `--ce-doctor`, and 11 surgical upstream crash/RTL ports.

---

## Feature Comparison

| Capability | **AegisFiles Portable (`v1.3.3`)** | Windows 11 File Explorer | Typical Portable File Managers |
|---|---|---|---|
| **UI Engine & Runtime** | Pure Rust + GPUI + Direct3D 11 (`+crt-static`, zero runtime install) | WinUI / XAML island shell overhead | .NET / Electron / legacy WinForms |
| **Themes & Accessibility** | Built-in zero-footprint **Windows 11 Light** (`aegis-native`) & **Aegis Graphite Dark** (`graphite`) + 9-surface WCAG AA+/AAA audit across all 16 first-party themes (`>= 7.0:1` primary, `>= 4.5:1` secondary/tertiary/accent) | System light/dark only | Ad-hoc palettes with unverified muted-text contrast |
| **Instant Search & Arabic/RTL** | Local `Everything` `WM_COPYDATA` IPC (`0` Everything files bundled) + automatic Native fallback + Smart Arabic Normalization (`أ/إ/آ/ٱ → ا`, `ة ↔ ه`, `ى ↔ ي`, `ـ`, harakat) + F2 BiDi isolate stripping | Slow Windows Search Indexer; no Arabic hamza/taa-marbuta equivalence | Bundles unauthorized binaries or misses unindexed drives |
| **URI, BiDi & Shell Hardening** | Strict HTTPS theme URL allowlist (`%2e%2e` traversal & SSRF blocked), `ShellExecuteExW` dangerous-scheme (`ms-msdt:`, `search-ms:`) & remote UNC blocking, dialog-wide BiDi/C0/C1 sanitization + `[!BiDi]` badges | Passes registered shell schemes directly | Unsanitized BiDi filenames & unrestricted `ShellExecute` URLs |
| **Crash & Power-Loss Recovery** | Transactional `.rnj` v2 batch-rename journals (cyclic `R_HOLD` swap recovery), validated `.jrn` copy/move journals, `.rustyfiles-cut-waits` cut protection, CRC32 `.rfaside` / `.rfaside.rec` archive staging | Mid-operation crash leaves half-moved / half-renamed files with no replay journal | Ad-hoc temp files with no CRC32 recovery manifest |
| **Copy Undo Safety (`Ctrl+Z`)** | Worker-committed, handle-bound Recycle-Bin-only Undo verifying `{volume_serial, file_index, size, mtime, SHA-256}` on the open handle; oversize Recycle Bin pre-partitioning | Path-based undo can clobber files edited after copying | Silent permanent-delete fallback on oversize or external targets |
| **Built-in Checksum Verifier** | Handle-bound 64 KiB streaming `SHA-256` / `CRC32` & traversal-safe `.sha256` sidecar generator/verifier (`--ce-write-sha256`, `--ce-verify-sha256`, `O(1)` RAM, rejects symlinks & `../`) | None built into UI | Basic hash dialog without handle-mutation or traversal guards |
| **AI Agent / MCP Integration** | Strictly read-only `aegisfiles --ce-mcp` (`search_everything`, `ce_doctor`, `verify_sha256`; `readOnlyHint: true`, `0` disk writes) | None | None |
| **Portable Footprint & Privacy** | `0` Registry writes · `0` `%APPDATA%` / `%LOCALAPPDATA%` writes in Portable Mode (`.portable`), zero telemetry, `auto_update = false` | Deep Registry, MRU, and cloud account integration | Often creates stray `%APPDATA%` folders or global `%TEMP%` copies |
| **Remote `SFTP` / `FTP` Safety** | Copy-only remote Move guard (never auto-deletes local originals), direct open-handle streaming (`0` full-file `%TEMP%` staging), URL credential redaction, atomic SFTP `CREATE \| EXCLUDE` | Legacy FTP shell extension | Stages full source files into `%TEMP%` and deletes local originals on Move |
| **Windows 10/11 N & KN Ready** | `6/6` PE `/DELAYLOAD` for Media Foundation (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`) + static MSVC CRT across all binaries | Preinstalled OS shell | Often aborts before `main` (`0xC0000135` `STATUS_DLL_NOT_FOUND`) |

> **What "Zero-Footprint Portable" Means:**  
> AegisFiles enforces zero application-initiated Registry/COM writes and zero `%APPDATA%` / `%LOCALAPPDATA%` profile writes in Portable Mode (`.portable`), keeping all settings, caches, logs, and `Recovery\` journals strictly inside `<PortableRoot>\data\`. Standard Windows kernel/OS execution metadata (`Prefetch`, Defender/AMSI scans, DWM/GPU shader caches, Explorer MRU when launching files in external apps, and Windows Event Logs) remains managed by Windows outside application control. See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

---

## Visual Tour

| Live Dark Workspace (EN + Mixed Arabic BiDi) | Native Arabic/RTL Dark Mode |
|---|---|
| ![AegisFiles Dark Workspace](docs/screenshots/06_live_v132_workspace_dark_en.png) | ![AegisFiles Arabic RTL Dark Mode](docs/screenshots/07_live_v132_arabic_rtl_dark.png) |

| Instant `Everything` IPC Search | Automatic Native Fallback Search |
|---|---|
| ![Everything IPC Search](docs/screenshots/03_live_ui_search_everything.png) | ![Native Fallback Search](docs/screenshots/04_live_ui_search_native_fallback.png) |

| Dual-Pane Dark Mode & Conflict-Safe Archives | Arabic (`العربية`) Settings & Multi-Line Cards |
|---|---|
| ![Dual-Pane Archive View](docs/screenshots/05_real_archive_opened_dual_pane_dark.png) | ![Arabic Settings](docs/screenshots/01_arabic_settings_multiline_cards.png) |

| Self-Contained Canvas2D Brand Splash (`v1.3.3`, `-78%` Asset Size) |
|---|
| ![AegisFiles v1.3.3 Native Brand Splash](docs/screenshots/08_aegis_native_splash_v133.png) |

---

## 30-Second Quick Start

1. Download **`AegisFiles-v1.3.3-win-x64-Portable.zip`** and **`AegisFiles-v1.3.3-win-x64-Portable.zip.sha256`** from [**GitHub Releases**](https://github.com/byahmadammar/aegisfiles/releases/latest).
2. Extract `AegisFiles-v1.3.3-Portable\` into its own folder (e.g. `D:\Tools\AegisFiles\` — avoid running loose binaries inside a shared `Downloads` directory).
3. Double-click **`Launch_AegisFiles_Portable.cmd`**.
4. *(Optional)* Run official [voidtools Everything](https://www.voidtools.com/) under the same Windows user account for sub-10 ms NTFS-wide search (`0` Everything files are bundled; AegisFiles connects over local `WM_COPYDATA` IPC and automatically falls back to Native Search for unindexed locations).

### Or Install via Scoop (Automatic SHA-256 Verification & Persistent `data\`)

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles
```

### 1-Line PowerShell Download & SHA-256 Verify

Downloads the release ZIP and `.sha256` sidecar over HTTPS, verifies the archive digest before extraction, verifies every internal file listed in `SHA256.txt`, and launches AegisFiles:

```powershell
$d="$HOME\Tools\AegisFiles"; New-Item -ItemType Directory $d -Force|Out-Null; $rel=Invoke-RestMethod "https://api.github.com/repos/byahmadammar/aegisfiles/releases/latest"; $tag=$rel.tag_name; $zip=($rel.assets|Where-Object{$_.name -eq "AegisFiles-$tag-win-x64-Portable.zip"}).browser_download_url; $sha=($rel.assets|Where-Object{$_.name -eq "AegisFiles-$tag-win-x64-Portable.zip.sha256"}).browser_download_url; if(-not $zip -or -not $sha){throw "Missing release assets for $tag"}; curl.exe -fL "$zip" -o "$d\af.zip"; curl.exe -fL "$sha" -o "$d\af.zip.sha256"; $exp=(Get-Content "$d\af.zip.sha256").Split(' ')[0].Trim().ToLower(); $act=(Get-FileHash "$d\af.zip" -Algorithm SHA256).Hash.ToLower(); if($act -ne $exp){throw "SHA-256 MISMATCH: $act != $exp"}; Expand-Archive "$d\af.zip" -DestinationPath $d -Force; $root="$d\AegisFiles-$tag-Portable"; Push-Location $root; $checked=0; Get-Content .\SHA256.txt|ForEach-Object{if($_ -match '^([0-9a-fA-F]{64})\s+(.+)$'){if((Get-FileHash -LiteralPath $Matches[2] -Algorithm SHA256).Hash -ine $Matches[1]){throw "MISMATCH: $($Matches[2])"}; $checked++}}; if($checked -eq 0){throw "Empty SHA256.txt"}; Pop-Location; Write-Host "Verified $checked files for $tag (ZIP SHA-256: $act)" -ForegroundColor Green; Start-Process "$root\Launch_AegisFiles_Portable.cmd"
```

> **Unsigned Binary Notice (`Authenticode: NotSigned`):**  
> AegisFiles is an independent open-source release without a commercial Authenticode code-signing certificate. Windows SmartScreen may show an unknown-publisher prompt on first run. **HTTPS + `SHA-256` verifies archive integrity against the published checksum manifest, not cryptographic publisher identity.** Verify the `.sha256` digest above (or build from `--locked` source) rather than disabling Microsoft Defender or SmartScreen.

### Power-User Tip: Bind `Win + E` Without Modifying the Windows Shell Registry

1. Open **Microsoft PowerToys** → **Keyboard Manager** → **Remap a shortcut**.
2. Map **`Win + E`** → **Run Program** → `C:\Path\To\AegisFiles-v1.3.3-Portable\Launch_AegisFiles_Portable.cmd` (`Start in`: your AegisFiles folder).
3. Closing PowerToys or deleting the portable folder leaves Windows Explorer `Win + E` untouched.

---

## Read-Only MCP Server (`--ce-mcp`)

AegisFiles `v1.3.3` ships a strictly read-only **Model Context Protocol (MCP)** JSON-RPC 2.0 server over `stdio` so local AI assistants can search files, inspect portable health, and verify `.sha256` manifests without ever touching destructive operations, writing to disk, or spawning `Everything.exe`.

### Exposed Tools (All `readOnlyHint: true`, `destructiveHint: false`)

| Tool | Purpose | Security Boundary |
|---|---|---|
| `search_everything` | Local file search over running `Everything` IPC (`query`, optional `scope_root`, `extensions`, `min_size`, `max_size`, `regex`, `match_case`, `include_hidden`, `max_results` ≤ 200) | Never spawns `Everything.exe`; enforces local-volume-only policy and caller-token NTFS ACL checks |
| `ce_doctor` | Structured Portable Health Doctor report (isolation, recovery journals, configs, Everything IPC, Media Foundation status, cache size) | Strictly read-only (`collect_health_report_readonly`); performs `0` filesystem, Registry, or `AppData` writes |
| `verify_sha256` | Verifies a `.sha256` sidecar manifest (`sidecar_path`) using 64 KiB streaming SHA-256 | Rejects symlinks/reparse points, `../` path traversal, drive/UNC paths, and reports tampered entries explicitly |

### 1-Line Setup (Claude Code)

If installed via Scoop:

```powershell
claude mcp add aegisfiles -- aegisfiles --ce-mcp
```

Or pointing directly at the Portable ZIP launcher:

```json
{
  "mcpServers": {
    "aegisfiles": {
      "command": "D:\\Tools\\AegisFiles\\AegisFiles-v1.3.3-Portable\\current\\rustyfiles-launcher.exe",
      "args": ["--ce-mcp"]
    }
  }
}
```

Protocol details: supports both newline-delimited JSON-RPC 2.0 and `Content-Length: N\r\n\r\n` stdio framing with a hard `16 MiB` frame cap enforced before allocation, and negotiates MCP versions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (default fallback `2025-11-25`).

---

## Built-In Headless CLI & Integrity Tools

All CLI utilities work both directly via `.\current\rustyfiles-launcher.exe` and through the Scoop `aegisfiles` shim (with synchronous stdio pass-through and exit-code forwarding):

```powershell
# 1. Generate a traversal-safe .sha256 sidecar (64 KiB O(1) streaming, handle-identity verified)
aegisfiles --ce-write-sha256="D:\Backups\disk-image.iso"

# 2. Verify a .sha256 sidecar (constant-time digest compare; exits 0 on pass, 2 on tamper/traversal)
aegisfiles --ce-verify-sha256="D:\Backups\disk-image.iso.sha256"

# 3. Run literal zero-write Portable Health Doctor (human-readable or JSON)
aegisfiles --ce-doctor
aegisfiles --ce-doctor --json

# 4. Reparse-safe transient cache trim (frees thumbs/cache/*.log.old; preserves Recovery\ & configs)
aegisfiles --ce-doctor --json --trim-cache

# 5. Start strictly read-only MCP stdio server
aegisfiles --ce-mcp
```

---

## Portable Archive Layout (`14/14` Bundled MPL-2.0 Sources)

```text
AegisFiles-v1.3.3-Portable/
├── .portable                       # Enforces strict Portable Mode isolation (<PortableRoot>\data\)
├── Launch_AegisFiles_Portable.cmd  # Portable entry point -> current\rustyfiles-launcher.exe
├── data/                           # Empty on release; holds settings.toml, cache, logs & data\Recovery\
├── current/
│   ├── rustyfiles.exe              # Main GPUI + D3D11 file manager engine & --ce-* CLI / MCP
│   ├── directlook.exe              # Spacebar Quick-Look preview process
│   ├── rustyfiles-launcher.exe     # DLL search-order hardened launcher (sync stdio for --ce-*)
│   ├── rustyfiles-elevated.exe     # Optional admin helper (off by default, protocol v8)
│   ├── rustyfiles-shellguard.exe   # Optional shell guard (off by default)
│   └── rustyfiles_dialog.dll       # Optional Open/Save COM DLL (off by default)
├── docs/screenshots/               # Offline PNG UI screenshots (including v1.3.3 native splash)
├── third_party_source/mpl-2.0/     # 14/14 Cargo.lock-verified MPL-2.0 .crate source archives
├── BUILD_MANIFEST.json             # Source HEAD, tree SHA, rustc, flags & binary SHA-256s
├── SHA256.txt                      # SHA-256 manifest for every bundled file
├── LICENSE                         # MIT License (Özer Güzel / gelenmedya & Ahmed Ammar)
├── README.md · SECURITY.md · PRIVACY.md · CHANGELOG.md · CONTRIBUTING.md
└── THIRD_PARTY_NOTICES.md          # Complete offline license notices for all shipped crates
```

See [packaging/PACKAGING_NOTES.md](packaging/PACKAGING_NOTES.md) for why internal binary filenames stay compatible with upstream `rustyfiles` and how PE `/DELAYLOAD` and static CRT invariants are verified.

---

## Verification Evidence (`v1.3.3`)

Compiled with `--locked` (`-C target-feature=+crt-static` for Windows x64) and verified across automated test suites and binary hardening gates:

- **Automated Unit & Security Test Suites (`2,201` Cross-Platform Tests Passed, `0` Failed):** `rf-app --lib` (`1,117` passed, including `themes::`, `themes_market::`, `rtl::`, `ce_doctor::`, `ce_mcp::`, `installer::`, `update_splash::`, `bookmarks_bar::`, `archive_dialog::`, `conflict_dialog::`, `ferry::`) plus workspace crates `rf-core`, `rf-archive`, `rf-nearby`, `rf-startup`, `rf-launcher`, and `rf-linux` (`1,084` passed), alongside Windows CI safe suites and `cargo test --workspace --locked --no-run`.
- **PE `/DELAYLOAD` Hardening (`6/6` Passed):** `scripts/verify_pe_delayload.ps1` enforces `0` static imports of `mfplat.dll`, `mf.dll`, or `mfreadwrite.dll` across all 6 shipped Windows x64 binaries (`rustyfiles.exe`, `directlook.exe`, `rustyfiles-launcher.exe`, `rustyfiles-elevated.exe`, `rustyfiles-shellguard.exe`, `rustyfiles_dialog.dll`) in both `.github/workflows/ci.yml` and `.github/workflows/portable-release.yml`.
- **Zero-Footprint Self-Verification Gate:** `.github/workflows/portable-release.yml` executes `current\rustyfiles-launcher.exe --ce-verify-sha256=SHA256.txt` and `current\rustyfiles-launcher.exe --ce-doctor --json` against the staged `AegisFiles-v1.3.3-Portable` bundle before archiving, failing closed if any file digest mismatches or if `data\` ceases to be empty (`0` `%APPDATA%` / `%LOCALAPPDATA%` / `HKCU` Registry writes).
- **License & `Cargo.lock` Parity:** `14/14` shipped `MPL-2.0` `.crate` corresponding source archives verified byte-for-byte against `Cargo.lock` SHA-256 checksums via `scripts/verify_license_inventory.ps1`.

---

## ملخص AegisFiles بالعربية

<div dir="rtl" align="right">

**AegisFiles (`v1.3.3`)** هو مدير ملفات محمول (`Portable`) لنظامي **Windows 11 / 10 (x64)**، مكتوب بلغة **Rust** بواجهة **Direct3D 11 + GPUI**، ومبني بشفافية كاملة بموجب رخصة **MIT** على محرّك [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) للمطوّر **Özer Güzel**.

- **سمات Aegis Native المدمجة وتدقيق التباين `WCAG AA+/AAA` في `v1.3.3`:** دمج سمتَي **Windows 11 Light** (`aegis-native`) و**Aegis Graphite Dark** (`graphite`) مباشرةً داخل الملف التنفيذي للعمل دون اتصال، مع تدقيق تباين شامل عبر `9` أسطح لونية لجميع السمات الرسمية الـ `16` (`32` وضعاً فاتحاً وداكناً بتباين `>= 7.0:1` للنص الأساسي و`>= 4.5:1` للنصوص الثانوية والأزرار)، وتحديث شاشة البداية بتقنية `Canvas2D` مع خفض حجم الأصول بنسبة `78%`.
- **تحصينات أمنية متقدمة (`v1.3.3`):** حظر مخططات الروابط الخطرة (`ms-msdt:` و`search-ms:` و`javascript:`) ومسارات `UNC` البعيدة قبل استدعاء `ShellExecuteExW`، وتقييد تحميل السمات الخارجية بنطاق `HTTPS` الموثوق مع منع تجاوز المسارات المرمّز (`%2e%2e`) وهجمات `SSRF`، وتطهير محارف التوجيه ثنائي الاتجاه الخفية (`BiDi`) ومحارف التحكم عبر النوافذ الحوارية مع شارة تحذير `[!BiDi]`، وإصلاح تقسيم رموز الاقتران في `Ferry` على حدود محارف `UTF-8`.
- **خادم `MCP` للقراءة فقط (`--ce-mcp`) وبحث عربي ذكي:** يتيح لوكلاء الذكاء الاصطناعي استدعاء `3` أدوات للقراءة فقط (`search_everything` و`ce_doctor` و`verify_sha256`) عبر `stdio` بلا أي كتابة على القرص، مع توحيد أشكال الهمزات (`أ / إ / آ / ٱ ← ا`) والتاء المربوطة والهاء (`ة ↔ ه`) والألف المقصورة والياء (`ى ↔ ي`) والتشكيل عبر `Everything` IPC والبحث المحلي التلقائي.
- **حماية البيانات وعزل محمول كامل:** سجلات تعافٍ `.rnj` و`.jrn` و`.rfaside.rec`، وتراجع نسخ مرتبط بمقبض الملف (`Handle-Bound Copy Undo`)، ومتحقّق بصمات `SHA-256` متدفّق (`--ce-verify-sha256`)، وفاحص صحة محمول بلا أي كتابة على القرص (`--ce-doctor`)، مع **`0` كتابة في Registry** و**`0` كتابة في `%APPDATA%`**.
- **التثبيت والتشغيل:** عبر `scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket` ثم `scoop install aegisfiles`، أو فك ضغط الأرشيف المحمول وتشغيل **`Launch_AegisFiles_Portable.cmd`**.

</div>

---

## Building From Source

Requirements: Windows 10/11 x64, Stable Rust (`rustc 1.100+`), and Visual Studio 2022 Build Tools (*Desktop development with C++* + Windows 11 SDK).

```powershell
git clone https://github.com/byahmadammar/aegisfiles.git
cd aegisfiles
cargo build --release --locked
```

---

## Credits, Upstream Attribution & License

- **Core Engine Attribution (`MIT`):** AegisFiles is built upon the open-source [**`gelenmedya/rustyfiles`**](https://github.com/gelenmedya/rustyfiles) engine (`v1.3.1` baseline + 11 surgical `v1.3.2`–`v1.3.4` security, crash, and RTL fixes), Copyright (c) 2026 **Özer Güzel ([gelenmedya](https://github.com/gelenmedya))**. We gratefully acknowledge Özer Güzel's engineering work on GPUI, Direct3D 11 rendering, DirectLook, and `rustdecoder`, and we continue contributing general reliability fixes back upstream.
- **Independent Distribution Notice:** **AegisFiles** (Copyright (c) 2026 **Ahmed Ammar [@byahmadammar](https://github.com/byahmadammar)**) is an independent, unofficial crash-hardened Portable distribution and is **not** affiliated with, sponsored by, or endorsed by `gelenmedya/rustyfiles`. Please open AegisFiles-specific issues in [`byahmadammar/aegisfiles`](https://github.com/byahmadammar/aegisfiles/issues), not in the upstream repository.
- **License & Third-Party Notices:** Distributed under the [MIT License](LICENSE) ("AS IS", without warranty of any kind). Exact `Cargo.lock`-verified Source Code Form archives for all `14` unmodified `MPL-2.0` runtime crates (`option-ext` and `symphonia*`) are bundled inside `third_party_source/mpl-2.0/`; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (including **Inal Sans / Cal Sans UI** under `SIL OFL 1.1`).
- **voidtools Everything:** Independent software by David Carpenter ([voidtools.com](https://www.voidtools.com/)). **`0`** Everything files are bundled.
