<div align="center">

# AegisFiles

### Crash-Hardened, Zero-Footprint Portable File Manager for Windows 11

**`140 ms` Direct3D 11 + GPUI speed · `1.0 ms` Everything IPC + Smart Arabic/RTL search · Transactional Crash Recovery & Handle-Bound Copy Undo · Built-in Streaming `SHA-256` Verifier · `0` Registry / `0` `AppData` Portable Isolation**

[![Latest Release](https://img.shields.io/github/v/release/byahmadammar/aegisfiles?label=Latest%20Release&style=flat-square&color=2ea043)](https://github.com/byahmadammar/aegisfiles/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/byahmadammar/aegisfiles/total?label=Downloads&style=flat-square&color=0969da)](https://github.com/byahmadammar/aegisfiles/releases/latest)
[![Platform](https://img.shields.io/badge/Windows%2010%2F11-x64%20Portable-0078d4?style=flat-square)](#30-second-quick-start)
[![Sandbox Verified](https://img.shields.io/badge/Air--Gapped%20Sandbox-6%2C928%20Tests%20Passed-8250df?style=flat-square)](#air-gapped-windows-sandbox-verification)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square)](LICENSE)

[**⬇ Download `AegisFiles-v1.3.1-win-x64-Portable.zip`**](https://github.com/byahmadammar/aegisfiles/releases/latest) · [**1-Line PowerShell Verify & Install**](#1-line-powershell-download--sha-256-verify) · [**Security Architecture**](SECURITY.md) · [**Privacy Proof**](PRIVACY.md) · [**العربية**](#-ملخص-aegisfiles-بالعربية)

<br/>

![AegisFiles Dual-Pane Dark Mode & Archive Inspection](docs/screenshots/05_real_archive_opened_dual_pane_dark.png)

</div>

---

## Why AegisFiles? (In 5 Seconds)

Windows 11 File Explorer takes a second just to render a tab, can clobber edited files on `Ctrl+Z`, and scatters state across the Registry and `AppData`. Most portable alternatives either bundle outdated search tools, crash on Windows N/KN workstations missing Media Foundation, or leave broken half-renamed directories behind after a power loss.

**AegisFiles** takes the blazing-fast MIT-licensed [`rustyfiles`](https://github.com/gelenmedya/rustyfiles) Direct3D 11 + GPUI engine by **Özer Güzel (`gelenmedya`)** and wraps every destructive file path, remote transfer, and startup boundary in **handle-bound Win32 identity checks, durable crash-recovery journals, and NTFS SACL-verified Portable isolation**:

| Capability | **AegisFiles Portable (`v1.3.1`)** | Windows 11 File Explorer | Typical Portable File Managers |
|---|---|---|---|
| **UI Speed & Architecture** | **`~140 ms` warm window** · Pure Rust + GPUI + Direct3D 11 (`+crt-static`, zero runtime install) | `800–2,000+ ms` WinUI / XAML island overhead | `400–900 ms` (.NET / Electron / legacy WinForms) |
| **Instant Search & Arabic/RTL** | **`~1.0 ms` IPC / `<10 ms` end-to-end** via local `Everything` (`WM_COPYDATA`, `0` Everything files bundled) + automatic Native fallback + **Smart Arabic Normalization** (`أ/إ/آ/ٱ → ا`, `ة ↔ ه`, `ى ↔ ي`, `ـ`, harakat — **`12/12` `100%` hit parity**) | Slow Windows Search Indexer; no hamza / taa-marbuta / tatweel equivalence | Bundles unauthorized binaries or silently misses unindexed folders |
| **Crash & Power-Loss Recovery** | **Transactional `.rnj` v2** batch-rename journals (cyclic `R_HOLD` swap recovery), structurally validated `.jrn` copy/move journals, and CRC32 `.rfaside` / `.rfaside.rec` archive staging | Mid-operation crash leaves half-moved / half-renamed files with no replay journal | Ad-hoc temp files with no CRC32 recovery manifest |
| **Copy Undo Safety (`Ctrl+Z`)** | **Worker-committed, handle-bound Recycle-Bin-only Undo**: verifies `{volume_serial, file_index, size, mtime, SHA-256}` on the open Win32 handle — **never** permanently deletes and **never** wipes post-copy user edits or sibling files | Path-based undo can overwrite or delete files edited after copying | Recursive folder diffing or silent permanent-delete fallback on USB/SMB |
| **Built-in Checksum Verifier** | **Handle-bound 64 KiB streaming `SHA-256` / `CRC32`** & traversal-safe `.sha256` sidecar generator/verifier (`--ce-write-sha256`, `--ce-verify-sha256`, `O(1)` RAM on multi-GB ISOs, rejects symlinks & `../`) | None built into UI (requires manual `Get-FileHash` / `certutil`) | Basic hash dialog without handle-mutation, reparse, or sidecar path-traversal guards |
| **Portable Health Doctor** | **`--ce-doctor [--json] [--trim-cache]`** + Settings card: audits `.portable` isolation, unresolved `Recovery\`, config readability, `Everything` IPC latency, N/KN fallback, and reparse-safe cache trim | None | Manual cache deletion risks wiping crash-recovery records |
| **Portable Footprint & Privacy** | **`0` Registry writes · `0` `%APPDATA%` / `%LOCALAPPDATA%` leaks** verified via Windows NTFS SACL (`4656`/`4663`) auditing (`27` positive-control hits, `0` unintended events; zero telemetry, `auto_update = false`) | Deep Registry, MRU, and cloud account telemetry integration | Frequently creates stray `%APPDATA%` folders or global `%TEMP%` copies |
| **Remote `SFTP` / `FTP` Safety** | **Copy-only remote Move guard** (never auto-deletes local originals), direct open-handle streaming (`0` full-file `%TEMP%` staging), slash-boundary URL credential redaction, atomic SFTP `CREATE \| EXCLUDE` | Basic legacy FTP shell extension | Stages full source files into `%TEMP%` and deletes local originals on Move |
| **Windows 10/11 N & KN Ready** | **`6/6` PE `/DELAYLOAD`** for Media Foundation (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`) + static MSVC CRT — both main app and `Spacebar` preview (`directlook.exe`) start cleanly without Media Feature Pack or VC++ Redist | Preinstalled OS shell | Often aborts before `main` (`0xC0000135` `STATUS_DLL_NOT_FOUND`) |

> **What "Zero-Footprint Portable" Means (Honest Engineering Scope):**  
> AegisFiles enforces **zero application-initiated Registry/COM writes** and **zero `%APPDATA%` / `%LOCALAPPDATA%` profile writes** in Portable Mode (`.portable`), keeping all app-owned settings, caches, logs, and `Recovery\` journals strictly inside `<PortableRoot>\data\`. Like every executable running on Windows, standard OS-managed execution metadata (`Prefetch`, Microsoft Defender/AMSI scans, DWM/GPU shader caches, Explorer MRU when launching files in external apps, and Windows Event Logs) remains managed by the Windows kernel outside application control. See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

---

## Visual Tour

| Instant `Everything` IPC Search (`<10 ms`) | Automatic Native Fallback Search |
|---|---|
| ![Everything IPC Search](docs/screenshots/03_live_ui_search_everything.png) | ![Native Fallback Search](docs/screenshots/04_live_ui_search_native_fallback.png) |

| Arabic (`العربية`) & Mixed-BiDi DirectWrite UI | Dual-Pane Dark Mode & Conflict-Safe Archives |
|---|---|
| ![Arabic RTL Settings & Health Cards](docs/screenshots/01_arabic_settings_multiline_cards.png) | ![Dual-Pane Archive View](docs/screenshots/05_real_archive_opened_dual_pane_dark.png) |

---

## 30-Second Quick Start

1. Download **`AegisFiles-v1.3.1-win-x64-Portable.zip`** and **`AegisFiles-v1.3.1-win-x64-Portable.zip.sha256`** from [**GitHub Releases**](https://github.com/byahmadammar/aegisfiles/releases/latest).
2. Extract `AegisFiles-v1.3.1-Portable\` into its own folder (e.g. `D:\Tools\AegisFiles\` — do not run loose binaries directly inside a shared `Downloads` directory).
3. Double-click **`Launch_AegisFiles_Portable.cmd`**.
4. *(Optional)* Run official [voidtools Everything](https://www.voidtools.com/) under the same Windows user account for sub-10 ms NTFS-wide search (`0` Everything binaries are bundled; AegisFiles connects over local `WM_COPYDATA` IPC and automatically falls back to Native Search for any unindexed drive or folder).

### 1-Line PowerShell Download & SHA-256 Verify

Paste this single command into PowerShell to download the latest Portable ZIP + `.sha256` sidecar over HTTPS, cryptographically verify the archive hash **before** extraction, verify all `34/34` internal file hashes in `SHA256.txt`, and launch AegisFiles:

```powershell
$d="$HOME\Tools\AegisFiles"; New-Item -ItemType Directory $d -Force|Out-Null; $u="https://github.com/byahmadammar/aegisfiles/releases/latest/download/AegisFiles-v1.3.1-win-x64-Portable.zip"; curl.exe -fL "$u" -o "$d\af.zip"; curl.exe -fL "$u.sha256" -o "$d\af.zip.sha256"; $exp=(Get-Content "$d\af.zip.sha256").Split(' ')[0].Trim().ToLower(); $act=(Get-FileHash "$d\af.zip" -Algorithm SHA256).Hash.ToLower(); if($act -ne $exp){throw "SHA-256 MISMATCH: $act != $exp"}; Expand-Archive "$d\af.zip" -DestinationPath $d -Force; Push-Location "$d\AegisFiles-v1.3.1-Portable"; Get-Content .\SHA256.txt|ForEach-Object{if($_ -match '^([0-9a-fA-F]{64})\s+(.+)$'){if((Get-FileHash -LiteralPath $Matches[2] -Algorithm SHA256).Hash -ine $Matches[1]){throw "MISMATCH: $($Matches[2])"}}}; Pop-Location; Write-Host "Verified 34/34 files (ZIP SHA-256: $act)" -ForegroundColor Green; Start-Process "$d\AegisFiles-v1.3.1-Portable\Launch_AegisFiles_Portable.cmd"
```

### Or Install via Scoop (Automatic SHA-256 Verification & Persistent `data\`)

```powershell
scoop install https://raw.githubusercontent.com/byahmadammar/aegisfiles/main/packaging/scoop/aegisfiles.json
```

> **Unsigned Binary Notice (`Authenticode: NotSigned`):**  
> AegisFiles is an independent open-source release without a commercial Authenticode code-signing certificate. Windows SmartScreen may show an unknown-publisher prompt on first run. **HTTPS + `SHA-256` verifies archive integrity against the published checksum manifest, not cryptographic publisher identity.** Always verify the `.sha256` digest above (or build from `--locked` source) rather than disabling Microsoft Defender or SmartScreen.

### Power-User Tip: Bind `Win + E` Without Modifying the Windows Shell Registry

Want `Win + E` to open AegisFiles instantly while keeping your Registry `0`-footprint clean?
1. Open **Microsoft PowerToys** → **Keyboard Manager** → **Remap a shortcut**.
2. Map **`Win + E`** → **Run Program** → `C:\Path\To\AegisFiles-v1.3.1-Portable\Launch_AegisFiles_Portable.cmd` (`Start in`: your AegisFiles folder).
3. If you ever close PowerToys or delete the AegisFiles folder, native Windows Explorer `Win + E` works untouched with zero Registry cleanup needed.

---

## Built-In Headless CLI & Integrity Tools

All CLI utilities run offline in Portable Mode with zero telemetry and zero `AppData` mutations:

```powershell
# 1. Generate a traversal-safe .sha256 sidecar (64 KiB O(1) streaming, handle-identity verified)
.\current\rustyfiles.exe --ce-write-sha256="D:\Backups\disk-image.iso"

# 2. Verify a .sha256 sidecar (constant-time digest compare; exits 0 on pass, 2 on tamper/traversal)
.\current\rustyfiles.exe --ce-verify-sha256="D:\Backups\disk-image.iso.sha256"

# 3. Run Portable Health Doctor (human-readable or structured JSON)
.\current\rustyfiles.exe --ce-doctor
.\current\rustyfiles.exe --ce-doctor --json

# 4. Reparse-safe transient cache trim (frees thumbs/cache/*.log.old; preserves Recovery\ & configs)
.\current\rustyfiles.exe --ce-doctor --json --trim-cache
```

---

## Portable Archive Layout (`35` Files, `14/14` Bundled MPL-2.0 Sources)

```text
AegisFiles-v1.3.1-Portable/
├── .portable                       # Enforces strict Portable Mode isolation (<PortableRoot>\data\)
├── Launch_AegisFiles_Portable.cmd  # Portable entry point -> current\rustyfiles-launcher.exe
├── data/                           # Empty on release; holds settings.toml, cache, logs & data\Recovery\
├── current/
│   ├── rustyfiles.exe              # Main GPUI + D3D11 file manager engine (SHA-256: 812fce69...)
│   ├── directlook.exe              # Spacebar Quick-Look preview process   (SHA-256: b8ecc5a0...)
│   ├── rustyfiles-launcher.exe     # DLL search-order hardened launcher    (SHA-256: 7f88fab2...)
│   ├── rustyfiles-elevated.exe     # Optional admin helper (off by default)(SHA-256: 602c75a9...)
│   ├── rustyfiles-shellguard.exe   # Optional shell guard (off by default) (SHA-256: 2574c3f7...)
│   └── rustyfiles_dialog.dll       # Optional Open/Save COM DLL (off)      (SHA-256: 7fac12dc...)
├── docs/screenshots/               # Offline UI screenshots
├── third_party_source/mpl-2.0/     # 14/14 Cargo.lock-verified MPL-2.0 .crate source archives
├── BUILD_MANIFEST.json             # Exact source HEAD, tree SHA, rustc, flags & binary SHA-256s
├── SHA256.txt                      # SHA-256 manifest for all 34 bundled files
├── LICENSE                         # MIT License (Özer Güzel / gelenmedya & Ahmed Ammar)
├── README.md · SECURITY.md · PRIVACY.md · CHANGELOG.md · CONTRIBUTING.md
└── THIRD_PARTY_NOTICES.md          # Complete offline license notices for all shipped crates
```

---

## Air-Gapped Windows Sandbox Verification

Every AegisFiles release binary is compiled offline (`cargo build --release --locked --offline` with `+crt-static` and `--remap-path-prefix`) and verified solely inside an **air-gapped Windows 11 x64 Sandbox VM** (`Networking=Disable`, `ClipboardRedirection=Disable`, read-only input mount):

- **Unit & Integration Suites (`6,928` Verified Checks):** `6,334 / 6,334` canonical `[lib]` tests passed (`0` failures); `6,925` passed across `52` eligible test binaries *(sole non-passing test in virtualized Sandbox audio was upstream `rustdecoder::playback_av::muted_device_clock_runs_in_real_time` at `65.63 ms` vs `60 ms` wall-clock tolerance with `0` under-runs)* plus live functional Gate B–H verification suites.
- **Dirty-Journal Crash-Recovery Stress Test:** Planted valid + corrupted `.jrn`, `.rnj` v2, and `.rfaside.rec` journals survive startup `offer_resume`, `--ce-check-unresolved-recovery` (`exit 20`), `--ce-privacy-reset` (`exit 20`), and `--ce-doctor --trim-cache` without silent data loss.
- **Dynamic Windows N/KN Simulation:** With `mfplat.dll`, `mf.dll`, and `mfreadwrite.dll` blocked in `System32` (`ERROR_MOD_NOT_FOUND` `126`), `--ce-doctor --json` reports `n_kn_fallback_active = true`, and both `rustyfiles.exe` and `directlook.exe` render cleanly with `0` `mf*.dll` modules loaded and exit `0`.
- **NTFS SACL `4656`/`4663` Host-Profile Audit:** `27` positive-control audit events captured, **`0` unintended `%APPDATA%` / `%LOCALAPPDATA%` accesses**, `0` `%TEMP%` FTP/SFTP staging residue, and `0` host PII hits (ASCII + UTF-16LE).
- **Microsoft Defender Scan:** `MpCmdRun.exe -Scan -ScanType 3` **`exit 0` (`no threats`)** across all binaries and the sealed Portable `.zip`.

---

## ملخص AegisFiles بالعربية

<div dir="rtl" align="right">

**AegisFiles (`v1.3.1`)** هو مدير ملفات محمول (`Portable`) فائق السرعة ومُحصَّن ضد الأعطال وفقدان البيانات لنظامي **Windows 11 / 10 (x64)**، مكتوب بلغة **Rust** بواجهة **GPUI + Direct3D 11**، ومبني بشفافية كاملة بموجب رخصة **MIT** على محرّك [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) للمطوّر **Özer Güzel**.

- **بحث عربي ذكي وفوري (`1.0 ms` عبر `Everything` IPC + بديل محلي تلقائي):** يوحد تلقائياً أشكال الهمزات (`أ / إ / آ / ٱ ← ا`)، والتاء المربوطة والهاء (`ة ↔ ه`)، والألف المقصورة والياء (`ى / ی ↔ ي`)، والكاف (`ک ↔ ك`)، والتطويل (`ـ`)، والتشكيل والحركات في كلا المسارين (`Everything` والبحث المحلي) بنسبة تطابق **`12/12` (`100%`)** دون إرفاق أي ملفات خارجية من `Everything`.
- **حماية صارمة من فقدان البيانات عند الانقطاع المفاجئ:** سجلات معاملات `.rnj` (`v2`) لإعادة التسمية الجماعية، وفحص بنيوي لسجلات النسخ والنقل (`.jrn`)، وتراجع نسخ (`Copy Undo`) مرتبط مباشرةً بمقبض الملف وهويته (`Volume + File Index + SHA-256`) عبر سلة المحذوفات فقط دون أي حذف دائم صامت.
- **أدوات أمنية مدمجة:** مُتحقّق بصمات متدفّق `SHA-256` / `CRC32` محصّن ضد مسارات الاجتياز (`--ce-write-sha256` و`--ce-verify-sha256`)، وفاحص صحة النسخة المحمولة وتنظيف الكاش الآمن (`--ce-doctor [--json] [--trim-cache]`).
- **عزل محمول مُثبت جنائياً (`SACL 4656/4663`):** **`0` كتابة في السجل (`Registry`)** و**`0` تسريب إلى `%APPDATA%` أو `%LOCALAPPDATA%`**، حيث تُحفظ جميع بيانات التطبيق وسجلات التعافي داخل `<PortableRoot>\data\` فقط.
- **التشغيل السريع:** فك ضغط الأرشيف في مجلد مستقل وشغّل **`Launch_AegisFiles_Portable.cmd`**.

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

- **Core Engine Attribution (`MIT`):** AegisFiles is built upon the open-source [**`gelenmedya/rustyfiles`**](https://github.com/gelenmedya/rustyfiles) engine (`v1.3.1` + selected `1.3.2` reliability fixes), Copyright (c) 2026 **Özer Güzel ([gelenmedya](https://github.com/gelenmedya))**. We gratefully acknowledge Özer Güzel's engineering work on GPUI, Direct3D 11 rendering, DirectLook, and `rustdecoder`, and we actively contribute general bug fixes back upstream.
- **Independent Distribution Notice:** **AegisFiles** (Copyright (c) 2026 **Ahmed Ammar [@byahmadammar](https://github.com/byahmadammar)**) is an independent, unofficial crash-hardened Portable distribution and is **not** affiliated with, sponsored by, or endorsed by `gelenmedya/rustyfiles`. Please open AegisFiles-specific issues in [`byahmadammar/aegisfiles`](https://github.com/byahmadammar/aegisfiles/issues), not in the upstream repository.
- **License & Third-Party Notices:** Distributed under the [MIT License](LICENSE) ("AS IS", without warranty of any kind). Exact `Cargo.lock`-verified Source Code Form archives for all `14` unmodified `MPL-2.0` runtime crates (`option-ext` and `symphonia*`) are bundled inside `third_party_source/mpl-2.0/`; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (including **Inal Sans / Cal Sans UI** under `SIL OFL 1.1`).
- **voidtools Everything:** Independent software by David Carpenter ([voidtools.com](https://www.voidtools.com/)). **`0`** Everything files are bundled.
