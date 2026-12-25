# AegisFiles v1.3.2 — Launch & Community Posts Kit

> **Publishing Note for Grok Bot:** Stagger this launch **5–7 days after `clipaegis v1.1.0`** (so the 3 launches space out across ~2–3 weeks: `buildreap v1.1.0` -> `clipaegis v1.1.0` -> `aegisfiles v1.3.2`). Every post below credits upstream [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (Özer Güzel, MIT) prominently and sticks strictly to verified `v1.3.2` numbers.

---

## 1. Reddit — `r/rust`

**Title:** `AegisFiles v1.3.2: Hardened Portable Windows 11 File Manager in Rust (GPUI + D3D11, Built on rustyfiles) — Now with a Strictly Read-Only MCP Stdio Server`

**Body:**

I maintain **AegisFiles** (MIT), an independent crash-hardened, zero-footprint Portable Windows x64 distribution built on Özer Güzel's excellent MIT-licensed [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) GPUI + Direct3D 11 engine.

I just wrapped `v1.3.2`. Rather than doing a blind upstream rebase that introduces GPUI churn, I cherry-picked 11 security, crash-safety, and RTL fixes from upstream `v1.3.2`–`v1.3.4` and added a zero-dependency, strictly read-only MCP stdio server (`--ce-mcp`).

What changed in `v1.3.2`:

- **Strictly read-only MCP (`aegisfiles --ce-mcp`):** Implemented in `crates/rf-app/src/ce_mcp.rs` with zero new crate dependencies. Supports both newline-delimited JSON-RPC 2.0 and `Content-Length` framing with a `16 MiB` frame cap enforced before allocation, negotiates MCP `2024-11-05` through `2025-11-25`, and exposes only 3 tools (`search_everything`, `ce_doctor`, `verify_sha256`), all marked `readOnlyHint: true`, `destructiveHint: false`. It never spawns `Everything.exe` and writes `0` bytes to disk.
- **Literal zero-write `--ce-doctor`:** Earlier, running `--ce-doctor` on a fresh portable extract still created an empty `data\Recovery` directory through `settings::recovery_dir()`. `v1.3.2` routes read-only checks through `rf_win::portable::data_dir_for` so `data\`, `%APPDATA%`, and `HKCU` stay completely untouched.
- **Synchronous launcher pass-through (`crates/rf-launcher`):** When invoked via Scoop's `aegisfiles` shim with any `--ce-*` flag, `rustyfiles-launcher.exe` now inherits stdio, waits synchronously, and forwards the child exit code while still running `SetDllDirectoryW("")` / `LOAD_LIBRARY_SEARCH_SYSTEM32` hardening first.
- **11 surgical upstream ports (`gelenmedya/rustyfiles`):** PDF shell COM crash avoidance, checked archive timestamps to prevent malformed-archive panics, oversize Recycle Bin pre-partitioning (no silent permanent delete), COM `RefCell` borrow-release before shell calls, `SWP_HIDEWINDOW` GPUI re-entrancy fix, async STA menu startup, Sandboxie `git status` guard, `.rustyfiles-cut-waits` cut-temp protection, elevated USB confirmation `MessageBoxW` (`HELPER_VERSION` v8), picker window re-entrancy fix, and Arabic/RTL F2 rename isolate-mark stripping (`U+2067`/`U+2069`).
- **Build & verification:** Static MSVC CRT (`+crt-static`), `/PDBALTPATH:%_PDB%`, `6/6` PE `/DELAYLOAD` checks for Windows N/KN (`0` static `mfplat.dll`/`mf.dll`/`mfreadwrite.dll` imports), `1,472` locked safe unit tests passing (`0` failed), `14/14` bundled `MPL-2.0` `.crate` archives verified against `Cargo.lock`, and `0` host PII hits.

Repo & portable release (MIT): https://github.com/byahmadammar/aegisfiles  
Upstream engine (MIT): https://github.com/gelenmedya/rustyfiles

Happy to answer questions on the Win32 handle-bound undo design, PE `/DELAYLOAD` verification, or keeping a hardened fork cleanly auditable alongside upstream.

---

## 2. Reddit — `r/Windows11`

**Title:** `AegisFiles v1.3.2 (Open-Source, MIT): Zero-Footprint Portable Windows 11 File Manager Built on RustyFiles — 0 Registry Writes, 1ms Everything IPC, Smart Arabic/RTL & Built-In SHA-256 Verifier`

**Body:**

*(Attach `docs/screenshots/aegisfiles-demo.gif`)*

If you use Windows 11 File Explorer and want something faster that stays strictly inside one portable folder without touching the Registry or `%APPDATA%`, I just released **AegisFiles v1.3.2** (free, open-source, MIT).

It is an independent crash-hardened Portable distribution built on Özer Güzel's [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) Direct3D 11 + GPUI file manager.

Key things it does differently:
- **Zero Registry & Zero `%APPDATA%` writes in Portable Mode:** Drop it in a folder (or install via Scoop) and everything lives in `data\`. Delete the folder and it is gone.
- **Works on Windows 10/11 N & KN out of the box:** Media Foundation DLLs (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`) are delay-loaded across all 6 binaries and the MSVC runtime is statically linked.
- **Fast search without bundling third-party binaries:** Connects over local IPC to voidtools Everything if you already run it, and automatically falls back to Native Search for unindexed drives or folders. Also normalizes Arabic hamza/taa-marbuta/diacritics consistently in both search paths.
- **Data-loss guards:** Transactional rename/copy journals, handle-bound Recycle-Bin-only Copy Undo (won't silently permanently delete files or wipe post-copy edits), oversize Recycle Bin pre-partitioning, and a built-in streaming `.sha256` sidecar generator/verifier (`--ce-write-sha256` / `--ce-verify-sha256`).
- **New in v1.3.2:** 11 upstream stability/security fixes from `rustyfiles`, a literal zero-write Portable Health Doctor (`--ce-doctor`), and a strictly read-only MCP server (`--ce-mcp`) if you want local AI tools to search files or check SHA-256 hashes without write access.

Note: binaries are currently unsigned (open-source, no commercial Authenticode cert), so verify the published `.sha256` or install via Scoop:

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles
```

GitHub: https://github.com/byahmadammar/aegisfiles

---

## 3. Hacker News — `Show HN`

> **Pre-check for Grok Bot:** Verify HN account karma has cleared `showlim` before posting.

**Title:** `Show HN: AegisFiles v1.3.2 – Hardened portable Windows file manager in Rust with read-only MCP`

**Body:**

AegisFiles is an independent, MIT-licensed portable Windows x64 file manager built on Özer Güzel's Rust + GPUI + Direct3D 11 `rustyfiles` engine (https://github.com/gelenmedya/rustyfiles).

I built it because I wanted a fast native Windows file manager I could carry in one portable directory with three strict constraints: zero Registry or `%APPDATA%` mutations, crash-safe file operations (handle-bound Recycle-Bin-only Copy Undo, transactional `.rnj`/`.jrn` journals, and CRC32 `.rfaside` archive staging), and clean startup on Windows N/KN systems without Media Foundation installed.

In `v1.3.2`:
- Cherry-picked 11 security, crash-safety, and RTL fixes from upstream `rustyfiles` `v1.3.2`–`v1.3.4` (checked archive timestamps, PDF shell COM avoidance, oversize Recycle Bin pre-partitioning, COM/GPUI re-entrancy fixes, cut-temp sentinel protection, Arabic F2 BiDi isolate stripping).
- Added a strictly read-only MCP stdio server (`aegisfiles --ce-mcp`) exposing only `search_everything`, `ce_doctor`, and `verify_sha256` (`readOnlyHint: true`, `16 MiB` frame cap enforced before allocation, zero new crates, zero disk writes).
- Fixed `--ce-doctor` so inspecting a fresh portable extract leaves `data\` completely empty (0 files/dirs written).
- Added synchronous stdio & exit-code pass-through in the hardened launcher (`rustyfiles-launcher.exe`) for `--ce-*` CLI commands.

Repo (MIT, static-CRT portable ZIP + `14/14` bundled MPL-2.0 `.crate` sources): https://github.com/byahmadammar/aegisfiles

---

## 4. X / Twitter Thread

**Tweet 1 (Attach `docs/screenshots/aegisfiles-demo.gif`):**
Shipped AegisFiles v1.3.2 — an open-source (MIT), zero-footprint portable Windows 11 file manager built in Rust on top of @gelenmedya's `rustyfiles` (GPUI + Direct3D 11).

0 Registry writes. 0 `%APPDATA%` writes. Built-in streaming SHA-256 verifier. And now a strictly read-only MCP server (`--ce-mcp`).

Thread on what went into v1.3.2:

**Tweet 2:**
1/ Cherry-picked 11 security, crash-safety & RTL fixes from upstream `gelenmedya/rustyfiles` v1.3.2–v1.3.4 without breaking portable isolation:
- PDF shell COM crash avoidance
- Checked archive timestamps (no malformed-archive panics)
- Oversize Recycle Bin pre-partitioning
- COM & GPUI re-entrancy fixes
- Arabic/RTL F2 rename BiDi isolate stripping

**Tweet 3:**
2/ Added a strictly read-only MCP stdio server (`aegisfiles --ce-mcp`) with zero new crates:
- Exposes ONLY 3 tools: `search_everything`, `ce_doctor`, `verify_sha256`
- Every tool marked `readOnlyHint: true`, `destructiveHint: false`
- 16 MiB pre-alloc frame cap, dual framing (`Content-Length` + NDJSON)
- Never spawns `Everything.exe` and writes 0 bytes to disk

**Tweet 4:**
3/ Verified live on compiled static-CRT x64 binaries:
- 1,472 locked safe unit tests passing (0 failed)
- 6/6 PE `/DELAYLOAD` checks passing (runs clean on Windows N/KN)
- 14/14 bundled MPL-2.0 `.crate` archives verified against `Cargo.lock`
- 0 host PII hits, Defender clean

Install in 2 lines with Scoop:
`scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket`
`scoop install aegisfiles`

https://github.com/byahmadammar/aegisfiles

---

## 5. LinkedIn Post

**Body:** *(Attach `docs/social-preview-1280x640.png` or `docs/screenshots/aegisfiles-demo.gif`)*

Just shipped **AegisFiles v1.3.2**, an open-source (MIT), zero-footprint portable file manager for Windows 11 written in Rust, built transparently on Özer Güzel's `gelenmedya/rustyfiles` (GPUI + Direct3D 11) engine.

Three engineering decisions that shaped this release:

1. **Surgical upstream security & crash porting over blind rebasing:** Instead of pulling unrelated UI churn, `v1.3.2` ports 11 targeted fixes from upstream `v1.3.2`–`v1.3.4`—including overflow-checked archive timestamps, PDF shell COM crash avoidance, oversize Recycle Bin pre-partitioning, GPUI/COM re-entrancy fixes, and Arabic/RTL F2 rename isolate-mark cleanup.
2. **Strictly read-only MCP for AI workflows (`aegisfiles --ce-mcp`):** AI agents shouldn't need delete permissions just to search files or verify checksums. The built-in stdio MCP server exposes exactly three read-only tools (`search_everything`, `ce_doctor`, `verify_sha256`) with a 16 MiB pre-allocation frame cap, zero new dependencies, and zero filesystem writes.
3. **Verifiable portability & Windows N/KN compatibility:** All 6 x64 binaries link the MSVC CRT statically, delay-load Media Foundation (`mfplat.dll`, `mf.dll`, `mfreadwrite.dll`), pass `1,472` locked safe unit tests, bundle `14/14` verified `MPL-2.0` corresponding `.crate` archives, and perform `0` Registry or `%APPDATA%` writes in Portable Mode.

Source & portable release (MIT): https://github.com/byahmadammar/aegisfiles  
Upstream engine: https://github.com/gelenmedya/rustyfiles

---

## 6. المنشور العربي (لمجتمعات المطوّرين العرب — LinkedIn / X / Reddit)

*(أرفق `docs/screenshots/07_live_v132_arabic_rtl_dark.png` أو `docs/screenshots/aegisfiles-demo.gif`)*

أطلقت اليوم إصدار **AegisFiles `v1.3.2`** — مدير ملفات محمول (`Portable`) مفتوح المصدر (`MIT`) لنظام **Windows 11**، مكتوب بلغة **Rust** بواجهة **Direct3D 11 + GPUI**، ومبني بشفافية كاملة على محرّك [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) للمطوّر **Özer Güzel**.

أهم ما أُضيف في `v1.3.2`:
- **دمج 11 إصلاحاً أمنياً واستقرارياً منتقًى** من إصدارات `rustyfiles` (`v1.3.2`–`v1.3.4`): حماية ضد أعطال معاينة ملفات PDF، وفحص آمن للطوابع الزمنية في الأرشيفات، ومنع الحذف الدائم الصامت للملفات الأكبر من سلة المحذوفات، وتنظيف رموز العزل الخفية (`U+2067`/`U+2069`) عند إعادة تسمية الملفات العربية بـ `F2`.
- **خادم `MCP` للقراءة فقط (`aegisfiles --ce-mcp`):** يتيح لأدوات الذكاء الاصطناعي البحث المحلي عبر `Everything` IPC، وفحص صحة النسخة المحمولة (`ce_doctor`)، والتحقق من بصمات `SHA-256` (`verify_sha256`) دون أي صلاحيات تعديل أو حذف، وبـ `0` كتابة على القرص.
- **عزل محمول فعلي:** `0` كتابة في `Registry` و`0` كتابة في `%APPDATA%`، وبحث عربي ذكي يوحّد الهمزات والتاء المربوطة والتشكيل تلقائياً، وعمل كامل على نسخ **Windows N/KN** بفضل `/DELAYLOAD` لمكتبات Media Foundation.

التثبيت السريع عبر Scoop:
```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles
```

المستودع والتحميل: https://github.com/byahmadammar/aegisfiles
