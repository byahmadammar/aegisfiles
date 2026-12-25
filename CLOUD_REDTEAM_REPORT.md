# AegisFiles — Cloud Red-Team Security Audit & Linux CI Hardening Report

> **Audit Classification:** Hostile Black-/White-Box Red-Team Security Audit & Iterative Adversarial Remediation (Waves 1–5)  
> **Repository:** `https://github.com/byahmadammar/aegisfiles.git`  
> **Base Commit (`HEAD`):** `5ee74f78466771af02d010a2e20b0bf37a364c2c` (`chore(release): stamp v1.3.2 Portable ZIP SHA-256 and release notes`, `Fri Dec 25 11:42:55 2026 +0200`)  
> **Audit Date:** December 25, 2026  
> **Final Verdict:** **PASS** — `0 CRITICAL`, `0 HIGH`, `0 MEDIUM` genuine security issues remaining across all 5 target security surfaces; full 17-crate Linux workspace builds and passes with `RUSTFLAGS="-D warnings"` (`2,474 passed; 0 failed; 82 ignored; 0 rustc/crate warnings`).

---

## 1. Executive Summary & Audit Metadata

### 1.1 Environment & Zero-Push Ground-Truth Verification

| Metadata Field | Verified Value |
|---|---|
| **Target Repository** | `https://github.com/byahmadammar/aegisfiles.git` (`/home/antigravity/aegisfiles`) |
| **Base Commit (`git rev-parse HEAD`)** | `5ee74f78466771af02d010a2e20b0bf37a364c2c` (shallow 1-commit checkout) |
| **Remote Sync (`git rev-list --left-right --count HEAD...@{upstream}`)** | `0\t0` (**0 commits created, 0 commits pushed — strict zero-push confirmed**) |
| **Lockfile Integrity (`git diff Cargo.lock \| wc -l`)** | `0` lines (**`Cargo.lock` completely untouched; `--locked` enforced everywhere**) |
| **Operating System / Kernel** | Ubuntu 24.04.5 LTS (`Linux devbox 6.18.65 x86_64`) |
| **Rust Toolchain** | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0 (3acc79c0c 2026-11-05)` (Edition 2024) |
| **Linux Dev Libraries Installed** | `libxkbcommon-dev` (`1.6.0`), `libxkbcommon-x11-dev` (`1.6.0`), `libxcb-xkb-dev` — exact parity with `.github/workflows/ci.yml` (`check-linux-app`), supplementing preinstalled `xcb 1.15`, `freetype2 26.1.20`, `fontconfig 2.15.0` |
| **Working Tree Footprint** | `232` modified tracked files (`+25,628 / -2,861` lines) + `1` new production module (`crates/rf-archive/src/posix_fs.rs`, `1,070` lines) + this report (`CLOUD_REDTEAM_REPORT.md`); `0` stray/temp files |

### 1.2 Multi-Wave Adversarial Methodology & Brutal Honesty Disclosure

Rather than performing a single-pass static review, this audit operated across **five adversarial waves** combining parallel exploit engineering, native Linux execution of previously unrun `rf-app`/`rf-archive`/`rf-elevate` tests, and **two independent read-only hostile verifier rounds**:

1. **Wave 1 — Clean Recon & Linux CI Baseline:** Established verbatim failure telemetry on the unmodified repository. The official Linux CI job (`rf-linux`) failed to compile, full-workspace `cargo check/test --workspace` aborted immediately with 16 `E0425` errors in `windows-future v0.3.2`, `rf-app` suffered 1,032 lib / 1,237 `--all-targets` errors, `rf-archive` failed 5 unit tests with 8 warnings, and `rf-convert` failed 1 unit test.
2. **Wave 2 — Parallel Red-Team Audit & Remediation Across All 5 Surfaces + Linux Workspace Gating:** Exploited and hardened SFTP/FTP/remote credential redaction, path traversal/confinement across Windows/Linux/archive/nearby/Velopack, atomic file operations & symlink/FIFO TOCTOU, SHA-256/update integrity, and Arabic/RTL search + BiDi/Trojan-Source + Everything PCRE ReDoS. Scoped Windows-only dependencies in the 6 Windows-only crates to `[target.'cfg(windows)'.*]` with zero `Cargo.lock` diff.
3. **Wave 3 — Full-Workspace Linux Compilation & Native `rf-app` Test Bring-Up:** Resolved all 1,032/1,237 `rf-app` Linux compile errors without weakening lints on Windows. Running `rf-app` tests natively on Linux **caught 3 genuine CI-breaking regressions** that would have broken Windows CI too (`addons.rs` `.tmp` vs `.zip` breaking `rf_archive::extract`; `bookmarks.rs` `MAX_HTML_DEPTH + 2` stack drop; `bulk_rename.rs` ext4/tmpfs immediate inode reuse), plus an `icon_theme.rs` backslash/drive escape.
4. **Wave 4 — Independent Hostile Verifier Round 1 (Brutally Honest Catch):** A dedicated read-only adversarial verifier (`verifier-sec`) attacked every Wave 2–3 patch and **uncovered 4 CRITICAL, 8 HIGH, and 12+ MEDIUM second-order bypasses & defects**, including forged `.rfaside.rec` `part` arbitrary file deletion, Velopack delta/`unsafe_apply_updates` SHA-256 skip, `lib/net/evil.dll.` trailing-dot Authenticode bypass, Linux self-move directory destruction & trailing-`/` `O_NOFOLLOW` wipe, 4 credential-redaction bypasses (`p@ss/word@host`, `TOPSECRET://`, `pa/s)s@host`, trailing bare prose creds), Kelvin sign `U+212A` NTFS privilege-boundary bypass, 4-wildcard Everything PCRE ReDoS (`>10s`), `sync_parent_dir(&dir.join("."))` wrong-directory fsync, and balanced CVE-2021-42574 Trojan Source isolates in code blocks. **Every single finding was remediated.**
5. **Wave 5 — Independent Hostile Verifier Round 2 & Final Closure:** A second independent hostile verification pass confirmed **all 4 CRITICAL findings from Wave 4 were closed (`0 CRITICAL` remaining)**, while exposing **6 HIGH and 6 MEDIUM deep edge-case bypasses**:
   - **31 non-ASCII BMP NTFS `$UpCase` false-aliasing pairs** (`ẞ`/`ß`, `Å`/`Å`, `Ω`/`Ω`, `ϴ`/`Θ`, + 27 Greek polytonic chars) in `ntfs_fold_case` across 6 files.
   - **0-wildcard quoted Arabic phrase exponential PCRE ReDoS** (`"ا ? ? ? ? ? ? ة"` hitting `PCRE2_ERROR_MATCHLIMIT` `10,000,000` steps in **569 ms** on a 47-char filename in `libpcre2-8` / **7.67 s** in Perl due to non-possessive `\s+`).
   - **Trailing `/.` `O_NOFOLLOW` symlink-dereference bypass** (`lstat("/tmp/sym_dir/.")` & `open("/tmp/sym_dir/.", O_DIRECTORY|O_NOFOLLOW)` resolving `sym_dir` -> recursive directory wipe across `rf-linux/src/ops.rs`, `platform.rs`, `rf_core::sec`, `ce_doctor.rs`, `bulk_rename.rs`).
   - **`\\?\Z:\` and flag-glued `cmd /cZ:\` mapped-drive bypasses** + quoted-command argument regression in `settings_transfer.rs`.
   - **Remote native search `FILE_SHARE_DELETE` + unverified `resolved_sr` scope redirect** in `everything.rs` and **network-path `dst_parent` subdirectory reparse skip** in `fastcopy.rs`.
   - Dangling symlink -> NFS mount bypass in `validate_local_disk_path`, `all_at_final` unlocked `.rnj` unlink, `ce_doctor.rs` `sublink/../Recovery` early break, `rf-shellguard` `aarch64` `O_NOFOLLOW` hex/octal typo (`0x10000` vs `0x8000`), `everything.rs` `regex:`-prefix/`\&`/`U+FDF2` parity, and cross-module `shutdown_guard` test race.
   - **All 12 Wave 5 items were surgically fixed and independently verified `PASS`**, followed by a final read-only full-workspace `-D warnings` build/test, Windows AST, and Git hygiene verification (**`PASS`**).

### 1.3 Summary Severity Matrix (All 6 Surfaces, Waves 1–5)

| Audit Surface | Critical | High | Medium | Info | Total Actionable | Open After Wave 5 |
|---|---:|---:|---:|---:|---:|---:|
| **Surface 1:** SFTP / FTP / Remote URL Redaction & Upload Integrity | 2 | 2 | 0 | 0 | **4** | **0** |
| **Surface 2:** Path Traversal, Canonicalization, Symlinks & Privilege Boundaries | 8 | 5 | 0 | 0 | **13** | **0** |
| **Surface 3:** Atomic File Ops, Crash Recovery, Dirfd Pinning & Symlink/FIFO TOCTOU | 4 | 5 | 1 | 0 | **10** | **0** |
| **Surface 4:** SHA-256 / Cryptographic Verification & Update Integrity | 3 | 3 | 2 | 0 | **8** | **0** |
| **Surface 5:** Arabic / RTL Search, BiDi/Trojan-Source & Everything PCRE ReDoS | 2 | 3 | 3 | 0 | **8** | **0** |
| **Surface 6:** Linux CI Compilation, Workspace Gating, Warnings & Test Portability | 2 | 2 | 1 | 1 | **5** | **0** *(1 Info preserved)* |
| **TOTAL** | **21** | **20** | **7** | **1** | **48** | **0** |

#### Independent Hostile Verifier Catch Breakdown (Second-Order Bypasses Caught & Closed)

| Verification Wave | Verdict at Audit Time | Critical Caught | High Caught | Medium Caught | Post-Fix Re-Verification |
|---|---|---:|---:|---:|---|
| **Wave 4 (`verifier-sec`)** | `ISSUES_FOUND` | 4 | 8 | 12+ | All 4 CRITICAL closed; 8 HIGH/Medium verified or rolled into Wave 5 |
| **Wave 5 (`verifier-sec`)** | `ISSUES_FOUND` -> **`PASS`** | 0 | 6 | 6 | **12/12 PASS** (`0 CRITICAL / 0 HIGH / 0 MEDIUM` remaining) |
| **Wave 4 & 5 Build/Test (`verifier-build-2`, `final-verifier`)** | **`PASS`** | 0 | 0 | 0 | **`EXIT 0`, 0 crate warnings, 2,474 passed / 0 failed / 82 ignored** |

---

## 2. Linux CI Baseline vs. Post-Fix Verification

### 2.1 Clean Linux Clone Baseline Failures (Before Remediation)

Running standard Cargo checks and tests on the clean clone (`5ee74f78466771af02d010a2e20b0bf37a364c2c`) exposed widespread compilation breaks, test failures, and compiler warnings:

| Target / Command (Clean Baseline) | Exit Code | Verbatim Baseline Failure / Warning Telemetry |
|---|---:|---|
| `cargo check --workspace` / `--all-targets` / `cargo test --workspace --no-fail-fast` | `101` | **16x `error[E0425]`** in `windows-future v0.3.2` (`IMarshal` / `marshaler` at `bindings.rs:87,89,255,257,422,572,574,752,927`; `submit` at `async_spawn.rs:264,281,298,315`) pulled unconditionally by 6 Windows-only workspace crates (`rf-win`, `rf-glass`, `rf-shellguard`, `rf-elevate`, `rf-launcher`, `tools/gpustress`). Also emitted `play_window` example output collision (`rf-player` vs `rustdecoder`) and `gpui_bench_metrics` unused-patch notice. |
| `cargo check/test --locked -p rf-linux` *(Official Linux CI job)* | `101` | **BROKEN — 3x `error[E0425]`** in shared `crates/rf-win/src/sftp.rs` (`L322` `redact_remote_url`, `L1093` & `L1168` `local_handle_stamp`) missing from `crates/rf-linux/src/stubs.rs` (`pub mod remote`). Once unblocked, 3 pre-existing Linux test failures also existed in `sftp.rs` (`local_name_ok` / `comes_down` / `download_checked`). |
| `cargo check --locked -p rf-app` / `--all-targets` | `101` | **BLOCKED — 1,032 lib errors / 1,237 `--all-targets` errors:** `873` errors (`84.6%`) from 2 missing `#[cfg(windows)]` module gates in `rf-app/src/lib.rs` (`pub mod dock;` L58, `mod picker;` L104 colliding with `linux_stubs`); `159` errors across 17 files from unmirrored `rf-win` APIs (`everything::*`, `shutdown_guard`, `journal::Writer`, `drives::validate_local_disk_path`, `fastcopy::*`, `fileops::CommittedCopyArtifact`, `fastrecycle::*`, `dll_guard`, Win32 calls in `lib.rs`); `+205` test-only errors; missing `libxkbcommon-dev`/`libxkbcommon-x11-dev` for linking. |
| `cargo test --locked -p rf-archive --lib` | `101` | **5 FAILED (119 passed, 5 failed, 2 ignored) + 7 lib / 8 lib-test `dead_code` warnings** (`lib.rs:215,227,323,2306,2339,2354,2382,7509`; `checksum.rs:14` `REPARSE_POINT_ATTR`): (1) `a09_v3_readonly_hidden_preserved_and_rollback_and_crash_recovery`, (2) `a09_put_over_checks_identity_restores_readonly_and_warns_on_large_zone_id`, (3) `a_damaged_member_does_not_replace_the_file`, (4) `taken_names_are_asked_about_and_the_answers_hold` (non-Windows `capture_regular_file_id` returned `Ok(None)`), (5) `parwrite::tests::writes_everything_and_renames_clashes` (`NotFound` on `stem (1)` vs `stem (2)` retry). |
| `cargo test --locked -p rf-convert --lib` | `101` | **1 FAILED (86 passed, 1 failed, 1 ignored):** `tests::the_target_name_is_the_sources_name_with_the_new_extension` (`lib.rs:842` hardcoded `C:\p\IMG_0001.HEIC`, where `\` is a valid filename char on Unix). |
| `rf-core`, `rf-nearby`, `rf-dialog`, `rf-player`, `rustdecoder` | `0` / `101` | `rf-core`: `1` `unused_assignments` warning (`dcjpeg.rs:247`). `rf-nearby`: `1` deprecation warning (`tls.rs:19` `ring::default_provider`). `rf-dialog`: `2` `dead_code` warnings + `--all-targets` fails on Win-only `examples/probe.rs`. `rf-player`: `--all-targets` fails on Win-only `tests/source.rs` (7 errs), `tests/present.rs`, `examples/play_window.rs` (20 errs) + `play_window` binary collision. `rustdecoder`: `1` `dead_code` warning (`audio.rs:656,689`) + `--all-targets` fails on Win-only `examples/soak_window.rs` (9 errs) & unused imports in `tests/common/mod.rs:11,14`. |

### 2.2 Post-Fix Full-Workspace Strict Verification (`-D warnings`, `--locked`)

| Verification Command | Exit Code | Wall Duration | Rustc / Crate Warnings | Cargo Manifest Notice | Outcome |
|---|---:|---:|---:|---|---|
| `RUSTFLAGS="-D warnings" cargo check --locked --workspace --all-targets` | **`0`** | `34.95s` *(warm: `1.13s`)* | **`0`** | `1` pre-existing `gpui_bench_metrics` notice (see §2.4) | **PASS** |
| `RUSTFLAGS="-D warnings" cargo test --locked --workspace --no-fail-fast` | **`0`** | `68.55s` (`2.75s` compile) | **`0`** | `1` pre-existing `gpui_bench_metrics` notice (see §2.4) | **PASS — 2,474 passed, 0 failed, 82 ignored** |

### 2.3 Verbatim Per-Crate Test Breakdown (All 17 Workspace Crates / 75 Suites)

| Crate / Target Group | Suites | Passed | Failed | Ignored | Notes |
|---|---:|---:|---:|---:|---|
| `rf-app` | 3 | **1,107** | 0 | 14 | `lib`: 1,107/0/14; `directlook`: 0/0/0; `main`: 0/0/0 |
| `rf-core` | 1 | **606** | 0 | 61 | `lib`: 606/0/61 (incl. all `entry`, `history`, `sec`, `organize`, `addrcmd`, `desktop`, `namefilter`, `tags` suites) |
| `rf-linux` | 1 | **195** | 0 | 0 | `lib`: 195/0/0 (incl. all 17 shared `sftp::tests::*` live SSH/SFTP loopback tests, `ops`, `platform`, `search`, `stubs`) |
| `rustdecoder` | 27 | **142** | 0 | 3 | `lib`: 49/0/0; 10 active integration suites (`avi` 9/0/1, `container_robust` 1, `dnx` 12, `hevc` 2/0/1, `mkv` 12, `mp4` 4/0/1, `mp4_frag` 23, `mxf` 10, `prores` 10, `ts` 10); 16 Win/GPU-gated suites |
| `rf-archive` | 1 | **135** | 0 | 2 | `lib`: 135/0/2 (2 pre-existing ignored: `winrar::real_rar_roundtrip`, 4 GiB `aes_zip64_past_4_gib`) |
| `rf-startup` | 1 | **99** | 0 | 0 | `lib`: 99/0/0 |
| `rf-convert` | 1 | **87** | 0 | 1 | `lib`: 87/0/1 |
| `rf-elevate` | 2 | **27** | 0 | 0 | `lib`: 27/0/0 (all pure-Rust privilege-boundary tests now run natively on Linux!); `main`: 0/0/0 |
| `rf-nearby` | 2 | **24** | 0 | 0 | `lib`: 16/0/0; `tests/loopback.rs`: 8/0/0 |
| `rf-jxl` | 2 | **21** | 0 | 1 | `lib`: 10/0/0; `tests/roundtrip.rs`: 11/0/1 |
| `rf-player` | 6 | **21** | 0 | 0 | `lib`: 4, `convert`: 4, `mp3`: 2, `player`: 6, `source`: 5, `present`: 0 (`cfg(windows)`) |
| `rf-dialog` | 1 | **9** | 0 | 0 | `lib`: 9/0/0 |
| `rf-launcher` | 2 | **1** | 0 | 0 | `main`: 1/0/0 (`is_ce_headless_arg` runs natively on Linux); `open`: 0/0/0 |
| `rf-win` | 1 | **0** | 0 | 0 | `#![cfg(windows)]` (verified via standalone harnesses + `rustfmt` AST + `windows-0.62.2` audit) |
| `rf-glass` | 1 | **0** | 0 | 0 | `#![cfg(windows)]` (`build.rs` shader compile gated cleanly) |
| `rf-shellguard` | 7 | **0** | 0 | 0 | `#![cfg(windows)]` (`statefile.rs` verified via 19/19 standalone `-D warnings` tests) |
| `gpustress` | 1 | **0** | 0 | 0 | `cfg(windows)` binary |
| Doc-tests (15 lib crates) | 15 | **0** | 0 | 0 | `0` failures across all 15 library crates |
| **GRAND TOTAL (17 crates)** | **75** | **2,474** | **0** | **82** | **`0` failed, `0` measured, `0` filtered out** |

### 2.4 Transparent Note on Pre-Existing `gpui_bench_metrics` Cargo Manifest Notice

With `RUSTFLAGS="-D warnings"`, **zero** rustc or crate warnings occur anywhere in the 17-crate workspace. Cargo itself emits **one** pre-existing manifest notice originating from `Cargo.toml:225` and locked at `Cargo.lock:11919-11922`:

```text
warning: patch `gpui_bench_metrics v0.3.0 (https://github.com/gelenmedya/rf-gpui?rev=554c317187cb72b63b8fdba12fe4bfba923784da#554c3171)` was not used in the crate graph
```

Per repository rules (`AGENTS.md:25`), `Cargo.lock` must not be modified unless a change is specifically about dependencies, and removing `Cargo.toml:225` without regenerating `Cargo.lock` breaks `cargo --locked`. We therefore preserved both files untouched (`git diff Cargo.lock` = `0` lines). If maintainers opt to prune this unused patch in a dedicated dependency maintenance commit (followed by `cargo update --workspace`), the exact 1-line `Cargo.toml` change is:

```diff
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -222,5 +222,4 @@ incremental = true
 [patch.crates-io]
 # rf-gpui: our fork of the official GPUI (github.com/gelenmedya/rf-gpui, branch `rf`; what it carries is in its FORK.md).
 # Every gpui crate comes from it, and gpui-component 1.0 with the one line the newer GPUI needs (its `compat` folder).
-gpui_bench_metrics = { git = "https://github.com/gelenmedya/rf-gpui", rev = "554c317187cb72b63b8fdba12fe4bfba923784da" }
 gpui_derive_refineable = { git = "https://github.com/gelenmedya/rf-gpui", rev = "554c317187cb72b63b8fdba12fe4bfba923784da" }
```

### 2.5 Windows CI Compile-Safety, Standalone Verification & `libpcre2-8` Benchmark Audit

Because this audit executed on Linux x86_64 while AegisFiles' primary desktop target is Windows (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`), every Windows-only and Windows-gated edit underwent four independent verification layers:

1. **141 / 141 Windows Files AST Parse Check (`rustfmt --edition 2024 --emit stdout`):** Every modified `.rs` file in `rf-win`, `rf-elevate`, `rf-shellguard`, `rf-glass`, `rf-launcher`, `tools/gpustress`, `rf-archive` (+ `posix_fs.rs`), `rf-app` Windows modules (`installer.rs`, `lib.rs`, `bulk_rename.rs`, `undo.rs`, `settings_merge.rs`, `bookmarks.rs`, `main.rs`, `bin/directlook.rs`), `vendor/velopack` (`manager.rs`, `misc.rs`), `rf-dialog`, `rf-player`, and `rustdecoder` parsed with **exit code 0 and empty stderr** (including all 8 Wave-5 Windows files re-verified in final sign-off).
2. **`windows-0.62.2` / `windows-strings-0.5.1` API & Feature Signature Audit:** Every newly introduced Win32 FFI call was verified verbatim against `/opt/cargo/registry/src/.../windows-0.62.2` and crate feature flags:
   - `GetFinalPathNameByHandleW` & `GETFINALPATHNAMEBYHANDLE_FLAGS(0)` (`fastrecycle.rs`, `everything.rs`)
   - `GetSecurityInfo`, `ConvertSidToStringSidW`, `LocalFree(Some(HLOCAL(...)))`, `SE_FILE_OBJECT`, `OWNER_SECURITY_INFORMATION`, `PSECURITY_DESCRIPTOR`, `PSID`, `PWSTR::to_string` (`fastrecycle.rs`)
   - `FtpOpenFileW`, `FTP_FLAGS(FTP_TRANSFER_TYPE_BINARY.0 | INTERNET_FLAG_RELOAD)`, `InternetReadFile` (`ftp.rs`; `FtpGetFileW` cleanly removed)
   - `GetFileType`, `FILE_TYPE_DISK`, `GetFileInformationByHandle`, `SetFileInformationByHandle`, `FILE_BASIC_INFO`, `FileBasicInfo` (`hash.rs`, `fastdelete.rs`, `remote.rs`, `bulk_rename.rs`)
   - `GetLastError` / `ERROR_INSUFFICIENT_BUFFER` (`everything.rs`), `GetWindowLongPtrW` (`shutdown_guard.rs`), `MoveFileExW` (`rf-nearby/src/transfer.rs`), `velopack::bundle::load_bundle_from_memory(&[u8])` (`installer.rs` -> `bundle.rs:855`), `rf_core::sec::create_unique_temp_file` (`sftp.rs`, `ftp.rs`, `addons.rs`).
   - All 89 `#[cfg(windows)]` binary/example wrappers verified: zero inner attributes inside `mod win_main`, `#[path]` preserved at crate root in `rf-launcher/src/open.rs`, zero x86-only assumptions affecting `aarch64-pc-windows-msvc`, and zero `Cargo.lock` drift across all 8 modified `Cargo.toml` manifests.
3. **Standalone `rustc --edition 2024 --test -D warnings` Execution of Windows-Only Logic:**
   - `rf-shellguard/src/statefile.rs`: **19 passed; 0 failed** (`0` warnings; verified `0` non-test `.unwrap()` obeying `#![deny(clippy::unwrap_used)]`).
   - `rf-win/src/everything.rs` (path policy, query hardening, `remote_handle_matches_expected`, `ntfs_fold_case`, Arabic IPC expansion): **3 passed; 0 failed** (`0` warnings) + **10/10 real regex compile & match suites**.
   - `rf-win/src/shutdown_guard.rs` (ref-counted + monotonic epoch barrier & re-entrant flusher): **2 passed; 0 failed** (`0` warnings).
   - `rf-win/src/{fileops.rs, fastdelete.rs, fastrecycle.rs, fastcopy.rs, journal.rs}`: **1 passed; 0 failed each** (`0` warnings).
4. **Real `libpcre2-8.so.0` Benchmark Results (UTF + UCP, 250-char adversarial subjects — Everything IPC ReDoS Closure):**
   - **Before Wave 4 fix:** `*ا*ا*ا*ا*ب` (4 non-possessive `.*`s) -> `0.86s` on 70-char subject, **`>10s`** on 100-char subject ($O(N^5)$).
   - **Before Wave 5 fix:** `"ا ? ? ? ? ? ? ة"` (0 `*` wildcards, non-possessive `\s+`) -> **`PCRE2_ERROR_MATCHLIMIT` (`10,000,000` steps) in `569 ms`** on a single 47-char filename (`"ا" + " ".repeat(45) + "x"`; Perl: **`7.67 s`**); `"ا*ا*ة"` -> `114–148 ms` on `"ا".repeat(250)`.
   - **After Wave 5 fix (`\s++`, `MAX_ARABIC_REGEX_WILDCARDS = 1`, `MAX_ARABIC_REGEX_QMARKS = 4`, `MAX_ARABIC_REGEX_WS_RUNS = 8`):**
     - `"ا ? ? ? ? ? ? ة"`, `"ا ? ? ? ? ? ? ? ? ? ? ة"`, `"ا*ا*ة"`, `"*ا*ا*ا*ا*ب"`: **all fail-safe bail out (`false`)**.
     - Max-allowed `"ا ? ? ? ? ة"` on `"ا" + " "*250 + "x"`: **`0.322 ms`** (positive match on `"أ a b c d ه"`: **`0.067 ms`**).
     - Max-allowed `"ا*ة"` on `"ا"*250`: **`1.273 ms`**.
     - `U+FDF2` (`ﷲ`) on `"اللَّه"`: **`0.005 ms`** (**all `< 5 ms`, zero `PCRE2_ERROR_MATCHLIMIT`**).
5. **Test-Integrity & Lint-Allow Audit:** **0 deleted tests**, **0 added `#[ignore]`**, **0 weakened or skipped security tests**. Crate-level `allow(dead_code)` / `allow(unused_imports)` in `crates/rf-app/src/lib.rs:6-7` are strictly scoped to `target_os = "linux"`, keeping all lints 100% enforced on Windows.

---

## 3. Complete Red-Team Findings Catalog

> **Notation:** Each finding lists its stable ID, Wave origin (including explicit **`[Wave 4 Bypass]`** / **`[Wave 5 Bypass]`** markers for second-order vulnerabilities exposed during independent hostile verification), severity, exact file paths, root cause, concrete adversarial PoC, remediation applied, and verifying adversarial test(s).

---

### Surface 1: SFTP / FTP / Remote URL Redaction & Upload Integrity

#### `S1-01` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Multi-URL, Slash/Backslash Password, `%3A`, Query/Fragment, Prose & `ftpes://` Credential Leaks
- **Files:** `crates/rf-core/src/history.rs:233-316,523-777`, `crates/rf-win/src/remote.rs:288-295`, `crates/rf-app/src/workspace.rs:1779,8791,9258-9271,15570-15630`, `crates/rf-app/src/ops.rs:456-478,643-652`, `crates/rf-app/src/bookmarks.rs:30-39,392-405`
- **Root Cause:**
  - Original redactors used single `find("://")` (leaking credentials in 2nd+ URLs), split authorities at the first `/` (leaking passwords containing `/` or `\`), ignored `%3A`-encoded colons, empty usernames (`sftp://:SECRET@host`), truncated URLs lacking `@` (`sftp://alice:SECRET/dir`), query secrets (`?password=`, `?token=`), and `#fragment` secrets.
  - Downstream UI/storage callers (`history::display_name`, `workspace::remote_breadcrumbs`, `ops::clipboard_name`) split on `/` *before* calling `redact_credentials`, slicing passwords containing `/` in half and leaking plaintext secrets into tab titles, clipboard, `folder_history.json`, `bookmarks.json`, and saved sessions (`Location::Search { root, .. }`).
  - **Wave 4 Independent Verifier Bypasses:** Four subtle edge cases survived Wave 2: (1) password with `@` + `/` without trailing path or `:port` (`sftp://user:p@ss/word@host.example`) or multi-slash without `@` in the middle (`sftp://user:p@1/SECRET/p@2@host:22/dir`); (2) password with `/` + `://` (`sftp://user:p1/TOPSECRET://foo@host/dir`) misinterpreted as a 2nd scheme; (3) password with `/` + prose delimiters `)`/`]`/`"`/`'`/`>` (`sftp://alice:pa/s)s@host/dir`); (4) bare `user:pass@host` in prose *after* a `scheme://` URL (`"upload to sftp://u1:P1@h1/dir failed: u2:SECRET@h2"`). In addition, `workspace.rs:set_pinned`/`breadcrumbs` missed `ftpes://`, persisting plaintext `ftpes://user:SECRET@host/dir` into `settings.toml`, and `bookmarks::parse_html` left `<H3>` folder labels unredacted before save.
- **Adversarial PoC Inputs:**
  - `copy sftp://u1:P1@h1/a to FTPS://u2:P2@h2/b`
  - `sftp://user:p@ss/word@host.example`, `sftp://user:p@1/SECRET/p@2@host:22/dir`
  - `sftp://user:p1/TOPSECRET://foo@host/dir`, `sftp://alice:pa/s)s@host/dir`
  - `"upload to sftp://u1:P1@h1/dir failed: u2:SECRET@h2"`
  - `ftpes://user:SECRET@host/dir` pinned to sidebar -> written to `settings.toml`
- **Fix Applied:** Built one canonical redactor in `crates/rf-core/src/history.rs` (`redact_remote_url`, `redact_credentials`, `display_name`) delegated to across `rf-win/src/remote.rs`, `rf-linux/src/stubs.rs`, `sftp.rs`, `ftp.rs`, `sftp_ask.rs`, `workspace.rs`, `ops.rs`, and `bookmarks.rs`. Added `find_credential_tail_end`, `inside_prev_password` in `find_scheme_starts`, backward `@` scanning in `redact_one_scheme_segment`, `redact_after_host` for trailing bare prose creds, `ftpes` in `is_site_root` & `workspace::is_remote_url_path`/`sanitize_pin_path`, pre-split redaction in `display_name`/`remote_breadcrumbs`/`clipboard_name`/`clipboard_path`, and immediate `<H3>` redaction in `bookmarks::parse_html`.
- **Adversarial Tests:** `rf_core::history::tests::{redteam_redact_special_passwords_empty_user_pass_ipv6_and_mixed_schemes, redteam_redact_query_fragment_multi_url_malformed_and_controls, redteam_display_name_never_leaks_credentials_across_slashes_or_queries, redteam_wave4_all_four_redaction_bypasses_closed}`, `workspace::tests::redteam_session_text_and_remote_breadcrumbs_never_leak_credentials`, `ops::clipboard_redaction_tests::redteam_clipboard_name_and_path_redact_before_splitting_and_preserve_local_paths`, `bookmarks::tests::bookmark_for_path_and_save_redact_remote_credentials`.

#### `S1-02` [CRITICAL] [Wave 1–2] — Credential-as-Host Leak, IPv6/Port Parsing Bypasses, `%3A` Userinfo Leak & CRLF/BiDi/`Question` Dialog Spoofing
- **Files:** `crates/rf-win/src/sftp.rs:50-296,450-464`, `crates/rf-win/src/ftp.rs:52-194`, `crates/rf-app/src/sftp_ask.rs:8-95`
- **Root Cause:** `SftpUrl::parse` and `FtpUrl::parse` fell back to `(hostport, default_port)` on non-numeric ports, parsing `sftp://alice:TOP_SECRET/dir` as `host = "alice:TOP_SECRET"` and leaking `TOP_SECRET` into `FtpUrl::Debug`, `SftpUrl::target()`, interactive `sftp_ask` dialogs, and `known_hosts`. Both accepted `?`/`#` in hosts, malformed IPv6 (`[::1]:abc`, `[::1`), port `0`, `%3A`-encoded passwords in `user`, and `\r\n`/`\0`/BiDi overrides (enabling FTP command injection and `Question` `\n`-framing forgery). Furthermore, `sftp::fail` passed `\u{1}sftp:` verbatim, letting a hostile SSH/SFTP server spoof `Question::UnknownKey` or `Question::Password` prompts, while `sftp_ask.rs` rendered untrusted `target`/`algorithm`/`fingerprint`/error strings raw.
- **Adversarial PoC Inputs:** `sftp://alice:TOP_SECRET/dir`; `ftp://user:pw@host/a\r\nDELE /etc/passwd`; server banner `"\u{1}sftp:password\nfake@host\nspoofed"`; RLO `\u{202E}` inside host fingerprint/target.
- **Fix Applied:** Implemented strict `parse_host_port` (valid IPv6 bracket handling, non-zero `u16` port, rejecting non-numeric ports, `?`, `#`, whitespace, controls, BiDi), `%3A` userinfo splitting, multi-pass `//` collapse, and `.`/`..` segment rejection; decoupled `asked()` from `fail()` so `fail()` always strips `\u{1}`/CRLF/NUL/BiDi and redacts all URLs/creds; hardened `Question::encode`/`decode` and sanitized every rendered field in `sftp_ask.rs`.
- **Adversarial Tests:** `sftp::tests::{redteam_sftp_url_parse_rejects_credential_host_ipv6_malformed_traversal_and_controls, redteam_fail_prevents_question_spoofing_and_redacts_multi_urls_and_controls}`, `ftp::tests::redteam_ftp_url_parse_traversal_and_control_hardening`, `sftp_ask::tests::redteam_sftp_ask_sanitizes_credentials_controls_and_bidi_overrides`.

#### `S1-03` [HIGH] [Wave 1–2 + Wave 4 Bypass] — DOS Device UTF-8 Superscript Bypass (`COM¹`/`LPT³`), FTP Traversal, SFTP Root `/` Delete & Local Symlink Clobber
- **Files:** `crates/rf-win/src/sftp.rs:696-799,872-1336`, `crates/rf-win/src/ftp.rs:645-883`
- **Root Cause:** `sftp.rs` checked `stem.len() == 4` in *bytes*, so 2-byte UTF-8 superscripts (`COM¹`, `COM²`, `COM³`, `LPT¹`, `LPT²`, `LPT³` = 5 bytes) bypassed `local_name_ok`; `CONIN$`/`CONOUT$` and BiDi RLO were omitted. `ftp::safe_leaf_name` omitted `.trim_end()` (bypassed by `CON .txt`) and wildcard/device checks; `ftp::{rename, make_dir}` omitted `safe_leaf_name` (arbitrary `../../` escape); `ftp::{delete_on, list_on}` never validated server-returned entry names (malicious `LIST` returning `../../victim` caused recursive delete escape); `ftp::delete` allowed deleting `/`; `sftp::real_path` returned `""` on chroot `/~`. **Wave 4 Catch:** `sftp::{delete, rename}` still lacked `/` root guards; `ftp::fetch` used `FtpGetFileW(..., fFailIfExists=false)` + `create_dir_all` (local symlink/file clobber with no case-collision guard); `sftp::download` used symlink-following `File::create` with no error cleanup.
- **Adversarial PoC Inputs:** Server returning `COM¹.txt`, `CON .txt`, `../../etc/passwd` in FTP `LIST`; `sftp::delete("sftp://u@h/")`; pre-placed symlink at local download destination.
- **Fix Applied:** Fixed char-count superscript/device/BiDi validation across `sftp::windows_name_ok`/`safe_name` and `ftp::safe_leaf_name`/`safe_remote_name`; guarded `ftp::{rename, make_dir, delete, delete_on, list_on, upload, upload_tree}` and `sftp::{delete, rename}` against `/` root operations; replaced `FtpGetFileW` with streaming `FtpOpenFileW` + `InternetReadFile` + `sync_all()` + `File::create_new` + `ftp_comes_down` case-collision guard; switched `sftp::download`/`fetch` to `reject_non_regular_dest` + unique staged `create_unique_temp_file` + `sync_all` + atomic `rename` + `sync_parent_dir` with cleanup on failure.
- **Adversarial Tests:** `sftp::tests::{a_name_windows_would_read_otherwise_is_not_downloaded_as_it_is, a_folder_comes_down_without_names_windows_takes_for_one, an_item_whose_own_name_cannot_come_down_is_an_error_not_another_name, a04_v3_loopback_sftp_streams_without_temp_exclusive_create_and_redacts_urls}` (extended section 11), `ftp::tests::{safe_leaf_name_rejects_traversal_and_reserved_names, redteam_ftp_url_parse_traversal_and_control_hardening}`.

#### `S1-04` [HIGH] [Wave 1–2] — Non-CT Upload SHA-256, Corrupted Remote File Retained on Mismatch, Remote Symlink Hashing & Stub Handle Stamps
- **Files:** `crates/rf-win/src/remote.rs:35-195,380-630`, `crates/rf-win/src/sftp.rs:1400-1740`, `crates/rf-win/src/ftp.rs:508-584`, `crates/rf-linux/src/stubs.rs:3110-3512`
- **Root Cause:** `remote::upload_and_verify_item_with` compared SHA-256 digests with early-exit `==`, **left corrupted remote files published on the server on SHA-256 mismatch**, lacked basename pre-validation, used fake-zero non-Windows `local_handle_stamp`, omitted Windows `FILE_ATTRIBUTE_DIRECTORY` rejection, and followed symlinks in `sha256_local_file`. `sftp::remote_file_sha256` called `metadata` (following remote symlinks!), accepted directories, and silently returned `Ok(None)` if a file grew past `max_bytes` mid-read. `sftp::put`/`put_tree` followed symlinks and skipped `local_handle_stamp` TOCTOU checks. `ftp::create_empty_file_exclusive` leaked `.rfstage-*.part` on errors.
- **Adversarial PoC Inputs:** MITM/server modifying uploaded bytes -> SHA-256 mismatch left tampered file live at target URL; remote symlink pointing to `/dev/zero` or oversized file; local file swapped during SFTP upload.
- **Fix Applied:** Implemented constant-time `ct_eq_32`, `RemoteTransport::delete` cleanup of corrupted/unverified remote files with redacted cleanup error reporting, basename pre-validation, real POSIX `fstat` (`dev/ino/size/mtime/ctime`) + `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + Windows `FILE_ATTRIBUTE_DIRECTORY` check; switched `sftp::remote_file_sha256` to `lstat` + strict regular-file & size-change rejection; hardened `sftp::{put, put_tree, upload_file_handle_hashed_with_cancel}` and `ftp::create_empty_file_exclusive`.
- **Adversarial Tests:** `rf_win::remote::tests::redteam_digest_mismatch_cleanup_failure_redacts_credentials_and_handles_multi_url`, `rf_linux::stubs::remote::tests::{redteam_posix_local_handle_stamp_tracks_real_fstat_and_rejects_non_regular, redteam_sha256_mismatch_deletes_corrupted_remote_file_and_redacts_cleanup_errors, redteam_unsafe_local_basename_rejected_before_upload}`, `sftp::tests::a04_v3_loopback_sftp_streams_without_temp_exclusive_create_and_redacts_urls`.

---

### Surface 2: Path Traversal, Canonicalization, Symlink & Privilege-Boundary Confinement

#### `S2-01` [CRITICAL] [Wave 1–2] — Admin Privilege-Boundary Bypass via `\\?\` Verbatim `.`/`..`, NTFS ADS, Trailing Dots/Spaces & Reparse Dirs
- **Files:** `crates/rf-elevate/src/lib.rs:196-630`
- **Root Cause:** Under Win32 `\\?\` verbatim prefixes, Rust's `Path::components()` treats `.` and `..` as `Component::Normal` rather than `CurDir`/`ParentDir`. Consequently, `is_direct_child_of(r"\\?\C:\Users\Public\Desktop\..", desktop)` returned `true` — authorizing elevated Administrator `remove_dir_all` on `C:\Users\Public` or Public Desktop itself! `is_allowed_shortcut_path` similarly accepted `\\?\C:\Users\Public\Desktop\..\..\Windows\System32\evil.lnk`, NTFS ADS (`Steam.lnk:evil.lnk`), trailing dots/spaces (`App.lnk.`, `App.lnk `), DOS devices (`CON.lnk`, `COM0`, `COM¹`), and UNC/device namespaces (`\\.\`, `\??\`, `\\?\UNC\`). `norm_win_path` corrupted lowercase `\\?\unc\` into relative `unc\`; `valid_usb_id` accepted `USB\..\PCI\...`; `listable_folders` did not filter reparse directories (`0x400`).
- **Adversarial PoC Inputs:** `\\?\C:\Users\Public\Desktop\..`, `\\?\C:\Users\Public\Desktop\..\..\Windows\System32\evil.lnk`, `C:\Users\Public\Desktop\Steam.lnk:evil.lnk`, `C:\Users\Public\Desktop\App.lnk.`.
- **Fix Applied:** Replaced path validation with `strict_local_drive_path` checking UTF-8, control chars, explicit local `X:\` / `\\?\X:\` drive root, forbidden chars/ADS `:`, raw `.`/`..` segment rejection (immune to verbatim `Components`), trailing dots/spaces, DOS device stems (`CON`/`NUL`/`COM0..9`/`COM¹²³`/`LPT0..9`/`LPT¹²³`), fixed UTF-8-safe case-insensitive `\\?\unc\` in `norm_win_path`, hardened `valid_usb_id`, and excluded reparse directories in `listable_folders`.
- **Adversarial Tests:** `rf_elevate::tests::redteam_privilege_boundary_rejects_verbatim_traversal_ads_unc_devices_and_trailing_dots` (executes natively on Linux CI!).

#### `S2-02` [HIGH] [Wave 4 & Wave 5 Bypass] — Unicode Kelvin Sign `U+212A` (`K`) & 31 Non-ASCII BMP NTFS `$UpCase` False-Aliasing Bypass
- **Files:** `crates/rf-elevate/src/lib.rs:222`, `crates/rf-win/src/everything.rs:1816`, `crates/rf-win/src/fastcopy.rs:281`, `crates/rf-win/src/fastdelete.rs:135`, `crates/rf-win/src/fastrecycle.rs:225`, `crates/rf-win/src/fileops.rs:1380`
- **Root Cause:**
  - **Wave 4 Bypass:** Switching path comparisons to Unicode `.to_lowercase()` folded Kelvin sign `K` (`U+212A`) to ASCII `'k'`, whereas NTFS `$UpCase` treats `U+212A` as distinct from `K`/`k`. Verified PoC: `is_direct_child_of("C:\\Users\\Public\\Des\u{212A}top\\x.txt", "C:\\Users\\Public\\Desktop")` returned **`true`** (authorizing admin deletion outside Public Desktop!) and `is_allowed_shortcut_path("...\\file.ln\u{212A}", roots)` returned **`true`**. Same flaw hit `everything::lexical_within_scope`, `fastcopy::inside`, and `fastdelete::has_reparse_between`.
  - **Wave 5 Second-Order Bypass:** Restricting `.to_lowercase()` to single non-ASCII outputs closed `U+212A`/`U+0130`/`U+017F`, but **still collided 31 non-ASCII BMP character groups** that NTFS `$UpCase` (1-to-1 BMP uppercase) keeps distinct on disk: `U+1E9E` `ẞ` vs `U+00DF` `ß`, `U+212B` `Å` vs `U+00C5` `Å`, `U+2126` `Ω` vs `U+03A9` `Ω`, `U+03F4` `ϴ` vs `U+0398` `Θ`, plus 27 Greek polytonic characters. Verified PoC: `is_direct_child_of("C:\\Users\\Gro\u{1E9E}\\Desktop\\x.txt", "C:\\Users\\Groß\\Desktop") == true` and `is_allowed_shortcut_path("C:\\Users\\\u{2126}\\Desktop\\evil.lnk", &["C:\\Users\\Ω\\Desktop"]) == true`.
- **Fix Applied:** Implemented identical 1-to-1 BMP `$UpCase` folding in `ntfs_fold_case` across all 6 files: bijective ASCII `A-Z -> a-z`, and non-ASCII BMP `0x80..=0xFFFF` folded via single-char `.to_uppercase()` staying strictly non-ASCII (excluding `U+0131`/`U+017F -> ASCII`). Preserves legitimate case pairs (`Özgür`/`özgür`, `Åke`/`åke`, `Ω`/`ω`, `Desktop`/`DESKTOP`) while keeping all 31 non-ASCII BMP pairs + `K`/`İ`/`ı`/`ſ` strictly distinct.
- **Adversarial Tests:** `rf_elevate::tests::redteam_privilege_boundary_rejects_verbatim_traversal_ads_unc_devices_and_trailing_dots`, `everything::tests::redteam_path_policy_and_query_hardening`, `fastcopy::tests::redteam_fastcopy_path_confinement_wsl_and_nonce_hardening`.

#### `S2-03` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — Everything Search Action-Time Symlink TOCTOU, Remote Reparse Escape (`FILE_SHARE_DELETE`/`resolved_sr`) & `QueryDosDeviceW` Bypass
- **Files:** `crates/rf-win/src/everything.rs:1303-2420`
- **Root Cause:**
  - `authorize_and_stat_candidate_bounded` returned unresolved symlink path `clean_candidate` instead of canonical `final_target`; `revalidate_native_search_path` remote branch did zero ancestor reparse checks and only 1-hop `read_link`; `resolve_drive_locality` used a fixed 512-`u16` `QueryDosDeviceW` buffer and **failed open to `LocalVolume`** on `ERROR_INSUFFICIENT_BUFFER` (long `SUBST`/network redirections) while missing `\Global??\`, `\DosDevices\`, `hgfs`, `vboxsf`, `p9np`, `tsclient`, `dfsclient`, `mrxdav`.
  - Normalizers allowed trailing dots/spaces (`secret.txt.`), `COM0`/`LPT0`, case-sensitive `\\?\UNC\`, and `lexical_within_scope(r"C:relative.txt", r"C:\") == true`.
  - **Wave 4 Catch:** Remote `authorize_native_remote_target_bounded` dropped ancestor handles before opening `clean_target` without `GetFinalPathNameByHandleW`; local `caller_can_list_non_reparse_dir` did not verify `final_dos_path_of_handle` against `dir`; `normalize_scope_path` missed `\??\`.
  - **Wave 5 Catch:** `open_non_reparse_remote_dir` still passed `.share_mode(7)` (permitting `FILE_SHARE_DELETE`), and `authorize_native_remote_target_bounded` adopted `resolved_sr` without checking it matched `sr` — swapping an ancestor of `\\server\share\parent\Allowed` to a junction `-> \\other\share\Victim` redirected both `resolved_sr` and `final_path` together, passing `lexical_within_scope`!
- **Adversarial PoC Inputs:** Long `SUBST` drive exceeding 512 UTF-16 code units; 2-hop symlink chain on SMB share; junction-swapping ancestor of `\\server\share\parent\Allowed` during remote search authorization; `C:relative.txt` under `C:\`.
- **Fix Applied:** Returned canonical `final_target` on local & remote authorization; verified `dir_key_lower(&fp) == dir_key_lower(dir)` in `caller_can_list_non_reparse_dir`; grew `QueryDosDeviceW` buffer up to 32 KiB and failed closed on error; omitted `FILE_SHARE_DELETE` (`.share_mode(1 | 2)`) in `open_non_reparse_remote_dir`, pinned anchor/ancestor/scope handles with `GetFinalPathNameByHandleW`, and enforced `remote_handle_matches_expected` on every ancestor and `scope_root`.
- **Adversarial Tests:** `everything::tests::redteam_path_policy_and_query_hardening`.

#### `S2-04` [CRITICAL] [Wave 1–2] — Archive ZipSlip, Drive-Relative (`./C:/evil`, `C:..`), `single_root`/`smart_dest`/`single_name` Escapes & Two-Stage Symlinks
- **Files:** `crates/rf-archive/src/{lib.rs:1200-2220,4196-4505, parwrite.rs, own.rs, convert.rs, edit.rs, iso.rs, volume.rs}`
- **Root Cause:** `sanitize()` missed `./C:/evil` leading-`./` drive-root bypasses and `C:..`/`C:../evil`/`C:.` drive-relative dot components; `windows_safe()` missed `COM0`/`LPT0` and space-before-dot (`CON .txt`, `CONIN$ .txt`, `COM¹ .txt`). `single_name`/`smart_extract_dir`/`own_dir` derived unvalidated stems from hostile archive filenames (`...zip`, `..gz`, `CON.gz`), letting `extract_asking` escape into the parent directory. `single_root()` stripped leading `/` and `\` via `trim_matches`, returning `Some("etc")` on `/etc/passwd`, `Some("server")` on `\\server\share\x`, and `Some("safe")` on `safe/../../evil.txt`. `extract_7z`, `extract_tar`, and `extract_zip_fallback` failed to filter all POSIX special file types (FIFOs, sockets, char/block devices) and Windows `REPARSE_POINT` attributes, and extractors used plain `fs::create_dir_all` (vulnerable to intermediate directory symlinks). Untrusted archive header total-size sums overflowed `u64`.
- **Adversarial PoC Inputs:** ZIP/TAR/7z containing `./C:/evil.txt`, `C:../escape`, `CON .txt`, `safe/../../evil.txt`, symlink entry `sub -> /outside` followed by `sub/pwn.txt`, archive named `..gz`, or FIFO entry inside ZIP/TAR/7z.
- **Fix Applied:** Hardened `sanitize`, `windows_safe`, `safe_archive_stem`, `single_name`, `single_root`, `smart_dest`, and `edit::valid_name`; implemented dirfd-pinned `posix_fs::{create_dir_all_confined, verify_confined_dir}` (`mkdirat` + `openat(O_DIRECTORY|O_NOFOLLOW)`) wired through `Extractor`, `own::DiskSink`, and `parwrite`; blocked all POSIX specials and Windows reparse points across ZIP/TAR/7z extractors; switched untrusted size sums/multiplies (`iso.rs`, `own.rs`, `lib.rs`, `volume.rs`, `convert.rs`) to `saturating_add`/`saturating_mul`.
- **Adversarial Tests:** `rf_archive::redteam_tests::{redteam_path_traversal_all_vectors_and_extractors, redteam_two_stage_symlink_attack_zip_tar_7z, redteam_single_name_smart_dest_conin_and_zip_fallback_specials}`.

#### `S2-05` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Organizer Protected-Path & Rule/Plan Traversal Bypasses
- **Files:** `crates/rf-core/src/organize/{safety.rs:40-405, rule.rs:380-490, plan.rs:255-360, summary.rs}`
- **Root Cause:** `safety::norm` never collapsed `.`/`..`/duplicate slashes, missed `\\.\`, `\??\`, and lowercase `\\?\unc\`, kept trailing Win32 dots/spaces (`C:\Windows.\System32`), missed Unix `/`, and matched empty parent in `is_inside` — completely bypassing `ProtectedPaths::{refuse, refuse_dest, is_app_file}`. `Rule::validate` never checked `Rule::folder`; `Action::MoveTo` skipped reserved names, drive-relative `C:Windows`, rooted `\Windows`, and device prefixes; `plan::wanted` joined untrusted `f.name` (`../../etc/passwd`) directly onto destinations; `expand_dir` allowed `.{ext}. -> ..`. **Wave 4 Catch:** Win32 trailing-space `.. ` bypassed `ProtectedPaths`, `validate_source_name`, and `collapse_segments`; `safety::norm` missed `\??\`; `plan::source_path_is_clean` missed verbatim `\\?\...\..`.
- **Adversarial PoC Inputs:** `C:\Windows.\System32`, `C:\Users\Ali\Downloads\..\..\..\Windows`, `\??\C:\Windows\System32`, `C:\Safe\.. \Windows`, `\\?\C:\Safe\..\Windows`, `f.name = "../../etc/passwd"`, template `.{ext}.` with `ext = ""`.
- **Fix Applied:** Rewrote `safety::norm` with lexical `.`/`..`/`.. ` resolution, case-insensitive `\\?\`/`\\.\`/`\??\`/`UNC` stripping, trailing dot/space trimming, Unix `/` root handling, plus `refuse_dest_resolved` / `is_confined_real`. Added `validate_dest_path_text` in `rule.rs` and raw `/`/`\` segment checks in `plan::{validate_source_name, source_path_is_clean, expand_dir, wanted, preview_dest}`.
- **Adversarial Tests:** `organize::safety::tests::{adversarial_protected_dest_obfuscation_and_traversal_caught, adversarial_symlink_escape_caught_by_resolved_checks, adversarial_nt_prefix_and_win32_trailing_space_traversal_caught}`, `organize::rule::tests::adversarial_templates_and_rules_reject_traversal_devices_and_control_chars`, `organize::plan::tests::{adversarial_plan_rejects_hostile_names_templates_and_source_traversal, adversarial_win32_dot_space_names_and_verbatim_source_traversal_rejected}`, `organize::summary::tests::adversarial_show_path_does_not_mask_traversal_or_prefix_escape`.

#### `S2-06` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Nearby Transfer Symlink Escape, `.ferrying` Case/Dot Bypass, `CON .txt` & SUID `0o7777` Injection
- **Files:** `crates/rf-nearby/src/{transfer.rs:467-1866, proto.rs}`
- **Root Cause:** `receive()` accepted `\`/`:`/DEL/`.ferrying` offer paths, never verified `is_file[index]` on incoming streams, applied `mode & 0o7777` via symlink-following `fs::set_permissions` (allowing LAN peers to plant SUID/SGID/sticky binaries!), and `link_stays_inside_of` missed invalid `rel` depth inflation, control/NUL chars, trailing `/` dereference, and NFC vs NFD mismatches (macOS APFS). **Wave 4 Catch:** Case-sensitive/pre-dot `.ferrying` check was bypassed by `docs.FERRYING/` and `docs.ferrying./`, and `CON .txt`/`COM1 .log` bypassed `proto::local_name` and `transfer::safe_local_name`.
- **Adversarial PoC Inputs:** LAN peer sending offer with `mode = 0o4755`, path `docs.FERRYING/evil`, `docs.ferrying./evil`, `CON .txt`, or symlink `a/b -> ../../outside` with NFD-encoded parent.
- **Fix Applied:** Hardened `safe_offer_parts` (case-insensitive post-dot/space `.ferrying` block), `proto::local_name` & `safe_local_name` (`.trim_end()` + `CONIN$`/`COM¹..³`/`LPT¹..³`), `is_file[index]` stream guard, NFC-normalized `link_stays_inside_of`, and handle-bound `keep_attributes` stripping `0o7000`.
- **Adversarial Tests:** `rf_nearby::proto::tests::adversarial_windows_reserved_device_names_with_spaces_and_extended_devices`, `rf_nearby::transfer::tests::{adversarial_offer_paths_and_symlink_escapes_rejected, adversarial_ferrying_case_trailing_dot_space_and_windows_device_space_bypasses, adversarial_staging_symlink_escape_dangling_clobber_suid_and_fifo}`.

#### `S2-07` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — Windows `fastdelete` / `fastcopy` / `fastrecycle` / `fileops` Fail-Open Reparse Checks, `$Recycle.Bin` Bypass & Undeletable Verbatim Device Creation
- **Files:** `crates/rf-win/src/{fastdelete.rs:130-1925, fastcopy.rs:277-9430, fastrecycle.rs:41-1155, fileops.rs:533-1535}`
- **Root Cause:**
  - `fastdelete::has_reparse_between` did not strip `\\?\`/`\\?\UNC\`/`\??\` (prefix mismatch between `root` and `target` broke out with empty chain returning `false` — **fail-open**!), `remove_file`/`remove_link_or_dir` called symlink-following `fs::set_permissions`, and `walk` did not re-check dirs before `read_dir`. **Wave 4 Catch:** `has_reparse_between(root, root)` returned `false` without inspecting `symlink_metadata(root)`, and `delete_inner` did not re-check `has_reparse_between` between `walk()` and deletion.
  - `fastcopy::dst_parent_has_reparse_ancestor` failed open when `dst_parent` was outside `dest_root` or prefix-mismatched; `on_wsl` missed `//wsl.localhost/...`; nonces used predictable timestamp+PID. **Wave 5 Catch:** For subdirectory `dst_parent != dest_root`, `has_reparse_between(dest_root, dst_parent)` walked strictly *above* `dst_parent`, and on network paths `dir_identity_of_handle` was skipped — letting commits land inside junction `\\server\share\Dest\sub`!
  - `fastrecycle`: `$Recycle.Bin` guard missed `\\?\C:\$Recycle.Bin`, `C:/$Recycle.Bin`, `C:\\$Recycle.Bin\...`, `C:\.\$Recycle.Bin\...`, `C:\Temp\..\$Recycle.Bin\...`, `C:\$Recycle.Bin.\...`, `C:\$Recycle.Bin \...`; `held_in`/`size_of` used unchecked `+=` (`u64` wraparound bypassing quota); `$Recycle.Bin` wasn't pinned against junction swap; `bin_names` kept ADS suffixes (`file.txt:Zone.Identifier`).
  - `fileops`: `plain_key`/`resolved` missed `\??\`/`\\.\`/`.. `/long-path `\\?\` canonicalization; `rename`/`new_folder`/`new_text_file` accepted `..\evil`, `:ads`, `CON`/`NUL`/`foo.`/`<>*?` (creating undeletable verbatim entries via `wide::long_path`).
- **Adversarial PoC Inputs:** `has_reparse_between(r"C:\Dir", r"\\?\C:\Dir\junction\victim")`; `\\server\share\Dest\sub_junction`; `C:\$Recycle.Bin.\$I123`; `new_folder(dir, "CON")` or `"foo."`.
- **Fix Applied:** Unified `ntfs_fold_case` + prefix/dot-space/`.. ` normalization across all 4 modules; made `has_reparse_between` fail closed (including `root == target` and pre-delete re-check in `delete_inner`); replaced `set_permissions` with handle-bound `clear_readonly_nofollow`; updated `dst_parent_has_reparse_ancestor` to always verify `symlink_metadata(dst_parent)` (`!is_reparse && is_dir`); replaced `is_inside_recycle_bin` with lexical `norm_recycle_path` + dual handle pinning (`top_guard` + `bin_guard` without `FILE_SHARE_DELETE`, `GetFinalPathNameByHandleW`, handle-bound `GetSecurityInfo`) + `saturating_add` + `RandomState` seeds; hardened `validate_single_filename`, `lexical_win_normalize`, and `to_long_aware_canon_probe`.
- **Adversarial Tests:** `fastdelete::tests::redteam_reparse_walk_scope_fails_closed_on_escape_and_normalizes_prefixes`, `fastcopy::tests::redteam_fastcopy_path_confinement_wsl_and_nonce_hardening`, `fastrecycle::tests::redteam_recycle_bin_boundary_extension_sanitization_and_overflow_safety`, `fileops::tests::redteam_name_inside_and_filename_validation_hardening`.

#### `S2-08` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Velopack Delta Asset Path Traversal & `misc::is_sub_path` Bypasses
- **Files:** `vendor/velopack/src/{manager.rs:397-530,669-710, misc.rs:184-296}`
- **Root Cause:** `download_and_apply_delta_updates` joined `BaseRelease.FileName` and `delta.FileName` directly onto `packages_dir`, bypassing `package_path_for_asset` (arbitrary file write/overwrite via `../../evil.exe` in feed JSON). `misc::is_sub_path` was bypassed by `..` traversal and prefix confusion. **Wave 4 Catch:** `package_path_for_asset` missed `CONIN$`/`CONOUT$`/`COM0`/`LPT0`/`COM¹-³`/`LPT¹-³` and wildcards `<>\"|?*`; `misc::is_sub_path` allowed trailing-space `.. `, drive-relative `C:app\sub`, and cross-share UNC `\\other\x\..\..\server\share\sub`.
- **Adversarial PoC Inputs:** Malicious delta feed with `FileName: "../../Startup/pwn.exe"` or `"CONIN$.nupkg"`; `is_sub_path(r"\\other\x\..\..\server\share\sub", r"\\server\share")`.
- **Fix Applied:** Routed both base and delta filenames through hardened `package_path_for_asset` (blocking traversal, controls, whitespace padding, trailing `.`/space, wildcards, full reserved DOS devices) and hardened `misc::is_sub_path` to pin UNC `//server/share` roots, reject drive-relative paths & `\\.\`/`\??\`, and fail closed on `.. `/`. `.
- **Adversarial Tests:** `velopack::manager::sec_redteam_tests::reserved_and_traversal_asset_names_are_rejected`, `velopack::misc::tests::test_is_sub_path_rejects_traversal_and_prefix_confusion`.

#### `S2-09` [CRITICAL] [Wave 1–2 + Wave 3] — `addons.rs` / `themes_market.rs` / `themes.rs` / `icon_theme.rs` Traversal, `HTTPS://` Scheme Bypass & Symlink Attacks
- **Files:** `crates/rf-app/src/{addons.rs:411-795, themes_market.rs:71-240, themes.rs:75-210, icon_theme.rs:320-335}`
- **Root Cause:** `addons::extension_dir` probed the filesystem before `dir_of` ID validation; `installed()` accepted `exe = ".."` and symlink executables; CE remote-executable checks used case-sensitive `http://`/`https://` (bypassed by `HTTPS://evil.example/payload.zip`); `themes::{list, load}` followed symlinks/FIFOs and allowed reserved device names; `icon_theme.rs` `index.theme` `Directories` allowed `\`, `:`, and `\0` (letting `C:\outside` escape on Linux).
- **Adversarial PoC Inputs:** Manifest with `url: "HTTPS://attacker/addon.zip"`, `exe: "../evil.exe"`, theme ID `"CON"` or `"../../etc"`, `index.theme` with `Directories=C:\outside`.
- **Fix Applied:** Validated addon/theme IDs, versions, executable relative paths, case-insensitive schemes (`to_ascii_lowercase()`), symlink/FIFO refusal in `themes`/`themes_market`/`addons`, bounded local `read_source_max`, and rejected `\`, `:`, and `\0` in `icon_theme.rs`.
- **Adversarial Tests:** `addons::tests::redteam_addon_ids_versions_exes_and_remote_schemes_validated`, `themes::tests::redteam_theme_load_refuses_symlinks_and_fifos`, `themes_market::tests::redteam_themes_market_rejects_reserved_ids_and_malformed_sha256`.

#### `S2-10` [HIGH] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — `settings_transfer.rs` Embedded UNC, `\\?\Z:\` / Flag-Glued `cmd /cZ:\` Mapped-Drive Bypasses & `theme_folder` Regression
- **Files:** `crates/rf-app/src/settings_transfer.rs:21-25,143-405`
- **Root Cause:**
  - Initial audit caught mixed-slash UNC (`/\host/share`, `\/host/share`, `//?/UNC/...`), quoted/embedded UNC in `terminal_arguments`, `\\?\C:\..\UNC` traversal, empty-profile expansion, and `theme_folder` traversal.
  - **Wave 4 Catch:** `theme_folder` remained in `validate_local_disk_path` (breaking valid single-name imports like `theme_folder = "nord"`), `contains_remote_path` was bypassed by `-d"\\evil\share\p.exe"`, `cmd /c\\evil\share\p.bat`, `--a=b=\\evil\share`, and quoted `"Z:\evil.exe"`, and `terminal_profile` was absent from `PROGRAM_KEYS`.
  - **Wave 5 Catch:** `contains_remote_path(r"\\?\Z:\evil.exe")` returned `false` (allowing any `<alpha>:\` extended path), and delimiter-split `validate_embedded_drive_tokens` missed `\\?\Z:\evil.exe`, `cmd /cZ:\evil.bat`, `-dZ:\evil.exe`, `cmd &Z:\evil.bat`, and `[Z:\evil.exe]`; furthermore, stripping outer quotes broke valid quoted commands with args (`"C:\Tools\wt.exe" --flag`).
- **Adversarial PoC Inputs:** `terminal_arguments = r#"cmd /cZ:\evil.bat"#`, `r#"\\?\Z:\evil.exe"#`, `r#"-d"\\evil\share\p.exe""#`, `terminal_profile = r"\\evil\share\prof"`.
- **Fix Applied:** Added `"terminal_profile"` to `PROGRAM_KEYS`, validated `theme_folder` strictly via `is_safe_theme_name` (restoring `"nord"`), and implemented full-string byte scanner `validate_embedded_drive_tokens_with` inspecting every `<alpha>:` drive-letter occurrence (including `\\?\Z:\`, `//?/Z:/`, flag-glued, operator-glued, bracketed, and bare `Z:rel`) while properly terminating quoted tokens at matching closing quotes so `"C:\Tools\wt.exe" --flag` imports cleanly.
- **Adversarial Tests:** `settings_transfer::tests::{redteam_mixed_slash_quoted_embedded_unc_and_theme_traversal_blocked, redteam_wave5_embedded_drive_scanner_catches_verbatim_glued_and_preserves_quoted_args}`.

#### `S2-11` [HIGH] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — `ce_doctor.rs` Isolation/Symlink Bypasses & `ce_mcp.rs` UNC/Remote Scope Bypasses
- **Files:** `crates/rf-app/src/{ce_doctor.rs:191-625,761-775, ce_mcp.rs:452-514,755-805}`
- **Root Cause:** `ce_doctor::path_is_within` returned `true` for `/portable/data/../escape`; `inspect_recovery_dir` called `exists()` before `is_reparse_point` (missing dangling symlinks); `inspect_config_file` followed symlinks/FIFOs. **Wave 4 Catch:** `C:Portable\data` normalized as `C:\Portable\data`, mixed-case `\\?\Unc\` failed, and a non-existent `Recovery` behind an intermediate symlink passed `check_isolation`. **Wave 5 Catch:** `is_reparse_point` did not strip trailing `/` or `/.`, and `find_symlink_escape_within` broke early on lexical `at_root` (`<portable>/sublink/../Recovery`) before checking dangling `sublink`. In `ce_mcp.rs`, `search_everything` `scope_root`/`extensions` and `verify_sha256` `sidecar_path` accepted UNC/remote/URI/control chars and symlinks.
- **Adversarial PoC Inputs:** `<portable>/sublink/../Recovery`; `<portable>/sym_dir/.`; MCP JSON `{"sidecar_path": "\\\\attacker\\share\\a.sha256"}`.
- **Fix Applied:** Delegated `ce_doctor::is_reparse_point` to `rf_core::sec::is_symlink_or_reparse` (stripping `/` and `/.`), rewrote `normalize_lexical_components` (requiring separator after `:`, pinning UNC `//server/share`, handling `\\?\Unc\`), hardened `find_symlink_escape_within` to reject raw `..`/`.. ` up front and walk every raw cumulative prefix downward, and blocked UNC/remote/URI/controls/symlinks in `ce_mcp.rs`.
- **Adversarial Tests:** `ce_doctor::tests::{redteam_path_is_within_rejects_traversal_prefix_confusion_and_nul, redteam_doctor_detects_posix_symlinks_dangling_recovery_and_fifos}`, `ce_mcp::tests::redteam_mcp_rejects_unc_remote_paths_control_chars_and_symlink_sidecar`.

#### `S2-12` [HIGH] [Wave 1–2 + Wave 4 Bypass] — `addrcmd.rs` Mixed-Slash Verbatim Upgrades & CRLF Command Fallthrough; `wallpaper.rs` Arabic UTF-8 Panic & CacheKey Collision
- **Files:** `crates/rf-core/src/{addrcmd.rs:37-455, desktop/wallpaper.rs:148-495, desktop/import.rs}`
- **Root Cause:** `tidy_typed_path` upgraded `//?/` / `//./` / `///etc/passwd` (and Wave 4 catch: `\\?/C:/...`, `\\./PhysicalDrive0`, `\\/etc/passwd`) into Win32 verbatim/device/UNC namespaces; `decide` fell through CRLF URLs (`"https://x\r\ncalc.exe"`) into `Intent::Command`; `confine_lexical` missed `.. `; `expand_home("~", "/")` returned `""`; `is_plain_place("1:")` returned `true`. In `desktop/wallpaper.rs`, **Wave 4 Catch:** `&s[..8]` without `is_char_boundary(8)` caused a **runtime UTF-8 slice panic** on Arabic paths like `C:\الوطن.jpg`, and `CacheKey::canonical` collided `c:\a|b` vs `c:\a%7cb`. `desktop/import.rs` overflowed/panicked on `i32::MIN`/`MAX` monitor coordinates.
- **Adversarial PoC Inputs:** `"https://x\r\ncalc.exe"`, `r"\\./PhysicalDrive0"`, `C:\الوطن.jpg` (byte 8 lands mid-UTF-8 codepoint), `c:\a|b` vs `c:\a%7cb`.
- **Fix Applied:** Blocked NUL/controls (incl. CRLF) across `addrcmd::{decide, split_command, tidy_typed_path, expand_home, root_on_home_drive}`, blocked all mixed-slash UNC/verbatim/device upgrades and `.. `, switched `wallpaper.rs` prefix slicing to `s.get(..prefix.len())` and `% -> %25` escaping before delimiter escaping, and migrated `desktop/import.rs` to checked `i128`/`i64`/`u128` arithmetic.
- **Adversarial Tests:** `addrcmd::tidy_tests::{adversarial_unc_verbatim_and_nul_confusion_rejected, adversarial_nul_and_control_chars_rejected_everywhere, adversarial_normalize_and_confine_lexical_unix_and_prefix_boundary, adversarial_mixed_slash_upgrades_and_crlf_command_fallthrough_blocked}`, `desktop::wallpaper::tests::{adversarial_registry_control_chars_unc_norm_and_cache_key_delimiters, adversarial_utf8_char_boundary_and_cache_key_percent_escape_injectivity}`, `desktop::import::tests::adversarial_extreme_coordinates_do_not_overflow_or_panic`.

#### `S2-13` [HIGH] [Wave 4 & Wave 5 Bypass] — Linux `validate_local_disk_path` Dangling Symlink -> Network Mount Bypass, `git::clone` Flag Escape & `recycle` Boundary Escape
- **Files:** `crates/rf-linux/src/platform.rs:1469-1605,4854-4875,6722-7010`
- **Root Cause:** `recycle::in_bin_into` allowed `..` spoofing and non-direct-child paths inside `Trash/files`; `git::clone` allowed `..`/`-flag` derived directory names. **Wave 4 & Wave 5 Catches:** `drives::validate_local_disk_path` missed non-existent leaf paths under symlink-to-NFS; after Wave 4 added `p.ancestors().skip(1)`, Wave 5 exposed that dangling leaf symlinks (`/home/u/link_to_nfs -> /mnt/nfs/new.sha256`) and dangling ancestor symlinks (`/home/u/link_dir -> /mnt/nfs/missing_dir` + `/file.sha256`) still returned `Ok(())`!
- **Adversarial PoC Inputs:** `ln -s /mnt/nfs/new.sha256 /home/u/link_to_nfs`; `ln -s ../fake_nfs_mount/new.sha256 /home/u/rel_link`; `git::clone("https://x/--upload-pack=evil")`.
- **Fix Applied:** Implemented bounded top-down component resolver `check_resolved_components_not_network` (`MAX_SYMLINK_HOPS = 40`) walking root-to-leaf, calling `read_link` on every symlink (including dangling leaf/ancestor/relative `..` chains), checking `is_network` at every resolved prefix, and failing closed on loops/errors. Enforced direct-child `Trash/files` membership in `recycle` and safe basename checks in `git::clone`.
- **Adversarial Tests:** `platform::drives::local_path_tests::{validate_local_disk_path_blocks_remote_unc_schemes_and_control_chars, validate_local_disk_path_rejects_nonexistent_leaf_behind_symlink_to_network_mount}`, `platform::recycle::tests::adversarial_trash_in_bin_traversal_and_restore_dangling_symlink_and_escape`.

---

### Surface 3: Atomic File Operations, Crash Recovery, Dirfd Pinning & Symlink/FIFO TOCTOU

#### `S3-01` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — Linux `ops.rs` Self-Move Directory Destruction, Trailing `/` & `/.` `O_NOFOLLOW` Wipe, Dirfd TOCTOU & Silent `readdir` Truncation
- **Files:** `crates/rf-linux/src/ops.rs:118-1485`
- **Root Cause:**
  - Wave 1–2 caught symlink-following `Path::is_dir()`, predictable `.{name}.rf-part` clobber without `O_EXCL`, `File::open` without `O_NOFOLLOW | O_NONBLOCK` (FIFO hang), `mode & 0o7777` SUID preservation, ignored `sync_all().ok()`, unvalidated `Resolve::As("../../escape")`, and symlink-swap TOCTOU in `delete_tree`/`remove_any`.
  - **Wave 4 CRITICAL Catch:** (1) **Self-move directory destruction:** moving `/tmp/a/dir` into `/tmp/sym_a` (symlink `-> /tmp/a`) or `/tmp/a/sub/..` bypassed lexical `dst == *src` and `dest_is_inside_src`, merged `dir` onto itself with 0 errors, then ran `remove_any(src)` — **permanently wiping `dir`**! (2) **Trailing-slash `O_NOFOLLOW` bypass:** `lstat("/tmp/sym_dir/")` and `open("/tmp/sym_dir/", O_DIRECTORY|O_NOFOLLOW)` follow `sym_dir` on Linux, recursively wiping the symlink target! (3) `copy_tree` dropped dirfd before recursing by path, and `read_dir_names_fd` never checked `errno` on `readdir == NULL` (silent I/O truncation -> `Move` deletes uncopied source).
  - **Wave 5 HIGH Catch:** `strip_trailing_slashes` only stripped trailing `/`, leaving trailing `/.` intact! On Linux, BOTH `lstat("/tmp/sym_dir/.")` and `open("/tmp/sym_dir/.", O_RDONLY|O_DIRECTORY|O_NOFOLLOW)` resolve `sym_dir` (`O_NOFOLLOW` applies only to `.`), re-opening recursive symlink-target wipe!
- **Adversarial PoC Inputs:** `transfer([/tmp/a/dir], /tmp/sym_a, Move)`; `delete_permanent([/tmp/sym_dir/])`; `delete_permanent([/tmp/sym_dir/.])`; `Resolve::As("../../.bashrc")`.
- **Fix Applied:** Implemented `same_entry(a, b)` comparing normalized paths, `(dev, ino)` identity, and resolved parent `(dev, ino)` + leaf at both planning and execution time; updated `strip_trailing_slashes` to loop stripping BOTH trailing `/` and `/.` (preserving `/` and `.`, normalizing `/.` -> `/`) across all entrypoints; rewrote `copy_tree` onto full dirfd-pinned `openat`/`mkdirat`/`symlinkat`/`readlinkat`/`fchmod & 0o0777`/`SYS_renameat2(RENAME_NOREPLACE)`/`fsync`; cleared & checked `*libc::__errno_location()` around every `readdir`; validated `Resolve::As`; added `transfer_opts` honoring `rename_on_collision`.
- **Adversarial Tests:** `ops::tests::{adversarial_ops_defeats_symlink_clobber_dir_hijack_fifo_suid_and_traversal, adversarial_wave4_self_move_trailing_slash_and_rename_on_collision}`.

#### `S3-02` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Forged `.rfaside.rec` `part` Arbitrary Regular-File Deletion, Silent Clobber Fallback, Dirfd TOCTOU & Archive FIFO Hangs
- **Files:** `crates/rf-archive/src/{posix_fs.rs:1-1070, lib.rs:387-805,2676-4180, own.rs, parwrite.rs, volume.rs, zipwrite.rs, edit.rs, convert.rs, winrar.rs}`
- **Root Cause:**
  - Wave 1–2 caught non-Windows `move_file_ex`/`rename_new` racy `symlink_metadata` + clobbering `fs::rename`, blocking `File::open` across `sniff_kind`, `volume::open_source`, and all 6 `rarchive::Archive::open*` sites (disguised FIFO hung forever), missing `O_NOFOLLOW | O_NONBLOCK` / `fsync_parent_dir` in staging/volume/compress/edit, `winrar` `dest.exists()` dangling-symlink clobber, and unvalidated cross-dir `aside` in `.rfaside.rec` + Windows `(attrs & !READONLY).max(0)` `0`-attr bug.
  - **Wave 4 CRITICAL Catch:** `recover_archive_replacements_in_dir` validated `aside` (`r_row[2]`) as a `.rfaside` sibling, **but never validated `part` (`r_row[5]`)**. Because POSIX `file_id_from_meta` hashes world-readable `stat` fields, an attacker could forge a valid CRC-32 `.rfaside.rec` pointing `part` at `/home/victim/important.db` (or `../../victim`), triggering `fs::remove_file(&part)` during startup recovery!
  - **Wave 4 HIGH Catch:** `posix_fs::rename_noreplace_fallback` fell back to racy `symlink_metadata` + clobbering `fs::rename` on non-`AlreadyExists` `hard_link` errors (`EPERM`/`EOPNOTSUPP`/`EMLINK`) and `EINVAL`, and `create_dir_all_confined`/`verify_confined_dir` dropped the pinned dirfd before staging/commit (intermediate-dir symlink swap TOCTOU). Also missing `fsync_parent_dir` when `over == false`.
- **Adversarial PoC Inputs:** Forged `.rfaside.rec` with `part = /home/victim/file` or `../../victim.rfpart`; FIFO named `payload.zip`/`.7z`/`.tar`/`.rar`/`.cbz`/`.001`; mid-flight swap of `dest/sub -> symlink(outside)` after `create_dir_all_confined`.
- **Fix Applied:** Enforced `!has_parent_dir(&part)`, `part.parent() == wanted.parent()`, `part != wanted`, `part != aside`, and `.rfpart` suffix in `recover_archive_replacements_in_dir` + `move_to_sibling_rfpart`; removed `EINVAL` and the racy fallback from `posix_fs::rename_noreplace{,_fallback}` (strictly atomic `SYS_renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)` / `linkat`+`unlinkat`); wrapped pinned dirfds in `ConfinedDir` wired across `Extractor`, `own::DiskSink`, and `parwrite` through dirfd-pinned `openat`/`capture_regular_file_id_in_dir`/`renameat_noreplace_in_dir`/`dir.fd.sync_all()`; guarded all 6 archive open paths against FIFOs/specials; fixed `winrar` (`symlink_metadata`) & Windows `FILE_ATTRIBUTE_NORMAL`.
- **Adversarial Tests:** `rf_archive::redteam_tests::{redteam_atomic_noreplace_race_and_special_targets, redteam_wave4_forged_part_deletion_dirfd_toctou_and_fail_closed_fallback}`, `volume::tests::redteam_part_reopen_rejects_symlink_and_fifo`, `winrar::tests::redteam_dangling_symlink_dest_is_refused`.

#### `S3-03` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — `bulk_rename.rs` `.rnj` Traversal/Injection, Broken Unix Probe, Wrong-Dir Fsync (`dir.join(".")`), Trailing `/.` & Unlocked Rollback Race
- **Files:** `crates/rf-app/src/bulk_rename.rs:112,389-2315`
- **Root Cause:** `parse_rename_journal` never validated `orig`/`final_name` in `"L"`/`"S"` records (`../`, `/abs`, `\`, duplicates); `execute_plan_with_recovery_dir` accepted traversal & `\t`/`\n`/`\r`/`\0`; `probe_recovery_path` returned `Inaccessible` on Unix; journal/temp names were predictable; `BulkRename::new` followed symlinks (`fs::metadata`). **Wave 4 Catch:** `sync_parent_dir(&dir.join("."))` synced `dir.parent()` instead of `dir` (`Path::new("/a/b").join(".").parent() == Some("/a")`); `Writer::append(journal_path).ok()` silently proceeded unlocked on contention/symlink swap; `is_safe_dir_path` missed `\\?\...\..` and UNC `\\evil\share`. **Wave 5 Catch:** Unix `probe_recovery_path` missed trailing `/.`, and `all_at_final`/`all_at_orig` still unlinked `.rnj` when `Writer::append` failed.
- **Adversarial PoC Inputs:** `.rnj` record with `orig = "../../etc/passwd"` or duplicate `"D"` record; FIFO `.rnj`; `/tmp/sym/.` recovery path; locked active `.rnj` during concurrent recovery sweep.
- **Fix Applied:** Built hardened cross-platform `rnj_io` (100% IEEE CRC-32 wire-compatible with `rf-win::journal`, `create_new` + `0o600` + `File::try_lock()`, `O_NOFOLLOW | O_NONBLOCK`, 64 MiB cap, strict 8-hex CRC, control-char rejection, `sync_all` + `sync_dir`), strict `is_safe_single_component`/`is_safe_tmp_name`/`is_safe_dir_path`, real Unix `(dev, ino)` `probe_recovery_path` using `rf_core::sec::strip_trailing_slashes_unix`, `rf_core::sec::sync_dir(dir)` replacing `dir.join(".")`, and fail-closed lock checks on rollback, `all_at_final`, and `all_at_orig`.
- **Adversarial Tests:** `bulk_rename::a07_v3_tests::{bulk_rename_rejects_path_traversal_journal_injection_and_duplicate_records, bulk_rename_unix_rejects_symlink_sources_dirs_journals_and_fifo_journals, redteam_wave4_verbatim_unc_trailing_slash_and_locked_rollback}`.

#### `S3-04` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — `rf-shellguard/src/statefile.rs` Symlink Clobber, Pre-Check `create_dir_all`, Fail-Open `aside_safe` & `aarch64` `O_NOFOLLOW` Bug
- **Files:** `crates/rf-shellguard/src/statefile.rs:12-345`
- **Root Cause:** `save` wrote fixed `shell-state.json.tmp` via `fs::write` without `create_new`, `O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`, or `sync_all()`; `peek` followed symlinks and read unbounded bytes after `metadata` (TOCTOU OOM); malformed `"version": 0 / "2" / null` coerced silently to `1`. **Wave 4 Catch:** `aside_safe` failed open on non-`NotFound` errors; `save()` ran `create_dir_all(dir)` *before* checking ancestors for symlinks/junctions; Linux `O_NOFOLLOW = 0x20000` was `O_DIRECT` on `aarch64`. **Wave 5 Catch:** Wave 4 wrote `0x10000` (`O_DIRECT` on `aarch64`/`arm`) instead of `0x8000` (`0o100000` = `O_NOFOLLOW`).
- **Adversarial PoC Inputs:** Pre-placed symlink at `shell-state.json.tmp` or `LinkDir/Sub/shell-state.json`; `{"version": 0}`; `PermissionDenied` on corrupt-aside path.
- **Fix Applied:** Single-handle `open_regular_nofollow` + `Read::take(MAX_BYTES + 1)` in `peek`, strict `version >= 1`, fail-closed `aside_safe` & `ensure_target_writable_file_or_absent`, root-down `ensure_parent_dir_nofollow`, unique CSPRNG `create_new` temp + `sync_all()`, and exact per-arch `LINUX_O_NOFOLLOW` (`0x8000` on `aarch64`/`arm`/`powerpc`/`powerpc64`, `0x20000` on `x86_64`), with **0 non-test `.unwrap()`** (`#![deny(clippy::unwrap_used)]`).
- **Adversarial Tests:** `statefile::tests::{redteam_invalid_version_fields_are_marked_corrupt, redteam_save_refuses_directory_and_concurrent_saves_never_corrupt, redteam_symlinks_on_tmp_or_target_are_never_followed_or_clobbered}` (19/19 pass in standalone `-D warnings` harness).

#### `S3-05` [HIGH] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — Shared `rf_core::sec` Primitives & Atomic/Symlink/FIFO Hardening Across 11 Config/State Stores
- **Files:** `crates/rf-core/src/{lib.rs:36-590, tags.rs, organize/store.rs, desktop/store.rs}`, `crates/rf-app/src/{settings_merge.rs, bookmarks.rs, folder_history.rs, layouts.rs, hd_history.rs, look/config.rs, lifecycle_timing.rs}`, `crates/rf-nearby/src/trust.rs`
- **Root Cause:** Eleven persistent JSON/TOML stores used predictable `.tmp` names without `create_new(true)`, omitted `sync_all()` + parent-dir fsync, followed symlinks/hung on FIFOs on `load`, and clobbered symlinks on `save`. `settings_merge.rs` fell through symlink loops (`>40` hops) and had a no-op `FileLock` on Unix. `backup_corrupt_checked` used symlink-following `dest.exists()` + clobbering `rename`. **Wave 4 & Wave 5 Catches:** `atomic_write_bytes_nofollow` needed explicit `!meta.is_file()` (refusing FIFOs/sockets/devices) and `is_symlink_or_reparse` needed trailing `/` AND trailing `/.` stripping (`strip_trailing_slashes_unix`).
- **Adversarial PoC Inputs:** Pre-placed symlink at `settings.toml.tmp` or `bookmarks.json.<pid>.tmp`; FIFO at `folder_history.json`; 45-hop symlink loop in `settings_merge`; `/tmp/sym_dir/.` passed to `is_symlink_or_reparse`.
- **Fix Applied:** Created `rf_core::sec` (`open_regular_read_nofollow`, `read_regular_to_{vec,string}_nofollow`, `create_unique_temp_file`, `atomic_write_bytes{,_nofollow}`, `sync_dir`, `strip_trailing_slashes_unix`, `is_symlink_or_reparse`, `next_entropy_u64`), migrated `backup_corrupt_checked` to atomic `hard_link`+`remove_file`, implemented real cross-process Unix `FileLock` (`0o700` owner-verified lock dir + `O_NOFOLLOW | O_NONBLOCK` + `File::try_lock()` + in-process `Condvar`) in `settings_merge.rs`, and hardened all 11 stores.
- **Adversarial Tests:** `rf_core::sec_tests::*` (4 tests), `tags::tests::*`, `organize::store::tests::*`, `desktop::store::tests::*`, `settings_merge::tests::symlink_loop_is_rejected_and_predictable_tmp_and_fifo_are_safe`, `bookmarks::tests::*`, `folder_history::tests::*`, `layouts::tests::*`, `hd_history::tests::*`, `look::config::tests::*`, `lifecycle_timing::tests::*`, `rf_nearby::trust::tests::*`.

#### `S3-06` [HIGH] [Wave 1–2 + Wave 4 Bypass] — Linux `platform.rs` `rename_no_replace` Clobber Fallback, Hard-Link Self-Clobber, `fastcopy` Shim Contract Bugs, `recycle` `EXDEV` & `/tmp` Handover Socket Hijack
- **Files:** `crates/rf-linux/src/platform.rs:1743-3385,5275-5580,6722-7325`
- **Root Cause:** `fileops::rename` fell back to clobbering `fs::rename` on `EINVAL|ENOSYS|EOPNOTSUPP` and clobbered distinct hard links; `new_folder`/`new_text_file` lacked `create_new`/name checks; `foldersize::Cache` used non-atomic `fs::write` + unchecked `at + n`; `handover` lacked `SO_PEERCRED` UID auth on `/tmp/{app}-{uid}.sock` and had unbounded `read_line` (cross-user arg theft, forced exit, OOM). **Wave 4 Catch:** `fileops::transfer_tracked_opts` ignored `_rename_on_collision`; `fastcopy::finalize_undo_group` ignored cancelled `Ok(false)` and hardcoded `unrestored: Vec::new()`; `total_unresolved_recovery_count_strict` canonicalized *before* checking symlinks; `discard_safely` treated any `symlink_metadata` error as `already_gone` and unlinked without symlink/lock checks; `recycle` `EXDEV` fell back to symlink/SUID-unsafe `Trash::restore`; `handover::serve_with` truncated `>64 KiB` instead of rejecting; `handover::send` omitted `SO_PEERCRED` before sending args; `syscall` lacked `as libc::c_long`.
- **Adversarial PoC Inputs:** Another local user binding `/tmp/aegisfiles-<uid>.sock` to steal CLI args or send 100 MiB reply; symlinked legacy recovery dir pointing to primary; `EXDEV` trash restore of SUID binary; `rename_on_collision = true` with `ask = None`.
- **Fix Applied:** Hardened `rename_no_replace` (explicit `c_long` casts, `linkat`+`unlink` ONLY on `ENOSYS|EOPNOTSUPP` for non-dirs, zero clobber fallback), fixed hard-link guard, wired `transfer_tracked_opts` to `ops::transfer_opts`, fixed `finalize_undo_group` cancel/diff reporting, opened recovery dirs via `open_dir_fd_nofollow` before `(dev, ino)` dedup, added lock+nofollow verification to `discard_safely`, replaced `EXDEV` trash restore with `ops::copy_entry_no_replace`, and enforced bidirectional `SO_PEERCRED` UID matching + strict 64 KiB / 256 B limits in `handover`.
- **Adversarial Tests:** `platform::fileops::tests::adversarial_hard_links_and_dangling_symlinks_never_clobbered_by_rename_or_create`, `platform::fastcopy::wave4_tests::adversarial_fastcopy_recovery_symlink_discard_undo_and_collision_opts`, `platform::handover::tests::adversarial_handover_rejects_oversized_messages_and_oversized_replies`, `platform::recycle::tests::adversarial_trash_in_bin_traversal_and_restore_dangling_symlink_and_escape`.

#### `S3-07` [HIGH] [Wave 1–2 + Wave 4 Bypass] — `rf-nearby` Staging Dirfd TOCTOU & Non-Atomic Directory Commit
- **Files:** `crates/rf-nearby/src/transfer.rs:467-1640`
- **Root Cause:** Staging directory validation dropped confinement before `open()`, `free_name`/final commit used racy `Path::exists()` + `rename` (clobbering dangling symlinks), and **Wave 4 Catch:** `commit_staged_no_replace` still fell back to racy `rename` for all folder transfers.
- **Adversarial PoC Inputs:** Swapping intermediate dir inside `<folder>.ferrying/` during multi-file LAN receive; pre-placed dangling symlink or concurrent directory at final commit path.
- **Fix Applied:** Implemented dirfd-pinned Unix staging (`openat`/`mkdirat` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`, `O_CREAT|O_NOFOLLOW|O_NONBLOCK`, `0o600`, `fstat` regular check, `sync_all()`) and atomic `SYS_renameat2(RENAME_NOREPLACE)` (Linux) / `MoveFileExW(0)` (Windows) in `commit_staged_no_replace` for both files and directories.
- **Adversarial Tests:** `rf_nearby::transfer::tests::adversarial_dirfd_pinned_staging_and_atomic_directory_noreplace_commit`.

#### `S3-08` [HIGH] [Wave 1–2] — `rf-win/src/journal.rs` Field Injection, Symlink Opens, Predictable `.jrn-new` Rewrite & Lax CRC Parsing
- **Files:** `crates/rf-win/src/journal.rs:1-280`
- **Root Cause:** `Writer::record` permitted `\t`/`\n`/`\r`/`\0` (injecting forged records into TSV journals); `create`/`append`/`read_checked`/`in_use` omitted `FILE_FLAG_OPEN_REPARSE_POINT` and plain-file verification; `rewrite` used predictable `.jrn-new` with blind `remove_file`; CRC parsing accepted `+01234567` and short hex.
- **Adversarial PoC Inputs:** Filename containing `\nL\t1\t...\t<forged_crc>`; symlink pre-placed at `journal.jrn-new`.
- **Fix Applied:** Added `validate_fields`, `verify_plain_file` + `FILE_FLAG_OPEN_REPARSE_POINT` on all opens, strict 8-hex CRC parsing, and CSPRNG unique `create_new` temp with cleanup and target symlink verification in `rewrite`.
- **Adversarial Tests:** `journal::tests::redteam_rejects_delimiter_injection_and_malformed_crc_formats`.

#### `S3-09` [MEDIUM] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — `shutdown_guard.rs` Barrier Early Release, WndProc Deadlock/Self-Hook & Test Race
- **Files:** `crates/rf-win/src/{shutdown_guard.rs:37-455, fastcopy.rs:16236-16244}`
- **Root Cause:** `FLUSH_GATE` used a `bool` (overlapping flushes woke `wait_if_flushing()` early); global `FLUSHER` ran while holding its lock (re-entrant deadlock); `win32::install_hook` held `prev_procs().lock()` across `SetWindowLongPtrW`, lacked self-hook protection, leaked `LAST_MAIN_HWND`, and returned `LRESULT(0)` instead of `DefWindowProcW`. **Wave 4 Catch:** `cancel_shutdown_state` zeroed `*active` while Flush A was in-flight so Flush A's `FlushReset::drop` later released Flush B's barrier early, and `install_hook` installed `hook_proc` *before* recording `old` in `prev_procs()`. **Wave 5 Catch:** `fastcopy.rs` test mutated global `shutdown_guard` state concurrently without locking `test_serial()`.
- **Adversarial PoC Inputs:** Flush A cancelled -> Flush B starts -> Flush A drops `FlushReset`, prematurely dropping Flush B's `active` count to `0` while journal flush is mid-fsync.
- **Fix Applied:** Added ref-counted `active: usize` + monotonic `epoch: u64` in `FlushGateState` (`FlushReset::drop` only decrements if `state.epoch == self.epoch`), cloned `Arc` flusher outside lock, pre-inserted `GetWindowLongPtrW` result into `prev_procs()` before `SetWindowLongPtrW`, exposed `pub(crate) fn test_serial()`, and acquired it in `fastcopy.rs`.
- **Adversarial Tests:** `shutdown_guard::tests::redteam_overlapping_flush_barriers_and_reentrant_flusher_do_not_release_early_or_deadlock`.

#### `S3-10` [HIGH] [Wave 1–2] — `backups.rs` Manifest Symlink/FIFO Hang, TOCTOU & Predictable `.restore-tmp` Clobber
- **Files:** `crates/rf-app/src/backups.rs:15-400`
- **Root Cause:** `verify_snapshot` read `backup_manifest.json` via symlink/FIFO-following `fs::read_to_string`, had `symlink_metadata -> fs::read` TOCTOU, compared SHA-256 with `!=`, used racy `slot.exists() + create_dir_all`, and wrote predictable `.tmp`/`.restore-tmp` files vulnerable to symlink clobber during backup/restore.
- **Adversarial PoC Inputs:** FIFO planted at `backup_manifest.json`; pre-placed symlink at `<target>.restore-tmp` pointing to `/etc/passwd` or user config.
- **Fix Applied:** Switched all snapshot reads/writes/restores to handle-bound `rf_core::sec::{read_regular_to_{vec,string}_nofollow, atomic_write_bytes_nofollow, ct_eq_sha256_hex}` and exclusive `fs::create_dir` slot allocation.
- **Adversarial Tests:** `backups::tests::redteam_backups_rejects_symlinks_fifos_and_restore_tmp_trap`.

---

### Surface 4: SHA-256 / Cryptographic Verification & Update Integrity

#### `S4-01` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — Velopack Delta Update & `unsafe_apply_updates` SHA-256 Skip, `Update.exe` Symlink Hijack & Double-Open TOCTOU
- **Files:** `vendor/velopack/src/{manager.rs:529-955, misc.rs:46-170}`
- **Root Cause:**
  - Wave 1–2 eliminated double-open `metadata()` + `File::open` TOCTOU and non-CT `eq_ignore_ascii_case` in `verify_package_checksum_strict` / `calculate_sha1_sha256`.
  - **Wave 4 CRITICAL Catch:** When `download_and_apply_delta_updates` returned `Ok(())`, `download_updates` **skipped the fallback checksum block entirely**, publishing `partial_file -> final_target_file` and extracting `Squirrel.exe -> Update.exe` with **ZERO SHA-256 verification** of the patched full release! Furthermore, `unsafe_apply_updates` checked `symlink_metadata(&pkg_path).is_file()` but **never called `verify_package_checksum(&pkg_path, to_apply)`** before invoking `Update.exe apply --package`, and never checked `is_symlink_or_reparse_path(&update_path)` before executing `Update.exe`. Also `.partial` staging names were predictable and `misc.rs` aborted on `EINTR`.
- **Adversarial PoC Inputs:** MITM/compromised delta patch producing a backdoored full `.nupkg` whose SHA-256 does not match `TargetFullRelease.SHA256`; swapping `.nupkg` or planting symlink `Update.exe` between download and `unsafe_apply_updates`.
- **Fix Applied:** Always calls `verify_package_checksum(&partial_file, &update.TargetFullRelease)` after delta patching BEFORE publishing `final_target_file` or extracting `Update.exe` (falling back to full verified download on mismatch); enforced `verify_package_checksum(&pkg_path, to_apply)?` and `!is_symlink_or_reparse_path(&update_path)` inside `unsafe_apply_updates` and `download_and_apply_delta_updates`; switched `.partial` to exclusive `create_new(true)` (`0o600`) unpredictable `create_unique_partial_file`; added `EINTR` retry and single-handle `O_NOFOLLOW | O_NONBLOCK` + `ct_eq_bytes` in `misc.rs`.
- **Adversarial Tests:** `velopack::manager::sec_redteam_tests::{verify_package_checksum_strict_rejects_bad_hex_whitespace_mismatch_and_symlink, create_unique_partial_file_is_exclusive_and_unpredictable}`, `velopack::misc::tests::{test_decode_sha256_hex_and_ct_eq_adversarial, test_calculate_sha1_sha256_rejects_symlink_and_fifo}`.

#### `S4-02` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — `installer.rs` Trailing-Dot/Space PE Authenticode Bypass (`evil.dll.`), SHA-256->Bundle TOCTOU & Feed URL Injection
- **Files:** `crates/rf-app/src/installer.rs:160-520,828-840`
- **Root Cause:**
  - Wave 1–2 eliminated the TOCTOU window between `verify_package_sha256_detailed` (`File::open` + `!=`) and `velopack::bundle::load_bundle_from_file(&path)`, blocked ZipSlip entries inside `.nupkg`, expanded PE checks from `.exe`/`.dll` to `.exe/.dll/.sys/.ocx/.cpl/.scr/.drv`, and fixed `valid_community_update_repo` (`@`/`?`/`#`/`..`/CRLF injection) and `evaluate_ce_releases_feed_json` `html_url` prefix confusion (`releases-evil`).
  - **Wave 4 CRITICAL Catch:** `verify_update_package_before_use` allowed trailing `.` and `' '` in ZIP entry segments and checked `lower.ends_with(".exe" | ".dll" | ...)`. An attacker-crafted `.nupkg` containing `lib/net/evil.dll.` or `lib/net/evil.exe ` **completely bypassed `pe_entries` (zero Authenticode signature verification)**, and Windows Win32 extraction automatically stripped the trailing `.`/space, landing unsigned PE binaries!
- **Adversarial PoC Inputs:** `.nupkg` containing `lib/net/evil.dll.` or `lib/net/evil.exe `; swapping `.nupkg` between SHA-256 check and bundle load; `repo = "user/repo@attacker.com/x#"` or `html_url = "https://github.com/org/repo/releases-evil/tag/v1"`.
- **Fix Applied:** Single handle-bound `read_regular_to_vec_nofollow` (512 MiB cap) -> `Sha256::digest` + strict `decode_sha256_hex` + `ct_eq_bytes` -> `velopack::bundle::load_bundle_from_memory(&pkg_bytes)`; added `validate_bundle_entry_name` (rejecting trailing `.`/`' '` in ANY segment, `.. `/`. `/`...`, wildcards, full reserved DOS devices) and `is_pe_bundle_entry` trimming trailing dots/spaces before PE extension matching; hardened feed/repo validators.
- **Adversarial Tests:** `installer::waiting_tests::{redteam_feed_url_injection_and_sha256_strict_validation, redteam_bundle_entry_rejects_trailing_dot_space_pe_bypass}`.

#### `S4-03` [CRITICAL] [Wave 1–2 + Wave 4 Bypass] — `rf-archive/src/checksum.rs` Dirfd-Pinned Sidecar TOCTOU, FIPS 180-4 Bit-Length Overflow, `EINTR` & `/dir/a.txt/.` Bug
- **Files:** `crates/rf-archive/src/checksum.rs:133-1165`
- **Root Cause:** Non-Windows `open_regular_non_reparse_read` used racy `symlink_metadata` + `File::open` (TOCTOU + FIFO hang); `verify_sha256_manifest_in_dir` and `verify_sha256_sidecar_file` traversed intermediate directories by path; `generate_sha256_sidecar` dropped `parent` before hashing/temp/rename (parent-dir symlink swap during multi-GB hashing); `Sha256State::update` lacked FIPS 180-4 `2^61-1` byte overflow check (`total_bytes * 8`); `is_windows_reserved_name` missed `COM0`/`LPT0`/`COM¹-³`/`LPT¹-³`/`CON .txt`. **Wave 4 Catch:** `stream_reader_digests` aborted on `EINTR` (misclassifying OS signals as cancellation), and `/dir/a.txt/.` produced bogus sidecar path `/dir/a.txt/..sha256`.
- **Adversarial PoC Inputs:** Swapping parent dir to symlink during multi-GB `generate_sha256_sidecar`; FIFO disguised as verified file; `target_file = "/dir/a.txt/."`; `EINTR` signal during manifest read; `>2^61` byte length counter.
- **Fix Applied:** Pinned `parent_fd` ONCE on Unix for all target opens, sidecar checks, exclusive `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` temp writes, `renameat`, `unlinkat`, and `parent_fd.sync_all()`; added `openat(O_DIRECTORY|O_NOFOLLOW)` + before/after handle identity verification (`dev/ino/size/mtime/ctime`) in manifest/sidecar verification; retried `ErrorKind::Interrupted`; rejected trailing `/`/`/.`/`/..` and built sidecar path via `parent.join(&sidecar_leaf)`; hardened `ct_eq_bytes` (`black_box`), `MAX_SHA256_BYTES`, and `is_windows_reserved_name`.
- **Adversarial Tests:** `checksum::tests::{redteam_sha256_nist_kats_and_boundary_streaming, redteam_manifest_parser_adversarial_cases, redteam_unix_symlink_trailing_slash_and_fifo_rejection, redteam_sha256_bit_length_overflow_and_extra_dir_files}`.

#### `S4-04` [HIGH] [Wave 1–2 + Wave 4 Bypass] — `undo.rs` Fail-Open `sha256: None`, Non-CT Compare, Missing Unix Handle-Bound Verification, Empty-Stamps False Success & `EINTR`
- **Files:** `crates/rf-app/src/undo.rs:190-1355`
- **Root Cause:** `partition_verified_copy_undo` used `s.sha256.is_none_or(|exp| exp == sha256)` (non-CT AND failed open on `None`!); `execute_verified_copy_undo` silently returned `ok = true` with 0 checks on Unix; `UndoOp::Copied` with empty `stamps` for non-empty `pairs` returned `ok = true`; `UndoOp::Renamed` lacked same-parent/single-leaf validation. **Wave 4 Catch:** `hash_reader`/`hash_open_handle` aborted on `EINTR`.
- **Adversarial PoC Inputs:** Undo record with `sha256: None` on modified victim file; Unix undo after swapping copied file with a symlink or FIFO; `UndoOp::Renamed` crossing directories (`../victim`).
- **Fix Applied:** Added constant-time `verify_sha256_bytes_ct` & `verify_file_sha256_hex_nofollow`; failed closed on `!s.is_dir && s.sha256.is_none()`, empty `stamps`, and empty/NUL `dst`; implemented real Unix handle-bound `open_handle_for_stamp` (`O_NOFOLLOW | O_NONBLOCK` + `fstat`), trash-only `verify_and_recycle_file_unix`, post-`read_dir` identity re-verification, `validated_rename_leaf`, and `EINTR` retry.
- **Adversarial Tests:** `undo::a07_a08_v3_tests::{undo_sha256_strict_hex_ct_eq_and_rename_leaf_validation, undo_unix_nofollow_rejects_symlink_fifo_and_preserves_swapped_or_modified_targets, undo_hash_reader_retries_eintr}`.

#### `S4-05` [HIGH] [Wave 1–2] — `addons.rs` / `themes_market.rs` Download->Read SHA-256 TOCTOU & `--ce-verify-sha256=` `trim_start_matches` Bug
- **Files:** `crates/rf-app/src/{addons.rs:598-1185, themes_market.rs:153-240, lib.rs:1612-1710}`
- **Root Cause:** `themes_market::install_in` verified SHA-256 on a predictable `.{id}.download` temp file and then re-read the file by path (TOCTOU + predictable symlink clobber); `addons::download_within` / `unpack_extension` used predictable `.download.zip`/`.extension.zip` staging; `rf-app/src/lib.rs` parsed `--ce-write-sha256=` / `--ce-verify-sha256=` using `trim_start_matches` (stripping repeated leading characters from paths!) and returned exit 0 when `report.total == 0` or on UNC/symlink paths.
- **Adversarial PoC Inputs:** Swapping `.theme.download` between verification and parse; `--ce-verify-sha256===evil` or empty manifest (`0` entries) exiting `0` as "verified".
- **Fix Applied:** Re-hashed loaded bytes in constant time in `themes_market::install_in`; switched downloads/unpacking to unique `create_new(true)` (`0o600`) `.zip` temps (`create_unique_zip_temp_file`) & atomic `atomic_write_bytes_nofollow` for `installed.json`/`stats.json`/`theme.toml`; switched CLI parsing in `lib.rs` to `strip_prefix` + local non-UNC/non-symlink validation + `total > 0` exit gate.
- **Adversarial Tests:** `addons::tests::redteam_unpack_extension_and_download_resist_symlink_clobber_and_bad_sha256`, `themes_market::tests::redteam_themes_market_resists_symlink_download_trap_and_remove_escape`, `ce_sha256_cli_tests::redteam_ce_sha256_cli_path_rejects_empty_unc_control_repeated_prefix_and_symlink`.

#### `S4-06` [HIGH] [Wave 1–2] — `rf-nearby` Non-CT BLAKE3 & Certificate Fingerprint Compares, World-Readable Trust Store & Silent Trust Wipe
- **Files:** `crates/rf-nearby/src/{transfer.rs:693-748, trust.rs:1-460}`
- **Root Cause:** `transfer.rs` checked incoming BLAKE3 hashes with `got != want`; `trust.rs` compared TLS certificate fingerprints and peer IDs with early-exit `==`, created world-readable trust files, and used `unwrap_or_default()` on serialization errors (silently wiping trusted peers on I/O failure).
- **Adversarial PoC Inputs:** Malformed/truncated hex BLAKE3 digest; concurrent trust-store read by another local user; serialization error wiping trusted device list.
- **Fix Applied:** Added strict 64-hex `ct_eq_hex_32` and full-scan `ct_eq_bytes`, `0o600` `atomic_write_bytes_nofollow_private`, `O_NOFOLLOW | O_NONBLOCK` regular-file open, and explicit error propagation.
- **Adversarial Tests:** `rf_nearby::trust::tests::{adversarial_ct_fingerprint_and_hex_validation, adversarial_trust_store_perms_symlink_and_fifo_protection}`.

#### `S4-07` [MEDIUM] [Wave 1–2 + Wave 4 Bypass] — Hasher Symlink/Device/FIFO Hang & `EINTR` Abort (`rf-win/hash.rs`, `rf-linux/platform.rs`, `hash_panel.rs`)
- **Files:** `crates/rf-win/src/hash.rs:43-130`, `crates/rf-linux/src/platform.rs:5621-5765`, `crates/rf-app/src/hash_panel.rs:1-120`
- **Root Cause:** `rf-win::hash::compute` and `rf-linux::platform::hash::compute` followed symlinks and blocked indefinitely on Windows devices/named pipes (`\\.\NUL`) or POSIX FIFOs; both `compute_reader` implementations aborted on `EINTR`; `hash_panel.rs` compared user-pasted hashes using non-CT `==`.
- **Adversarial PoC Inputs:** Computing hash of a FIFO or `\\.\pipe\hang` or symlink to `/etc/shadow`; `EINTR` during multi-GB hash.
- **Fix Applied:** Hardened `rf-win::hash::compute` with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN`, `GetFileType == FILE_TYPE_DISK`, and `GetFileInformationByHandle` non-reparse/non-dir check; hardened `rf-linux::hash::compute` (+ `verify_sha256`) with `O_NOFOLLOW | O_NONBLOCK` + `fstat` `is_file()`; added `EINTR` retry in both `compute_reader`s; switched `hash_panel.rs` to constant-time `hashes_match` + strict hex validation.
- **Adversarial Tests:** `rf_win::hash::tests::redteam_compute_reader_retries_eintr_and_compute_rejects_directories_and_devices`, `rf_linux::platform::hash::tests::{adversarial_compute_rejects_symlink_dir_fifo_and_verify_sha256_strict, adversarial_compute_reader_retries_eintr}`, `hash_panel::tests::redteam_hash_panel_constant_time_compare_and_hex_validation`.

#### `S4-08` [MEDIUM] [Wave 1–2] — `ce_mcp.rs` `tool_verify_sha256` Empty-Manifest `all_ok: true`
- **Files:** `crates/rf-app/src/ce_mcp.rs:755-805`
- **Root Cause:** `tool_verify_sha256` reported `"all_ok": true` when an empty or comment-only `.sha256` sidecar produced `report.total == 0` and did not reject symlinked/UNC sidecars.
- **Adversarial PoC Inputs:** MCP client invoking `verify_sha256` on an empty `.sha256` file or symlink sidecar.
- **Fix Applied:** Required `report.total > 0 && report.failed == 0` for `all_ok` and rejected UNC/remote/symlink/control-char sidecar paths.
- **Adversarial Tests:** `ce_mcp::tests::redteam_mcp_rejects_unc_remote_paths_control_chars_and_symlink_sidecar`.

---

### Surface 5: Arabic / RTL Search, BiDi/Trojan-Source Defense & Everything PCRE ReDoS

#### `S5-01` [CRITICAL] [Wave 1–2 + Wave 4 & Wave 5 Bypasses] — Everything IPC Exponential PCRE ReDoS (4-Wildcard `>10s` & 0-Wildcard Quoted Arabic `\s+` `569 ms` `MATCHLIMIT`), Query/Entity Injection & `U+FDF2` Parity
- **Files:** `crates/rf-win/src/everything.rs:1303-1435,3254-3795`
- **Root Cause:**
  - **Wave 1–2:** Repeated `*` emitted `.*.*.*...` catastrophic backtracking; unbounded Arabic expansion yielded 21x+ PCRE bloat; `<regex:...>` bypassed explicit-regex detection and `<a|b>` wasn't split; `path:"تقرير الامان"` was skipped; `&quot:` inside quoted phrases could trigger Everything entity decoding; `\0`/controls weren't stripped; `\u{061C}` ALM triggered bogus Arabic expansion; NFD composition across tatweel/harakat, Presentation Forms-A/B, BiDi/ZW invisibles, and Arabic-Indic/Persian digits diverged from `rf-core`.
  - **Wave 4 HIGH Catch:** `MAX_ARABIC_REGEX_WILDCARDS = 4` + unstripped leading/trailing `.*` still allowed `*ا*ا*ا*ا*ب` -> 4 non-possessive `.*`s ($O(N^5)$ backtracking: **0.86 s** on 70-char name, **`>10 s`** on 100 chars). Also `filters.regex == true` without whitespace emitted unquoted `regex:<q>` (`foo|parent:C:\Windows` broke out via `|`), and whitespace branch omitted `&quot:` escaping.
  - **Wave 5 HIGH Catch (0-Wildcard Quoted Arabic `\s+` ReDoS!):** Quoted Arabic phrases emitted non-possessive `\s+` (uncounted in wildcards/elements) while `?` emitted `.`. Query **`"ا ? ? ? ? ? ? ة"`** (8 elements, **0 `*` wildcards!**) hit `PCRE2_ERROR_MATCHLIMIT` (`10,000,000` steps) in **569 ms** per single 47-char filename (`"ا" + " ".repeat(45) + "x"`) in `libpcre2-8` (Perl: **7.67 s**; up to `k = 46` accepted), and `"ا*ا*ة"` took `114–148 ms` on `"ا".repeat(250)`. Also `filters.regex == true` skipped quoting when `raw_query` began with `regex:` (`"regex:foo | parent:C:\\Windows"`), `escape_everything_quoted_regex` double-escaped `\&` to `\\x26`, and `preprocess_arabic_query_chars` still omitted `U+FDF2` (`ﷲ`).
- **Adversarial PoC Inputs:** `*ا*ا*ا*ا*ب`, `"ا ? ? ? ? ? ? ة"`, `"ا*ا*ة"`, `raw_query = "regex:foo | parent:C:\\Windows"` with `filters.regex = true`, `&quot: parent:C:\Windows`, `ﷲ`.
- **Fix Applied:** Emitted possessive `\s++`, possessive `MARK_CLASS` (`*+`), and possessive trailing `.*+`; tightened `MAX_ARABIC_REGEX_WILDCARDS = 1`, `MAX_ARABIC_REGEX_QMARKS = 4`, `MAX_ARABIC_REGEX_WS_RUNS = 8`, `MAX_ARABIC_REGEX_ELEMENTS = 48`, `MAX_ARABIC_REGEX_OUTPUT_BYTES = 4096`, `MAX_ARABIC_EXPANDED_TOKENS = 24`, `MAX_ARABIC_EXPANDED_QUERY_BYTES = 12288` failing safe on overflow; stripped leading `regex:` before quoting/escaping in `build_query`; fixed `\& -> \x26`; mapped `U+FDF2 -> ['ا','ل','ل','ه']` and full `rf-core` parity (verified `< 5 ms`, max `1.273 ms` on 250-char subjects in `libpcre2-8.so.0`).
- **Adversarial Tests:** `everything::tests::{redteam_arabic_ipc_redos_injection_and_parity, redteam_path_policy_and_query_hardening, smart_arabic_search_ipc_expansion_preserves_scope_and_operators}`.

#### `S5-02` [CRITICAL] [Wave 1–2] — Trojan Source / BiDi Filename Spoofing Bypasses in `rtl.rs`
- **Files:** `crates/rf-app/src/rtl.rs:11-350`
- **Root Cause:** `sanitize_bidi_overrides` stripped only `U+202A..=U+202E`, leaving unbalanced isolates (`U+2066..=U+2069`) intact across `display_text`, `rtl_paragraph`, `wrap_rtl_lines`, `format_mixed_rtl_message`, and `display_filename`. Balanced RLI+RLM (`invoice_\u{2067}pdf\u{200F}.exe\u{2069}`), unbalanced RLI+RLM, FSI (`\u{2068}`), ALM (`\u{061C}`), RLM (`\u{200F}`), and interior PDI breakout (`تقرير_\u{2069}ا\u{2067}fdp.exe`) bypassed `has_bidi_override_spoof` and rendered `.exe` visually as `.pdf` even after `display_filename` (which was also non-idempotent). `display_text` mis-treated adjacent isolates as a single wrapper; `format_mixed_rtl_message` split isolate pairs on `": "`; `bidi_spoof_warning_text` left `\u{061C}`/`\u{200F}` and didn't isolate `{real}`.
- **Adversarial PoC Inputs:** `invoice_\u{2067}pdf\u{200F}.exe\u{2069}`, `تقرير_\u{2069}ا\u{2067}fdp.exe`, `doc_\u{061C}pdf.exe`, `doc_\u{2068}pdf.exe`.
- **Fix Applied:** Added `is_bidi_format_control` & `strip_all_bidi_controls`; hardened `has_bidi_override_spoof` to detect overrides, unbalanced isolates, dot-wrapping/RLI/FSI-with-dot isolates, ALM, and RLM (zero false positives on benign Arabic/Persian ZWNJ/LTR-date filenames); upgraded `sanitize_bidi_overrides` to strip `U+202A..=U+202E` + unmatched `U+2066..=U+2069`; made `display_filename` strip all BiDi format controls up front (spoof-proof & idempotent); fixed `is_single_rli_wrapped`, per-clause re-sanitization, `{real}` isolation, and NaN/double-RLM guards.
- **Adversarial Tests:** `rtl::tests::{adversarial_bidi_spoofing_vectors_detected_and_neutralized, sanitize_display_text_and_mixed_message_handle_split_and_unbalanced_isolates}`.

#### `S5-03` [HIGH] [Wave 1–2 + Wave 4 Bypass] — `rtl_markdown.rs` Link Confirmation Bypass, Balanced CVE-2021-42574 Code-Block Isolates, Cluster Caret Bugs & ABA Cache Aliasing
- **Files:** `crates/rf-app/src/look/viewers/rtl_markdown.rs:70-1810`
- **Root Cause:** `is_web_link` checked only `url.split_once(':')`, letting `https:\\attacker\share\evil.exe`, `http:C:\Windows\System32\calc.exe`, `https://example.com/\u{202E}fdp.exe`, and `https:` bypass the non-web confirmation dialog; `open_link` displayed raw `{url}` (RLO-spoofable). Untrusted paragraphs, code blocks, and `plain_text` passed raw `U+202A..=U+202E` and unbalanced isolates. `row_caret`/`pieces_x` broke on combining-mark clusters (`شَ`); `cut_rows` emitted a phantom leading empty row; `has_rtl_cached` keyed only on `(ptr, len)` (allocator ABA pointer-reuse aliasing); `link_at` used NaN-unsafe `partial_cmp`. **Wave 4 Catch:** `code_of` still left **balanced** BiDi isolates (`U+2066..=U+2069`, primary CVE-2021-42574 Trojan Source vector) intact inside Markdown code blocks; `is_web_link` trimmed whitespace while `cx.open_url` received untrimmed `url`; `safe_prompt_url` left `\r`/`\n` (prompt line spoofing).
- **Adversarial PoC Inputs:** `[click](https:\\attacker\share\evil.exe)`, `` `if access == "\u{2067}user\u{2069}"` ``, `" https://example.com/a\r\nFake Warning "`.
- **Fix Applied:** Switched `code_of` to `strip_all_bidi_controls` (blocking balanced CVE-2021-42574 isolates + ALM/RLM/LRM in code blocks); added `web_link_target` so `open_link` passes exact trimmed URL; hardened `safe_prompt_url` to strip all controls + `U+2028`/`U+2029` + BiDi controls; tightened `is_web_link` (authority required, rejects `\`, whitespace, controls, BiDi); fixed cluster grouping in `row_caret`/`pieces_x`, `cut_rows` `has_words`, O(1) content fingerprint in `has_rtl_cached`, and `f32::total_cmp` in `link_at`.
- **Adversarial Tests:** `rtl_markdown::tests::{markdown_and_code_blocks_strip_bidi_overrides_and_unbalanced_isolates_preserving_spans, adversarial_links_and_prompt_url_sanitization, combining_mark_clusters_leading_space_wrap_and_aba_rtl_cache}`.

#### `S5-04` [HIGH] [Wave 1–2 + Wave 4 Bypass] — HyperSearch UI BiDi Spoofing (`quick_search.rs`) & Multi-Byte Arabic/CJK Scoring Penalty
- **Files:** `crates/rf-app/src/quick_search.rs:856-878,2375-2488`
- **Root Cause:** HyperSearch rendered `item.title` and `item.detail` raw (RLO-spoofable extensions in Alt+Space results), and `score_folded` penalized matches by *byte* offset `i as i32` (penalizing Arabic 2x and CJK/emoji 3–4x with overflow risk). **Wave 4 Catch:** `display_item_text` still left balanced RLI+RLM/ALM intact in `detail` and `Target::Web` query display.
- **Adversarial PoC Inputs:** `invoice_\u{202E}fdp.exe`, parent folder `C:\docs\u{2067}safe\u{200F}\evil\u{2069}`, Arabic filename match at char 5 (byte 10).
- **Fix Applied:** Routed `Target::Path` titles through `rtl::display_filename` and `Target::Web` / `detail` through `rtl::strip_all_bidi_controls`; switched `score_folded` to char offset `n[..i].chars().count().min(100) as i32` with saturating subtraction.
- **Adversarial Tests:** `quick_search::tests::{arabic_variants_digits_presentation_forms_and_multibyte_scoring, hypersearch_display_neutralizes_bidi_spoofing_and_locks_arabic_extensions}`.

#### `S5-05` [HIGH] [Wave 1–2] — Empty-Needle Panic (`windows(0)`) & Arabic Normalization / BiDi Search-Evasion Gaps
- **Files:** `crates/rf-core/src/entry.rs:321-540`, `crates/rf-win/src/search/matcher.rs:1-100`, `crates/rf-linux/src/search.rs`, `crates/rf-win/src/search.rs`
- **Root Cause:** `contains_ignore_case` ASCII fast path called `haystack.as_bytes().windows(0)` when `needle == ""` -> **DoS panic**. Invisible BiDi/ZW controls (`U+061C`, `U+200B..=U+200F`, `U+202A..=U+202E`, `U+2060`, `U+2066..=U+2069`, `U+FEFF`) hid filenames (`invoice_\u{202E}fdp.exe`, `ت\u{200B}قرير.pdf`) from search; intervening tatweel (`\u{0640}`), Quranic marks (`\u{06D6}`), or ZWSP blocked NFD->NFC composition of hamza/maddah (`ت\u{0627}\u{0640}\u{0654}مين` != `تأمين`); Arabic Presentation Forms-A/B (`ﻻ`, `ﻛﺘﺎﺐ`, `ﷲ`) weren't decomposed (while naive NFKC on pure-diacritic PFs `U+FC5E..=U+FC63`, `U+FE70..=U+FE7F` injects phantom spaces); `plain_letter` missed `ؤ->و`, `ئ->ي`, `ٲ/ٳ->ا`, `ۀ/ۃ->ه`, `ڪ->ك`, Extended-A marks, and Arabic-Indic (`٠-٩`) / Persian (`۰-۹`) digits.
- **Adversarial PoC Inputs:** `contains_ignore_case("abc", "")`; `ت\u{200B}قرير.pdf`; `ت\u{0627}\u{0640}\u{0654}مين`; `ﻻ` (`U+FEFB`); `٢٠٢٦`.
- **Fix Applied:** Early-returned `true` on empty needle; pre-cleaned BiDi/ZW invisibles, tatweel, harakat (preserving `\u{0653}..=\u{0655}` for NFC), and pure-diacritic PFs before NFKC Arabic PF decomposition and NFC composition; expanded `plain_letter` while preserving strict `fold_case` semantics (`أ != ا`, `ة != ه`, `ş != s`).
- **Adversarial Tests:** `entry::fold_tests::{contains_ignore_case_empty_needle_never_panics, nfd_arabic_hamza_and_intervening_marks_match_nfc, arabic_presentation_forms_ligatures_and_digits_normalize, bidi_controls_and_zero_width_invisibles_cannot_hide_filenames_from_search}`, `search::matcher::tests::{arabic_nfd_presentation_forms_digits_and_variants_match, bidi_and_zero_width_invisibles_cannot_evade_matcher}`, `rf_linux::search::tests::arabic_variants_presentation_forms_and_bidi_spoofed_names_found_on_disk`, `rf_win::search::tests::arabic_nfd_presentation_forms_digits_and_bidi_invisibles`.

#### `S5-06` [MEDIUM] [Wave 4 Bypass] — `namefilter.rs` BiDi/Zero-Width Invisible Extension-Filter Evasion
- **Files:** `crates/rf-core/src/namefilter.rs:36-110`
- **Root Cause:** **Wave 4 Catch:** `NameFilter::ext_ok` extracted extensions without stripping BiDi or zero-width invisibles, so `invoice_\u{202E}fdp.exe\u{202C}` and `dropper.e\u{200B}xe` completely evaded `ext:exe` and `-ext:exe` filters!
- **Adversarial PoC Inputs:** `invoice_\u{202E}fdp.exe\u{202C}`, `payload.e\u{200B}xe` against `ext:exe` / `-ext:exe`.
- **Fix Applied:** Stripped all BiDi/ZW invisibles (`is_bidi_or_zero_width`) in both `namefilter::parse` and `NameFilter::ext_ok`.
- **Adversarial Tests:** `namefilter::tests::bidi_and_zero_width_invisibles_cannot_evade_ext_filters`.

#### `S5-07` [MEDIUM] [Wave 1–2] — Literal `*` Filename Glob Mismatch & Repeated-`*` Glob Hardening
- **Files:** `crates/rf-core/src/entry.rs:265-320`, `crates/rf-win/src/search/matcher.rs:26-73`
- **Root Cause:** `glob`/`glob_ascii` checked `p[pi] == '?' || p[pi] == s[si]` before `p[pi] == '*'`, breaking `*.pdf` on POSIX filenames containing literal `*` (`*report.pdf`); `Matcher::new`/`glob_match` did not collapse consecutive `*` runs.
- **Adversarial PoC Inputs:** Filename `*report.pdf` against `*.pdf`; pattern `"****...*z"` (1,000 `*`s).
- **Fix Applied:** Checked `p[pi] == '*'` first and collapsed consecutive `*` runs across `glob`, `glob_ascii`, `glob_match`, and `Matcher::new` (fast-pathing pure `*` to `Matcher::All`).
- **Adversarial Tests:** `entry::fold_tests::glob_matches_filenames_containing_literal_asterisks_and_avoids_redos`, `search::matcher::tests::glob_match_resists_catastrophic_backtracking_redos`.

#### `S5-08` [MEDIUM] [Wave 1–2] — `rtl.rs` Cursor Freeze / NaN Panic & `indexer.rs` Prefix Confusion / Arabic `.rfidx` Collisions
- **Files:** `crates/rf-app/src/rtl.rs:444-900`, `crates/rf-win/src/indexer.rs:349-380,779-815`
- **Root Cause:** `rtl::visual_boundaries` omitted `text.len()` after trailing `\n` (trapping caret); `move_selection` froze on mid-cluster offsets (`"ش\u{064E}ب"` byte 2); `keep_edit_isolate` lacked char-boundary snapping; `selection_spans` used NaN-unsafe `partial_cmp` in `sort_by`. In `indexer.rs`, `most_specific_root` lacked separator boundary checks (routing `D:\CloudBackup\a.txt` to `D:\Cloud` and `D:\مجلدات\x` to `D:\مجلد`), and `file_for` stripped non-ASCII chars so `D:\ملفات`, `D:\مشروع`, and `D:\` all collided on `d.rfidx` and overwrote each other's saved index!
- **Adversarial PoC Inputs:** `"ابت\n"` caret navigation; `D:\ملفات` vs `D:\مشروع` index persistence; `D:\CloudBackup\a.txt` under `D:\Cloud`.
- **Fix Applied:** Added trailing `BidiClass::B` end boundary, mid-cluster cursor snapping, `floor_char_boundary`, and `f32::total_cmp` in `rtl.rs`; added boundary-checked `path_under_root_ci` and deterministic FNV-1a hex suffix for non-ASCII roots in `indexer.rs`.
- **Adversarial Tests:** `rtl::tests::visual_boundaries_and_move_selection_handle_trailing_newlines_combining_emoji_and_nan`, `indexer::tests::most_specific_root_rejects_sibling_prefix_confusion_and_file_for_avoids_arabic_collisions`.

---

### Surface 6: Linux CI Compilation, Workspace Gating, Warning Elimination & Test Portability

#### `S6-01` [CRITICAL — CI Blocker] [Wave 1–2] — Broken Official `rf-linux` CI Job (`3x E0425` + 3 Linux `sftp.rs` Test Failures)
- **Files:** `crates/rf-linux/src/stubs.rs:3110-3512`, `crates/rf-win/src/sftp.rs:766-800`
- **Root Cause:** `rf-linux` compiles `rf-win/src/sftp.rs` via `#[path]`, which called `crate::remote::redact_remote_url` and `crate::remote::local_handle_stamp`, neither of which existed in `crates/rf-linux/src/stubs.rs`. Three pre-existing Windows-policy tests in `sftp.rs` also failed on Linux.
- **Fix Applied:** Implemented real POSIX `fstat`-backed `LocalHandleStamp`, `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` `open_local_regular_file`, `redact_remote_url` delegation, and `upload_and_verify_batch` in `stubs.rs`; extracted cross-platform `windows_name_ok` / `comes_down_with_policy` in `sftp.rs`. `rf-linux` now passes **195/195 tests with 0 warnings**.

#### `S6-02` [CRITICAL — CI Blocker] [Wave 1–3] — Full-Workspace Linux Compilation (`windows-future` `16x E0425` + `rf-app` 1,032/1,237 Errors)
- **Files:** `crates/{rf-win, rf-glass, rf-shellguard, rf-elevate, rf-launcher, rf-app}/Cargo.toml`, `tools/gpustress/Cargo.toml`, `crates/rf-app/src/{lib.rs, linux_stubs.rs, ...}`, `crates/rf-linux/src/{stubs.rs, platform.rs}`, 80 `crates/rf-win/examples/*.rs`, `rf-glass/build.rs`, `rf-elevate/src/lib.rs`
- **Root Cause:** Six Windows-only crates declared `windows = "0.62"` / `embed-resource` unconditionally; `rf-app/src/lib.rs` lacked `#[cfg(windows)]` on `dock`/`picker` (causing 873 errors) and `rf-linux` lacked parity shims for 159 Windows API calls; `libxkbcommon-dev`/`libxkbcommon-x11-dev` were missing for linking.
- **Fix Applied:** Moved Windows-only deps/build-deps/dev-deps into `[target.'cfg(windows)'.*]` (zero `Cargo.lock` diff), gated Windows-only crate roots/bins/examples cleanly (while letting pure-Rust tests in `rf-elevate` [27 tests] and `rf-launcher` [1 test] execute natively on Linux!), installed `libxkbcommon-dev` / `libxkbcommon-x11-dev`, completed `rf-linux` parity shims, and gated 82 pre-existing Windows-only tests (`C:\`, `cmd.exe`, `mklink /J`, `share_mode(0)`, D3D11) without gating a single security test.

#### `S6-03` [HIGH — CI Blocker] [Wave 1–2] — 5 `rf-archive` Linux Test Failures & 8 `dead_code` Warnings
- **Files:** `crates/rf-archive/src/{posix_fs.rs, lib.rs, checksum.rs}`
- **Root Cause:** Non-Windows `capture_regular_file_id` returned `Ok(None)`, non-Windows `put_over_with_recovery`/`recover_archive_replacements_in_dir` lacked POSIX replace-aside recovery, and `commit_staged_rfpart_with_ctx` retried `AlreadyExists` with `stem (1)` instead of `split_name` + `stem (2)`.
- **Fix Applied:** Implemented full POSIX handle-bound identity (`posix_fs.rs`), POSIX replace-aside + crash recovery, `split_name` + `attempts + 1` retry naming, and `#[cfg(windows)]` gating for Windows-only metadata constants. All **135 `rf-archive` tests pass with 0 warnings**.

#### `S6-04` [HIGH — Wave 3 Cross-Platform Regressions Caught by Native Linux `rf-app` Tests]
- **Files:** `crates/rf-app/src/{addons.rs:1098-1130, bookmarks.rs:418, bulk_rename.rs:2892-2895, settings.rs:5943, launch_prefetch.rs, archive_view.rs}`
- **Root Cause:** Executing `rf-app`'s full test suite natively on Linux immediately exposed 3 real bugs that would also have broken Windows CI: (1) `addons.rs` `download_to_unique_temp` created `.tmp` files, causing `rf_archive::extract` (extension-based) to reject every downloaded addon ZIP; (2) `bookmarks.rs` `parse_html` allowed `MAX_HTML_DEPTH + 2` while `to_html` stopped at `depth > MAX_HTML_DEPTH + 2`, silently dropping leaves; (3) `bulk_rename.rs` test triggered ext4/tmpfs immediate inode reuse after `remove_file` + `write`. Also activated un-attributed test `tc_confirm_ops_default_off_and_round_trips` in `settings.rs`.
- **Fix Applied:** Added `create_unique_zip_temp_file` (`create_new` + `0o600` + CSPRNG + `.zip`), tightened `parse_html` stack cap to `MAX_HTML_DEPTH`, wrote substitute holder before unlinking in `bulk_rename.rs` test, fixed `launch_prefetch.rs` Unix roots, and adjusted `archive_view.rs` coarse-timestamp test sleep (`2ms -> 15ms`).

#### `S6-05` [MEDIUM] [Wave 1–2] — `rf-convert` Test Failure, Cross-Crate Warnings & `play_window` Example Collision
- **Files:** `crates/rf-convert/src/lib.rs:840-851`, `crates/rf-core/src/dcjpeg.rs:247`, `crates/rf-nearby/src/tls.rs:19`, `crates/rf-dialog/{src/lib.rs, examples/probe.rs}`, `crates/rf-player/{Cargo.toml, examples/play_window.rs, tests/source.rs, tests/present.rs}`, `crates/rustdecoder/{src/audio.rs, examples/soak_window.rs, tests/common/mod.rs}`
- **Fix Applied:** Made `rf-convert` test cross-platform (keeping `C:\` under `#[cfg(windows)]`), fixed `unused_assignments` in `dcjpeg.rs`, localized `#[allow(deprecated)]` on `rustls::crypto::ring::default_provider()`, gated Win-only examples/tests/helpers in `rf-dialog`/`rf-player`/`rustdecoder`, and renamed `rf-player`'s example target to `rf_player_play_window` in `crates/rf-player/Cargo.toml`.

#### `S6-06` [INFO — Transparent Residual Manifest Notice] — Unused `[patch.crates-io]` `gpui_bench_metrics v0.3.0`
- **Files:** `Cargo.toml:225`, `Cargo.lock:11919-11922`
- **Status:** Intentionally preserved untouched per `AGENTS.md:25` (`--locked`, zero `Cargo.lock` diff). Optional 1-line cleanup diff documented verbatim in §2.4.

---

## 4. Exact Patches (Verbatim `git diff` Unified Diff Hunks)

> **Integrity Guarantee:** Every diff block below was extracted programmatically and verbatim from `/home/antigravity/aegisfiles` via `git diff -U2 -- <path>` (and exact source slice for newly created untracked `crates/rf-archive/src/posix_fs.rs`). Zero diff lines were hand-edited or synthesized.

### Exporting the Complete Full-Workspace Patch

To export the complete 232-file patch plus the new `crates/rf-archive/src/posix_fs.rs` module in one reproducible command:

```bash
cd /home/antigravity/aegisfiles
git diff --binary HEAD > aegisfiles_redteam_full.patch
git diff --no-index -- /dev/null crates/rf-archive/src/posix_fs.rs >> aegisfiles_redteam_full.patch || true
```

### Surface 1 — SFTP / FTP / Remote URL Redaction & Upload Integrity
#### `crates/rf-core/src/history.rs` — `ftpes` site-root recognition & `display_name` redaction before path leaf extraction

```diff
diff --git a/crates/rf-core/src/history.rs b/crates/rf-core/src/history.rs
index f0c2807..ffba65b 100644
--- a/crates/rf-core/src/history.rs
+++ b/crates/rf-core/src/history.rs
@@ -233,5 +233,5 @@ fn is_site_root(p: &Path) -> bool {
     if !matches!(
         scheme.to_ascii_lowercase().as_str(),
-        "ftp" | "ftps" | "sftp"
+        "ftp" | "ftps" | "ftpes" | "sftp"
     ) {
         return false;
@@ -271,11 +271,38 @@ pub fn pin_name(p: &Path) -> String {
 }
 
+/// Unicode directional override / embedding / isolate characters that can visually spoof
+/// filenames, hostnames, or UI text (e.g., RLO extension spoofing).
+pub fn is_bidi_override_or_isolate(c: char) -> bool {
+    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
+}
+
+/// All Unicode bidirectional control characters (overrides, embeddings, isolates, and marks)
+/// disallowed in untrusted URLs, hostnames, and security prompts.
+pub fn is_bidi_control(c: char) -> bool {
+    is_bidi_override_or_isolate(c) || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}')
+}
+
 /// "C:\" → "C:", "C:\Users\x" → "x"; on Unix "/" stays "/".
 pub fn display_name(p: &Path) -> String {
+    let raw = p.to_string_lossy();
+    // Redact full URLs BEFORE extracting the leaf segment so passwords containing `/` or `\`
+    // (or query/fragment tokens) can never be sliced in half and leaked into tab titles or UI.
+    if raw.contains("://") {
+        let safe = redact_credentials(&raw);
+        let norm = safe.replace('\\', "/");
+        let after_scheme = match norm.find("://") {
+            Some(i) => &norm[i + 3..],
+            None => norm.as_str(),
+        };
+        let trimmed = after_scheme.trim_end_matches('/');
+        if let Some(leaf) = trimmed.rsplit('/').next().filter(|s| !s.is_empty()) {
+            return leaf.to_string();
+        }
+        return safe;
+    }
     match p.file_name() {
         Some(n) => redact_credentials(&n.to_string_lossy()),
         None => {
-            let trimmed = p.to_string_lossy();
-            let trimmed = trimmed.trim_end_matches(['\\', '/']);
+            let trimmed = raw.trim_end_matches(['\\', '/']);
             // the Unix root has no name and nothing left once its "/" is trimmed (Windows
             // keeps its own answers: "C:\" → "C:")
```
#### `crates/rf-win/src/remote.rs` — Canonical redaction delegation, constant-time `ct_eq_32`, & corrupted-upload remote deletion

```diff
diff --git a/crates/rf-win/src/remote.rs b/crates/rf-win/src/remote.rs
index a31d8b3..17a3f2a 100644
--- a/crates/rf-win/src/remote.rs
+++ b/crates/rf-win/src/remote.rs
@@ -240,22 +288,8 @@ pub fn find_existing_targets(
 }
 
-/// Strips any `user[:pass]@` credentials from a remote URL or authority string before
-/// emitting it in errors or diagnostics, returning `scheme://host[:port]/path` (or
-/// `host[:port]/path` for bare authority strings). Match the FTP and SFTP parsers:
-/// only a normalized slash ends the authority. Both `?` and `#` can be part of a
-/// password before the last `@` (P1-01).
+/// Strips any `user[:pass]@` credentials, sensitive query/fragment tokens, and control/bidi
+/// characters from a remote URL or error string via the canonical `rf-core` redactor (P1-01).
 pub fn redact_remote_url(url: &str) -> String {
-    let normalized = url.replace('\\', "/");
-    let (prefix, rest) = match normalized.find("://") {
-        Some(idx) => (&normalized[..idx + 3], &normalized[idx + 3..]),
-        None => ("", normalized.as_str()),
-    };
-    let auth_end = rest.find('/').unwrap_or(rest.len());
-    let (authority, suffix) = rest.split_at(auth_end);
-    let hostport = match authority.rfind('@') {
-        Some(at) => &authority[at + 1..],
-        None => authority,
-    };
-    format!("{prefix}{hostport}{suffix}")
+    rf_core::history::redact_remote_url(url)
 }
 
@@ -346,8 +380,8 @@ pub fn may_delete_local_after_remote_move(_v: &RemoteMoveVerification) -> bool {
 }
 
-/// Computes SHA-256 of a local file.
+/// Computes SHA-256 of a local regular file (rejecting symlinks/reparse points).
 pub fn sha256_local_file(path: &Path) -> std::io::Result<[u8; 32]> {
     use sha2::{Digest, Sha256};
-    let mut f = std::fs::File::open(path)?;
+    let mut f = open_local_regular_file(path)?;
     let mut hasher = Sha256::new();
     let mut buf = [0u8; 64 * 1024];
@@ -506,17 +587,27 @@ fn upload_and_verify_item_with(
     }
     match transport.remote_file_sha256(&remote_url, max_verify_bytes)? {
-        Some(remote_digest) if remote_digest == stream_digest => {
+        Some(remote_digest) if ct_eq_32(&remote_digest, &stream_digest) => {
             report.files_verified += 1;
             Ok(())
         }
-        Some(_) => Err(std::io::Error::new(
-            std::io::ErrorKind::InvalidData,
-            format!(
-                "remote SHA-256 content mismatch for '{name}' (equal-size or corrupted upload rejected)"
+        Some(_) => Err(cleanup_rejected_upload(
+            transport,
+            &remote_url,
+            std::io::Error::new(
+                std::io::ErrorKind::InvalidData,
+                format!(
+                    "remote SHA-256 content mismatch for '{}' (equal-size or corrupted upload rejected)",
+                    redact_remote_url(name)
+                ),
             ),
         )),
-        None => Err(std::io::Error::other(format!(
-            "remote SHA-256 verification unavailable for '{name}' (size {uploaded_len} <= cap {max_verify_bytes})"
-        ))),
+        None => Err(cleanup_rejected_upload(
+            transport,
+            &remote_url,
+            std::io::Error::other(format!(
+                "remote SHA-256 verification unavailable for '{}' (size {uploaded_len} <= cap {max_verify_bytes})",
+                redact_remote_url(name)
+            )),
+        )),
     }
 }
```
#### `crates/rf-win/src/sftp.rs` — `Question` spoofing block in `fail()`, UTF-8 superscript `COM¹..³`/`LPT¹..³` & `CONIN$` checks, `/` root guard in `rename`/`delete`

```diff
diff --git a/crates/rf-win/src/sftp.rs b/crates/rf-win/src/sftp.rs
index c4ed7e9..c6d2abb 100644
--- a/crates/rf-win/src/sftp.rs
+++ b/crates/rf-win/src/sftp.rs
@@ -319,14 +450,14 @@ impl client::Handler for Client {
 fn fail(text: impl Into<String>) -> std::io::Error {
     let msg = text.into();
-    let redacted = if msg.contains("://") {
-        crate::remote::redact_remote_url(&msg)
-    } else {
-        msg
-    };
-    std::io::Error::other(redacted)
+    // Always pass error text through the canonical redactor & control/bidi sanitizer so
+    // embedded URLs, bare credentials, CRLF, BiDi overrides, and spoofed `\u{1}sftp:` markers
+    // can never reach logs or UI handlers.
+    std::io::Error::other(crate::remote::redact_remote_url(&msg))
 }
 
 fn asked(q: Question) -> std::io::Error {
-    fail(q.encode())
+    // `Question::encode` emits the intentional `\u{1}sftp:` wire marker with sanitized fields;
+    // bypass `fail()` so only trusted in-process prompts can emit `MARK`.
+    std::io::Error::other(q.encode())
 }
 
@@ -616,9 +766,12 @@ pub fn local_name_ok(name: &str) -> bool {
         .trim_end()
         .to_ascii_uppercase();
-    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT"))
-        && stem.len() == 4
-        && stem[3..]
-            .chars()
-            .all(|c| c.is_ascii_digit() || "¹²³".contains(c));
+    // Use char iteration (NOT byte len == 4!) because superscripts `¹`, `²`, `³` are 2-byte UTF-8.
+    let numbered = (stem.starts_with("COM") || stem.starts_with("LPT")) && {
+        let mut rest = stem[3..].chars();
+        matches!(
+            (rest.next(), rest.next()),
+            (Some(c), None) if c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')
+        )
+    };
     safe_name(name)
         && !name.ends_with(['.', ' '])
@@ -705,5 +872,23 @@ fn sftp_error(what: &'static str, path: &str, e: impl std::fmt::Display) -> std:
 /// listing said is a folder is emptied.
 pub fn delete(url: &str, is_dir: bool) -> std::io::Result<()> {
+    let u = SftpUrl::parse(url).ok_or_else(|| {
+        std::io::Error::new(
+            std::io::ErrorKind::InvalidInput,
+            crate::tr::tr("invalid SFTP address"),
+        )
+    })?;
+    if u.path == "/" {
+        return Err(std::io::Error::new(
+            std::io::ErrorKind::InvalidInput,
+            "refusing to delete SFTP root '/'",
+        ));
+    }
     on_server(url, async |sftp, path| {
+        if path == "/" {
+            return Err(std::io::Error::new(
+                std::io::ErrorKind::InvalidInput,
+                "refusing to delete SFTP root '/'",
+            ));
+        }
         delete_on(sftp, path, is_dir, 0).await
     })
@@ -757,5 +942,23 @@ pub fn rename(url: &str, new_name: &str) -> std::io::Result<()> {
         ));
     }
+    let u = SftpUrl::parse(url).ok_or_else(|| {
+        std::io::Error::new(
+            std::io::ErrorKind::InvalidInput,
+            crate::tr::tr("invalid SFTP address"),
+        )
+    })?;
+    if u.path == "/" {
+        return Err(std::io::Error::new(
+            std::io::ErrorKind::InvalidInput,
+            "cannot rename SFTP root '/'",
+        ));
+    }
     on_server(url, async |sftp, path| {
+        if path == "/" {
+            return Err(std::io::Error::new(
+                std::io::ErrorKind::InvalidInput,
+                "cannot rename SFTP root '/'",
+            ));
+        }
         let parent = path
             .rsplit_once('/')
```
#### `crates/rf-app/src/workspace.rs` — `ftpes://` pin redaction & pre-split `remote_breadcrumbs` credential stripping

```diff
diff --git a/crates/rf-app/src/workspace.rs b/crates/rf-app/src/workspace.rs
index 6327b35..44ca2da 100644
--- a/crates/rf-app/src/workspace.rs
+++ b/crates/rf-app/src/workspace.rs
@@ -9254,9 +9258,10 @@ impl Workspace {
 
     fn set_pinned(&mut self, path: PathBuf, pin: bool, cx: &mut Context<Self>) {
+        let safe_path = sanitize_pin_path(&path);
         let mut list = self.current_pins(cx);
         if !pin {
-            list.retain(|p| *p != path);
-        } else if !list.contains(&path) {
-            list.push(path);
+            list.retain(|p| *p != path && *p != safe_path);
+        } else if !list.contains(&safe_path) {
+            list.push(safe_path);
         }
         crate::settings::update(cx, |s| s.pinned = Some(list));
@@ -15586,19 +15613,18 @@ fn breadcrumbs(path: &Path, real: bool) -> Vec<(String, Location)> {
 /// The crumbs of an ftp or sftp folder are made from its address.
 /// The server comes first and each folder follows it.
-/// The password never shows in a label.
+/// Credentials, sensitive query/fragment tokens, and control/bidi overrides are redacted BEFORE
+/// splitting on `/` so neither crumb labels nor stored crumb locations ever retain plaintext
+/// passwords (which right-click -> Pin or Copy path could otherwise persist or leak).
 /// Taken apart as a path the address loses its two slashes.
 /// A pin made from such a crumb then kept a broken address (issue 1800).
 fn remote_breadcrumbs(path: &Path) -> Vec<(String, Location)> {
-    let s = path.to_string_lossy().replace('\\', "/");
-    let Some(i) = s.find("://") else {
+    let safe = rf_core::history::redact_credentials(&path.to_string_lossy()).replace('\\', "/");
+    let Some(i) = safe.find("://") else {
         return Vec::new();
     };
-    let (scheme, rest) = s.split_at(i + 3);
+    let (scheme, rest) = safe.split_at(i + 3);
     let authority = rest.split('/').next().unwrap_or_default();
     let mut acc = format!("{scheme}{authority}");
-    let mut out = vec![(
-        rf_core::history::redact_credentials(authority),
-        Location::Path(PathBuf::from(&acc)),
-    )];
+    let mut out = vec![(authority.to_string(), Location::Path(PathBuf::from(&acc)))];
     for seg in rest[authority.len()..].split('/').filter(|s| !s.is_empty()) {
         acc.push('/');
```
#### `crates/rf-app/src/ops.rs` — Pre-split `clipboard_name` & `clipboard_path` credential redaction

```diff
diff --git a/crates/rf-app/src/ops.rs b/crates/rf-app/src/ops.rs
index 10d0b75..bff2a3f 100644
--- a/crates/rf-app/src/ops.rs
+++ b/crates/rf-app/src/ops.rs
@@ -456,7 +456,10 @@ fn bg(name: &'static str, f: impl FnOnce() -> anyhow::Result<bool> + Send + 'sta
 
 /// A drive or share root has no Path::file_name. Copy just "C:" or the share, including for verbatim paths (issue 1737).
+/// Redacts full URL credentials/queries/fragments BEFORE splitting on path separators so passwords
+/// containing `/` or `\` can never be sliced in half and leaked into the clipboard.
 fn clipboard_name(path: &std::path::Path) -> String {
-    let path = path.to_string_lossy();
-    let tail = path
+    let raw = path.to_string_lossy();
+    let safe = rf_core::history::redact_credentials(&raw);
+    let tail = safe
         .trim_end_matches(['\\', '/'])
         .rsplit(['\\', '/'])
@@ -466,4 +469,10 @@ fn clipboard_name(path: &std::path::Path) -> String {
 }
 
+/// Formats a path for clipboard "Copy path", redacting any remote URL credentials while leaving
+/// local filesystem paths untouched.
+fn clipboard_path(path: &std::path::Path) -> String {
+    rf_core::history::redact_credentials(&path.to_string_lossy())
+}
+
 /// Use the listing's file kind even inside archives, where a folder such as "v1.2" has no entry on disk.
 fn clipboard_names(items: &[(PathBuf, bool)], without_extension: bool) -> String {
```
#### `crates/rf-app/src/sftp_ask.rs` — BiDi/control/credential sanitization in interactive SSH/SFTP prompts

```diff
diff --git a/crates/rf-app/src/sftp_ask.rs b/crates/rf-app/src/sftp_ask.rs
index a428bc1..e5c36e5 100644
--- a/crates/rf-app/src/sftp_ask.rs
+++ b/crates/rf-app/src/sftp_ask.rs
@@ -8,4 +8,19 @@ use crate::folder_view::FolderView;
 use crate::t;
 
+/// Sanitizes an SFTP prompt field (`target`, `algorithm`, `fingerprint`) for UI display:
+/// drops any embedded passwords/query/fragment tokens and strips ASCII control chars and
+/// Unicode bidi controls that could spoof a hostname or fingerprint in the trust dialog.
+fn sanitize_prompt_field(raw: &str) -> String {
+    rf_core::history::redact_credentials(raw)
+        .chars()
+        .filter(|c| !c.is_control() && !rf_core::history::is_bidi_control(*c))
+        .collect()
+}
+
+/// Sanitizes an error string before showing it in the folder view UI.
+fn sanitize_error_text(raw: &str) -> String {
+    rf_core::history::redact_remote_url(raw)
+}
+
 pub fn ask(q: Question, view: WeakEntity<FolderView>, window: &mut Window, cx: &mut App) {
     match q {
@@ -15,9 +30,12 @@ pub fn ask(q: Question, view: WeakEntity<FolderView>, window: &mut Window, cx: &
             fingerprint,
         } => {
+            let shown_target = sanitize_prompt_field(&target);
+            let shown_alg = sanitize_prompt_field(&algorithm);
+            let shown_fp = sanitize_prompt_field(&fingerprint);
             // (OpenSSH's own question, in the app's words: the fingerprint is what the user can check with the server's owner)
             let msg = format!(
-                "{}\n\n{algorithm}\n{fingerprint}\n\n{}",
+                "{}\n\n{shown_alg}\n{shown_fp}\n\n{}",
                 t!("rustyfiles has not connected to {server} before and cannot tell that it is the server it claims to be. Its key:")
-                    .replace("{server}", &target),
+                    .replace("{server}", &shown_target),
                 t!("Trust it only if this is the server's fingerprint. Trusted, it is added to known_hosts, as ssh does."),
             );
```
### Surface 2 — Path Traversal, Canonicalization, Symlink & Privilege-Boundary Confinement
#### `crates/rf-elevate/src/lib.rs` — Hardened `is_allowed_shortcut_path` & UTF-8-safe `norm_win_path` (blocks verbatim `\\?\..\`, ADS, trailing dots/spaces, & Kelvin/31 BMP `$UpCase` collisions)

```diff
diff --git a/crates/rf-elevate/src/lib.rs b/crates/rf-elevate/src/lib.rs
index 61b4c9c..69b2530 100644
--- a/crates/rf-elevate/src/lib.rs
+++ b/crates/rf-elevate/src/lib.rs
@@ -250,32 +391,44 @@ fn hex_decode(h: &str) -> Option<String> {
 }
 
+#[cfg(any(windows, test))]
 pub(crate) fn norm_win_path(p: &std::path::Path) -> String {
     let s = p.to_string_lossy().replace('/', "\\");
-    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
-    stripped.trim_end_matches('\\').to_ascii_lowercase()
+    let stripped = if let Some(rest) = s.strip_prefix(r"\\?\") {
+        if rest
+            .as_bytes()
+            .get(..4)
+            .is_some_and(|b| b.eq_ignore_ascii_case(b"unc\\"))
+        {
+            return ntfs_fold_case(format!(r"\\{}", &rest[4..]).trim_end_matches('\\'));
+        }
+        rest
+    } else {
+        s.as_str()
+    };
+    ntfs_fold_case(stripped.trim_end_matches('\\'))
 }
 
 /// Whether `path` is a `.lnk` strictly inside one of `allowed_roots` (pure path check; the helper
-/// passes canonicalized common Start Menu / Desktop directories).
+/// passes canonicalized common Start Menu / Desktop directories). Rejects traversal (including under
+/// `\\?\` verbatim prefixes), ADS (`:`), UNC/device namespaces, trailing separators/dots/spaces, and
+/// reserved DOS device names.
 pub fn is_allowed_shortcut_path(
     path: &std::path::Path,
     allowed_roots: &[std::path::PathBuf],
 ) -> bool {
-    if !path
-        .extension()
-        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
-    {
+    let Some(p) = strict_local_drive_path(path, false) else {
         return false;
-    }
-    if path
-        .components()
-        .any(|c| matches!(c, std::path::Component::ParentDir))
-    {
+    };
+    let Some((_, leaf)) = p.rsplit_once('\\') else {
+        return false;
+    };
+    if leaf.len() <= 4 || !leaf.ends_with(".lnk") {
         return false;
     }
-    let p = norm_win_path(path);
     allowed_roots.iter().any(|root| {
-        let r = norm_win_path(root);
-        !r.is_empty() && p.len() > r.len() && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\'
+        let Some(r) = strict_local_drive_path(root, true) else {
+            return false;
+        };
+        p.len() > r.len() + 1 && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\'
     })
 }
```
#### `crates/rf-win/src/everything.rs` — 1-to-1 BMP `$UpCase` `ntfs_fold_case`, `lexical_within_scope`, & `build_query` operator/quote/`regex:`-prefix hardening

```diff
diff --git a/crates/rf-win/src/everything.rs b/crates/rf-win/src/everything.rs
index 8e65ae4..da1d490 100644
--- a/crates/rf-win/src/everything.rs
+++ b/crates/rf-win/src/everything.rs
@@ -1302,27 +1382,52 @@ pub fn build_query(raw_query: &str, scope_root: Option<&Path>, filters: &SearchF
     }
 
-    match (
-        filters.modified_after.as_deref(),
-        filters.modified_before.as_deref(),
-    ) {
-        (Some(after), Some(before)) if !after.trim().is_empty() && !before.trim().is_empty() => {
-            parts.push(format!("dm:{}..{}", after.trim(), before.trim()));
+    let after = filters
+        .modified_after
+        .as_deref()
+        .map(sanitize_everything_date_token)
+        .filter(|s| !s.is_empty());
+    let before = filters
+        .modified_before
+        .as_deref()
+        .map(sanitize_everything_date_token)
+        .filter(|s| !s.is_empty());
+    match (after.as_deref(), before.as_deref()) {
+        (Some(after), Some(before)) => {
+            parts.push(format!("dm:{after}..{before}"));
         }
-        (Some(after), _) if !after.trim().is_empty() => {
-            parts.push(format!("dm:>={}", after.trim()));
+        (Some(after), None) => {
+            parts.push(format!("dm:>={after}"));
         }
-        (_, Some(before)) if !before.trim().is_empty() => {
-            parts.push(format!("dm:<={}", before.trim()));
+        (None, Some(before)) => {
+            parts.push(format!("dm:<={before}"));
         }
-        _ => {}
+        (None, None) => {}
     }
 
-    let q = raw_query.trim();
+    let q_clean: String = raw_query.chars().filter(|&c| !c.is_control()).collect();
+    let q = q_clean.trim();
     if !q.is_empty() {
-        if filters.regex && !q.to_ascii_lowercase().starts_with("regex:") {
-            if q.contains(char::is_whitespace) && !q.contains('"') {
-                parts.push(format!("regex:\"{q}\""));
+        if filters.regex {
+            // Strip any redundant leading `regex:` prefix BEFORE applying quoting/escaping so
+            // `raw_query = "regex:foo | parent:C:\\Windows"` cannot bypass regex quoting.
+            let body = if q
+                .as_bytes()
+                .get(..6)
+                .is_some_and(|b| b.eq_ignore_ascii_case(b"regex:"))
+            {
+                q[6..].trim()
             } else {
-                parts.push(format!("regex:{q}"));
+                q
+            };
+            if !body.is_empty() {
+                let needs_quotes = body.chars().any(|c| {
+                    c.is_whitespace() || matches!(c, '|' | '"' | '<' | '>' | '&' | '!' | ';')
+                });
+                if needs_quotes {
+                    let safe = escape_everything_quoted_regex(body);
+                    parts.push(format!("regex:\"{safe}\""));
+                } else {
+                    parts.push(format!("regex:{body}"));
+                }
             }
         } else {
@@ -1667,15 +1811,46 @@ fn normalize_strict_native_search_path(raw: &Path) -> Option<(PathBuf, bool)> {
 }
 
+/// NTFS-accurate case folding matching NTFS `$UpCase`: folds ASCII `A-Z` -> `a-z`, and folds
+/// non-ASCII BMP characters ONLY via 1-to-1 single-char BMP `.to_uppercase()` (never aliasing
+/// `U+212A`, `U+1E9E`/`U+00DF`, `U+212B`/`U+00C5`, `U+2126`/`U+03A9`, `U+03F4`/`U+0398`, `U+0130`, `U+0131`, `U+017F`).
+fn ntfs_fold_case(s: &str) -> String {
+    let mut out = String::with_capacity(s.len());
+    for c in s.chars() {
+        if c.is_ascii() {
+            out.push(c.to_ascii_lowercase());
+        } else if (c as u32) <= 0xFFFF {
+            let mut it = c.to_uppercase();
+            match (it.next(), it.next()) {
+                (Some(up), None) if !up.is_ascii() && (up as u32) <= 0xFFFF => out.push(up),
+                _ => out.push(c),
+            }
+        } else {
+            out.push(c);
+        }
+    }
+    out
+}
+
 fn lexical_within_scope(candidate: &Path, scope_root: &Path) -> bool {
-    let cand_low = candidate
-        .to_string_lossy()
-        .trim_end_matches('\\')
-        .to_lowercase();
-    let root_low = scope_root
-        .to_string_lossy()
-        .trim_end_matches('\\')
-        .to_lowercase();
+    let cand_low = ntfs_fold_case(
+        candidate
+            .to_string_lossy()
+            .replace('/', "\\")
+            .trim_end_matches('\\'),
+    );
+    let root_low = ntfs_fold_case(
+        scope_root
+            .to_string_lossy()
+            .replace('/', "\\")
+            .trim_end_matches('\\'),
+    );
+    if root_low.is_empty() {
+        return false;
+    }
     if root_low.len() == 2 && root_low.ends_with(':') {
-        return cand_low.starts_with(&root_low);
+        return cand_low == root_low
+            || (cand_low.len() > 2
+                && cand_low.as_bytes()[2] == b'\\'
+                && cand_low.starts_with(&root_low));
     }
     if cand_low == root_low {
```
#### `crates/rf-win/src/fastdelete.rs` — Fail-closed `has_reparse_between` (incl. `root == target` & prefix normalization)

```diff
diff --git a/crates/rf-win/src/fastdelete.rs b/crates/rf-win/src/fastdelete.rs
index 89db721..417ce48 100644
--- a/crates/rf-win/src/fastdelete.rs
+++ b/crates/rf-win/src/fastdelete.rs
@@ -157,11 +236,15 @@ pub fn has_reparse_between(root: &Path, target: &Path) -> bool {
         chain.push(dir);
         if d_norm == root_norm {
+            reached_root = true;
             break;
         }
         cur = dir.parent();
     }
+    if !reached_root || chain.is_empty() {
+        return true;
+    }
     for dir in chain.into_iter().rev() {
         match std::fs::symlink_metadata(dir) {
-            Ok(m) if !is_reparse(&m) => {}
+            Ok(m) if !is_reparse(&m) && m.is_dir() => {}
             _ => return true,
         }
```
#### `crates/rf-win/src/fastcopy.rs` — Network-path `dst_parent` subdirectory reparse verification (`dst_parent_has_reparse_ancestor`)

```diff
diff --git a/crates/rf-win/src/fastcopy.rs b/crates/rf-win/src/fastcopy.rs
index df1f98c..4c3b300 100644
--- a/crates/rf-win/src/fastcopy.rs
+++ b/crates/rf-win/src/fastcopy.rs
@@ -1088,7 +1176,20 @@ impl Run<'_> {
 
     fn dst_parent_has_reparse_ancestor(&self, dst_parent: &Path) -> bool {
-        !self.dest_root.as_os_str().is_empty()
-            && inside(dst_parent, &self.dest_root)
-            && crate::fastdelete::has_reparse_between(&self.dest_root, dst_parent)
+        if self.dest_root.as_os_str().is_empty() {
+            return false;
+        }
+        if !inside(dst_parent, &self.dest_root) {
+            return true;
+        }
+        if crate::fastdelete::has_reparse_between(&self.dest_root, dst_parent) {
+            return true;
+        }
+        // `has_reparse_between(&self.dest_root, dst_parent)` walks strictly above `dst_parent`
+        // when `dst_parent != self.dest_root`; always verify `dst_parent` itself is a plain
+        // non-reparse directory too (critical for network paths where `dir_identity_of_handle` is skipped).
+        !matches!(
+            std::fs::symlink_metadata(dst_parent),
+            Ok(m) if !is_reparse(&m) && m.is_dir()
+        )
     }
 
```
#### `crates/rf-win/src/fastrecycle.rs` — Lexical `$Recycle.Bin` boundary normalization (`norm_recycle_path` / `is_inside_recycle_bin`)

```diff
diff --git a/crates/rf-win/src/fastrecycle.rs b/crates/rf-win/src/fastrecycle.rs
index 4db97e3..f50e6da 100644
--- a/crates/rf-win/src/fastrecycle.rs
+++ b/crates/rf-win/src/fastrecycle.rs
@@ -172,4 +221,81 @@ fn drive_root(p: &Path) -> Option<String> {
 }
 
+/// NTFS-accurate case folding matching NTFS `$UpCase`: folds ASCII `A-Z` -> `a-z`, and folds
+/// non-ASCII BMP characters ONLY via 1-to-1 single-char BMP `.to_uppercase()`.
+fn ntfs_fold_case(s: &str) -> String {
+    let mut out = String::with_capacity(s.len());
+    for c in s.chars() {
+        if c.is_ascii() {
+            out.push(c.to_ascii_lowercase());
+        } else if (c as u32) <= 0xFFFF {
+            let mut it = c.to_uppercase();
+            match (it.next(), it.next()) {
+                (Some(up), None) if !up.is_ascii() && (up as u32) <= 0xFFFF => out.push(up),
+                _ => out.push(c),
+            }
+        } else {
+            out.push(c);
+        }
+    }
+    out
+}
+
+/// Lexically normalizes a local drive path for Recycle Bin containment comparisons: strips
+/// `\\?\` / `\??\` / `\\.\`, collapses duplicate `\`, `.`, `..` (including `".. "`), and trailing
+/// Win32 dots/spaces, and applies NTFS-accurate case folding.
+fn norm_recycle_path(p: &Path) -> String {
+    let s = p.to_string_lossy().replace('/', "\\");
+    let unprefixed = s
+        .strip_prefix(r"\\?\")
+        .or_else(|| s.strip_prefix(r"\??\"))
+        .or_else(|| s.strip_prefix(r"\\.\"))
+        .unwrap_or(&s);
+    let b = unprefixed.as_bytes();
+    let (prefix, rest) =
+        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\') {
+            (&unprefixed[..2], unprefixed[2..].trim_start_matches('\\'))
+        } else {
+            ("", unprefixed)
+        };
+    let mut segs: Vec<&str> = Vec::new();
+    for raw_seg in rest.split('\\') {
+        let no_space = raw_seg.trim_end_matches(' ');
+        if no_space.is_empty() || no_space == "." {
+            continue;
+        }
+        if no_space == ".." {
+            if !segs.is_empty() {
+                segs.pop();
+            } else if prefix.is_empty() {
+                segs.push("..");
+            }
+            continue;
+        }
+        let clean = no_space.trim_end_matches(['.', ' ']);
+        if clean.is_empty() {
+            continue;
+        }
+        segs.push(clean);
+    }
+    let mut out = prefix.to_string();
+    for seg in segs {
+        if !out.is_empty() && !out.ends_with('\\') {
+            out.push('\\');
+        }
+        out.push_str(seg);
+    }
+    ntfs_fold_case(out.trim_end_matches('\\'))
+}
+
+fn is_inside_recycle_bin(p: &Path, root: &str) -> bool {
+    let stripped = norm_recycle_path(p);
+    let bin_lower = norm_recycle_path(Path::new(&format!("{root}$recycle.bin")));
+    !bin_lower.is_empty()
+        && (stripped == bin_lower
+            || stripped
+                .strip_prefix(&bin_lower)
+                .is_some_and(|rest| rest.starts_with('\\')))
+}
+
 fn is_ntfs(root: &str) -> bool {
     let w = wide(root);
```
#### `crates/rf-app/src/settings_transfer.rs` — `terminal_profile` inclusion, `theme_folder` fix, & full-string embedded drive/UNC validation

```diff
diff --git a/crates/rf-app/src/settings_transfer.rs b/crates/rf-app/src/settings_transfer.rs
index 69952a1..bac1301 100644
--- a/crates/rf-app/src/settings_transfer.rs
+++ b/crates/rf-app/src/settings_transfer.rs
@@ -21,4 +21,5 @@ pub const PROGRAM_KEYS: &[&str] = &[
     "ide_path",
     "terminal_path",
+    "terminal_profile",
     "terminal_arguments",
     "text_editor_path",
@@ -206,16 +388,15 @@ pub fn import_text(text: &str, profile: &str) -> Result<(String, Option<bool>),
                                         | "quicklook_path"
                                         | "app_icon"
-                                        | "theme_folder"
                                         | "background_image"
                                         | "dock_start_icon"
                                 )
-                                && let Err(e) = rf_win::drives::validate_local_disk_path(t)
+                                && let Err(e) = rf_win::drives::validate_local_disk_path(
+                                    t.trim_matches(|c| c == '"' || c == '\''),
+                                )
                             {
                                 *found = Some(format!("{t} ({e})"));
                             } else if post_expansion
-                                && (t.len() >= 2
-                                    && t.as_bytes()[0].is_ascii_alphabetic()
-                                    && t.as_bytes()[1] == b':')
-                                && let Err(e) = rf_win::drives::validate_local_disk_path(t)
+                                && key != "theme_folder"
+                                && let Err(e) = validate_embedded_drive_tokens(t)
                             {
                                 *found = Some(format!("{t} ({e})"));
```
#### `crates/rf-app/src/ce_doctor.rs` — Unified `is_reparse_point` (`rf_core::sec`), `check_isolation` ancestor symlink walk, & `inspect_recovery_dir` trailing `/`+`/.` fix

```diff
diff --git a/crates/rf-app/src/ce_doctor.rs b/crates/rf-app/src/ce_doctor.rs
index 7153117..2571bc1 100644
--- a/crates/rf-app/src/ce_doctor.rs
+++ b/crates/rf-app/src/ce_doctor.rs
@@ -194,19 +191,5 @@ impl PortableHealthReport {
 
 fn is_reparse_point(path: &Path) -> bool {
-    let Ok(meta) = std::fs::symlink_metadata(path) else {
-        return false;
-    };
-    if meta.file_type().is_symlink() {
-        return true;
-    }
-    #[cfg(windows)]
-    {
-        use std::os::windows::fs::MetadataExt;
-        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
-    }
-    #[cfg(not(windows))]
-    {
-        false
-    }
+    rf_core::sec::is_symlink_or_reparse(path).unwrap_or(false)
 }
 
@@ -267,27 +410,32 @@ fn check_isolation(
             notes.push("RUSTYFILES_CONFIG_DIR override is active".to_string());
         }
-        if !path_is_within(app, root) && !config_override {
+        if is_reparse_point(root) {
             ok = false;
             notes.push(format!(
-                "app_dir '{}' escapes portable data root '{}'",
-                app.display(),
+                "portable_root '{}' is a symlink/reparse point",
                 root.display()
             ));
         }
-        if !path_is_within(local, root) && !config_override {
-            ok = false;
-            notes.push(format!(
-                "local_data_dir '{}' escapes portable data root '{}'",
-                local.display(),
-                root.display()
-            ));
-        }
-        if !path_is_within(rec, root) && !config_override {
-            ok = false;
-            notes.push(format!(
-                "recovery_dir '{}' escapes portable data root '{}'",
-                rec.display(),
-                root.display()
-            ));
+        let canon_root = std::fs::canonicalize(root).ok();
+        for (label, dir) in [
+            ("app_dir", app),
+            ("local_data_dir", local),
+            ("recovery_dir", rec),
+        ] {
+            if !config_override {
+                if !path_is_within(dir, root) {
+                    ok = false;
+                    notes.push(format!(
+                        "{label} '{}' escapes portable data root '{}'",
+                        dir.display(),
+                        root.display()
+                    ));
+                } else if let Some(msg) =
+                    find_symlink_escape_within(dir, root, canon_root.as_deref())
+                {
+                    ok = false;
+                    notes.push(format!("{label}: {msg}"));
+                }
+            }
         }
     } else if !config_override {
@@ -338,13 +493,26 @@ pub fn inspect_recovery_dir(recovery_dir: &Path) -> RecoveryHealth {
     };
 
-    if !recovery_dir.exists() {
-        return health;
-    }
+    // Strip trailing `/` and `/.` on Unix before `symlink_metadata` so symlinks with trailing
+    // slashes or `/.` cannot dereference into their targets, and dangling symlinks cannot bypass checks.
+    let clean_rec = rf_core::sec::strip_trailing_slashes_unix(recovery_dir);
+    let meta = match std::fs::symlink_metadata(clean_rec.as_ref()) {
+        Ok(m) => m,
+        Err(e) if e.kind() == io::ErrorKind::NotFound => return health,
+        Err(e) => {
+            health.inspection_ok = false;
+            health.total_unresolved = 1;
+            health.error = Some(format!(
+                "Failed to stat Recovery directory '{}': {e}",
+                recovery_dir.display()
+            ));
+            return health;
+        }
+    };
 
-    if is_reparse_point(recovery_dir) {
+    if is_reparse_point(clean_rec.as_ref()) || !meta.is_dir() {
         health.inspection_ok = false;
         health.total_unresolved = 1;
         health.error = Some(format!(
-            "Recovery directory is a reparse point/junction: {}",
+            "Recovery directory is a reparse point/junction/symlink or non-directory: {}",
             recovery_dir.display()
         ));
```
#### `crates/rf-core/src/desktop/wallpaper.rs` — UTF-8 char-boundary panic fix on Arabic paths & `%25`-injective `CacheKey::canonical`

```diff
diff --git a/crates/rf-core/src/desktop/wallpaper.rs b/crates/rf-core/src/desktop/wallpaper.rs
index 26925af..1ce3465 100644
--- a/crates/rf-core/src/desktop/wallpaper.rs
+++ b/crates/rf-core/src/desktop/wallpaper.rs
@@ -440,7 +444,13 @@ impl CacheKey {
             None => "-".into(),
         };
+        let safe_path = self
+            .path
+            .replace('%', "%25")
+            .replace('|', "%7c")
+            .replace('\n', "%0a")
+            .replace('\r', "%0d")
+            .replace('\0', "%00");
         format!(
-            "rfwall{RENDER_VERSION}|{}|{}|{}|{}x{}|{}|{},{},{}|{:?}|{place}",
-            self.path,
+            "rfwall{RENDER_VERSION}|{safe_path}|{}|{}|{}x{}|{}|{},{},{}|{:?}|{place}",
             self.modified_ms,
             self.size,
@@ -456,8 +466,25 @@ impl CacheKey {
 }
 
-/// Windows paths compare without case and with either slash; a `\\?\` prefix is not part of the name.
+fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
+    s.get(..prefix.len())
+        .filter(|head| head.eq_ignore_ascii_case(prefix))
+        .and_then(|_| s.get(prefix.len()..))
+}
+
+/// Windows paths compare without case and with either slash; a `\\?\`, `\\?\UNC\`, or `\\.\` prefix is normalised away.
 pub fn normalise_path(p: &Path) -> String {
     let s = p.to_string_lossy().replace('/', "\\");
-    s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase()
+    let stripped = if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\?\UNC\") {
+        format!(r"\\{rest}")
+    } else if let Some(rest) = strip_prefix_ascii_ci(&s, r"\\.\UNC\") {
+        format!(r"\\{rest}")
+    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
+        rest.to_string()
+    } else if let Some(rest) = s.strip_prefix(r"\\.\") {
+        rest.to_string()
+    } else {
+        s
+    };
+    stripped.to_lowercase()
 }
 
```
#### `crates/rf-core/src/addrcmd.rs` — Control-char/CRLF rejection in `decide` & `normalize_lexical` `.. ` / drive-relative confinement

```diff
diff --git a/crates/rf-core/src/addrcmd.rs b/crates/rf-core/src/addrcmd.rs
index 9bb9e53..8082cd0 100644
--- a/crates/rf-core/src/addrcmd.rs
+++ b/crates/rf-core/src/addrcmd.rs
@@ -37,9 +37,15 @@ pub enum Intent {
 /// over a program of that name).
 pub fn decide(text: &str, places: &[PathBuf], exists: &dyn Fn(&Path) -> bool) -> Intent {
+    if text.chars().any(char::is_control) {
+        return Intent::Neither;
+    }
     let t = text.trim();
     if t.is_empty() {
         return Intent::Neither;
     }
-    if let Some(p) = places.iter().find(|p| exists(p)) {
+    if let Some(p) = places
+        .iter()
+        .find(|p| !p.to_string_lossy().chars().any(char::is_control) && exists(p))
+    {
         return Intent::Place(p.clone());
     }
@@ -158,4 +225,48 @@ pub fn normalize_lexical(p: &Path) -> PathBuf {
 }
 
+/// Lexically resolves `candidate` relative to `base` (or directly if absolute) and returns the
+/// normalized path only if it stays strictly at or inside `base`. Rejects NUL bytes, Win32
+/// verbatim/device/NT prefixes (`\\?\`, `\\?/`, `\\.\`, `\\./`, `\??\`), trailing-space `.. ` /
+/// `. ` traversal obfuscations, backslash traversal separators in relative inputs, and sibling
+/// prefix confusion (`/tmp/foo` vs `/tmp/foobar`).
+pub fn confine_lexical(base: &Path, candidate: &Path) -> Option<PathBuf> {
+    use std::path::Component;
+    let base_s = base.to_string_lossy();
+    let cand_s = candidate.to_string_lossy();
+    if base_s.is_empty()
+        || base_s.contains('\0')
+        || cand_s.contains('\0')
+        || has_device_or_nt_prefix(&base_s)
+        || has_device_or_nt_prefix(&cand_s)
+        || has_obfuscated_dot_segment(&base_s)
+        || has_obfuscated_dot_segment(&cand_s)
+    {
+        return None;
+    }
+    // Reject cross-platform backslash traversal (`..\evil`) when joining a relative candidate on Unix.
+    #[cfg(not(windows))]
+    if candidate.is_relative() && cand_s.contains('\\') {
+        return None;
+    }
+    let norm_base = normalize_lexical(base);
+    if norm_base
+        .components()
+        .any(|c| matches!(c, Component::ParentDir))
+    {
+        return None;
+    }
+    let joined = if candidate.is_absolute() {
+        candidate.to_path_buf()
+    } else {
+        norm_base.join(candidate)
+    };
+    let norm_cand = normalize_lexical(&joined);
+    if norm_cand.starts_with(&norm_base) {
+        Some(norm_cand)
+    } else {
+        None
+    }
+}
+
 /// Splits typed text into the program and its arguments.
 ///
```
### Surface 3 — Atomic File Operations, Crash Recovery, Dirfd Pinning & Symlink/FIFO TOCTOU
#### `crates/rf-archive/src/lib.rs` — Real POSIX handle-bound `capture_regular_file_id`, atomic `move_file_ex`/`rename_new`, & forged `.rfaside.rec` `part` sibling validation

```diff
diff --git a/crates/rf-archive/src/lib.rs b/crates/rf-archive/src/lib.rs
index 740570f..091d796 100644
--- a/crates/rf-archive/src/lib.rs
+++ b/crates/rf-archive/src/lib.rs
@@ -376,9 +387,52 @@ pub(crate) fn capture_regular_file_id(path: &Path) -> Result<Option<(u32, u32, u
 }
 
-#[cfg(not(windows))]
+#[cfg(unix)]
+pub(crate) fn capture_regular_file_id(path: &Path) -> Result<Option<(u32, u32, u32)>> {
+    match posix_fs::capture_regular_file_id(path) {
+        Ok(id) => Ok(id),
+        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
+            anyhow::bail!(
+                "{}",
+                crate::tr::tr("Yazılamadı: {path}").replace("{path}", &path.display().to_string())
+            );
+        }
+        Err(e) => {
+            Err(anyhow::Error::new(e)
+                .context(format!("Cannot inspect target '{}'", path.display())))
+        }
+    }
+}
+
+#[cfg(not(any(windows, unix)))]
 pub(crate) fn capture_regular_file_id(_path: &Path) -> Result<Option<(u32, u32, u32)>> {
     Ok(None)
 }
 
+pub(crate) fn capture_regular_file_id_in(
+    parent_dir: Option<&ConfinedDir>,
+    path: &Path,
+) -> Result<Option<(u32, u32, u32)>> {
+    #[cfg(unix)]
+    if let Some(dir) = parent_dir
+        && let Some(leaf) = path.file_name()
+    {
+        return match posix_fs::capture_regular_file_id_in_dir(&dir.fd, path, leaf) {
+            Ok(id) => Ok(id),
+            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
+                anyhow::bail!(
+                    "{}",
+                    crate::tr::tr("Yazılamadı: {path}")
+                        .replace("{path}", &path.display().to_string())
+                );
+            }
+            Err(e) => Err(anyhow::Error::new(e)
+                .context(format!("Cannot inspect target '{}'", path.display()))),
+        };
+    }
+    #[cfg(not(unix))]
+    let _ = parent_dir;
+    capture_regular_file_id(path)
+}
+
 #[cfg(windows)]
 fn read_zone_identifier(archive: &Path) -> Option<std::sync::Arc<[u8]>> {
@@ -628,5 +784,14 @@ fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()
 }
 
-#[cfg(not(windows))]
+#[cfg(unix)]
+fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()> {
+    if !replace_existing {
+        posix_fs::rename_noreplace(from, to)
+    } else {
+        fs::rename(from, to)
+    }
+}
+
+#[cfg(not(any(windows, unix)))]
 fn move_file_ex(from: &Path, to: &Path, replace_existing: bool) -> io::Result<()> {
     if !replace_existing && fs::symlink_metadata(to).is_ok() {
@@ -2796,4 +3533,43 @@ pub fn recover_archive_replacements_in_dir(rec_dir: &Path) -> ArchiveRecoveryOut
             continue;
         };
+        let has_parent_dir = |p: &Path| {
+            p.components()
+                .any(|c| matches!(c, std::path::Component::ParentDir))
+        };
+        let aside_is_valid_sibling = wanted.file_name().is_some()
+            && !has_parent_dir(&wanted)
+            && !has_parent_dir(&aside)
+            && aside.parent() == wanted.parent()
+            && aside != wanted
+            && aside
+                .file_name()
+                .and_then(|n| n.to_str())
+                .is_some_and(|n| n.ends_with(".rfaside"));
+        if !aside_is_valid_sibling {
+            out.errors.push(format!(
+                "archive recovery record '{}' has invalid/non-sibling aside path '{}'; retained",
+                rec_path.display(),
+                aside.display()
+            ));
+            out.retained_records += 1;
+            continue;
+        }
+        let part_is_valid_sibling = !has_parent_dir(&part)
+            && part.parent() == wanted.parent()
+            && part != wanted
+            && part != aside
+            && part
+                .file_name()
+                .and_then(|n| n.to_str())
+                .is_some_and(|n| n.ends_with(".rfpart"));
+        if !part_is_valid_sibling {
+            out.errors.push(format!(
+                "archive recovery record '{}' has invalid/non-sibling part path '{}'; retained",
+                rec_path.display(),
+                part.display()
+            ));
+            out.retained_records += 1;
+            continue;
+        }
 
         #[cfg(windows)]
@@ -3211,6 +4169,11 @@ fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
 }
 
-#[cfg(not(windows))]
-fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
+#[cfg(unix)]
+pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
+    posix_fs::rename_noreplace(from, to)
+}
+
+#[cfg(not(any(windows, unix)))]
+pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
     if fs::symlink_metadata(to).is_ok() {
         return Err(io::ErrorKind::AlreadyExists.into());
```
#### `crates/rf-core/src/lib.rs` — Atomic no-clobber `backup_corrupt_checked` (`hard_link` + `remove_file` + `sync_parent_dir`)

```diff
diff --git a/crates/rf-core/src/lib.rs b/crates/rf-core/src/lib.rs
index abe3fa8..0162ee2 100644
--- a/crates/rf-core/src/lib.rs
+++ b/crates/rf-core/src/lib.rs
@@ -50,16 +513,47 @@ pub fn backup_corrupt_checked(path: &std::path::Path) -> std::io::Result<std::pa
         .unwrap_or_default();
     let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
-    let mut name = base_name.clone();
-    name.push(format!(".bozuk-{ms}-{}-{seq}", std::process::id()));
-    let mut dest = path.with_file_name(name);
-    let mut n = 1u32;
-    while dest.exists() {
-        let mut alt = base_name.clone();
-        alt.push(format!(".bozuk-{ms}-{}-{seq}-{n}", std::process::id()));
-        dest = path.with_file_name(alt);
-        n += 1;
-    }
-    std::fs::rename(path, &dest)?;
-    Ok(dest)
+    let pid = std::process::id();
+
+    let can_hard_link = src_meta.is_file() && !src_meta.file_type().is_symlink();
+    for attempt in 0..64u32 {
+        let rand = sec::next_entropy_u64();
+        let mut name = base_name.clone();
+        if attempt == 0 {
+            name.push(format!(".bozuk-{ms}-{pid}-{seq}-{rand:08x}"));
+        } else {
+            name.push(format!(".bozuk-{ms}-{pid}-{seq}-{rand:08x}-{attempt}"));
+        }
+        let dest = path.with_file_name(name);
+
+        if can_hard_link {
+            match std::fs::hard_link(path, &dest) {
+                Ok(()) => {
+                    if let Err(e) = std::fs::remove_file(path) {
+                        let _ = std::fs::remove_file(&dest);
+                        return Err(e);
+                    }
+                    let _ = sec::sync_parent_dir(&dest);
+                    return Ok(dest);
+                }
+                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
+                Err(_) => {
+                    // Filesystem may not support hard links (e.g. FAT32/FUSE); fall back to
+                    // symlink_metadata non-clobber check + rename below.
+                }
+            }
+        }
+
+        if std::fs::symlink_metadata(&dest).is_ok() {
+            continue;
+        }
+        std::fs::rename(path, &dest)?;
+        let _ = sec::sync_parent_dir(&dest);
+        return Ok(dest);
+    }
+
+    Err(std::io::Error::new(
+        std::io::ErrorKind::AlreadyExists,
+        "failed to allocate unique corrupt-file backup name",
+    ))
 }
 
```
#### `crates/rf-linux/src/ops.rs` — `transfer_opts` honoring `rename_on_collision` & `delete_tree` trailing `/`+`/.` stripping with dirfd pinning

```diff
diff --git a/crates/rf-linux/src/ops.rs b/crates/rf-linux/src/ops.rs
index cb52aaa..29f9180 100644
--- a/crates/rf-linux/src/ops.rs
+++ b/crates/rf-linux/src/ops.rs
@@ -257,12 +1112,29 @@ pub fn transfer(
     tracker: &Tracker,
 ) -> anyhow::Result<bool> {
+    transfer_opts(kind, sources, dest_dir, tracker, false)
+}
+
+/// Copy or move `sources` into `dest_dir`, honoring `rename_on_collision` when `tracker.ask` is `None`.
+pub fn transfer_opts(
+    kind: Transfer,
+    sources: &[PathBuf],
+    dest_dir: &Path,
+    tracker: &Tracker,
+    rename_on_collision: bool,
+) -> anyhow::Result<bool> {
+    let dest_dir_buf = strip_trailing_slashes(dest_dir);
+    let dest_dir = dest_dir_buf.as_path();
     std::fs::create_dir_all(dest_dir)?;
+    let normalized_sources: Vec<PathBuf> = sources
+        .iter()
+        .map(|s| strip_trailing_slashes(s))
+        .collect();
     // A source inside another source (a folder and something in it, from a search result or on
     // the shelf) is moved with it: left in the list, its turn comes after the folder has taken it
     // away and the move fails with "path not found" (issue 2498).
-    let mut kept: Vec<PathBuf> = Vec::with_capacity(sources.len());
+    let mut kept: Vec<PathBuf> = Vec::with_capacity(normalized_sources.len());
     if kind == Transfer::Move {
-        for (i, s) in sources.iter().enumerate() {
-            let nested = sources
+        for (i, s) in normalized_sources.iter().enumerate() {
+            let nested = normalized_sources
                 .iter()
                 .enumerate()
@@ -470,16 +1458,22 @@ fn delete_tree(p: &Path, run: &mut Run) -> bool {
     };
     if md.is_dir() {
-        if let Ok(rd) = std::fs::read_dir(p) {
-            for e in rd.flatten() {
-                if !delete_tree(&e.path(), run) {
+        match open_dir_fd_nofollow(p) {
+            Ok(fd) => {
+                if !delete_dir_contents_nofollow(p, fd, run) {
                     return false;
                 }
+                if let Err(e) = std::fs::remove_dir(p) {
+                    if e.kind() != std::io::ErrorKind::NotFound {
+                        run.fail(p, &e);
+                    }
+                }
             }
+            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
+            Err(e) => run.fail(p, &e),
         }
-        if let Err(e) = std::fs::remove_dir(p) {
+    } else if let Err(e) = std::fs::remove_file(p) {
+        if e.kind() != std::io::ErrorKind::NotFound {
             run.fail(p, &e);
         }
-    } else if let Err(e) = std::fs::remove_file(p) {
-        run.fail(p, &e);
     } else {
         run.add_bytes(md.len());
```
#### `crates/rf-linux/src/platform.rs` — Atomic `rename_no_replace` (`c_long` casts, zero clobber fallback) & `handover` `SO_PEERCRED` UID + 64 KiB cap

```diff
diff --git a/crates/rf-linux/src/platform.rs b/crates/rf-linux/src/platform.rs
index cb06115..d0b00b4 100644
--- a/crates/rf-linux/src/platform.rs
+++ b/crates/rf-linux/src/platform.rs
@@ -2275,7 +3076,21 @@ pub mod fileops {
         }
     }
+
+    /// Atomically renames `from` to `to` without ever replacing an existing destination (including
+    /// a dangling symlink). Uses `SYS_renameat2(..., RENAME_NOREPLACE)`.
+    ///
+    /// On filesystems/kernels returning `ENOSYS` or `EOPNOTSUPP`, uses POSIX-atomic `linkat(..., 0)`
+    /// + `unlink` for non-directories (which still atomically refuses `EEXIST` without clobbering).
+    /// Fails closed on `EINVAL`, `EXDEV`, `EEXIST`, or when atomic no-replace cannot be guaranteed:
+    /// NEVER falls back to clobbering `std::fs::rename`.
     pub fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
         use std::ffi::CString;
         use std::os::unix::ffi::OsStrExt;
+        if from.as_os_str().is_empty() || to.as_os_str().is_empty() {
+            return Err(std::io::Error::new(
+                std::io::ErrorKind::InvalidInput,
+                "path must not be empty",
+            ));
+        }
         let src = CString::new(from.as_os_str().as_bytes()).map_err(|_| {
             std::io::Error::new(
@@ -4302,7 +5275,32 @@ pub mod handover {
         }
     }
+    fn is_safe_app_name(app: &str) -> bool {
+        !app.is_empty()
+            && app != "."
+            && app != ".."
+            && !app.contains(['/', '\\', '\0'])
+            && !app.chars().any(|c| (c as u32) < 32 || c == '\x7f')
+    }
+
     fn listen(app: &str) -> Option<UnixListener> {
+        if !is_safe_app_name(app) {
+            return None;
+        }
         let path = socket_path(app);
-        let _ = std::fs::remove_file(&path);
+        // Only remove a stale socket owned by this user; never unlink a symlink or regular file.
+        if let Ok(meta) = std::fs::symlink_metadata(&path) {
+            use std::os::unix::fs::{FileTypeExt, MetadataExt};
+            if meta.file_type().is_symlink()
+                || !meta.file_type().is_socket()
+                || meta.uid() != unsafe { libc::getuid() }
+            {
+                log::warn!(
+                    "single instance socket {}: refusing to replace non-socket or foreign path",
+                    path.display()
+                );
+                return None;
+            }
+            let _ = std::fs::remove_file(&path);
+        }
         let l = UnixListener::bind(&path)
             .map_err(|e| log::warn!("single instance socket {}: {e}", path.display()))
@@ -4374,8 +5397,21 @@ pub mod handover {
         };
         std::thread::spawn(move || {
+            use std::io::Read as _;
             for stream in listener.incoming().flatten() {
+                if !peer_matches_current_uid(&stream) {
+                    log::warn!("handover: rejected connection from foreign UID");
+                    continue;
+                }
                 let _ = stream.set_read_timeout(Some(LIMITS.connect));
+                const MAX_MSG_BYTES: usize = 64 * 1024;
                 let mut line = String::new();
-                if BufReader::new(&stream).read_line(&mut line).is_err() {
+                let mut reader = BufReader::new((&stream).take((MAX_MSG_BYTES + 1) as u64));
+                if reader.read_line(&mut line).is_err() {
+                    continue;
+                }
+                if line.len() > MAX_MSG_BYTES || (!line.is_empty() && !line.ends_with('\n')) {
+                    log::warn!("handover: rejected oversized or unterminated message");
+                    let mut ack = Ack(Some(stream));
+                    ack.answer("no\n");
                     continue;
                 }
```
#### `crates/rf-app/src/bulk_rename.rs` — Real Unix `(dev, ino)` `probe_recovery_path` (with `/.` strip) & fail-closed locked `.rnj` unlink in `all_at_final`/`all_at_orig`

```diff
diff --git a/crates/rf-app/src/bulk_rename.rs b/crates/rf-app/src/bulk_rename.rs
index ecadb8a..2eecf89 100644
--- a/crates/rf-app/src/bulk_rename.rs
+++ b/crates/rf-app/src/bulk_rename.rs
@@ -462,8 +834,39 @@ fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
 }
 
-#[cfg(not(windows))]
+#[cfg(unix)]
+fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
+    use std::os::unix::fs::MetadataExt;
+    let clean = rf_core::sec::strip_trailing_slashes_unix(path);
+    match std::fs::symlink_metadata(clean.as_ref()) {
+        Ok(meta) => {
+            let is_symlink = meta.file_type().is_symlink();
+            let is_dir = meta.is_dir();
+            if !is_symlink && !is_dir && !meta.is_file() {
+                return ProbeState::Inaccessible(
+                    "special non-regular file unsupported for batch rename".to_string(),
+                );
+            }
+            let dev = meta.dev();
+            let ino = meta.ino();
+            let id = (
+                (dev as u32) ^ ((dev >> 32) as u32),
+                (ino >> 32) as u32,
+                ino as u32,
+            );
+            ProbeState::Present {
+                id,
+                is_reparse: is_symlink,
+                is_dir,
+            }
+        }
+        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProbeState::Absent,
+        Err(e) => ProbeState::Inaccessible(e.to_string()),
+    }
+}
+
+#[cfg(all(not(windows), not(unix)))]
 fn probe_recovery_path(path: &std::path::Path) -> ProbeState {
     match std::fs::symlink_metadata(path) {
-        Ok(_) => ProbeState::Inaccessible("non-windows identity unsupported".to_string()),
+        Ok(_) => ProbeState::Inaccessible("platform file identity unsupported".to_string()),
         Err(e) if e.kind() == std::io::ErrorKind::NotFound => ProbeState::Absent,
         Err(e) => ProbeState::Inaccessible(e.to_string()),
@@ -999,13 +1550,27 @@ pub fn rollback_rename_journal(journal_path: &std::path::Path) -> RenameRecovery
         out.completed_already = items.len();
         if !out.has_corrupt_tail {
-            if let Ok(mut w) = rf_win::journal::Writer::append(journal_path) {
-                let _ = w.record(&["TX_RECOVERED", &tx_id]);
-                let _ = w.sync();
+            let mut w = match rnj_io::Writer::append(journal_path) {
+                Ok(w) => w,
+                Err(e) => {
+                    out.errors.push(format!(
+                        "cannot acquire/append rename journal '{}' before cleanup: {e}",
+                        journal_path.display()
+                    ));
+                    return out;
+                }
+            };
+            if let Err(e) = w.record(&["TX_RECOVERED", &tx_id]).and_then(|()| w.sync()) {
+                out.errors.push(format!(
+                    "failed recording TX_RECOVERED in '{}': {e}",
+                    journal_path.display()
+                ));
+                return out;
             }
+            drop(w);
             if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
                 out.errors.push(format!("journal cleanup fault: {e}"));
                 return out;
             }
-            match std::fs::remove_file(journal_path) {
+            match rnj_io::remove_journal_checked(journal_path) {
                 Ok(()) => out.journal_removed = true,
                 Err(e) => out.errors.push(format!(
@@ -1021,9 +1586,20 @@ pub fn rollback_rename_journal(journal_path: &std::path::Path) -> RenameRecovery
     if all_at_orig {
         if !out.has_corrupt_tail {
+            let w = match rnj_io::Writer::append(journal_path) {
+                Ok(w) => w,
+                Err(e) => {
+                    out.errors.push(format!(
+                        "cannot acquire rename journal '{}' before cleanup: {e}",
+                        journal_path.display()
+                    ));
+                    return out;
+                }
+            };
+            drop(w);
             if let Err(e) = inject_rename_fault(RenameFaultPoint::DuringJournalCleanup, 0) {
                 out.errors.push(format!("journal cleanup fault: {e}"));
                 return out;
             }
-            match std::fs::remove_file(journal_path) {
+            match rnj_io::remove_journal_checked(journal_path) {
                 Ok(()) => out.journal_removed = true,
                 Err(e) => out.errors.push(format!(
```
#### `crates/rf-shellguard/src/statefile.rs` — Handle-bound `open_regular_nofollow` `peek`, fail-closed `aside_safe`, & `ensure_parent_dir_nofollow` in `save`

```diff
diff --git a/crates/rf-shellguard/src/statefile.rs b/crates/rf-shellguard/src/statefile.rs
index 67a12c0..55a0ed2 100644
--- a/crates/rf-shellguard/src/statefile.rs
+++ b/crates/rf-shellguard/src/statefile.rs
@@ -62,26 +236,24 @@ impl ShellStateFile {
     }
 
-    /// Reads the file and never changes anything on disk.
+    /// Reads the file without following symlinks/reparse points and never changes anything on disk.
     pub fn peek(path: &Path) -> ShellStateFile {
         let mut f = ShellStateFile::empty();
-        let meta = match std::fs::metadata(path) {
-            Ok(m) => m,
+        let file = match open_regular_nofollow(path) {
+            Ok(file) => file,
             Err(e) if e.kind() == io::ErrorKind::NotFound => return f,
             Err(e) => {
-                f.status = LoadStatus::Corrupt(format!("cannot stat: {e}"));
+                f.status = LoadStatus::Corrupt(format!("cannot open safely: {e}"));
                 return f;
             }
         };
-        if meta.len() > MAX_BYTES {
-            f.status = LoadStatus::Corrupt(format!("{} bytes is too large", meta.len()));
+        let mut bytes = Vec::new();
+        if let Err(e) = file.take(MAX_BYTES + 1).read_to_end(&mut bytes) {
+            f.status = LoadStatus::Corrupt(format!("cannot read: {e}"));
+            return f;
+        }
+        if bytes.len() as u64 > MAX_BYTES {
+            f.status = LoadStatus::Corrupt(format!("> {MAX_BYTES} bytes is too large"));
             return f;
         }
-        let bytes = match std::fs::read(path) {
-            Ok(b) => b,
-            Err(e) => {
-                f.status = LoadStatus::Corrupt(format!("cannot read: {e}"));
-                return f;
-            }
-        };
         let Ok(text) = String::from_utf8(bytes) else {
             f.status = LoadStatus::Corrupt("not UTF-8".into());
@@ -90,8 +262,14 @@ impl ShellStateFile {
         match Json::parse(text.trim_start_matches('\u{feff}')) {
             Ok(doc) if doc.is_obj() => {
-                let version = doc
-                    .get("version")
-                    .and_then(Json::as_u64)
-                    .unwrap_or(STATE_VERSION);
+                let version = match doc.get("version") {
+                    None => STATE_VERSION,
+                    Some(v) => match v.as_u64() {
+                        Some(ver) if ver >= 1 => ver,
+                        _ => {
+                            f.status = LoadStatus::Corrupt("invalid version field".into());
+                            return f;
+                        }
+                    },
+                };
                 f.doc = doc;
                 if version > STATE_VERSION {
@@ -127,11 +317,19 @@ impl ShellStateFile {
         }
         if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
-            std::fs::create_dir_all(dir)?;
+            ensure_parent_dir_nofollow(dir)?;
         }
-        let mut tmp = path.as_os_str().to_owned();
-        tmp.push(".tmp");
-        let tmp = PathBuf::from(tmp);
-        let result =
-            std::fs::write(&tmp, self.doc.to_pretty()).and_then(|()| std::fs::rename(&tmp, path));
+        ensure_target_writable_file_or_absent(path)?;
+        let (tmp, mut file) = create_unique_tmp_file(path)?;
+        let write_res = (|| -> io::Result<()> {
+            file.write_all(self.doc.to_pretty().as_bytes())?;
+            file.flush()?;
+            file.sync_all()?;
+            Ok(())
+        })();
+        drop(file);
+        let result = write_res.and_then(|()| {
+            ensure_target_writable_file_or_absent(path)?;
+            std::fs::rename(&tmp, path)
+        });
         if result.is_err() {
             let _ = std::fs::remove_file(&tmp);
```
#### `crates/rf-win/src/shutdown_guard.rs` — Monotonic epoch-isolated `FlushGateState` & race-free `GetWindowLongPtrW` pre-insert in `install_hook`

```diff
diff --git a/crates/rf-win/src/shutdown_guard.rs b/crates/rf-win/src/shutdown_guard.rs
index 1b10733..9e62d32 100644
--- a/crates/rf-win/src/shutdown_guard.rs
+++ b/crates/rf-win/src/shutdown_guard.rs
@@ -129,21 +136,32 @@ pub fn wait_if_flushing() {
 pub fn flush_for_shutdown_with_deadline(total_budget: Duration) -> ShutdownFlushReport {
     SHUTTING_DOWN.store(true, Ordering::Release);
-    struct FlushReset;
+    struct FlushReset {
+        epoch: u64,
+    }
     impl Drop for FlushReset {
         fn drop(&mut self) {
             let (mu, cv) = flush_gate();
-            if let Ok(mut flushing) = mu.lock() {
-                *flushing = false;
-                cv.notify_all();
+            if let Ok(mut state) = mu.lock() {
+                // Only decrement when still in the same cancel epoch so a cancelled flush exiting
+                // late can NEVER decrement and release a subsequent flush's barrier early.
+                if state.epoch == self.epoch {
+                    state.active = state.active.saturating_sub(1);
+                    if state.active == 0 {
+                        cv.notify_all();
+                    }
+                }
             }
         }
     }
-    {
+    let my_epoch = {
         let (mu, _) = flush_gate();
-        if let Ok(mut flushing) = mu.lock() {
-            *flushing = true;
+        if let Ok(mut state) = mu.lock() {
+            state.active = state.active.saturating_add(1);
+            state.epoch
+        } else {
+            0
         }
-    }
-    let _reset = FlushReset;
+    };
+    let _reset = FlushReset { epoch: my_epoch };
     let deadline = Instant::now() + total_budget;
     let hooks: Vec<DurableHook> = sync_hooks().lock().values().cloned().collect();
@@ -281,17 +313,28 @@ mod win32 {
             return;
         }
-        let mut map = prev_procs().lock();
-        if map.contains_key(&hwnd_raw) {
+        // Serialize installation without holding `prev_procs()` across `SetWindowLongPtrW`
+        // (avoids deadlock if the GUI thread immediately dispatches `hook_proc`). Pre-insert
+        // the current `GWLP_WNDPROC` BEFORE calling `SetWindowLongPtrW` so messages dispatched
+        // mid-install never see `prev == 0`, and only update an existing entry afterward so a
+        // concurrent `WM_NCDESTROY` removal is never overwritten with a stale HWND.
+        let _install_guard = install_lock().lock();
+        if prev_procs().lock().contains_key(&hwnd_raw) {
             return;
         }
-        let old = unsafe {
-            SetWindowLongPtrW(
-                HWND(hwnd_raw as *mut core::ffi::c_void),
-                GWLP_WNDPROC,
-                hook_proc as *const () as isize,
-            )
-        };
-        if old != 0 {
-            map.insert(hwnd_raw, old);
+        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
+        let self_ptr = hook_proc as *const () as isize;
+        let current = unsafe { GetWindowLongPtrW(hwnd, GWLP_WNDPROC) };
+        if current == 0 || current == self_ptr {
+            return;
+        }
+        prev_procs().lock().insert(hwnd_raw, current);
+        let old = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, self_ptr) };
+        let mut map = prev_procs().lock();
+        if old == 0 {
+            map.remove(&hwnd_raw);
+        } else if old != self_ptr {
+            if let Some(slot) = map.get_mut(&hwnd_raw) {
+                *slot = old;
+            }
         }
     }
```
#### `crates/rf-nearby/src/transfer.rs` — Handle-bound `keep_attributes` stripping SUID/SGID/sticky (`0o7000`) & NFC-safe `link_stays_inside`

```diff
diff --git a/crates/rf-nearby/src/transfer.rs b/crates/rf-nearby/src/transfer.rs
index 545ed33..62dd3cc 100644
--- a/crates/rf-nearby/src/transfer.rs
+++ b/crates/rf-nearby/src/transfer.rs
@@ -816,11 +1715,36 @@ fn keep_attributes(target: &Path, item: &Item) {
     if let Some(mode) = item.mode {
         use std::os::unix::fs::PermissionsExt as _;
-        let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode & 0o7777));
+        // Strip SUID/SGID/sticky bits (0o7000) so a network peer can never plant privileged files.
+        let safe_mode = mode & 0o0777;
+        let _ = file.set_permissions(std::fs::Permissions::from_mode(safe_mode));
     }
 }
 
+/// A received file keeps the sender's modification time and, on Unix, its safe permission bits
+/// (SUID/SGID/sticky stripped, opened strictly via pinned dirfd `O_NOFOLLOW | O_NONBLOCK`).
+fn keep_attributes_pinned(dest: &Path, stage: &Path, item: &Item) {
+    let Ok(file) = open_staging_file_rw_pinned(dest, stage, false, true) else {
+        return;
+    };
+    apply_attributes(&file, stage, item);
+}
+
+#[cfg(test)]
+fn keep_attributes(target: &Path, item: &Item) {
+    let Ok(file) = crate::trust::open_regular_rw_nofollow(target, false) else {
+        return;
+    };
+    apply_attributes(&file, target, item);
+}
+
 /// Makes a received symbolic link, when its target stays inside the item it came with (a bundle's own links do); one that points
 /// elsewhere, or absolutely, is left out. On Windows links are left out (making one needs a privilege most users don't have).
-fn make_link(target: &Path, to: &str, rel: &str, links: &std::collections::HashSet<&str>) {
+fn make_link(
+    dest: &Path,
+    target: &Path,
+    to: &str,
+    rel: &str,
+    links: &std::collections::HashSet<&str>,
+) {
     if !link_stays_inside_of(rel, to, links) {
         log::warn!("nearby: the link {rel} -> {to} points outside what was sent; left out");
@@ -869,20 +1781,35 @@ pub fn link_stays_inside(rel: &str, to: &str) -> bool {
 /// wherever that one points, and its target followed from there (a private security report; macOS only).
 pub fn link_stays_inside_of(rel: &str, to: &str, links: &std::collections::HashSet<&str>) -> bool {
-    if to.is_empty() || to.starts_with('/') || to.contains([':', '\\']) {
+    use unicode_normalization::UnicodeNormalization as _;
+    if to.is_empty()
+        || to.starts_with('/')
+        || to.contains([':', '\\'])
+        || to.chars().any(|c| c.is_control() || c == '\x7f')
+    {
         return false;
     }
-    let mut at: Vec<&str> = rel.split('/').collect();
+    let Some(rel_parts) = safe_offer_parts(rel) else {
+        return false;
+    };
+    let mut at: Vec<String> = rel_parts
+        .into_iter()
+        .map(|s| s.nfc().collect::<String>())
+        .collect();
     at.pop();
     if at.is_empty() {
         return false;
     }
-    let is_link = |path: &str| {
-        let path = path.to_lowercase();
-        links.iter().any(|l| l.to_lowercase() == path)
-    };
+    // Pre-normalize link paths to NFC + lowercase to defeat macOS APFS/HFS+ NFC/NFD & case mismatch.
+    let norm_links: std::collections::HashSet<String> = links
+        .iter()
+        .map(|l| l.nfc().collect::<String>().to_lowercase())
+        .collect();
+    let is_link = |path: &str| norm_links.contains(&path.nfc().collect::<String>().to_lowercase());
     if (1..=at.len()).any(|n| is_link(&at[..n].join("/"))) {
         return false;
     }
-    let parts: Vec<&str> = to
+    let to_nfc: String = to.nfc().collect();
+    let trailing_slash = to_nfc.ends_with('/');
+    let parts: Vec<&str> = to_nfc
         .split('/')
         .filter(|p| !p.is_empty() && *p != ".")
```
#### `crates/rf-archive/src/posix_fs.rs` (New Production Module — 1,070 lines) — Fail-Closed `rename_noreplace` & Atomic `rename_noreplace_fallback`

```diff
diff --git a/crates/rf-archive/src/posix_fs.rs b/crates/rf-archive/src/posix_fs.rs
new file mode 100644
--- /dev/null
+++ b/crates/rf-archive/src/posix_fs.rs
@@ -0,0 +991,67 @@
+pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
+    let src = cstring_from_os(from.as_os_str(), "source path")?;
+    let dst = cstring_from_os(to.as_os_str(), "destination path")?;
+
+    #[cfg(any(target_os = "linux", target_os = "android"))]
+    {
+        let rc = unsafe {
+            syscall(
+                sys::SYS_RENAMEAT2,
+                sys::AT_FDCWD as c_long,
+                src.as_ptr(),
+                sys::AT_FDCWD as c_long,
+                dst.as_ptr(),
+                sys::RENAME_NOREPLACE as c_long,
+            )
+        };
+        if rc == 0 {
+            return Ok(());
+        }
+        let err = io::Error::last_os_error();
+        if matches!(
+            err.raw_os_error(),
+            Some(code) if code == sys::ENOSYS || code == sys::EOPNOTSUPP
+        ) {
+            return rename_noreplace_fallback(from, to);
+        }
+        return Err(err);
+    }
+
+    #[cfg(target_os = "macos")]
+    {
+        let rc = unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), sys::RENAME_EXCL) };
+        if rc == 0 {
+            return Ok(());
+        }
+        let err = io::Error::last_os_error();
+        if matches!(
+            err.raw_os_error(),
+            Some(code) if code == sys::ENOSYS || code == sys::ENOTSUP
+        ) {
+            return rename_noreplace_fallback(from, to);
+        }
+        return Err(err);
+    }
+
+    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
+    {
+        let _ = (src, dst);
+        rename_noreplace_fallback(from, to)
+    }
+}
+
+/// Strictly atomic `hard_link` + `unlink` fallback for filesystems/kernels lacking
+/// `renameat2(RENAME_NOREPLACE)`. Fails closed on any `hard_link` error (directories, non-hardlink
+/// filesystems, `EPERM`/`EMLINK`) rather than falling back to a racy clobbering `fs::rename`.
+/// Exposed `pub(crate)` so adversarial unit tests can exercise the fallback path directly too.
+pub(crate) fn rename_noreplace_fallback(from: &Path, to: &Path) -> io::Result<()> {
+    fs::hard_link(from, to)?;
+    if let Err(e) = fs::remove_file(from) {
+        // Best-effort undo so we do not leave duplicated directory entries on unlink failure.
+        let _ = fs::remove_file(to);
+        return Err(e);
+    }
+    Ok(())
+}
+
+/// Best-effort `fsync` of `path`'s parent directory so renames/creates survive sudden power loss.
```
### Surface 4 — SHA-256 / Cryptographic Verification & Update Integrity
#### `vendor/velopack/src/manager.rs` — Post-patch delta `TargetFullRelease` SHA-256 check, `unsafe_apply_updates` SHA-256 + `Update.exe` symlink verification, & unique `.partial`

```diff
diff --git a/vendor/velopack/src/manager.rs b/vendor/velopack/src/manager.rs
index af82b0a..fd17954 100644
--- a/vendor/velopack/src/manager.rs
+++ b/vendor/velopack/src/manager.rs
@@ -423,12 +529,33 @@ impl UpdateManager {
         let packages_dir = &self.inner.locator.get_packages_dir();
 
+        if Self::is_symlink_or_reparse_path(packages_dir) {
+            return Err(Error::InvalidPackage(format!(
+                "Refusing symlink/reparse point packages directory: '{:?}'",
+                packages_dir
+            )));
+        }
         fs::create_dir_all(packages_dir)?;
+        if Self::is_symlink_or_reparse_path(packages_dir) {
+            return Err(Error::InvalidPackage(format!(
+                "Refusing symlink/reparse point packages directory: '{:?}'",
+                packages_dir
+            )));
+        }
         let final_target_file = self.package_path_for_asset(&update.TargetFullRelease)?;
-        let partial_file = final_target_file.with_extension("partial");
 
-        if final_target_file.exists() {
-            info!("Package already exists on disk, verifying SHA-256 before reuse: '{:?}'", final_target_file);
-            self.verify_package_checksum(&final_target_file, &update.TargetFullRelease)?;
-            return Ok(());
+        match fs::symlink_metadata(&final_target_file) {
+            Ok(_) if Self::is_symlink_or_reparse_path(&final_target_file) => {
+                return Err(Error::InvalidPackage(format!(
+                    "Refusing symlink/reparse point at target package path: '{:?}'",
+                    final_target_file
+                )));
+            }
+            Ok(_) => {
+                info!("Package already exists on disk, verifying SHA-256 before reuse: '{:?}'", final_target_file);
+                self.verify_package_checksum(&final_target_file, &update.TargetFullRelease)?;
+                return Ok(());
+            }
+            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
+            Err(e) => return Err(Error::Io(e)),
         }
 
@@ -536,6 +727,19 @@ impl UpdateManager {
                 let _ = t.join();
             }
-            downloaded?;
-            self.verify_package_checksum(&partial_file, delta)?;
+            if let Err(e) = downloaded {
+                let _ = fs::remove_file(&partial_file);
+                return Err(e);
+            }
+            if let Err(e) = self.verify_package_checksum(&partial_file, delta) {
+                let _ = fs::remove_file(&partial_file);
+                return Err(e);
+            }
+            if Self::is_symlink_or_reparse_path(&delta_file) || Self::is_symlink_or_reparse_path(&partial_file) {
+                let _ = fs::remove_file(&partial_file);
+                return Err(Error::InvalidPackage(format!(
+                    "Refusing symlink/reparse point before committing delta package: '{}'",
+                    delta.FileName
+                )));
+            }
 
             fs::rename(&partial_file, &delta_file)?;
@@ -674,9 +882,23 @@ impl UpdateManager {
         let pkg_path = self.package_path_for_asset(to_apply)?;
 
-        if !pkg_path.exists() {
-            error!("Package does not exist on disk: '{:?}'", pkg_path);
-            return Err(Error::FileNotFound(pkg_path));
+        match fs::symlink_metadata(&pkg_path) {
+            Ok(meta) if !Self::is_symlink_or_reparse_path(&pkg_path) && meta.is_file() => {}
+            Ok(_) => {
+                error!("Refusing symlink, reparse point, or non-regular package on disk: '{:?}'", pkg_path);
+                return Err(Error::InvalidPackage(format!(
+                    "Refusing symlink, reparse point, or non-regular package: '{:?}'",
+                    pkg_path
+                )));
+            }
+            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
+                error!("Package does not exist on disk: '{:?}'", pkg_path);
+                return Err(Error::FileNotFound(pkg_path));
+            }
+            Err(e) => return Err(Error::Io(e)),
         }
 
+        // Always re-verify the package SHA-256 and size on disk immediately before launching Update.exe apply.
+        self.verify_package_checksum(&pkg_path, to_apply)?;
+
         let mut args: Vec<OsString> = Vec::new();
         args.push("apply".into());
```
#### `crates/rf-app/src/installer.rs` — Single-read handle-bound SHA-256 -> `load_bundle_from_memory` (no TOCTOU) & trailing-dot/space PE Authenticode bypass fix

```diff
diff --git a/crates/rf-app/src/installer.rs b/crates/rf-app/src/installer.rs
index af47058..85c343f 100644
--- a/crates/rf-app/src/installer.rs
+++ b/crates/rf-app/src/installer.rs
@@ -220,9 +315,8 @@ pub fn verify_package_sha256_detailed(
     use std::io::Read;
 
-    let expected = expected_hex.trim().to_ascii_lowercase();
-    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
+    let Some(expected_bytes) = rf_core::sec::decode_sha256_hex(expected_hex) else {
         return Err(UpdateRejectReason::InvalidDigestFormat);
-    }
-    let mut file = std::fs::File::open(path).map_err(|e| {
+    };
+    let mut file = rf_core::sec::open_regular_read_nofollow(path).map_err(|e| {
         UpdateRejectReason::InvalidBundle(format!("failed to open package for SHA-256 check: {e}"))
     })?;
@@ -279,7 +374,26 @@ pub fn verify_update_package_before_use(
     }
 
-    verify_package_sha256_detailed(package_path, expected_sha256)?;
+    let Some(expected_bytes) = rf_core::sec::decode_sha256_hex(expected_sha256) else {
+        return Err(UpdateRejectReason::InvalidDigestFormat);
+    };
+
+    // Single handle-bound read (O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT, regular file only)
+    // so SHA-256 verification and Velopack bundle parsing operate on the EXACT SAME bytes (no TOCTOU).
+    let pkg_bytes =
+        rf_core::sec::read_regular_to_vec_nofollow(package_path, Some(MAX_UPDATE_PACKAGE_BYTES))
+            .map_err(|e| {
+                UpdateRejectReason::InvalidBundle(format!(
+                    "failed reading package for SHA-256 check: {e}"
+                ))
+            })?;
+    let actual_bytes: [u8; 32] = Sha256::digest(&pkg_bytes).into();
+    if !rf_core::sec::ct_eq_bytes(&actual_bytes, &expected_bytes) {
+        return Err(UpdateRejectReason::DigestMismatch {
+            expected: expected_sha256.to_ascii_lowercase(),
+            actual: rf_core::sec::encode_hex_lower(&actual_bytes),
+        });
+    }
 
-    let mut bundle = velopack::bundle::load_bundle_from_file(package_path)
+    let mut bundle = velopack::bundle::load_bundle_from_memory(&pkg_bytes)
         .map_err(|e| UpdateRejectReason::InvalidBundle(e.to_string()))?;
     let manifest = bundle
@@ -356,18 +477,34 @@ pub fn verify_update_package_before_use(
     }
     let verify_root = {
+        use std::collections::hash_map::RandomState;
+        use std::hash::BuildHasher;
         let base = std::env::temp_dir();
-        let unique = format!(
-            "rf-upd-sigverify-{}-{}",
-            std::process::id(),
-            std::time::SystemTime::now()
+        let pid = std::process::id();
+        let mut created = None;
+        for attempt in 0..32u32 {
+            let nanos = std::time::SystemTime::now()
                 .duration_since(std::time::UNIX_EPOCH)
-                .map(|d| d.as_nanos())
-                .unwrap_or(0)
-        );
-        let dir = base.join(unique);
-        std::fs::create_dir(&dir).map_err(|e| {
-            UpdateRejectReason::InvalidBundle(format!("failed creating private verify dir: {e}"))
-        })?;
-        TempVerifyDir(dir)
+                .map(|d| d.as_nanos() as u64)
+                .unwrap_or(0);
+            let rand = RandomState::new().hash_one((pid, nanos, attempt));
+            let dir = base.join(format!("rf-upd-sigverify-{pid}-{rand:016x}"));
+            match std::fs::create_dir(&dir) {
+                Ok(()) => {
+                    created = Some(TempVerifyDir(dir));
+                    break;
+                }
+                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
+                Err(e) => {
+                    return Err(UpdateRejectReason::InvalidBundle(format!(
+                        "failed creating private verify dir: {e}"
+                    )));
+                }
+            }
+        }
+        created.ok_or_else(|| {
+            UpdateRejectReason::InvalidBundle(
+                "failed allocating unique private verify dir".to_string(),
+            )
+        })?
     };
 
```
#### `crates/rf-archive/src/checksum.rs` — `EINTR` retry in `stream_reader_digests`, `black_box` `ct_eq_bytes`, & expanded Windows reserved-name/dot checks

```diff
diff --git a/crates/rf-archive/src/checksum.rs b/crates/rf-archive/src/checksum.rs
index db6fb15..6c5cf68 100644
--- a/crates/rf-archive/src/checksum.rs
+++ b/crates/rf-archive/src/checksum.rs
@@ -187,14 +201,19 @@ pub fn stream_reader_digests(
             ));
         }
-        let n = reader.read(&mut buf)?;
+        let n = match reader.read(&mut buf) {
+            Ok(n) => n,
+            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
+            Err(e) => return Err(e),
+        };
         if n == 0 {
             break;
         }
-        let chunk = &buf[..n];
-        sha.update(chunk);
-        crc.update(chunk);
         bytes_read = bytes_read
             .checked_add(n as u64)
+            .filter(|&total| total <= MAX_SHA256_BYTES)
             .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "byte count overflow"))?;
+        let chunk = &buf[..n];
+        sha.update(chunk);
+        crc.update(chunk);
     }
 
@@ -349,34 +398,31 @@ fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
         diff |= x ^ y;
     }
-    diff == 0
+    std::hint::black_box(diff) == 0
 }
 
 fn is_windows_reserved_name(component: &str) -> bool {
-    let stem = component.split('.').next().unwrap_or(component);
+    // Win32 strips trailing spaces before the first dot (e.g. `CON .txt` -> `CON`).
+    let stem = component
+        .split('.')
+        .next()
+        .unwrap_or(component)
+        .trim_end_matches(' ');
     let upper = stem.to_ascii_uppercase();
-    matches!(
+    if matches!(
         upper.as_str(),
         "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
-    ) || matches!(
-        upper.as_str(),
-        "COM1"
-            | "COM2"
-            | "COM3"
-            | "COM4"
-            | "COM5"
-            | "COM6"
-            | "COM7"
-            | "COM8"
-            | "COM9"
-            | "LPT1"
-            | "LPT2"
-            | "LPT3"
-            | "LPT4"
-            | "LPT5"
-            | "LPT6"
-            | "LPT7"
-            | "LPT8"
-            | "LPT9"
-    )
+    ) {
+        return true;
+    }
+    if let Some(suffix) = upper
+        .strip_prefix("COM")
+        .or_else(|| upper.strip_prefix("LPT"))
+    {
+        return matches!(
+            suffix,
+            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
+        );
+    }
+    false
 }
 
@@ -459,6 +505,24 @@ pub fn validate_sidecar_relative_path(raw: &str) -> io::Result<PathBuf> {
 }
 
+#[cfg(not(unix))]
+fn strip_trailing_separators(path: &Path) -> PathBuf {
+    let s = path.to_string_lossy();
+    let trimmed = s.trim_end_matches(['\\', '/']);
+    if trimmed.is_empty() {
+        return path.to_path_buf();
+    }
+    if trimmed.len() == 2
+        && trimmed.as_bytes()[0].is_ascii_alphabetic()
+        && trimmed.as_bytes()[1] == b':'
+    {
+        return PathBuf::from(format!("{trimmed}\\"));
+    }
+    PathBuf::from(trimmed)
+}
+
+#[cfg(not(unix))]
 fn ensure_non_reparse_dir(dir: &Path) -> io::Result<()> {
-    let meta = fs::symlink_metadata(dir)?;
+    let clean = strip_trailing_separators(dir);
+    let meta = fs::symlink_metadata(&clean)?;
     if is_reparse_metadata(&meta) {
         return Err(io::Error::new(
```
#### `crates/rf-app/src/undo.rs` — Fail-closed `sha256: None` & constant-time `verify_sha256_bytes_ct` in `partition_verified_copy_undo`

```diff
diff --git a/crates/rf-app/src/undo.rs b/crates/rf-app/src/undo.rs
index b1d39b4..2cd3e12 100644
--- a/crates/rf-app/src/undo.rs
+++ b/crates/rf-app/src/undo.rs
@@ -288,9 +696,13 @@ pub fn partition_verified_copy_undo(stamps: &[CopiedItemStamp]) -> CopyUndoPlan
             continue;
         }
-        if s.overwrote_existing {
+        if s.overwrote_existing || !is_valid_undo_path(&s.dst) {
             plan.skipped_modified.push(s.dst.clone());
             continue;
         }
-        #[cfg(windows)]
+        let Some(expected_sha) = s.sha256 else {
+            plan.skipped_modified.push(s.dst.clone());
+            continue;
+        };
+        #[cfg(any(windows, unix))]
         {
             let mut f = match open_handle_for_stamp(&s.dst, false) {
@@ -302,10 +714,10 @@ pub fn partition_verified_copy_undo(stamps: &[CopiedItemStamp]) -> CopyUndoPlan
                 }
             };
-            match file_info_and_optional_hash(&mut f, false, s.sha256.is_some()) {
+            match file_info_and_optional_hash(&mut f, false, true) {
                 Ok((id, byte_len, mtime_100ns, sha256))
                     if id == (s.volume_serial, s.file_index_high, s.file_index_low)
                         && byte_len == s.byte_len
                         && mtime_100ns == s.mtime_100ns
-                        && s.sha256.is_none_or(|exp| exp == sha256) =>
+                        && verify_sha256_bytes_ct(&sha256, &expected_sha) =>
                 {
                     plan.recycle_files.push(s.dst.clone());
```
#### `crates/rf-app/src/backups.rs` — Handle-bound nofollow manifest verification & constant-time SHA-256

```diff
diff --git a/crates/rf-app/src/backups.rs b/crates/rf-app/src/backups.rs
index 37a6b76..628c5b9 100644
--- a/crates/rf-app/src/backups.rs
+++ b/crates/rf-app/src/backups.rs
@@ -34,14 +35,42 @@ pub struct BackupManifest {
 }
 
+fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
+    Sha256::digest(bytes).into()
+}
+
 fn sha256_hex(bytes: &[u8]) -> String {
-    Sha256::digest(bytes)
-        .iter()
-        .map(|b| format!("{b:02x}"))
-        .collect()
+    rf_core::sec::encode_hex_lower(&sha256_bytes(bytes))
+}
+
+fn ensure_plain_dir_if_exists(dir: &Path, label: &str) -> std::io::Result<()> {
+    match std::fs::symlink_metadata(dir) {
+        Ok(meta) => {
+            if meta.file_type().is_symlink() || !meta.is_dir() {
+                return Err(std::io::Error::new(
+                    std::io::ErrorKind::InvalidInput,
+                    format!("{label} '{}' is not a plain directory", dir.display()),
+                ));
+            }
+            #[cfg(windows)]
+            {
+                use std::os::windows::fs::MetadataExt;
+                if (meta.file_attributes() & 0x0400) != 0 {
+                    return Err(std::io::Error::new(
+                        std::io::ErrorKind::InvalidInput,
+                        format!("{label} '{}' is a reparse point", dir.display()),
+                    ));
+                }
+            }
+            Ok(())
+        }
+        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
+        Err(e) => Err(e),
+    }
 }
 
 /// Verifies that `slot` holds a complete, unmodified `RustyFilesCE` backup manifest, contains NO
 /// foreign/untracked files, subdirectories, or reparse points, and every referenced file matches
-/// its recorded byte length and SHA-256 hash (A10).
+/// its recorded byte length and SHA-256 hash using handle-bound `O_NOFOLLOW` reads and
+/// constant-time digest comparison (A10).
 pub fn verify_snapshot(slot: &Path) -> Result<BackupManifest, String> {
     let slot_meta = std::fs::symlink_metadata(slot)
@@ -58,6 +87,6 @@ pub fn verify_snapshot(slot: &Path) -> Result<BackupManifest, String> {
     }
     let mp = slot.join(MANIFEST_FILE);
-    let raw =
-        std::fs::read_to_string(&mp).map_err(|e| format!("missing/unreadable manifest: {e}"))?;
+    let raw = rf_core::sec::read_regular_to_string_nofollow(&mp, Some(MAX_MANIFEST_BYTES))
+        .map_err(|e| format!("missing/unreadable manifest: {e}"))?;
     let m: BackupManifest =
         serde_json::from_str(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
```
#### `crates/rf-app/src/ce_mcp.rs` — Non-UNC/non-symlink `sidecar_path` validation & `report.total > 0` gate in `tool_verify_sha256`

```diff
diff --git a/crates/rf-app/src/ce_mcp.rs b/crates/rf-app/src/ce_mcp.rs
index 9f37990..c892562 100644
--- a/crates/rf-app/src/ce_mcp.rs
+++ b/crates/rf-app/src/ce_mcp.rs
@@ -737,12 +755,29 @@ fn tool_verify_sha256(args: &Map<String, Value>) -> Result<Value, (i64, String)>
         ));
     }
-    if raw_path.contains('\0') {
+    if raw_path.contains('\0') || raw_path.chars().any(|c| c.is_control()) {
+        return Err((
+            -32602,
+            "argument 'sidecar_path' must not contain NUL or control characters".to_string(),
+        ));
+    }
+    if crate::settings_transfer::contains_remote_path(trimmed) {
         return Err((
             -32602,
-            "argument 'sidecar_path' must not contain NUL bytes".to_string(),
+            "argument 'sidecar_path' must be a local path (UNC/remote paths forbidden)".to_string(),
         ));
     }
+    if let Err(e) = rf_win::drives::validate_local_disk_path(trimmed) {
+        return Err((-32602, format!("invalid local 'sidecar_path': {e}")));
+    }
+    let sidecar = Path::new(trimmed);
+    if rf_core::sec::is_symlink_or_reparse(sidecar).unwrap_or(false) {
+        let payload = json!({
+            "sidecar_path": trimmed,
+            "error": "refusing symlink/reparse point sidecar file",
+        });
+        return Ok(mcp_tool_result(payload, true));
+    }
 
-    match rf_archive::checksum::verify_sha256_sidecar_file(Path::new(trimmed), &|| false) {
+    match rf_archive::checksum::verify_sha256_sidecar_file(sidecar, &|| false) {
         Ok(report) => {
             let entries: Vec<Value> = report
@@ -761,8 +796,9 @@ fn tool_verify_sha256(args: &Map<String, Value>) -> Result<Value, (i64, String)>
                 })
                 .collect();
+            let all_ok = report.all_ok && report.total > 0;
             let payload = json!({
                 "sidecar_path": trimmed,
                 "base_dir": report.base_dir,
-                "all_ok": report.all_ok,
+                "all_ok": all_ok,
                 "total": report.total,
                 "passed": report.passed,
```
#### `crates/rf-win/src/hash.rs` — Non-reparse disk-file verification (`FILE_TYPE_DISK` + `GetFileInformationByHandle`) & `EINTR` retry

```diff
diff --git a/crates/rf-win/src/hash.rs b/crates/rf-win/src/hash.rs
index 1f9f980..f1167a0 100644
--- a/crates/rf-win/src/hash.rs
+++ b/crates/rf-win/src/hash.rs
@@ -41,6 +52,21 @@ pub fn compute(
     cancelled: &dyn Fn() -> bool,
 ) -> anyhow::Result<Hashes> {
-    let mut f = File::open(path)?;
-    let total = f.metadata()?.len();
+    let mut f = OpenOptions::new()
+        .read(true)
+        .share_mode(7)
+        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
+        .open(path)?;
+    let handle = HANDLE(f.as_raw_handle());
+    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
+        anyhow::bail!("refusing to hash non-disk device or pipe handle");
+    }
+    let mut info = BY_HANDLE_FILE_INFORMATION::default();
+    unsafe { GetFileInformationByHandle(handle, &mut info) }
+        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
+    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DIRECTORY.0)) != 0
+    {
+        anyhow::bail!("refusing to hash symlink, reparse point, or directory");
+    }
+    let total = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
     compute_reader(&mut f, total, progress, cancelled)
 }
@@ -70,9 +96,13 @@ pub fn compute_reader(
         let mut n = 0;
         while n < BUF {
-            let k = r.read(&mut buf[n..])?;
-            if k == 0 {
-                break;
+            if cancelled() {
+                return Err(Cancelled.into());
+            }
+            match r.read(&mut buf[n..]) {
+                Ok(0) => break,
+                Ok(k) => n += k,
+                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
+                Err(e) => return Err(e.into()),
             }
-            n += k;
         }
         if n == 0 {
```
### Surface 5 — Arabic / RTL Search, BiDi/Trojan-Source Defense & Everything PCRE ReDoS
#### `crates/rf-win/src/everything.rs` — Possessive `\s++`, `MAX_ARABIC_REGEX_WILDCARDS = 1`, `MAX_ARABIC_REGEX_QMARKS = 4`, `MAX_ARABIC_REGEX_WS_RUNS = 8`, & `U+FDF2` parity

```diff
diff --git a/crates/rf-win/src/everything.rs b/crates/rf-win/src/everything.rs
index 8e65ae4..da1d490 100644
--- a/crates/rf-win/src/everything.rs
+++ b/crates/rf-win/src/everything.rs
@@ -2864,6 +3254,36 @@ pub fn normalize_arabic_for_search(s: &str) -> String {
 }
 
+fn is_ignored_bidi_or_zw(c: char) -> bool {
+    matches!(
+        c,
+        '\u{061C}'
+            | '\u{200B}'..='\u{200F}'
+            | '\u{202A}'..='\u{202E}'
+            | '\u{2060}'
+            | '\u{2066}'..='\u{2069}'
+            | '\u{FEFF}'
+    )
+}
+
+fn is_pure_diacritic_presentation_form(c: char) -> bool {
+    matches!(
+        c,
+        '\u{FC5E}'..='\u{FC63}'
+            | '\u{FCF2}'..='\u{FCF4}'
+            | '\u{FE70}'..='\u{FE72}'
+            | '\u{FE74}'..='\u{FE7F}'
+    )
+}
+
 fn is_arabic_codepoint(c: char) -> bool {
-    matches!(c, '\u{0600}'..='\u{06FF}')
+    c != '\u{061C}'
+        && matches!(
+            c,
+            '\u{0600}'..='\u{06FF}'
+                | '\u{0750}'..='\u{077F}'
+                | '\u{0870}'..='\u{08FF}'
+                | '\u{FB50}'..='\u{FDFF}'
+                | '\u{FE70}'..='\u{FEFC}'
+        )
 }
 
@@ -2987,50 +3621,62 @@ fn expand_arabic_chars_to_regex(input: &str, collapse_ws_to_regex: bool) -> Opti
             c => out.push(c),
         }
+        if out.len() > MAX_ARABIC_REGEX_OUTPUT_BYTES {
+            return ArabicExpandResult::LimitExceeded;
+        }
     }
-    if prev_ws && out.ends_with(r"\s+") {
-        out.truncate(out.len() - 3);
+    if prev_ws && out.ends_with(r"\s++") {
+        out.truncate(out.len() - 4);
+    }
+    if pending_star && emitted {
+        // Possessive trailing wildcard: zero backtracking overhead.
+        out.push_str(".*+");
     }
     if !emitted {
-        return None;
+        return ArabicExpandResult::NotApplicable;
     }
-    Some(format!("regex:\"{out}\""))
+    ArabicExpandResult::Expanded(format!("regex:\"{out}\""))
 }
 
-fn expand_arabic_token_to_regex(token: &str) -> Option<String> {
+fn expand_arabic_token_to_regex(token: &str) -> ArabicExpandResult {
     expand_arabic_chars_to_regex(token, false)
 }
 
-fn expand_plain_segment(segment: &str) -> (String, bool) {
-    let (neg, rest) = match segment.strip_prefix('!') {
-        Some(r) => ("!", r),
-        None => ("", segment),
-    };
+fn expand_plain_segment(segment: &str) -> Result<(String, bool), ()> {
+    let mut neg_len = 0usize;
+    let mut rest = segment;
+    while let Some(r) = rest.strip_prefix('!') {
+        neg_len += 1;
+        rest = r;
+    }
+    let neg = &segment[..neg_len];
     if let Some(colon) = rest.find(':') {
         let op_lower = rest[..colon].to_ascii_lowercase();
         let val = &rest[colon + 1..];
         if op_lower == "path" && has_arabic_codepoint(val) {
-            if let Some(rx) = expand_arabic_token_to_regex(val) {
-                return (format!("{neg}path:{rx}"), true);
+            match expand_arabic_token_to_regex(val) {
+                ArabicExpandResult::Expanded(rx) => return Ok((format!("{neg}path:{rx}"), true)),
+                ArabicExpandResult::NotApplicable => {}
+                ArabicExpandResult::LimitExceeded => return Err(()),
             }
         }
         // Preserve all other operators (`ext:`, `size:`, `dm:`, `folder:`, `file:`, etc.).
-        return (segment.to_string(), false);
+        return Ok((segment.to_string(), false));
     }
-    if let Some(rx) = expand_arabic_token_to_regex(rest) {
-        (format!("{neg}{rx}"), true)
-    } else {
-        (segment.to_string(), false)
+    match expand_arabic_token_to_regex(rest) {
+        ArabicExpandResult::Expanded(rx) => Ok((format!("{neg}{rx}"), true)),
+        ArabicExpandResult::NotApplicable => Ok((segment.to_string(), false)),
+        ArabicExpandResult::LimitExceeded => Err(()),
     }
 }
 
-fn expand_token_with_grouping(token: &str) -> (String, bool) {
-    // Split on grouping/boolean delimiters `(`, `)`, `|` outside quotes while preserving them verbatim.
+fn expand_token_with_grouping(token: &str) -> Result<(String, bool), ()> {
+    // Split on grouping/boolean delimiters `(`, `)`, `<`, `>`, `|` outside quotes while preserving them verbatim.
     let mut out = String::with_capacity(token.len() * 2);
     let mut expanded_any = false;
     let mut seg_start = 0;
     for (idx, ch) in token.char_indices() {
-        if matches!(ch, '(' | ')' | '|') {
+        if matches!(ch, '(' | ')' | '<' | '>' | '|') {
             if idx > seg_start {
-                let (seg, exp) = expand_plain_segment(&token[seg_start..idx]);
+                let (seg, exp) = expand_plain_segment(&token[seg_start..idx])?;
                 out.push_str(&seg);
                 expanded_any |= exp;
```
#### `crates/rf-core/src/entry.rs` — Literal `*` glob fix, empty-needle `windows(0)` panic fix, & extended Arabic/Indic `plain_letter` normalization

```diff
diff --git a/crates/rf-core/src/entry.rs b/crates/rf-core/src/entry.rs
index 580ed5f..1000e7b 100644
--- a/crates/rf-core/src/entry.rs
+++ b/crates/rf-core/src/entry.rs
@@ -265,11 +265,13 @@ fn glob_ascii(p: &[u8], s: &[u8]) -> bool {
     let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
     while si < s.len() {
-        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si].to_ascii_lowercase()) {
-            pi += 1;
-            si += 1;
-        } else if pi < p.len() && p[pi] == b'*' {
-            star = Some(pi);
+        if pi < p.len() && p[pi] == b'*' {
+            while pi < p.len() && p[pi] == b'*' {
+                pi += 1;
+            }
+            star = Some(pi - 1);
             mark = si;
+        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si].to_ascii_lowercase()) {
             pi += 1;
+            si += 1;
         } else if let Some(st) = star {
             pi = st + 1;
@@ -322,4 +326,7 @@ fn glob(p: &[char], s: &[char]) -> bool {
 
 pub fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
+    if needle.is_empty() {
+        return true;
+    }
     if needle.is_ascii() && haystack.is_ascii() {
         let n = needle.as_bytes();
@@ -445,8 +521,11 @@ fn plain_letter(c: char) -> char {
         'â' | 'á' | 'à' | 'ä' => 'a',
         'é' | 'è' | 'ê' | 'ë' => 'e',
-        'أ' | 'إ' | 'آ' | '\u{0671}' => 'ا',
-        'ة' => 'ه',
-        'ى' | '\u{06CC}' => 'ي',
-        '\u{06A9}' => 'ك',
+        'أ' | 'إ' | 'آ' | '\u{0671}' | '\u{0672}' | '\u{0673}' => 'ا',
+        'ة' | '\u{06C0}' | '\u{06C3}' => 'ه',
+        'ى' | '\u{06CC}' | 'ئ' => 'ي',
+        'ؤ' => 'و',
+        '\u{06A9}' | '\u{06AA}' => 'ك',
+        '\u{0660}'..='\u{0669}' => (b'0' + (c as u32 - '\u{0660}' as u32) as u8) as char,
+        '\u{06F0}'..='\u{06F9}' => (b'0' + (c as u32 - '\u{06F0}' as u32) as u8) as char,
         c => c,
     }
```
#### `crates/rf-core/src/namefilter.rs` — BiDi & zero-width invisible stripping in `ext:`/`-ext:` filtering

```diff
diff --git a/crates/rf-core/src/namefilter.rs b/crates/rf-core/src/namefilter.rs
index 2612a38..4c43ffd 100644
--- a/crates/rf-core/src/namefilter.rs
+++ b/crates/rf-core/src/namefilter.rs
@@ -36,4 +36,17 @@ fn ext_list(word: &str) -> Option<(bool, &str)> {
 }
 
+#[inline]
+fn is_bidi_or_zero_width(c: char) -> bool {
+    matches!(
+        c,
+        '\u{061C}'
+            | '\u{200B}'..='\u{200F}'
+            | '\u{202A}'..='\u{202E}'
+            | '\u{2060}'
+            | '\u{2066}'..='\u{2069}'
+            | '\u{FEFF}'
+    )
+}
+
 pub fn parse(text: &str) -> NameFilter {
     let (mut exts, mut not_exts): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
@@ -75,5 +91,17 @@ impl NameFilter {
             return true;
         }
-        let ext = match name.rsplit_once('.') {
+        // Strip invisible BiDi/zero-width controls before extracting the extension so filenames
+        // such as `invoice_\u{202E}fdp.exe\u{202C}` cannot evade `ext:exe` or `-ext:exe`.
+        let clean_owned;
+        let clean_name: &str = if !name.is_ascii() && name.chars().any(is_bidi_or_zero_width) {
+            clean_owned = name
+                .chars()
+                .filter(|&c| !is_bidi_or_zero_width(c))
+                .collect::<String>();
+            &clean_owned
+        } else {
+            name
+        };
+        let ext = match clean_name.rsplit_once('.') {
             Some((stem, ext)) if !stem.is_empty() => ext,
             // no extension: not one asked for, and not one left out
```
#### `crates/rf-app/src/rtl.rs` — Comprehensive BiDi/Trojan-Source detection (`has_bidi_override_spoof`) & idempotent `display_filename`

```diff
diff --git a/crates/rf-app/src/rtl.rs b/crates/rf-app/src/rtl.rs
index c3fc2e6..c247bae 100644
--- a/crates/rf-app/src/rtl.rs
+++ b/crates/rf-app/src/rtl.rs
@@ -11,18 +11,52 @@ use unicode_bidi::{BidiClass, BidiInfo, Level, bidi_class};
 use unicode_segmentation::UnicodeSegmentation;
 
+pub fn is_bidi_format_control(c: char) -> bool {
+    matches!(
+        c,
+        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
+    )
+}
+
 pub fn has_bidi_override(text: &str) -> bool {
     text.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}'))
 }
 
-/// Detects potentially deceptive BiDi override/embedding characters (including `U+202E` RLO)
-/// or unbalanced BiDi isolate controls (`U+2066`..=`U+2069`) in a raw filename on disk.
+fn has_unbalanced_bidi_isolates(text: &str) -> bool {
+    let mut depth = 0i32;
+    for c in text.chars() {
+        match c {
+            '\u{2066}' | '\u{2067}' | '\u{2068}' => depth += 1,
+            '\u{2069}' => {
+                depth -= 1;
+                if depth < 0 {
+                    return true;
+                }
+            }
+            _ => {}
+        }
+    }
+    depth != 0
+}
+
+/// Detects potentially deceptive BiDi override/embedding characters (including `U+202E` RLO),
+/// unbalanced BiDi isolate controls (`U+2066`..=`U+2069`), balanced isolates that can reorder
+/// filename extensions (wrapping `.` or using RLI/FSI alongside an extension), and invisible
+/// strong RTL marks (`U+061C` ALM, `U+200F` RLM) in a raw filename on disk.
 pub fn has_bidi_override_spoof(text: &str) -> bool {
     if has_bidi_override(text) {
         return true;
     }
+    let has_dot = text.contains('.');
     let mut depth = 0i32;
     for c in text.chars() {
         match c {
-            '\u{2066}' | '\u{2067}' | '\u{2068}' => depth += 1,
+            '\u{061C}' | '\u{200F}' => return true,
+            '\u{2067}' | '\u{2068}' => {
+                if has_dot {
+                    return true;
+                }
+                depth += 1;
+            }
+            '\u{2066}' => depth += 1,
             '\u{2069}' => {
                 depth -= 1;
@@ -238,13 +336,9 @@ fn split_filename_ext(name: &str) -> (&str, &str) {
 ///    and the `.ext` dot at the trailing end without dot-flipping (`txt.2026`) or buried `.pdf_`.
 pub fn display_filename(name: &str) -> String {
-    let clean = sanitize_bidi_overrides(name);
+    let clean = strip_all_bidi_controls(name);
     if !has_rtl(&clean) {
         return clean.into_owned();
     }
-    let trimmed = clean.trim_matches(['\u{200E}', '\u{200F}', '\u{2066}', '\u{2067}', '\u{2069}']);
-    if !has_rtl(trimmed) {
-        return trimmed.to_string();
-    }
-    let (stem, ext) = split_filename_ext(trimmed);
+    let (stem, ext) = split_filename_ext(&clean);
     let mut first_rtl: Option<usize> = None;
     let mut last_rtl_end: Option<usize> = None;
```
#### `crates/rf-app/src/quick_search.rs` — Char-offset `score_folded` (eliminating Arabic 2x penalty) & `display_item_text` BiDi stripping

```diff
diff --git a/crates/rf-app/src/quick_search.rs b/crates/rf-app/src/quick_search.rs
index 9b7177d..6a6d93d 100644
--- a/crates/rf-app/src/quick_search.rs
+++ b/crates/rf-app/src/quick_search.rs
@@ -858,5 +858,5 @@ pub(crate) fn score_folded(n: &str, q: &str, initials: bool) -> Option<i32> {
         return Some(0);
     }
-    let short = (40 - n.chars().count() as i32).max(0);
+    let short = 40i32.saturating_sub(n.chars().count().min(40) as i32);
     if n == q {
         return Some(1000);
@@ -2374,4 +2375,21 @@ fn hypersearch_logo() -> Option<AnyElement> {
 }
 
+/// Formats an item's title and detail for display: filenames go through [`crate::rtl::display_filename`]
+/// (stripping RLO/isolate/ALM/RLM spoofing controls and locking extensions at the trailing end),
+/// web queries and detail paths strip all BiDi format controls (including balanced isolates, ALM,
+/// and RLM), and app/setting/URL titles strip overrides/unbalanced isolates via [`crate::rtl::display_text`].
+pub(crate) fn display_item_text(item: &Item) -> (String, String) {
+    let title = match &item.target {
+        Target::Path { .. } => crate::rtl::display_filename(&item.title),
+        Target::Web { query } => {
+            let safe_q = crate::rtl::strip_all_bidi_controls(query);
+            format!("\u{201c}{safe_q}\u{201d} {}", t!("için webde ara"))
+        }
+        _ => crate::rtl::display_text(&item.title),
+    };
+    let detail = crate::rtl::strip_all_bidi_controls(&item.detail).into_owned();
+    (title, detail)
+}
+
 impl Render for QuickSearch {
     fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
```
#### `crates/rf-app/src/look/viewers/rtl_markdown.rs` — Balanced Trojan-Source isolate stripping in code blocks, strict `is_web_link`/`web_link_target`, & `safe_prompt_url`

```diff
diff --git a/crates/rf-app/src/look/viewers/rtl_markdown.rs b/crates/rf-app/src/look/viewers/rtl_markdown.rs
index 3674584..a43fa6e 100644
--- a/crates/rf-app/src/look/viewers/rtl_markdown.rs
+++ b/crates/rf-app/src/look/viewers/rtl_markdown.rs
@@ -451,17 +505,40 @@ pub(crate) fn block_of_in(node: &md::Node, source_before: &str, rtl_text: bool)
 }
 
-// The text last parsed, by its address and length, and whether it has right-to-left letters (the parser asks for each block).
+// The text last parsed, by its address, length and O(1) content fingerprint, and whether it has right-to-left letters
+// (the parser asks for each block; the fingerprint prevents ABA cache hits when the allocator reuses an address).
 thread_local! {
-    static RTL_TEXT: Cell<(usize, usize, bool)> = const { Cell::new((0, 0, false)) };
+    static RTL_TEXT: Cell<(usize, usize, u64, bool)> = const { Cell::new((0, 0, 0, false)) };
+}
+
+fn source_fingerprint(bytes: &[u8]) -> u64 {
+    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (bytes.len() as u64);
+    let mut mix = |slice: &[u8]| {
+        for &b in slice {
+            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
+        }
+    };
+    if bytes.len() <= 192 {
+        mix(bytes);
+    } else {
+        mix(&bytes[..64]);
+        let mid = bytes.len() / 2;
+        mix(&bytes[mid - 32..mid + 32]);
+        mix(&bytes[bytes.len() - 64..]);
+    }
+    h
 }
 
 fn has_rtl_cached(source: &str) -> bool {
-    let key = (source.as_ptr() as usize, source.len());
-    let (p, l, rtl) = RTL_TEXT.get();
-    if (p, l) == key {
+    let key = (
+        source.as_ptr() as usize,
+        source.len(),
+        source_fingerprint(source.as_bytes()),
+    );
+    let (p, l, fp, rtl) = RTL_TEXT.get();
+    if (p, l, fp) == key {
         return rtl;
     }
     let rtl = crate::rtl::has_rtl(source);
-    RTL_TEXT.set((key.0, key.1, rtl));
+    RTL_TEXT.set((key.0, key.1, key.2, rtl));
     rtl
 }
@@ -1611,4 +1721,25 @@ impl Laid {
 }
 
+/// Formats an untrusted link target for the confirmation prompt with all BiDi format controls,
+/// ASCII/Unicode control characters (`\r`, `\n`, `\0`, ESC, etc.), and line/paragraph separators
+/// stripped, wrapped in explicit LTR isolation so attackers cannot spoof prompt lines or extensions.
+fn safe_prompt_url(url: &str) -> String {
+    let clean: String = url
+        .chars()
+        .filter(|&c| {
+            !c.is_control()
+                && !matches!(c, '\u{2028}' | '\u{2029}')
+                && !crate::rtl::is_bidi_format_control(c)
+        })
+        .collect();
+    format!("\u{200E}\u{2066}{clean}\u{2069}\u{200E}")
+}
+
+/// Returns the trimmed URL if it is a safe direct `http://`, `https://`, or `mailto:` link.
+fn web_link_target(url: &str) -> Option<&str> {
+    let trimmed = url.trim();
+    is_web_link(trimmed).then_some(trimmed)
+}
+
 /// Opens a link clicked in a previewed document (Markdown, a notebook, a web page, a Word file, an email). A web or mail link
 /// opens at once; anything else (a program's path, a `file:` URL, a share on another computer, another program's own scheme)
@@ -1646,12 +1778,30 @@ pub fn open_link(url: &str, window: &mut Window, cx: &mut App) {
 }
 
-/// Whether a link only shows a web page or starts a mail: `http:`, `https:` or `mailto:`.
+/// Whether a link only shows a web page or starts a mail: `http://`, `https://` or `mailto:`.
+/// Rejects malformed schemes (`http:\\share`, `https:calc.exe`), backslashes, whitespace, control
+/// characters, and hidden BiDi format controls so they always trigger the confirmation prompt.
 fn is_web_link(url: &str) -> bool {
-    let url = url.trim_start();
-    url.split_once(':').is_some_and(|(scheme, _)| {
-        ["http", "https", "mailto"]
-            .iter()
-            .any(|s| scheme.eq_ignore_ascii_case(s))
-    })
+    let url = url.trim();
+    if url.is_empty()
+        || url.chars().any(|c| {
+            c.is_whitespace()
+                || c.is_control()
+                || c == '\\'
+                || crate::rtl::is_bidi_format_control(c)
+        })
+    {
+        return false;
+    }
+    let Some((scheme, rest)) = url.split_once(':') else {
+        return false;
+    };
+    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
+        rest.strip_prefix("//")
+            .is_some_and(|after| !after.is_empty() && !after.starts_with('/'))
+    } else if scheme.eq_ignore_ascii_case("mailto") {
+        !rest.is_empty()
+    } else {
+        false
+    }
 }
 
```
### Surface 6 — Linux CI Compilation, Workspace Gating, Warning Elimination & Test Portability
#### `crates/rf-win/Cargo.toml` — Scoped Windows-only dependencies to `[target.'cfg(windows)'.*]` (representative of all 6 Windows-only crates; 0 `Cargo.lock` diff)

```diff
diff --git a/crates/rf-win/Cargo.toml b/crates/rf-win/Cargo.toml
index 8c1c574..6464331 100644
--- a/crates/rf-win/Cargo.toml
+++ b/crates/rf-win/Cargo.toml
@@ -6,5 +6,5 @@ license.workspace = true
 publish.workspace = true
 
-[dependencies]
+[target.'cfg(windows)'.dependencies]
 # (the portable copy takes the installed copy's settings without its tabs: portable.rs)
 toml.workspace = true
@@ -52,5 +52,5 @@ russh-sftp = "4"
 tokio = { version = "1", features = ["rt-multi-thread", "net", "time", "sync", "io-util"] }
 
-[dev-dependencies]
+[target.'cfg(windows)'.dev-dependencies]
 # the glass_shot example reads and writes pictures
 png = "0.18"
```
#### `crates/rf-player/Cargo.toml` — Resolved `play_window` example output collision with `rustdecoder`

```diff
diff --git a/crates/rf-player/Cargo.toml b/crates/rf-player/Cargo.toml
index c250724..a37c717 100644
--- a/crates/rf-player/Cargo.toml
+++ b/crates/rf-player/Cargo.toml
@@ -7,4 +7,8 @@ license.workspace = true
 publish.workspace = true
 
+[[example]]
+name = "rf_player_play_window"
+path = "examples/play_window.rs"
+
 [dependencies]
 anyhow.workspace = true
```
#### `crates/rf-convert/src/lib.rs` — Cross-platform path assertion in `the_target_name_is_the_sources_name_with_the_new_extension`

```diff
diff --git a/crates/rf-convert/src/lib.rs b/crates/rf-convert/src/lib.rs
index b9a523f..5d24830 100644
--- a/crates/rf-convert/src/lib.rs
+++ b/crates/rf-convert/src/lib.rs
@@ -840,4 +840,7 @@ mod tests {
     #[test]
     fn the_target_name_is_the_sources_name_with_the_new_extension() {
+        let sample = Path::new("p").join("IMG_0001.HEIC");
+        assert_eq!(target_name(&sample, "jpg"), "IMG_0001.jpg");
+        #[cfg(windows)]
         assert_eq!(
             target_name(Path::new(r"C:\p\IMG_0001.HEIC"), "jpg"),
@@ -845,4 +848,6 @@ mod tests {
         );
         assert_eq!(target_name(Path::new("a.b.png"), "webp"), "a.b.webp");
+        assert_eq!(ext_of(&sample), "heic");
+        #[cfg(windows)]
         assert_eq!(ext_of(Path::new(r"C:\p\IMG_0001.HEIC")), "heic");
         assert_eq!(ext_of(Path::new("noext")), "");
```


### Complete `git diff --stat` Inventory (All 232 Modified Tracked Files + 1 New Production Module)

- **New untracked production file:** `crates/rf-archive/src/posix_fs.rs` (`1,070` lines, wired via `pub(crate) mod posix_fs;` in `crates/rf-archive/src/lib.rs:59`).
- **Modified tracked files (`git diff --stat=100` verbatim):**

```text
 crates/rf-app/Cargo.toml                         |    2 +-
 crates/rf-app/examples/bench_cli.rs              |    3 +
 crates/rf-app/src/addons.rs                      |  602 +++++++++--
 crates/rf-app/src/address_cmd.rs                 |    3 +
 crates/rf-app/src/archive_view.rs                |    6 +-
 crates/rf-app/src/backups.rs                     |  276 +++--
 crates/rf-app/src/bench.rs                       |    1 +
 crates/rf-app/src/bench_view.rs                  |    1 +
 crates/rf-app/src/bin/directlook.rs              |    1 +
 crates/rf-app/src/bookmarks.rs                   |  289 +++++-
 crates/rf-app/src/bulk_rename.rs                 | 1127 ++++++++++++++++++--
 crates/rf-app/src/ce_doctor.rs                   |  411 +++++++-
 crates/rf-app/src/ce_mcp.rs                      |  142 ++-
 crates/rf-app/src/ctx_menu.rs                    |    3 +
 crates/rf-app/src/disk_dupes.rs                  |    1 +
 crates/rf-app/src/downloads_view.rs              |    1 +
 crates/rf-app/src/fluent_menu.rs                 |    2 +-
 crates/rf-app/src/folder_history.rs              |  171 ++-
 crates/rf-app/src/folder_view.rs                 |    4 +
 crates/rf-app/src/folder_view/compare.rs         |    1 +
 crates/rf-app/src/folder_view/sort_ext.rs        |    2 +
 crates/rf-app/src/hash_panel.rs                  |   34 +-
 crates/rf-app/src/hd_history.rs                  |  114 +-
 crates/rf-app/src/hyperdownload.rs               |    2 +
 crates/rf-app/src/icon_theme.rs                  |   10 +-
 crates/rf-app/src/icons.rs                       |    4 +-
 crates/rf-app/src/image_cache.rs                 |    7 +
 crates/rf-app/src/installer.rs                   |  317 +++++-
 crates/rf-app/src/launch_prefetch.rs             |   19 +-
 crates/rf-app/src/layouts.rs                     |   79 +-
 crates/rf-app/src/lib.rs                         |  302 ++++--
 crates/rf-app/src/lifecycle_timing.rs            |   96 +-
 crates/rf-app/src/linux_stubs.rs                 |   50 +-
 crates/rf-app/src/look/config.rs                 |  116 ++-
 crates/rf-app/src/look/stream.rs                 |    1 +
 crates/rf-app/src/look/viewer.rs                 |    1 +
 crates/rf-app/src/look/viewers/archive.rs        |    1 +
 crates/rf-app/src/look/viewers/image.rs          |    2 +-
 crates/rf-app/src/look/viewers/rtl_markdown.rs   |  376 ++++++-
 crates/rf-app/src/main.rs                        |    1 +
 crates/rf-app/src/nav_anim.rs                    |    1 +
 crates/rf-app/src/nav_touch.rs                   |    4 +
 crates/rf-app/src/ops.rs                         |   75 +-
 crates/rf-app/src/organizer/auto.rs              |    5 +
 crates/rf-app/src/organizer/tests.rs             |    4 +
 crates/rf-app/src/places.rs                      |    4 +
 crates/rf-app/src/preview.rs                     |    2 +
 crates/rf-app/src/program_launch.rs              |    2 +
 crates/rf-app/src/properties_view.rs             |    1 +
 crates/rf-app/src/quick_commands.rs              |    2 +
 crates/rf-app/src/quick_search.rs                |  113 +-
 crates/rf-app/src/quicklook.rs                   |    2 +
 crates/rf-app/src/rtl.rs                         |  341 +++++-
 crates/rf-app/src/run_names.rs                   |    1 +
 crates/rf-app/src/settings.rs                    |    3 +
 crates/rf-app/src/settings_merge.rs              |  415 +++++++-
 crates/rf-app/src/settings_related.rs            |    1 +
 crates/rf-app/src/settings_rows.rs               |    2 +
 crates/rf-app/src/settings_transfer.rs           |  315 +++++-
 crates/rf-app/src/settings_view.rs               |    2 +
 crates/rf-app/src/sftp_ask.rs                    |   59 +-
 crates/rf-app/src/sidebar_groups.rs              |    1 +
 crates/rf-app/src/sidebar_tree.rs                |    2 +
 crates/rf-app/src/status_center.rs               |    3 +-
 crates/rf-app/src/tc_confirm.rs                  |    2 +
 crates/rf-app/src/themes.rs                      |  154 ++-
 crates/rf-app/src/themes_market.rs               |  228 +++-
 crates/rf-app/src/undo.rs                        |  739 +++++++++++--
 crates/rf-app/src/workspace.rs                   |  181 +++-
 crates/rf-archive/src/checksum.rs                |  982 +++++++++++++++---
 crates/rf-archive/src/convert.rs                 |   70 +-
 crates/rf-archive/src/edit.rs                    |   58 +-
 crates/rf-archive/src/iso.rs                     |    2 +-
 crates/rf-archive/src/lib.rs                     | 2338 ++++++++++++++++++++++++++++++++++++++----
 crates/rf-archive/src/own.rs                     |   42 +-
 crates/rf-archive/src/parwrite.rs                |   77 +-
 crates/rf-archive/src/rar.rs                     |    4 +
 crates/rf-archive/src/volume.rs                  |   85 +-
 crates/rf-archive/src/winrar.rs                  |   26 +-
 crates/rf-archive/src/zipwrite.rs                |   22 +-
 crates/rf-convert/src/lib.rs                     |    5 +
 crates/rf-core/src/addrcmd.rs                    |  304 +++++-
 crates/rf-core/src/dcjpeg.rs                     |    2 +-
 crates/rf-core/src/desktop/import.rs             |   57 +-
 crates/rf-core/src/desktop/store.rs              |  116 ++-
 crates/rf-core/src/desktop/wallpaper.rs          |  133 ++-
 crates/rf-core/src/entry.rs                      |  265 ++++-
 crates/rf-core/src/history.rs                    |  869 +++++++++++++++-
 crates/rf-core/src/lib.rs                        |  678 +++++++++++-
 crates/rf-core/src/namefilter.rs                 |   62 +-
 crates/rf-core/src/organize/plan.rs              |  336 +++++-
 crates/rf-core/src/organize/rule.rs              |  204 +++-
 crates/rf-core/src/organize/safety.rs            |  308 +++++-
 crates/rf-core/src/organize/store.rs             |  103 +-
 crates/rf-core/src/organize/summary.rs           |   17 +
 crates/rf-core/src/tags.rs                       |  151 ++-
 crates/rf-dialog/examples/probe.rs               |   14 +
 crates/rf-dialog/src/lib.rs                      |    2 +
 crates/rf-elevate/Cargo.toml                     |    4 +-
 crates/rf-elevate/examples/elevate_probe.rs      |    5 +
 crates/rf-elevate/src/lib.rs                     |  389 ++++++-
 crates/rf-glass/Cargo.toml                       |    2 +-
 crates/rf-glass/build.rs                         |   16 +-
 crates/rf-glass/src/lib.rs                       |    1 +
 crates/rf-launcher/Cargo.toml                    |    4 +-
 crates/rf-launcher/src/main.rs                   |   10 +
 crates/rf-launcher/src/open.rs                   |   29 +-
 crates/rf-linux/src/ops.rs                       | 1447 ++++++++++++++++++++++++--
 crates/rf-linux/src/platform.rs                  | 1567 ++++++++++++++++++++++++++--
 crates/rf-linux/src/search.rs                    |   45 +
 crates/rf-linux/src/stubs.rs                     |  905 +++++++++++++++-
 crates/rf-nearby/src/proto.rs                    |  113 +-
 crates/rf-nearby/src/tls.rs                      |    2 +
 crates/rf-nearby/src/transfer.rs                 | 1426 ++++++++++++++++++++++++--
 crates/rf-nearby/src/trust.rs                    |  483 ++++++++-
 crates/rf-player/Cargo.toml                      |    4 +
 crates/rf-player/examples/play_window.rs         |   11 +
 crates/rf-player/tests/present.rs                |    2 +
 crates/rf-player/tests/source.rs                 |    3 +
 crates/rf-shellguard/Cargo.toml                  |    4 +-
 crates/rf-shellguard/examples/taskbar_probe.rs   |   13 +-
 crates/rf-shellguard/src/lib.rs                  |    1 +
 crates/rf-shellguard/src/main.rs                 |   13 +-
 crates/rf-shellguard/src/statefile.rs            |  335 +++++-
 crates/rf-shellguard/tests/dryrun_proof.rs       |    2 +
 crates/rf-shellguard/tests/real_escape.rs        |    2 +
 crates/rf-shellguard/tests/real_link.rs          |    2 +
 crates/rf-shellguard/tests/real_procs.rs         |    2 +
 crates/rf-shellguard/tests/tb_static.rs          |    2 +
 crates/rf-win/Cargo.toml                         |    4 +-
 crates/rf-win/examples/assoc_handlers.rs         |   13 +-
 crates/rf-win/examples/copy_bench.rs             |   13 +-
 crates/rf-win/examples/copy_parts.rs             |   13 +-
 crates/rf-win/examples/copy_vs.rs                |   13 +-
 crates/rf-win/examples/copybench.rs              |   13 +-
 crates/rf-win/examples/crashcopy.rs              |   13 +-
 crates/rf-win/examples/cursor_blur_bench.rs      |   13 +-
 crates/rf-win/examples/desktop_icons_probe.rs    |   13 +-
 crates/rf-win/examples/desktop_probe.rs          |   13 +-
 crates/rf-win/examples/dirsize_bench.rs          |   13 +-
 crates/rf-win/examples/diskusage_mem.rs          |   13 +-
 crates/rf-win/examples/dock_cost.rs              |   13 +-
 crates/rf-win/examples/dock_icon_probe.rs        |   13 +-
 crates/rf-win/examples/dock_probe.rs             |   13 +-
 crates/rf-win/examples/dock_say.rs               |   13 +-
 crates/rf-win/examples/dock_size_live_probe.rs   |   13 +-
 crates/rf-win/examples/dock_size_probe.rs        |   13 +-
 crates/rf-win/examples/dockmenu_probe.rs         |   13 +-
 crates/rf-win/examples/drag_object_cost.rs       |   13 +-
 crates/rf-win/examples/dragimage_probe.rs        |   13 +-
 crates/rf-win/examples/eject_probe.rs            |   13 +-
 crates/rf-win/examples/embedded_probe.rs         |   13 +-
 crates/rf-win/examples/glass_capture_check.rs    |   13 +-
 crates/rf-win/examples/glass_cover_probe.rs      |   13 +-
 crates/rf-win/examples/glass_session_cost.rs     |   13 +-
 crates/rf-win/examples/glass_shot.rs             |   13 +-
 crates/rf-win/examples/grow_probe.rs             |   13 +-
 crates/rf-win/examples/handover_probe.rs         |   13 +-
 crates/rf-win/examples/holders_probe.rs          |   13 +-
 crates/rf-win/examples/index_build.rs            |   13 +-
 crates/rf-win/examples/index_mem.rs              |   13 +-
 crates/rf-win/examples/indexer_follow.rs         |   13 +-
 crates/rf-win/examples/jumplist_probe.rs         |   13 +-
 crates/rf-win/examples/launch_probe.rs           |   13 +-
 crates/rf-win/examples/list_bench.rs             |   13 +-
 crates/rf-win/examples/menu_rows.rs              |   13 +-
 crates/rf-win/examples/menufix_probe.rs          |   13 +-
 crates/rf-win/examples/mft_enum_probe.rs         |   13 +-
 crates/rf-win/examples/mft_index.rs              |   13 +-
 crates/rf-win/examples/monitors_probe.rs         |   13 +-
 crates/rf-win/examples/move_many.rs              |   13 +-
 crates/rf-win/examples/open_handover_probe.rs    |   13 +-
 crates/rf-win/examples/photos_motw.rs            |   13 +-
 crates/rf-win/examples/popup_frame_probe.rs      |   13 +-
 crates/rf-win/examples/preview_latency.rs        |   13 +-
 crates/rf-win/examples/propcols_probe.rs         |   13 +-
 crates/rf-win/examples/psd_thumb.rs              |   13 +-
 crates/rf-win/examples/recycle_bench.rs          |   13 +-
 crates/rf-win/examples/recycle_probe.rs          |   13 +-
 crates/rf-win/examples/resumecopy.rs             |   13 +-
 crates/rf-win/examples/search_bench.rs           |   13 +-
 crates/rf-win/examples/search_vs.rs              |   13 +-
 crates/rf-win/examples/shell_gaps_probe.rs       |   13 +-
 crates/rf-win/examples/shell_live_probe.rs       |   13 +-
 crates/rf-win/examples/smallcopy.rs              |   13 +-
 crates/rf-win/examples/snip_probe.rs             |   13 +-
 crates/rf-win/examples/start_probe.rs            |   13 +-
 crates/rf-win/examples/startdrag_probe.rs        |   13 +-
 crates/rf-win/examples/startup_probe.rs          |   13 +-
 crates/rf-win/examples/switcher_probe.rs         |   13 +-
 crates/rf-win/examples/sysstatus_probe.rs        |   13 +-
 crates/rf-win/examples/tasklist.rs               |   13 +-
 crates/rf-win/examples/thread_cpu.rs             |   13 +-
 crates/rf-win/examples/thread_wakes.rs           |   13 +-
 crates/rf-win/examples/thumb_disk_bench.rs       |   13 +-
 crates/rf-win/examples/toasts_probe.rs           |   13 +-
 crates/rf-win/examples/transfer_probe.rs         |   13 +-
 crates/rf-win/examples/tray_late_probe.rs        |   13 +-
 crates/rf-win/examples/tray_spy.rs               |   13 +-
 crates/rf-win/examples/tray_strip_probe.rs       |   13 +-
 crates/rf-win/examples/trayhost_probe.rs         |   13 +-
 crates/rf-win/examples/usn_probe.rs              |   13 +-
 crates/rf-win/examples/versions.rs               |   13 +-
 crates/rf-win/examples/walk_ids.rs               |   13 +-
 crates/rf-win/examples/weather_location_probe.rs |   13 +-
 crates/rf-win/examples/weather_probe.rs          |   13 +-
 crates/rf-win/examples/window_leak.rs            |   13 +-
 crates/rf-win/examples/winkey_probe.rs           |   13 +-
 crates/rf-win/examples/winmove_probe.rs          |   13 +-
 crates/rf-win/examples/zoomwatch_probe.rs        |   13 +-
 crates/rf-win/src/everything.rs                  | 1484 +++++++++++++++++++++++----
 crates/rf-win/src/fastcopy.rs                    |  293 +++++-
 crates/rf-win/src/fastdelete.rs                  |  282 ++++-
 crates/rf-win/src/fastrecycle.rs                 |  489 +++++++--
 crates/rf-win/src/fileops.rs                     |  305 +++++-
 crates/rf-win/src/ftp.rs                         |  543 ++++++++--
 crates/rf-win/src/hash.rs                        |   90 +-
 crates/rf-win/src/indexer.rs                     |   63 +-
 crates/rf-win/src/journal.rs                     |  193 +++-
 crates/rf-win/src/lib.rs                         |    2 +
 crates/rf-win/src/remote.rs                      |  230 ++++-
 crates/rf-win/src/search.rs                      |   12 +
 crates/rf-win/src/search/matcher.rs              |  100 +-
 crates/rf-win/src/sftp.rs                        |  927 +++++++++++++++--
 crates/rf-win/src/shutdown_guard.rs              |  253 ++++-
 crates/rustdecoder/examples/soak_window.rs       |    7 +
 crates/rustdecoder/src/audio.rs                  |    2 +
 crates/rustdecoder/tests/common/mod.rs           |    2 +
 tools/gpustress/Cargo.toml                       |    2 +-
 tools/gpustress/src/main.rs                      |   13 +-
 vendor/velopack/src/manager.rs                   |  448 +++++++-
 vendor/velopack/src/misc.rs                      |  284 ++++-
 232 files changed, 25628 insertions(+), 2861 deletions(-)
```

---

## 5. Adversarial Test Suite Inventory

A total of **136 brand-new adversarial & security unit/async test functions** were added across **10 workspace/vendored crates** (plus **1 previously un-attributed test** `tc_confirm_ops_default_off_and_round_trips` activated in `crates/rf-app/src/settings.rs`, and **15+ existing tests extended** with adversarial assertions including live SSH/SFTP loopback section 11, A09/A15/A17 v3 suites, and Everything IPC tests). **Zero** pre-existing tests were deleted, **zero** `#[ignore]` attributes were added, and **zero** security tests were gated out or weakened.

| Crate | New Adversarial Tests | Executed Natively on Linux CI? |
|---|---:|---|
| `rf-app` | **44** | Yes (`cargo test --locked --workspace`; 2 `installer.rs` tests Windows-gated & `rustfmt` AST-verified) |
| `rf-core` | **32** | Yes (`cargo test --locked --workspace`) |
| `rf-win` | **18** | Windows-gated in workspace; verified via standalone `rustc --edition 2024 --test -D warnings` harnesses + `rustfmt` AST check |
| `rf-linux` | **14** | Yes (`cargo test --locked --workspace`) |
| `rf-archive` | **11** | Yes (`cargo test --locked --workspace`) |
| `rf-nearby` | **7** | Yes (`cargo test --locked --workspace`) |
| `velopack` | **6** | Windows-gated in workspace; verified via standalone `rustc --edition 2024 --test -D warnings` harnesses + `rustfmt` AST check |
| `rf-shellguard` | **3** | Windows-gated in workspace; verified via standalone `rustc --edition 2024 --test -D warnings` harnesses + `rustfmt` AST check |
| `rf-elevate` | **1** | Yes (`cargo test --locked --workspace`) |
| **TOTAL** | **136** | **100% compiled/verified across Linux CI & standalone harnesses** |

### Crate: `rf-app` (44 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-app/src/addons.rs` | `redteam_addon_ids_versions_exes_and_remote_schemes_validated` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/addons.rs` | `redteam_unpack_extension_and_download_resist_symlink_clobber_and_bad_sha256` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/backups.rs` | `redteam_backups_rejects_symlinks_fifos_and_restore_tmp_trap` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/bookmarks.rs` | `bookmark_for_path_and_save_redact_remote_credentials` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/bookmarks.rs` | `bookmarks_html_rejects_nul_and_deep_nesting_without_stack_overflow` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/bookmarks.rs` | `bookmarks_rejects_symlink_fifo_dir_and_predictable_tmp_clobber` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/bulk_rename.rs` | `bulk_rename_rejects_path_traversal_journal_injection_and_duplicate_records` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/bulk_rename.rs` | `bulk_rename_unix_rejects_symlink_sources_dirs_journals_and_fifo_journals` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/bulk_rename.rs` | `redteam_wave4_verbatim_unc_trailing_slash_and_locked_rollback` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/ce_doctor.rs` | `redteam_doctor_detects_posix_symlinks_dangling_recovery_and_fifos` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/ce_doctor.rs` | `redteam_path_is_within_rejects_traversal_prefix_confusion_and_nul` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/ce_mcp.rs` | `redteam_mcp_rejects_unc_remote_paths_control_chars_and_symlink_sidecar` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/folder_history.rs` | `folder_history_rejects_symlink_fifo_and_predictable_tmp_clobber` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/folder_history.rs` | `save_to_checked_merges_atomic_and_backs_up_corrupt_regular_file` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/hash_panel.rs` | `redteam_hash_panel_constant_time_compare_and_hex_validation` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/hd_history.rs` | `hd_history_rejects_symlink_fifo_and_predictable_tmp_clobber` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/hd_history.rs` | `save_to_and_load_from_roundtrip_and_reject_dir` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/installer.rs` | `redteam_bundle_entry_rejects_trailing_dot_space_pe_bypass` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/installer.rs` | `redteam_feed_url_injection_and_sha256_strict_validation` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/layouts.rs` | `layouts_writer_and_reader_reject_symlink_fifo_dir_and_predictable_tmp` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/lib.rs` | `redteam_ce_sha256_cli_path_rejects_empty_unc_control_repeated_prefix_and_symlink` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/lifecycle_timing.rs` | `timing_write_rejects_empty_path_and_directory` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/lifecycle_timing.rs` | `timing_write_rejects_symlink_fifo_and_ignores_preplaced_tmp_symlink` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/look/config.rs` | `look_config_rejects_symlink_fifo_dir_and_predictable_tmp_clobber` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/look/viewers/rtl_markdown.rs` | `adversarial_links_and_prompt_url_sanitization` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/look/viewers/rtl_markdown.rs` | `combining_mark_clusters_leading_space_wrap_and_aba_rtl_cache` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/look/viewers/rtl_markdown.rs` | `markdown_and_code_blocks_strip_bidi_overrides_and_unbalanced_isolates_preserving_spans` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/ops.rs` | `redteam_clipboard_name_and_path_redact_before_splitting_and_preserve_local_paths` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/quick_search.rs` | `arabic_variants_digits_presentation_forms_and_multibyte_scoring` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/quick_search.rs` | `hypersearch_display_neutralizes_bidi_spoofing_and_locks_arabic_extensions` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/rtl.rs` | `adversarial_bidi_spoofing_vectors_detected_and_neutralized` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/rtl.rs` | `sanitize_display_text_and_mixed_message_handle_split_and_unbalanced_isolates` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/rtl.rs` | `visual_boundaries_and_move_selection_handle_trailing_newlines_combining_emoji_and_nan` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-app/src/settings_merge.rs` | `symlink_loop_is_rejected_and_predictable_tmp_and_fifo_are_safe` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/settings_transfer.rs` | `redteam_mixed_slash_quoted_embedded_unc_and_theme_traversal_blocked` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/settings_transfer.rs` | `redteam_wave5_embedded_drive_scanner_catches_verbatim_glued_and_preserves_quoted_args` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/sftp_ask.rs` | `redteam_sftp_ask_sanitizes_credentials_controls_and_bidi_overrides` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-app/src/themes.rs` | `redteam_theme_load_refuses_symlinks_and_fifos` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-app/src/themes_market.rs` | `redteam_themes_market_rejects_reserved_ids_and_malformed_sha256` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/themes_market.rs` | `redteam_themes_market_resists_symlink_download_trap_and_remove_escape` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/undo.rs` | `undo_hash_reader_retries_eintr` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/undo.rs` | `undo_sha256_strict_hex_ct_eq_and_rename_leaf_validation` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-app/src/undo.rs` | `undo_unix_nofollow_rejects_symlink_fifo_and_preserves_swapped_or_modified_targets` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-app/src/workspace.rs` | `redteam_session_text_and_remote_breadcrumbs_never_leak_credentials` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |

### Crate: `rf-core` (32 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-core/src/addrcmd.rs` | `adversarial_mixed_slash_upgrades_and_crlf_command_fallthrough_blocked` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/addrcmd.rs` | `adversarial_normalize_and_confine_lexical_unix_and_prefix_boundary` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/addrcmd.rs` | `adversarial_nul_and_control_chars_rejected_everywhere` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/addrcmd.rs` | `adversarial_unc_verbatim_and_nul_confusion_rejected` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/desktop/import.rs` | `adversarial_extreme_coordinates_do_not_overflow_or_panic` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/desktop/store.rs` | `adversarial_symlink_and_fifo_refused_without_clobber_or_hang` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/desktop/wallpaper.rs` | `adversarial_registry_control_chars_unc_norm_and_cache_key_delimiters` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/desktop/wallpaper.rs` | `adversarial_utf8_char_boundary_and_cache_key_percent_escape_injectivity` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/entry.rs` | `arabic_presentation_forms_ligatures_and_digits_normalize` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/entry.rs` | `bidi_controls_and_zero_width_invisibles_cannot_hide_filenames_from_search` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/entry.rs` | `contains_ignore_case_empty_needle_never_panics` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/entry.rs` | `glob_matches_filenames_containing_literal_asterisks_and_avoids_redos` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/entry.rs` | `nfd_arabic_hamza_and_intervening_marks_match_nfc` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/history.rs` | `redteam_display_name_never_leaks_credentials_across_slashes_or_queries` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-core/src/history.rs` | `redteam_redact_query_fragment_multi_url_malformed_and_controls` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-core/src/history.rs` | `redteam_redact_special_passwords_empty_user_pass_ipv6_and_mixed_schemes` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-core/src/history.rs` | `redteam_wave4_all_four_redaction_bypasses_closed` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-core/src/lib.rs` | `atomic_write_replaces_content_and_leaves_no_tmp` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/lib.rs` | `backup_corrupt_checked_preserves_file_and_never_clobbers_dangling_symlink` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/lib.rs` | `ct_eq_and_sha256_hex_validation_adversarial` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-core/src/lib.rs` | `open_regular_read_nofollow_rejects_symlink_dir_and_fifo_without_blocking` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/namefilter.rs` | `bidi_and_zero_width_invisibles_cannot_evade_ext_filters` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-core/src/organize/plan.rs` | `adversarial_plan_rejects_hostile_names_templates_and_source_traversal` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/plan.rs` | `adversarial_win32_dot_space_names_and_verbatim_source_traversal_rejected` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/rule.rs` | `adversarial_templates_and_rules_reject_traversal_devices_and_control_chars` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/safety.rs` | `adversarial_nt_prefix_and_win32_trailing_space_traversal_caught` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/safety.rs` | `adversarial_protected_dest_obfuscation_and_traversal_caught` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/safety.rs` | `adversarial_symlink_escape_caught_by_resolved_checks` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/organize/store.rs` | `adversarial_symlink_and_fifo_refused_by_rules_store` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/organize/summary.rs` | `adversarial_show_path_does_not_mask_traversal_or_prefix_escape` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-core/src/tags.rs` | `adversarial_save_is_atomic_and_leaves_no_orphan_tmp` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-core/src/tags.rs` | `adversarial_symlink_and_fifo_refused_without_clobber_or_hang` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |

### Crate: `rf-win` (18 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-win/src/everything.rs` | `redteam_arabic_ipc_redos_injection_and_parity` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/everything.rs` | `redteam_path_policy_and_query_hardening` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-win/src/fastcopy.rs` | `redteam_fastcopy_path_confinement_wsl_and_nonce_hardening` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-win/src/fastdelete.rs` | `redteam_reparse_walk_scope_fails_closed_on_escape_and_normalizes_prefixes` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-win/src/fastrecycle.rs` | `redteam_recycle_bin_boundary_extension_sanitization_and_overflow_safety` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-win/src/fileops.rs` | `redteam_name_inside_and_filename_validation_hardening` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-win/src/ftp.rs` | `redteam_ftp_url_parse_traversal_and_control_hardening` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-win/src/hash.rs` | `redteam_compute_reader_retries_eintr_and_compute_rejects_directories_and_devices` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-win/src/indexer.rs` | `most_specific_root_rejects_sibling_prefix_confusion_and_file_for_avoids_arabic_collisions` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/journal.rs` | `redteam_rejects_delimiter_injection_and_malformed_crc_formats` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-win/src/remote.rs` | `redteam_digest_mismatch_cleanup_failure_redacts_credentials_and_handles_multi_url` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-win/src/search.rs` | `arabic_nfd_presentation_forms_digits_and_bidi_invisibles` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/search/matcher.rs` | `arabic_nfd_presentation_forms_digits_and_variants_match` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/search/matcher.rs` | `bidi_and_zero_width_invisibles_cannot_evade_matcher` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/search/matcher.rs` | `glob_match_resists_catastrophic_backtracking_redos` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-win/src/sftp.rs` | `redteam_fail_prevents_question_spoofing_and_redacts_multi_urls_and_controls` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-win/src/sftp.rs` | `redteam_sftp_url_parse_rejects_credential_host_ipv6_malformed_traversal_and_controls` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-win/src/shutdown_guard.rs` | `redteam_overlapping_flush_barriers_and_reentrant_flusher_do_not_release_early_or_deadlock` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |

### Crate: `rf-linux` (14 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-linux/src/ops.rs` | `adversarial_ops_defeats_symlink_clobber_dir_hijack_fifo_suid_and_traversal` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-linux/src/ops.rs` | `adversarial_wave4_self_move_trailing_slash_and_rename_on_collision` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-linux/src/platform.rs` | `adversarial_compute_reader_retries_eintr` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-linux/src/platform.rs` | `adversarial_compute_rejects_symlink_dir_fifo_and_verify_sha256_strict` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-linux/src/platform.rs` | `adversarial_fastcopy_recovery_symlink_discard_undo_and_collision_opts` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-linux/src/platform.rs` | `adversarial_handover_rejects_oversized_messages_and_oversized_replies` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-linux/src/platform.rs` | `adversarial_hard_links_and_dangling_symlinks_never_clobbered_by_rename_or_create` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-linux/src/platform.rs` | `adversarial_trash_in_bin_traversal_and_restore_dangling_symlink_and_escape` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-linux/src/platform.rs` | `validate_local_disk_path_blocks_remote_unc_schemes_and_control_chars` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-linux/src/platform.rs` | `validate_local_disk_path_rejects_nonexistent_leaf_behind_symlink_to_network_mount` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-linux/src/search.rs` | `arabic_variants_presentation_forms_and_bidi_spoofed_names_found_on_disk` | `#[test]` | Surface 5 (Arabic/RTL, BiDi/Trojan Source & ReDoS) |
| `crates/rf-linux/src/stubs.rs` | `redteam_posix_local_handle_stamp_tracks_real_fstat_and_rejects_non_regular` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-linux/src/stubs.rs` | `redteam_sha256_mismatch_deletes_corrupted_remote_file_and_redacts_cleanup_errors` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |
| `crates/rf-linux/src/stubs.rs` | `redteam_unsafe_local_basename_rejected_before_upload` | `#[test]` | Surface 1 (SFTP/FTP/Remote Redaction & Integrity) |

### Crate: `rf-archive` (11 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-archive/src/checksum.rs` | `redteam_manifest_parser_adversarial_cases` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-archive/src/checksum.rs` | `redteam_sha256_bit_length_overflow_and_extra_dir_files` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-archive/src/checksum.rs` | `redteam_sha256_nist_kats_and_boundary_streaming` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-archive/src/checksum.rs` | `redteam_unix_symlink_trailing_slash_and_fifo_rejection` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-archive/src/lib.rs` | `redteam_atomic_noreplace_race_and_special_targets` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-archive/src/lib.rs` | `redteam_path_traversal_all_vectors_and_extractors` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-archive/src/lib.rs` | `redteam_single_name_smart_dest_conin_and_zip_fallback_specials` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-archive/src/lib.rs` | `redteam_two_stage_symlink_attack_zip_tar_7z` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-archive/src/lib.rs` | `redteam_wave4_forged_part_deletion_dirfd_toctou_and_fail_closed_fallback` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-archive/src/volume.rs` | `redteam_part_reopen_rejects_symlink_and_fifo` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-archive/src/winrar.rs` | `redteam_dangling_symlink_dest_is_refused` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |

### Crate: `rf-nearby` (7 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-nearby/src/proto.rs` | `adversarial_windows_reserved_device_names_with_spaces_and_extended_devices` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-nearby/src/transfer.rs` | `adversarial_dirfd_pinned_staging_and_atomic_directory_noreplace_commit` | `#[tokio::test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-nearby/src/transfer.rs` | `adversarial_ferrying_case_trailing_dot_space_and_windows_device_space_bypasses` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-nearby/src/transfer.rs` | `adversarial_offer_paths_and_symlink_escapes_rejected` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `crates/rf-nearby/src/transfer.rs` | `adversarial_staging_symlink_escape_dangling_clobber_suid_and_fifo` | `#[tokio::test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-nearby/src/trust.rs` | `adversarial_ct_fingerprint_and_hex_validation` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `crates/rf-nearby/src/trust.rs` | `adversarial_trust_store_perms_symlink_and_fifo_protection` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |

### Crate: `velopack` (6 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `vendor/velopack/src/manager.rs` | `create_unique_partial_file_is_exclusive_and_unpredictable` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `vendor/velopack/src/manager.rs` | `reserved_and_traversal_asset_names_are_rejected` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |
| `vendor/velopack/src/manager.rs` | `verify_package_checksum_strict_rejects_bad_hex_whitespace_mismatch_and_symlink` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `vendor/velopack/src/misc.rs` | `test_calculate_sha1_sha256_rejects_symlink_and_fifo` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `vendor/velopack/src/misc.rs` | `test_decode_sha256_hex_and_ct_eq_adversarial` | `#[test]` | Surface 4 (SHA-256, Crypto & Update Integrity) |
| `vendor/velopack/src/misc.rs` | `test_is_sub_path_rejects_traversal_and_prefix_confusion` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |

### Crate: `rf-shellguard` (3 new adversarial tests)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-shellguard/src/statefile.rs` | `redteam_invalid_version_fields_are_marked_corrupt` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-shellguard/src/statefile.rs` | `redteam_save_refuses_directory_and_concurrent_saves_never_corrupt` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |
| `crates/rf-shellguard/src/statefile.rs` | `redteam_symlinks_on_tmp_or_target_are_never_followed_or_clobbered` | `#[test]` | Surface 3 (Atomic Ops, Crash Recovery & Symlink/FIFO TOCTOU) |

### Crate: `rf-elevate` (1 new adversarial test)

| File | Test Function | Attr | Target Surface |
|---|---|---|---|
| `crates/rf-elevate/src/lib.rs` | `redteam_privilege_boundary_rejects_verbatim_traversal_ads_unc_devices_and_trailing_dots` | `#[test]` | Surface 2 (Path Traversal, Symlinks & Confinement) |


### Notable Extended Pre-Existing Security / Integration Tests

In addition to the **136 newly added adversarial tests** above (and **1 activated test** `settings::tests::tc_confirm_ops_default_off_and_round_trips`), the following pre-existing test suites were extended with live adversarial assertions without weakening any prior checks:
- `rf_win::sftp::tests::a04_v3_loopback_sftp_streams_without_temp_exclusive_create_and_redacts_urls` *(extended section 11: live loopback SSH/SFTP `/` root guards, `lstat` remote symlink rejection, staged atomic download & non-regular dest refusal)*
- `rf_win::sftp::tests::{a_name_windows_would_read_otherwise_is_not_downloaded_as_it_is, a_folder_comes_down_without_names_windows_takes_for_one, an_item_whose_own_name_cannot_come_down_is_an_error_not_another_name}` *(cross-platform Windows policy verification on Linux CI)*
- `rf_win::ftp::tests::safe_leaf_name_rejects_traversal_and_reserved_names` *(extended `CON .txt`, `CONIN$`, `COM¹..³`, BiDi)*
- `rf_win::everything::tests::smart_arabic_search_ipc_expansion_preserves_scope_and_operators` *(extended with real regex compile & match verification)*
- `rf_app::workspace::tests::an_ftp_folders_crumbs_keep_its_address` *(updated to enforce redacted crumb `Location::Path` values)*
- `rf_app::installer::a15_v3_*` *(handle-bound single-read verification)*
- `rf_app::bulk_rename::a07_v3_tests::a07_rnj_lock_skip_abort_before_rename_and_substituted_tmp_inode` *(fixed Linux ext4/tmpfs immediate inode reuse)*
- `rf_win::fastcopy::a05_a17_v3_tests::a17_v3_shutdown_flush_reports_busy_lock_timeout_and_sync_error` *(acquires `shutdown_guard::test_serial()`)*
- `rf_convert::tests::the_target_name_is_the_sources_name_with_the_new_extension` *(cross-platform path + `#[cfg(windows)]` `C:\` preservation)*

---

*End of Red-Team Audit Report — `/home/antigravity/aegisfiles/CLOUD_REDTEAM_REPORT.md`.*
