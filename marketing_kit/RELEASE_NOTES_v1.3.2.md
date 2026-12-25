# AegisFiles v1.3.2 — Upstream Security/Crash Ports, Read-Only MCP & Zero-Write Doctor

**AegisFiles `v1.3.2`** (`byahmadammar/aegisfiles`) is an independent, MIT-licensed, crash-hardened Portable Windows x64 file manager built transparently on Özer Güzel's [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) Direct3D 11 + GPUI engine.

---

## Highlights

- **11 Surgical Upstream Security, Crash & RTL Ports (`v1.3.2`–`v1.3.4`):** Ported cleanly from [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) while keeping zero-footprint Portable isolation intact:
  1. Third-party PDF shell COM thumbnail crash avoidance (`529abb241`)
  2. Checked archive timestamps preventing untrusted-archive DoS panics (`5be46a1c8`)
  3. Oversize Recycle Bin pre-partitioning & empty-pass guard preventing silent permanent delete (`fe8d7422c`, `535acf0d9`)
  4. COM context-menu `RefCell` borrow release before shell calls (`e5062cbfc`)
  5. `SWP_HIDEWINDOW` GPUI re-entrancy crash fix (`885ad0761`)
  6. Async STA menu thread startup preventing UI freeze (`576f0eec4`)
  7. Sandboxie `git status` guard (`3ce812533`)
  8. `.rustyfiles-cut-waits` cut-temp data-loss protection (`7095c3a45`)
  9. Elevated USB confirmation `MessageBoxW` + `HELPER_VERSION` v8 (`d74be9e40`)
  10. GPUI picker re-entrancy, properties render I/O removal, and clean background loop shutdown (`c4cd4e2eb`, `e060e5ac9`, `2ffd60ff4`, `199522472`)
  11. Arabic/RTL F2 rename BiDi isolate-mark (`U+2067`/`U+2069`) stripping (`88cf086a8`)
- **Strictly Read-Only MCP Stdio Server (`aegisfiles --ce-mcp`):** Exposes exactly 3 read-only tools (`search_everything`, `ce_doctor`, `verify_sha256`; all `readOnlyHint: true`, `destructiveHint: false`) over newline-delimited or `Content-Length` JSON-RPC 2.0 (`16 MiB` pre-allocation cap, MCP `2024-11-05`–`2025-11-25` negotiation, `0` new crate dependencies, `0` disk writes, never spawns `Everything.exe`).
- **Literal Zero-Write Portable Health Doctor (`aegisfiles --ce-doctor [--json]`):** Inspecting a freshly extracted portable archive creates `0` files and `0` directories inside `data\`.
- **Synchronous Scoop CLI Pass-Through (`rustyfiles-launcher.exe`):** Running `--ce-*` flags through the Scoop `aegisfiles` shim inherits stdio, waits synchronously, and forwards the exact child exit code while running startup DLL search-order hardening first.
- **Automated Read-Only CI:** `.github/workflows/ci.yml` runs automatically on `main` pushes and PRs (`permissions: contents: read`), verifying locked safe unit tests, static-CRT release builds, and `scripts/verify_pe_delayload.ps1`.

---

## Install or Upgrade

### Via Scoop (Recommended — Automatic SHA-256 Verification & Persistent `data\`)

```powershell
scoop bucket add byahmadammar https://github.com/byahmadammar/scoop-bucket
scoop install aegisfiles
```

### Portable ZIP Verification

- **Archive:** `AegisFiles-v1.3.2-win-x64-Portable.zip` (`65,213,634` bytes)
- **Archive `SHA-256`:** `b61be40940ed05b89d94a5e8148a1161bf1c2632f4abdc7bd3801754d6be3ba7`
- **Tested Source Commit:** `f204ebc8578460dc697da1046ba1f8b0d874e407`

| Shipped Binary (`current\`) | Size (Bytes) | `SHA-256` |
|---|---:|---|
| `rustyfiles.exe` | `100,855,296` | `6c5c96e794ef98f9016a10f37cf9873dd6cd3364364724811aa2e0556c82245a` |
| `directlook.exe` | `62,763,520` | `96ce0936fd8487529bf36a0914525d84010e59d0106d5e4c4e147ede49396863` |
| `rustyfiles-launcher.exe` | `717,824` | `628861b5eb5af3aeada3f05c5f35003ec2647a50decb6f5a704e9b731c2b5bb6` |
| `rustyfiles-elevated.exe` | `450,048` | `f145f362d43c7e6877d63be4418543cacc2bf29e01c6adf080c465d726d78988` |
| `rustyfiles-shellguard.exe` | `542,720` | `6c508dff60f89bac0a5ab8a2195d95903056a1addc02838cdd7bc7611c9d3436` |
| `rustyfiles_dialog.dll` | `521,728` | `485a5a3530edd5ea5c7d8f8b636d3c357313d0bd368f6636617deeb0737bc0c6` |

---

## Verification Evidence

- **Locked Safe Unit Tests:** `1,472` passed, `0` failed across 8 crates (`rf-core` 619, `rf-archive` 125, `rf-startup` 99, `rf-convert` 87, `rf-elevate` 35, `rf-shellguard` 298, scoped `rf-win` 127, scoped `rf-app` 82).
- **PE `/DELAYLOAD` & Static CRT:** `6/6` binaries passed `scripts/verify_pe_delayload.ps1` (`0` static Media Foundation imports; Windows 10/11 N & KN compatible).
- **Live Zero-Footprint & MCP Proof:** Verified on a disposable portable copy via `rustyfiles-launcher.exe` (`0` `data\` writes, `0` `%APPDATA%`/`%LOCALAPPDATA%` writes, `0` `HKCU` Registry writes; `--ce-verify-sha256` pass `rc=0`, 1-byte tamper `rc=2`, `../` traversal `rc=2`; dual-framing `--ce-mcp` protocol negotiation & read-only enforcement).
- **License, PII & Defender:** `14/14` bundled `MPL-2.0` `.crate` sources verified exact SHA-256 parity against `Cargo.lock`, `0` host PII hits across `37` staged files, and Microsoft Defender `MpCmdRun.exe -Scan -ScanType 3` `exit 0` (`no threats`).
- **Unsigned Disclosure:** `Authenticode: NotSigned` (independent open-source build without commercial code signing). Verify the `.sha256` digest above before running.

---

## Credits

Built on [`gelenmedya/rustyfiles`](https://github.com/gelenmedya/rustyfiles) (MIT License, Copyright (c) 2026 **Özer Güzel**). AegisFiles is an independent distribution maintained by **Ahmed Ammar (`@byahmadammar`)** under the MIT License.
