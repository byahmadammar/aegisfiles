<!--
  AegisFiles Pull Request Template
  Built on MIT-licensed upstream gelenmedya/rustyfiles (Copyright (c) 2026 Özer Güzel)
  and Ahmed Ammar (@byahmadammar). Keep PRs focused, atomic, and free of host PII.
-->

## Summary & Motivation

<!-- Link the related issue (`Fixes #...`) and note if any change is ported from upstream `gelenmedya/rustyfiles` (include commit SHA or PR number). -->

## Changes Made

-

## Verification & Sandbox Testing

<!-- Specify Windows version, exact commands run (e.g. `cargo test --locked ...`), synthetic datasets / Windows Sandbox checks, and attach screenshots or CLI output for UI/CLI changes. -->

## Security, Portability & Hygiene Checklist

- [ ] Compiles cleanly and passes scoped `--locked` unit test suites without unintended `Cargo.lock` or dependency churn.
- [ ] Preserves Portable isolation (`0` Registry writes, `0` `%APPDATA%` / `%LOCALAPPDATA%` writes in `.portable` mode) and offline opt-in defaults (`auto_update = false`, zero telemetry).
- [ ] Preserves data-integrity invariants (handle-bound identity verification, crash-recovery journals, PE `/DELAYLOAD` for `mfplat.dll` / `mf.dll` / `mfreadwrite.dll` when binaries are affected).
- [ ] Verified English and Arabic/RTL layout or search parity where UI, text, or search behavior changed.
- [ ] Contains zero host PII (personal paths, usernames, machine names, tokens, secrets) and preserves MIT attribution to `gelenmedya/rustyfiles`.

## Not Tested / Known Limitations

<!-- Honestly note anything you could not run locally (e.g., Linux build, Windows N/KN check, or specific hardware path). -->
