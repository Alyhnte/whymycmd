# Cross-platform plan

## Current support

| Layer | Windows | macOS | Linux |
|---|---|---|---|
| `core`, `store`, `why`, `rules`, `app` | yes | portable Rust | portable Rust |
| `cli`, `gui` (egui) | yes | yes | yes |
| `capture` (ETW / black box) | yes | graceful `SourceDisabled` | graceful `SourceDisabled` |
| `forensic` (EVTX, Prefetch, registry) | yes | offline EVTX import | offline EVTX import |
| `system`, `service`, `ipc` | yes | stub | stub |

Windows is the only platform with live process-launch capture today. Other
platforms can still query stored data and import offline evidence.

## Planned work

### v0.3.0 — package and run everywhere

- Complete `#[cfg(not(windows))]` adapters so every crate compiles for
  `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`
  and `aarch64-unknown-linux-gnu`.
- Install files in the release package:
  - Windows: `install.ps1` plus a zip; optional MSI and winget manifest.
  - macOS: `install.sh` and a `.pkg` with a LaunchAgent for the optional service.
  - Linux: `install.sh`, `.deb`, `.rpm` and an AppImage.
- Unified `install`/`uninstall` commands reading the platform package paths.
- Release workflow matrix building all targets with SHA-256 side files.

### v0.4.0 — real non-Windows sources

- macOS: Endpoint Security process events and Unified Log import.
- Linux: eBPF/auditd/netlink process creation events.
- Shared attribution, risk and rule engine across all sources.

## Constraint

No feature may silently claim coverage it cannot provide. On a platform
without a source, `doctor` reports `missing` and `why` marks the answer as
reconstructed.
