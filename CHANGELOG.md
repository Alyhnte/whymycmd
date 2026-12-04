# Changelog

All notable changes to this project are documented here. Release notes on GitHub
mirror these sections.

## v0.3.3

Release provenance fix.

- Added the `attestations: write` permission required by
  `actions/attest-build-provenance@v2` to persist build attestations.

## v0.3.2

CI and release workflow fixes.

- Facade integration tests now create their temporary directory in the system
  temp location instead of a developer-specific path, so they run on any
  machine.
- Added the missing v0.3.1 section to CHANGELOG.md so the release workflow can
  extract release notes from every tagged version.

## v0.3.1

Release metadata maintenance.

- Full release descriptions for v0.1.0, v0.2.0 and v0.3.0 published on GitHub.
- CHANGELOG.md now carries complete notes for every version.
- Release workflow extracts the matching CHANGELOG section into the GitHub
  release body automatically on future tags.
- Facade integration tests now use the runner's system temp directory instead
  of a developer-specific path.

## v0.3.0

GUI received a full design-system upgrade while staying on egui.

- Three runtime-switchable palettes: Midnight, Slate and Light.
- Reusable UI components: cards, badges, metric tiles, bar charts, empty states
  and an animated live indicator (`whymycmd-gui/src/style.rs`).
- Our own icon is embedded as a texture in the window title and used by the
  system-tray icon; clicking the tray restores the window.
- Launches and Stats pages now open with summary tiles; risk/confidence are
  shown as coloured chips; the detail pane has a dedicated risk header.
- Typography, spacing and side-navigation styling were refreshed.
- Verified with a real window screenshot and the full test suite.

## v0.2.0

Real-world validation and security/robustness fixes.

- Added a real, administrator-gated live ETW test
  (`scripts/real-capture-test.ps1`): launches marked processes and asserts they
  were both observed through ETW and persisted to SQLite.
- Fixed `OpenTraceW` for real-time sessions: use `LoggerName` and a NULL
  `LogFileName` (Win32 error 123 is now reported with detail).
- Fixed the decoder for `Microsoft-Windows-Kernel-Process` v4 payloads, where
  `ImageName` is NUL-terminated UTF-16 rather than length-prefixed. v0–v3
  layouts, exit codes and real start keys are handled too.
- Added `watch --for <span>` so capture sessions can be bounded for unattended
  tests.
- Added a custom tray icon generated from our own artwork (`scripts/make-icon.py`)
  and a `tray-icon` integration with the egui loop.
- Added SemVer rules (`VERSIONING.md`), versioned changelog, real load/scenario
  scripts, and an English, release-focused README.
- Release workflow now publishes only the version string as the release name.

## v0.1.0

Initial clean-room Rust workspace.

- Twelve crates: `core` contracts; `store` (SQLite, migrations, retention,
  coverage ledger, CSV/JSONL/report/ECS/JSON-LD export); `capture` (live ETW,
  WMI fallback, circular black box); `forensic` (EVTX, Prefetch, BAM,
  UserAssist, AmCache, power history); `why` (command-line decoding, PID-reuse
  safe process tree, attribution, risk scoring, ATT&CK map); `rules` (matcher,
  backtest, guard, trusted loading, Sigma import); `system` (process/signature/
  elevation/setup/install); `app` facade; `cli`, `gui`, `ipc`, `service`.
- No copied source code, translations or assets from any reference project;
  MIT licensed.
- Security decisions: validated purge, secure temporary files, hash-bound rule
  handover, restricted service pipe, revocation-aware signatures, fail-closed
  service rules, identity-safe event matching.
- 316 unit, integration and doc tests; CI gates for format, clippy and i18n
  parity.
