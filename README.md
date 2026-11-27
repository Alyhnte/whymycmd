# whymycmd

A Windows forensic companion that answers one question: **why did that console
window open?** It combines live process capture with retroactive evidence
(Event Logs, Sysmon, Task Scheduler, Prefetch, BAM, UserAssist, AmCache) and
explains a launch with attributed, confidence-labelled facts — including
launches that happened while the tool was not running.

The project is written in **Rust** as one Cargo workspace:

| Crate | Role |
|---|---|
| `whymycmd-core` | Shared data contracts, evidence/confidence model, ports, paths, exit codes |
| `whymycmd-store` | SQLite storage, migrations, retention, coverage ledger, exporters (incl. ECS/JSON-LD) |
| `whymycmd-capture` | Live ETW capture, WMI fallback, circular black-box recorder |
| `whymycmd-forensic` | EVTX readers, Prefetch/BAM/UserAssist/AmCache, offline import, power history |
| `whymycmd-why` | Command-line decoding, PID-reuse-safe process tree, attribution, risk, ATT&CK map |
| `whymycmd-rules` | Rule engine, backtesting, critical-process guard, Sigma import, trusted loading |
| `whymycmd-system` | Native process APIs, signatures, elevation, setup journal, install/uninstall |
| `whymycmd-app` | Application facade used by all front ends |
| `whymycmd-cli` | Command line, JSON envelope, EN/TR output |
| `whymycmd-gui` | egui window with Launches/Timeline/Rules/Stats/Sources/Export |
| `whymycmd-ipc` / `whymycmd-service` | Opt-in watchdog service with a restricted pipe |

No runtime network calls, no telemetry, no auto-update. Everything is stored
locally; `WHYMYCMD_HOME` redirects all data to a portable folder.

This is a **clean-room** implementation of the *behaviour* described in public
documentation and Windows platform APIs. No source code, translations,
branding or assets were copied from any reference project. MIT licensed.

## Quickstart

```powershell
cargo build --release -p whymycmd-cli -p whymycmd-gui
.\target\release\whymycmd-cli.exe install
whymycmd doctor
whymycmd sources enable       # one-time, elevated, reversible
whymycmd blackbox on          # optional, elevated, no resident process
whymycmd why last
whymycmd                      # open the window
```

## Commands

```
doctor                         what this machine can currently tell you
sources enable|disable|status  opt-in Windows recording (journaled, reversible)
blackbox on|off|status|read    circular AutoLogger recorder with nothing resident
why <pid|last|all>             explain a launch, retroactively when needed
timeline <span|all>            everything around a moment
list [--last 24h] [--console] [--hidden] [--unsigned] [--risk N] [--text S]
watch [--console] [--hidden] [--risk N] [--enforce]
trap [--image X] [--match RE] [--action killtree] [--for 2h] [--once]
tree [pid] / kill <pid> [--tree]
rules list|add|rm|enable|disable|test|apply
coverage --last 7d             watched time vs. blind time while the machine was up
export --since 24h --format csv|jsonl|report|markdown|ecs|jsonld --out FILE
install / uninstall [--purge] / prune [--days N] [--max-mb N]
service install|start|stop|uninstall|status
settings / help / version
```

Every command accepts `--json` and `--lang en|tr`. JSON output is a versioned
envelope on stdout; all human progress text goes to stderr. Exit codes: `0`
ok, `2` elevation required, `3` required source disabled, `4` no match / bad
input, `1` other failure. The stable envelope is documented in
[`whymycmd-cli/JSON_SCHEMA.md`](whymycmd-cli/JSON_SCHEMA.md).

## Honest answers

- Every field carries where it came from and a `confidence` of `inferred`,
  `high` or `certain`. Nothing is invented to fill a gap.
- Truncated EVTX/power reads and unavailable sources are recorded as `partial`
  notes, not hidden.
- Coverage distinguishes machine-up blind time from time the machine was off;
  uncertain power transitions are reported explicitly.
- ATT&CK techniques are only attached to evidence actually in hand.
- The watchdog service refuses to run with an untrusted or empty rules file.

## Verification

```powershell
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
powershell -File scripts/i18n-check.ps1
```

Release packages are built by `.github/workflows/release.yml` with SHA-256
side files and build provenance attestation.

## Docs

- [ROADMAP.md](ROADMAP.md) — rounds, parallel lanes, dependency graph
- [docs/CONTRACTS.md](docs/CONTRACTS.md) — shared crate contracts
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and safety decisions
