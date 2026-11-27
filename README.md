<div align="center">

# whymycmd

**A console window flashed and vanished. whymycmd tells you what opened it — and why.**

[![Windows](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-14e39a?style=flat-square)](https://www.microsoft.com/windows)
[![Rust](https://img.shields.io/badge/built%20with-Rust-ef7d4a?style=flat-square)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-f2c14e?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.3.0-22d3ee?style=flat-square)](VERSIONING.md)

</div>

Task Manager is empty by the time you look. Process Monitor shows *that* something ran,
not *why*. `whymycmd` reconstructs the full story — the parent chain, the scheduled task,
Run key, service or script behind a launch — even when the launch happened while the
tool was not running.

> [!NOTE]
> `whymycmd` is a clean-room implementation. No code, text or assets were copied from
> any reference project. Everything here was written independently from public
> documentation and platform APIs, and is released under the MIT license.

## Why it is useful

- **Retroactive answers** — Windows already records process creation, task launches,
  script blocks, Prefetch, BAM, UserAssist and AmCache. whymycmd merges them into one
  explained event with confidence labels.
- **No background process by default** — live ETW capture while watching, an optional
  `logman`-style circular black box, and an opt-in watchdog service. Nothing runs
  silently in the background.
- **Evidence, not guesses** — every field carries its source; truncated reads are
  reported as `partial`; ATT&CK techniques appear only when the evidence supports them.
- **Explainable risk** — a 0–100 score that always lists its reasons.
- **Rules with guardrails** — match on image, command line, parent, signer, risk and more.
  Critical processes can never be killed, and the service refuses an untrusted rule file.
- **Portable and private** — one local database, `WHYMYCMD_HOME` to move it anywhere,
  no telemetry, no HTTP client, no auto-update.

## Quickstart

```powershell
cargo build --release -p whymycmd-cli -p whymycmd-gui
.\target\release\whymycmd-cli.exe install
whymycmd doctor                # what this machine can tell you
whymycmd sources enable        # one-time, elevated, fully reversible
whymycmd why last              # the last launch, explained
whymycmd                       # open the window
```

## Commands

```
doctor · sources enable|disable|status · blackbox on|off|status|read
why <pid|last|all> · timeline <moment> · list [--last 24h] [--hidden] [--console]
watch [--for 10s] [--enforce] · trap [--image cmd.exe] [--for 2h] [--action killtree]
tree [pid] · kill <pid> [--tree] · rules list|add|rm|enable|disable|test
coverage --last 7d · export --format csv|jsonl|report|ecs|jsonld --out FILE
install · uninstall --purge · prune · service install|start|stop|status
```

Every command supports `--json` (versioned envelope, English keys) and `--lang en|tr`.
Exit codes: `0` ok, `2` needs administrator, `3` source disabled, `4` no match, `1` error.

## Verified with real capture

`scripts/real-capture-test.ps1` runs as administrator, starts a bounded live ETW session,
launches uniquely named processes, and asserts that the events were both observed and
persisted. It caught and fixed two real decoder bugs during development.

```powershell
cargo build --release -p whymycmd-cli
powershell -ExecutionPolicy Bypass -File scripts/real-capture-test.ps1
```

## Architecture

One Rust workspace, twelve crates. `core` defines the shared evidence model;
`capture`, `forensic`, `why`, `rules`, `store` and `system` are independent engines;
`app` is the facade; `cli`, `gui` (egui) and `service`/`ipc` are front ends.

See [ROADMAP.md](ROADMAP.md), [docs/CONTRACTS.md](docs/CONTRACTS.md),
[docs/SECURITY.md](docs/SECURITY.md) and [docs/CROSS_PLATFORM.md](docs/CROSS_PLATFORM.md).

## Platforms

Windows has full live capture. macOS and Linux run the portable core, CLI, GUI and
offline import; platform-specific capture is planned for v0.4. Packaging files for
all three platforms are scheduled for v0.3.

## License

MIT — see [LICENSE](LICENSE). Versioning rules are in [VERSIONING.md](VERSIONING.md).

<div align="center">If this saved you an hour of guessing, give the repo a ⭐.</div>
