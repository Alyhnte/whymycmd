# whymycmd — build roadmap

Clean-room Rust reimplementation of the *behaviour* of a Windows "why did that console open?"
forensic companion. No source code, translations, branding or assets are copied from the
reference project. Public documentation of the behaviour and the Windows platform APIs are the
only inputs. Licensed MIT.

## Ground rules for every round

- Rust only, one Cargo workspace. Windows integration through `windows-rs` (`windows` crate).
- No network calls at runtime, no telemetry, no auto-update.
- Every fact attached to a `ProcEvent` carries its `EvidenceKind` and a `Confidence`.
- Every command supports `--json` (stable English keys) and `--lang en|tr`.
- Exit codes: `0` ok, `2` needs elevation, `3` required source disabled, `4` no match.
- Crates are the unit of parallel work: an agent owns **only** its crate directory.
  Root `Cargo.toml`, `Cargo.lock` and other crates are off-limits to lane agents.
- Round 0 declares every workspace member as a stub so lane agents never edit the manifest.

## Rounds and dependency graph

```
R0 foundation ──► R1 (6 parallel lanes, one crate each) ──► R2 facade ──► R3 (3 parallel lanes)
                                                                              │
                                                                              ▼
                                                       R4 integration, tests, CI, packaging
```

### R0 — Foundation (sequential, blocking)

**Owner:** build agent. **Crates:** workspace root, `whymycmd-core` (full implementation),
stub directories for all other members.

Deliverables:
- Workspace manifest with all members and shared dependency versions.
- `whymycmd-core`: `ProcEvent`, `EvidenceKind`, `Confidence`, `Verdict`, `RiskAssessment`,
  `Attribution`, `ProcNode`, `LaunchCause`, `WindowState`, `RuleAction`, `Language`,
  `whymycmd::Error`/`Result`, path resolution (`WHYMYCMD_HOME` override, elevated vs per-user),
  time helpers, ports traits (`EventSink`, `ProcessSource`, `SettingsStore`), and test builders.
- Repo docs: `README.md` (high level), `LICENSE` (MIT), `CONTRIBUTING.md`, `.gitignore`,
  CI skeleton (`cargo fmt --check`, `cargo clippy`, `cargo test`).
- Tests for core types and path resolution.

**Exit:** `cargo test -p whymycmd-core` and `cargo check --workspace` pass.

### R1 — Independent engines (parallel, 6 agents)

Each agent gets a private copy of the R0 workspace and returns one complete crate directory.

| Lane | Crate | Scope |
|---|---|---|
| A | `whymycmd-store` | SQLite schema/migrations, append/query/search, settings, 30-day/256 MB retention, coverage + power-transition ledger, CSV/JSONL/report exporters **plus Elastic ECS and JSON-LD exporters**, shared-root helpers. |
| B | `whymycmd-capture` | Live ETW process capture, WMI polling fallback, circular black-box AutoLogger (`on/off/status/read`), event normalization into `ProcEvent`. |
| C | `whymycmd-forensic` | Retroactive readers: Security 4688/4689, Sysmon 1/3/11/22, Task Scheduler, PowerShell 4104, Prefetch, BAM, UserAssist, AmCache, execution/power history. |
| D | `whymycmd-why` | Command-line decoder (`-EncodedCommand`, `cmd /c`, script blocks), process tree reconstruction, attribution engine (task/run key/service/WMI/IPE/browser/document/terminal/user), **weighted conflict-aware risk scoring**, MITRE ATT&CK mapping, autostart/task indexes. |
| E | `whymycmd-rules` | Rule model/matcher/backtest, actions (log/notify/hide/suspend/kill/killtree/allow), unkillable critical-process guard, rule file watcher, **Sigma rule import**. |
| F | `whymycmd-system` | Native process APIs, signature/catalog verification, elevation detect/request, audit-policy setup with revert journal, PATH/start-menu install, uninstall/purge, named-pipe transport primitives. |

**Exit:** each crate builds and its unit tests pass in the agent's private copy.

### R2 — Application facade (sequential, blocking)

**Crate:** `whymycmd-app`. One agent wires the R1 crates into use cases:
`doctor`, `sources`, `blackbox`, `why`, `timeline`, `list`, `watch`, `trap`, `tree`, `kill`,
`rules`, `coverage`, `export`, `install`, `uninstall`, `service`. Defines the stable API used by
CLI, GUI and service. Includes fake-source integration tests so it is testable without a real machine.

**Exit:** `cargo test -p whymycmd-app` passes.

### R3 — Front ends (parallel, 3 agents)

| Lane | Crate | Scope |
|---|---|---|
| G | `whymycmd-cli` | `clap` command tree, all R2 use cases, human + JSON formatters, EN/TR message tables, exit-code mapping, console launcher stub. |
| H | `whymycmd-gui` | `eframe`/`egui` window: Timeline, Rules, Stats, Sources, Export pages; tray icon; EN/TR switch; catch-up on open. |
| I | `whymycmd-service` + `whymycmd-ipc` | Windows watchdog service, pipe server/client, live rule enforcement, heartbeat/coverage ledger writes. |

**Exit:** `cargo check -p <crate>` and crate tests pass.

### R4 — Integration and release (sequential)

- Merge all lanes, resolve workspace build, `cargo test --workspace`, `cargo clippy --workspace`,
  `cargo fmt --all -- --check`.
- Scenario generator, i18n parity gate, load test script, release workflow, packaging docs.
- End-to-end smoke on this Windows machine in read-only mode (`doctor`, `why last`, `export`).

## Reference weaknesses to fix (mapped to lanes)

These come from reading the reference implementation; none of its code is reused.

- **Unsafe purge** (`WYMCMD_HOME` may point anywhere) → Lane A/F: validated dedicated home,
  reparse-point refusal, delete only known files, `--purge` requires an explicit marker file.
- **Predictable elevated temp files** (black-box ETL / AmCache hive) → Lane C/F: random names in
  a private directory, `create_new`, reparse-point checks.
- **Swappable rule handover file** → Lane E: pass rule payload over an authenticated pipe or
  verify a hash bound to the elevated request; never trust a world-writable temp file.
- **World-readable watchdog pipe** → Lane I: restrict pipe ACL to admins + service logon session.
- **Signature revocation ignored + stale cache** → Lane F: enable revocation checking where
  possible, cache key includes file hash/mtime/size, mark degraded when offline.
- **Service source binary from user-controlled folder** → Lane F: install only from the known
  install location and verify the file before registering a LocalSystem service.
- **PID-only capture/exit matching** → Lane B/D: match on `(pid, start time/key, image)`,
  reject parents that exited before the child started.
- **Black-box merge collapses same-second PID reuse** → Lane B/C: add image/start-key to key;
  bound stop matching to a time window.
- **Full circular trace copied for range check** → Lane B: read incrementally, no full copy.
- **Device-to-drive assumption** → Lane C: resolve all `\Device\HarddiskVolumeN` mappings.
- **Fragile command-line decoding** → Lane D: proper tokenizer (quotes/escapes/tabs), `=`
  forms, nested `cmd /d /c`, minimum base64 length, provenance for each decoded field.
- **Detected traits not scored; false-positive folders** → Lane D: score bypass/script/self-delete
  traits, downgrade common legitimate folders, drop `unknown_source` unless genuinely suspicious.
- **ATT&CK over-claim** → Lane D: a child of Office/browser alone is *not* "Malicious File";
  require an actual downloaded/macro artifact signal.
- **Silent truncation of EVTX/power reads** → Lane C: report partial results explicitly in
  `ProcEvent`/JSON with a `PartialResult` marker.
- **Hard-coded enum ordinals in SQL** → Lane A: bind enum casts, never literal ordinals.
- **Incomplete CLI positional parsing / inconsistent JSON** → Lane G: strict clap parser,
  one documented versioned JSON schema for every command.
- **No schema versioning** → Lane A: `PRAGMA user_version` + ordered migrations.
- **Untrusted rules file silently disarms service** → Lane E/I: fail loudly with a distinct exit
  code and a visible doctor/coverage warning instead of running with zero rules.

## Feature backlog (folded into the rounds above)

- Sigma-compatible rule import → Lane E.
- Explainable, conflict-aware evidence scoring → Lane D.
- ECS / JSON-LD / SIEM-ready export → Lane A.
- Higher test coverage, deterministic fixtures, injectable clocks/sources, CI gates → R0 + R4.
- Coverage accounting that subtracts machine-off time and admits uncertain logs → Lane A/C.
- Confidence-aware attribution with explicit "inferred" labelling → Lane D.
- Cross-machine offline import of EVTX/ETL fixtures → Lane C.

## Definition of done

A clean-room Rust workspace that builds on Windows, passes its test suite, ships one self-contained
CLI and GUI, and reproduces the reference tool's job: explain what launched a console window,
including launches that happened while the tool was not running.
