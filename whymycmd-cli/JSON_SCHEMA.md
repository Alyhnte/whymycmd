# JSON envelope (whymycmd-cli)

Every command with `--json` writes exactly one JSON object to **stdout**. All
human progress text (including "reading data" and Ctrl+C notices) goes to
**stderr**. Human mode writes tables to stdout and progress to stderr.

`schemaVersion` is `1`. Keys are English and fixed; result objects keep the
camelCase field names of the `whymycmd-app` / `whymycmd-core` `Serialize` types
without renaming.

```json
{
  "schemaVersion": 1,
  "command": "kill",
  "language": "en",
  "ok": true,
  "result": { "pid": 42, "tree": false, "terminated": [42], "skipped": [], "elevatedRequired": false },
  "view": { "observed": 3, "matched": 1, "events": [] },
  "warnings": ["trace truncated"]
}
```

| key | type | notes |
|---|---|---|
| `schemaVersion` | u32 | Always `1`; bump only with a breaking change to these keys. |
| `command` | string | Stable id: `doctor`, `sources.enable`, `sources.status`, `blackbox.read`, `why`, `timeline`, `list`, `watch`, `trap`, `tree`, `kill`, `rules.add`, `coverage`, `export`, `install`, `prune`, `uninstall`, `service.status`, `settings`, `version`, `help`. |
| `language` | string | `en` or `tr`; affects human text only, never keys or result values. |
| `ok` | bool | `true` iff the facade returned `Ok`. |
| `result` | object | Present on success. Typed facade result; `null`/absent on failure. |
| `error` | object | Present on failure: `{code, kind, message}` with English `kind`/`message`. |
| `view` | object | Optional typed extra view; only `watch` uses it (`observed`, `matched`, `events` of `ObservedEvent`). |
| `warnings` | string[] | Partial-read notes copied from the typed result; omitted when empty. |

## Result types by command

| command | `result` type |
|---|---|
| `doctor` | `DoctorResult` |
| `sources enable/disable` | `SourcesChange` |
| `sources status` | `SourcesResult` |
| `blackbox on/off` | `BlackBoxChange` |
| `blackbox status` | `BlackBoxStatusResult` |
| `blackbox read` | `BlackBoxReadResult` |
| `why` | `WhyResult` |
| `timeline` | `TimelineResult` |
| `list` | `ListResult` |
| `watch` | `WatchResult` (+ `view`) |
| `trap` | `TrapCommandResult` (wraps `TrapResult` or `RuleMutation`) |
| `tree` | `TreeResult` |
| `kill` | `KillResult` |
| `rules list/apply` | `RulesResult` |
| `rules add/rm/enable/disable` | `RuleMutation` |
| `rules test` | `RuleTestResult` |
| `coverage` | `CoverageResult` |
| `export` | `ExportResult` |
| `install` | `InstallResult` |
| `prune` | `PruneResult` |
| `uninstall` | `UninstallResult` |
| `service *` | `ServiceResult` |
| `settings` | `SettingsResult` |
| `version` | `VersionResult` |
| `help` | `HelpResult` |

`TrapCommandResult`, `WatchView`, `VersionResult` and `HelpResult` are CLI-owned
wrappers that contain only facade typed values (or static CLI metadata).

## Exit codes

From `whymycmd_core::Error::exit_code()`: `0` success, `2` elevation required,
`3` required source disabled, `4` no match / invalid input / clap parse error,
`1` any other failure. A failed command still writes a JSON envelope on stdout
in JSON mode; the code is also available as `error.code`.

## Spans

`--last`, `--since`, `--for` and `timeline <moment>` accept `90s`, `30m`, `6h`,
`3d`, `1w` or a bare integer meaning hours. Invalid input returns exit code `4`
with `kind: "invalidInput"`.

## Notes

- Value-taking flags never swallow a following flag. A value beginning with
  `-` (for example `--match -enc`) must use `=` form: `--match=-enc`.
- `install` without `--source` copies the known binaries found beside the CLI
  executable. `service start|stop|uninstall` use `sc.exe`; `service install`
  uses `whymycmd_system::install_service` and requires elevation.
- `prune --days/--max-mb` overrides the settings defaults through the store's
  `prune_at`; the facade itself exposes only `prune()` with stored settings.
