# Security and privacy

## Data

All data stays on the local machine. There is no HTTP client, telemetry,
auto-update or reputation lookup in the workspace. SQLite lives under
`%ProgramData%\whymycmd` when elevated and `%LOCALAPPDATA%\whymycmd` otherwise;
`WHYMYCMD_HOME` overrides this for a portable investigation folder.

## Safety decisions

- **Purge** requires an explicit marker file, validates the configured home
  (no drive/profile roots, no UNC share roots, no reparse points) and deletes
  only known files. It never recursively removes an arbitrary directory.
- **Elevated temporary files** use random names in a private directory with
  `create_new` and reparse-point checks.
- **Rule changes** are passed to the elevated half as a hash-bound byte
  payload, never through a predictable world-writable file.
- **The watchdog pipe** is granted only to Administrators, SYSTEM and the
  service's own logon identity — never to `InteractiveSid`.
- **Service source binary** is accepted only from the verified install
  location; an untrusted or empty rule set makes the service fail loudly.
- **Signatures** use whole-chain revocation checking where available. Offline
  revocation results are reported as degraded, never as Valid.
- **PID reuse** is handled by matching starts and stops on process identity
  (start key / start time / image), and process trees reject parents that had
  already exited before the child started.

## Scope

This tool observes Windows process launches and reads local forensic data.
Reading Security logs, Prefetch, BAM or AmCache may require administrator
rights. Enabling sources, installing the service or purging data are explicit
opt-in actions; every setup change is journaled and reversible.

Report suspected vulnerabilities through GitHub's private vulnerability
reporting rather than a public issue.
