# Shared contracts — `whymycmd-core`

Every lane builds against these types. Do not change the core crate; if something is missing,
report it to the build agent instead of editing another crate. All public structs derive
`Debug, Clone, Serialize, Deserialize` with `#[serde(rename_all = "camelCase")]`. Times are Unix
**milliseconds** (`type Ms = i64`).

## Enums

```rust
EvidenceKind { Etw, BlackBox, Wmi, Sysmon, SecurityLog, ScriptBlockLog, TaskLog,
               WmiActivityLog, Prefetch, Bam, AmCache, UserAssist, LiveSnapshot, PowerLog }
EvidenceSet(u32)  // bit flags; FromIterator<EvidenceKind>, contains(), iter()
Confidence { Inferred, High, Certain }        // Ord: Inferred < High < Certain
WindowVisibility { Unknown, Visible, Hidden, Embedded }
SignatureStatus { Unknown, Unsigned, Valid, Invalid, Expired }
LaunchKind { Unknown, UserShell, ScheduledTask, RunKey, StartupFolder, Service,
             WmiSubscription, Installer, OfficeMacro, BrowserOrDownload,
             ImageFileExecutionOptions, ActiveSetup, LogonScript, Terminal,
             DeveloperTool, SystemComponent, RemoteAccess, WinlogonHook, ComServer }
RuleAction { Allow, Log, Notify, Hide, Suspend, Kill, KillTree }
Language { En, Tr }
CheckState { Ok, Degraded, Missing, Unknown }
WatchKind { Window, Service, BlackBox }
ExportFormat { Csv, Jsonl, Report, Markdown, Ecs, JsonLd }
TraitKind { EncodedCommand, HiddenWindow, PolicyBypass, Download, ScriptFile,
            SelfDeleting, LolBin, SuspiciousPath }
```

`EvidenceKind` also has `as_str()` / `from_str()` using lowerCamelCase strings.

## Structs

```rust
SignatureInfo { status: SignatureStatus, publisher: Option<String>, thumbprint: Option<String> }

FieldEvidence { field: String, from: EvidenceKind, confidence: Confidence }

RiskFactor { key: String, weight: i16, detail: String }
Verdict { Calm, Warn, Alert }        // thresholds 40 / 70
RiskAssessment { score: u8, factors: Vec<RiskFactor>, verdict: Verdict }

LaunchAttribution {
  kind: LaunchKind, name: Option<String>, location: Option<String>,
  confidence: Confidence, found_via: Option<EvidenceKind>, sentence_key: String
}

AncestorLink {
  pid: u32, image_name: String, image_path: Option<String>,
  command_line: Option<String>, start_time: Option<Ms>, exit_time: Option<Ms>,
  alive: bool, signature: SignatureStatus
}

DecodedCommand {
  unwrapped: Option<String>, script: Option<String>,
  traits: Vec<TraitKind>, from: EvidenceKind
}

NetworkTouch { protocol: String, destination: String, resolved: Option<String>, at: Ms }
HistoryEntry { last_run: Option<Ms>, count: Option<u32>, runs: Vec<Ms> }
AmCacheEntry { first_seen: Option<Ms>, sha1: Option<String> }
ExecutionHistory {
  prefetch: Option<HistoryEntry>, bam: Option<Ms>,
  user_assist: Option<HistoryEntry>, amcache: Option<AmCacheEntry>
}

ProcEvent {
  id: Option<i64>, pid: u32, parent_pid: u32, start_key: Option<u64>,
  start_time: Ms, exit_time: Option<Ms>, exit_code: Option<u32>,
  image_name: String, image_path: Option<String>, command_line: Option<String>,
  working_dir: Option<String>, user_name: Option<String>, user_sid: Option<String>,
  session_id: u32, elevated: bool, integrity: Option<String>,
  parent_image_name: Option<String>, parent_command_line: Option<String>,
  window: WindowVisibility, signature: SignatureInfo,
  sources: EvidenceSet, confidence: Confidence,
  attribution: Option<LaunchAttribution>, risk: RiskAssessment,
  chain: Vec<AncestorLink>, decoded: Option<DecodedCommand>, sha256: Option<String>,
  network: Vec<NetworkTouch>, history: ExecutionHistory,
  evidence: Vec<FieldEvidence>, partial: Vec<String>
}
```

`ProcEvent` methods: `is_console_host() -> bool`, `lifetime_ms() -> Option<i64>`,
`identity_key() -> (u32, Ms, String)`, `mark(field, from, confidence)`,
`merge_field(&mut self, other)` (stronger evidence wins), `Builder` with `new(pid, image, start)`.
Console host set: `cmd.exe, powershell.exe, pwsh.exe, wt.exe, wscript.exe, cscript.exe,
mshta.exe, bash.exe, wsl.exe, sh.exe` (not conhost).

```rust
EventFilter { from: Option<Ms>, to: Option<Ms>, console_only: bool, hidden_only: bool,
              unsigned_only: bool, min_risk: Option<u8>, text: Option<String>,
              limit: usize }   // default limit 100, clamped 1..=100_000

Settings { language: Option<Language>, retention_days: u32, max_db_mb: u32,
           notifications: bool, blackbox_size_mb: u32 } // 30 / 256 / true / 64

Paths { root: PathBuf, database: PathBuf, rules: PathBuf, settings: PathBuf,
        log: PathBuf, exports: PathBuf, blackbox_trace: PathBuf,
        blackbox_system_trace: PathBuf, setup_journal: PathBuf }
Paths::resolve() -> Result<Paths>   // WHYMYCMD_HOME > ProgramData > LOCALAPPDATA
Paths::with_root(root) -> Result<Paths> // test helper, validates the same rules
Paths::is_safe_root(path) -> bool   // refuse drive roots, profile roots, reparse points

DoctorCheck { name: String, state: CheckState, detail: String }

CoverageSpan { kind: WatchKind, started: Ms, ended: Ms }
PowerSpan { started: Ms, ended: Ms }
CoverageReport { spans: Vec<CoverageSpan>, watched_ms: i64, machine_up_ms: i64,
                 share: f64, blind_while_up: Vec<CoverageSpan>,
                 blind_while_off: Vec<CoverageSpan>, uncertain: Vec<String> }

StopFlag // Arc<AtomicBool>: new(), is_set(), set(), clone()
```

## Error and exit codes

```rust
enum Error { Io, Sql, Json, Windows(String), Config(String), Elevated,
             SourceDisabled(String), NotFound, InvalidInput(String),
             Timeout, Partial(String) }
type Result<T> = std::result::Result<T, Error>;
```

`Error::exit_code()`: `0` success, `2` Elevated, `3` SourceDisabled, `4` NotFound/InvalidInput
with no match, `1` everything else. `Partial` is never an error — it is recorded in
`ProcEvent.partial`.

## Ports (traits)

```rust
trait EventSink: Send + Sync { fn accept(&self, event: ProcEvent) -> Result<()>; }
trait ProcessSource: Send + Sync {
  fn kind(&self) -> EvidenceKind;
  fn is_lossless(&self) -> bool;
  fn run(&self, sink: &dyn EventSink, stop: &StopFlag) -> Result<()>;
}
trait SettingsStore: Send + Sync {
  fn load(&self) -> Result<Settings>;
  fn save(&self, settings: &Settings) -> Result<()>;
}
```

## Off-limits to lane agents

Root `Cargo.toml`, `Cargo.lock`, `whymycmd-core/**`, other lanes' crates, root docs.
Work only inside your assigned crate directory in your private workspace copy.
