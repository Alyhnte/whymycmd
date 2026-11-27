# Measures query/export latency after a bounded burst of short-lived processes.
param(
    [int]$Launches = 200,
    [string]$Home = (Join-Path $env:TEMP 'whymycmd-load')
)
$ErrorActionPreference = 'Stop'
$env:WHYMYCMD_HOME = $Home
$root = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $root 'target\release\whymycmd-cli.exe'
if (-not (Test-Path $cli)) { $cli = Join-Path $root 'target\debug\whymycmd-cli.exe' }
if (-not (Test-Path $cli)) { throw 'build whymycmd-cli first' }
$sw = [Diagnostics.Stopwatch]::StartNew()
1..$Launches | ForEach-Object { Start-Process -FilePath cmd.exe -ArgumentList '/c','exit 0' -NoNewWindow -Wait }
$sw.Stop()
Write-Host "launches=$Launches elapsed_ms=$($sw.ElapsedMilliseconds)"
$query = [Diagnostics.Stopwatch]::StartNew()
& $cli list --last 1h --limit 1000 --json | Out-Null
$query.Stop()
Write-Host "list_query_ms=$($query.ElapsedMilliseconds)"
