# Real load test: live ETW capture under a bounded burst of process starts.
# Requires administrator rights. Measures capture count and query latency.
param(
    [int]$Launches = 40,
    [int]$WatchSeconds = 12,
    [string]$Cli = (Join-Path $PSScriptRoot '..\target\release\whymycmd-cli.exe'),
    [string]$DataHome = (Join-Path $env:TEMP 'whymycmd-load')
)
$ErrorActionPreference = 'Stop'
$current = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($current)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'administrator rights required'
    exit 2
}
if (-not (Test-Path -LiteralPath $Cli)) { throw "build $Cli first" }
New-Item -ItemType Directory -Force -Path $DataHome | Out-Null
$env:WHYMYCMD_HOME = $DataHome
$out = Join-Path $DataHome 'watch.json'
$err = Join-Path $DataHome 'watch.err'
$watch = Start-Process -FilePath $Cli -ArgumentList @('watch','--json','--for',"${WatchSeconds}s") `
    -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
Start-Sleep -Seconds 2
$burst = [Diagnostics.Stopwatch]::StartNew()
1..$Launches | ForEach-Object { & cmd.exe /c "echo whymycmd-load-$_" | Out-Null }
$burst.Stop()
$watch.WaitForExit(30000) | Out-Null
$json = Get-Content -Raw -LiteralPath $out | ConvertFrom-Json
if ($json.ok -ne $true) { Write-Error "watch failed: $($json.error.message)"; exit 1 }
if ($json.result.source -ne 'etw' -or $json.result.events -lt 1) {
    Write-Error "no ETW events captured: $($json.result.events)"
    exit 1
}
$query = [Diagnostics.Stopwatch]::StartNew()
$list = & $Cli list --json --last 10m --limit 5000 | ConvertFrom-Json
$query.Stop()
if ($list.ok -ne $true) { Write-Error 'list query failed'; exit 1 }
Write-Host "launches=$Launches capture_source=$($json.result.source) observed=$($json.result.events)"
Write-Host "burst_ms=$($burst.ElapsedMilliseconds) query_ms=$($query.ElapsedMilliseconds) stored=$($list.result.count)"
if ($list.result.count -lt 1) { exit 1 }
