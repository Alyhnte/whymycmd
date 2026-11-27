# Creates a few short-lived console launches for manual scenario testing.
# Never enables sources or changes machine settings.
param(
    [int]$Count = 5,
    [string]$Home = (Join-Path $env:TEMP 'whymycmd-scenario')
)
$ErrorActionPreference = 'Stop'
$env:WHYMYCMD_HOME = $Home
$root = Split-Path -Parent $PSScriptRoot
$cli = Join-Path $root 'target\release\whymycmd-cli.exe'
if (-not (Test-Path $cli)) { $cli = Join-Path $root 'target\debug\whymycmd-cli.exe' }
if (-not (Test-Path $cli)) { throw 'build whymycmd-cli first' }
& $cli doctor --json | Out-Null
for ($i = 0; $i -lt $Count; $i++) {
    & cmd.exe /c "echo whymycmd scenario $i"
    Start-Sleep -Milliseconds 120
}
Write-Host "generated $Count console launches under $Home"
