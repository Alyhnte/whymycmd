# Real capture test (replaces the old synthetic scenario generator).
# Requires administrator rights; launches marked processes and verifies ETW capture.
param(
    [int]$WatchSeconds = 10,
    [string]$Cli = (Join-Path $PSScriptRoot '..\target\release\whymycmd-cli.exe')
)
& (Join-Path $PSScriptRoot 'real-capture-test.ps1') -Cli $Cli -WatchSeconds $WatchSeconds
exit $LASTEXITCODE
