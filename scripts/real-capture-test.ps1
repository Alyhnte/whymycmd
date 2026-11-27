# Real live-ETW capture test. Requires administrator rights.
# Starts a bounded watch, launches a uniquely named process, then verifies that
# the tool observed it through ETW and persisted it to SQLite.
param(
    [string]$Cli = (Join-Path $PSScriptRoot '..\target\release\whymycmd-cli.exe'),
    [string]$DataHome = (Join-Path $env:TEMP 'whymycmd-real-capture'),
    [int]$WatchSeconds = 10,
    [string]$Report = (Join-Path $env:TEMP 'whymycmd-real-capture-report.txt')
)
$ErrorActionPreference = 'Stop'
$lines = @()
function Log { param([string]$Text) $script:lines += $Text; Write-Host $Text }
function Finish { param([int]$Code) Set-Content -LiteralPath $Report -Value $lines; exit $Code }

try {
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($current)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Log 'FAIL: administrator rights required'
        Finish 2
    }
    if (-not (Test-Path -LiteralPath $Cli)) { throw "CLI not found: $Cli (build it first)" }
    New-Item -ItemType Directory -Force -Path $DataHome | Out-Null
    $env:WHYMYCMD_HOME = $DataHome
    $marker = 'WHYMYCMD_REAL_' + [guid]::NewGuid().ToString('N')
    # The kernel process provider carries ImageName but no command line, so the
    # marker lives in a uniquely named copy of cmd.exe.
    $markerExe = Join-Path $DataHome "$marker.exe"
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\cmd.exe') -Destination $markerExe -Force
    $stdoutPath = Join-Path $DataHome 'watch.stdout.json'
    $stderrPath = Join-Path $DataHome 'watch.stderr.txt'
    $proc = Start-Process -FilePath $Cli `
        -ArgumentList @('watch', '--json', '--for', "${WatchSeconds}s") `
        -PassThru -NoNewWindow -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath

    Start-Sleep -Seconds 2
    if ($proc.HasExited) { Log "FAIL: watch exited early (code $($proc.ExitCode))"; Finish 1 }
    Log "watch started (pid $($proc.Id)); launching marked processes"
    1..3 | ForEach-Object {
        & $markerExe /c "echo $marker-$_" | Out-Null
        Start-Sleep -Milliseconds 250
    }
    if (-not $proc.WaitForExit(30000)) { $proc.Kill(); Log 'FAIL: watch did not stop after --for deadline'; Finish 1 }
    Log "watch finished (code $($proc.ExitCode))"

    $raw = Get-Content -Raw -LiteralPath $stdoutPath
    $json = $raw | ConvertFrom-Json
    if ($json.ok -ne $true) { Log "FAIL: watch envelope not ok: $raw"; Finish 1 }
    if ($json.result.source -ne 'etw') { Log "FAIL: expected etw source, got $($json.result.source)"; Finish 1 }
    if ($json.result.lossless -ne $true) { Log 'FAIL: expected lossless capture'; Finish 1 }
    $observed = @($json.view.events | Where-Object { $_.event.imagePath -like "*$marker*" })
    if ($observed.Count -lt 1) { Log "FAIL: marker not observed live (events=$($json.result.events))"; Finish 1 }
    Log "PASS: observed $($observed.Count) marked launch(es) through ETW"

    $listRaw = & $Cli list --json --last 10m --limit 1000 2>$null
    $list = $listRaw | ConvertFrom-Json
    $stored = @($list.result.events | Where-Object { $_.imagePath -like "*$marker*" })
    if ($stored.Count -lt 1) { Log "FAIL: marker not present in store: $listRaw"; Finish 1 }
    Log "PASS: $($stored.Count) marked launch(es) persisted in SQLite"
    Log "marker=$marker home=$DataHome"
    Finish 0
} catch {
    Log "FAIL: $($_.Exception.Message)"
    Finish 1
}
