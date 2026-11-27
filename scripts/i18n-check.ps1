# Verifies that the EN and TR message tables stay in step.
# CLI messages are generated from one macro; the GUI uses exhaustive matches.
# Any mismatch between the two language arms is a gate failure.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$files = @(
    (Join-Path $root 'whymycmd-cli\src\messages.rs'),
    (Join-Path $root 'whymycmd-gui\src\i18n.rs')
)
$failed = $false
foreach ($file in $files) {
    if (-not (Test-Path $file)) {
        Write-Error "missing message table: $file"
        $failed = $true
        continue
    }
    $text = Get-Content -Raw -LiteralPath $file
    $en = ([regex]::Matches($text, 'Language::En')).Count
    $tr = ([regex]::Matches($text, 'Language::Tr')).Count
    if ($en -eq 0 -or $tr -eq 0 -or $en -ne $tr) {
        Write-Error "language arm mismatch in $file (En=$en, Tr=$tr)"
        $failed = $true
    } else {
        Write-Host "ok: $file (En=$en, Tr=$tr)"
    }
    if ($text.Contains([char]0xFEFF)) {
        Write-Error "BOM found in $file"
        $failed = $true
    }
}
if ($failed) { exit 1 }
Write-Host 'i18n parity gate passed'
