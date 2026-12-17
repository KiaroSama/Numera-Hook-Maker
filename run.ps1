# Numera Hook Maker launcher.
# Runs the unified Rust binary in the CURRENT terminal window, preserving the
# launcher experience while delegating all commands to bin\Numera Hook Maker.exe.
#
# It deliberately does NOT spawn a new window. On Windows 11 the terminal that
# hosts a double-clicked script is chosen by the OS "Default terminal
# application" setting - set that to Windows Terminal once (Settings > Privacy &
# security > For developers, or Windows Terminal > Settings) and double-clicking
# opens here in Windows Terminal automatically. Relaunching into wt.exe from here
# would only ever produce a second window, which is exactly what we avoid.

param(
    [Parameter(ValueFromRemainingArguments = $true)]
    $ScriptArgs
)

$ErrorActionPreference = 'Stop'

$scriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
}
elseif ($PSCommandPath) {
    Split-Path -Parent $PSCommandPath
}
else {
    $null
}

if (-not $scriptDir -or -not (Test-Path -LiteralPath $scriptDir)) {
    Write-Host 'run.ps1 could not determine its own directory. Run it as a file (not piped into PowerShell).' -ForegroundColor Red
    exit 1
}

$binaryPath = Join-Path $scriptDir 'bin\Numera Hook Maker.exe'
if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
    Write-Host "The Numera Hook Maker binary was not found. Expected at: $binaryPath" -ForegroundColor Red
    exit 1
}

if ($ScriptArgs -and $ScriptArgs.Count -gt 0) {
    & $binaryPath @ScriptArgs
}
else {
    & $binaryPath wizard --tool-root $scriptDir
}

$exitCode = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } else { 0 }
exit $exitCode
