<#
.SYNOPSIS
    Build the AWS MFA Login executable and wrap it in an Inno Setup installer.

.DESCRIPTION
    1. Calls scripts\build-app.ps1 to produce dist\AWSMFALogin.exe.
    2. Invokes Inno Setup's ISCC.exe (if installed) on installer\AWSMFALogin.iss
       to produce dist\AWSMFALogin-Setup.exe.

    Inno Setup is free and can be installed from https://jrsoftware.org/isinfo.php
    (winget install JRSoftware.InnoSetup also works).

.PARAMETER InnoSetupCompiler
    Optional explicit path to ISCC.exe. If omitted, tries the default install
    locations and falls back to PATH.
#>

[CmdletBinding()]
param(
    [string] $InnoSetupCompiler
)

$ErrorActionPreference = 'Stop'

$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir  = Split-Path -Parent $ScriptDir
$IssPath     = Join-Path $ProjectDir 'installer\AWSMFALogin.iss'

& (Join-Path $ScriptDir 'build-app.ps1')

if (-not (Test-Path $IssPath)) {
    throw "Missing Inno Setup script: $IssPath"
}

if (-not $InnoSetupCompiler) {
    $candidates = @(
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 5\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 5\ISCC.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $InnoSetupCompiler = $c; break }
    }
    if (-not $InnoSetupCompiler) {
        $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($cmd) { $InnoSetupCompiler = $cmd.Source }
    }
}

if (-not $InnoSetupCompiler -or -not (Test-Path $InnoSetupCompiler)) {
    Write-Warning "ISCC.exe (Inno Setup compiler) was not found."
    Write-Warning "Install it from https://jrsoftware.org/isinfo.php (or 'winget install JRSoftware.InnoSetup')."
    Write-Warning "You can still distribute dist\AWSMFALogin.exe directly — it is fully self-contained."
    return
}

Write-Host "==> ISCC $IssPath"
& $InnoSetupCompiler $IssPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC failed with exit code $LASTEXITCODE"
}

$DistDir = Join-Path $ProjectDir 'dist'
$Setup   = Join-Path $DistDir 'AWSMFALogin-Setup.exe'
if (Test-Path $Setup) {
    Write-Host ""
    Write-Host "Built installer: $Setup"
}
