<#
.SYNOPSIS
    Build a single-file, self-contained AWS MFA Login executable for Windows x64.

.DESCRIPTION
    Runs `dotnet publish` with the right flags to produce
    `dist\AWSMFALogin.exe` — a portable executable that does not require the
    .NET runtime to be installed on the target machine.

.PARAMETER Configuration
    Build configuration (default: Release).

.PARAMETER Runtime
    .NET runtime identifier (default: win-x64).

.EXAMPLE
    pwsh -File scripts\build-app.ps1
#>

[CmdletBinding()]
param(
    [string] $Configuration = 'Release',
    [string] $Runtime       = 'win-x64',
    # Set $false to produce a small framework-dependent EXE (~5 MB) that requires the
    # .NET 8 Desktop runtime on the target machine. Default = self-contained (~180 MB).
    [bool]   $SelfContained = $true
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$Csproj    = Join-Path $ProjectDir 'AWSMFALogin.csproj'
$DistDir   = Join-Path $ProjectDir 'dist'

Write-Host "==> Generating EXE icon if missing"
& (Join-Path $ScriptDir 'generate-icon.ps1')

if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
New-Item -ItemType Directory -Path $DistDir | Out-Null

$selfContainedFlag = if ($SelfContained) { 'true' } else { 'false' }

Write-Host "==> dotnet publish ($Configuration, $Runtime, self-contained=$selfContainedFlag)"
# EnableWindowsTargeting=true lets non-Windows hosts also build the Windows-targeted project
# (no-op on Windows). PublishSingleFile + IncludeNativeLibrariesForSelfExtract pack everything
# into a single .exe so end-users do not need to install the .NET runtime.
dotnet publish $Csproj `
    --configuration $Configuration `
    --runtime $Runtime `
    --self-contained $selfContainedFlag `
    -p:EnableWindowsTargeting=true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=embedded `
    --output $DistDir

if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $DistDir 'AWSMFALogin.exe'
if (-not (Test-Path $ExePath)) {
    throw "Expected $ExePath after publish, but it was not produced."
}

Write-Host ""
Write-Host "Built: $ExePath"
Write-Host "Run:   `"$ExePath`""
