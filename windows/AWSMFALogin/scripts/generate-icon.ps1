<#
.SYNOPSIS
    Convert AppResources/AppIconSource.png into a multi-resolution AppIcon.ico.

.DESCRIPTION
    Pure PowerShell + System.Drawing.Common implementation so the build does not
    depend on ImageMagick or any external tool. Skips work when the .ico is
    already up to date relative to the .png.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir  = Split-Path -Parent $ScriptDir
$SrcPng      = Join-Path $ProjectDir 'AppResources\AppIconSource.png'
$DstIco      = Join-Path $ProjectDir 'AppResources\AppIcon.ico'

if (-not (Test-Path $SrcPng)) {
    throw "Missing icon source: $SrcPng"
}

if ((Test-Path $DstIco) -and ((Get-Item $DstIco).LastWriteTimeUtc -ge (Get-Item $SrcPng).LastWriteTimeUtc)) {
    Write-Host "AppIcon.ico is up to date."
    return
}

Add-Type -AssemblyName System.Drawing

$sizes = 16, 24, 32, 48, 64, 128, 256

$src = [System.Drawing.Image]::FromFile($SrcPng)
try {
    $images = New-Object System.Collections.Generic.List[byte[]]
    foreach ($size in $sizes) {
        $bmp = New-Object System.Drawing.Bitmap $size, $size
        try {
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            try {
                $g.InterpolationMode  = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
                $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
                $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
                $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
                $g.Clear([System.Drawing.Color]::Transparent)
                $g.DrawImage($src, 0, 0, $size, $size)
            } finally {
                $g.Dispose()
            }
            $ms = New-Object System.IO.MemoryStream
            try {
                $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
                $images.Add($ms.ToArray())
            } finally {
                $ms.Dispose()
            }
        } finally {
            $bmp.Dispose()
        }
    }
} finally {
    $src.Dispose()
}

# ICO header (6 bytes) + ICONDIRENTRY (16 bytes) per image, then PNG payloads.
$out = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter $out
try {
    $writer.Write([uint16] 0)            # Reserved
    $writer.Write([uint16] 1)            # Type: 1 = icon
    $writer.Write([uint16] $images.Count)

    $offset = 6 + (16 * $images.Count)
    for ($i = 0; $i -lt $images.Count; $i++) {
        $size  = $sizes[$i]
        $bytes = $images[$i].Length
        # Width/Height: 0 means 256.
        $w = if ($size -ge 256) { 0 } else { $size }
        $h = if ($size -ge 256) { 0 } else { $size }
        $writer.Write([byte] $w)
        $writer.Write([byte] $h)
        $writer.Write([byte] 0)          # Color count
        $writer.Write([byte] 0)          # Reserved
        $writer.Write([uint16] 1)        # Color planes
        $writer.Write([uint16] 32)       # Bits per pixel
        $writer.Write([uint32] $bytes)   # Bytes in resource
        $writer.Write([uint32] $offset)  # Offset in file
        $offset += $bytes
    }

    foreach ($payload in $images) {
        $writer.Write($payload, 0, $payload.Length)
    }

    [System.IO.File]::WriteAllBytes($DstIco, $out.ToArray())
} finally {
    $writer.Dispose()
}

Write-Host "Generated: $DstIco"
