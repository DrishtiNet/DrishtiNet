# [INPUT]: Receives a PyInstaller one-directory build and an ICO on native Windows x64.
# [OUTPUT]: Stages the complete engine runtime and Windows icon for Tauri.
# [POS]: Validates and renames the staged Windows resources before Tauri bundling.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $BuildDirectory,
    [Parameter(Mandatory = $true)] [string] $IconPath
)

$ErrorActionPreference = 'Stop'

function Get-FileSystemPath([string] $Path) {
    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
        $Path, [ref] $provider, [ref] $drive
    )
    if ($provider.Name -ne 'FileSystem') {
        throw "Expected a filesystem path: $Path"
    }
    [IO.Path]::GetFullPath($resolved)
}

function Get-CheckedAttributes([string] $Path) {
    try {
        $attributes = [IO.File]::GetAttributes($Path)
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        return
    }
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Reparse points are not allowed: $Path"
    }
    $attributes
}

function Get-CheckedPathAttributes([string] $Path) {
    $parent = [IO.Path]::GetDirectoryName($Path)
    if ($parent) {
        $parentAttributes = Get-CheckedPathAttributes $parent
        if ($null -eq $parentAttributes) {
            return
        }
        if (-not ($parentAttributes -band [IO.FileAttributes]::Directory)) {
            throw "Expected a parent directory: $parent"
        }
    }
    Get-CheckedAttributes $Path
}

function Get-CheckedTree([string] $Directory) {
    foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($Directory)) {
        $attributes = Get-CheckedAttributes $path
        if ($null -eq $attributes) {
            throw "Directory entry disappeared: $path"
        }
        $isDirectory = [bool] ($attributes -band [IO.FileAttributes]::Directory)
        [pscustomobject] @{ Path = $path; IsDirectory = $isDirectory }
        if ($isDirectory) {
            Get-CheckedTree $path
        }
    }
}

function Test-WithinPath([string] $Path, [string] $Directory) {
    $comparison = [StringComparison]::OrdinalIgnoreCase
    $prefix = $Directory.TrimEnd('\') + '\'
    $Path.Equals($Directory, $comparison) -or $Path.StartsWith($prefix, $comparison)
}

function Assert-X64Engine([string] $Path) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        $stream = $reader.BaseStream
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) {
            throw "Expected a PE executable: $Path"
        }
        $stream.Position = 0x3C
        $peOffset = $reader.ReadInt32()
        if ($peOffset -lt 64 -or $peOffset -gt ($stream.Length - 26)) {
            throw "Invalid PE header offset: $Path"
        }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "Expected an x64 PE executable: $Path"
        }
        $sections = $reader.ReadUInt16()
        $stream.Position = $peOffset + 20
        $optionalSize = $reader.ReadUInt16()
        $characteristics = $reader.ReadUInt16()
        $headersEnd = $peOffset + 24 + $optionalSize + 40 * $sections
        if ($sections -eq 0 -or $optionalSize -lt 112 -or $headersEnd -gt $stream.Length -or
            -not ($characteristics -band 0x0002) -or ($characteristics -band 0x2000) -or
            $reader.ReadUInt16() -ne 0x020B) {
            throw "Invalid x64 PE executable header: $Path"
        }
    } finally {
        $reader.Dispose()
    }
}

function Assert-Runtime([string] $Directory) {
    $internal = [IO.Path]::Combine($Directory, '_internal')
    if (-not [IO.Directory]::Exists($internal)) {
        throw 'The build must contain an _internal directory.'
    }
    Assert-X64Engine ([IO.Path]::Combine($Directory, 'drishtinet-engine.exe'))

    $requiredFiles = @(
        'ml_engine\checkpoints\baseline_weights.pt'
        'test_data\benign_traffic.csv'
        'base_library.zip'
        'torch\lib\c10.dll'
        'torch\lib\torch_cpu.dll'
        'torch_geometric\nn\conv\gat_conv.py'
    )
    foreach ($relativePath in $requiredFiles) {
        $file = [IO.FileInfo]::new([IO.Path]::Combine($internal, $relativePath))
        if (-not $file.Exists -or $file.Length -eq 0) {
            throw "Missing or empty runtime file: $($file.FullName)"
        }
    }

    # Select-Object can stop lazy enumeration with a directory handle open across the rename.
    $pythonDll = [IO.Directory]::GetFiles($internal, 'python3*.dll') |
        Where-Object { [IO.Path]::GetFileName($_) -match '^python3\d+t?\.dll$' } |
        Select-Object -First 1
    if (-not $pythonDll -or [IO.FileInfo]::new($pythonDll).Length -eq 0) {
        throw 'The runtime is missing the versioned Python DLL.'
    }
    $operators = [IO.Path]::Combine($internal, 'torch_geometric\nn\conv')
    $template = [IO.Directory]::GetFiles($operators, '*.jinja') | Select-Object -First 1
    if (-not $template -or [IO.FileInfo]::new($template).Length -eq 0) {
        throw 'The runtime is missing the PyG operator templates.'
    }
}

function Assert-Icon([string] $Path) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        $length = $reader.BaseStream.Length
        if ($length -lt 22 -or $reader.ReadUInt16() -ne 0 -or $reader.ReadUInt16() -ne 1) {
            throw "Expected a Windows ICO file: $Path"
        }
        $images = $reader.ReadUInt16()
        if ($images -eq 0 -or 6 + 16 * $images -ge $length) {
            throw "Invalid ICO image directory: $Path"
        }
    } finally {
        $reader.Dispose()
    }
}

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'Run with 64-bit PowerShell on a native Windows x64 host.'
}
$processors = @(Get-CimInstance -ClassName Win32_Processor -Property Architecture)
if ($processors.Count -eq 0 -or ($processors | Where-Object { $_.Architecture -ne 9 })) {
    throw 'Run with 64-bit PowerShell on a native Windows x64 host.'
}

$dist = Get-FileSystemPath $BuildDirectory
$icon = Get-FileSystemPath $IconPath
$tauri = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..\..\frontend\src-tauri'))
$binaries = [IO.Path]::Combine($tauri, 'binaries')
$runtime = [IO.Path]::Combine($binaries, 'runtime')
$windowsIcon = [IO.Path]::Combine($binaries, 'windows-icon.ico')

if (-not ((Get-CheckedPathAttributes $dist) -band [IO.FileAttributes]::Directory)) {
    throw "Expected a PyInstaller build directory: $dist"
}
$iconAttributes = Get-CheckedPathAttributes $icon
if ($null -eq $iconAttributes -or ($iconAttributes -band [IO.FileAttributes]::Directory) -or
    [IO.Path]::GetExtension($icon) -ne '.ico') {
    throw "Expected an existing .ico file: $icon"
}
if (-not ((Get-CheckedPathAttributes $tauri) -band [IO.FileAttributes]::Directory)) {
    throw "Expected the Tauri directory: $tauri"
}
if ((Test-WithinPath $dist $runtime) -or (Test-WithinPath $runtime $dist) -or
    (Test-WithinPath $icon $runtime) -or (Test-WithinPath $icon $windowsIcon)) {
    throw 'The build and icon inputs must be separate from the staged outputs.'
}

$entries = @(Get-CheckedTree $dist)

$work = [IO.Path]::Combine($tauri, '.sidecar-stage-' + [Guid]::NewGuid().ToString('N'))
$stagedRuntime = [IO.Path]::Combine($work, 'runtime')
$stagedIcon = [IO.Path]::Combine($work, 'windows-icon.ico')
$previousRuntime = [IO.Path]::Combine($work, 'previous-runtime')
$previousIcon = [IO.Path]::Combine($work, 'previous-icon.ico')
$lockPath = [IO.Path]::Combine($tauri, '.sidecar-stage-windows.lock')
$stageLock = $null
$runtimeMoved = $false
$iconMoved = $false
$iconInstalled = $false
$keepWork = $false

try {
    [void] [IO.Directory]::CreateDirectory($stagedRuntime)
    $prefixLength = $dist.TrimEnd('\').Length + 1
    foreach ($entry in $entries) {
        $destination = [IO.Path]::Combine($stagedRuntime, $entry.Path.Substring($prefixLength))
        if ($entry.IsDirectory) {
            [void] [IO.Directory]::CreateDirectory($destination)
        } else {
            [IO.File]::Copy($entry.Path, $destination)
        }
    }
    [IO.File]::Copy($icon, $stagedIcon)
    Assert-Runtime $stagedRuntime
    Assert-Icon $stagedIcon

    $stageLock = [IO.FileStream]::new(
        $lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
        [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose
    )
    $runtimeAttributes = Get-CheckedPathAttributes $runtime
    if ($null -ne $runtimeAttributes) {
        if (-not ($runtimeAttributes -band [IO.FileAttributes]::Directory)) {
            throw "Expected a runtime directory: $runtime"
        }
        Get-CheckedTree $runtime | Out-Null
    }
    $iconAttributes = Get-CheckedPathAttributes $windowsIcon
    if ($iconAttributes -band [IO.FileAttributes]::Directory) {
        throw "Expected an icon file: $windowsIcon"
    }
    [void] [IO.Directory]::CreateDirectory($binaries)

    if ($null -ne $iconAttributes) {
        [IO.File]::Move($windowsIcon, $previousIcon)
        $iconMoved = $true
    }
    [IO.File]::Move($stagedIcon, $windowsIcon)
    $iconInstalled = $true
    if ($null -ne $runtimeAttributes) {
        [IO.Directory]::Move($runtime, $previousRuntime)
        $runtimeMoved = $true
    }
    [IO.Directory]::Move($stagedRuntime, $runtime)
} catch {
    $stageError = $_
    $rollbackErrors = @()
    try {
        if ($runtimeMoved) {
            [IO.Directory]::Move($previousRuntime, $runtime)
        }
    } catch {
        $rollbackErrors += $_
    }
    try {
        if ($iconInstalled) {
            [IO.File]::Move($windowsIcon, $stagedIcon)
        }
        if ($iconMoved) {
            [IO.File]::Move($previousIcon, $windowsIcon)
        }
    } catch {
        $rollbackErrors += $_
    }
    if ($rollbackErrors.Count -gt 0) {
        $keepWork = $true
        throw "Staging failed. Rollback failed and recovery files remain in '$work'. $stageError $rollbackErrors"
    }
    throw $stageError
} finally {
    if ($null -ne $stageLock) {
        $stageLock.Dispose()
    }
    if (-not $keepWork -and [IO.Directory]::Exists($work)) {
        try {
            Remove-Item -LiteralPath $work -Recurse -Force
        } catch {
            Write-Warning "Could not delete staging files in '$work'. $_"
        }
    }
}
