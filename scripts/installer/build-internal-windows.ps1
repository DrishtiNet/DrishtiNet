# [INPUT]: Uses Windows x64 build tools on PATH, a prepared CPython venv and locked sources. Private handoffs also require Git.
# [OUTPUT]: Writes the NSIS setup, SHA-256 and offline WebView2 record together. -PrivateHandoff adds SOURCE-COMMIT.txt.
# [POS]: Freezes the Windows engine and runs its smoke check from the staged runtime before Tauri bundles the tester installer.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)] [string] $PythonBuilder,
    [Parameter(Mandatory = $true, Position = 1)] [string] $OutputDirectory,
    [switch] $PrivateHandoff
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-Native([string] $Program, [string[]] $Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'$Program' exited with code $LASTEXITCODE."
    }
}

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

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'Run with 64-bit PowerShell on a native Windows x64 host.'
}
$processors = @(Get-CimInstance -ClassName Win32_Processor -Property Architecture)
if ($processors.Count -eq 0 -or ($processors | Where-Object { $_.Architecture -ne 9 })) {
    throw 'Run with 64-bit PowerShell on a native Windows x64 host.'
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$frontend = Join-Path $repoRoot 'frontend'
$tauri = Join-Path $frontend 'src-tauri'
$target = 'x86_64-pc-windows-msvc'
$python = Get-FileSystemPath $PythonBuilder
$output = Get-FileSystemPath $OutputDirectory
if (-not (Test-Path -LiteralPath $python -PathType Leaf) -or [IO.Path]::GetExtension($python) -ne '.exe') {
    throw 'Supply the python.exe from a prepared native x64 CPython virtual environment.'
}
if (Test-Path -LiteralPath $output) {
    throw "The output path already exists: $output"
}
$output = $output.TrimEnd('\', '/')
$outputParent = [IO.Path]::GetDirectoryName($output)
if (-not [IO.Directory]::Exists($outputParent)) {
    throw 'The output parent directory must exist.'
}
if ($PrivateHandoff) {
    if ($output.StartsWith('\\') -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($output)).DriveType -eq 'Network') {
        throw 'Choose a private local output directory for the tester handoff.'
    }
    $git = (Get-Command 'git.exe' -CommandType Application -TotalCount 1).Source
    $revisionArgs = @('-C', $repoRoot, 'rev-parse', '--verify', 'HEAD^{commit}')
    $sourceCommit = Invoke-Native $git $revisionArgs
    if ($sourceCommit -isnot [string] -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
        throw 'The private handoff requires a full Git commit ID from the build checkout.'
    }
}

if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64' -or -not $env:VCToolsInstallDir -or
    -not $env:WindowsSdkDir -or -not $env:WindowsSDKVersion) {
    throw 'Use an x64 Visual Studio developer shell with the MSVC C++ build tools and Windows SDK.'
}
Get-Command -Name 'cl.exe', 'link.exe', 'rc.exe', 'node.exe' -CommandType Application | Out-Null
$npm = (Get-Command 'npm.cmd' -CommandType Application -TotalCount 1).Source
$cargo = (Get-Command 'cargo.exe' -CommandType Application -TotalCount 1).Source
$rustc = (Get-Command 'rustc.exe' -CommandType Application -TotalCount 1).Source

$pythonPreflight = @'
import importlib.metadata
import platform
import sys
import sysconfig

if (sys.prefix == sys.base_prefix or platform.python_implementation() != 'CPython'
        or sysconfig.get_platform() != 'win-amd64' or sys.maxsize <= 2**32):
    raise SystemExit('Use a dedicated native Windows x64 CPython virtual environment.')

import PyInstaller
import fastapi
import numpy
import pydantic_settings
import torch
import uvicorn
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from torch_geometric.nn import GATConv

importlib.metadata.distribution('pyinstaller-hooks-contrib')
'@

Push-Location -LiteralPath $frontend
try {
    $rustVersion = Invoke-Native $rustc @('-vV')
    if ($rustVersion -notcontains "host: $target") {
        throw "Use a native $target Rust toolchain."
    }
    $rustTargetLibs = Invoke-Native $rustc @('--print', 'target-libdir', '--target', $target)
    if (-not [IO.Directory]::Exists($rustTargetLibs) -or
        -not (Get-ChildItem -LiteralPath $rustTargetLibs -Filter 'libstd-*.rlib' -File | Select-Object -First 1)) {
        throw "The Rust standard library for $target is missing."
    }
    Invoke-Native $cargo @('tauri', '--version')
    Invoke-Native $python @('-I', '-B', '-c', $pythonPreflight)
    Invoke-Native $npm @('ls', '--all', '--include=dev') | Out-Null
    foreach ($tool in 'tsc.cmd', 'vite.cmd') {
        if (-not (Test-Path -LiteralPath (Join-Path $frontend "node_modules\.bin\$tool") -PathType Leaf)) {
            throw "Missing frontend build tool '$tool'. Prepare frontend dependencies with npm ci --include=dev."
        }
    }
} finally {
    Pop-Location
}

$installerCheck = @'
import os
import struct
import sys

path = sys.argv[1]

def invalid():
    raise SystemExit(f'Expected an NSIS Windows installer: {path}')

with open(path, 'rb') as installer:
    size = os.fstat(installer.fileno()).st_size
    dos = installer.read(64)
    if len(dos) != 64 or dos[:2] != b'MZ':
        invalid()
    pe_offset, = struct.unpack_from('<I', dos, 60)
    if not 64 <= pe_offset <= size - 24:
        invalid()
    installer.seek(pe_offset)
    pe = installer.read(24)
    sections, = struct.unpack_from('<H', pe, 6)
    optional_size, characteristics = struct.unpack_from('<HH', pe, 20)
    section_end = pe_offset + 24 + optional_size + 40 * sections
    if (pe[:4] != b'PE\0\0' or not sections or optional_size < 96
            or characteristics & 0x2002 != 0x0002 or section_end > size):
        invalid()
    if installer.read(2) not in (b'\x0b\x01', b'\x0b\x02'):
        invalid()

    # NSIS appends its firstheader after the PE sections on a 512-byte boundary.
    installer.seek(pe_offset + 24 + optional_size)
    overlay = section_end
    for _ in range(sections):
        raw_size, raw_offset = struct.unpack_from('<II', installer.read(40), 16)
        if raw_size:
            overlay = max(overlay, raw_offset + raw_size)
    installer.seek((overlay + 511) // 512 * 512)
    available = size - installer.tell()
    header = installer.read(28)
    if len(header) != 28 or header[4:20] != b'\xef\xbe\xad\xdeNullsoftInst':
        invalid()
    flags, = struct.unpack_from('<I', header)
    header_size, payload_size = struct.unpack_from('<II', header, 20)
    if flags & ~0x0e or not header_size or not 28 < payload_size <= available:
        invalid()
'@

$scratch = Join-Path $outputParent ('.drishtinet-l09-' + [Guid]::NewGuid().ToString('N'))
$buildLock = $null
$previousPyInstallerConfig = $env:PYINSTALLER_CONFIG_DIR
$previousCargoTarget = $env:CARGO_TARGET_DIR
try {
    # Hold the checkout lock through bundling because Tauri reads the shared staged runtime.
    $buildLock = [IO.FileStream]::new(
        (Join-Path $tauri '.build-internal-windows.lock'), [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose
    )
    [void] [IO.Directory]::CreateDirectory($scratch)
    $dist = Join-Path $scratch 'dist'
    $icons = Join-Path $scratch 'icons'
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $scratch 'pyinstaller-cache'
    $env:CARGO_TARGET_DIR = Join-Path $scratch 'tauri-target'

    Push-Location -LiteralPath $repoRoot
    try {
        Invoke-Native $python @('-I', '-B', '-m', 'PyInstaller', '--noconfirm',
            '--distpath', $dist, '--workpath', (Join-Path $scratch 'pyinstaller'),
            'packaging/engine/drishtinet_engine.spec')
    } finally {
        Pop-Location
    }

    Push-Location -LiteralPath $frontend
    try {
        Invoke-Native $cargo @('tauri', 'icon', (Join-Path $tauri 'icons\icon.png'), '--output', $icons)
        & (Join-Path $repoRoot 'scripts\sidecar\stage-sidecar-windows.ps1') `
            -BuildDirectory (Join-Path $dist 'drishtinet-engine') -IconPath (Join-Path $icons 'icon.ico')
        $runtime = Join-Path $tauri 'binaries\runtime'
        Push-Location -LiteralPath $runtime
        try {
            Invoke-Native (Join-Path $runtime 'drishtinet-engine.exe') @('--model-smoke')
        } finally {
            Pop-Location
        }
        Invoke-Native $cargo @('tauri', 'build', '--target', $target, '--bundles', 'nsis', '--ci', '--', '--locked')
    } finally {
        Pop-Location
    }

    $installerName = 'DrishtiNet_0.1.0_x64-setup.exe'
    $installer = Join-Path $env:CARGO_TARGET_DIR "$target\release\bundle\nsis\$installerName"
    if (-not [IO.File]::Exists($installer)) {
        throw "Tauri did not produce the expected setup executable: $installer"
    }
    Invoke-Native $python @('-I', '-B', '-c', $installerCheck, $installer)

    $artifacts = Join-Path $scratch 'artifacts'
    [void] [IO.Directory]::CreateDirectory($artifacts)
    $copy = Join-Path $artifacts $installerName
    [IO.File]::Copy($installer, $copy)
    $hash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $artifacts 'SHA256.txt'), "$hash  $installerName`n")
    $nsisScript = Join-Path $env:CARGO_TARGET_DIR "$target\release\nsis\x64\installer.nsi"
    $webviewHandoff = Join-Path $artifacts 'WEBVIEW2-HANDOFF.json'
    Invoke-Native $python @('-I', '-B', (Join-Path $PSScriptRoot 'windows_webview2_handoff.py'),
        '--script', $nsisScript, '--installer', $copy, '--output', $webviewHandoff)
    if ($PrivateHandoff) {
        $receipt = Get-Content -LiteralPath $webviewHandoff -Raw | ConvertFrom-Json
        if ($receipt.installer.filename -cne $installerName -or $receipt.installer.sha256 -ne $hash -or
            $receipt.installer.size_bytes -ne (Get-Item -LiteralPath $copy).Length) {
            throw 'The offline WebView2 handoff does not match the staged setup executable.'
        }
        if ((Invoke-Native $git $revisionArgs) -ne $sourceCommit) {
            throw 'The source commit changed during the build. Start a new private handoff.'
        }
        [IO.File]::WriteAllText((Join-Path $artifacts 'SOURCE-COMMIT.txt'), "$sourceCommit`n")
    }
    [IO.Directory]::Move($artifacts, $output)
    Write-Output (Join-Path $output $installerName)
    Write-Output (Join-Path $output 'SHA256.txt')
    Write-Output (Join-Path $output 'WEBVIEW2-HANDOFF.json')
    if ($PrivateHandoff) {
        Write-Output (Join-Path $output 'SOURCE-COMMIT.txt')
    }
    Write-Output "$hash  $installerName"
} finally {
    $env:PYINSTALLER_CONFIG_DIR = $previousPyInstallerConfig
    $env:CARGO_TARGET_DIR = $previousCargoTarget
    if ($null -ne $buildLock) {
        $buildLock.Dispose()
    }
    if ([IO.Directory]::Exists($scratch)) {
        try {
            Remove-Item -LiteralPath $scratch -Recurse -Force
        } catch {
            Write-Warning "Could not delete build files in '$scratch'. $_"
        }
    }
}
