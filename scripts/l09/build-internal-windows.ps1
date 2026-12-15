# [INPUT]: Accepts the Windows installer builder's named or positional parameters.
# [OUTPUT]: Forwards bound parameters, output, and terminating errors. Fails if the builder script is missing.
# [POS]: Preserves the documented L09 path for the installer builder.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)] [string] $PythonBuilder,
    [Parameter(Mandatory = $true, Position = 1)] [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$builder = Join-Path $PSScriptRoot '..\installer\build-internal-windows.ps1'
if (-not (Test-Path -LiteralPath $builder -PathType Leaf)) {
    throw "Could not locate the Windows installer builder: $builder"
}
& $builder @PSBoundParameters
