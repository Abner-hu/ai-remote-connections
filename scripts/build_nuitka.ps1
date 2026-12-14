# Nuitka onefile builds.
#   .\scripts\build_nuitka.ps1                  # both exes
#   .\scripts\build_nuitka.ps1 --target mcp
#   .\scripts\build_nuitka.ps1 --target credentials
# Icons: icon\mcp.png -> remote-connections.exe; icon\secure.png -> authentication.exe
# Then the per-machine MSI: .\scripts\build_msi.ps1
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path (Join-Path $Root ".venv\Scripts\python.exe"))) {
    python -m venv .venv
}

$Python = Join-Path $Root ".venv\Scripts\python.exe"
& $Python -m pip install -U pip
& $Python -m pip install -e ".[build]"
& $Python (Join-Path $Root "scripts\build_nuitka.py") @args
exit $LASTEXITCODE
