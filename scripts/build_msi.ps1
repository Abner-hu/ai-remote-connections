# Per-machine MSI from the Nuitka exes.
# Requires WiX Toolset v4+ (`wix` CLI). This laptop already has v6 at
#   C:\Program Files\WiX Toolset v6.0\bin\wix.exe
# If `wix` is missing:
#   winget install --id WiXToolset.WiX --source winget
#   or: dotnet tool install -g wix
#
#   .\scripts\build_nuitka.ps1     # dist\remote-connections.exe + authentication.exe
#   .\scripts\build_msi.ps1        # dist\AI-Remote-Connections-<version>.msi
#   .\scripts\build_msi.ps1 --with-nuitka
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Get-Wix {
    $cmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $dotnetTool = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
    if (Test-Path $dotnetTool) { return $dotnetTool }
    $matches = @(Get-ChildItem "C:\Program Files\WiX Toolset v*\bin\wix.exe" -ErrorAction SilentlyContinue)
    if ($matches.Count -gt 0) { return $matches[-1].FullName }
    return $null
}

if (-not (Get-Wix)) {
    Write-Host "WiX CLI not found. Trying: dotnet tool install -g wix"
    if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
        throw "Install WiX Toolset v4+ (winget install --id WiXToolset.WiX) or the .NET SDK, then re-run."
    }
    & dotnet tool install -g wix
    if ($LASTEXITCODE -ne 0) {
        & dotnet tool update -g wix
    }
}

$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) {
    $Python = "python"
}
& $Python (Join-Path $Root "scripts\build_msi.py") @args
exit $LASTEXITCODE
