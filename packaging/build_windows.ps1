# Build the standalone Windows release binary (dist\uncloak.exe).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

python -m pip install --upgrade pip
python -m pip install -e . pyinstaller
python -m PyInstaller --noconfirm --clean packaging\uncloak.spec

if (-not (Test-Path "dist\uncloak.exe")) {
    throw "Build did not produce dist\uncloak.exe"
}
& ".\dist\uncloak.exe" --version
Write-Host "Built: $((Resolve-Path 'dist\uncloak.exe').Path)"
