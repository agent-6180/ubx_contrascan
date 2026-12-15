<#
.SYNOPSIS
  Build, test and package UBX ContraScan on Windows.
.DESCRIPTION
  Run via build-windows.cmd (bypasses execution policy). Requires the Rust
  toolchain (https://rustup.rs) with the MSVC host and Visual Studio Build Tools.
  Output: dist\UBX-ContraScan-<version>-win-x64.zip with SHA256SUMS.txt.
.PARAMETER SkipTests
  Build and package only.
#>
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "cargo not found. Install Rust from https://rustup.rs (MSVC toolchain), then reopen the shell."
}

Write-Host "== cargo $(cargo --version)" -ForegroundColor Cyan
if (-not $SkipTests) {
    cargo test --workspace --locked
    if ($LASTEXITCODE -ne 0) { throw "tests failed" }
}
cargo build --release --locked -p contrascan-cli -p contrascan-gui
if ($LASTEXITCODE -ne 0) { throw "build failed" }

# Loopback-only self test; exit code 2 means findings were reported, as designed.
& .\target\release\contrascan-cli.exe lab | Out-Null
if ($LASTEXITCODE -ne 2) { throw "lab self-test returned $LASTEXITCODE (expected 2)" }

$v = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$dir = "dist\UBX-ContraScan-$v-win-x64"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item target\release\ContraScan.exe, target\release\contrascan-cli.exe, README.md, CHANGELOG.md $dir -Force
foreach ($f in 'LICENSE', 'NOTICE', 'THIRD-PARTY-LICENSES.txt') { if (Test-Path $f) { Copy-Item $f $dir -Force } }
Get-FileHash "$dir\*.exe" -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)" } |
    Set-Content "$dir\SHA256SUMS.txt"
Compress-Archive -Path "$dir\*" -DestinationPath "$dir.zip" -Force
Write-Host "== packaged $dir.zip" -ForegroundColor Green
