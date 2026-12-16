<#
  CVEDeck installer for Windows 10 / 11.

    powershell -ExecutionPolicy Bypass -File install.ps1              # build from source and install
    powershell -ExecutionPolicy Bypass -File install.ps1 -Release     # install the latest prebuilt release instead
    powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall

  From source it needs Rust (MSVC toolchain) and the Visual Studio C++ Build Tools;
  both are installed with winget when missing. WebView2 ships with Windows 10/11.
  Installs to %LOCALAPPDATA%\Programs\CVEDeck with a Start menu shortcut (no admin rights needed).
#>
param(
    [switch]$Release,
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$Repo     = "HACKER2025998/cvedeck"
$AppDir   = Join-Path $env:LOCALAPPDATA "Programs\CVEDeck"
$Shortcut = Join-Path ([Environment]::GetFolderPath("Programs")) "CVEDeck.lnk"
$Root     = $PSScriptRoot

function Info($m) { Write-Host "==> $m" -ForegroundColor Green }
function Warn($m) { Write-Host "warn: $m" -ForegroundColor Yellow }

if ($Uninstall) {
    Info "Removing CVEDeck"
    Remove-Item -Recurse -Force $AppDir -ErrorAction SilentlyContinue
    Remove-Item -Force $Shortcut -ErrorAction SilentlyContinue
    Info "Done. Your database in $env:APPDATA\io.github.hacker2025998.cvedeck was left untouched."
    exit 0
}

if ($Release) {
    Info "Downloading the latest release from github.com/$Repo"
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "cvedeck-installer" }
    $asset = $rel.assets | Where-Object { $_.name -like "*x64-setup.exe" } | Select-Object -First 1
    if (-not $asset) { $asset = $rel.assets | Where-Object { $_.name -like "*.msi" } | Select-Object -First 1 }
    if (-not $asset) { throw "No Windows installer in the latest release. Run this script without -Release to build from source." }
    $out = Join-Path $env:TEMP $asset.name
    Invoke-WebRequest $asset.browser_download_url -OutFile $out
    Info "Running $($asset.name)"
    Start-Process $out -Wait
    exit 0
}

function Have($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User") + ";$env:USERPROFILE\.cargo\bin"
}

# --- prerequisites ---------------------------------------------------------
if (-not (Have winget)) { Warn "winget not found: install 'App Installer' from the Microsoft Store, or install Rust and VS Build Tools manually." }

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$hasMsvc = (Test-Path $vswhere) -and (& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $hasMsvc) {
    Info "Installing Visual Studio C++ Build Tools (needed by Rust on Windows)"
    winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-package-agreements --accept-source-agreements `
        --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
}

Refresh-Path
if (-not (Have cargo)) {
    Info "Installing Rust (rustup)"
    winget install --id Rustlang.Rustup -e --accept-package-agreements --accept-source-agreements
    Refresh-Path
    rustup default stable-msvc
}
if (-not (Have cargo)) { throw "cargo not found after installing Rust. Open a new terminal and run this script again." }

# --- build -----------------------------------------------------------------
Info "Building CVEDeck (release). The first build takes a few minutes."
Push-Location (Join-Path $Root "src-tauri")
try { cargo build --release } finally { Pop-Location }
$exe = Join-Path $Root "src-tauri\target\release\cvedeck.exe"
if (-not (Test-Path $exe)) { throw "Build failed: $exe not found" }

# --- install ---------------------------------------------------------------
Info "Installing to $AppDir"
New-Item -ItemType Directory -Force $AppDir | Out-Null
Copy-Item $exe (Join-Path $AppDir "CVEDeck.exe") -Force
Copy-Item (Join-Path $Root "src-tauri\icons\icon.ico") (Join-Path $AppDir "cvedeck.ico") -Force

$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut($Shortcut)
$lnk.TargetPath = Join-Path $AppDir "CVEDeck.exe"
$lnk.IconLocation = Join-Path $AppDir "cvedeck.ico"
$lnk.Description = "CVEDeck - vulnerability library"
$lnk.Save()

Info "CVEDeck installed. Open it from the Start menu (search 'CVEDeck')."
