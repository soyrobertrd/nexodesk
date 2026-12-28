#Requires -Version 5.1
<#
  Prepara el entorno de compilacion de NexoDesk / RustDesk en Windows:
  1. Agrega Cargo/Rust al PATH del usuario.
  2. Instala Visual Studio 2022 Build Tools (C++ VCTools) si no esta instalado.
  3. Instala Flutter SDK en C:\flutter y lo agrega al PATH del usuario.
  4. Clona y prepara vcpkg en el commit pineado por CI y define VCPKG_ROOT.
  5. Verifica todo y muestra el comando final para compilar el ejecutable.
#>

$ErrorActionPreference = "Stop"

function Add-UserPathEntry([string]$entry) {
  $current = [Environment]::GetEnvironmentVariable("Path", "User")
  $parts = @()
  if ($current) { $parts = $current -split ";" | Where-Object { $_ -ne "" } }
  if ($parts -notcontains $entry) {
    $newPath = ($parts + $entry) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "PATH (User) actualizado con: $entry" -ForegroundColor Green
  }
  if (($env:Path -split ";") -notcontains $entry) {
    $env:Path += ";$entry"
  }
}

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
  Write-Warning "Ejecuta este script en PowerShell COMO ADMINISTRADOR para instalar Build Tools / Chocolatey."
}

# 1. Rust / Cargo
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path (Join-Path $cargoBin "cargo.exe")) {
  Add-UserPathEntry $cargoBin
  Write-Host "[OK] Rust/Cargo encontrado: $(& (Join-Path $cargoBin 'cargo.exe') --version)" -ForegroundColor Green
} else {
  Write-Host "[!] Rust no encontrado en $cargoBin. Instala rustup desde https://rustup.rs" -ForegroundColor Yellow
}

# 2. Visual Studio 2022 Build Tools (C++)
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = if (Test-Path $vswhere) { & $vswhere -latest -property installationPath } else { "" }
if (-not $vsPath) {
  Write-Host "Instalando Visual Studio 2022 Build Tools (C++ VCTools)..." -ForegroundColor Cyan
  if (Get-Command choco -ErrorAction SilentlyContinue) {
    choco install visualstudio2022buildtools --package-parameters "--add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" -y
  } else {
    Write-Warning "Chocolatey no disponible. Instala Build Tools con: winget install Microsoft.VisualStudio.2022.BuildTools"
  }
} else {
  Write-Host "[OK] Visual Studio detectado en: $vsPath" -ForegroundColor Green
}

# 3. Flutter SDK
$flutterRoot = "C:\flutter"
$flutterBin = Join-Path $flutterRoot "bin"
if (-not (Test-Path (Join-Path $flutterBin "flutter.bat"))) {
  Write-Host "Clonando Flutter SDK (stable) en $flutterRoot..." -ForegroundColor Cyan
  git clone --depth 1 -b stable https://github.com/flutter/flutter.git $flutterRoot
}
Add-UserPathEntry $flutterBin
Write-Host "[OK] Flutter configurado en $flutterBin" -ForegroundColor Green

# 4. vcpkg (commit pineado en .github/workflows/ci.yml)
$vcpkgCommit = "9e593bb18ea69cc5095e012465dcd675a822ed0d"
$vcpkgDir = "C:\vcpkg"
if (-not (Test-Path (Join-Path $vcpkgDir "vcpkg.exe"))) {
  if (-not (Test-Path $vcpkgDir)) {
    Write-Host "Clonando vcpkg en $vcpkgDir..." -ForegroundColor Cyan
    git clone https://github.com/microsoft/vcpkg.git $vcpkgDir
  }
  Push-Location $vcpkgDir
  git fetch origin $vcpkgCommit
  git checkout $vcpkgCommit
  .\bootstrap-vcpkg.bat -disableMetrics
  Pop-Location
}
[Environment]::SetEnvironmentVariable("VCPKG_ROOT", $vcpkgDir, "User")
$env:VCPKG_ROOT = $vcpkgDir
Write-Host "[OK] VCPKG_ROOT=$vcpkgDir" -ForegroundColor Green

# 5. LLVM / libclang (requerido por bindgen)
$llvmBin = "C:\Program Files\LLVM\bin"
if (-not (Test-Path (Join-Path $llvmBin "libclang.dll"))) {
  Write-Host "Instalando LLVM (libclang)..." -ForegroundColor Cyan
  choco install llvm -y
}
[Environment]::SetEnvironmentVariable("LIBCLANG_PATH", $llvmBin, "User")
$env:LIBCLANG_PATH = $llvmBin
Write-Host "[OK] LIBCLANG_PATH=$llvmBin" -ForegroundColor Green

Write-Host ""
Write-Host "=== Verificacion final ===" -ForegroundColor Cyan
cargo --version
rustc --version
flutter --version
Write-Host "VCPKG_ROOT=$env:VCPKG_ROOT"
Write-Host ""
Write-Host "Listo. Cierra y reabre tu terminal, luego ejecuta:" -ForegroundColor Green
Write-Host "  cd C:\Users\soyro\OneDrive\Desktop\Web\rustdeck\rustdesk"
Write-Host "  python build.py --flutter"
