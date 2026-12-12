<#
.SYNOPSIS
    Prepara un PC nuevo tras clonar el repositorio: crea .venv, instala dependencias y compila las DLLs.
#>
param(
    [string]$PythonExe = "python"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "[1/3] Comprobando version de Python (requiere >= 3.14)..." -ForegroundColor Cyan
$ver = & $PythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ([version]$ver -lt [version]"3.14") {
    throw "Se requiere Python 3.14 o superior (usa compression.zstd stdlib). Detectado: $ver"
}

if (-not (Test-Path ".venv")) {
    Write-Host "[2/3] Creando entorno virtual .venv..." -ForegroundColor Cyan
    & $PythonExe -m venv .venv
} else {
    Write-Host "[2/3] .venv ya existe." -ForegroundColor Yellow
}

$VenvPy = Join-Path $Root ".venv\Scripts\python.exe"
& $VenvPy -m pip install --upgrade pip
& $VenvPy -m pip install -r (Join-Path $Root "requirements.txt")

Write-Host "[3/3] Compilando DLLs nativas..." -ForegroundColor Cyan
& (Join-Path $Root "build.ps1")

Write-Host "`n[LISTO] Entorno preparado." -ForegroundColor Green
Write-Host "ARK se autodetecta desde Steam y por defecto todo queda en un solo disco (<ARK>\_TurboPaks)."
Write-Host "Opcionalmente puedes definir ARK_ROOT, ARK_PAK_DIR y ARK_VAULT para usar rutas personalizadas."
