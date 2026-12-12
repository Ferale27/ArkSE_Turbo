<#
.SYNOPSIS
    Compila ark_turbo.dll (VFS Zstd + hooks UE4) y ark_prof.dll usando ziglang.
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) {
    throw "No se encontro .venv\Scripts\python.exe. Ejecuta primero .\setup.ps1"
}

$ZDir = Join-Path $Root "turbo\third_party\zstd-1.5.7\lib"
$ZSrcs = @(
    "$ZDir\common\debug.c",
    "$ZDir\common\entropy_common.c",
    "$ZDir\common\error_private.c",
    "$ZDir\common\fse_decompress.c",
    "$ZDir\common\xxhash.c",
    "$ZDir\common\zstd_common.c",
    "$ZDir\decompress\huf_decompress.c",
    "$ZDir\decompress\huf_decompress_amd64.S",
    "$ZDir\decompress\zstd_ddict.c",
    "$ZDir\decompress\zstd_decompress.c",
    "$ZDir\decompress\zstd_decompress_block.c"
)

Write-Host "[1/2] Compilando turbo\ark_turbo.dll..." -ForegroundColor Cyan
& $Py -m ziglang cc -shared -O3 `
    -I $ZDir -I "$ZDir\common" `
    -Wall -Wno-unused-function -target x86_64-windows-gnu `
    (Join-Path $Root "turbo\ark_turbo.c") @ZSrcs `
    -o (Join-Path $Root "turbo\ark_turbo.dll") -lkernel32
if ($LASTEXITCODE -ne 0) { throw "Fallo compilando ark_turbo.dll" }

Write-Host "[2/2] Compilando profiler\ark_prof.dll..." -ForegroundColor Cyan
& $Py -m ziglang cc -shared -O3 -Wall -target x86_64-windows-gnu `
    (Join-Path $Root "profiler\ark_prof.c") `
    -o (Join-Path $Root "profiler\ark_prof.dll") -lkernel32 -lpsapi
if ($LASTEXITCODE -ne 0) { throw "Fallo compilando ark_prof.dll" }

Write-Host "[OK] DLLs compiladas correctamente." -ForegroundColor Green
