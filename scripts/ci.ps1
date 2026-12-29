# Pemeriksaan lokal setara CI: vet, test, build, lalu validasi aturan contoh.
# Pemakaian (dari root repositori):
#   .\scripts\ci.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    Write-Host "==> build + vet + test" -ForegroundColor Cyan
    & "$PSScriptRoot\build.ps1"
    if ($LASTEXITCODE -ne 0) { throw "build gagal" }

    Write-Host "==> rules check examples\rules" -ForegroundColor Cyan
    & ".\dist\kawal.exe" rules check ".\examples\rules"
    if ($LASTEXITCODE -ne 0) { throw "rules check gagal" }

    Write-Host "OK: semua pemeriksaan lulus" -ForegroundColor Green
}
finally {
    Pop-Location
}
