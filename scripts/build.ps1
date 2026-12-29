# Build Kawal untuk Windows amd64.
# Pemakaian (dari root repositori):
#   .\scripts\build.ps1
#   .\scripts\build.ps1 -Output dist\kawal.exe -SkipTests
param(
    [string]$Output = "dist\kawal.exe",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    Write-Host "==> go vet ./..." -ForegroundColor Cyan
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet gagal" }

    if (-not $SkipTests) {
        Write-Host "==> go test ./..." -ForegroundColor Cyan
        go test ./...
        if ($LASTEXITCODE -ne 0) { throw "go test gagal" }
    }

    $outPath = Join-Path $root $Output
    New-Item -ItemType Directory -Path (Split-Path -Parent $outPath) -Force | Out-Null

    Write-Host "==> go build -o $Output ./cmd/kawal" -ForegroundColor Cyan
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags "-s -w" -o $outPath ./cmd/kawal
    if ($LASTEXITCODE -ne 0) { throw "go build gagal" }

    $size = [math]::Round((Get-Item $outPath).Length / 1MB, 2)
    Write-Host "OK: $outPath ($size MB)" -ForegroundColor Green
}
finally {
    Pop-Location
}
