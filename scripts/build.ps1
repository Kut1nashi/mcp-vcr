param(
    [string]$Version = "0.1.1",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $root $OutDir) | Out-Null

    $env:CGO_ENABLED = '0'
    $ldflags = "-s -w -X main.version=$Version"

    Write-Host "Running tests..."
    go test -v -count=1 ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Building windows/amd64 release binary..."
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $outExe = Join-Path (Join-Path $root $OutDir) "mcp-vcr.exe"
    go build -trimpath "-ldflags=$ldflags" -o $outExe ./cmd/mcp-vcr
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Verifying cross-compilation: linux/amd64..."
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    go build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "Verifying cross-compilation: darwin/arm64..."
    $env:GOOS = 'darwin'
    $env:GOARCH = 'arm64'
    go build ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Write-Host "Build completed:"
    Get-Item $outExe | Select-Object FullName, Length
}
finally {
    Pop-Location
}
