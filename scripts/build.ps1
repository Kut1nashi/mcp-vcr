$ErrorActionPreference = 'Stop'

$env:GOROOT = 'E:\Apps\go'
$env:GOPATH = 'E:\Apps\go-work\gopath'
$env:GOCACHE = 'E:\Apps\go-work\gocache'
$env:GOMODCACHE = 'E:\Apps\go-work\gomodcache'
$env:PATH = "E:\Apps\go\bin;$env:PATH"

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    New-Item -ItemType Directory -Force -Path "$root\dist" | Out-Null

    Write-Host "Running tests..."
    go test -v -count=1 ./...

    Write-Host "Building windows/amd64 release binary..."
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    go build -trimpath -ldflags="-s -w" -o "$root\dist\mcp-vcr.exe" ./cmd/mcp-vcr

    Write-Host "Verifying cross-compilation: linux/amd64..."
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    go build ./...

    Write-Host "Verifying cross-compilation: darwin/arm64..."
    $env:GOOS = 'darwin'
    $env:GOARCH = 'arm64'
    go build ./...

    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Write-Host "Build completed:"
    Get-Item "$root\dist\mcp-vcr.exe" | Select-Object FullName, Length
}
finally {
    Pop-Location
}
