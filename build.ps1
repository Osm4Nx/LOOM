param(
    [string]$Version = "1.1.1"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $repoRoot
try {
    if (Test-Path "_references") {
        throw "_references klasoru derleme oncesi silinmelidir."
    }

    Write-Host "Ikon ve Windows kaynak dosyasi (.syso) uretiliyor (v$Version)..."
    go run ./tools/genicon -version $Version
    if ($LASTEXITCODE -ne 0) {
        throw "genicon calismasi basarisiz."
    }

    New-Item -ItemType Directory -Force -Path "dist" | Out-Null

    Write-Host "Derleniyor: dist\loom.exe (GUI sessiz baslatici)..."
    go build -trimpath -ldflags="-s -w -H=windowsgui -X loom/internal/version.Version=$Version" -o "dist\loom.exe" "./cmd/loom"
    if ($LASTEXITCODE -ne 0) {
        throw "dist\loom.exe derlemesi basarisiz."
    }

    Write-Host "Derleniyor: dist\loom-cli.exe (CLI / --check / --debug)..."
    go build -trimpath -ldflags="-s -w -X loom/internal/version.Version=$Version" -o "dist\loom-cli.exe" "./cmd/loom"
    if ($LASTEXITCODE -ne 0) {
        throw "dist\loom-cli.exe derlemesi basarisiz."
    }

    Get-Item "dist\loom.exe", "dist\loom-cli.exe" | Select-Object Name, Length, FullName | Format-Table -AutoSize
}
finally {
    Pop-Location
}
