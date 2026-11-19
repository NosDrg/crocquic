param([switch]$All)
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "..")
$crocquicSavedEnv = @{}
foreach ($name in @("GOOS", "GOARCH", "CGO_ENABLED")) { $crocquicSavedEnv[$name] = [Environment]::GetEnvironmentVariable($name, "Process") }
try {
    $goCommand = if ($env:CROCQUIC_GO) { $env:CROCQUIC_GO } else { "go" }
    $targets = @("windows/amd64")
    if ($All) { $targets = @("windows/amd64", "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64") }
    foreach ($target in $targets) {
        $targetOS, $targetArch = $target.Split("/")
        $env:GOOS = $targetOS
        $env:GOARCH = $targetArch
        $env:CGO_ENABLED = "0"
        $binaryName = if ($targetOS -eq "windows") { "crocquic.exe" } else { "crocquic" }
        $outDir = "bin/$targetOS-$targetArch"
        New-Item -ItemType Directory -Force $outDir | Out-Null
        & $goCommand build -buildvcs=false -trimpath -ldflags="-s -w" -o "$outDir/$binaryName" .
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $target" }
    }
    Copy-Item "bin/windows-amd64/crocquic.exe" "crocquic.exe" -Force
    if ($All) { Copy-Item "bin/linux-amd64/crocquic" "crocquic" -Force }
} finally {
    foreach ($name in @("GOOS", "GOARCH", "CGO_ENABLED")) { [Environment]::SetEnvironmentVariable($name, $crocquicSavedEnv[$name], "Process") }
    Pop-Location
}
