param([switch]$UseRelay)
$ErrorActionPreference = "Stop"
$binary = (Resolve-Path (Join-Path $PSScriptRoot "..\crocquic.exe")).Path
$work = Join-Path $env:TEMP ("crocquic-test-" + [guid]::NewGuid().ToString("N"))
$sendDir = Join-Path $work "send"
$recvDir = Join-Path $work "received"
New-Item -ItemType Directory -Force $sendDir, $recvDir | Out-Null
$bytes = New-Object byte[] (1024 * 1024)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$source = Join-Path $sendDir "payload.bin"
[IO.File]::WriteAllBytes($source, $bytes)
$oldEnv = @{}
foreach ($key in @("CROC_CONFIG_DIR", "CROC_RELAY", "CROC_RELAY6", "CROC_SECRET")) {
    $oldEnv[$key] = [Environment]::GetEnvironmentVariable($key, "Process")
    [Environment]::SetEnvironmentVariable($key, $null, "Process")
}
$env:CROC_CONFIG_DIR = Join-Path $work "config"
$children = @()
try {
    if ($UseRelay) {
        $udp = [Net.Sockets.UdpClient]::new(0)
        $port = $udp.Client.LocalEndPoint.Port
        $udp.Dispose()
        $env:CROC_RELAY = "127.0.0.1:$port"
        $relay = Start-Process -FilePath $binary -ArgumentList @("relay", "--host", "127.0.0.1", "--port", "$port") -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work "relay.out.log") -RedirectStandardError (Join-Path $work "relay.err.log") -PassThru
        $children += $relay
        Start-Sleep -Milliseconds 800
        $relay.Refresh()
        if ($relay.HasExited) { throw "Relay exited; see $work" }
    }
    $sendArgs = @("--debug", "--disable-clipboard", "send")
    if ($UseRelay) { $sendArgs += @("--no-local", "--transport", "relay") }
    $sendArgs += "payload.bin"
    $senderLog = Join-Path $work "sender.err.log"
    $sender = Start-Process -FilePath $binary -ArgumentList $sendArgs -WorkingDirectory $sendDir -RedirectStandardOutput (Join-Path $work "sender.out.log") -RedirectStandardError $senderLog -PassThru
    $children += $sender
    $code = $null
    for ($i = 0; $i -lt 100; $i++) {
        $text = Get-Content -LiteralPath $senderLog -Raw -ErrorAction SilentlyContinue
        if ($text -match "crocquic (?:--relay \S+ )?([a-z0-9]+(?:-[a-z0-9]+)+)") { $code = $Matches[1]; break }
        $sender.Refresh()
        if ($sender.HasExited) { throw "Sender exited; see $work" }
        Start-Sleep -Milliseconds 100
    }
    if (-not $code) { throw "Sender did not print a receive code; see $work" }
    $receiver = Start-Process -FilePath $binary -ArgumentList @("--debug", "--yes", $code) -WorkingDirectory $recvDir -RedirectStandardOutput (Join-Path $work "receiver.out.log") -RedirectStandardError (Join-Path $work "receiver.err.log") -PassThru
    $children += $receiver
    if (-not $receiver.WaitForExit(60000)) { throw "Receiver timed out; see $work" }
    if (-not $sender.WaitForExit(15000)) { throw "Sender timed out; see $work" }
    $receiver.Refresh(); $sender.Refresh()
    if ($receiver.ExitCode -ne 0 -or $sender.ExitCode -ne 0) { throw "Transfer failed; see $work" }
    $expected = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $actual = (Get-FileHash -LiteralPath (Join-Path $recvDir "payload.bin") -Algorithm SHA256).Hash
    if ($expected -ne $actual) { throw "SHA256 mismatch; see $work" }
    Write-Host "PASS: automatic code, no certificate setup, file transfer, matching SHA256."
    Write-Host "Logs: $work"
} finally {
    foreach ($child in $children) { $child.Refresh(); if (-not $child.HasExited) { Stop-Process -Id $child.Id -ErrorAction SilentlyContinue } }
    foreach ($key in $oldEnv.Keys) { [Environment]::SetEnvironmentVariable($key, $oldEnv[$key], "Process") }
}
