# crocquic 11.6.5-quic.3

A fork of croc designed for file transfers, LAN, relay, and direct QUIC. The program always uses QUIC/UDP; there is no TCP mode or TCP fallback path.

## Windows: Two Windows Are Enough

Open `crocquic-11.6.5-quic.3-windows-amd64.msi` to install once. The installer automatically adds `crocquic` to your Windows user PATH; no manual PATH configuration command is required. Completely close and reopen your terminal after installation.

The examples below use the installed `crocquic` command. If you are using the portable ZIP without running the MSI installer, replace `crocquic` with `.\crocquic.exe` and open the terminal inside the directory containing the executable.

Sender window:

```powershell
crocquic send .\demo.txt
```

The program automatically generates a code and prints the exact receive command. Receiver window:

```powershell
crocquic --out .\received GENERATED_CODE
```

Replace `GENERATED_CODE` with the code displayed in the sender window, and confirm when prompted. You can also run `crocquic` directly and enter the code when prompted. There is no need to generate a CA, copy keys, or specify QUIC/TLS flags. On the same machine, the program automatically discovers the embedded relay via a short-lived hint in the user profile; this hint contains no codes or keys, and all connections still authenticate via PAKE.

On a LAN, peer discovery uses UDP multicast on port 39009. If multicast is blocked, use the legacy `--ip SENDER_IP:9009` option on the receiver side or specify a relay using `--relay`. Allow the application through Windows Firewall when prompted by the operating system for LAN access.

## Automated Testing on PowerShell 5.1

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test_windows.ps1
```

The script creates a random 1 MB file, launches two processes, reads the auto-generated code, receives the file, and compares SHA-256 hashes. To test three processes using a dedicated relay:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test_windows.ps1 -UseRelay
```

The `ExecutionPolicy` flag above applies only to the PowerShell process running the test. The script keeps logs in a temporary directory and terminates the processes it spawns. The Windows executable is cross-compiled; see `docs/TEST_REPORT.md` to distinguish between tests already run on Linux and tests that need to be run on native Windows.

## Private Relay: Auto-Generated Keys

```powershell
crocquic relay
```

Send via the relay, forcing data through the relay for observation:

```powershell
crocquic --relay 127.0.0.1:9009 send --no-local --transport relay .\demo.txt
```

The receiver uses the command printed by the program and can prepend `--out .\received` before the code. The relay generates an Ed25519 key and TLS certificate in memory on every startup. Only one actual UDP port is opened (default 9009). Ports `9010...` are logical channel IDs over the same QUIC listener—no additional network sockets are opened for each channel.

## Internet

Run the relay on a machine with a publicly reachable UDP port. Replace the address with your relay's address:

```powershell
crocquic --relay relay.example.org:9009 send .\demo.txt
crocquic --relay relay.example.org:9009 --out .\received RECEIVE_CODE
```

Add `--remember` once to save the specified address and options, or set the legacy `CROC_RELAY` environment variable. Once the relay is remembered, subsequent transfers only require `crocquic send file` and `crocquic RECEIVE_CODE`. Auto-generated codes and keys are never saved in the configuration. If no relay is configured, the program operates locally.

This package does not include a hosted Internet relay service. The upstream croc public relays do not support the new protocol. Render Web Services do not provide arbitrary UDP endpoints, making them unsuitable for hosting this relay publicly.

## Legacy Send/Receive Options

| Option | Behavior |
|---|---|
| `send --code CODE` | Choose a custom code; auto-generates a random code if omitted |
| `--out DIRECTORY` | Save to the specified directory, creating it if it does not exist |
| `--local` | Use local network only; disables Internet relays and public STUN |
| `--relay`, `--relay6`, `--pass` | Specify the QUIC relay address and relay password |
| `send --transport auto` | Attempt direct QUIC, falling back to QUIC relay if unreachable |
| `send --transport relay` | Route file data through the QUIC relay |
| `send --transport direct` | Require direct QUIC |
| `send --transport derp` | Legacy syntax mapped to direct QUIC; no DERP/Tailcat |
| `send --transfers N` | 1–8 data streams; defaults to 4 |
| `send --no-multi` | Single data stream |
| `--no-compress`, `--throttleUpload` | Compression and upload rate limiting from the upstream engine |
| `send --zip`, `--git`, `--exclude`, `--exclude-file` | Directory archiving and file filtering |
| `--yes`, `--ask`, `--overwrite`, `--rename` | Confirmation prompts, overwrite/resume behavior, or renaming |
| `send --text`, stdin/stdout | Text transfers, piped input, and stdout output |
| `--remember`, `--debug` | Save configuration preferences and view debug logs |

Flags from `.1` such as `--quic`, `--quic-route`, `--quic-streams`, and `--tls-*` have been removed. Web UI, SSH sharing, stored transfers, HTTP update checks, and TCP proxies are out of scope and are not linked into this executable. Send/receive option names remain unchanged; global options go before `send`, and sender-specific options go after `send`.

## Encryption and Keys

- Receive codes use a cryptographically secure random source; `CROC_SECRET` is still supported.
- PAKE and key confirmation authenticate both peers; AES-GCM provides end-to-end content encryption.
- TLS 1.3 to the relay uses an auto-generated identity. By default, the relay is not verified against a public CA: the relay is treated as untrusted, while PAKE authenticates the two peers. Therefore, no CA distribution is needed, and the relay identity should not be assumed PKI-verified.
- Direct QUIC mutually pins both peers' certificates using information authenticated via PAKE.
- Using version `.3` on both the relay and both clients is recommended; the ALPN and direct message names have changed.

## Resume and Verification

Interrupt an active transfer, keep the partially downloaded file, restart the sender with the same code using `send --code OLD_CODE`, and receive into the exact same directory. Accept the resume prompt when asked. Reusing TLS keys is unnecessary; resume operates at the application layer.

```powershell
Get-FileHash .\demo.txt, .\received\demo.txt -Algorithm SHA256
```

See `docs/TEST_REPORT.md`, `docs/ARCHITECTURE_QUIC.md`, and `docs/CHANGES.patch`. Build with Go 1.27.3+: `go build -o crocquic.exe .` on Windows, or `bash scripts/build.sh` to build for Windows/Linux amd64.

## Additional Protections in .3

All ICE socket creation goes through `udpOnlyNet`; stream requests are rejected before reaching underlying libraries or the OS. DNS uses a unified UDP resolver, even when DNS responses are truncated—there is no stream fallback. The unused HTTP server component of `progressbar` has been stripped from the local source copy; the CLI dependency graph excludes `net/http`. X11 clipboard access uses only the local Unix display and never connects to remote displays.

Prebuilt binaries are available for Linux x64/ARM64 and macOS Intel/Apple Silicon. Run `sudo ./scripts/install.sh` on Linux/Unix, or open `Install.command` on macOS. Instructions for setting up a public relay are available in [RELAY_INTERNET_VI.md](docs/RELAY_INTERNET_VI.md).