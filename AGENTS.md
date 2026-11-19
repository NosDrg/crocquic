# crocquic development instructions

This is crocquic, a QUIC-only fork of croc for CLI file/text/folder transfer,
resume, relay, LAN and direct ICE/QUIC. Preserve the existing croc option names.
Web, SSH sessions, stored transfers, HTTP updates and stream proxies are outside
this build. The original module path and license preserve upstream attribution.

## Transport policy

- Control and file bytes travel on authenticated application frames over QUIC.
- Never add a stream-socket dialer, listener, HTTP relay or fallback transport.
- ICE always uses directquic.udpOnlyNet; stream methods fail before delegation.
- DNS always uses quictransport.UDPResolver/ResolveUDPAddr; no stream fallback.
- Keep UDP multicast discovery and UDP STUN as discovery infrastructure.
- The local progressbar replacement intentionally omits its unused HTTP server.
- Log QUIC routes explicitly; old option names must not imply an old transport.
- Keep tests rejecting stream socket access. Historical patch text is not code.

## Validation

Use Go 1.27.3 or later. Run gofmt, go test ./..., go vet ./..., and the CLI suite:

    python3 scripts/test_crocquic.py --binary ./bin/linux-amd64/crocquic --qlog

The CLI suite inherits a Linux syscall guard that kills an Internet stream
socket attempt. Confirm it reports PASS; do not count NOT_RUN checks as passing.
A successful cross-build does not establish native Windows/macOS behavior.
Keep test reports explicit about native tests, real LAN/NAT and installer limits.

## Builds and packaging

- scripts/build.sh builds Windows x64, Linux x64/arm64 and macOS x64/arm64.
- scripts/build.ps1 builds Windows x64, or all targets with -All.
- scripts/build_windows_msi.py builds/validates a per-user Windows MSI.
- scripts/package_release.py creates Unix archives and Debian packages.
- scripts/install.sh installs the matching Unix binary into /usr/local/bin.
- deploy/install-relay.sh installs the Linux systemd QUIC relay and an automatic
  admission password; it does not change firewall rules.

Use Git to track changes. Do not push, tag, publish or provision remote servers
unless requested. Do not add private keys or real credentials to artifacts.
