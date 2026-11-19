# crocquic

QUIC-only file-transfer fork of schollz/croc v11.6.5.

```sh
crocquic send file.txt
crocquic RECEIVE-CODE
crocquic relay
crocquic --relay YOUR-HOST:9009 send file.txt
```

Control, file data, resume and relay/direct streams use QUIC. Multicast discovery,
STUN and DNS use UDP. There is no stream-socket fallback. ICE socket entry points
are guarded, and the unused HTTP progress server is removed from dependencies.
Keys and receive codes are automatic. The relay is untrusted; peers authenticate
through PAKE and encrypt file contents end-to-end.

Windows x64: open the included MSI once, then reopen your terminal. It registers
crocquic in the current user's PATH. ZIP portable usage is `.\crocquic.exe`.
Linux/macOS: binaries for x64/arm64 are in bin/; `sudo ./scripts/install.sh`
installs the matching command into /usr/local/bin. Mac users can open Install.command.

Internet transfers need your own QUIC relay with a public UDP port. See the
[relay deployment guide](docs/RELAY_INTERNET_VI.md) and deploy/install-relay.sh.
No hosted Internet relay is bundled. Original croc public relays are incompatible.

Read [START_HERE_VI.md](START_HERE_VI.md), [Vietnamese instructions](README_QUIC_VI.md),
[architecture](docs/ARCHITECTURE_QUIC.md), and [test report](docs/TEST_REPORT.md).
macOS/ARM64 cross-builds must still be tested natively on those machines.

Scope: CLI file/text/folder transfer, resume, relay, LAN and direct ICE/QUIC.
Web, SSH sessions, stored transfers, HTTP updates and stream proxies are excluded.
File-transfer option names and the original MIT/module attribution are preserved.

Build: Go 1.27.3+; scripts/build.sh or scripts/build.ps1 -All.
Validate: go test ./...; go vet ./...; scripts/check_network_policy.py;
python3 scripts/test_crocquic.py --qlog.
