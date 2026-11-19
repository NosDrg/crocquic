# crocquic 11.6.5-quic.3 — kiểm thử ngày 12/11/2026

## Kết quả bản build bàn giao

- Unit tests/subtests: **760 PASS**, 22 package có test PASS; không có test thất bại.
- Full CLI suite Linux x64: **22 PASS**, 2 NOT_RUN.
- Cấu hình relay có mật khẩu riêng và từ chối mật khẩu sai: **2 PASS**.
- go vet: PASS. Các race test được chọn ở 6 package: PASS.
- Kiểm tra production source/dependency: PASS; **net/http không có trong CLI**.
- 5 target build thành công: Windows x64, Linux x64/ARM64, macOS Intel/Apple Silicon.
- MSI: kiểm tra database và SHA-256 của 5 payload PASS; chưa cài/gỡ native Windows.
- Bộ cài Unix và relay: staging PASS, cấu hình quyền 600, mật khẩu được giữ khi cài lại.
- 4 tar.gz + 2 Debian packages: payload/hash/mode/ownership PASS.

## Bằng chứng giao thức thực tế

Mọi tiến trình CLI trong suite Linux kế thừa syscall guard. Mở
`socket(AF_INET/AF_INET6, SOCK_STREAM)` gây SIGSYS. Self-test cho phép UDP và
xác nhận stream socket bị kill (exit -31). Các ca truyền file vẫn thành công.

Qlog của chính bản build bàn giao:

- 93 tệp qlog; negotiated QUIC version(s): 1.
- QUIC Initial: 386; Handshake: 186;
  1RTT: 141294 packet records.
- Relay ALPN `crocquic-file/2`: 84 handshakes hoàn tất,
  73441387 STREAM bytes đã gửi.
- Direct ALPN `croc-file-direct/1`: 8 handshakes hoàn tất,
  13274980 STREAM bytes đã gửi.

Các số đếm cộng cả hai phía trace, có thể có retransmission; không phải số byte
file duy nhất. File nhận được so SHA-256 với file gốc. Qlog summary nằm trong
artifacts/quic-qlog-summary.json; full trace có thể tạo lại bằng --qlog.

## Ca CLI

| Ca | Kết quả |
|---|---|
| udp-only-kernel-filter | PASS |
| generated-code-two-process | PASS |
| generated-code-explicit-relay | PASS |
| remembered-relay | PASS |
| old-options-text | PASS |
| old-options-skip-existing | PASS |
| old-options-zip | PASS |
| old-options-exclude | PASS |
| relay-1-stream | PASS |
| direct-4-streams | PASS |
| auto-prefers-direct | PASS |
| auto-fallback-relay | PASS |
| directory-unicode-multiple-files | PASS |
| local-offline-explicit-ip | PASS |
| relay-8-streams | PASS |
| direct-8-streams | PASS |
| sender-waits-35-seconds | PASS |
| resume-after-kill | PASS |
| reconnect-after-relay-restart | PASS |
| reject-wrong-code | PASS |
| unreachable-udp | PASS |
| quic-handshakes-and-streams | PASS |
| live-no-tcp-sockets | NOT_RUN |
| syscall-no-tcp-file-path | NOT_RUN |

Hai NOT_RUN là đọc /proc và strace do giới hạn quyền fd/ptrace của môi trường.
Chúng không được tính vào số PASS; syscall guard vẫn chạy và self-test thành công.

## Thay đổi cần kiểm tra trong .3

- Public New luôn chọn QUIC; thiếu factory thì fail closed.
- ICE udpOnlyNet từ chối các API stream trước delegation; active stream ICE tắt.
- DNS truncated bị từ chối stream fallback; resolver cũ cũng chuyển sang UDP-only.
- Local progressbar bỏ HTTP server; helper X11 chỉ dùng Unix display cục bộ.
- Log PAKE retry/fallback ghi rõ QUIC; không còn message về cờ quic-bind-ip đã bỏ.
- Bổ sung bộ cài relay systemd, password tự sinh và gói đa nền tảng.

Một lần chạy focused ban đầu có timeout ở test stdout_cleanup kế thừa.
Sau đó bài test này chạy riêng 3 lần PASS và các lượt full suite kế tiếp PASS.
Báo cáo hiện tại lấy từ lượt full cuối trên source/binary bàn giao, không che
lần timeout đó và không xem nó là một bằng chứng dùng TCP.

## Giới hạn thực nghiệm

- Native chạy trong môi trường này: **Linux amd64**. Windows/macOS/Linux ARM64
  mới cross-build, chưa chạy native ở đây; Windows .2 trước đó đã được người dùng thử.
- Installer MSI chưa cài/gỡ thực tế trên Windows; package macOS chưa thử native.
  Không có chữ ký Authenticode/Apple notarization.
- systemd/Firewall/Internet VPS thật và Docker chưa chạy tại đây (không có Docker CLI).
  Staging installer không khởi động service hoặc thay firewall thật.
- CLI direct dùng loopback/IP chỉ định; public STUN được tắt trong fixture.
  Môi trường chặn netlink nên không xác nhận tự dò card mạng/direct mặc định.
  NAT/ICE có unit test mạng mô phỏng; không thay hai mạng Internet thật.
- Go/Pion vẫn có kiểu/mã dùng chung mang tên stream/TCP. Mục tiêu được kiểm tra
  là đường kết nối crocquic chạy QUIC/UDP và từ chối fallback; không xóa TCP khỏi Go.

## Chạy lại

```sh
go test ./...
go vet ./...
python3 scripts/check_network_policy.py
python3 scripts/test_crocquic.py --qlog
python3 scripts/test_relay_config.py
python3 scripts/test_installers.py
```

Windows: scripts/test_windows.ps1; thêm -UseRelay cho 3 tiến trình.
Relay Internet: docs/RELAY_INTERNET_VI.md. Mở UDP 9009, xác nhận probe từ ngoài
mạng rồi thực hiện lượt gửi/nhận với --no-local --transport relay.
