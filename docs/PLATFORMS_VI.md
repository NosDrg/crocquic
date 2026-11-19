# Bản chạy và cách cài

| Nền tảng | Binary trong gói | Cách cài |
|---|---|---|
| Windows x64 | `bin/windows-amd64/crocquic.exe` | Mở MSI; cài cho user, tự thêm PATH |
| Linux x64 | `bin/linux-amd64/crocquic` | `sudo ./scripts/install.sh`, hoặc gói .deb |
| Linux ARM64 | `bin/linux-arm64/crocquic` | Cùng bộ cài, tự chọn ARM64 |
| macOS Intel | `bin/darwin-amd64/crocquic` | Mở Install.command hoặc chạy bộ cài Unix |
| macOS Apple Silicon | `bin/darwin-arm64/crocquic` | Cùng bộ cài, tự chọn ARM64 |

Bộ cài Unix đặt lệnh vào `/usr/local/bin`, đường dẫn thông dụng của Linux/macOS.
Gói .deb đặt lệnh vào `/usr/bin`. Không cần Go runtime để chạy các binary này.
Nếu shell đã được người dùng tùy biến bỏ các thư mục này khỏi PATH thì cần khôi
phục PATH tương ứng. Trong ZIP portable có thể gọi binary bằng đường dẫn đầy đủ.

Source có các gói tar.gz cho Linux/macOS và .deb cho Linux. Các gói này cũng
có thể xây lại bằng `python3 scripts/package_release.py --deb`.
Gói Linux tar.gz có sẵn deploy/install-relay.sh và service systemd.
Xem RELAY_INTERNET_VI.md để triển khai relay public.

Các installer/binary hiện chưa được ký Authenticode hoặc Apple notarization.
macOS/Windows có thể yêu cầu xác nhận khi mở tệp tải về. Chưa kiểm thử cài/gỡ
native trên Mac/Windows trong môi trường phát triển Linux này.
Linux ARM64 cũng mới được cross-build; xem TEST_REPORT.md để phân biệt kết quả.

Sau cài, cú pháp giống nhau ở ba hệ điều hành:

    crocquic send file.txt
    crocquic RECEIVE-CODE
    crocquic --relay PUBLIC_IP:9009 --pass RELAY_PASSWORD send file.txt

Tên option giữ cách viết cũ. Scope hiện tại là file/text/folder, resume, LAN,
relay và direct QUIC; không có web/SSH/stored-transfer/proxy stream.
