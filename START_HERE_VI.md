# Bắt đầu với crocquic 11.6.5-quic.3

## Windows

Mở `crocquic-11.6.5-quic.3-windows-amd64.msi` để cài cho tài khoản hiện tại.
Đóng hoàn toàn rồi mở lại PowerShell/Windows Terminal/VS Code. Không chạy lệnh
sửa PATH, tạo CA hoặc chép khóa.

- Gửi: `crocquic send .\demo.txt`.
- Nhận: `crocquic --out .\received MA_VUA_HIEN`.

Nếu dùng ZIP portable chưa cài, thay `crocquic` bằng `.\crocquic.exe`.

## Linux / macOS

Gói có binary ở `bin/linux-amd64`, `bin/linux-arm64`, `bin/darwin-amd64`,
`bin/darwin-arm64`. Từ thư mục dự án: `sudo ./scripts/install.sh` để cài binary
đúng hệ điều hành/kiến trúc vào `/usr/local/bin`.
Trên Mac có thể mở `Install.command`, xác thực tại Terminal khi được hỏi.
Sau đó dùng `crocquic send ./demo.txt` và `crocquic MA_NHAN`.
Binary macOS/ARM64 đã cross-build; xem docs/TEST_REPORT.md về giới hạn native test.

## Gửi ngoài LAN

Bắt đầu từ `docs/RELAY_INTERNET_VI.md`.
Relay Internet cần public IP và mở UDP 9009; không dùng relay công cộng croc gốc.
Nếu có Linux Ubuntu/Debian public IP, bộ cài có sẵn:

    sudo ./deploy/install-relay.sh

Bộ cài tự tạo mật khẩu vào relay. Đọc giá trị bằng:

    sudo cat /etc/crocquic/relay.env

Hai client dùng cùng `--relay IP_PUBLIC:9009 --pass MAT_KHAU_RELAY`.
Thêm `--remember` ở lượt đầu để sau đó chỉ cần `crocquic send ...` / `crocquic MA_NHAN`.

## Kiểm chứng giao thức

Control/file/resume/relay/direct dùng QUIC. Discovery, DNS, STUN dùng UDP.
Không có fallback sang TCP. Nếu UDP bị chặn, kết nối báo lỗi.
Đọc `docs/TEST_REPORT.md` để xem kernel guard, qlog và các ca đã chạy thực tế.
