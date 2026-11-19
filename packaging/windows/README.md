# Windows installer

## Dùng bộ cài

Mở `crocquic-11.6.5-quic.3-windows-amd64.msi` bằng Explorer, chờ cài xong,
đóng hoàn toàn các ứng dụng terminal đang mở và mở lại. Có thể gọi
`crocquic send file.txt`, `crocquic MA_NHAN`, `crocquic relay` từ mọi thư mục.
Không cần chạy script để sửa PATH hoặc tạo alias.

- Windows x64; cài cho tài khoản hiện tại vào `%LOCALAPPDATA%\Programs\crocquic`.
- Thêm một mục vào PATH người dùng bằng bảng Environment chuẩn của Windows Installer.
- Gỡ bằng Settings > Apps > Installed apps > crocquic > Uninstall.
- Gỡ các tệp được cài và mục PATH này; giữ thiết lập ứng dụng và file đã truyền.
- Tệp tải về không tự chạy. Người dùng cần mở MSI một lần để bắt đầu cài đặt.
- Nếu trước đó tự cài một bản khác ở một thư mục PATH khác, Windows có thể tìm
  thấy bản đó trước. Dùng `Get-Command crocquic` để kiểm tra khi cần chẩn đoán.

MSI hiện chưa được ký Authenticode. Bản này đóng gói lại executable QUIC .3;
không thay đổi giao thức, tính năng hoặc tên option.

## Xây lại

Cần Python 3, `wixl` và `msitools`. Đã xây/kiểm tra với msitools 0.106.
Tạo `crocquic.exe` ở thư mục gốc bằng `scripts/build.ps1` hoặc `scripts/build.sh`
trước, rồi chạy từ thư mục dự án:

```sh
python3 scripts/build_windows_msi.py
```

Script tự kiểm tra bảng MSI và giải nén payload để so SHA-256. Chỉ kiểm tra tệp có sẵn:

```sh
python3 scripts/build_windows_msi.py --verify-only
```

Script chuẩn hóa cột Name của Environment thành `=-PATH`, vì wixl 0.106 bỏ dấu
`-` của `Permanent=no`. Giá trị `[~];[INSTALLDIR]` giữ PATH có sẵn và chỉ thêm
một mục. Cả WriteEnvironmentStrings và RemoveEnvironmentStrings được kiểm tra.
Không cài đặt bằng custom action, PowerShell, cmd, hoặc tải thêm thành phần.

ProductVersion nội bộ của MSI là `11.6.503`: patch upstream 5 và bản QUIC 3.
Tên sản phẩm và `crocquic --version` vẫn là `11.6.5-quic.3`.
Khi ra bản kế tiếp, tăng số bản QUIC trong ProductVersion, tạo Product Id mới,
giữ UpgradeCode và GUID của các component có cùng đường dẫn/chức năng.

## Checklist native Windows còn cần chạy

Thực hiện trên tài khoản hoặc VM thử nghiệm sạch, chưa có crocquic trong PATH:

1. Ghi nhận PATH người dùng trước khi cài; nhấp đúp MSI và chờ hoàn tất.
2. Mở lại terminal: `crocquic --version` phải in `11.6.5-quic.3`;
   `Get-Command crocquic` phải trỏ vào thư mục cài ở trên.
3. Gửi/nhận file nhỏ ở hai terminal, xác nhận nội dung hoặc SHA-256.
4. Mở lại cùng MSI để thử sửa chữa/cài lại; PATH không được thêm bản sao.
5. Gỡ qua Settings; mở lại terminal. Executable và mục PATH được cài phải biến mất,
   các mục PATH khác, file đã nhận và thiết lập ứng dụng phải còn nguyên.

Xem `docs/WINDOWS_INSTALLER_TEST_REPORT.md` để biết chính xác phần đã kiểm tra.
