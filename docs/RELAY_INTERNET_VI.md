# Relay Internet cho crocquic 11.6.5-quic.3

## Cần chuẩn bị

- Một máy Linux x64 hoặc ARM64 có IP công khai và cho phép nhận UDP.
  Có thể là VPS/VM có public IP hoặc máy ở nhà có thể forward cổng trên router.
- Mở inbound **UDP 9009** ở firewall của máy và Security Group/firewall cloud.
- Máy gửi và nhận dùng crocquic; relay công cộng của croc gốc không tương thích.
- Không cần domain, Go runtime, chứng chỉ hay khóa riêng chép tay khi dùng binary.

Relay chỉ chuyển các QUIC stream đã ghép cặp; mã nhận và PAKE/AES-GCM vẫn xác thực,
mã hóa giữa hai peer. TLS identity sinh trong RAM, không yêu cầu tạo file CA/key.
Không được hiểu chứng chỉ tự sinh là danh tính relay đã được CA công cộng xác minh.

## 1. Cài trên Ubuntu/Debian có systemd

Tải gói Linux đúng kiến trúc từ bản phát hành và đưa lên máy chủ.
Ví dụ x64:

```sh
tar -xzf crocquic-11.6.5-quic.3-linux-amd64.tar.gz
cd crocquic-11.6.5-quic.3-linux-amd64
sudo ./deploy/install-relay.sh
```

Với ARM64, thay `linux-amd64` thành `linux-arm64`.
Nếu dùng full source ZIP, giải nén rồi chạy cùng lệnh từ thư mục `crocquic`.

Bộ cài tự thực hiện:

1. Cài binary đúng kiến trúc vào `/usr/local/bin/crocquic`.
2. Tạo mật khẩu relay ngẫu nhiên 48 ký tự hex trong `/etc/crocquic/relay.env`
   với quyền 600. Cài lại giữ mật khẩu đã có.
3. Cài và bật `crocquic-relay.service`, tự khởi động lại khi lỗi và sau reboot.
4. Chạy relay bằng tài khoản systemd DynamicUser, khóa phiên TLS sinh tự động.

Đọc thông tin và kiểm tra dịch vụ:

```sh
sudo cat /etc/crocquic/relay.env
sudo systemctl status crocquic-relay --no-pager
sudo journalctl -u crocquic-relay -n 50 --no-pager
sudo ss -lunp 'sport = :9009'
```

`CROC_PASS` trong file là mật khẩu vào relay. Nó khác mã nhận từng lượt gửi và
khác khóa mã hóa nội dung giữa hai peer.

## 2. Mở đường UDP ra Internet

Nếu Ubuntu dùng UFW:

```sh
sudo ufw allow 9009/udp
sudo ufw status
```

Bộ cài không tự bật hoặc reset firewall. Trên cloud, thêm inbound rule:

| Thuộc tính | Giá trị |
|---|---|
| Protocol | UDP |
| Destination port | 9009 |
| Source | IP máy gửi/nhận, hoặc Internet nếu bạn mở relay công khai |

Không cần mở 9010–9013: đó là ID kênh logic trên một kết nối QUIC, không phải
các cổng mạng vật lý riêng. Máy gửi/nhận cần được phép tạo kết nối UDP ra ngoài.

Nếu đặt tại nhà, forward **UDP 9009 → IP LAN của máy relay:9009**. Nếu ISP dùng
CGNAT và không cấp địa chỉ vào được từ Internet, chỉ forward trên router nhà
không đủ; cần public IP, relay ở nơi khác hoặc một tunnel thực sự hỗ trợ UDP.
Máy ảo VMware NAT còn có lớp NAT của VMware; VPS public IP dễ kiểm tra hơn.

Nếu dùng domain, tạo bản ghi A trỏ tới public IP. Domain phải trỏ trực tiếp tới
relay; proxy HTTP/reverse proxy web không chuyển giao thức QUIC riêng của crocquic.

Render Web Service công khai HTTP/WebSocket ở lớp web, không công khai listener
UDP tùy ý. Vì vậy không dùng Render Web Service làm relay UDP trực tiếp này.
HTTP/3 của một nền tảng không đồng nghĩa hỗ trợ ALPN riêng `crocquic-file/2`.

## 3. Kiểm tra từ máy bên ngoài

Thay `IP_PUBLIC` bằng IP thật của máy chủ, không dùng 127.0.0.1 hoặc IP LAN:

```powershell
crocquic --relay IP_PUBLIC:9009 probe
```

Lệnh phải in `QUIC/UDP relay reachable ...`. Probe xác nhận QUIC relay trả lời;
chưa chứng nhận mật khẩu đúng hoặc một lượt gửi/nhận hoàn tất.

## 4. Gửi/nhận trên hai máy Windows

Thay `MAT_KHAU_RELAY` bằng giá trị CROC_PASS đọc ở máy chủ.
Máy gửi:

```powershell
crocquic --relay IP_PUBLIC:9009 --pass "MAT_KHAU_RELAY" send --no-local --transport relay .\demo.txt
```

Máy nhận:

```powershell
crocquic --relay IP_PUBLIC:9009 --pass "MAT_KHAU_RELAY" --out .\received MA_NHAN
```

Thay `MA_NHAN` bằng mã máy gửi hiển thị; xác nhận nhận file khi được hỏi.
Trên Linux/macOS dùng cùng cú pháp, đường dẫn `./demo.txt`, `./received`.

`--no-local --transport relay` giúp kiểm tra chắc chắn dữ liệu đi qua relay
Internet. Không thêm `--local` khi kiểm tra này. Khi đã xác nhận relay chạy được,
có thể bỏ hai option để `auto` thử direct QUIC và fallback sang QUIC relay.

## 5. Nhớ cấu hình để các lần sau chỉ gõ lệnh ngắn

Ở máy gửi, thêm `--remember` vào lượt gửi đầu:

```powershell
crocquic --relay IP_PUBLIC:9009 --pass "MAT_KHAU_RELAY" --remember send .\demo.txt
```

Ở máy nhận, thêm `--remember` vào lượt nhận đầu:

```powershell
crocquic --relay IP_PUBLIC:9009 --pass "MAT_KHAU_RELAY" --remember MA_NHAN
```

Sau đó:

```powershell
crocquic send .\demo.txt
crocquic MA_NHAN
```

Lưu ý `--remember` lưu mật khẩu relay trong profile người dùng, không lưu mã nhận
tự sinh hoặc khóa phiên. Giữ profile đó ở tài khoản Windows/Linux/macOS của bạn.

## Chạy nhanh không cài service

Nếu chỉ thử tạm trong một terminal server:

```sh
./crocquic relay --host 0.0.0.0 --port 9009
```

Cách này dùng mật khẩu relay mặc định `pass123` nếu chưa cấu hình CROC_PASS.
Client có thể bỏ `--pass` cho lượt test mặc định. Service installer ở mục 1 dùng
mật khẩu ngẫu nhiên riêng, nên client phải truyền đúng mật khẩu ở mục 4.

## Chẩn đoán

| Hiện tượng | Kiểm tra |
|---|---|
| Probe timeout | IP public, UDP 9009, rule firewall máy/cloud, forward và CGNAT |
| Relay khởi động báo address in use | Dừng phiên relay cũ của bạn hoặc chọn port khác ở cả server/client |
| Probe được nhưng gửi không được | Mật khẩu relay, mã nhận, phiên bản hai client/relay và log dịch vụ |
| Máy nhận không tìm được sender | Cùng endpoint/password; không bật `--local`; sender còn chạy |
| UDP bị chặn | Kết nối sẽ lỗi; chương trình không chuyển sang TCP |
| Direct không được nhưng relay được | NAT/firewall có thể không cho ICE direct; dùng `--transport relay` |

Trong debug log, tìm `QUIC committed data route=relay` hoặc `...=direct`.
Muốn kiểm tra giao thức thực tế, dùng qlog (`QLOGDIR`) hoặc Wireshark decode cổng
UDP 9009 thành QUIC trong ca ép relay. Lưu lượng SSH/scp để quản trị/copy binary
lên server là hoạt động quản trị riêng; lọc theo PID/cổng của crocquic khi đánh giá.

## Nguồn triển khai

- Render Web Services: https://render.com/docs/web-services
- Ubuntu firewall: https://ubuntu.com/server/docs/how-to/security/firewalls/
- QUIC transport (RFC 9000): https://www.rfc-editor.org/rfc/rfc9000

Bộ cài đã có bài test staging không thay dịch vụ/firewall thật. Việc khởi chạy
systemd, NAT thực tế và đường Internet phải xác nhận trên máy chủ có quyền và IP
public của bạn; môi trường phát triển không thay thế các bài test đó.
