# Chính sách giao thức của crocquic .3

Luồng điều khiển, PAKE, file/resume, relay và direct của chương trình chạy qua
QUIC streams. QUIC chạy trên UDP; multicast discovery, DNS và STUN dùng UDP
riêng cho chức năng tìm peer/địa chỉ. Khi UDP không kết nối được, chương trình
báo lỗi hoặc chọn một đường QUIC khác; không dùng TCP làm phương án dự phòng.

Các điểm cưỡng chế:

1. `croc.New` công khai luôn bật giao thức ứng dụng QUIC, dù caller truyền
   `UseQUIC: false`; cờ cũ không bật lại một backend mạng khác.
2. CLI chỉ cấp QUIC manager cho dialer/listener. Chưa khởi tạo thì lỗi.
3. `quictransport.ResolveUDPAddr` và `UDPResolverAt` dùng chung chính sách UDP.
   DNS truncated không được phép chuyển sang stream socket.
4. ICE chỉ có UDP4/UDP6, host/server-reflexive candidates và STUN UDP.
   Active stream ICE tắt; candidate không phải UDP bị từ chối trước khi xử lý.
5. Mọi hàm mở mạng/resolver được cấp cho ICE đi qua `udpOnlyNet`. Các API stream
   do interface thư viện yêu cầu chỉ trả lỗi; không giao yêu cầu đó cho OS.
6. Progressbar là bản source-local đã bỏ HTTP server. `net/http` không có trong
   đồ thị import của binary CLI.
7. Clipboard X11 chỉ được gọi với display Unix cục bộ được chỉ định rõ;
   display từ xa/SSH-forwarded bị bỏ qua. Mã nhận vẫn được in trong terminal.

Go/Pion vẫn có một số kiểu và code dùng chung mang tên TCP, cũng như kiểm thử
từ chối TCP và patch lịch sử. Điều đó không đồng nghĩa một socket TCP được mở.
Không hứa xóa TCP khỏi bản thân Go runtime hoặc mọi thư viện; tiêu chí của bản
này là các đường kết nối của chương trình không dùng hoặc fallback sang TCP.

Kiểm chứng độc lập:

- `go test ./...`: gồm các test gọi thử toàn bộ API stream của ICE và test DNS
  truncated; chúng phải bị chặn trước khi có thể mở mạng.
- `python3 scripts/check_network_policy.py`: kiểm tra source và dependency CLI.
- `python3 scripts/test_crocquic.py --qlog`: trên Linux x64, tiến trình truyền file
  kế thừa bộ lọc kernel; mở Internet stream socket làm tiến trình bị SIGSYS.
- qlog phải có QUIC Initial/Handshake/1RTT, handshake hoàn tất, ALPN relay và
  direct đúng, cùng STREAM frames chứa dữ liệu; không chỉ dựa vào tên log UDP.
- File nhận được so SHA-256; kiểm tra cả resume và reconnect.

Các kiểm chứng này có phạm vi cụ thể. Kiểm thử loopback không chứng nhận mọi
mạng NAT/ISP; cross-build không thay native test trên Mac/Windows/ARM64.
Tình trạng thực tế nằm trong TEST_REPORT.md.
