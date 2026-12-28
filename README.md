# DangHa LMS

Node.js 24, Vercel Functions, Vercel Blob riêng tư. Chạy npm ci và npm run build. Thư mục xuất bản là public. Chỉ triển khai trên HTTPS.
Kết nối một kho Vercel Blob private và đặt BLOB_READ_WRITE_TOKEN trong môi trường máy chủ. DH_SETUP_HASH là SHA-256 dạng hex của mã kích hoạt một lần do chủ trang giữ. Không tải mã hoặc thông tin xác thực lên GitHub.

Tài khoản đầu tiên phải có mã kích hoạt. Các tài khoản sau là học sinh. Chia sẻ mã lớp riêng với học sinh. Dùng biệt danh nếu có thể. Học sinh tự xác nhận hoàn thành. Quyền xem video YouTube tùy cài đặt trên YouTube.
Video MP4, WebM tải thẳng vào Blob. Dữ liệu lớp và tài khoản lưu dưới dạng ảnh chụp SQLite trong kho riêng với ghi có điều kiện theo ETag. Phù hợp thử nghiệm lớp nhỏ. Cần theo dõi dung lượng, lưu lượng và số thao tác trên Vercel. Chưa có tự đặt lại mật khẩu hoặc sao lưu ngoài kho. Chưa thử tải nhiều người dùng đồng thời. Với nhiều lớp hoạt động cùng lúc, nên chuyển dữ liệu quan hệ sang Postgres và giữ Blob cho video.
