# Thư mục Mẫu: `.gateway` (Runtime Secrets, PKI & Signed Policy State Blueprint)

Thư mục này là **bản vẽ thiết kế mẫu (Blueprint & Template)** mô tả cấu trúc của thư mục runtime `.gateway/` được sinh ra cục bộ cho **Zero Trust Data Gateway v5.1.0**.

Khi triển khai trên máy cá nhân hoặc CI, thư mục `.gateway/` thực sự được tự động khởi tạo một lần bằng lệnh:

```bash
python -m scripts.portfolio init
```

> Lưu ý: Nếu bạn chỉ dùng chế độ khởi tạo PKI cơ bản (không gồm cấu hình multi-tenant/signed-release của v5.1.0), lệnh tương ứng là `python -m scripts.setup_gateway --hosts localhost 127.0.0.1`. Lệnh `scripts.portfolio init` đã tự động bao gồm bước `setup_gateway` cùng khóa ký Ed25519, tài khoản tenant `beta` và khóa mã hóa audit.

---

## Cấu trúc thư mục `.gateway/` khi được khởi tạo

```text
.gateway/
├── credentials.json                 # Mật khẩu ngẫu nhiên của 7 tài khoản (demo + beta), tuyệt đối không commit
├── gateway.env                      # Biến môi trường secret truyền vào Docker Compose
├── nginx.conf                       # Cấu hình Nginx Edge PEP (mTLS, HSTS, rate limit /auth/login)
├── setup-metadata.json              # Siêu dữ liệu thời điểm khởi tạo, dải mạng văn phòng, giờ làm việc
├── maintainers/                     # Khóa ký Ed25519 tách khỏi container Gateway
│   ├── author.pem                   # Khóa bí mật của người đề xuất chính sách (Author)
│   └── reviewer.pem                 # Khóa bí mật của người phê duyệt độc lập (Reviewer)
├── server/                          # Subtree mount read-only vào Gateway/OPA container (/runtime)
│   ├── deployment.json              # Engine fingerprint gắn với phiên bản Rego/combiner/adapter
│   ├── policies.json                # 12 chính sách ABAC P01–P12 theo múi giờ doanh nghiệp
│   ├── registry.json                # Sổ đăng ký tài khoản (PBKDF2-SHA256 600.000 vòng) & serial thiết bị
│   ├── trusted-policy-keys.json     # Public keys Ed25519 dùng xác thực chữ ký kép của release
│   └── releases/                    # Kho release bất biến định danh theo SHA-256
│       ├── <sha256>.json            # Gói release đã ký 2 chữ ký Ed25519
│       └── active.json              # Con trỏ nguyên tử trỏ tới revision đang có hiệu lực
├── state/                           # Trạng thái bền vững cục bộ (SQLite WAL)
│   ├── audit.sqlite                 # Nhật ký 3 pha (received/intent/response) & snapshot mã hóa AES-GCM
│   └── access.sqlite                # Yêu cầu phê duyệt có thời hạn (grants) & trạng thái thu hồi
├── backups/                         # Các bản sao lưu mã hóa AES-GCM (.ztbackup)
├── exported_devices/                # Chứng chỉ PKCS#12 (.p12) xuất cho trình duyệt qua scripts.export_device
└── tls/                             # Hạ tầng PKI cục bộ (RSA-3072 CA & RSA-2048 Leaf Certs)
    ├── ca.crt / ca.key              # Root Certificate Authority nội bộ
    ├── server.crt / server.key      # Chứng chỉ Server TLS (SAN: localhost, 127.0.0.1, ::1)
    ├── company-device.crt / .key    # Chứng chỉ mTLS thiết bị đã đăng ký trong registry.json
    ├── unregistered-device.crt/.key # Chứng chỉ hợp lệ do CA ký nhưng chưa enroll (dùng test 403)
    └── proxy-headers.conf           # Chèn X-Gateway-Proxy-Secret & ghi đè header chống giả mạo
```

---

## Tại sao `.gateway/` không được đưa lên GitHub?

1. **Nguyên lý Zero Trust:** Khóa riêng (`*.key`, `*.pem`), mật khẩu tài khoản (`credentials.json`), khóa mã hóa audit (`GATEWAY_AUDIT_KEY`), secret proxy (`gateway.env`) và dữ liệu phiên/kiểm toán **tuyệt đối không lưu trong Git**.
2. **Độc lập theo từng máy chủ:** Mỗi môi trường khi clone mã nguồn về sẽ tự sinh Root CA, cặp khóa Ed25519 và mật khẩu mới hoàn toàn độc lập qua `python -m scripts.portfolio init`.
3. **File mẫu trong `.gateway.example/`:** Tất cả giá trị bí mật đều được thay bằng placeholder `<...>` chỉ mang tính minh họa cấu trúc.
