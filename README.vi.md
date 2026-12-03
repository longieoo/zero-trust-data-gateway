# Zero Trust Data Gateway

> 🇬🇧 **[English](README.md)** | 🇻🇳 **Tiếng Việt** (`README.vi.md`)

[![CI Verification](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml)
[![DevSecOps Security](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/security.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/security.yml)
[![Security Portal](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/pages.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/pages.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776ab.svg)](pyproject.toml)
[![OPA v1.4.2](https://img.shields.io/badge/OPA-v1.4.2-7c3aed.svg)](https://www.openpolicyagent.org/)
[![PostgreSQL 16 FORCE RLS](https://img.shields.io/badge/PostgreSQL-16%20FORCE%20RLS-0284c7.svg)](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)
[![RFC 8705 mTLS](https://img.shields.io/badge/Security-RFC%208705%20mTLS-dc2626.svg)](https://datatracker.ietf.org/doc/html/rfc8705)

Cổng truy cập dữ liệu đa tổ chức (Multi-Tenant) theo kiến trúc Zero Trust, xây dựng với Python (FastAPI), Open Policy Agent (Rego), PostgreSQL 16 và Nginx. Mọi yêu cầu được xác thực và kiểm soát xuyên suốt từ `mTLS X.509 → RFC 8705 JWT → Chính sách OPA ký số kép Ed25519 → PostgreSQL FORCE RLS + che cột SQL 'REDACTED'`, đi kèm phê duyệt truy cập có thời hạn, phân trang keyset ràng buộc phiên, kiểm toán mã hóa AES-GCM và kiểm chứng khôi phục cô lập `--network none`.

> 🌐 **Liên kết Trực tuyến:** [Cổng Kiểm chứng & Chính sách Bảo mật](https://longieoo.github.io/zero-trust-data-gateway/) · [OpenAPI 3.1 Explorer](https://longieoo.github.io/zero-trust-data-gateway/api.html) · [Mở Codespaces 1-Click](https://codespaces.new/longieoo/zero-trust-data-gateway)

![Giao diện Web UI Zero Trust Data Gateway](docs/images/showcase/01-analyst-rls-ddm.png)

## Điểm nhấn Kỹ thuật Chính

* **Cô lập Multi-Tenant (`FORCE RLS`) & Che mờ PII trong SQL:** `tenant_id` được tra cứu phía máy chủ, gắn cứng vào JWT và áp qua `set_config` theo giao dịch cùng `AS RESTRICTIVE` + `FORCE ROW LEVEL SECURITY` trên cả 3 bảng (`2.003` dòng dữ liệu tổng hợp), che PII trực tiếp bằng `'REDACTED'::text` trong câu lệnh SQL PostgreSQL.
* **mTLS Token Binding (`RFC 8705`) & Phiên PostgreSQL dùng chung:** Nginx tước bỏ header giả mạo, xác thực chứng chỉ X.509 và gắn `X-Gateway-Proxy-Secret`; Gateway đối chiếu serial chứng chỉ trong JWT và kiểm tra thu hồi `jti` theo thời gian thực trên bảng `gateway_auth.sessions`.
* **Phát hành Chính sách ký số kép Ed25519 & Impact Analysis:** Các bản phát hành chính sách được định danh bằng SHA-256, ký ngoại tuyến bởi 2 khóa Ed25519 độc lập, kích hoạt nguyên tử (`compare-and-swap`) và mô phỏng tác động trên lịch sử tenant (`/api/v1/policies/impact`) trước khi triển khai.
* **Phê duyệt Có thời hạn & Phân trang Keyset Ràng buộc:** Bảng nhạy cảm (`production`) yêu cầu grant còn hạn (`60–3.600s`) do admin khác cùng tenant duyệt và đánh giá đồng thời với ABAC; phân trang dùng keyset cursor ký HMAC (TTL 10 phút) ràng buộc user, `jti`, resource, `policy_revision` và `page_size`.
* **Kiểm toán Mã hóa AES-GCM & Tái lập Quyết định (`Decision Replay`):** Nhật ký 3 pha SQLite WAL (`received` / `intent` / `response`) mã hóa snapshot ngữ cảnh bằng AES-GCM (gắn AAD), cho phép `/api/v1/audit/{request_id}/replay` tái lập chính xác quyết định OPA lịch sử mà không chạm bảng nghiệp vụ.
* **Cơ chế Fail-Closed `503` & Sao lưu Khôi phục Cô lập:** Không cache quyết định `ALLOW`—sự cố OPA hoặc file release bị sửa trái phép lập tức đóng an toàn `HTTP 503` (`db_queried: false`); bản sao lưu mã hóa (`pg_dump` + SQLite WAL + PKI) được kiểm chứng khôi phục trong container `--network none`.

## Kiến trúc Hệ thống

```mermaid
flowchart TD
    Client["Client (Trình duyệt / cURL / Script)<br/>mTLS X.509 + Bearer JWT (RFC 8705)"]

    subgraph Edge ["1. Edge Ingress PEP (Nginx :28443)"]
        Proxy["Nginx Reverse Proxy<br/>- Bắt tay TLS 1.2/1.3 & mTLS X.509<br/>- Ghi đè X-Gateway-Device-* & xóa X-Forwarded-For<br/>- Chèn X-Gateway-Proxy-Secret + Rate limit /auth/login"]
    end

    subgraph PEP ["2. Gateway PEP (FastAPI :8000)"]
        GatewayAPI["FastAPI Gateway<br/>- Kiểm Proxy Secret, JWT Serial & Session PostgreSQL<br/>- Kiểm Access Grant còn hạn & Bound Keyset Cursor<br/>- Đối chiếu Contract ViewPlan & Fail-Closed"]
    end

    subgraph PIP ["3. Attribute PIP (Server-side Provider)"]
        Provider["Context Provider<br/>- Account/Device Registry & Auth Version<br/>- Peer IP, Office Subnet & Giờ Asia/Bangkok<br/>- Mô hình rủi ro heuristic (10 / 50 / 90)"]
    end

    subgraph PDP ["4. Policy PDP (OPA :8181) + Control Plane"]
        OPA["Open Policy Agent v1.4.2<br/>- Đánh giá 12 luật ABAC + ViewPlan trong 1 request<br/>- Combiner Deny-Overrides (Python)"]
        Releases["Offline Signed Releases<br/>- 2 chữ ký Ed25519 + SHA-256<br/>- Active Pointer nguyên tử"]
    end

    subgraph DEP ["5. Data PEP & Lưu trữ An toàn"]
        Postgres[("PostgreSQL 16 (:5432)<br/>- Role gateway_reader (chỉ SELECT)<br/>- SET LOCAL tenant/scope/department<br/>- AS RESTRICTIVE + FORCE RLS + SQL REDACTED")]
        Sessions[("PostgreSQL Session Store<br/>- Schema gateway_auth.sessions<br/>- Role gateway_session tách biệt")]
        Stores[("SQLite WAL (AES-GCM)<br/>- Audit 3 pha & Decision Replay<br/>- Access Grants có thời hạn")]
    end

    Client -->|HTTPS :28443| Proxy
    Proxy -->|Mạng internal=true| GatewayAPI
    GatewayAPI --> Provider
    GatewayAPI <-->|REST API| OPA
    Releases -.->|Đọc & xác thực chữ ký| GatewayAPI
    GatewayAPI -->|Transaction-local RLS + SQL Masking| Postgres
    GatewayAPI <-->|Allowlist jti| Sessions
    GatewayAPI <-->|Audit & Grants| Stores
```

Hệ thống triển khai 4 container Docker cho 5 lớp trách nhiệm; chỉ Nginx mở cổng loopback `https://127.0.0.1:28443`, toàn bộ dịch vụ phía sau nằm trong mạng Docker cô lập `internal: true`:

* **Edge Ingress PEP (`Nginx :28443`):** Kết cuối TLS 1.2/1.3 + mTLS X.509, giới hạn tần suất `/auth/login` (`5 req/min`), ghi đè header chống giả mạo và gắn `X-Gateway-Proxy-Secret`.
* **Gateway PEP & Attribute PIP (`FastAPI :8000`):** Kiểm tra proxy secret, serial binding RFC 8705, phiên PostgreSQL dùng chung, access grant, cursor HMAC và hợp đồng ViewPlan (`app/gateway/`); thu thập danh tính, IP/subnet, múi giờ `Asia/Bangkok` và tín hiệu rủi ro từ phía máy chủ.
* **Policy PDP (`OPA v1.4.2 :8181`):** Đánh giá đồng thời 12 luật ABAC phân tầng (`P01–P12`, `policies/engine.rego` & `policies/gateway.rego`) trong một lượt gọi và phân giải xung đột theo `deny-overrides`.
* **Data PEP & Kho Lưu trữ (`PostgreSQL 16 :5432` + `SQLite WAL`):** Thực thi `SELECT`-only dưới role `gateway_reader` kèm `FORCE RLS` và che cột SQL, lưu phiên dùng chung tại `gateway_auth.sessions`, và lưu trạng thái kiểm toán/cấp quyền AES-GCM trong `audit.sqlite` và `access.sqlite`.

Chi tiết kỹ thuật: [Kiến trúc & Mô hình Đe dọa](docs/portfolio-architecture.md) · [Đặc tả API](docs/api-reference.md)

## Minh họa Thực tế

<table>
  <tr>
    <td width="50%">
      <img src="docs/images/showcase/01-analyst-rls-ddm.png" alt="RLS va che cot PII trong SQL" /><br/>
      <sub><strong>1. Tenant RLS &amp; SQL Masking:</strong> <code>analyst</code> chỉ thấy dữ liệu đúng tenant/phòng ban với PII trả về <code>REDACTED</code>.</sub>
    </td>
    <td width="50%">
      <img src="docs/images/showcase/05-access-governance.png" alt="Phe duyet truy cap co thoi han" /><br/>
      <sub><strong>2. Phê duyệt Có thời hạn:</strong> Tạo yêu cầu, admin khác phê duyệt, hết hạn thật 60s và thu hồi tức thì.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/showcase/06-decision-replay.png" alt="Kiem toan AES-GCM va Decision Replay" /><br/>
      <sub><strong>3. Audit AES-GCM &amp; Decision Replay:</strong> Tái lập quyết định <code>MATCH</code> từ snapshot mã hóa (<code>db_queried: false</code>).</sub>
    </td>
    <td width="50%">
      <img src="docs/images/showcase/07-policy-impact.png" alt="Phan tich tac dong chinh sach" /><br/>
      <sub><strong>4. Phân tích Tác động Chính sách:</strong> Phát hiện <code>MASK_CHANGED</code> trên lịch sử tenant trước khi kích hoạt Dual Ed25519.</sub>
    </td>
  </tr>
</table>

<details>
<summary>Xem thêm ảnh Web UI &amp; Terminal thực tế</summary>

* **Từ chối thiết bị chưa đăng ký (`403 UNTRUSTED_DEVICE`):**
  ![Từ chối thiết bị không tin cậy](docs/images/showcase/03-untrusted-device.png)
* **Từ chối vượt mức nhạy cảm (`403 INSUFFICIENT_CLEARANCE`):**
  ![Từ chối thiếu clearance](docs/images/showcase/08-insufficient-clearance.png)
* **Đọc `production` sau khi được phê duyệt (`grant_id`):**
  ![Đọc production sau phê duyệt](docs/images/showcase/09-production-approved.png)
* **CLI — Kiểm tra Health mTLS & Đăng nhập RFC 8705:**
  ![CLI mTLS Health và Login](docs/images/terminal/01-mtls-health-login.png)
* **CLI — Cô lập Multi-Tenant & Che mờ SQL:**
  ![CLI Cô lập Multi-Tenant](docs/images/terminal/02-multitenant-rls-ddm.png)
* **CLI — Ràng buộc Token RFC 8705 & Chống giả mạo Header:**
  ![CLI Token Binding và Anti-Spoofing](docs/images/terminal/03-token-binding-spoofing.png)
* **CLI — Fail-Closed (`503`), Decision Replay & Isolated Restore:**
  ![CLI Fail-Closed Replay Restore](docs/images/terminal/06-failclosed-replay-recovery.png)

</details>

## Kết quả Kiểm chứng & Benchmark (`2026-12-03`)

Cổng xác minh `python -m scripts.verify_release` đạt **11/11 bước (`exit 0`)** với mã băm đã khóa `source_sha256 = 6b8e5abe34dcc461acdd4790a82d3d63b07105bddf5d31014d5cd7d5a4a95dd2`:

| Bộ kiểm thử | Kết quả | Minh chứng gốc |
|---|---|---|
| **Python + OPA `1.4.2` thật** | **360 passed**, 0 failed/skipped (`171.480s`) | [evidence/pytest.xml](evidence/pytest.xml) |
| **Node UI Session Unit Tests** | **PASS** (`exit 0`) | [tests/ui/gateway_session.cjs](tests/ui/gateway_session.cjs) |
| **Live Docker E2E (`mTLS`, `RLS`, Releases)** | **32 / 32 PASS** (`4.972s`) | [evidence/live-validation.json](evidence/live-validation.json) |
| **Access Governance, Expiry 60s thật & Keyset** | **22 / 22 PASS** (`63.283s`) | [evidence/governance.json](evidence/governance.json) |
| **Playwright Chromium (Client Cert thật)** | **10 / 10 PASS** | [evidence/browser.json](evidence/browser.json) |
| **Sao lưu Mã hóa & Khôi phục `--network none`** | **31 files**, `2.003` rows, **804** encrypted snapshots OK | [evidence/recovery.json](evidence/recovery.json) |
| **Dependency Audit (`pip-audit`)** | **64 packages**, **0 lỗ hổng** | [evidence/dependency-audit.json](evidence/dependency-audit.json) |

Benchmark HTTPS vòng kín (`300` mẫu đo + `30` warmup, xác thực CA, giới hạn `100` dòng, bật audit & shared PG sessions — [benchmark.json](evidence/benchmark.json)):

| Đồng thời (`concurrency`) | Mẫu đo | Độ trễ $P_{50}$ (ms) | Độ trễ $P_{95}$ (ms) | Thông lượng (RPS) | Lỗi | OPA Eval $P_{50}$ (ms) |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | 100 | **49.46** | 60.72 | 20.10 | 0 | **0.999** |
| **5** | 100 | **92.24** | 132.26 | **51.27** | 0 | **1.142** |
| **10** | 100 | **186.94** | 261.60 | **51.51** | 0 | **1.149** |

![Biểu đồ Độ trễ và Thông lượng Benchmark](docs/images/charts/benchmark-latency-rps.png)

Phân tích chi tiết và phương pháp đo: [Báo cáo Kết quả Kiểm chứng](docs/portfolio-results.md).

## Khởi chạy nhanh

Yêu cầu Python `3.12` và Docker + Docker Compose:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-lock.txt

python -m scripts.portfolio init   # Sinh Root CA, chứng chỉ mTLS, khóa Ed25519/AES & mật khẩu vào .gateway/
python -m scripts.portfolio up
python -m scripts.seed_portfolio --rows 1000

curl --cacert .gateway/tls/ca.crt https://127.0.0.1:28443/health
python -m scripts.export_device    # Xuất file .p12 cho trình duyệt để mở Web UI tại https://127.0.0.1:28443
python -m scripts.portfolio down
```

Cấu trúc mẫu thư mục runtime: [.gateway.example/README.md](.gateway.example/README.md) · Hướng dẫn vận hành chi tiết: [Runbook Vận hành](docs/portfolio-demo.md)

## Đánh đổi Kiến trúc & Hướng phát triển

* **Lưu trữ đơn nút & Quản lý khóa cục bộ:** Kho SQLite WAL (`synchronous=FULL`) và cặp khóa ký Ed25519 đang chạy trên một host (chưa tách sang KMS/HSM hay SIEM outbox phân tán); giao dịch đổi trạng thái grant và ghi response audit thực thi độc lập.
* **Ranh giới tin cậy tại Gateway PEP:** Biến phiên `SET LOCAL` trong PostgreSQL được Gateway thiết lập sau khi xác thực; vì vậy PostgreSQL RLS bổ trợ chứ không thay thế việc bảo vệ chính host chạy Gateway.
* **Hướng mở rộng:** Tích hợp OIDC Authorization Code + PKCE (giữ nguyên RFC 8705 cert binding), Trino OPA SQL adapter, Audit Outbox + OpenTelemetry và kiến trúc đa replica (High Availability).

## Tài liệu Kỹ thuật

[Kiến trúc & Mô hình Đe dọa](docs/portfolio-architecture.md) · [Đặc tả API](docs/api-reference.md) · [Runbook Vận hành](docs/portfolio-demo.md) · [Sao lưu & Khôi phục](docs/operations.md) · [Kết quả Kiểm chứng](docs/portfolio-results.md) · [Đánh giá An ninh](docs/security-review.md) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md)
