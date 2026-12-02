# Zero Trust Data Gateway (v5.1.0)

> 🇻🇳 **Tiếng Việt** (`README.md`) | 🇬🇧 **[English](README.en.md)**

[![Version: 5.1.0](https://img.shields.io/badge/Version-5.1.0-0f5c4d.svg)](CHANGELOG.md)
[![CI Verification](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml)
[![Architecture: NIST SP 800-207](https://img.shields.io/badge/Architecture-NIST%20SP%20800--207-1d4ed8.svg)](https://csrc.nist.gov/publications/detail/sp/800-207/final)
[![Token Binding: RFC 8705](https://img.shields.io/badge/Security-RFC%208705%20mTLS%20Binding-dc2626.svg)](https://datatracker.ietf.org/doc/html/rfc8705)
[![Engine: OPA v1.4.2](https://img.shields.io/badge/Policy%20Engine-OPA%20v1.4.2-7c3aed.svg)](https://www.openpolicyagent.org/)
[![Database: PostgreSQL 16 FORCE RLS](https://img.shields.io/badge/Database-PostgreSQL%2016%20FORCE%20RLS-0284c7.svg)](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)
[![Releases: Dual Ed25519 Signed](https://img.shields.io/badge/Governance-Dual%20Ed25519%20Signed-d97706.svg)](docs/portfolio-architecture.md)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776ab.svg)](pyproject.toml)

**Zero Trust Data Gateway** là cổng truy cập dữ liệu đa tổ chức (**Multi-Tenant**) kiểm soát toàn trình từ **danh tính thiết bị (mTLS X.509)**, **phiên & token ràng buộc chứng chỉ (RFC 8705)**, **chính sách ABAC ký số kép (OPA Rego + Dual Ed25519)**, đến **lọc dòng (PostgreSQL `FORCE RLS`)** và **che cột nhạy cảm trực tiếp trong SQL (`'REDACTED'`)**, đi kèm **phê duyệt có thời hạn**, **phân trang keyset ràng buộc phiên**, **kiểm toán mã hóa AES-GCM / tái lập quyết định (Decision Replay)** và **sao lưu – khôi phục cô lập**.

![Giao diện Web UI Zero Trust Data Gateway v5.1.0](docs/images/showcase/01-analyst-rls-ddm.png)

> 📄 **Báo cáo Đồ án Hoàn chỉnh v5.1.0 (PTIT — Nhóm 9):** [Xem bản PDF (24 trang)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.pdf) · [Tải bản Word (.docx)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.docx) · [Kết quả kiểm chứng `2026-12-02`](docs/portfolio-results.md)

<details>
<summary><strong>Mục lục nhanh</strong></summary>

1. [Tính năng cốt lõi (v5.1.0)](#1-tính-năng-cốt-lõi-v510)
2. [Kiến trúc tổng quan & Ranh giới tin cậy](#2-kiến-trúc-tổng-quan--ranh-giới-tin-cậy)
3. [Hướng dẫn khởi chạy nhanh](#3-hướng-dẫn-khởi-chạy-nhanh)
4. [Danh bạ tài khoản mẫu & phân quyền Multi-Tenant](#4-danh-bạ-tài-khoản-mẫu--phân-quyền-multi-tenant)
5. [9 Kịch bản kiểm chứng thực nghiệm an ninh](#5-9-kịch-bản-kiểm-chứng-thực-nghiệm-an-ninh)
6. [Kết quả kiểm chứng tổng thể & Định lượng Benchmark](#6-kết-quả-kiểm-chứng-tổng-thể--định-lượng-benchmark)
7. [Danh mục API Endpoints công khai](#7-danh-mục-api-endpoints-công-khai)
8. [Kiểm thử tự động & Cổng xác minh CI](#8-kiểm-thử-tự-động--cổng-xác-minh-ci)
9. [Cấu trúc thư mục dự án](#9-cấu-trúc-thư-mục-dự-án)
10. [Giới hạn kiến trúc, đánh đổi & hướng phát triển](#10-giới-hạn-kiến-trúc-đánh-đổi--hướng-phát-triển)
11. [Tài liệu chuyên sâu & tham khảo](#11-tài-liệu-chuyên-sâu--tham-khảo)

</details>

---

## 1. Tính năng cốt lõi (v5.1.0)

| Thành phần | Cơ chế thực thi trên v5.1.0 |
|---|---|
| **Cô lập tổ chức (Multi-Tenant)** | `tenant_id` xác thực từ registry phía máy chủ và gắn cứng vào JWT; chính sách PostgreSQL `AS RESTRICTIVE` + `FORCE RLS` trên cả 3 bảng với 2.003 dòng dữ liệu tổng hợp (`demo` & `beta`). |
| **Đánh giá & Nghĩa vụ hợp đồng** | Một lượt đánh giá OPA duy nhất (`gateway/evaluation`) cho mỗi request; đối chiếu chặt chẽ `resource`, `tenant`, `scope`, `department`, `columns`, `mask` và `limit` với bản release đã ký trước khi truy vấn SQL. |
| **Quản trị chính sách ký số** | **Signed Policy Releases** dùng chữ ký kép **Ed25519** từ 2 khóa độc lập, định danh bất biến theo SHA-256, kích hoạt compare-and-swap (`--expected`), hỗ trợ **Impact Analysis** & **Rollback** có xác thực. |
| **Phê duyệt truy cập có thời hạn** | **Time-Limited Access Governance**: yêu cầu mục đích 10–500 ký tự, thời hạn 60–3.600 giây, bắt buộc admin khác người gửi cùng tenant phê duyệt; hết hạn thật & thu hồi tức thì. |
| **Phân trang keyset ràng buộc** | **Bound Keyset Pagination**: cursor ký HMAC (TTL 10 phút) ràng buộc user, session `jti`, resource, `policy_revision` và `page_size`; đánh giá lại toàn bộ quyền trên từng trang. |
| **Phiên dùng chung & Kiểm toán** | **Shared PostgreSQL Session Store** (role `gateway_session` tách biệt) + **SQLite WAL Audit** 3 pha (`received` / `intent` / `response`) mã hóa **AES-GCM**, hỗ trợ **Decision Replay**. |
| **Sao lưu & Khôi phục cô lập** | Đóng gói mã hóa AES-GCM cả PostgreSQL (`pg_dump`), SQLite WAL và cấu hình/PKI; kiểm chứng khôi phục trong container cô lập `--network none`. |

---

## 2. Kiến trúc tổng quan & Ranh giới tin cậy

![Sơ đồ kiến trúc và ranh giới tin cậy v5.1.0](docs/images/architecture.png)

Hệ thống triển khai **4 container Docker** (`nginx`, `gateway`, `opa`, `postgres`) đảm nhiệm **5 lớp trách nhiệm logic**; chỉ duy nhất Nginx mở cổng loopback `https://127.0.0.1:28443`, toàn bộ các dịch vụ phía sau nằm trong mạng Docker cô lập (`backend: internal: true`) và không mở port ra host:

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

| Tầng trách nhiệm | Thành phần thực thi | Nhiệm vụ an ninh cốt lõi |
|---|---|---|
| **1. Ingress** | Nginx (`:28443`) | Điểm tiếp xúc mạng duy nhất; xác thực mTLS X.509, giới hạn tần suất `/auth/login` (`5 req/min`), ghi đè header chống giả mạo và gắn `X-Gateway-Proxy-Secret`. |
| **2. Gateway PEP** | FastAPI (`:8000`) | Kiểm `Proxy-Secret`, JWT `cnf.x5t#S256` / serial binding, `auth_version`, session PostgreSQL, cursor HMAC, access grant và contract `view_plan`; đóng an toàn `503` khi lỗi. |
| **3. Attribute PIP** | `app/gateway/provider.py` | Chỉ đọc thuộc tính từ registry phía máy chủ và quan sát trực tiếp từ socket/TLS/đồng hồ hệ thống (`Asia/Bangkok`), không tin dữ liệu tự khai từ client. |
| **4. Policy PDP** | OPA `v1.4.2` + Combiner | Thực thi `policies/engine.rego` & `policies/gateway.rego` trên cùng một bản release đã xác thực 2 chữ ký Ed25519; giải quyết xung đột theo `deny-overrides`. |
| **5. Data PEP** | PostgreSQL 16 (`:5432`) | Role `gateway_reader` chỉ có quyền `SELECT`; mỗi giao dịch chạy `set_config(..., true)` và thực thi `ENABLE` + `FORCE ROW LEVEL SECURITY` cùng che cột `'REDACTED'::text` trong SQL. |

> Chi tiết mô hình đe dọa và phân tích từng ranh giới tin cậy: [docs/portfolio-architecture.md](docs/portfolio-architecture.md) (bản vector sơ đồ: [docs/images/architecture.svg](docs/images/architecture.svg)).

---

## 3. Hướng dẫn khởi chạy nhanh

**Yêu cầu môi trường:** Python `3.12` và Docker + Docker Compose.

### 1. Cài đặt phụ thuộc & khởi tạo Runtime PKI / Ed25519

Chạy từ thư mục gốc repository:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

python -m pip install -r requirements-lock.txt
python -m scripts.portfolio init
python -m scripts.portfolio doctor
```

Lệnh `init` tự động tạo Root CA (RSA-3072), chứng chỉ Server/Client mTLS, cặp khóa ký **Ed25519** (`author.pem`, `reviewer.pem`), khóa mã hóa audit/backup và mật khẩu tài khoản **PBKDF2-SHA256 (600.000 vòng)** vào thư mục `.gateway/` (đã được `.gitignore` loại trừ hoàn toàn; xem cấu trúc mẫu tại [.gateway.example/README.md](.gateway.example/README.md)).

### 2. Khởi động cụm 4 Container & nạp dữ liệu tổng hợp

```bash
python -m scripts.portfolio up
python -m scripts.seed_portfolio --rows 1000
```

Kiểm tra trạng thái sẵn sàng qua kết nối HTTPS xác thực Root CA (không bỏ qua kiểm tra chứng chỉ):

```bash
curl --cacert .gateway/tls/ca.crt https://127.0.0.1:28443/health
# {"version":"5.1.0","opa_ready":true,"database_ready":true,"policy_ready":true,"audit_ready":true,"session_ready":true,"access_ready":true,"policy_revision":"..."}
```

<details>
<summary>Xem minh chứng Terminal thực tế: mTLS Health &amp; Đăng nhập cấp Bearer JWT (RFC 8705)</summary>

![Minh chứng Terminal kiểm tra Health mTLS và đăng nhập cấp JWT](docs/images/terminal/01-mtls-health-login.png)

</details>

### 3. Xuất chứng chỉ trình duyệt (`.p12`) & truy cập Web UI

```bash
python -m scripts.export_device
```

Import file `.p12` của thiết bị `company-device` vào kho chứng chỉ cá nhân của trình duyệt/hệ điều hành theo hướng dẫn được in ra, sau đó mở **`https://127.0.0.1:28443`**. Mật khẩu từng tài khoản được lưu cục bộ tại `.gateway/credentials.json`.

### 4. Dừng cụm dịch vụ

```bash
python -m scripts.portfolio down
```

*(Lệnh `down` dừng các container của dự án hiện tại và giữ nguyên named volumes. Chi tiết runbook vận hành xem tại [docs/portfolio-demo.md](docs/portfolio-demo.md)).*

---

## 4. Danh bạ tài khoản mẫu & phân quyền Multi-Tenant

Tất cả tài khoản đều sử dụng dữ liệu **tổng hợp (synthetic)** và mật khẩu ngẫu nhiên được sinh riêng cho từng máy trong `.gateway/credentials.json` (không hardcode bí mật trong mã nguồn):

| Tài khoản | Tenant | Vai trò (`role`) | Phòng ban | Clearance | Hành vi thực thi mặc định |
|---|---|---|---|---|---|
| **`admin`** | `demo` | `admin` | `data` | `restricted` | Đọc toàn bộ `customers` thuộc `demo` (không che PII ở bản baseline); phê duyệt yêu cầu của user khác trong `demo`. |
| **`data_owner`** | `demo` | `admin` | `data` | `restricted` | Admin độc lập thứ hai trong `demo`, dùng để phê duyệt/thu hồi quyền truy cập `production` cho `engineer` (tránh tự phê duyệt). |
| **`analyst`** | `demo` | `marketing_analyst` | `marketing` | `confidential` | Chỉ xem khách hàng `demo` thuộc phòng `marketing`; 3 cột `email`, `salary`, `national_id` bị che `'REDACTED'`; bị chặn đọc `financial`. |
| **`engineer`** | `demo` | `data_engineer` | `data` | `restricted` | Đọc `production` trong `demo` khi đã có **Access Grant** còn hạn được duyệt; bị chặn đọc chéo `customers` (`DEPARTMENT_MISMATCH`). |
| **`finance`** | `demo` | `risk_analyst` | `finance` | `restricted` | Đọc dữ liệu tài chính `financial` thuộc `demo` theo đúng phòng ban & mức clearance `restricted`. |
| **`beta_admin`** | `beta` | `admin` | `marketing` | `restricted` | Chỉ xem dữ liệu thuộc tenant `beta`; không thể chuyển sang tenant `demo` qua header `X-Tenant-ID`. |
| **`beta_analyst`** | `beta` | `marketing_analyst` | `marketing` | `confidential` | Chỉ xem khách hàng `beta` thuộc phòng `marketing` với PII bị che `'REDACTED'` trực tiếp trong SQL. |

---

## 5. 9 Kịch bản kiểm chứng thực nghiệm an ninh

Toàn bộ các kịch bản dưới đây được xác thực tự động trong bộ kiểm chứng trực tiếp [evidence/live-validation.json](evidence/live-validation.json) (`32/32 PASS`), [evidence/governance.json](evidence/governance.json) (`22/22 PASS`) và [evidence/browser.json](evidence/browser.json) (`10/10 PASS`) trên Chromium với chứng chỉ client thật.

### Kịch bản 1: Cô lập Multi-Tenant, Lọc dòng RLS & Che mờ cột SQL (`DDM`)

* **Vấn đề an ninh:** Cùng truy cập bảng `customers` (2.003 bản ghi thuộc 2 tenant `demo` và `beta`), hệ thống phải vừa cách ly tuyệt đối giữa các tenant (kể cả khi `admin` truy vấn hoặc client tự chèn `X-Tenant-ID`), vừa lọc đúng phòng ban và che mờ cột PII ngay trong nhân PostgreSQL cho vai trò phân tích.
* **Cơ chế bảo vệ:** Chính sách PostgreSQL `AS RESTRICTIVE` cho `tenant_id` kết hợp với `ENABLE` + `FORCE ROW LEVEL SECURITY` và biểu thức `CASE` / literal `'REDACTED'::text` trong SQL SELECT; `tenant_id` được lấy từ account registry phía máy chủ và gắn cứng vào JWT.
* **Minh chứng thực nghiệm:**
  * `analyst` (`demo`) chỉ nhận dòng `marketing` của tenant `demo`, 3 cột `email`, `salary`, `national_id` trả về `REDACTED` ([ảnh đầy đủ](evidence/images/01-trusted-masking.png)):
  ![Analyst chỉ thấy phòng marketing và 3 cột bị che REDACTED](docs/images/showcase/01-analyst-rls-ddm.png)
  * `admin` (`demo`) xem đầy đủ phòng `marketing` và `risk` trong `demo` khi chưa bật mask admin; `beta_admin` chỉ thấy dữ liệu `beta`; client chèn `X-Tenant-ID: beta` không đổi được scope ([chi tiết](evidence/live-validation.json)):
  ![Admin tenant demo xem đầy đủ các phòng ban trong tenant của mình](docs/images/showcase/02-admin-unmasked.png)

<details>
<summary>Xem minh chứng Terminal: Cô lập Multi-Tenant (demo/beta), Force RLS &amp; SQL Masking</summary>

![Minh chứng Terminal cô lập Multi-Tenant và che cột SQL](docs/images/terminal/02-multitenant-rls-ddm.png)

</details>

---

### Kịch bản 2: Xác thực thiết bị mTLS, Ràng buộc Token (`RFC 8705`) & Chống giả mạo Header

* **Vấn đề an ninh:** Kẻ tấn công có thể đánh cắp JWT hợp lệ để gọi từ máy lạ không có chứng chỉ mTLS, dùng chứng chỉ do CA ký nhưng chưa đăng ký thiết bị, hoặc tự chèn các header nội bộ (`X-Gateway-Device-Verified`, `X-Tenant-ID`, `X-Forwarded-For`) để vượt rào kiểm soát.
* **Cơ chế bảo vệ:** Nginx Edge PEP xóa trắng `X-Forwarded-For`, ghi đè `X-Gateway-Device-*` từ `$ssl_client_verify` / `$ssl_client_serial` và chèn `X-Gateway-Proxy-Secret`; Gateway đối chiếu hàm băm/serial chứng chỉ với claim trong JWT (RFC 8705) và sổ đăng ký thiết bị.
* **Minh chứng thực nghiệm:**
  * Kết nối thiếu chứng chỉ hoặc thiết bị chưa đăng ký bị chặn ngay với `HTTP 403` (`UNTRUSTED_DEVICE`, `db_queried: false`) ([ảnh đầy đủ](evidence/images/04-untrusted-device.png)):
  ![Trình duyệt không có chứng chỉ tin cậy bị từ chối UNTRUSTED_DEVICE](docs/images/showcase/03-untrusted-device.png)
  * Mang JWT hợp lệ sang thiết bị/kết nối khác chứng chỉ bị từ chối tức thì `HTTP 401` (`AUTHENTICATION_FAILED`, `db_queried: false`):
  ```json
  {"http": 401, "decision": "DENY", "reason_code": "AUTHENTICATION_FAILED", "db_queried": false}
  ```

<details>
<summary>Xem minh chứng Terminal: RFC 8705 Token Binding &amp; Chống giả mạo Header</summary>

![Minh chứng Terminal RFC 8705 Token Binding và chặn giả mạo header](docs/images/terminal/03-token-binding-spoofing.png)

</details>

---

### Kịch bản 3: Bộ 12 Chính sách ABAC (`P01–P12`), Thuật toán `Deny-Overrides` & Cô lập Phòng ban / Clearance

* **Vấn đề an ninh:** Một yêu cầu có thể đồng thời khớp luật cho phép theo vai trò nhưng vi phạm điều kiện phòng ban, mức nhạy cảm dữ liệu (`clearance`), vị trí mạng, khung giờ làm việc hoặc điểm rủi ro.
* **Cơ chế bảo vệ:** Bộ máy OPA Rego đánh giá đồng thời 12 luật phân tầng; trình kết hợp Python áp dụng thuật toán `deny-overrides` (chỉ cần một luật `Deny` kích hoạt là phủ quyết mọi luật `Permit`, chọn `reason_code` theo độ ưu tiên cao nhất):

| Nhóm | Mã luật | Hiệu lực | Priority | Mã lý do (`reason_code`) | Điều kiện kiểm soát |
|---|---|---|---|---|---|
| **Permit** | `P01–P04` | `Permit` | `10` | `ROLE_PERMISSION`, `WRITE_PERMISSION`, `ADMIN_DELETE`, `INTERN_REPORT` | Quyền theo vai trò & hành động hợp lệ |
| **Phân tách** | `P05` | `Deny` | `80` | `DEPARTMENT_MISMATCH` | Tài nguyên không công khai phải cùng phòng ban (trừ `admin`) |
| **Thẩm quyền** | `P06` | `Deny` | `90` | `INSUFFICIENT_CLEARANCE` | Mức `clearance` của chủ thể phải đáp ứng độ nhạy tài nguyên |
| **Ngữ cảnh** | `P09–P11` | `Deny` | `90` | `UNEXPECTED_LOCATION`, `OUTSIDE_HOURS` | Bắt buộc mạng văn phòng/VPN & trong giờ làm việc `Asia/Bangkok` |
| **Thiết bị & Rủi ro** | `P07–P08`, `P12` | `Deny` | `100–110` | `PRODUCTION_DELETE_PROHIBITED`, `UNTRUSTED_DEVICE`, `HIGH_RISK` | Cấm xóa production, bắt buộc thiết bị tin cậy, chặn `risk >= 70` |

* **Minh chứng thực nghiệm:** `analyst` (`confidential`, phòng `marketing`) truy cập bảng `financial` (`restricted`, phòng `finance`) bị chặn trước SELECT với `HTTP 403`:
  ```json
  {"http": 403, "decision": "DENY", "reason_code": "INSUFFICIENT_CLEARANCE", "db_queried": false}
  ```
  ![Web UI từ chối truy cập bảng financial với INSUFFICIENT_CLEARANCE](docs/images/showcase/08-insufficient-clearance.png)

<details>
<summary>Xem minh chứng Terminal: Xung đột ABAC Deny-Overrides, Clearance &amp; Strict Input Validation</summary>

![Minh chứng Terminal xung đột ABAC và kiểm tra tham số đầu vào](docs/images/terminal/04-abac-conflicts-validation.png)

</details>

---

### Kịch bản 4: Quy trình Phê duyệt Truy cập Có thời hạn (Time-Limited Access Governance)

* **Vấn đề an ninh:** Tài nguyên nhạy cảm như `production` không được mở thường trực; quyền tạm thời phải có mục đích rõ ràng, không cho phép tự duyệt hoặc duyệt chéo tenant, hết hạn thật theo thời gian và không bao giờ vượt qua rào cản ABAC/RLS.
* **Cơ chế bảo vệ:** Bảng yêu cầu trong `access.sqlite` (WAL) yêu cầu điều kiện **AND** sau OPA `ALLOW` và trước khi chạy SQL SELECT: phải có grant `APPROVED`, còn hạn (`60–3.600s`), đúng `id/tenant/role/department/clearance`, và người duyệt phải là `admin` khác người yêu cầu cùng tenant.
* **Minh chứng thực nghiệm:**
  * Danh mục dữ liệu (`GET /api/v1/catalog`) hiển thị `production` cần phê duyệt thêm; gửi yêu cầu thành công (`HTTP 201 PENDING`), duyệt độc lập bởi `data_owner` (`APPROVED`), thu hồi tức thì (`REVOKED`) và kiểm tra hết hạn thật sau 60 giây trả về `HTTP 403 ACCESS_APPROVAL_REQUIRED` ([ảnh đầy đủ](evidence/images/07-access-request-pending.png)):
  ![Danh mục dữ liệu và quy trình yêu cầu truy cập có thời hạn](docs/images/showcase/05-access-governance.png)
  * Sau khi `data_owner` phê duyệt hợp lệ trong cùng tenant `demo`, `engineer` truy cập thành công bảng `production` kèm metadata `grant_id` và thời hạn hiệu lực:
  ![Engineer đọc thành công bảng production sau khi được data_owner phê duyệt](docs/images/showcase/09-production-approved.png)
  * Dù đã được phê duyệt trên `financial`, yêu cầu từ user không đủ clearance vẫn bị ABAC chặn (`403 INSUFFICIENT_CLEARANCE`, `db_queried: false`).

<details>
<summary>Xem minh chứng Terminal: Vòng đời Access Governance &amp; Chống lạm dụng Keyset Cursor</summary>

![Minh chứng Terminal vòng đời phê duyệt truy cập và keyset cursor](docs/images/terminal/05-governance-pagination.png)

</details>

---

### Kịch bản 5: Phân trang An toàn bằng Keyset Cursor Ràng buộc Phiên & Chính sách

* **Vấn đề an ninh:** Dùng `OFFSET` dễ trượt dữ liệu và nếu cursor phân trang không được ràng buộc mật mã, kẻ xấu có thể sửa cursor hoặc mang cursor sang phiên/tài khoản/tenant/chính sách khác để đọc lậu dữ liệu.
* **Cơ chế bảo vệ:** Keyset pagination (`id > last_id`, lookahead +1) kèm cursor ký **HMAC** có TTL 10 phút, ràng buộc đầy đủ `subject`, `session jti`, `resource`, `policy_revision` và `page_size`. Mỗi trang đánh giá lại toàn bộ ABAC, grant, masking và RLS.
* **Minh chứng thực nghiệm:**
  * Đọc trang 2 nối tiếp (25 bản ghi rời rạc với trang 1, vẫn che `REDACTED` đầy đủ) ([ảnh đầy đủ](evidence/images/06-cursor-pagination.png)):
  ![Phân trang keyset trang 2 vẫn giữ nguyên lọc RLS và che mờ REDACTED](docs/images/showcase/04-cursor-pagination.png)
  * Sửa cursor, chuyển sang phiên khác hoặc tenant khác đều bị từ chối trước SELECT (`HTTP 422 INVALID_CURSOR`, `db_queried: false`).

---

### Kịch bản 6: Kiểm toán Mã hóa AES-GCM & Tái lập Quyết định (`Decision Replay`)

* **Vấn đề an ninh:** Kiểm toán viên cần chứng minh tại sao một yêu cầu trong quá khứ được cho phép hay từ chối mà không truy vấn lại bảng dữ liệu nghiệp vụ và không để lọt thông tin giữa các tenant.
* **Cơ chế bảo vệ:** Ba sự kiện kiểm toán (`received` → `intent` → `response`) lưu trong `audit.sqlite` với ràng buộc `UNIQUE(request_id, phase)`; snapshot ngữ cảnh được mã hóa **AES-GCM** (AAD gắn `request_id`/`tenant`/`actor`). API `/replay` chạy lại OPA với đúng snapshot đầu vào và `policy_revision` đã ghi (`db_queried: false`).
* **Minh chứng thực nghiệm:** Tái lập quyết định lịch sử trả về `status: "MATCH"` khớp tuyệt đối cả `decision`, `reason_code`, `winning_policies` và `obligations`; truy vấn replay chéo tenant trả về `UNREPLAYABLE` đồng nhất để chống dò tìm ([ảnh đầy đủ](evidence/images/02-decision-replay.png)):

![Lịch sử kiểm toán và kết quả Decision Replay MATCH](docs/images/showcase/06-decision-replay.png)

---

### Kịch bản 7: Phát hành Chính sách Ký số Kép (`Dual Ed25519`) & Phân tích Tác động (`Impact Analysis`)

* **Vấn đề an ninh:** Một thay đổi chính sách (ví dụ bật che PII cho cả `admin`) có thể gây gián đoạn hoặc mở rộng quyền ngoài ý muốn nếu triển khai mù mà không kiểm tra tác động trước và không có chữ ký đồng thuận kép.
* **Cơ chế bảo vệ:** Đề xuất chính sách được đóng gói theo nội dung (`SHA-256`), yêu cầu **2 chữ ký Ed25519 từ 2 khóa công khai khác nhau** (`author` + `reviewer`), kiểm tra `Impact Analysis` trên lịch sử snapshot của tenant trước khi kích hoạt `compare-and-swap`, và tự động **Fail-Closed (`503 INVALID_POLICY`)** nếu file release bị sửa trái phép.
* **Minh chứng thực nghiệm:**
  * Phân tích tác động phát hiện chính xác bản ghi `admin` chuyển trạng thái `MASK_CHANGED` trước khi kích hoạt ([ảnh đầy đủ](evidence/images/05-policy-impact.png)):
  ![Phân tích tác động chính sách phát hiện MASK_CHANGED cho admin](docs/images/showcase/07-policy-impact.png)
  * Một chữ ký đơn lẻ bị chặn kích hoạt; hai chữ ký kích hoạt thành công (`admin` thấy PII bị che); sửa file release đang active lập tức trả `503 INVALID_POLICY` (`db_queried: false`); rollback về revision cũ khôi phục bình thường.

---

### Kịch bản 8: Cơ chế Đóng An toàn (`Fail-Closed`) khi OPA Sự cố & Thu hồi Phiên Dùng chung

* **Vấn đề an ninh:** Khi bộ máy chính sách OPA gặp sự cố hoặc người dùng đăng xuất (`POST /auth/logout`), hệ thống không được phép "mở cửa tạm" hay chấp nhận lại token cũ trong thời gian còn TTL.
* **Cơ chế bảo vệ:** Không cache quyết định `ALLOW`; mất kết nối OPA trả ngay `HTTP 503 OPA_UNAVAILABLE` (`db_queried: false`); mọi token kiểm tra trạng thái phiên theo thời gian thực trên bảng `gateway_auth.sessions` (PostgreSQL).
* **Minh chứng thực nghiệm:** Dừng container OPA trả `503 OPA_UNAVAILABLE`, khởi động lại OPA tự phục hồi không cần xóa cache; sau `logout`, hai instance session độc lập đều ghi nhận thu hồi và từ chối replay token bằng `HTTP 401 AUTHENTICATION_FAILED`.

---

### Kịch bản 9: Sao lưu Mã hóa Toàn bộ Runtime & Khôi phục Cô lập

* **Vấn đề an ninh:** Dữ liệu kinh doanh, phiên, khóa PKI và lịch sử kiểm toán mã hóa phải sao lưu đồng bộ và chứng minh khôi phục được mà không đụng chạm hay ghi đè volume đang chạy.
* **Cơ chế bảo vệ:** `scripts/backup_restore.py` tạm dừng ngắn proxy/Gateway của đúng Compose project, đóng gói mã hóa **AES-GCM** (`pg_dump` custom + SQLite WAL + PKI/signed releases), sau đó khôi phục vào thư mục mới và kiểm tra PostgreSQL trong container `--network none`.
* **Minh chứng thực nghiệm:** Kiểm chứng tại [evidence/recovery.json](evidence/recovery.json): **31 file** xác thực SHA-256 thành công, **2.003** dòng `customers`, **3/3 bảng** bật `FORCE RLS`, truy vấn thiếu context trả **0 dòng**, SQLite integrity `ok` với **390 snapshot kiểm toán** được xác thực & giải mã thành công.

<details>
<summary>Xem minh chứng Terminal: Fail-Closed (503 OPA Outage), Decision Replay &amp; Isolated Restore</summary>

![Minh chứng Terminal Fail-Closed, Decision Replay và Isolated Restore](docs/images/terminal/06-failclosed-replay-recovery.png)

</details>

---

## 6. Kết quả kiểm chứng tổng thể & Định lượng Benchmark

### 1. Tổng hợp Cổng Xác minh Toàn trình (`Final Gate — 2026-12-02`)

Lần chạy `python -m scripts.verify_release` gần nhất xác nhận **11/11 bước exit 0** với mã băm toàn bộ mã nguồn/cấu hình `source_sha256 = 81103c6224cb8b6e58ea6da8533c3591aa4a8ad39670a9219d851eb953ef13c1` (`source_unchanged: true`):

| Hạng mục kiểm chứng | Kết quả thực thi | Minh chứng gốc |
|---|---|---|
| **Python + OPA `1.4.2` thật** | **359 passed**, 0 failed/error, 0 platform skip (`114.021s`) | [evidence/pytest.xml](evidence/pytest.xml) |
| **Node UI Session Unit Tests** | **PASS** (`exit 0`) | [tests/ui/gateway_session.cjs](tests/ui/gateway_session.cjs) |
| **Live Docker E2E (mTLS, RLS, Signed Releases, Fail-Closed)** | **32 / 32 PASS** (`5.834s`) | [evidence/live-validation.json](evidence/live-validation.json) |
| **Access Governance, Real 60s Expiry & Pagination** | **22 / 22 PASS** (`63.407s`) | [evidence/governance.json](evidence/governance.json) |
| **Trình duyệt thật (Playwright Chromium + Client Cert)** | **10 / 10 PASS** | [evidence/browser.json](evidence/browser.json) |
| **Sao lưu Mã hóa & Khôi phục Cô lập (`--network none`)** | **31 files**, `2.003` rows, **390** snapshots xác thực OK | [evidence/recovery.json](evidence/recovery.json) |
| **Dependency Audit (`pip-audit` trên lockfile)** | **64 packages**, **0 lỗ hổng** đã biết tại thời điểm quét | [evidence/dependency-audit.json](evidence/dependency-audit.json) |

![Tổng hợp kết quả cổng xác minh toàn trình v5.1.0](docs/images/charts/verification-gate-summary.png)

---

### 2. Định lượng Hiệu năng Benchmark v5.1.0 (300 mẫu đo + 30 warmup)

Thử nghiệm đo tải vòng kín (**closed-loop HTTPS**, xác thực CA & hostname đầy đủ, `analyst` đọc `customers` giới hạn 100 dòng, bật **SQLite WAL Audit** và **Shared PostgreSQL Sessions**) bằng `python -m scripts.benchmark_portfolio`:

| Mức đồng thời (`concurrency`) | Số mẫu đo | Độ trễ $P_{50}$ (ms) | Độ trễ $P_{95}$ (ms) | Thông lượng thực tế (RPS) | Lỗi | OPA Eval $P_{50}$ (ms) |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | 100 | **58.60** | 71.98 | 17.28 | 0 | **1.064** |
| **5** | 100 | **99.86** | 135.75 | **48.54** | 0 | **1.099** |
| **10** | 100 | **202.60** | 318.96 | 46.91 | 0 | **1.244** |

![Biểu đồ độ trễ P50 P95 và thông lượng RPS](docs/images/charts/benchmark-latency-rps.png)

![Phân bố 300 mẫu đo độ trễ và thời gian đánh giá OPA](docs/images/charts/benchmark-samples-profile.png)

**Nhận xét kỹ thuật từ dữ liệu thô ([benchmark.json](evidence/benchmark.json) & [benchmark-samples.csv](evidence/benchmark-samples.csv)):**
* **OPA không phải nút thắt ở cấu hình 12 chính sách chuẩn:** Độ trễ đánh giá OPA giữ phẳng quanh **1.06–1.24 ms** xuyên suốt cả 3 mức đồng thời (chỉ chiếm **~0.6%–1.8%** độ trễ toàn trình).
* **Đánh đổi của cơ chế bền vững (Durable Audit & Shared Sessions):** Việc bổ sung xác thực session qua PostgreSQL, kiểm tra chữ ký release, và ghi 3 pha audit vào SQLite WAL (`synchronous=FULL`) làm thông lượng bão hòa quanh **~48.5 RPS** ở tải đồng thời cao trên một host đơn lẻ — đổi lại đảm bảo **0% lỗi** (`0/300`) và không đánh mất bằng chứng kiểm toán.
* **Lưu ý phạm vi:** Đây là phép đo trên một máy cục bộ có thể chia sẻ CPU/IO với tác vụ khác, không phải ước lượng sức tải production hay kết quả open-loop trên cụm đa nút.

---

## 7. Danh mục API Endpoints công khai

Mọi lưu lượng truy cập đi qua **`https://127.0.0.1:28443`**; các dịch vụ bên trong (`gateway`, `opa`, `postgres`) không mở port ra host:

| Phương thức | Endpoint | Yêu cầu xác thực / Ngữ cảnh | Chức năng |
|---|---|---|---|
| `GET` | `/health` | HTTPS | Trả `200` khi OPA, signed policy, DB, session, audit và access store sẵn sàng; ngược lại `503`. |
| `POST` | `/auth/login` | Account / Password + Rate limit | Cấp Bearer JWT (10 phút) ràng buộc serial chứng chỉ mTLS và `tenant_id`. |
| `POST` | `/auth/logout` | Bearer + chứng chỉ khớp phiên | Thu hồi phiên tức thì trong PostgreSQL `gateway_auth.sessions`. |
| `GET` | `/api/v1/catalog` | Bearer + thiết bị + vị trí | Liệt kê metadata tài nguyên theo tenant, cột PII, giới hạn trang và yêu cầu phê duyệt. |
| `GET` | `/api/v1/data/{resource}` | Bearer + mTLS + ABAC + Grant | Đọc `customers`, `financial`, `production`; hỗ trợ `page_size` (1–100) & `cursor` HMAC. |
| `GET` | `/api/v1/policy` | Bearer + thiết bị + vị trí | Trả về `revision` đang active, `engine_revision`, mô tả và danh tính 2 bên ký. |
| `GET` | `/api/v1/audit` | Ngữ cảnh đã xác thực | Liệt kê sự kiện phản hồi của chính mình (hoặc toàn tenant với `admin`), hỗ trợ `limit` & `before`. |
| `POST` | `/api/v1/audit/{request_id}/replay` | Người xem audit hợp lệ | Tái lập quyết định từ snapshot mã hóa (`MATCH` / `MISMATCH` / `UNREPLAYABLE`), không chạm DB nghiệp vụ. |
| `POST` | `/api/v1/policies/impact` | Tenant `admin` đã xác thực | So sánh `candidate` đã ký với tối đa 50 quyết định lịch sử của tenant (`MASK_CHANGED`, `DECISION_CHANGED`, ...). |
| `POST` | `/api/v1/access-requests` | Danh tính đã xác thực | Tạo yêu cầu truy cập có thời hạn (`purpose` 10–500 ký tự, `duration_seconds` 60–3.600). |
| `GET` | `/api/v1/access-requests` | Danh tính đã xác thực | Xem danh sách yêu cầu của mình (hoặc trong tenant với `admin`). |
| `POST` | `/api/v1/access-requests/{id}/approve` | `admin` cùng tenant, khác người gửi | Phê duyệt yêu cầu và bắt đầu tính đồng hồ hết hạn thật. |
| `POST` | `/api/v1/access-requests/{id}/revoke` | `admin` cùng tenant | Thu hồi grant đang hoạt động hoặc hủy yêu cầu đang chờ duyệt. |

Đặc tả đầy đủ từng payload và bảng mã lỗi `401 / 403 / 404 / 409 / 422 / 429 / 503`: [docs/api-reference.md](docs/api-reference.md).

---

## 8. Kiểm thử tự động & Cổng xác minh CI

Cài đặt `requirements-lock.txt`, đặt **OPA `v1.4.2`** vào `PATH` (hoặc biến môi trường `OPA_BIN`), và chạy các bộ kiểm thử:

```bash
# 1. Bộ kiểm thử Python + OPA (unit, integration, policy matrix, failure)
python -m pytest -q

# 2. Kiểm thử unit logic UI session (Node.js)
node tests/ui/gateway_session.cjs

# 3. Kiểm thử trực tiếp trên cụm Docker đang chạy
python -m scripts.validate_portfolio
python -m scripts.validate_governance
python -m scripts.benchmark_portfolio

# 4. Kiểm thử trình duyệt thật với Playwright Chromium
npm install --no-save playwright@1.62.1
npx playwright install chromium
node tests/ui/portfolio_live.cjs

# 5. Cổng xác minh toàn trình (khóa fingerprint, backup/restore, pip-audit)
python -m scripts.verify_release
```

Workflow GitHub Actions ([.github/workflows/verify.yml](.github/workflows/verify.yml)) tự động chạy toàn bộ chuỗi xác minh trên mỗi `push` / `pull_request` đối với một bản triển khai sạch.

---

## 9. Cấu trúc thư mục dự án

```text
zero-trust-data-gateway/
├── app/                            # Mã nguồn chính (Gateway PEP, PIP, PDP Combiner & Data Layer)
│   ├── api/                        # Giao diện điều phối nội bộ
│   ├── attribute_provider/         # PIP: Quản lý snapshot & ngữ cảnh thuộc tính
│   ├── decision/                   # Combiner: Deny-Overrides & Fail-Closed
│   ├── models/                     # Data contracts chuẩn Pydantic (Strict validation)
│   ├── opa_client/                 # HTTP client kết nối OPA daemon
│   ├── gateway/                    # Thực thi Gateway PEP v5.1.0
│   │   ├── access.py               # Quản lý Access Requests / Grants có thời hạn (SQLite WAL)
│   │   ├── api.py                  # FastAPI Gateway endpoints & fail-closed middleware
│   │   ├── audit.py                # Audit 3 pha, mã hóa AES-GCM & Decision Replay
│   │   ├── database.py             # psycopg pool, SET LOCAL RLS, SQL masking & keyset pagination
│   │   ├── evaluator.py            # Đối chiếu ViewPlan envelope với signed release
│   │   ├── pagination.py           # HMAC keyset cursor binding & TTL 10 phút
│   │   ├── provider.py             # Server-side context provider chống giả mạo
│   │   ├── releases.py             # Signed policy releases (Dual Ed25519 + SHA-256 + CAS)
│   │   ├── security.py             # PBKDF2 600k vòng, JWT Token Binding RFC 8705
│   │   └── sessions.py             # Shared PostgreSQL session store & thu hồi tức thì
│   ├── policy_repository.py        # Nạp & băm SHA-256 danh mục chính sách
│   └── services.py                 # DecisionService điều phối luồng đánh giá
├── policies/                       # Policy-as-Code (OPA Rego & mô hình đối chứng nghiên cứu)
│   ├── engine.rego                 # Bộ máy thực thi logic ABAC trong OPA
│   ├── gateway.rego                # Sinh ViewPlan Obligations & Tenant/Mask rules
│   ├── policies.json               # 12 chính sách doanh nghiệp P01–P12
│   └── {rbac,static_abac,context_abac,benchmark}/ # Tài liệu mô hình đối chứng nghiên cứu
├── scripts/                        # Công cụ vận hành, seed, backup/restore & kiểm chứng
│   ├── portfolio.py                # CLI tổng: init, doctor, up, down, propose, approve, activate
│   ├── setup_gateway.py            # Khởi tạo Root CA, cert mTLS, credentials & nginx.conf
│   ├── export_device.py            # Xuất chứng chỉ PKCS#12 (.p12) cho trình duyệt
│   ├── backup_restore.py           # Sao lưu mã hóa AES-GCM & khôi phục cô lập
│   ├── validate_portfolio.py       # 32 ca kiểm chứng Live Docker E2E
│   ├── validate_governance.py      # 22 ca kiểm chứng phê duyệt, expiry 60s & pagination
│   ├── benchmark_portfolio.py      # Đo tải closed-loop 300 mẫu + xuất CSV/JSON
│   ├── verify_release.py           # Cổng xác minh toàn trình khóa fingerprint mã nguồn
│   └── gateway_rls.sql / gateway_tenants.sql / init_gateway_*.sh
├── tests/                          # 359+ ca kiểm thử Python & 10 ca Playwright browser
│   ├── unit/                       # Kiểm thử đơn vị bảo mật, pagination, releases, backup/restore
│   ├── integration/                # Kiểm thử tích hợp quyết định, replay, RLS & access
│   ├── policy_matrix/              # Ma trận kiểm thử 28+ tình huống chính sách
│   ├── failure/                    # Kiểm thử Fail-Closed, malformed OPA & compilation
│   └── ui/                         # Kiểm thử JS unit & Playwright Chromium E2E
├── ui/                             # Giao diện người dùng
│   ├── gateway/                    # Web UI Zero Trust (HTML/CSS/JS thuần, không phụ thuộc ngoài)
│   └── streamlit_app.py            # Giao diện lab mô phỏng nghiên cứu (tùy chọn)
├── benchmark/                      # Bộ sinh chính sách & oracle cho thử nghiệm benchmark
├── data/                           # Dữ liệu fixture tổng hợp phục vụ nghiên cứu
├── docs/                           # Tài liệu kiến trúc, API, báo cáo (.docx/.pdf), showcase, terminal & charts
├── evidence/                       # Minh chứng xác thực v5.1.0 (JSON, XML, CSV, PNG)
├── .gateway.example/               # Bản vẽ mẫu cấu trúc .gateway/ (không chứa khóa/mật khẩu thật)
├── .github/workflows/verify.yml    # GitHub Actions CI pipeline
├── compose.gateway.yml             # Vi phân đoạn 4 container Docker (edge / internal backend)
└── docker-compose.yml              # Lab nghiên cứu loopback (tùy chọn)
```

---

## 10. Giới hạn kiến trúc, đánh đổi & hướng phát triển

Dự án công bố minh bạch các đánh đổi và phạm vi chưa triển khai trong môi trường lab hiện tại:

* **Ranh giới tin cậy tại Gateway & Host:** Gateway nắm credential database để thiết lập `SET LOCAL`; PostgreSQL RLS không chống lại được trường hợp chính trusted PEP hoặc host triển khai bị chiếm quyền hoàn toàn.
* **Khóa & Tín hiệu thiết bị:** Khóa client hiện lưu dưới dạng file (chưa tích hợp TPM/HSM); mô hình điểm rủi ro (`10 / 50`) là heuristic minh họa, chưa kết nối MDM hay telemetry thiết bị thực tế.
* **Khóa ký & Lưu trữ đơn nút:** Hai khóa ký Ed25519 demo được sinh trên cùng một máy (minh họa quorum mật mã, chưa tách biệt nhân sự trên CI/HSM độc lập); SQLite WAL (`audit.sqlite`, `access.sqlite`) phục vụ single-host, chưa có distributed outbox hay SIEM export. Giao dịch workflow và response audit ghi độc lập — khi gặp `503` sau thao tác phê duyệt/thu hồi cần tải lại trạng thái thay vì mặc định giao dịch đã rollback.
* **Khôi phục & Phân trang:** Kiểm thử restore chứng minh khả năng khôi phục toàn vẹn cục bộ trong container cô lập, chưa phải kịch bản DR/HA đa vùng hay cam kết RPO/RTO; keyset pagination đánh giá lại quyền ở từng trang, không giữ snapshot đông cứng của toàn database.
* **Hướng phát triển tiếp theo:** Tích hợp **OIDC + PKCE** (giữ nguyên RFC 8705 token binding), **Trino OPA adapter**, **Audit Outbox + OpenTelemetry**, **KMS/HSM** và triển khai đa replica (High Availability).

---

## 11. Tài liệu chuyên sâu & tham khảo

* **Báo cáo Đồ án Hoàn chỉnh (Nhóm 9 — PTIT 2026):**
  * [Báo cáo hoàn chỉnh Zero Trust Data Gateway v5.1.0 (PDF — 24 trang)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.pdf)
  * [Bản nguồn chỉnh sửa Word (.docx)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.docx)
* **Tài liệu kỹ thuật trong repo:**
  * [Kiến trúc & Mô hình đe dọa (Tiếng Việt)](docs/portfolio-architecture.md)
  * [Hướng dẫn Demo, Vận hành & Bảo vệ (Tiếng Việt)](docs/portfolio-demo.md)
  * [Quy trình Sao lưu & Khôi phục (Tiếng Việt)](docs/operations.md)
  * [Đặc tả API Gateway v5.1 (English)](docs/api-reference.md)
  * [Báo cáo Kết quả Kiểm chứng & Benchmark (Tiếng Việt)](docs/portfolio-results.md)
  * [Đánh giá An ninh & Phạm vi Regression (Tiếng Việt)](docs/security-review.md)
  * [Lịch sử thay đổi (CHANGELOG)](CHANGELOG.md) · [Chính sách Bảo mật (SECURITY)](SECURITY.md) · [Đóng góp (CONTRIBUTING)](CONTRIBUTING.md) · [Tổng quan Evidence](evidence/README.md)
* **Chuẩn & Tài liệu tham khảo:**
  * [NIST SP 800-207 — Zero Trust Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
  * [NIST SP 800-162 — Guide to Attribute Based Access Control (ABAC)](https://csrc.nist.gov/publications/detail/sp/800-162/final)
  * [RFC 8705 — OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://datatracker.ietf.org/doc/html/rfc8705)
  * [PostgreSQL 16 Row Security Policies](https://www.postgresql.org/docs/16/ddl-rowsecurity.html) & [Open Policy Agent Docs](https://www.openpolicyagent.org/docs)
* **Bối cảnh học thuật:** Đề tài Bài tập lớn Bảo mật dữ liệu (*Nghiên cứu và mô phỏng cơ chế ra quyết định truy cập trong kiến trúc Zero Trust*) — Nhóm 9, Bộ môn Kỹ thuật Dữ liệu, Khoa Viễn thông 1, Học viện Công nghệ Bưu chính Viễn thông (PTIT), 2026.
