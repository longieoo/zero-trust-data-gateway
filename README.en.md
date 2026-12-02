# Zero Trust Data Gateway (v5.1.0)

> 🇻🇳 **[Tiếng Việt](README.md)** | 🇬🇧 **English** (`README.en.md`)

[![Version: 5.1.0](https://img.shields.io/badge/Version-5.1.0-0f5c4d.svg)](CHANGELOG.md)
[![CI Verification](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml)
[![Architecture: NIST SP 800-207](https://img.shields.io/badge/Architecture-NIST%20SP%20800--207-1d4ed8.svg)](https://csrc.nist.gov/publications/detail/sp/800-207/final)
[![Token Binding: RFC 8705](https://img.shields.io/badge/Security-RFC%208705%20mTLS%20Binding-dc2626.svg)](https://datatracker.ietf.org/doc/html/rfc8705)
[![Engine: OPA v1.4.2](https://img.shields.io/badge/Policy%20Engine-OPA%20v1.4.2-7c3aed.svg)](https://www.openpolicyagent.org/)
[![Database: PostgreSQL 16 FORCE RLS](https://img.shields.io/badge/Database-PostgreSQL%2016%20FORCE%20RLS-0284c7.svg)](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)
[![Releases: Dual Ed25519 Signed](https://img.shields.io/badge/Governance-Dual%20Ed25519%20Signed-d97706.svg)](docs/portfolio-architecture.md)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776ab.svg)](pyproject.toml)

**Zero Trust Data Gateway** is a multi-tenant data access gateway built with FastAPI, Open Policy Agent (OPA), PostgreSQL 16, and an Nginx mTLS ingress. It traces every request end to end—from **X.509 device verification**, **certificate-bound sessions (RFC 8705)**, and **dual-Ed25519 signed ABAC policy releases**, down to **PostgreSQL `FORCE RLS` row isolation** and **SQL-level PII masking (`'REDACTED'`)**—backed by **time-limited access approvals**, **session-bound keyset pagination**, **AES-GCM encrypted audit & decision replay**, and **verified isolated recovery**.

![Zero Trust Data Gateway v5.1.0 Web UI Showcase](docs/images/showcase/01-analyst-rls-ddm.png)

> 📄 **Complete Project Report v5.1.0 (PTIT — Group 9):** [View PDF Report (24 pages, Vietnamese)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.pdf) · [Download Word (.docx)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.docx) · [Verification Summary `2026-12-02`](docs/portfolio-results.md)

<details>
<summary><strong>Quick Table of Contents</strong></summary>

1. [Core Capabilities (v5.1.0)](#1-core-capabilities-v510)
2. [Architecture & Trust Boundaries](#2-architecture--trust-boundaries)
3. [Quick Start](#3-quick-start)
4. [Synthetic Accounts & Multi-Tenant Roles](#4-synthetic-accounts--multi-tenant-roles)
5. [9 End-to-End Security Verification Scenarios](#5-9-end-to-end-security-verification-scenarios)
6. [Verification Gate & Local Benchmark Results](#6-verification-gate--local-benchmark-results)
7. [Public API Reference](#7-public-api-reference)
8. [Automated Tests & CI Verification Gate](#8-automated-tests--ci-verification-gate)
9. [Repository Structure](#9-repository-structure)
10. [Trade-offs, Limitations & Future Work](#10-trade-offs-limitations--future-work)
11. [Deep-Dive Documentation & References](#11-deep-dive-documentation--references)

</details>

---

## 1. Core Capabilities (v5.1.0)

| Capability | v5.1.0 Enforcement |
|---|---|
| **Multi-Tenant Isolation** | Server-resolved `tenant_id` bound into the JWT; PostgreSQL `AS RESTRICTIVE` tenant gate + `FORCE RLS` across all three protected tables and 2,003 synthetic rows (`demo` & `beta`). |
| **Atomic Policy & ViewPlan Contract** | Single OPA evaluation per request (`gateway/evaluation`); strict validation of `resource`, `tenant`, `scope`, `department`, `columns`, `mask`, and `limit` against the signed release before executing SQL. |
| **Signed Policy Releases** | Content-addressed SHA-256 bundles signed by two independent **Ed25519** keys, compare-and-swap activation (`--expected`), **Impact Analysis**, and verified **Rollback**. |
| **Time-Limited Access Governance** | Scoped access requests (10–500 char purpose, 60–3,600s TTL) requiring approval by a different same-tenant admin, with instant revocation and real clock expiry. |
| **Bound Keyset Pagination** | HMAC-signed keyset cursors (10-min TTL) bound to subject, session `jti`, resource, `policy_revision`, and `page_size`; full authorization re-checked on every page. |
| **Shared Sessions & Encrypted Audit** | Shared PostgreSQL session store (isolated `gateway_session` role) + 3-phase SQLite WAL audit (`received` / `intent` / `response`) encrypted with **AES-GCM** for deterministic **Decision Replay**. |
| **Encrypted Backup & Isolated Restore** | AES-GCM archives capturing PostgreSQL (`pg_dump`), SQLite WAL stores, and PKI/releases; restore verified in an isolated `--network none` container. |

---

## 2. Architecture & Trust Boundaries

![v5.1.0 Architecture and Trust Boundaries](docs/images/architecture.png)

Four Docker containers (`nginx`, `gateway`, `opa`, `postgres`) implement five logical responsibilities. Only Nginx binds loopback `https://127.0.0.1:28443`; all backend services run on an isolated `internal: true` Docker network with no published host ports:

```mermaid
flowchart TD
    Client["Client (Browser / cURL / Script)<br/>mTLS X.509 + Bearer JWT (RFC 8705)"]

    subgraph Edge ["1. Edge Ingress PEP (Nginx :28443)"]
        Proxy["Nginx Reverse Proxy<br/>- TLS 1.2/1.3 & mTLS X.509 handshake<br/>- Overwrites X-Gateway-Device-* & strips X-Forwarded-For<br/>- Injects X-Gateway-Proxy-Secret + /auth/login rate limit"]
    end

    subgraph PEP ["2. Gateway PEP (FastAPI :8000)"]
        GatewayAPI["FastAPI Gateway<br/>- Verifies Proxy Secret, JWT Serial & PG Session<br/>- Checks active Access Grant & Bound Keyset Cursor<br/>- Validates ViewPlan contract & Fail-Closed"]
    end

    subgraph PIP ["3. Attribute PIP (Server-side Provider)"]
        Provider["Context Provider<br/>- Account/Device Registry & Auth Version<br/>- Peer IP, Office Subnet & Asia/Bangkok Clock<br/>- Heuristic risk model (10 / 50 / 90)"]
    end

    subgraph PDP ["4. Policy PDP (OPA :8181) + Control Plane"]
        OPA["Open Policy Agent v1.4.2<br/>- Evaluates 12 ABAC rules + ViewPlan in 1 call<br/>- Deny-Overrides Python Combiner"]
        Releases["Offline Signed Releases<br/>- Dual Ed25519 signatures + SHA-256<br/>- Atomic active pointer"]
    end

    subgraph DEP ["5. Data PEP & Persistent Stores"]
        Postgres[("PostgreSQL 16 (:5432)<br/>- SELECT-only gateway_reader role<br/>- SET LOCAL tenant/scope/department<br/>- AS RESTRICTIVE + FORCE RLS + SQL REDACTED")]
        Sessions[("PostgreSQL Session Store<br/>- gateway_auth.sessions<br/>- Isolated gateway_session role")]
        Stores[("SQLite WAL (AES-GCM)<br/>- 3-phase Audit & Decision Replay<br/>- Time-bound Access Grants")]
    end

    Client -->|HTTPS :28443| Proxy
    Proxy -->|internal=true network| GatewayAPI
    GatewayAPI --> Provider
    GatewayAPI <-->|REST API| OPA
    Releases -.->|Verify signatures| GatewayAPI
    GatewayAPI -->|Transaction-local RLS + SQL Masking| Postgres
    GatewayAPI <-->|jti allowlist| Sessions
    GatewayAPI <-->|Audit & Grants| Stores
```

| Responsibility | Component | Core Security Guarantee |
|---|---|---|
| **1. Ingress** | Nginx (`:28443`) | Single public entry point; verifies client X.509 certs, rate-limits `/auth/login` (`5 req/min`), overwrites spoofing headers, and injects `X-Gateway-Proxy-Secret`. |
| **2. Gateway PEP** | FastAPI (`:8000`) | Enforces `Proxy-Secret`, JWT serial binding, `auth_version`, shared PostgreSQL sessions, HMAC cursors, access grants, and signed `view_plan` contracts; fails closed with `503`. |
| **3. Attribute PIP** | `app/gateway/provider.py` | Resolves identity, tenant, and device trust solely from server-side registries and observed TLS/IP/clock signals—never trusting client claims. |
| **4. Policy PDP** | OPA `v1.4.2` + Combiner | Evaluates `policies/engine.rego` & `policies/gateway.rego` against one verified release; resolves rule conflicts via `deny-overrides`. |
| **5. Data PEP** | PostgreSQL 16 (`:5432`) | `gateway_reader` holds `SELECT`-only privileges; every query runs inside a transaction with `set_config(..., true)`, `FORCE RLS`, and SQL-level `'REDACTED'::text` masking. |

See [docs/portfolio-architecture.md](docs/portfolio-architecture.md) for the full threat model and [docs/images/architecture.svg](docs/images/architecture.svg) for the vector diagram.

---

## 3. Quick Start

**Prerequisites:** Python `3.12` and Docker with Compose.

### 1. Install Dependencies & Bootstrap PKI / Signed Releases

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

`init` generates a local Root CA (RSA-3072), server/client mTLS certificates, two **Ed25519** signing keys (`author.pem`, `reviewer.pem`), audit/backup encryption keys, and **PBKDF2-SHA256 (600,000 rounds)** passwords inside `.gateway/` (strictly gitignored; see [.gateway.example/README.md](.gateway.example/README.md) for the blueprint).

### 2. Start the 4-Container Cluster & Seed Synthetic Data

```bash
python -m scripts.portfolio up
python -m scripts.seed_portfolio --rows 1000
```

Verify readiness with full CA validation:

```bash
curl --cacert .gateway/tls/ca.crt https://127.0.0.1:28443/health
# {"version":"5.1.0","opa_ready":true,"database_ready":true,"policy_ready":true,"audit_ready":true,"session_ready":true,"access_ready":true,"policy_revision":"..."}
```

<details>
<summary>View live Terminal evidence: mTLS Health &amp; Bearer JWT Login (RFC 8705)</summary>

![Live terminal capture of mTLS health and JWT login](docs/images/terminal/01-mtls-health-login.png)

</details>

### 3. Export Browser Certificate (`.p12`) & Stop Deployment

```bash
python -m scripts.export_device
```

Import the generated `company-device` PKCS#12 file into your browser/OS certificate store, then open **`https://127.0.0.1:28443`**. Generated account passwords are stored locally in `.gateway/credentials.json`.

To stop the stack while preserving named volumes:

```bash
python -m scripts.portfolio down
```

---

## 4. Synthetic Accounts & Multi-Tenant Roles

All accounts use synthetic data and host-unique random passwords stored in `.gateway/credentials.json` (never committed):

| Account | Tenant | Role | Department | Clearance | Default Enforcement Behavior |
|---|---|---|---|---|---|
| **`admin`** | `demo` | `admin` | `data` | `restricted` | Reads all `demo` `customers` rows (unmasked in baseline release); can approve requests from other `demo` users. |
| **`data_owner`** | `demo` | `admin` | `data` | `restricted` | Independent second admin in `demo` used to approve/revoke `production` grants for `engineer`. |
| **`analyst`** | `demo` | `marketing_analyst` | `marketing` | `confidential` | Reads only `demo` `marketing` customers with `email`, `salary`, `national_id` masked as `'REDACTED'`; denied on `financial`. |
| **`engineer`** | `demo` | `data_engineer` | `data` | `restricted` | Reads `demo` `production` logs only with an active approved grant; denied on `customers` (`DEPARTMENT_MISMATCH`). |
| **`finance`** | `demo` | `risk_analyst` | `finance` | `restricted` | Reads `demo` `financial` records matching department and `restricted` clearance. |
| **`beta_admin`** | `beta` | `admin` | `marketing` | `restricted` | Scoped strictly to `beta` tenant data; `X-Tenant-ID` headers cannot cross into `demo`. |
| **`beta_analyst`** | `beta` | `marketing_analyst` | `marketing` | `confidential` | Reads only `beta` `marketing` customers with SQL-level `'REDACTED'` masking. |

---

## 5. 9 End-to-End Security Verification Scenarios

All scenarios below are verified by automated suites in [evidence/live-validation.json](evidence/live-validation.json) (`32/32 PASS`), [evidence/governance.json](evidence/governance.json) (`22/22 PASS`), and [evidence/browser.json](evidence/browser.json) (`10/10 PASS`) using Playwright Chromium with real client certificates.

### Scenario 1: Multi-Tenant Isolation, Row-Level Security (`RLS`) & SQL Masking (`DDM`)

* **Security challenge:** Shared physical tables (`customers`, 2,003 rows across `demo` and `beta`) must enforce strict tenant isolation (even for admins or spoofed `X-Tenant-ID` headers), department scoping, and PII masking inside PostgreSQL before rows enter Python.
* **Defense mechanism:** Restrictive PostgreSQL tenant policy (`AS RESTRICTIVE`) + `FORCE RLS` + transaction-local `set_config` + literal `'REDACTED'::text` SQL projection; `tenant_id` comes solely from the server registry and JWT.
* **Observed evidence:**
  * `analyst` (`demo`) sees only `marketing` rows in `demo` with `email`, `salary`, and `national_id` masked as `REDACTED` ([full screenshot](evidence/images/01-trusted-masking.png)):
  ![Analyst masked customer view](docs/images/showcase/01-analyst-rls-ddm.png)
  * `admin` (`demo`) reads both `marketing` and `risk` rows within `demo`; `beta_admin` sees only `beta`; `X-Tenant-ID` override attempts are ignored ([live JSON](evidence/live-validation.json)):
  ![Tenant admin unmasked customer view](docs/images/showcase/02-admin-unmasked.png)

<details>
<summary>View live Terminal evidence: Multi-Tenant Isolation (demo/beta), Force RLS &amp; SQL Masking</summary>

![Live terminal capture of multi-tenant isolation and SQL masking](docs/images/terminal/02-multitenant-rls-ddm.png)

</details>

---

### Scenario 2: Device mTLS, Certificate-Bound Tokens (`RFC 8705`) & Header Anti-Spoofing

* **Security challenge:** Prevent attackers from replaying stolen JWTs from an uncertified machine, connecting with an unenrolled CA-signed certificate, or forging `X-Gateway-Device-Verified` / `X-Forwarded-For` headers.
* **Defense mechanism:** Nginx strips `X-Forwarded-For`, overwrites `X-Gateway-Device-*` from TLS state, and attaches `X-Gateway-Proxy-Secret`; Gateway enforces RFC 8705 serial binding and device registry checks.
* **Observed evidence:**
  * Unenrolled/missing client certificate is rejected before SQL with `HTTP 403` (`UNTRUSTED_DEVICE`, `db_queried: false`) ([full screenshot](evidence/images/04-untrusted-device.png)):
  ![Untrusted device rejected with UNTRUSTED_DEVICE](docs/images/showcase/03-untrusted-device.png)
  * Replaying a valid JWT over a mismatched TLS connection fails immediately with `HTTP 401` (`AUTHENTICATION_FAILED`, `db_queried: false`):
  ```json
  {"http": 401, "decision": "DENY", "reason_code": "AUTHENTICATION_FAILED", "db_queried": false}
  ```

<details>
<summary>View live Terminal evidence: RFC 8705 Token Binding &amp; Header Anti-Spoofing</summary>

![Live terminal capture of RFC 8705 token binding and header anti-spoofing](docs/images/terminal/03-token-binding-spoofing.png)

</details>

---

### Scenario 3: 12-Rule ABAC Catalogue (`P01–P12`), `Deny-Overrides` & Clearance Isolation

* **Security challenge:** A request may match a role-based `Permit` rule while violating department, clearance, network location, business hours, or risk constraints.
* **Defense mechanism:** OPA evaluates all 12 rules; the Python combiner enforces `deny-overrides` (any active `Deny` overrides all `Permit` rules, selecting the highest-priority `reason_code`):

| Group | Rule IDs | Effect | Priority | Reason Codes | Controls |
|---|---|---|---|---|---|
| **Permit** | `P01–P04` | `Permit` | `10` | `ROLE_PERMISSION`, `WRITE_PERMISSION`, `ADMIN_DELETE`, `INTERN_REPORT` | Role & action permissions |
| **Department** | `P05` | `Deny` | `80` | `DEPARTMENT_MISMATCH` | Non-public resources require matching department (admins excepted) |
| **Clearance** | `P06` | `Deny` | `90` | `INSUFFICIENT_CLEARANCE` | Subject clearance must satisfy resource sensitivity |
| **Context** | `P09–P11` | `Deny` | `90` | `UNEXPECTED_LOCATION`, `OUTSIDE_HOURS` | Requires office/VPN network and `Asia/Bangkok` hours |
| **Device & Risk** | `P07–P08`, `P12` | `Deny` | `100–110` | `PRODUCTION_DELETE_PROHIBITED`, `UNTRUSTED_DEVICE`, `HIGH_RISK` | Blocks prod deletion, untrusted devices, and `risk >= 70` |

* **Observed evidence:** `analyst` (`confidential`, `marketing`) requesting `financial` (`restricted`, `finance`) is blocked before SELECT (`HTTP 403`):
  ```json
  {"http": 403, "decision": "DENY", "reason_code": "INSUFFICIENT_CLEARANCE", "db_queried": false}
  ```
  ![Web UI rejecting financial access with INSUFFICIENT_CLEARANCE](docs/images/showcase/08-insufficient-clearance.png)

<details>
<summary>View live Terminal evidence: ABAC Deny-Overrides, Clearance Isolation &amp; Input Validation</summary>

![Live terminal capture of ABAC deny-overrides and strict validation](docs/images/terminal/04-abac-conflicts-validation.png)

</details>

---

### Scenario 4: Time-Limited Access Approval Workflow

* **Security challenge:** Sensitive resources such as `production` require explicit justification, independent same-tenant approval, real expiration, and instant revocation—without ever bypassing ABAC or RLS.
* **Defense mechanism:** `access.sqlite` (WAL) enforces a mandatory AND gate after OPA `ALLOW` and before SQL SELECT: active `APPROVED` grant (60–3,600s TTL), matching `id/tenant/role/department/clearance`, approved by a different admin in the same tenant.
* **Observed evidence:** Catalog displays `production` approval requirement; requests progress through `PENDING` → `APPROVED` (by `data_owner`) → `REVOKED` / real 60s expiry (`403 ACCESS_APPROVAL_REQUIRED`, [full screenshot](evidence/images/07-access-request-pending.png)):

![Data catalog and time-bound access governance](docs/images/showcase/05-access-governance.png)

  * After independent approval by `data_owner` within `demo`, `engineer` successfully reads `production` with active `grant_id` and expiration metadata:

![Engineer reading production after data_owner approval](docs/images/showcase/09-production-approved.png)

<details>
<summary>View live Terminal evidence: Access Governance Lifecycle &amp; Bound Keyset Pagination</summary>

![Live terminal capture of access governance lifecycle and keyset cursor protection](docs/images/terminal/05-governance-pagination.png)

</details>

---

### Scenario 5: Session- & Policy-Bound Keyset Pagination

* **Security challenge:** Naive `OFFSET` queries degrade at scale, and unbound cursors can be tampered with or replayed across sessions, tenants, or policy revisions.
* **Defense mechanism:** Keyset pagination (`id > last_id`, +1 lookahead) with an HMAC-signed cursor (10-minute TTL) binding subject, session `jti`, resource, `policy_revision`, and `page_size`. Every page re-runs all security checks.
* **Observed evidence:** Page 2 returns disjoint masked rows ([full screenshot](evidence/images/06-cursor-pagination.png)); tampered, cross-session, or cross-tenant cursors fail before SELECT with `HTTP 422 INVALID_CURSOR`:

![Bound cursor pagination page 2](docs/images/showcase/04-cursor-pagination.png)

---

### Scenario 6: AES-GCM Audit Trail & Deterministic Decision Replay

* **Security challenge:** Auditors must verify historical access decisions accurately without re-querying live business tables or leaking cross-tenant metadata.
* **Defense mechanism:** Three-phase audit events (`received` → `intent` → `response`, `UNIQUE(request_id, phase)`) in SQLite WAL with AES-GCM encrypted context snapshots (AAD bound to `request_id`/`tenant`/`actor`). `/replay` re-evaluates recorded inputs under the recorded `policy_revision` (`db_queried: false`).
* **Observed evidence:** Replaying historical requests returns `status: "MATCH"` across decision, reason code, winning policies, and obligations; cross-tenant replay attempts return `UNREPLAYABLE` ([full screenshot](evidence/images/02-decision-replay.png)):

![Audit log and deterministic decision replay MATCH](docs/images/showcase/06-decision-replay.png)

---

### Scenario 7: Dual-Ed25519 Signed Policy Releases & Historical Impact Analysis

* **Security challenge:** Policy changes (e.g., masking PII for tenant admins) must be previewed against historical decisions and require two independent cryptographic approvals before activation.
* **Defense mechanism:** Content-addressed SHA-256 releases signed by two distinct Ed25519 keys (`author` + `reviewer`), compare-and-swap activation, tenant-scoped `Impact Analysis`, and fail-closed verification (`503 INVALID_POLICY`) on tampered release files.
* **Observed evidence:** Impact analysis flags `MASK_CHANGED` for `admin` before activation ([full screenshot](evidence/images/05-policy-impact.png)); single-signer activation is rejected; dual-signed activation enforces admin masking; tampering returns `503 INVALID_POLICY`; verified rollback restores baseline obligations:

![Policy impact analysis detecting MASK_CHANGED](docs/images/showcase/07-policy-impact.png)

---

### Scenario 8: Fail-Closed OPA Outage Handling & Shared Session Revocation

* **Security challenge:** Stopping OPA or logging out must immediately block protected data access rather than serving stale cached `ALLOW` decisions.
* **Defense mechanism:** Zero `ALLOW` decision caching; OPA outage returns `HTTP 503 OPA_UNAVAILABLE` (`db_queried: false`); `POST /auth/logout` deletes the session row in PostgreSQL `gateway_auth.sessions`, observed immediately across independent gateway instances.
* **Observed evidence:** Stopping OPA yields `503 OPA_UNAVAILABLE`; restarting OPA recovers without cache flushing; replaying a logged-out token fails with `401 AUTHENTICATION_FAILED`.

---

### Scenario 9: Encrypted Full-Runtime Backup & Isolated Container Restore

* **Security challenge:** Prove that business tables, shared sessions, PKI material, signed releases, and encrypted audit/access stores can be backed up and verified in isolation without touching live volumes.
* **Defense mechanism:** `scripts/backup_restore.py` pauses only the project's proxy/gateway briefly, writes an AES-GCM archive (`pg_dump` + SQLite WAL + runtime config), restores into a fresh directory, and validates PostgreSQL inside a `--network none` container.
* **Observed evidence ([evidence/recovery.json](evidence/recovery.json)):** **31 verified files**, **2,003** `customers` rows, **3/3 tables** with `FORCE RLS`, **0 rows** returned without RLS context, SQLite integrity `ok`, and **390 encrypted audit snapshots** authenticated and decrypted cleanly.

<details>
<summary>View live Terminal evidence: Fail-Closed (503 OPA Outage), Decision Replay &amp; Isolated Restore</summary>

![Live terminal capture of fail-closed outage handling, decision replay, and isolated restore](docs/images/terminal/06-failclosed-replay-recovery.png)

</details>

---

## 6. Verification Gate & Local Benchmark Results

### 1. Final Gate Summary (`2026-12-02`)

`python -m scripts.verify_release` completed **11/11 steps (exit 0)** against unchanged fingerprint `source_sha256 = 81103c6224cb8b6e58ea6da8533c3591aa4a8ad39670a9219d851eb953ef13c1`:

| Verification Suite | Outcome | Raw Artifact |
|---|---|---|
| **Python + Real OPA `1.4.2`** | **359 passed**, 0 failed/error, 0 platform skip (`114.021s`) | [evidence/pytest.xml](evidence/pytest.xml) |
| **Node UI Session Unit Tests** | **PASS** (`exit 0`) | [tests/ui/gateway_session.cjs](tests/ui/gateway_session.cjs) |
| **Live Docker E2E (mTLS, RLS, Releases, Recovery)** | **32 / 32 PASS** (`5.834s`) | [evidence/live-validation.json](evidence/live-validation.json) |
| **Governance, 60s Real Expiry & Pagination** | **22 / 22 PASS** (`63.407s`) | [evidence/governance.json](evidence/governance.json) |
| **Playwright Chromium (Real Client Cert)** | **10 / 10 PASS** | [evidence/browser.json](evidence/browser.json) |
| **Encrypted Backup & Isolated Restore** | **31 files**, `2,003` rows, **390** snapshots OK | [evidence/recovery.json](evidence/recovery.json) |
| **Python Dependency Audit (`pip-audit`)** | **64 packages**, **0 known CVEs** | [evidence/dependency-audit.json](evidence/dependency-audit.json) |

![v5.1.0 Verification Gate Summary](docs/images/charts/verification-gate-summary.png)

---

### 2. Local Closed-Loop Benchmark (300 Measured Samples + 30 Warmup)

Measured via `python -m scripts.benchmark_portfolio` (CA-verified HTTPS, `analyst` reading `customers` capped at 100 rows, SQLite WAL audit ON, shared PostgreSQL sessions):

| Concurrent Clients | Measured Samples | $P_{50}$ Latency (ms) | $P_{95}$ Latency (ms) | Throughput (RPS) | Errors | OPA Eval $P_{50}$ (ms) |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | 100 | **58.60** | 71.98 | 17.28 | 0 | **1.064** |
| **5** | 100 | **99.86** | 135.75 | **48.54** | 0 | **1.099** |
| **10** | 100 | **202.60** | 318.96 | 46.91 | 0 | **1.244** |

![Benchmark Latency and Throughput](docs/images/charts/benchmark-latency-rps.png)

![Benchmark 300-Sample Distribution](docs/images/charts/benchmark-samples-profile.png)

**Observations ([benchmark.json](evidence/benchmark.json) & [benchmark-samples.csv](evidence/benchmark-samples.csv)):**
* **OPA stays flat at ~1.06–1.24 ms:** At 12 enterprise rules, OPA accounts for only **~0.6%–1.8%** of end-to-end request latency across all concurrency levels.
* **Durability trade-off:** Enforcing per-request PostgreSQL session checks, signed release validation, and 3-phase SQLite WAL (`synchronous=FULL`) audit persistence caps single-host throughput around **~48.5 RPS** while maintaining **0% errors (`0/300`)**.
* **Scope caveat:** Measurements are single-host closed-loop runs on a shared workstation, not a multi-node production capacity claim.

---

## 7. Public API Reference

All traffic enters via **`https://127.0.0.1:28443`**; backend containers expose no host ports:

| Method | Endpoint | Auth / Context | Purpose |
|---|---|---|---|
| `GET` | `/health` | HTTPS | Returns `200` only when OPA, signed policy, DB, session, audit, and access stores are ready; else `503`. |
| `POST` | `/auth/login` | Account / Password + Rate limit | Issues 10-min Bearer JWT bound to mTLS certificate serial and `tenant_id`. |
| `POST` | `/auth/logout` | Bearer + matching cert | Immediately revokes session in PostgreSQL `gateway_auth.sessions`. |
| `GET` | `/api/v1/catalog` | Bearer + device + location | Lists tenant-scoped resource metadata, PII columns, page caps, and approval requirements. |
| `GET` | `/api/v1/data/{resource}` | Bearer + mTLS + ABAC + Grant | Queries `customers`, `financial`, or `production` with `page_size` (1–100) and HMAC `cursor`. |
| `GET` | `/api/v1/policy` | Bearer + device + location | Returns active `revision`, `engine_revision`, description, and signer identities. |
| `GET` | `/api/v1/audit` | Verified context | Lists caller events (or tenant events for `admin`) with `limit` and `before` pagination. |
| `POST` | `/api/v1/audit/{request_id}/replay` | Authorized audit viewer | Replays decision from encrypted snapshot (`MATCH` / `MISMATCH` / `UNREPLAYABLE`), never touching business rows. |
| `POST` | `/api/v1/policies/impact` | Verified tenant `admin` | Compares signed candidate against up to 50 historical tenant decisions (`MASK_CHANGED`, etc.). |
| `POST` | `/api/v1/access-requests` | Verified identity | Submits time-bound access request (`purpose` 10–500 chars, `duration_seconds` 60–3,600). |
| `GET` | `/api/v1/access-requests` | Verified identity | Lists own requests (or same-tenant requests for `admin`). |
| `POST` | `/api/v1/access-requests/{id}/approve` | Different same-tenant `admin` | Approves pending request and starts the expiry clock. |
| `POST` | `/api/v1/access-requests/{id}/revoke` | Same-tenant `admin` | Revokes active grant or cancels pending request. |

Full schemas and failure codes (`401 / 403 / 404 / 409 / 422 / 429 / 503`): [docs/api-reference.md](docs/api-reference.md).

---

## 8. Automated Tests & CI Verification Gate

Install `requirements-lock.txt` and ensure **OPA `v1.4.2`** is on `PATH` (or set `OPA_BIN`):

```bash
python -m pytest -q
node tests/ui/gateway_session.cjs

# Against a running local deployment:
python -m scripts.validate_portfolio
python -m scripts.validate_governance
python -m scripts.benchmark_portfolio

# Real browser suite (Playwright Chromium):
npm install --no-save playwright@1.62.1
npx playwright install chromium
node tests/ui/portfolio_live.cjs

# Full sequential release gate (fingerprint-locked):
python -m scripts.verify_release
```

GitHub Actions ([.github/workflows/verify.yml](.github/workflows/verify.yml)) executes the full end-to-end verification pipeline against a fresh isolated deployment on every push and pull request.

---

## 9. Repository Structure

```text
zero-trust-data-gateway/
├── app/                            # Core application (Gateway PEP, PIP, PDP Combiner & Data Layer)
│   ├── api/                        # Internal orchestration interface
│   ├── attribute_provider/         # PIP: Snapshot & context attribute management
│   ├── decision/                   # Combiner: Deny-Overrides & Fail-Closed
│   ├── models/                     # Strict Pydantic data contracts
│   ├── opa_client/                 # OPA HTTP client
│   ├── gateway/                    # v5.1.0 Gateway PEP runtime modules
│   │   ├── access.py               # Time-limited access requests/grants (SQLite WAL)
│   │   ├── api.py                  # FastAPI Gateway endpoints & fail-closed middleware
│   │   ├── audit.py                # 3-phase audit, AES-GCM snapshots & Decision Replay
│   │   ├── database.py             # psycopg pool, SET LOCAL RLS, SQL masking & keyset paging
│   │   ├── evaluator.py            # ViewPlan verification against signed releases
│   │   ├── pagination.py           # HMAC keyset cursor binding & 10-min TTL
│   │   ├── provider.py             # Server-side anti-spoofing context provider
│   │   ├── releases.py             # Dual-Ed25519 signed releases & CAS activation
│   │   ├── security.py             # PBKDF2 600k rounds & RFC 8705 JWT token binding
│   │   └── sessions.py             # Shared PostgreSQL session store & revocation
│   ├── policy_repository.py        # Policy loading & SHA-256 hashing
│   └── services.py                 # DecisionService pipeline
├── policies/                       # Policy-as-Code (OPA Rego & comparative research models)
├── scripts/                        # Bootstrap, seed, backup/restore, validation & release gate
├── tests/                          # 359+ Python tests & Playwright browser checks
├── ui/                             # Zero-dependency Web UI & optional Streamlit research lab
├── benchmark/                      # Policy generator & benchmark oracle
├── data/                           # Synthetic research fixtures
├── docs/                           # Architecture, runbooks, API ref, full report (.docx/.pdf), showcase, terminal & charts
├── evidence/                       # Verified v5.1.0 artifacts (JSON, XML, CSV, PNG)
├── .gateway.example/               # Secret-free runtime directory blueprint
├── .github/workflows/verify.yml    # GitHub Actions verification workflow
├── compose.gateway.yml             # 4-container micro-segmented Docker Compose topology
└── docker-compose.yml              # Loopback research simulation lab (optional)
```

---

## 10. Trade-offs, Limitations & Future Work

* **Trusted PEP & Host:** The Gateway holds database credentials to set `SET LOCAL` context; PostgreSQL RLS does not defend against a compromised Gateway PEP or host.
* **Key Material & Risk Heuristic:** Client keys are local files rather than TPM-backed identities; risk scoring (`10 / 50`) is a demo heuristic rather than real MDM/device telemetry.
* **Single-Host Stores & Signing Keys:** Audit and access stores use single-host SQLite WAL (without distributed outbox/SIEM export), and both demo Ed25519 keys are generated on one machine. Workflow mutations and response audits use separate transactions; reload request state after any `503`.
* **Local Restore & Pagination:** Restore checks validate local isolated recovery rather than multi-region DR/HA or measured RPO/RTO; keyset pagination re-checks authorization per page rather than holding a frozen database snapshot.
* **Roadmap:** OIDC Authorization Code + PKCE (preserving RFC 8705 binding), Trino OPA SQL authorization adapter, distributed audit outbox + OpenTelemetry, KMS/HSM separation, and multi-replica HA.

---

## 11. Deep-Dive Documentation & References

* **Complete Project Report (Group 9 — PTIT 2026):** [Full Report PDF (24 pages, Vietnamese)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.pdf) · [Editable Word (.docx)](docs/report/Bao_cao_Zero_Trust_Data_Gateway_v5.1.0.docx)
* **Project Docs:** [Architecture & Threat Model](docs/portfolio-architecture.md) · [Demo & Operations Runbook](docs/portfolio-demo.md) · [Backup & Restore](docs/operations.md) · [API Reference](docs/api-reference.md) · [Verification Results](docs/portfolio-results.md) · [Security Review](docs/security-review.md) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md) · [Evidence Index](evidence/README.md)
* **Standards:** [NIST SP 800-207](https://csrc.nist.gov/publications/detail/sp/800-207/final) · [NIST SP 800-162](https://csrc.nist.gov/publications/detail/sp/800-162/final) · [RFC 8705](https://datatracker.ietf.org/doc/html/rfc8705) · [PostgreSQL 16 RLS](https://www.postgresql.org/docs/16/ddl-rowsecurity.html) · [OPA Docs](https://www.openpolicyagent.org/docs)
* **Academic Context:** Data Security coursework project at PTIT (Posts and Telecommunications Institute of Technology, Faculty of Telecommunications 1, Department of Data Engineering — Group 9, 2026).
