# Zero Trust Data Gateway

> 🇬🇧 **English** (`README.md`) | 🇻🇳 **[Tiếng Việt](README.vi.md)**

[![CI Verification](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/verify.yml)
[![DevSecOps Security](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/security.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/security.yml)
[![Security Portal](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/pages.yml/badge.svg)](https://github.com/longieoo/zero-trust-data-gateway/actions/workflows/pages.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776ab.svg)](pyproject.toml)
[![OPA v1.4.2](https://img.shields.io/badge/OPA-v1.4.2-7c3aed.svg)](https://www.openpolicyagent.org/)
[![PostgreSQL 16 FORCE RLS](https://img.shields.io/badge/PostgreSQL-16%20FORCE%20RLS-0284c7.svg)](https://www.postgresql.org/docs/16/ddl-rowsecurity.html)
[![RFC 8705 mTLS](https://img.shields.io/badge/Security-RFC%208705%20mTLS-dc2626.svg)](https://datatracker.ietf.org/doc/html/rfc8705)

A multi-tenant Zero Trust data access gateway written in Python (FastAPI), Open Policy Agent (Rego), PostgreSQL 16, and Nginx. Every request is authenticated and authorized end to end along `mTLS X.509 → RFC 8705 JWT → Dual-Ed25519 Signed OPA Policies → PostgreSQL FORCE RLS + SQL 'REDACTED' Masking`, backed by time-limited access approvals, session-bound keyset pagination, AES-GCM encrypted audit logs, and isolated `--network none` restore verification.

> 🌐 **Live Portfolio Links:** [Security Posture &amp; Policy Portal](https://longieoo.github.io/zero-trust-data-gateway/) · [Interactive OpenAPI 3.1 Explorer](https://longieoo.github.io/zero-trust-data-gateway/api.html) · [Launch 1-Click Codespaces](https://codespaces.new/longieoo/zero-trust-data-gateway)

![Zero Trust Data Gateway Web UI](docs/images/showcase/01-analyst-rls-ddm.png)

## Key Engineering Highlights

* **Multi-Tenant `FORCE RLS` & SQL Masking:** Server-derived `tenant_id` is locked inside the JWT and applied via transaction-local `set_config` + `AS RESTRICTIVE` + `FORCE ROW LEVEL SECURITY` across all three protected tables (`2,003` synthetic rows), projecting `'REDACTED'::text` directly inside PostgreSQL SQL.
* **mTLS Token Binding (`RFC 8705`) & Shared PostgreSQL Sessions:** Nginx strips untrusted proxy headers, verifies client X.509 certificates, and injects an internal proxy secret; the Gateway enforces certificate-serial binding and checks live `jti` revocations against PostgreSQL (`gateway_auth.sessions`).
* **Dual-Ed25519 Signed Policy Releases & Impact Analysis:** Policy bundles are SHA-256 content-addressed, signed offline by two independent Ed25519 keys, swapped atomically (`compare-and-swap`), and previewed against historical tenant decisions (`/api/v1/policies/impact`) before rollout.
* **Time-Limited Access Governance & Bound Keyset Pagination:** Sensitive tables (`production`) require an active, non-self same-tenant admin approval (`60–3,600s` TTL) evaluated alongside ABAC rules; pagination uses HMAC-signed keyset cursors (`10m` TTL) bound to user, `jti`, resource, `policy_revision`, and `page_size`.
* **AES-GCM Encrypted Audit & Deterministic Decision Replay:** Three-phase SQLite WAL audit events (`received` / `intent` / `response`) store AAD-bound AES-GCM context snapshots so `/api/v1/audit/{request_id}/replay` deterministically re-evaluates historical OPA decisions without querying business tables.
* **Fail-Closed `503` & Isolated Restore Verification:** Zero `ALLOW` caching—OPA outages or tampered releases immediately fail closed with `HTTP 503` (`db_queried: false`), and encrypted full-runtime backups (`pg_dump` + SQLite WAL + PKI) are validated in a `--network none` container.

## Architecture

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

Four Docker containers run across five logical layers; only Nginx exposes loopback `https://127.0.0.1:28443`, while backend containers communicate exclusively on an `internal: true` Docker network:

* **Edge Ingress PEP (`Nginx :28443`):** Terminates TLS 1.2/1.3 + mTLS X.509, rate-limits `/auth/login` (`5 req/min`), overwrites spoofing headers, and attaches `X-Gateway-Proxy-Secret`.
* **Gateway PEP & Attribute PIP (`FastAPI :8000`):** Validates proxy secrets, RFC 8705 serial binding, shared PG sessions, access grants, HMAC keyset cursors, and ViewPlan contracts (`app/gateway/`); gathers server-side identity, IP/subnet, `Asia/Bangkok` clock, and risk signals without trusting client claims.
* **Policy PDP (`OPA v1.4.2 :8181`):** Evaluates 12 tiered ABAC rules (`P01–P12`, `policies/engine.rego` & `policies/gateway.rego`) in a single call and resolves conflicts via `deny-overrides`.
* **Data PEP & Persistent Stores (`PostgreSQL 16 :5432` + `SQLite WAL`):** Executes `SELECT`-only queries as `gateway_reader` under `FORCE RLS` and SQL masking, stores shared sessions in `gateway_auth.sessions`, and persists AES-GCM audit/grant state in `audit.sqlite` and `access.sqlite`.

Deep dive: [Architecture & Threat Model](docs/portfolio-architecture.md) · [API Reference](docs/api-reference.md)

## Live Showcase

<table>
  <tr>
    <td width="50%">
      <img src="docs/images/showcase/01-analyst-rls-ddm.png" alt="RLS and SQL PII Masking" /><br/>
      <sub><strong>1. Tenant RLS &amp; SQL Masking:</strong> <code>analyst</code> sees only tenant/department rows with PII returned as <code>REDACTED</code>.</sub>
    </td>
    <td width="50%">
      <img src="docs/images/showcase/05-access-governance.png" alt="Time-Limited Access Governance" /><br/>
      <sub><strong>2. Time-Limited Access Governance:</strong> Request, non-self admin approval, real 60s expiry, and instant revoke.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/images/showcase/06-decision-replay.png" alt="Encrypted Audit and Decision Replay" /><br/>
      <sub><strong>3. Encrypted Audit &amp; Decision Replay:</strong> Deterministic <code>MATCH</code> replay from AES-GCM snapshots (<code>db_queried: false</code>).</sub>
    </td>
    <td width="50%">
      <img src="docs/images/showcase/07-policy-impact.png" alt="Dual-Signed Policy Impact Analysis" /><br/>
      <sub><strong>4. Policy Impact Analysis:</strong> Previews <code>MASK_CHANGED</code> across tenant history prior to dual-Ed25519 activation.</sub>
    </td>
  </tr>
</table>

<details>
<summary>More UI &amp; live CLI captures</summary>

* **Rejected Untrusted Device (`403 UNTRUSTED_DEVICE`):**
  ![Untrusted Device Rejected](docs/images/showcase/03-untrusted-device.png)
* **ABAC Clearance Isolation (`403 INSUFFICIENT_CLEARANCE`):**
  ![Insufficient Clearance](docs/images/showcase/08-insufficient-clearance.png)
* **Approved Time-Bound Access (`engineer` reading `production`):**
  ![Approved Production Read](docs/images/showcase/09-production-approved.png)
* **CLI — mTLS Health & RFC 8705 Login:**
  ![CLI mTLS Health and Login](docs/images/terminal/01-mtls-health-login.png)
* **CLI — Multi-Tenant Isolation & SQL Masking:**
  ![CLI Multi-Tenant Isolation](docs/images/terminal/02-multitenant-rls-ddm.png)
* **CLI — Token Binding & Header Anti-Spoofing:**
  ![CLI Token Binding and Anti-Spoofing](docs/images/terminal/03-token-binding-spoofing.png)
* **CLI — Fail-Closed (`503`), Decision Replay & Isolated Restore:**
  ![CLI Fail-Closed Replay Restore](docs/images/terminal/06-failclosed-replay-recovery.png)

</details>

## Verification & Local Benchmark (`2026-12-03`)

Full release gate `python -m scripts.verify_release` passes **11/11 steps (`exit 0`)** against verified fingerprint `source_sha256 = 6b8e5abe34dcc461acdd4790a82d3d63b07105bddf5d31014d5cd7d5a4a95dd2`:

| Suite | Result | Raw Evidence |
|---|---|---|
| **Python + Real OPA `1.4.2`** | **360 passed**, 0 failed/skipped (`171.480s`) | [evidence/pytest.xml](evidence/pytest.xml) |
| **Node UI Session Unit Tests** | **PASS** (`exit 0`) | [tests/ui/gateway_session.cjs](tests/ui/gateway_session.cjs) |
| **Live Docker E2E (`mTLS`, `RLS`, Releases)** | **32 / 32 PASS** (`4.972s`) | [evidence/live-validation.json](evidence/live-validation.json) |
| **Governance, Real 60s Expiry & Keyset Paging** | **22 / 22 PASS** (`63.283s`) | [evidence/governance.json](evidence/governance.json) |
| **Playwright Chromium (Real Client Cert)** | **10 / 10 PASS** | [evidence/browser.json](evidence/browser.json) |
| **Encrypted Backup & `--network none` Restore** | **31 files**, `2,003` rows, **804** encrypted snapshots OK | [evidence/recovery.json](evidence/recovery.json) |
| **Dependency Audit (`pip-audit`)** | **64 packages**, **0 CVEs** | [evidence/dependency-audit.json](evidence/dependency-audit.json) |

Closed-loop HTTPS benchmark (`300` measured samples + `30` warmup, CA-verified, `100`-row cap, audit & shared PG sessions enabled — [benchmark.json](evidence/benchmark.json)):

| Concurrency | Samples | $P_{50}$ Latency (ms) | $P_{95}$ Latency (ms) | Throughput (RPS) | Errors | OPA Eval $P_{50}$ (ms) |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | 100 | **49.46** | 60.72 | 20.10 | 0 | **0.999** |
| **5** | 100 | **92.24** | 132.26 | **51.27** | 0 | **1.142** |
| **10** | 100 | **186.94** | 261.60 | **51.51** | 0 | **1.149** |

![Benchmark Latency and Throughput](docs/images/charts/benchmark-latency-rps.png)

Full benchmark profile and methodology: [Verification Results](docs/portfolio-results.md).

## Quick Start

Requires Python `3.12` and Docker with Compose:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-lock.txt

python -m scripts.portfolio init   # Generates local PKI, Ed25519 keys, AES keys & credentials in .gateway/
python -m scripts.portfolio up
python -m scripts.seed_portfolio --rows 1000

curl --cacert .gateway/tls/ca.crt https://127.0.0.1:28443/health
python -m scripts.export_device    # Exports company-device .p12 for browser UI at https://127.0.0.1:28443
python -m scripts.portfolio down
```

Runtime layout reference: [.gateway.example/README.md](.gateway.example/README.md) · Operations & defense walkthrough: [Demo Runbook](docs/portfolio-demo.md)

## Trade-offs & Roadmap

* **Single-Host State & Local Key Material:** Audit/grant SQLite WAL stores (`synchronous=FULL`) and dual Ed25519 signing keys run on one host without an external KMS/HSM or distributed SIEM outbox; workflow state transitions and response audits use separate transactions.
* **Gateway PEP Trust Boundary:** Because PostgreSQL `SET LOCAL` session variables are applied by the Gateway connection pool, PostgreSQL RLS complements—rather than protects against—a compromised Gateway PEP or host.
* **Next Steps:** OIDC Authorization Code + PKCE (keeping RFC 8705 cert binding), Trino OPA SQL authorization adapter, distributed audit outbox + OpenTelemetry exporter, and multi-replica HA.

## Documentation

[Architecture & Threat Model](docs/portfolio-architecture.md) · [API Reference](docs/api-reference.md) · [Demo Runbook](docs/portfolio-demo.md) · [Backup & Restore](docs/operations.md) · [Verification Results](docs/portfolio-results.md) · [Security Review](docs/security-review.md) · [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md)
