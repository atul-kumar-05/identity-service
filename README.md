# Independent Identity & Access Management (IAM) Platform

A standalone, multi-tenant-ready Identity Provider (IdP) and OAuth 2.0 / OpenID Connect 1.0 Authorization Server built in Rust & Axum, with reusable verification SDKs for Rust, Python, and Java, plus a Next.js Admin Dashboard.

## Structure
- `identity-service/` — Core Rust + Axum IAM server and SQLx PostgreSQL migrations
- `sdks/` — Reusable JWT/JWKS verification SDKs (`rust/`, `python/`, `java/`)
- `admin-dashboard/` — Next.js + TypeScript + Tailwind CSS administration UI
- `examples/` — Reference integrations for Rust, Python, Java, and Next.js
- `infrastructure/` — Docker, monitoring, and AWS deployment manifests
- `docs/` — Architecture, ADRs, API, OAuth/OIDC, and security documentation
