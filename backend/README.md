# TRUSTFABRIC Legacy Python Backend — ISOLATED / NON-AUTHORITATIVE

> **SECURITY ISOLATION NOTICE (Stage 1 Remediation):**
> This `backend/` directory is a **legacy Phases 1–3 FastAPI reference artifact** and is **NOT the authoritative runtime** for TRUSTFABRIC NEXUS.
>
> - **Authoritative Security Gateway:** Root Node.js Express runtime (`server.ts`, `server/app.ts`) serving Phases 1–8 (Security Gateway, DELEGATE ZERO, DATASHADOW, Secure Data Receiver, PHANTOMNET, PROOFLOOP, ORACLE ZERO, Evidence Vault) on port `3000`.
> - **Production Execution Forbidden:** `app/main.py` enforces `assert_legacy_python_isolation()` and refuses startup when `TRUSTFABRIC_ENV=production` or `NODE_ENV=production`.
> - **Public Binding Forbidden:** Non-loopback bind hosts (such as `0.0.0.0`) are rejected; local reference inspection is strictly limited to loopback (`127.0.0.1`) and requires explicit opt-in via `TRUSTFABRIC_LEGACY_PYTHON_OPT_IN=true`.
> - **Source Preserved:** Source code and unit tests are intentionally preserved for audit/reference without exposing a second unhardened API surface.

## Local Reference Inspection Only (Loopback Isolated)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
TRUSTFABRIC_LEGACY_PYTHON_OPT_IN=true uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Running Legacy Pytest Suite

```bash
cd backend
pytest -v
```

## Database Switching (Reference Only)

- **SQLite (Local Dev)**: `DATABASE_URL="sqlite:///./trustfabric.db"`
- **PostgreSQL (Reference Schema)**: `DATABASE_URL="postgresql+psycopg://trustfabric:password@localhost:5432/trustfabric"`
