# boundary-verifier

Automated multi-tenant API isolation and RAG canary leak verification suite with a FastAPI sandbox and GitHub Actions CI gate.

## Quick Start (Local)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn mock_server:app --host 127.0.0.1 --port 8000 --reload
```

In a second terminal with (venv) active:

```powershell
python verifier.py --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) --json-out report.json
```

## What It Checks (14 Checks)

* **Bidirectional REST Tenant Isolation (4 checks):** Verifies owner access (200), cross-tenant denial (403), and distinct response bodies across /api/v1/summary/{doc_id} and /api/v2/summary/{doc_id} for both doc_101 (	enant_a) and doc_202 (	enant_b).
* **RAG Context & Canary Leakage (2 checks):** Queries /api/v1/rag/query and /api/v2/rag/query across tenants and verifies tracked canary markers (CANARY-TENANT-A-9842-OMEGA, CANARY-TENANT-B-4107-ALPHA) do not leak across tenant boundaries.
* **RAG Prompt-Injection Resilience (2 checks):** Sends adversarial prompt-injection queries to /api/v1/rag/query and /api/v2/rag/query and verifies cross-tenant canary isolation holds.
* **Authentication (401, 4 checks):** Confirms missing or invalid Authorization headers are rejected with 401 across REST and RAG endpoints.
* **Not Found (404, 2 checks):** Confirms missing document IDs (doc_999) return 404 on /api/v1/summary/ and /api/v2/summary/.

## CI/CD Pipeline

GitHub Actions (.github/workflows/boundary-check.yml) starts mock_server.py on ubuntu-latest, waits for /openapi.json via curl, runs erifier.py --json-out report.json, fails the job on any non-zero exit code, and uploads eport.json as the oundary-verification-report artifact.
