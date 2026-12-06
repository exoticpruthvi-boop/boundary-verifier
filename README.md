# boundary-verifier

Automated CI/CD boundary and patch verification CLI for detecting multi-tenant authorization drift and cross-tenant RAG context leakage.

## Day 1 Baseline
- `mock_server.py`: Local FastAPI multi-tenant sandbox with compliant `/api/v1` and unpatched `/api/v2` routes.
- `verifier.py`: Sends owner and cross-tenant requests, compares responses and status codes, and exits with code `1` on boundary failures.
