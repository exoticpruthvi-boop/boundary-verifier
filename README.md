# boundary-verifier

Automated multi-tenant API isolation and RAG canary leak verification suite with a FastAPI sandbox and GitHub Actions CI gate.

## Quick Start (Local)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn mock_server:app --host 127.0.0.1 --port 8000python verifier.py --base-url http://127.0.0.1:8000 --json-out report.json
python verifier.py --base-url http://127.0.0.1:8000 --json-out report.json