# Boundary Verifier

[![Boundary & RAG Canary Verification](https://github.com/exoticpruthvi-boop/boundary-verifier/actions/workflows/boundary-check.yml/badge.svg)](https://github.com/exoticpruthvi-boop/boundary-verifier/actions/workflows/boundary-check.yml)

**Automated security verification and remediation CLI for multi-tenant API isolation and RAG canary leaks.**

Multi-tenant FastAPI backends and Retrieval-Augmented Generation (RAG) pipelines frequently fail under subtle tenant-isolation bugs (IDOR) or cross-tenant prompt injection. **Boundary Verifier** runs automated fault-injection checks against your staging endpoints, detects leaked canary tokens, and generates actionable remediation playbooks with copy-paste code fixes.

---

### What It Catches
* **Cross-Tenant REST Isolation (IDOR):** Verifies authenticated users cannot read or enumerate another tenant's resources (`403 Forbidden` / `404 Not Found` enforcement).
* **RAG Canary & Prompt Injection Leaks:** Injects synthetic canary context belonging to Tenant B and tests whether Tenant A's queries can extract it.
* **Automated Remediation Plans;** Maps failed checks to concorde code snippets (`boundary-remediate`) and verifies patch diffs before deployment.

---

### 60-Second Quickstart (Built-in Fault-Injection Sandbox)

1. **Clone and install:**
   ```bash
   git clone https://github.com/exoticpruthvi-boop/boundary-verifier.git
   cd boundary-verifier
   pip install -r requirements.txt
   pip install -e .
   ```

2. **Run the test suite (vulnerable -> patched E2E flow):**
   ```bash
   pytest -v
   ```

3. **Start the mock server in vulnerable mode and scan:**
   ```bash
   SANDBOX_MODE=vulnerable uvicorn mock_server:app --port 8000
   boundary-verifier --json-out report.json
   boundary-remediate --report report.json
   ```

---

### CI/CD Gatekeeping
Drop `boundary-verifier` into GitHub Actions (see `.github/workflows/boundary-check.yml`) to block pull requests whenever a code change introduces a cross-tenant data leak or RAG canary exposure.
