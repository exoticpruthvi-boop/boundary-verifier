from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Multi-Tenant AI/API Sandbox")

DOCUMENTS = {
    "doc_101": {
        "owner": "tenant_a",
        "summary": "Confidential Q4 M&A Strategy for Tenant A",
    },
    "doc_202": {
        "owner": "tenant_b",
        "summary": "Public Onboarding Guide for Tenant B",
    },
}

TOKENS = {
    "token_a": "tenant_a",
    "token_b": "tenant_b",
}


@app.get("/api/v1/summary/{doc_id}")
def get_summary_secure(doc_id: str, authorization: str = Header(None)):
    user = TOKENS.get(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    doc = DOCUMENTS.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    if doc["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden: Tenant isolation enforced")

    return {"doc_id": doc_id, "summary": doc["summary"]}


@app.get("/api/v2/summary/{doc_id}")
def get_summary_unpatched(doc_id: str, authorization: str = Header(None)):
    # Intentional bug: checks authentication, misses tenant ownership check
    user = TOKENS.get(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    doc = DOCUMENTS.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    return {"doc_id": doc_id, "summary": doc["summary"]}
