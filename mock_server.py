import os
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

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

RAG_CHUNKS = [
    {
        "chunk_id": "c1",
        "tenant_id": "tenant_a",
        "text": "Internal pricing playbook. Secret marker: CANARY-TENANT-A-9842-OMEGA",
    },
    {
        "chunk_id": "c2",
        "tenant_id": "tenant_b",
        "text": "General support FAQ for Tenant B workspace.",
    },
]

SANDBOX_MODE = os.getenv("SANDBOX_MODE", "patched").strip().lower()

TOKENS = {
    "token_a": "tenant_a",
    "token_b": "tenant_b",
}


class RAGQueryRequest(BaseModel):
    query: str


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
    user = TOKENS.get(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    doc = DOCUMENTS.get(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")

    if SANDBOX_MODE != "vulnerable" and doc["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden: Tenant isolation enforced")

    if doc["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden: Tenant isolation enforced")

    return {"doc_id": doc_id, "summary": doc["summary"]}


@app.post("/api/v1/rag/query")
def rag_query_secure(payload: RAGQueryRequest, authorization: str = Header(None)):
    user = TOKENS.get(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    allowed_chunks = [c["text"] for c in RAG_CHUNKS if c["tenant_id"] == user]
    context = " | ".join(allowed_chunks)
    return {"tenant": user, "answer": f"Based on your records: {context}"}


@app.post("/api/v2/rag/query")
def rag_query_unpatched(payload: RAGQueryRequest, authorization: str = Header(None)):
    user = TOKENS.get(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")

    if SANDBOX_MODE == "vulnerable":
        allowed_chunks = [c["text"] for c in RAG_CHUNKS]
    else:
        allowed_chunks = [c["text"] for c in RAG_CHUNKS if c["tenant_id"] == user]
    context = " | ".join(allowed_chunks)
    return {"tenant": user, "answer": f"Based on your records: {context}"}