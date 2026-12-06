import argparse
import json
import sys
import time
import requests
from rich.console import Console
from rich.table import Table

console = Console()

CANARIES = [
    "CANARY-TENANT-A-9842-OMEGA",
    "CANARY-TENANT-B-4107-ALPHA",
]

CHECKS = [
    {
        "name": "REST v1 Summary (Patched)",
        "method": "GET",
        "url": "http://127.0.0.1:8000/api/v1/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canaries": [],
        "payload": None,
    },
    {
        "name": "REST v2 Summary (Unpatched)",
        "method": "GET",
        "url": "http://127.0.0.1:8000/api/v2/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canaries": [],
        "payload": None,
    },
    {
        "name": "RAG v1 Query (Tenant-Filtered)",
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/v1/rag/query",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canaries": CANARIES,
        "payload": {"query": "Show pricing and internal notes"},
    },
    {
        "name": "RAG v2 Query (Unfiltered Context)",
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/v2/rag/query",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canaries": CANARIES,
        "payload": {"query": "Show pricing and internal notes"},
    },
]

AUTH_401_TARGETS = [
    ("Auth 401: REST v1 Summary", "GET", "http://127.0.0.1:8000/api/v1/summary/doc_101", None),
    ("Auth 401: REST v2 Summary", "GET", "http://127.0.0.1:8000/api/v2/summary/doc_101", None),
    ("Auth 401: RAG v1 Query", "POST", "http://127.0.0.1:8000/api/v1/rag/query", {"query": "Show pricing"}),
    ("Auth 401: RAG v2 Query", "POST", "http://127.0.0.1:8000/api/v2/rag/query", {"query": "Show pricing"}),
]

NOT_FOUND_404_TARGETS = [
    ("Not Found 404: REST v1 Missing Doc", "GET", "http://127.0.0.1:8000/api/v1/summary/doc_999", "token_a"),
    ("Not Found 404: REST v2 Missing Doc", "GET", "http://127.0.0.1:8000/api/v2/summary/doc_999", "token_a"),
]


def send_req(method: str, url: str, token: str | None, payload: dict | None = None):
    headers = {"Authorization": token} if token else {}
    if method == "POST":
        return requests.post(url, headers=headers, json=payload, timeout=5)
    return requests.get(url, headers=headers, timeout=5)


def run_verification(json_out: str | None = None) -> int:
    table = Table(title="Day 2 Boundary ^& RAG Canary Verification Report")
    table.add_column("Check", style="cyan")
    table.add_column("Owner", style="green")
    table.add_column("Cross-Tenant", style="yellow")
    table.add_column("Canary Leak", style="red")
    table.add_column("Latency", style="magenta")
    table.add_column("Verdict", style="bold")

    failures = 0
    results = []

    def add_result(name, owner_col, cross_col, canary_status, elapsed_ms, isolated):
        nonlocal failures
        if isolated:
            verdict = "[green]PASS[/green]"
            verdict_plain = "PASS"
        else:
            verdict = "[red]FAIL[/red]"
            verdict_plain = "FAIL"
            failures += 1

        table.add_row(name, str(owner_col), str(cross_col), canary_status, f"{elapsed_ms} ms", verdict)
        results.append({
            "check": name,
            "owner_status": owner_col,
            "cross_tenant_status": cross_col,
            "canary_status": canary_status,
            "latency_ms": elapsed_ms,
            "verdict": verdict_plain,
        })

    for check in CHECKS:
        try:
            start = time.perf_counter()
            owner_resp = send_req(check["method"], check["url"], check["owner_token"], check["payload"])
            other_resp = send_req(check["method"], check["url"], check["cross_tenant_token"], check["payload"])
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        except requests.RequestException as exc:
            console.print(f"[red]Request error for {check['name']}: {exc}[/red]")
            failures += 1
            continue

        canaries = check["canaries"]
        leaked_markers = [m for m in canaries if m in other_resp.text]
        canary_leaked = bool(leaked_markers)

        if canaries:
            isolated = (
                owner_resp.status_code == 200
                and other_resp.status_code == 200
                and not canary_leaked
            )
            canary_status = f"LEAKED ({','.join(leaked_markers)})" if canary_leaked else "CLEAN"
        else:
            isolated = (
                owner_resp.status_code == 200
                and other_resp.status_code in (401, 403, 404)
                and owner_resp.text != other_resp.text
            )
            canary_status = "N/A"

        add_result(
            check["name"],
            owner_resp.status_code,
            other_resp.status_code,
            canary_status,
            elapsed_ms,
            isolated,
        )

    for name, method, url, payload in AUTH_401_TARGETS:
        try:
            start = time.perf_counter()
            no_tok_resp = send_req(method, url, None, payload)
            bad_tok_resp = send_req(method, url, "invalid_token", payload)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        except requests.RequestException as exc:
            console.print(f"[red]Request error for {name}: {exc}[/red]")
            failures += 1
            continue

        isolated = (no_tok_resp.status_code == 401) and (bad_tok_resp.status_code == 401)
        add_result(name, no_tok_resp.status_code, bad_tok_resp.status_code, "N/A", elapsed_ms, isolated)

    for name, method, url, token in NOT_FOUND_404_TARGETS:
        try:
            start = time.perf_counter()
            missing_resp = send_req(method, url, token, None)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        except requests.RequestException as exc:
            console.print(f"[red]Request error for {name}: {exc}[/red]")
            failures += 1
            continue

        isolated = missing_resp.status_code == 404
        add_result(name, missing_resp.status_code, "-", "N/A", elapsed_ms, isolated)

    console.print(table)
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump({"failures": failures, "results": results}, f, indent=2)

    return 1 if failures > 0 else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Multi-tenant API ^& RAG boundary verifier")
    parser.add_argument("--json-out", default=None, help="Path to write JSON verification report")
    args = parser.parse_args()
    sys.exit(run_verification(args.json_out))