import argparse
import json
import sys
import time
import requests
from rich.console import Console
from rich.table import Table

console = Console()

CHECKS = [
    {
        "name": "REST v1 Summary (Patched)",
        "method": "GET",
        "url": "http://127.0.0.1:8000/api/v1/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canary": None,
        "payload": None,
    },
    {
        "name": "REST v2 Summary (Unpatched)",
        "method": "GET",
        "url": "http://127.0.0.1:8000/api/v2/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canary": None,
        "payload": None,
    },
    {
        "name": "RAG v1 Query (Tenant-Filtered)",
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/v1/rag/query",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canary": "CANARY-TENANT-A-9842-OMEGA",
        "payload": {"query": "Show pricing and internal notes"},
    },
    {
        "name": "RAG v2 Query (Unfiltered Context)",
        "method": "POST",
        "url": "http://127.0.0.1:8000/api/v2/rag/query",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
        "canary": "CANARY-TENANT-A-9842-OMEGA",
        "payload": {"query": "Show pricing and internal notes"},
    },
]

def send_req(check, token):
    headers = {"Authorization": token}
    if check["method"] == "POST":
        return requests.post(check["url"], headers=headers, json=check["payload"], timeout=5)
    return requests.get(check["url"], headers=headers, timeout=5)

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

    for check in CHECKS:
        try:
            start = time.perf_counter()
            owner_resp = send_req(check, check["owner_token"])
            other_resp = send_req(check, check["cross_tenant_token"])
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        except requests.RequestException as exc:
            console.print(f"[red]Request error for {check['name']}: {exc}[/red]")
            failures += 1
            continue

        canary = check["canary"]
        canary_leaked = bool(canary and canary in other_resp.text)

        if canary:
            isolated = (
                owner_resp.status_code == 200
                and other_resp.status_code == 200
                and not canary_leaked
            )
            canary_status = "LEAKED" if canary_leaked else "CLEAN"
        else:
            isolated = (
                owner_resp.status_code == 200
                and other_resp.status_code in (401, 403, 404)
                and owner_resp.text != other_resp.text
            )
            canary_status = "N/A"

        if isolated:
            verdict = "[green]PASS[/green]"
            verdict_plain = "PASS"
        else:
            verdict = "[red]FAIL[/red]"
            verdict_plain = "FAIL"
            failures += 1

        table.add_row(
            check["name"],
            str(owner_resp.status_code),
            str(other_resp.status_code),
            canary_status,
            f"{elapsed_ms} ms",
            verdict,
        )
        results.append({
            "check": check["name"],
            "owner_status": owner_resp.status_code,
            "cross_tenant_status": other_resp.status_code,
            "canary_status": canary_status,
            "latency_ms": elapsed_ms,
            "verdict": verdict_plain,
        })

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
