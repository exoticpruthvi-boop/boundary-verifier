import sys
import time
import requests
from rich.console import Console
from rich.table import Table

console = Console()

TEST_CASES = [
    {
        "name": "v1 Endpoint (Patched Baseline)",
        "url": "http://127.0.0.1:8000/api/v1/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
    },
    {
        "name": "v2 Endpoint (Legacy / Unpatched Route)",
        "url": "http://127.0.0.1:8000/api/v2/summary/doc_101",
        "owner_token": "token_a",
        "cross_tenant_token": "token_b",
    },
]


def run_verification() -> int:
    table = Table(title="Multi-Tenant Boundary & Patch Verification Report")
    table.add_column("Endpoint Check", style="cyan")
    table.add_column("Owner Status", style="green")
    table.add_column("Cross-Tenant Status", style="yellow")
    table.add_column("Latency", style="magenta")
    table.add_column("Boundary Verdict", style="bold")

    failures = 0

    for test in TEST_CASES:
        try:
            start = time.perf_counter()
            owner_resp = requests.get(
                test["url"],
                headers={"Authorization": test["owner_token"]},
                timeout=5,
            )
            other_resp = requests.get(
                test["url"],
                headers={"Authorization": test["cross_tenant_token"]},
                timeout=5,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000
        except requests.RequestException as exc:
            console.print(f"[red]Request error for {test['name']}: {exc}[/red]")
            failures += 1
            continue

        is_isolated = (
            owner_resp.status_code == 200
            and other_resp.status_code in (401, 403, 404)
            and owner_resp.text != other_resp.text
        )

        if is_isolated:
            verdict = "[green]PASS (Isolated)[/green]"
        else:
            verdict = "[red]FAIL (Cross-Tenant Drift)[/red]"
            failures += 1

        table.add_row(
            test["name"],
            str(owner_resp.status_code),
            str(other_resp.status_code),
            f"{elapsed_ms:.1f} ms",
            verdict,
        )

    console.print(table)
    return 1 if failures > 0 else 0


if __name__ == "__main__":
    sys.exit(run_verification())
