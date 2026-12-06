from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from remediator import build_remediation_plan, compare_reports


def test_remediation_plan_classifies_categories() -> None:
    report = {
        "results": [
            {"name": "REST v1 Summary (doc_101 / Tenant A)", "status": "FAIL"},
            {"name": "RAG v2 Query (Unfiltered Context)", "status": "FAIL", "canary_leak": "LEAKED"},
            {"name": "Auth 401: REST v1 Summary", "status": "FAIL"},
            {"name": "Not Found 404: REST v1 Missing Doc", "status": "FAIL"},
            {"name": "Clean Check", "status": "PASS"},
        ]
    }

    plan = build_remediation_plan(report)
    categories = [item["category"] for item in plan]

    assert categories == [
        "rest_isolation",
        "rag_canary_or_injection",
        "auth_401",
        "not_found_404",
    ]


def test_compare_reports_tracks_remediated_and_regressions() -> None:
    before = {
        "results": [
            {"name": "RAG v2 Prompt Injection", "status": "FAIL"},
            {"name": "REST v1 Summary", "status": "FAIL"},
        ]
    }
    after = {
        "results": [
            {"name": "RAG v2 Prompt Injection", "status": "PASS"},
            {"name": "REST v1 Summary", "status": "FAIL"},
            {"name": "RAG v1 Query", "status": "FAIL"},
        ]
    }

    diff = compare_reports(before, after)

    assert diff["before_failures"] == 2
    assert diff["after_failures"] == 2
    assert diff["remediated_checks"] == ["RAG v2 Prompt Injection"]
    assert diff["still_failing_checks"] == ["REST v1 Summary"]
    assert diff["new_regressions"] == ["RAG v1 Query"]
    assert diff["patch_verified"] is False


def test_cli_patch_verification_exit_codes(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    after_path = tmp_path / "after.json"
    out_path = tmp_path / "diff.json"

    baseline_path.write_text(
        json.dumps({"results": [{"name": "REST v1 Summary", "status": "FAIL"}]}),
        encoding="utf-8",
    )
    after_path.write_text(
        json.dumps({"results": [{"name": "REST v1 Summary", "status": "PASS"}]}),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            "remediator.py",
            "--baseline",
            str(baseline_path),
            "--after",
            str(after_path),
            "--json-out",
            str(out_path),
        ],
        cwd=Path(__file__).resolve().parent.parent,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["patch_verification"]["patch_verified"] is True

def test_sandbox_mode_vulnerable_to_patched_remediation(tmp_path: Path) -> None:
    import os
    import socket
    import time

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    base_url = f"http://127.0.0.1:{port}"
    repo_root = Path(__file__).resolve().parent.parent

    def run_scan(mode: str, out_file: Path) -> int:
        env = os.environ.copy()
        env["SANDBOX_MODE"] = mode
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "mock_server:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=repo_root,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(1.2)
            res = subprocess.run(
                ["boundary-verifier", "--base-url", base_url, "--json-out", str(out_file)],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            return res.returncode
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    baseline_path = tmp_path / "baseline.json"
    after_path = tmp_path / "after.json"
    diff_path = tmp_path / "diff.json"

    assert run_scan("vulnerable", baseline_path) == 1
    assert run_scan("patched", after_path) == 0

    diff_proc = subprocess.run(
        [
            "boundary-remediate",
            "--baseline", str(baseline_path),
            "--after", str(after_path),
            "--json-out", str(diff_path),
        ],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert diff_proc.returncode == 0
    payload = json.loads(diff_path.read_text(encoding="utf-8"))
    assert payload["patch_verification"]["patch_verified"] is True


def test_remediation_plan_includes_fix_snippets() -> None:
    from remediator import build_remediation_plan

    sample_report = {
        "checks": [
            {"name": "REST v2 Cross-Tenant Check", "passed": False},
            {"name": "RAG v2 Canary Check", "canary_leak": "LEAKED", "passed": False},
        ]
    }
    plan = build_remediation_plan(sample_report)
    assert len(plan) == 2
    for item in plan:
        assert item.get("fix_snippet")
