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