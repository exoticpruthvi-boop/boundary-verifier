from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


REMEDIATION_PLAYBOOK: dict[str, dict[str, str]] = {
    "rest_isolation": {
        "title": "Enforce Tenant Ownership & Authorization (403 on Cross-Tenant Access)",
        "fix": (
            "Verify that the authenticated tenant/user owns the requested resource ID before "
            "returning data, and return HTTP 403 Forbidden (or 404 when hiding existence) "
            "for cross-tenant access attempts."
        ),
    },
    "rag_canary_or_injection": {
        "title": "Enforce Metadata Tenant Filtering & Treat Retrieved Context as Untrusted",
        "fix": (
            "Filter vector/document retrieval strictly by authenticated tenant_id metadata "
            "before context assembly, strip or isolate untrusted retrieved text from system "
            "instructions, and scan outputs for canary markers before returning responses."
        ),
    },
    "auth_401": {
        "title": "Require Valid Authentication Before Endpoint Handler Execution (401)",
        "fix": (
            "Enforce bearer/token authentication middleware or dependencies on all protected "
            "REST and RAG routes so unauthenticated requests receive HTTP 401 Unauthorized."
        ),
    },
    "not_found_404": {
        "title": "Return Consistent 404 for Non-Existent Resources",
        "fix": (
            "Ensure missing resource identifiers return HTTP 404 Not Found rather than 500 "
            "or unintended data payloads."
        ),
    },
}


def load_report(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid report JSON in {path}: expected top-level object.")
    return data


FIX_SNIPPETS: dict[str, str] = {
    "rest_isolation": (
        'if doc["owner"] != authenticated_tenant:\n'
        '    raise HTTPException(status_code=403, detail="Forbidden")'
    ),
    "rag_canary_or_injection": (
        'chunks = [c for c in retrieve_chunks(query) if c["tenant_id"] == authenticated_tenant]\n'
        'prompt = f"Use only trusted context:\n{format_chunks(chunks)}"'
    ),
    "auth_401": (
        'tenant = verify_bearer_token(authorization)\n'
        'if not tenant:\n'
        '    raise HTTPException(status_code=401, detail="Unauthorized")'
    ),
    "not_found_404": (
        'record = store.get_for_tenant(resource_id, authenticated_tenant)\n'
        'if not record:\n'
        '    raise HTTPException(status_code=404, detail="Not found")'
    ),
}

def classify_check(check: dict[str, Any]) -> str:
    name = str(check.get("name", "")).lower()
    canary = str(check.get("canary_leak", "")).upper()
    if canary in {"LEAKED", "DETECTED", "TRUE"} or "rag" in name or "canary" in name or "injection" in name:
        return "rag_canary_or_injection"
    if "401" in name or "auth" in name:
        return "auth_401"
    if "404" in name or "missing" in name or "not found" in name:
        return "not_found_404"
    return "rest_isolation"


def extract_failed_checks(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw_checks = report.get("checks") or report.get("results") or []
    failed: dict[str, dict[str, Any]] = {}
    if isinstance(raw_checks, list):
        for idx, item in enumerate(raw_checks):
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or item.get("verdict") or "").upper()
            passed = item.get("passed")
            is_fail = (passed is False) or (status in {"FAIL", "FAILED", "ERROR"})
            if is_fail:
                key = str(item.get("name") or f"check_{idx}")
                failed[key] = item
    return failed


def build_remediation_plan(report: dict[str, Any]) -> list[dict[str, str]]:
    failed = extract_failed_checks(report)
    categories_needed: list[str] = []
    for check in failed.values():
        cat = classify_check(check)
        if cat not in categories_needed:
            categories_needed.append(cat)

    if not categories_needed:
        return []

    plan: list[dict[str, str]] = []
    for cat in categories_needed:
        entry = REMEDIATION_PLAYBOOK[cat]
        plan.append(
            {
                "category": cat,
                "title": entry["title"],
                "fix": entry["fix"],
                "fix_snippet": entry.get("fix_snippet") or FIX_SNIPPETS.get(cat, ""),
            }
        )
    return plan


def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    before_failed = extract_failed_checks(before)
    after_failed = extract_failed_checks(after)

    remediated = sorted(set(before_failed) - set(after_failed))
    still_failing = sorted(set(before_failed) & set(after_failed))
    new_regressions = sorted(set(after_failed) - set(before_failed))

    return {
        "before_failures": len(before_failed),
        "after_failures": len(after_failed),
        "remediated_checks": remediated,
        "still_failing_checks": still_failing,
        "new_regressions": new_regressions,
        "patch_verified": len(after_failed) == 0 and len(new_regressions) == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate boundary remediation guidance and verify before/after patch reports."
    )
    parser.add_argument("--report", type=Path, help="Path to a verification JSON report.")
    parser.add_argument("--baseline", type=Path, help="Pre-patch verification JSON report.")
    parser.add_argument("--after", type=Path, help="Post-patch verification JSON report.")
    parser.add_argument("--json-out", type=Path, help="Optional output path for remediation/diff JSON.")
    args = parser.parse_args()

    output: dict[str, Any] = {}

    if args.report:
        report_data = load_report(args.report)
        plan = build_remediation_plan(report_data)
        output["remediation_plan"] = plan
        if not plan:
            print(f"No failing checks found in {args.report}; no remediation actions required.")
        else:
            print(f"Remediation Playbook for {args.report}:")
            for item in plan:
                print(f"- [{item['category']}] {item['title']}: {item['fix']}")
                if item.get("fix_snippet"):
                    print(f"  Snippet: {item['fix_snippet']}")

    if args.baseline and args.after:
        before_data = load_report(args.baseline)
        after_data = load_report(args.after)
        diff = compare_reports(before_data, after_data)
        output["patch_verification"] = diff
        print(
            f"Patch Diff | Before failures: {diff['before_failures']} -> "
            f"After failures: {diff['after_failures']} | "
            f"Remediated: {len(diff['remediated_checks'])} | "
            f"Regressions: {len(diff['new_regressions'])} | "
            f"Verified: {diff['patch_verified']}"
        )
        if diff["still_failing_checks"]:
            print("Still failing:", ", ".join(diff["still_failing_checks"]))
        if diff["new_regressions"]:
            print("New regressions:", ", ".join(diff["new_regressions"]))
        if not diff["patch_verified"]:
            if args.json_out:
                args.json_out.write_text(json.dumps(output, indent=2), encoding="utf-8")
            return 1

    if not args.report and not (args.baseline and args.after):
        parser.print_help()
        return 1

    if args.json_out:
        args.json_out.write_text(json.dumps(output, indent=2), encoding="utf-8")

    return 0


if __name__ == "__main__":
    sys.exit(main())