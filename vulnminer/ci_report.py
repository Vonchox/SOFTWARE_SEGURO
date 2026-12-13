"""Adaptador VulnMiner -> reporte contractual DevSecOps."""

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json


WEB_NAMES = {
    "A01:2025": "Broken Access Control", "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures", "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection", "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures", "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}
API_NAMES = {
    "API1:2023": "Broken Object Level Authorization",
    "API2:2023": "Broken Authentication",
    "API3:2023": "Broken Object Property Level Authorization",
    "API4:2023": "Unrestricted Resource Consumption",
    "API5:2023": "Broken Function Level Authorization",
    "API6:2023": "Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Security Misconfiguration",
    "API9:2023": "Improper Inventory Management",
    "API10:2023": "Unsafe Consumption of APIs",
}

SEVERITY = {"Crítica": "CRITICAL", "Alta": "HIGH", "Media": "MEDIUM", "Baja": "LOW", "Por determinar": "INFO"}
SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def microservice_for(path: str) -> str:
    mapping = {
        "examples/demo-microservices/api-gateway/": "api-gateway",
        "examples/demo-microservices/user-service/": "user-service",
        "examples/demo-microservices/product-service/": "product-service",
        "examples/demo-microservices/order-service/": "order-service",
        "examples/review-microservices/catalog/": "review-catalog",
        "examples/review-microservices/dashboard/": "review-dashboard",
    }
    return next((name for prefix, name in mapping.items() if path.startswith(prefix)), "shared")


def category(labels: list[str]) -> dict:
    web = next((label for label in labels if label in WEB_NAMES), None)
    api = next((label for label in labels if label in API_NAMES), None)
    result = {}
    if web:
        result["owasp_top10_2025"] = {"id": web, "name": WEB_NAMES[web]}
    elif api:
        result["owasp_top10_2025"] = {"id": "A06:2025", "name": WEB_NAMES["A06:2025"]}
    if api:
        result["owasp_api_top10_2023"] = {"id": api, "name": API_NAMES[api]}
    return result


def build_report(repo: str, commit: str, base: str, stage: str, scope: str,
                 files_analyzed: int, skipped: list[dict], findings: list[dict],
                 model_sha: str, policy: dict, pr=None, run_url=None) -> dict:
    pr = pr or {}
    blocking = [item for item in findings if item["blocking"]]
    overall = "FAIL" if blocking else "PASS"
    by_severity = Counter(item["severity"] for item in blocking)
    by_web = Counter(item["category"].get("owasp_top10_2025", {}).get("id") for item in blocking)
    by_api = Counter(item["category"].get("owasp_api_top10_2023", {}).get("id") for item in blocking)
    by_web.pop(None, None)
    by_api.pop(None, None)
    return {
        "schema_version": "1.0",
        "tool": {"name": "vulnminer", "version": "1.0.0", "model_version": "semma-v1", "model_sha256": model_sha},
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "context": {
            "repository": repo, "event": "pull_request", "pr_number": pr.get("number"),
            "pr_author": pr.get("author"), "source_branch": pr.get("source"),
            "target_branch": pr.get("target") or stage, "stage": stage,
            "commit_id": commit, "base_sha": base, "run_url": run_url,
        },
        "scope": scope,
        "files_analyzed": files_analyzed,
        "files_skipped": skipped,
        "microservices_affected": sorted({item["microservice"] for item in findings}),
        "findings": findings,
        "summary": {
            "total": len(findings), "blocking": len(blocking),
            "by_severity": dict(sorted(by_severity.items(), key=lambda item: SEVERITY_RANK[item[0]])),
            "by_owasp_top10_2025": dict(by_web), "by_owasp_api_top10_2023": dict(by_api),
        },
        "policy": policy,
        "result": {"overall": overall, "exit_code": 1 if blocking else 0,
                   "reason": f"{len(blocking)} hallazgos bloqueantes" if blocking else "sin hallazgos bloqueantes"},
        "errors": [],
    }


def error_report(reason: str, code: int, repo="", commit="", base="", stage="dev", scope="diff", run_url=None) -> dict:
    overall = "PASS" if code == 0 else ("FAIL" if code == 1 else "ERROR")
    return {
        "schema_version": "1.0",
        "tool": {"name": "vulnminer", "version": "1.0.0", "model_version": "semma-v1", "model_sha256": "unknown"},
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "context": {"repository": repo, "event": "pull_request", "pr_number": None,
                    "pr_author": None, "source_branch": None, "target_branch": stage,
                    "stage": stage, "commit_id": commit, "base_sha": base, "run_url": run_url},
        "scope": scope, "files_analyzed": 0, "files_skipped": [], "microservices_affected": [],
        "findings": [], "summary": {"total": 0, "blocking": 0, "by_severity": {},
                                  "by_owasp_top10_2025": {}, "by_owasp_api_top10_2023": {}},
        "policy": {"name": "security-policy.yml", "block_min_severity": "MEDIUM", "min_confidence": 0.60},
        "result": {"overall": overall, "exit_code": code, "reason": reason},
        "errors": [{"code": "ANALYSIS_ERROR" if code == 2 else "CLI_ERROR", "message": reason[:500]}],
    }


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
