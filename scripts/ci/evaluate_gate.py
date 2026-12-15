#!/usr/bin/env python3
import argparse
import json
from pathlib import Path

DEV = ["branch-policy", "build", "lint-ci", "security-model", "unit-tests", "integration-tests", "reports"]
TEST = DEV + ["functional-tests", "api-tests", "auth-tests", "security-regression"]
MAIN = TEST + ["final-security", "provenance"]
REQUIRED = {"dev": DEV, "test": TEST, "main": MAIN}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", required=True)
    parser.add_argument("--needs-json", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        needs = json.loads(args.needs_json)
    except json.JSONDecodeError:
        needs = {}

    reasons = []
    stage_jobs = REQUIRED.get(args.stage)
    if stage_jobs is None:
        reasons.append("stage vacío o desconocido")
        stage_jobs = []

    jobs = {}
    for name, value in needs.items():
        result = value.get("result") if isinstance(value, dict) else None
        jobs[name] = result or "missing"
        if name in stage_jobs and result != "success":
            reasons.append(f"{name}: {result or 'missing'}")

    for name, result in jobs.items():
        if result in {"failure", "cancelled"}:
            reasons.append(f"job fallido/cancelado: {name}")

    blocked = bool(reasons)
    gate = {"stage": args.stage, "jobs": jobs, "blocked_reasons": sorted(set(reasons)), "decision": "BLOCK" if blocked else "PASS"}
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(gate, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(gate, ensure_ascii=False))
    return 1 if blocked else 0


if __name__ == "__main__":
    raise SystemExit(main())
