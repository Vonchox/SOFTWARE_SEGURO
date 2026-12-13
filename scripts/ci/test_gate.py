import json
import subprocess
import sys

SCRIPT = "scripts/ci/evaluate_gate.py"


def run_gate(stage, jobs):
    process = subprocess.run(
        [sys.executable, SCRIPT, "--stage", stage, "--needs-json", json.dumps(jobs), "--output", "/tmp/gate-result.json"],
        capture_output=True, text=True,
    )
    return process.returncode


def success_jobs(stage):
    from scripts.ci.evaluate_gate import DEV, TEST, MAIN
    names = {"dev": DEV, "test": TEST, "main": MAIN}[stage]
    return {name: {"result": "success"} for name in names}


def test_all_green():
    assert run_gate("dev", success_jobs("dev")) == 0


def test_missing_job_blocks():
    jobs = success_jobs("test")
    jobs["api-tests"] = {"result": "skipped"}
    assert run_gate("test", jobs) == 1


def test_unknown_stage_blocks():
    assert run_gate("qa", {}) == 1
