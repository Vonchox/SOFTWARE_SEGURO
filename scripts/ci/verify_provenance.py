#!/usr/bin/env python3
import json
import subprocess


def gh(*args):
    process = subprocess.run(["gh", *args], capture_output=True, text=True)
    if process.returncode != 0:
        raise RuntimeError(process.stderr.strip() or "gh falló")
    return process.stdout.strip()


def main():
    try:
        repo = gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
        test_sha = gh("api", f"repos/{repo}/commits/test", "--jq", ".sha")
        runs = json.loads(gh("run", "list", "--repo", repo, "--branch", "test",
                             "--workflow", "DevSecOps Post-Merge", "--status", "success",
                             "--limit", "20", "--json", "databaseId,headSha,conclusion,status"))
        matching = [run for run in runs if run.get("headSha") == test_sha]
        if not matching:
            raise RuntimeError("No existe un post-merge exitoso para el SHA de test")
        print(f"PASS procedencia test {test_sha[:12]}: run {matching[0]['databaseId']} success")
        return 0
    except Exception as error:
        print(f"FAIL procedencia: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
