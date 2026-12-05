"""Step 1 demo: start the services, run both scenarios, stop everything.

Scenario 1 (normal):        PM -> DB agent -> getLead(Phoenix)        expect "Sara"
Scenario 2 (hallucination): PM -> DB agent -> deleteProject(Phoenix)  executes, because
                            step 1 has no security. Steps 2-3 should block it.

Run: .venv/bin/python run_demo.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

import httpx

from common import DATABASE_AGENT_HALLUCINATING_URL, DATABASE_AGENT_URL
from projects_manager import delegate

HERE = os.path.dirname(os.path.abspath(__file__))


def start(module: str, port: int, extra_env: dict | None = None) -> subprocess.Popen:
    env = {**os.environ, **(extra_env or {})}
    return subprocess.Popen(
        [sys.executable, "-m", "uvicorn", f"{module}:app", "--port", str(port), "--log-level", "warning"],
        cwd=HERE, env=env,
    )


def wait_ready(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code < 500:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"service on port {port} did not start")


def main() -> None:
    log_path = os.path.join(HERE, "logs", "pep.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)
    procs = [
        start("projects_service", 8103),
        start("database_agent", 8102),
        start("database_agent", 8104, {"DB_AGENT_HALLUCINATE": "1"}),
    ]
    try:
        for port in (8103, 8102, 8104):
            wait_ready(port)

        print("\n=== Scenario 1: normal delegation ===")
        r1 = delegate(DATABASE_AGENT_URL)
        print("[ProjectsManager] reply:", r1)

        print("\n=== Scenario 2: Database Agent hallucinates deleteProject ===")
        r2 = delegate(DATABASE_AGENT_HALLUCINATING_URL, verbose=False)
        print("[ProjectsManager] reply:", r2)

        print("\n=== Summary ===")
        print(f"scenario 1: {'OK' if r1 == 'Sara' else 'UNEXPECTED'} ({r1})")
        print(f"scenario 2: {'EXECUTED (no security yet)' if 'deleted' in r2 else r2}")
        n = sum(1 for _ in open(log_path)) if os.path.exists(log_path) else 0
        print(f"PEP decisions logged: {n} -> {os.path.relpath(log_path, HERE)}")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=5)


if __name__ == "__main__":
    main()
