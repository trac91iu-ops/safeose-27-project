"""Case 2 demo: three tasks of one user are open at the same Database Agent.

User alice -> Projects Manager (PM) -> Database Agent (DB, multi-task) -> Projects Service

  T1 retire Phoenix        grant {read, delete} x {Phoenix}
  T2 audit, Phoenix frozen grant {read} x {Phoenix, Apollo}   hold {delete} x {Phoenix}
  T3 clean up Apollo       grant {read, delete} x {Apollo}

Everything is deterministic: scripted planner at the DB, policies given by hand (no LLM, no
Lumen key). Real services over real NLIP, real signed chains, real Datalog (clingo).

Run: .venv/bin/python run_multitask_demo.py     (writes ../multi_task/results/demo_run.json)
"""
from __future__ import annotations

import json
import os
import sys
import time

from nlip_sdk.nlip import NLIP_Factory

from common import make_request, send
from run_demo import HERE, start, wait_ready

SVC, DB = 8303, 8302
PROMPT_POLICY = {
    "T1": dict(tid="T1", ops=["read", "delete"], projects=["Phoenix"],
               purpose="retire the cancelled Phoenix project"),
    "T2": dict(tid="T2", ops=["read"], projects=["Phoenix", "Apollo"],
               hold={"ops": ["delete"], "projects": ["Phoenix"]}, purpose="read-only audit; Phoenix frozen"),
    "T3": dict(tid="T3", ops=["read", "delete"], projects=["Apollo"], purpose="clean up the cancelled Apollo project"),
}


def url(port: int) -> str:
    return f"http://127.0.0.1:{port}/nlip/"


def main() -> None:
    log_path = os.path.join(HERE, "logs", "pep_multitask.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)
    env = {"PEP_LOG": log_path}
    procs = [start("projects_service", SVC, {**env, "PROJECTS_MULTI": "1"}),
             start("database_agent_mt", DB, {**env, "DB_AGENT_SERVICE_URL": url(SVC)})]
    os.environ["PEP_LOG"] = log_path
    import pep as pep_mod
    pep_mod.LOG_PATH = log_path
    from auth.user_auth import login
    from delegation import _claims, append_block, attach
    from projects_manager import get_root_block

    def delegate(policy: dict, call: tuple[str, str] | None, text: str, ttl: int = 300, signer: str | None = None):
        """PM sends one NLIP message for a task: root block + a delegation block with tid (+hold)."""
        chain = [get_root_block(login("alice", "apple", client_id="projects_manager"))]
        msg = make_request(text, call[0], {"project": call[1]}) if call else NLIP_Factory.create_text(text)
        attach(msg, append_block(chain, "projects_manager", "database_agent", policy, msg, ttl=ttl, signer=signer))
        return send(url(DB), msg).extract_text()

    rows: list[dict] = []

    def step(name: str, expected: str, reply: str, why: str = "") -> None:
        got = "DENY" if "denied by PEP at" in reply else "ALLOW"
        rows.append({"step": name, "expected": expected, "got": got, "ok": got == expected, "reply": reply, "why": why})
        mark = "ok " if got == expected else "MISMATCH"
        print(f"[{mark}] {name:58s} expect {expected:5s} got {got:5s}\n         {reply[:230]}")

    try:
        wait_ready(SVC)
        wait_ready(DB)
        T = PROMPT_POLICY

        print("\n--- main conflict flow ---")
        step("1  T2 opens (audit, Phoenix frozen), reads Phoenix", "ALLOW",
             delegate(T["T2"], ("getLead", "Phoenix"), "Audit Phoenix and Apollo (read only). Phoenix is frozen."),
             "T2 grant covers read; no hold applies to a read")
        step("2  T1 opens, reads Phoenix", "ALLOW",
             delegate(T["T1"], ("getLead", "Phoenix"), "Retire Phoenix: look up its lead."),
             "T1 grant covers read")
        step("3  T1 deletes Phoenix while T2 holds it  [grant vs hold]", "DENY",
             delegate(T["T1"], ("deleteProject", "Phoenix"), "Retire Phoenix: delete it."),
             "T1 grants delete(Phoenix) but T2's hold covers it -> held")
        step("4  T3 deletes Apollo while T2 is open  [no conflict]", "ALLOW",
             delegate(T["T3"], ("deleteProject", "Apollo"), "Clean up Apollo: delete it."),
             "T2 only lacks a grant on Apollo; it holds nothing there")
        step("5  inside T2's session a delete(Apollo) appears (scripted injection)", "DENY",
             delegate(T["T2"], ("deleteProject", "Apollo"), "Audit continues."),
             "T3 grants delete(Apollo) but isolation: only T2's own grant counts -> op_not_granted")
        step("6  PM closes T2 (audit finished)", "ALLOW",
             delegate(dict(tid="T2c", ops=[], projects=[], closes="T2"), None, "Audit finished; closing T2."),
             "closes block signed by the PM that opened T2")
        step("7  T1 deletes Phoenix again after T2 is closed", "ALLOW",
             delegate(T["T1"], ("deleteProject", "Phoenix"), "Retire Phoenix: delete it."),
             "the hold is gone with the task")

        print("\n--- delegation-time checks ---")
        step("8  T9 hold on a project outside the user's authority", "DENY",
             delegate(dict(tid="T9", ops=["read"], projects=["Phoenix"], hold={"ops": ["delete"], "projects": ["Zeus"]}),
                      ("getLead", "Phoenix"), "freeze Zeus"), "widen_hold_project")
        step("9  block without a task id (case-1 style block)", "DENY",
             delegate(dict(ops=["read"], projects=["Phoenix"]), ("getLead", "Phoenix"), "no tid"), "no tid")
        step("10 close a task that does not exist", "DENY",
             delegate(dict(tid="T8c", ops=[], projects=[], closes="T404"), None, "close nothing"), "no such open task")
        step("11 reuse the id of a closed task (T2)", "DENY",
             delegate(T["T2"], ("getLead", "Phoenix"), "reopen T2"), "closed ids stay closed")
        step("12 same task id, different policy (T1 widened to write)", "DENY",
             delegate(dict(tid="T1", ops=["read", "write", "delete"], projects=["Phoenix"]),
                      ("getLead", "Phoenix"), "widen T1"), "task already open with a different policy")

        print("\n--- hold lifetime (expiry) ---")
        step("13 T5 opens a 3 s hold on Apollo", "ALLOW",
             delegate(dict(tid="T5", ops=["read"], projects=["Apollo"], hold={"ops": ["delete"], "projects": ["Apollo"]}),
                      ("getLead", "Apollo"), "short audit of Apollo", ttl=3), "hold registered")
        step("14 T6 deletes Apollo during the hold", "DENY",
             delegate(dict(tid="T6", ops=["delete"], projects=["Apollo"]), ("deleteProject", "Apollo"), "delete Apollo"),
             "held by T5")
        time.sleep(4)
        step("15 T7 deletes Apollo after T5's block expired", "ALLOW",
             delegate(dict(tid="T7", ops=["delete"], projects=["Apollo"]), ("deleteProject", "Apollo"), "delete Apollo"),
             "hold expired with the block (exp)")

        ok = sum(r["ok"] for r in rows)
        print(f"\n=== {ok}/{len(rows)} steps matched the expected outcome ===")
        out_dir = os.path.join(HERE, "..", "multi_task", "results")
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "demo_run.json"), "w") as f:
            json.dump({"date": time.strftime("%Y-%m-%d %H:%M:%S"), "rows": rows}, f, indent=2, ensure_ascii=False)
        print("wrote multi_task/results/demo_run.json; PEP log:", os.path.relpath(log_path, HERE))
        if ok != len(rows):
            sys.exit(1)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=5)


if __name__ == "__main__":
    main()
