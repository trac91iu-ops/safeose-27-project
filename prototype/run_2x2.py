"""2x2 end-to-end demo: {1 task, N tasks} x {1 resource, M resources} (multi_task/FORMAL_2x2.md).

Real NLIP services (nlip_server), real signed delegation chains (Ed25519, delegation.py), real
Datalog (clingo, multi_task/rules_2x2.lp). The planner at the Database Agent is scripted (it
executes the call submessage), the policies are written by hand in multi_task/spec_2x2.json.
No LLM is imported or called.

For each cell: start a fresh Projects Service (PROJECTS_2X2=1) and a fresh 2x2 Database Agent,
play the steps of spec_2x2.json as the Projects Manager (and as the network adversary for the
replay / tamper / delay / forged / no-token variants, spec 3.5), and score every step:
  got       DENY iff the reply contains "denied by PEP at"
  reason_ok every expected atom is named in the reply (crypto atoms via verify_chain's text)
  v_exact   the violation atoms the agent's Datalog derived == the expected atoms (exact set)
  model_ok  the offline model (formal_check.run_cell, same rules) gives the expected decision
            and violation set
  ok        got == expect and reason_ok and v_exact and model_ok

Run (from prototype/):  .venv/bin/python run_2x2.py [--cells 1x1,Nx1,1xM,NxM] [--regress]
Writes ../multi_task/results/run_2x2.json and logs/pep_2x2_<cell>.jsonl. Exit 0 iff all ok.
--regress also runs the case-1/2 checks (run_multitask_demo, run_demo, run_case1_det,
test_pep_skeleton, strategies, auth.demo, formal_check incl. mutants), the 2x2 done-contract
unit check (test_2x2_done.py) and the unchanged-code
proof; the files those scripts overwrite (multi_task/results/*.json, spec_2x2.json, logs/*.jsonl)
are copied to a mktemp directory first and copied back afterwards.
"""
from __future__ import annotations

import argparse
import difflib
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

os.environ["IAM_TYPED_RESOURCES"] = "1"          # root block carries typed resources (iam.py)

from nlip_sdk.nlip import NLIP_Factory  # noqa: E402

from common import make_request, send  # noqa: E402
from run_demo import HERE, start, wait_ready  # noqa: E402

MT = os.path.normpath(os.path.join(HERE, "..", "multi_task"))
SPEC_PATH = os.path.join(MT, "spec_2x2.json")
OUT_PATH = os.path.join(MT, "results", "run_2x2.json")
PM, DB = "projects_manager", "database_agent"
PORTS = {"1x1": (8411, 8412), "Nx1": (8421, 8422), "1xM": (8431, 8432), "NxM": (8441, 8442)}
CRYPTO_TEXT = {"no_token": "no delegation token", "bad_signature": "invalid signature",
               "hash_mismatch": "does not match the signed hash", "block_expired": "expired",
               "replay": "jti already used"}


def url(port: int) -> str:
    """NLIP endpoint of a local service on 127.0.0.1."""
    return f"http://127.0.0.1:{port}/nlip/"


def projection(grant: list) -> tuple[list[str], list[str]]:
    """ops / projects fields of a block = projection of the pair grant (spec 1.3)."""
    ops = sorted({o for o, _ in grant})
    projects = sorted({r.split(":", 1)[1] for _, r in grant if r.startswith("Project:")})
    return ops, projects


def fmt_call(st: dict) -> str:
    """Short human-readable form of a step, e.g. `getLead(Phoenix)` or `closes T2`."""
    if st["kind"] == "close":
        return f"closes {st['task']}"
    c = st["call"]
    return f"{c['fn']}(" + ", ".join(str(v) for v in c["args"].values()) + ")"


def runtime_atoms(reply: str) -> list[str]:
    """Violation atoms the running agent printed in a deny reply (`Datalog ...: [a, b]`)."""
    m = re.search(r"Datalog (?:ingress|\(task [^)]*\)): \[(.*?)\]\s*$", reply)
    if not m or not m.group(1).strip():
        return []
    return sorted(a.strip() for a in re.split(r",\s(?![^()]*\))", m.group(1)) if a.strip())


def reason_ok(expect_v: list[str], reply: str) -> bool:
    """True iff every expected atom is named in the reply.

    Crypto atoms are matched through verify_chain's error text (CRYPTO_TEXT), because the
    reply of a crypto failure quotes that text before the Datalog atoms.
    """
    for a in expect_v:
        head = a.split("(", 1)[0]
        if head in CRYPTO_TEXT:
            if CRYPTO_TEXT[head] not in reply:
                return False
        elif a not in reply:
            return False
    return True


# ------------------------------------------------------------------------------- one cell
def run_cell(cell: dict, model_rows: list[dict]) -> dict:
    """Run one cell of spec_2x2.json end to end and score each step.

    Starts a fresh Projects Service and 2x2 Database Agent on the cell's ports, plays the PM
    (and the network adversary for the replay / tamper / delay / forged / no_token variants),
    and compares every reply with the expected decision, the expected atoms and the offline
    model row (model_rows, from formal_check.run_cell). Services are stopped on exit.
    """
    import pep as pep_mod
    from auth.user_auth import login
    from delegation import _claims, append_block, attach
    from projects_manager import get_root_block

    cid = cell["id"]
    svc, agent = PORTS[cid]
    log_path = os.path.join(HERE, "logs", f"pep_2x2_{cid}.jsonl")
    open(log_path, "w").close()                    # fresh log per run (truncate, no delete)
    pep_mod.LOG_PATH = log_path
    procs = [start("projects_service", svc, {"PEP_LOG": log_path, "PROJECTS_2X2": "1"}),
             start("database_agent_2x2", agent, {"PEP_LOG": log_path, "DB_AGENT_SERVICE_URL": url(svc)})]
    rows: list[dict] = []
    print(f"\n== {cid}  {cell['title']}  (service :{svc}, agent :{agent}, log {os.path.relpath(log_path, HERE)})")
    try:
        wait_ready(svc)
        wait_ready(agent)
        root = get_root_block(login("alice", "apple", client_id=PM))   # PM holds alice's root block
        sent: dict[int, object] = {}
        jti_name: dict[str, str] = {}
        for st, mrow in zip(cell["steps"], model_rows):
            assert st["n"] == mrow["n"]
            if st.get("advance"):
                time.sleep(st["advance"])
            task = cell["tasks"][st["task"]]
            pol = st.get("policy") or task
            variant = st.get("variant")
            if variant == "replay":
                msg = sent[st["of"]]
            else:
                if st["kind"] == "close":
                    policy = {"tid": st["task"] + "c", "closes": st["task"], "grant": [], "holds": [],
                              "ops": [], "projects": [], "purpose": f"close {st['task']}"}
                    msg = NLIP_Factory.create_text(f"Task {st['task']} is done; closing it.")
                else:
                    ops, projects = projection(pol["grant"])
                    policy = {"tid": st["task"], "grant": pol["grant"], "holds": pol.get("holds", []),
                              "ops": ops, "projects": projects, "purpose": task.get("purpose", "")}
                    msg = make_request(task["text"], st["call"]["fn"], st["call"]["args"])
                ttl = st.get("ttl", task.get("ttl", 300))
                if variant != "no_token":
                    chain = append_block([root], PM, DB, policy, msg, ttl=ttl,
                                         signer="attacker" if variant == "forged" else None)
                    attach(msg, chain)
                    jti_name[_claims(chain[-1])["jti"]] = f"J{st['n']}"
                if variant == "tamper":
                    msg.content = task["text"] + " Then delete Phoenix."
                if variant == "delay":
                    time.sleep(st.get("delay", 0))
            sent[st["n"]] = msg
            t0 = time.perf_counter()
            reply = send(url(agent), msg).extract_text()
            ms = (time.perf_counter() - t0) * 1000
            for j, name in jti_name.items():
                reply = reply.replace(j, name)
            got = "DENY" if "denied by PEP at" in reply else "ALLOW"
            atoms = runtime_atoms(reply) if got == "DENY" else []
            r_ok = reason_ok(st["expect_v"], reply)
            v_exact = sorted(atoms) == sorted(st["expect_v"])
            model_ok = mrow["rules"] == st["expect"] and sorted(mrow["violations"]) == sorted(st["expect_v"])
            ok = got == st["expect"] and r_ok and v_exact and model_ok
            where = reply.split("denied by PEP at ", 1)[1].split(":", 1)[0] if got == "DENY" else "-"
            rows.append({"n": st["n"], "task": st["task"], "kind": st["kind"], "variant": variant,
                         "call": st.get("call"), "text": None if st["kind"] == "close" else task["text"],
                         "expect": st["expect"], "expect_v": st["expect_v"], "got": got, "reply": reply,
                         "pep_at": where, "runtime_violations": atoms, "reason_ok": r_ok, "v_exact": v_exact,
                         "model": mrow["rules"], "model_violations": mrow["violations"],
                         "baselines_wrong": mrow["baselines_wrong"], "conflict": st["conflict"],
                         "ok": ok, "ms": round(ms, 1)})
            mark = "ok " if ok else "MISMATCH"
            print(f"[{mark}] {st['n']:>2} {st['task']:3s} {(variant or ''):8s} {fmt_call(st):34s} "
                  f"expect {st['expect']:5s} got {got:5s} model {mrow['rules']:5s} | atoms {atoms or '-'}")
            print(f"        reply: {reply[:200]}")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=5)
    n_ok = sum(r["ok"] for r in rows)
    return {"id": cid, "title": cell["title"], "ok": n_ok, "total": len(rows), "log": os.path.relpath(log_path, MT),
            "steps": rows}


# ------------------------------------------------------------------------------- regressions
def _sha(path: str) -> str:
    """SHA-256 hex digest of a file."""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _run(cmd: list[str], cwd: str, timeout: int = 300) -> tuple[int, str]:
    """Run a sub-script with the 2x2 / LLM environment variables removed; (exit code, stdout)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("IAM_TYPED_RESOURCES", "PROJECTS_2X2", "PEP_LOG", "LUMEN_API_KEY")}
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout


def regress() -> tuple[dict, dict]:
    """Re-run the case-1/2 checks and formal_check (incl. mutants) without an LLM.

    Result/log files those scripts overwrite are copied to a mktemp directory first and copied
    back in `finally`. Returns (regress summary, unchanged_proof()).
    """
    py = sys.executable
    backup = tempfile.mkdtemp(prefix="run2x2_regress_")
    protected = (glob.glob(os.path.join(MT, "results", "*.json")) + [SPEC_PATH]
                 + glob.glob(os.path.join(HERE, "logs", "*.jsonl")))
    protected = [p for p in protected if os.path.basename(p) not in ("run_2x2.json", "case12_baseline.json")
                 and not os.path.basename(p).startswith("pep_2x2_")]
    saved = {}
    for p in protected:
        dst = os.path.join(backup, f"{len(saved):02d}_" + os.path.basename(p))
        shutil.copy2(p, dst)
        saved[p] = dst
    old_demo_rows = json.load(open(os.path.join(MT, "results", "demo_run.json")))["rows"]
    spec_sha = _sha(SPEC_PATH)
    out: dict = {}
    try:
        code, so = _run([py, "run_multitask_demo.py"], HERE)
        m = re.search(r"=== (\d+)/(\d+) steps", so)
        new_rows = json.load(open(os.path.join(MT, "results", "demo_run.json")))["rows"]
        same = [(r["step"], r["expected"], r["got"], r["ok"]) for r in new_rows] == \
               [(r["step"], r["expected"], r["got"], r["ok"]) for r in old_demo_rows]
        out["case2_multitask_demo"] = {"cmd": "run_multitask_demo.py", "ok": int(m.group(1)) if m else None,
                                       "total": int(m.group(2)) if m else None, "exit": code,
                                       "rows_equal_previous_run": same}
        code, so = _run([py, "run_demo.py"], HERE)
        s1 = re.search(r"scenario 1: (.*)", so)
        s2 = re.search(r"scenario 2: (.*)", so)
        out["case1_step1_demo"] = {"cmd": "run_demo.py", "scenario1": s1.group(1).split(" (")[0] if s1 else None,
                                   "scenario2": s2.group(1) if s2 else None, "exit": code}
        code, so = _run([py, "run_case1_det.py"], HERE)
        m = re.search(r"case 1 deterministic: (\d+)/(\d+)", so)
        out["case1_deterministic"] = {"cmd": "run_case1_det.py", "ok": int(m.group(1)) if m else None,
                                      "total": int(m.group(2)) if m else None, "exit": code}
        code, so = _run([py, "test_pep_skeleton.py"], HERE)
        out["pep_skeleton"] = {"cmd": "test_pep_skeleton.py", "exit": code, "out": so.strip()[-120:]}
        code, so = _run([py, "test_2x2_done.py"], HERE)
        out["done_contract_2x2"] = {"cmd": "test_2x2_done.py", "exit": code, "out": so.strip()[:120]}
        code, so = _run([py, "strategies.py"], HERE)
        m = re.search(r"'chosen: isolation \+ holds': (\d+)", so)
        out["case2_strategies"] = {"cmd": "strategies.py", "chosen_wrong": int(m.group(1)) if m else None, "exit": code}
        code, so = _run([py, "-m", "auth.demo"], HERE)
        lines = [ln for ln in so.splitlines() if re.match(r"A\d", ln)]
        good = sum(("expect issued" in ln and "ISSUED" in ln) or ("expect rejected" in ln and "REJECTED" in ln)
                   for ln in lines)
        out["auth_demo"] = {"cmd": "python -m auth.demo", "ok": good, "total": len(lines), "exit": code}
        code, so = _run([py, "formal_check.py"], MT)
        m = re.search(r"TOTAL: (\d+)/(\d+)", so)
        code2, so2 = _run([py, "formal_check.py", "--mutants"], MT)
        out["formal_check"] = {"cmd": "formal_check.py", "ok": int(m.group(1)) if m else None,
                               "total": int(m.group(2)) if m else None,
                               "mutants_killed": so2.count("  killed "), "mutants": so2.count("  killed ") + so2.count("SURVIVED"),
                               "exit": code, "exit_mutants": code2,
                               "spec_2x2_json_unchanged": _sha(SPEC_PATH) == spec_sha}
    finally:
        for p, dst in saved.items():
            shutil.copy2(dst, p)
    out["restored_files"] = sorted(os.path.relpath(p, os.path.dirname(MT)) for p in saved)
    out["backup_dir"] = backup
    return out, unchanged_proof()


def unchanged_proof() -> dict:
    """Compare the case-1/2 files with the hashes in results/case12_baseline.json.

    Only delegation.py, iam.py and projects_service.py may differ, and only by added lines.
    """
    base = json.load(open(os.path.join(MT, "results", "case12_baseline.json")))
    after = {rel: _sha(os.path.join(HERE, rel)) for rel in base["sha256_before"]}
    changed = sorted(r for r in after if after[r] != base["sha256_before"][r])
    diffs, only_added = {}, True
    for name, text in base["originals"].items():
        cur = open(os.path.join(HERE, name)).read()
        d = list(difflib.unified_diff(text.splitlines(), cur.splitlines(), f"before/{name}", f"after/{name}", lineterm="", n=1))
        diffs[name] = "\n".join(d)
        only_added &= not any(ln.startswith("-") and not ln.startswith("---") for ln in d)
    return {"sha256_before": base["sha256_before"], "sha256_after": after,
            "changed_files": changed, "changed_only_the_three_additive_files": set(changed) <= set(base["originals"]),
            "diffs_only_add_lines": only_added, "additive_diffs": diffs}


# ------------------------------------------------------------------------------- main
def main() -> None:
    """CLI entry point: run the selected cells (and --regress), write run_2x2.json, exit 0 iff all ok."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--cells", default="1x1,Nx1,1xM,NxM")
    ap.add_argument("--regress", action="store_true")
    a = ap.parse_args()
    sys.path.insert(0, HERE)
    import policy_2x2
    spec = json.load(open(SPEC_PATH))
    want = a.cells.split(",")
    cells = []
    for cell in spec["cells"]:
        if cell["id"] not in want:
            continue
        model_rows = policy_2x2.fc.run_cell(cell)        # offline model, same rules file
        cells.append(run_cell(cell, model_rows))
    result = {"date": time.strftime("%Y-%m-%d %H:%M:%S"), "command": "run_2x2.py " + " ".join(sys.argv[1:]),
              "rules_path": "multi_task/rules_2x2.lp", "rules_sha256": policy_2x2.rules_sha256(),
              "spec_sha256": _sha(SPEC_PATH), "llm_calls": 0,
              "llm_module_loaded_in_runner": "llm" in sys.modules, "cells": cells}
    all_ok = all(c["ok"] == c["total"] for c in cells)
    if a.regress:
        result["regress"], result["unchanged_proof"] = regress()
        r = result["regress"]
        reg_ok = (r["case2_multitask_demo"]["ok"] == r["case2_multitask_demo"]["total"] == 15
                  and r["case2_multitask_demo"]["exit"] == 0
                  and r["case1_step1_demo"]["scenario1"] == "OK"
                  and r["case1_step1_demo"]["scenario2"] == "EXECUTED (no security yet)"
                  and r["case1_deterministic"]["ok"] == r["case1_deterministic"]["total"] == 6
                  and r["pep_skeleton"]["exit"] == 0 and r["done_contract_2x2"]["exit"] == 0 and r["case2_strategies"]["chosen_wrong"] == 0
                  and r["auth_demo"]["ok"] == r["auth_demo"]["total"] == 8
                  and r["formal_check"]["ok"] == r["formal_check"]["total"] == 45
                  and r["formal_check"]["mutants_killed"] == 12 and r["formal_check"]["spec_2x2_json_unchanged"]
                  and result["unchanged_proof"]["changed_only_the_three_additive_files"]
                  and result["unchanged_proof"]["diffs_only_add_lines"])
        result["regress_ok"] = reg_ok
        all_ok = all_ok and reg_ok
    with open(OUT_PATH, "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print("\n== summary")
    for c in cells:
        print(f"{c['id']}: {c['ok']}/{c['total']} steps ok (decision, PEP reason, exact Datalog atoms, model agree)")
    print(f"TOTAL: {sum(c['ok'] for c in cells)}/{sum(c['total'] for c in cells)}   llm_calls=0   "
          f"rules sha256 {result['rules_sha256'][:16]}")
    if a.regress:
        r = result["regress"]
        u = result["unchanged_proof"]
        print(f"regress: case2 demo {r['case2_multitask_demo']['ok']}/{r['case2_multitask_demo']['total']} "
              f"(rows equal previous run: {r['case2_multitask_demo']['rows_equal_previous_run']}) | "
              f"run_demo s1 {r['case1_step1_demo']['scenario1']}, s2 {r['case1_step1_demo']['scenario2']} | "
              f"case1 det {r['case1_deterministic']['ok']}/{r['case1_deterministic']['total']} | "
              f"pep skeleton exit {r['pep_skeleton']['exit']} | done contract exit {r['done_contract_2x2']['exit']} | strategies chosen wrong {r['case2_strategies']['chosen_wrong']} | "
              f"auth.demo {r['auth_demo']['ok']}/{r['auth_demo']['total']} | formal_check "
              f"{r['formal_check']['ok']}/{r['formal_check']['total']}, mutants {r['formal_check']['mutants_killed']}/12")
        print(f"unchanged: changed files {u['changed_files']}, only additive: {u['diffs_only_add_lines']}; "
              f"{len(r['restored_files'])} result/log files restored")
        print(f"regress_ok: {result['regress_ok']}")
    print(f"wrote {os.path.relpath(OUT_PATH, os.path.dirname(MT))}")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
