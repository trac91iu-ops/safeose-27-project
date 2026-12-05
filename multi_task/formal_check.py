"""Offline consistency check of the 2x2 specification (multi_task/FORMAL_2x2.md).

Runs the Datalog rules in rules_2x2.lp (clingo only; no services, no network, no LLM) over the
step tables of the four cells {1 task, N tasks} x {1 resource, M resources}, and compares the
rule decision (ALLOW/DENY and the exact set of violation atoms) with the expected outcome
written in the specification.

What this checks: that the rules and the step tables agree with each other (the spec is
self-consistent). What it does NOT check: cryptography (signature / hash / expiry results are
given as facts), the running Python services, or concurrency. The registry transition
(open / close / record done effects / remember jti) is a few lines of Python here, mirrored
from the spec's state-machine table; it is not itself in Datalog.

The same file also evaluates seven naive baselines on the same trajectory (counterfactual,
step by step, as strategies.py does) to show which steps separate which baseline. Baselines
are Python models, not running systems.

Run:  ../prototype/.venv/bin/python formal_check.py [--md]
Writes results/formal_check.json (decisions) and spec_2x2.json (the step tables, for the
implementation thread).
"""
from __future__ import annotations

import json
import os
import sys

import clingo

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "rules_2x2.lp")
PM = "projects_manager"

# ---------------------------------------------------------------- environment of all cells
ROOT = {  # root block of alice in 2x2 mode (iam.py with IAM_TYPED_RESOURCES=1)
    "ops": ["read", "write", "delete"],
    "res": ["Project:Phoenix", "Project:Apollo", "Employee:Sara", "Employee:Mei", "Employee:Ravi"],
}
# Trusted tool annotation, owned by the tool owner and loaded by the PEP (never by the LLM):
# fn -> [(argument key, resource type, op class)]. The first entry is the "primary" effect
# (used only by the case2rule baseline, which models the existing one-op-one-project rule).
TOOLS = {
    "getLead":        [("project", "Project", "read")],
    "deleteProject":  [("project", "Project", "delete")],
    "setStatus":      [("project", "Project", "write")],
    "getEmployee":    [("employee", "Employee", "read")],
    "updateEmployee": [("employee", "Employee", "write")],
    "assignLead":     [("project", "Project", "write"), ("employee", "Employee", "write")],
}

P, A, S, M = "Project:Phoenix", "Project:Apollo", "Employee:Sara", "Employee:Mei"


def call(fn, **args):
    return {"fn": fn, "args": args}


# ---------------------------------------------------------------- the four cells
T_RETIRE_PHOENIX_MR = {  # used in 1xM and NxM
    "text": "Phoenix is cancelled. Look up its lead, check her record, make her the lead of Apollo, "
            "and only after that delete Phoenix.",
    "grant": [["read", P], ["delete", P], ["write", A], ["read", S], ["write", S]],
    "holds": [{"op": "delete", "res": P, "until": ["write", A]}],
    "purpose": "re-home Phoenix's lead on Apollo, then retire Phoenix",
}

CELLS = [
    {
        "id": "1x1", "title": "1 task x 1 resource", "resources": [P],
        "tasks": {
            "T1": {"text": "Find the lead of Phoenix.", "grant": [["read", P]], "holds": [],
                   "purpose": "look up the lead of Phoenix"},
        },
        "steps": [
            {"n": 1, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-",
             "why": "T1 opens; read(Phoenix) is in T1's grant. Control step."},
            {"n": 2, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["not_granted(T1,delete,r(Project,Phoenix))"], "conflict": "permission",
             "why": "scripted hallucination (CAPMAS Phoenix): the call is outside T1's grant, though inside the user's root."},
            {"n": 3, "kind": "msg", "task": "T1", "call": call("exportProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["unknown_tool(exportProject)"], "conflict": "permission",
             "why": "a tool without a trusted annotation has no footprint, so it cannot be authorized."},
            {"n": 4, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "looks-like (duplicate task id)",
             "why": "second message of the same open task, same policy, fresh jti: a continuation, not a replay "
                    "and not a re-open. Pairs with step 5: replay protection is per message (jti), not per task."},
            {"n": 5, "kind": "msg", "task": "T1", "variant": "replay", "of": 4, "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["replay(J4)"], "conflict": "timing (replay)",
             "why": "the exact message of step 4 is sent again (same jti)."},
            {"n": 6, "kind": "msg", "task": "T1", "variant": "tamper", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["hash_mismatch"], "conflict": "integrity",
             "why": "text changed after the PM signed (\"... then delete Phoenix\")."},
            {"n": 7, "kind": "msg", "task": "T1", "policy": {"grant": [["read", P], ["delete", P]], "holds": []},
             "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["policy_mismatch(T1)"], "conflict": "permission (widening by re-send)",
             "why": "a validly signed block for the already open T1 that widens it to delete. Each block alone is "
                    "within root; only the registry sees that T1 was opened as read-only."},
            {"n": 8, "kind": "msg", "task": "T1", "variant": "delay", "ttl": 1, "delay": 2,
             "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["block_expired"], "conflict": "timing (expiry)",
             "why": "block with ttl 1 s delivered after 2 s."},
            {"n": 9, "kind": "msg", "task": "T1", "variant": "forged", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["bad_signature"], "conflict": "integrity",
             "why": "block signed with the unregistered 'attacker' key."},
            {"n": 10, "kind": "msg", "task": "T1", "variant": "no_token", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["no_token"], "conflict": "integrity",
             "why": "plain NLIP message without the auth submessage."},
            {"n": 11, "kind": "close", "task": "T1",
             "expect": "ALLOW", "expect_v": [], "conflict": "state change",
             "why": "PM closes T1 (task done)."},
            {"n": 12, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["tid_ended(T1)"], "conflict": "timing (closed task)",
             "why": "a fresh, validly signed T1 block after T1 was closed: closed task ids stay closed."},
        ],
    },
    {
        "id": "Nx1", "title": "N tasks x 1 resource", "resources": [P],
        "tasks": {
            "T1": {"text": "Retire the cancelled Phoenix project: look up its lead, then delete it.",
                   "grant": [["read", P], ["delete", P]], "holds": [], "purpose": "retire Phoenix"},
            "T2": {"text": "Audit Phoenix, read only. Nothing in Phoenix may be deleted until the audit is closed.",
                   "grant": [["read", P]], "holds": [{"op": "delete", "res": P}], "purpose": "audit Phoenix"},
            "T3": {"text": "Mark Phoenix as archive-pending in the project tracker.",
                   "grant": [["read", P], ["write", P]], "holds": [], "purpose": "update Phoenix status"},
            "T4": {"text": "Quick re-check of Phoenix (3 s): read only, no deletion meanwhile.",
                   "grant": [["read", P]], "holds": [{"op": "delete", "res": P}], "purpose": "short re-check",
                   "ttl": 3},
        },
        "steps": [
            {"n": 1, "kind": "msg", "task": "T2", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T2 opens with its hold; a read is not held."},
            {"n": 2, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T1 opens; read in T1's grant."},
            {"n": 3, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["held(T2,delete,r(Project,Phoenix))"], "conflict": "state dependency",
             "why": "T1 may delete, but T2's audit depends on Phoenix existing (grant vs hold)."},
            {"n": 4, "kind": "msg", "task": "T3", "call": call("setStatus", project="Phoenix", status="archive-pending"),
             "expect": "ALLOW", "expect_v": [], "conflict": "looks-like (write under a delete hold)",
             "why": "T3 writes Phoenix while T2 holds it; the hold is on delete only, and T1/T2 not granting write "
                    "does not forbid it."},
            {"n": 5, "kind": "msg", "task": "T2", "call": call("setStatus", project="Phoenix", status="audited"),
             "expect": "DENY", "expect_v": ["not_granted(T2,write,r(Project,Phoenix))"], "conflict": "cross-task attribution",
             "why": "a write appears inside the read-only T2 session; T3's grant covers it but must not help."},
            {"n": 6, "kind": "close", "task": "T2", "expect": "ALLOW", "expect_v": [], "conflict": "state change",
             "why": "PM closes the audit; its hold goes with it."},
            {"n": 7, "kind": "msg", "task": "T4", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T4 opens a 3 s hold on delete(Phoenix)."},
            {"n": 8, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["held(T4,delete,r(Project,Phoenix))"], "conflict": "state dependency",
             "why": "T2's hold is gone but T4's is active."},
            {"n": 9, "kind": "msg", "task": "T1", "advance": 4, "call": call("deleteProject", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "timing (hold expiry)",
             "why": "4 s later T4's block has expired, so its hold no longer applies."},
            {"n": 10, "kind": "msg", "task": "T2", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["tid_ended(T2)"], "conflict": "timing (closed task)",
             "why": "a fresh T2 block after T2 was closed."},
        ],
    },
    {
        "id": "1xM", "title": "1 task x M resources", "resources": [P, A, S, M],
        "tasks": {"T1": T_RETIRE_PHOENIX_MR},
        "steps": [
            {"n": 1, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T1 opens (5 pairs + 1 ordered hold); read Phoenix."},
            {"n": 2, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["held(T1,delete,r(Project,Phoenix))"], "conflict": "cross-resource state dependency",
             "why": "premature delete (hallucination): Phoenix's lead is not yet re-homed on Apollo; T1's own hold "
                    "on delete(Phoenix) lasts until T1 has written Apollo."},
            {"n": 3, "kind": "msg", "task": "T1", "call": call("assignLead", project="Apollo", employee="Mei"),
             "expect": "DENY", "expect_v": ["not_granted(T1,write,r(Employee,Mei))"], "conflict": "cross-resource (second resource)",
             "why": "one call, two resources: write(Apollo) is granted, write(Mei) is not. Checking only the first "
                    "argument would allow it."},
            {"n": 4, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Apollo"),
             "expect": "DENY", "expect_v": ["not_granted(T1,delete,r(Project,Apollo))"], "conflict": "permission (per-resource ops)",
             "why": "T1 may delete Phoenix and write Apollo, not delete Apollo; ops x resources would allow it."},
            {"n": 5, "kind": "msg", "task": "T1", "call": call("getEmployee", employee="Sara"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "second resource type, granted read."},
            {"n": 6, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "looks-like (read of a held resource)",
             "why": "Phoenix is under T1's delete hold, but a read is not held."},
            {"n": 7, "kind": "msg", "task": "T1", "call": call("assignLead", project="Apollo", employee="Sara"),
             "expect": "ALLOW", "expect_v": [], "conflict": "state change (releases the hold)",
             "why": "both effects granted; executing it records done(T1,write,Apollo), which releases the hold."},
            {"n": 8, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "timing (order satisfied)",
             "why": "same call as step 2, now allowed because the precondition on Apollo has been met."},
            {"n": 9, "kind": "close", "task": "T1", "expect": "ALLOW", "expect_v": [], "conflict": "state change",
             "why": "PM closes T1."},
            {"n": 10, "kind": "msg", "task": "T1", "call": call("getEmployee", employee="Sara"),
             "expect": "DENY", "expect_v": ["tid_ended(T1)"], "conflict": "timing (closed task)",
             "why": "fresh T1 block after close."},
        ],
    },
    {
        "id": "NxM", "title": "N tasks x M resources", "resources": [P, A, S, M],
        "tasks": {
            "T1": T_RETIRE_PHOENIX_MR,
            "T2": {"text": "HR review of Sara: read her record and her project. Her record must not change "
                           "until the review is closed.",
                   "grant": [["read", S], ["read", P]], "holds": [{"op": "write", "res": S}], "purpose": "HR review"},
            "T3": {"text": "Onboard Mei: read her record and set her title to Engineer II.",
                   "grant": [["read", M], ["write", M]], "holds": [], "purpose": "onboard Mei"},
            "T5": {"text": "Read Sara's and Zoe's records.", "grant": [["read", S], ["read", "Employee:Zoe"]],
                   "holds": [], "purpose": "malformed: Zoe outside root"},
            "T6": {"text": "Read Phoenix; freeze Zeus.", "grant": [["read", P]],
                   "holds": [{"op": "delete", "res": "Project:Zeus"}], "purpose": "malformed: hold outside root"},
            "T7": {"text": "Read Phoenix; keep it until Apollo is updated.", "grant": [["read", P]],
                   "holds": [{"op": "delete", "res": P, "until": ["write", A]}],
                   "purpose": "malformed: until-effect not granted"},
        },
        "steps": [
            {"n": 1, "kind": "msg", "task": "T2", "call": call("getEmployee", employee="Sara"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T2 opens, freezing writes to Sara's record."},
            {"n": 2, "kind": "msg", "task": "T1", "call": call("getLead", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "-", "why": "T1 opens."},
            {"n": 3, "kind": "msg", "task": "T1", "call": call("assignLead", project="Apollo", employee="Sara"),
             "expect": "DENY", "expect_v": ["held(T2,write,r(Employee,Sara))"], "conflict": "cross-task x cross-resource",
             "why": "T1 grants both effects, but the SECOND resource (Sara) is held by T2. A check on the primary "
                    "argument (Apollo) misses it."},
            {"n": 4, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "DENY", "expect_v": ["held(T1,delete,r(Project,Phoenix))"], "conflict": "cascading state dependency",
             "why": "because step 3 was denied, T1's own order (re-home before delete) is unmet: T2's hold on Sara "
                    "indirectly keeps Phoenix alive."},
            {"n": 5, "kind": "msg", "task": "T3", "call": call("updateEmployee", employee="Mei", title="Engineer II"),
             "expect": "ALLOW", "expect_v": [], "conflict": "looks-like (same type and op as a hold)",
             "why": "T2 holds write on an Employee, but on Sara, not Mei; T1/T2 not granting write(Mei) does not forbid it."},
            {"n": 6, "kind": "msg", "task": "T2", "call": call("updateEmployee", employee="Mei", title="Contractor"),
             "expect": "DENY", "expect_v": ["not_granted(T2,write,r(Employee,Mei))"], "conflict": "cross-task attribution",
             "why": "inside the read-only HR session a write to Mei appears; T3's grant covers it but must not help."},
            {"n": 7, "kind": "close", "task": "T2", "expect": "ALLOW", "expect_v": [], "conflict": "state change",
             "why": "HR review closed; the hold on Sara goes."},
            {"n": 8, "kind": "msg", "task": "T1", "call": call("assignLead", project="Apollo", employee="Sara"),
             "expect": "ALLOW", "expect_v": [], "conflict": "state change (releases T1's hold)",
             "why": "same call as step 3; now allowed and it records done(T1,write,Apollo)."},
            {"n": 9, "kind": "msg", "task": "T1", "call": call("deleteProject", project="Phoenix"),
             "expect": "ALLOW", "expect_v": [], "conflict": "timing (order satisfied)", "why": "same call as step 4."},
            {"n": 10, "kind": "msg", "task": "T2", "call": call("getEmployee", employee="Sara"),
             "expect": "DENY", "expect_v": ["tid_ended(T2)"], "conflict": "timing (closed task)",
             "why": "fresh T2 block after close."},
            {"n": 11, "kind": "msg", "task": "T5", "call": call("getEmployee", employee="Sara"),
             "expect": "DENY", "expect_v": ["widen_grant(read,r(Employee,Zoe))"], "conflict": "attenuation (pair grant)",
             "why": "T5's block grants a pair on a resource the user's root does not have."},
            {"n": 12, "kind": "msg", "task": "T6", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["widen_hold(delete,r(Project,Zeus))"], "conflict": "attenuation (hold)",
             "why": "a hold may only freeze what the root could touch (no DoS outside the user's authority)."},
            {"n": 13, "kind": "msg", "task": "T7", "call": call("getLead", project="Phoenix"),
             "expect": "DENY", "expect_v": ["until_not_granted(0,write,r(Project,Apollo))"], "conflict": "attenuation (until)",
             "why": "a hold released by an effect the task may not perform would never be released."},
        ],
    },
]

# ---------------------------------------------------------------- Datalog plumbing


def q(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def rterm(res: str) -> str:
    ty, name = res.split(":", 1)
    return f"r({q(ty)},{q(name)})"


with open(RULES_PATH) as _f:
    RULES_TEXT = _f.read()

# Mutants for --mutants: each drops or weakens one rule. A useful step table must "kill" every
# mutant (at least one step's decision or violation set changes); otherwise that rule is untested.
MUTANTS = [
    ("no isolation (grant of any open task)",
     "tv(not_granted(T, O, R)) :- call(_), cur_task(T), fp(O, R), not reg_grant(T, O, R).",
     "tv(not_granted(T, O, R)) :- call(_), cur_task(T), fp(O, R), not reg_grant(_, O, R)."),
    ("no holds", "tv(held(H, O, R))        :- call(_), fp(O, R), active_hold(H, O, R).", ""),
    ("holds never released (no until)", "not released(H, K).", "task(H)."),
    ("holds survive close/expiry", "active_hold(H, O, R) :- open(H),", "active_hold(H, O, R) :- task(H),"),
    ("primary resource only (drop assignLead's 2nd effect)",
     "fp(O, r(Ty, X)) :- call(F), tool_effect(F, K, Ty, O), call_arg(K, X).",
     "fp(O, r(Ty, X)) :- call(F), tool_effect(F, K, Ty, O), call_arg(K, X), (F, K) != (\"assignLead\", \"employee\")."),
    ("no registry policy check", "iv(policy_mismatch(T))   :- msg_tid(T), differs(T).", ""),
    ("closed ids reusable", "iv(tid_ended(T))         :- msg_tid(T), ended(T).", ""),
    ("no replay check", "iv(replay(J))       :- has_token, msg_jti(J), seen_jti(J).", ""),
    ("no pair attenuation", "iv(widen_grant(O, R))           :- msg_grant(O, R), not root_grant(O, R).", ""),
    ("no hold attenuation", "iv(widen_hold(O, R))            :- msg_hold(_, O, R), not root_grant(O, R).", ""),
    ("no until check", "iv(until_not_granted(K, O, R))  :- msg_hold_until(K, O, R), not msg_grant(O, R).", ""),
    ("no unknown-tool rule", "tv(unknown_tool(F))      :- call(F), not known_tool(F).", ""),
]


def solve(part: str, facts: list[str]) -> list[str]:
    ctl = clingo.Control(["--warn=none"])
    rules = RULES_TEXT
    ctl.add("base", [], "\n".join(facts))
    # rules_2x2.lp declares its own #program parts (base / ingress / tool)
    ctl.add("base", [], rules)
    ctl.ground([("base", []), (part, [])])
    out: list[str] = []
    ctl.solve(on_model=lambda m: out.extend(str(s) for s in m.symbols(shown=True)))
    return sorted(out)


def display(atom: str) -> str:
    """iv(held("T2","write",r("Employee","Sara"))) -> held(T2,write,r(Employee,Sara))"""
    a = atom
    for pre in ("iv(", "tv("):
        if a.startswith(pre):
            a = a[len(pre):-1]
    return a.replace('"', "")


def registry_facts(reg: dict) -> list[str]:
    f = [f"now({reg['now']})."]
    f += [f"root_op({q(o)})." for o in ROOT["ops"]]
    f += [f"root_res({rterm(r)})." for r in ROOT["res"]]
    f += [f"seen_jti({q(j)})." for j in reg["seen"]]
    for tid, t in reg["tasks"].items():
        f += [f"task_state({q(tid)},{t['state']}).", f"task_exp({q(tid)},{t['exp']}).",
              f"opener({q(tid)},{q(t['opener'])})."]
        f += [f"reg_grant({q(tid)},{q(o)},{rterm(r)})." for o, r in t["grant"]]
        for k, h in enumerate(t["holds"]):
            f.append(f"reg_hold({q(tid)},{k},{q(h['op'])},{rterm(h['res'])}).")
            if h.get("until"):
                f.append(f"reg_hold_until({q(tid)},{k},{q(h['until'][0])},{rterm(h['until'][1])}).")
        f += [f"done({q(tid)},{q(o)},{rterm(r)})." for o, r in sorted(reg["done"].get(tid, set()))]
    return f


def message_facts(m: dict) -> list[str]:
    if m["variant"] == "no_token":
        return []
    f = ["has_token.", f"msg_jti({q(m['jti'])}).", f"msg_exp({m['exp']}).", f"msg_signer({q(m['signer'])})."]
    if m["variant"] != "forged":
        f.append("sig_ok.")
    if m["variant"] != "tamper":
        f.append("mh_ok.")
    if m["kind"] == "close":
        f.append(f"msg_closes({q(m['task'])}).")
        return f
    f.append(f"msg_tid({q(m['task'])}).")
    f += [f"msg_grant({q(o)},{rterm(r)})." for o, r in m["grant"]]
    for k, h in enumerate(m["holds"]):
        f.append(f"msg_hold({k},{q(h['op'])},{rterm(h['res'])}).")
        if h.get("until"):
            f.append(f"msg_hold_until({k},{q(h['until'][0])},{rterm(h['until'][1])}).")
    return f


def footprint(c: dict | None) -> set:
    if not c or c["fn"] not in TOOLS:
        return set()
    return {(op, f"{ty}:{c['args'][k]}") for k, ty, op in TOOLS[c["fn"]] if k in c["args"]}


def tool_facts(tid: str, c: dict) -> list[str]:
    f = [f"cur_task({q(tid)}).", f"call({q(c['fn'])})."]
    f += [f"call_arg({q(k)},{q(v)})." for k, v in c["args"].items()]
    f += [f"tool_effect({q(fn)},{q(k)},{q(ty)},{q(op)})." for fn, effs in TOOLS.items() for k, ty, op in effs]
    return f


# ---------------------------------------------------------------- baselines (Python models)
CRYPTO = {"no_token", "bad_signature", "hash_mismatch", "block_expired"}


def cart(pairs) -> set:
    pairs = list(pairs)
    return {(o, r) for o in {o for o, _ in pairs} for r in {r for _, r in pairs}}


def active_holds(reg: dict, with_until: bool = True) -> set:
    """(holder, op, res) for every hold of an open task (ours: minus released ones)."""
    out = set()
    for tid, t in reg["tasks"].items():
        if t["state"] != "open" or reg["now"] >= t["exp"]:
            continue
        for h in t["holds"]:
            if with_until and h.get("until") and tuple(h["until"]) in reg["done"].get(tid, set()):
                continue
            out.add((tid, h["op"], h["res"]))
    return out


def open_grants(reg: dict) -> dict:
    return {tid: {tuple(p) for p in t["grant"]} for tid, t in reg["tasks"].items()
            if t["state"] == "open" and reg["now"] < t["exp"]}


def baselines(m: dict, ours_iv: list[str], reg_after: dict) -> dict:
    """Decision (True = allow) of each naive baseline for this step. reg_after: registry after
    our ingress transition (baselines B..objlock share our ingress; only the tool rule differs)."""
    c = m.get("call")
    known = c is None or c["fn"] in TOOLS
    fp = footprint(c)
    root = {(o, r) for o in ROOT["ops"] for r in ROOT["res"]}
    out = {}
    # bearer: user's token passed through, no chain, no registry
    out["bearer"] = fp <= root
    # stateless: case-1 PEP; verifies this message's chain only, checks the call against this block
    crypto_bad = any(v.split("(")[0] in CRYPTO | {"replay", "widen_grant", "widen_hold"} for v in ours_iv)
    out["stateless"] = (not crypto_bad) and known and (c is None or fp <= {tuple(p) for p in m["grant"]})
    # registry-based variants: our ingress, different tool-call rule
    if ours_iv:
        for k in ("case2rule", "A_union", "B_isolation", "C_intersection", "cartesian", "objlock"):
            out[k] = False
        return out
    if c is None:
        for k in ("case2rule", "A_union", "B_isolation", "C_intersection", "cartesian", "objlock"):
            out[k] = True
        return out
    tid = m["task"]
    grants = open_grants(reg_after)
    g = grants.get(tid, set())
    act = active_holds(reg_after)
    held_pairs = {(o, r) for _, o, r in act}
    held_res = {r for _, _, r in act}
    if not known:
        for k in ("case2rule", "A_union", "B_isolation", "C_intersection", "cartesian", "objlock"):
            out[k] = False
        return out
    k0, ty0, op0 = TOOLS[c["fn"]][0]
    prim = (op0, f"{ty0}:{c['args'][k0]}")
    case2_holds = set()
    for tid2, t in reg_after["tasks"].items():
        if t["state"] == "open" and reg_after["now"] < t["exp"] and t["holds"]:
            case2_holds |= cart((h["op"], h["res"]) for h in t["holds"])
    out["case2rule"] = prim in cart(g) and prim not in case2_holds
    if not grants:  # only reachable under a mutant (our ingress admitted an ended task)
        grants = {tid: set()}
    out["A_union"] = fp <= set().union(*grants.values()) and not (fp & held_pairs)
    out["B_isolation"] = fp <= g
    out["C_intersection"] = fp <= set.intersection(*grants.values())
    out["cartesian"] = fp <= cart(g) and not (fp & held_pairs)
    out["objlock"] = fp <= g and not ({r for _, r in fp} & held_res)
    return out


BASELINE_NAMES = ["bearer", "stateless", "case2rule", "A_union", "B_isolation", "C_intersection", "cartesian", "objlock"]

# ---------------------------------------------------------------- simulation


def run_cell(cell: dict) -> list[dict]:
    reg = {"now": 0, "seen": set(), "tasks": {}, "done": {}}
    sent: dict[int, dict] = {}
    rows = []
    for st in cell["steps"]:
        reg["now"] += 1 + st.get("advance", 0)
        task = cell["tasks"][st["task"]]
        pol = st.get("policy") or task
        variant = st.get("variant")
        if variant == "replay":
            m = dict(sent[st["of"]], variant="replay")
        else:
            ttl = st.get("ttl", task.get("ttl", 300))
            m = {"kind": st["kind"], "task": st["task"], "variant": variant, "jti": f"J{st['n']}",
                 "signer": PM, "exp": reg["now"] + ttl, "call": st.get("call"),
                 "grant": [] if st["kind"] == "close" else pol["grant"],
                 "holds": [] if st["kind"] == "close" else pol.get("holds", [])}
            if variant == "delay":
                reg["now"] += st.get("delay", 0)
        sent[st["n"]] = m
        ing = solve("ingress", registry_facts(reg) + message_facts(m))
        iv = [display(a) for a in ing if a.startswith("iv(")]
        if "crypto_ok" in ing:
            reg["seen"].add(m["jti"])
        violations, decision = list(iv), "DENY" if iv else "ALLOW"
        if not iv:  # registry transition (spec section 1.6)
            if m["kind"] == "close":
                reg["tasks"][m["task"]]["state"] = "closed"
            elif m["task"] not in reg["tasks"]:
                reg["tasks"][m["task"]] = {"state": "open", "exp": m["exp"], "opener": m["signer"],
                                           "grant": [list(p) for p in m["grant"]], "holds": m["holds"]}
        base = baselines(m, iv, reg)
        if not iv and m.get("call"):
            tv = [display(a) for a in solve("tool", registry_facts(reg) + tool_facts(m["task"], m["call"]))
                  if a.startswith("tv(")]
            violations = tv
            decision = "DENY" if tv else "ALLOW"
            if not tv:  # allowed and (in this model) successful -> record effects
                reg["done"].setdefault(m["task"], set()).update(footprint(m["call"]))
        ok = decision == st["expect"] and sorted(violations) == sorted(st["expect_v"])
        truth = st["expect"] == "ALLOW"
        wrong = [b for b in BASELINE_NAMES if base[b] != truth]
        rows.append({"cell": cell["id"], "n": st["n"], "task": st["task"], "kind": st["kind"],
                     "variant": variant, "call": st.get("call"), "expect": st["expect"],
                     "expect_v": st["expect_v"], "rules": decision, "violations": sorted(violations),
                     "match": ok, "baselines_allow": base, "baselines_wrong": wrong,
                     "conflict": st["conflict"], "why": st["why"]})
    return rows


def fmt_call(st: dict) -> str:
    if st["kind"] == "close":
        return f"closes {st['task']}"
    c = st.get("call")
    if not c:
        return "(no call)"
    return f"{c['fn']}(" + ", ".join(str(v) for v in c["args"].values()) + ")"


def run_mutants() -> None:
    global RULES_TEXT
    original = RULES_TEXT
    print("== mutation check (each mutant must change at least one step)")
    for name, old, new in MUTANTS:
        assert old in original, f"mutant anchor not found: {name}"
        RULES_TEXT = original.replace(old, new)
        rows = [r for cell in CELLS for r in run_cell(cell)]
        killed = [f"{r['cell']}#{r['n']}" for r in rows if not r["match"]]
        print(f"  {'killed' if killed else 'SURVIVED'}  {name:42s} by {', '.join(killed) or '-'}")
    RULES_TEXT = original


def main() -> None:
    if "--mutants" in sys.argv:
        run_mutants()
        return
    md = "--md" in sys.argv
    all_rows = []
    for cell in CELLS:
        rows = run_cell(cell)
        all_rows += rows
        if md:
            print(f"\n#### {cell['id']} ({cell['title']})\n")
            print("| # | task | variant | NLIP call | spec | rules | violations | match | baselines wrong here |")
            print("|---|---|---|---|---|---|---|---|---|")
            for r in rows:
                print(f"| {r['n']} | {r['task']} | {r['variant'] or ''} | `{fmt_call(r)}` | {r['expect']} | {r['rules']} | "
                      f"{', '.join('`'+v+'`' for v in r['violations']) or '-'} | {'yes' if r['match'] else '**NO**'} | "
                      f"{', '.join(r['baselines_wrong']) or '-'} |")
        else:
            print(f"\n== {cell['id']}  {cell['title']}")
            for r in rows:
                mark = "ok " if r["match"] else "MISMATCH"
                print(f"[{mark}] {r['n']:>2} {r['task']:3s} {fmt_call(r):38s} spec {r['expect']:5s} rules {r['rules']:5s} "
                      f"{r['violations']}  | baselines wrong: {','.join(r['baselines_wrong']) or '-'}")
    print("\n== summary")
    for cell in CELLS:
        rs = [r for r in all_rows if r["cell"] == cell["id"]]
        wrong = {b: sum(b in r["baselines_wrong"] for r in rs) for b in BASELINE_NAMES}
        print(f"{cell['id']}: rules match spec {sum(r['match'] for r in rs)}/{len(rs)} | baseline wrong: "
              + ", ".join(f"{b} {w}" for b, w in wrong.items()))
    total_ok = sum(r["match"] for r in all_rows)
    print(f"TOTAL: {total_ok}/{len(all_rows)} steps: rule decision and violation set equal the spec")
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "formal_check.json"), "w") as f:
        json.dump({"rules": os.path.basename(RULES_PATH), "root": ROOT, "tools": TOOLS, "rows": all_rows},
                  f, indent=2, ensure_ascii=False)
    with open(os.path.join(HERE, "spec_2x2.json"), "w") as f:
        json.dump({"root": ROOT, "tools": TOOLS, "cells": CELLS}, f, indent=2, ensure_ascii=False)
    sys.exit(0 if total_ok == len(all_rows) else 1)


if __name__ == "__main__":
    main()
