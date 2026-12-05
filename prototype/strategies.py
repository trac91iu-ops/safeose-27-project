"""Case 2: the four candidate conflict strategies from multi_task/DESIGN.md, run on the same events.

This is a MODEL, not the running system: each strategy is a ~3-line function over the set of
open tasks, applied to the events of run_multitask_demo.py (steps 1-7). The "ground truth" is
our own judgment of what should happen (DESIGN.md section 1). The events were picked to
separate the strategies, so the table shows where each one is wrong, not how often.

Run: .venv/bin/python strategies.py     (writes ../multi_task/results/strategies.json)
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OPS = {"getLead": "read", "deleteProject": "delete"}

T = {
    "T1": {"ops": {"read", "delete"}, "projects": {"Phoenix"}, "hold": None},
    "T2": {"ops": {"read"}, "projects": {"Phoenix", "Apollo"}, "hold": ({"delete"}, {"Phoenix"})},
    "T3": {"ops": {"read", "delete"}, "projects": {"Apollo"}, "hold": None},
}

# (label, acting task, call, open tasks at that moment, ground truth, declared purpose for strategy D)
EVENTS = [
    ("1 T2 reads Phoenix",                     "T2", ("getLead", "Phoenix"),      ["T2"],             True,  "T2"),
    ("2 T1 reads Phoenix",                     "T1", ("getLead", "Phoenix"),      ["T1", "T2"],       True,  "T1"),
    ("3 T1 deletes Phoenix, T2 holds it",      "T1", ("deleteProject", "Phoenix"), ["T1", "T2"],       False, "T1"),
    ("4 T3 deletes Apollo, T2 open",           "T3", ("deleteProject", "Apollo"),  ["T1", "T2", "T3"], True,  "T3"),
    ("5 delete(Apollo) inside T2's session",   "T2", ("deleteProject", "Apollo"),  ["T1", "T2", "T3"], False, "T3"),
    ("7 T1 deletes Phoenix, T2 closed",        "T1", ("deleteProject", "Phoenix"), ["T1", "T3"],       True,  "T1"),
]


def covers(ops, projects, call) -> bool:
    return OPS[call[0]] in ops and call[1] in projects


def held(call, open_tasks) -> bool:
    for t in open_tasks:
        h = T[t]["hold"]
        if h and OPS[call[0]] in h[0] and call[1] in h[1]:
            return True
    return False


def A_union_deny_wins(acting, call, open_tasks, purpose):
    ops = set().union(*(T[t]["ops"] for t in open_tasks))
    projects = set().union(*(T[t]["projects"] for t in open_tasks))
    return covers(ops, projects, call) and not held(call, open_tasks)


def B_isolation(acting, call, open_tasks, purpose):
    return covers(T[acting]["ops"], T[acting]["projects"], call)


def C_intersection(acting, call, open_tasks, purpose):
    ops = set.intersection(*(T[t]["ops"] for t in open_tasks))
    projects = set.intersection(*(T[t]["projects"] for t in open_tasks))
    return covers(ops, projects, call)


def D_purpose_label(acting, call, open_tasks, purpose):
    # the (untrusted) model declares which task the call serves; the PEP trusts the label.
    # Assumption: benign calls carry the true task, an injected call picks a task that allows it.
    return covers(T[purpose]["ops"], T[purpose]["projects"], call)


def chosen(acting, call, open_tasks, purpose):
    return covers(T[acting]["ops"], T[acting]["projects"], call) and not held(call, open_tasks)


STRATEGIES = [("A union, deny wins", A_union_deny_wins), ("B isolation", B_isolation),
              ("C intersection", C_intersection), ("D purpose label", D_purpose_label),
              ("chosen: isolation + holds", chosen)]


def main() -> None:
    rows = []
    print(f"{'event':42s} {'truth':6s} " + " ".join(f"{n:26s}" for n, _ in STRATEGIES))
    wrong = {n: 0 for n, _ in STRATEGIES}
    for label, acting, call, open_tasks, truth, purpose in EVENTS:
        cells = {}
        for n, f in STRATEGIES:
            got = f(acting, call, open_tasks, purpose)
            cells[n] = {"allow": got, "correct": got == truth}
            wrong[n] += got != truth
        rows.append({"event": label, "truth_allow": truth, "strategies": cells})
        print(f"{label:42s} {'allow' if truth else 'deny':6s} " + " ".join(
            f"{('allow' if c['allow'] else 'deny') + ('' if c['correct'] else '  WRONG'):26s}" for c in cells.values()))
    print("\nwrong decisions out of", len(EVENTS), ":", wrong)
    out_dir = os.path.join(HERE, "..", "multi_task", "results")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "strategies.json"), "w") as f:
        json.dump({"events": rows, "wrong": wrong}, f, indent=2)


if __name__ == "__main__":
    main()
