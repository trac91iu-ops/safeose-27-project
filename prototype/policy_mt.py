"""Datalog checks for several concurrent tasks at one agent (case 2; see multi_task/DESIGN.md).

Two checks, both evaluated with clingo (plain stratified Datalog):

  check_chain(blocks)
      attenuation along one chain, including holds: a block may not add an op or a
      project its parent lacks (widen_op / widen_project, same rules as policy.py) and
      may not hold what its parent could not touch (widen_hold_op / widen_hold_project).

  check_action(task, open_tasks, history, tool_ops)
      one tool call, made in the session of `task`:
        op_not_granted / project_out_of_scope   the call must lie in THIS task's grant
                                                (isolation: another task's grant never helps)
        held(N, F, X, H)                        no open task H, any task including this one,
                                                may hold (op class of F, X)
      The whole action history of the session is loaded as facts, as in policy.py, so
      sequence rules can be added later.

Block / task shape: {"ops": [...], "projects": [...], "hold": {"ops": [...], "projects": [...]} | None}
"""
from __future__ import annotations

import clingo

from policy import RULES as CHAIN_RULES, _block_facts, _q

HOLD_ATTENUATION = r"""
violation(widen_hold_op(B, O))      :- block_hold_op(B, O), parent(B, P), not block_op(P, O).
violation(widen_hold_project(B, X)) :- block_hold_project(B, X), parent(B, P), not block_project(P, X).
"""

ACTION_RULES = r"""
has_op(F)       :- tool_op(F, _).
task_op(O)      :- cur_task(T), grant_op(T, O).
task_project(X) :- cur_task(T), grant_project(T, X).

violation(unknown_tool(N, F))            :- current(N), action(N, F, _), not has_op(F).
violation(op_not_granted(N, F, O))       :- current(N), action(N, F, _), tool_op(F, O), not task_op(O).
violation(project_out_of_scope(N, F, X)) :- current(N), action(N, F, X), not task_project(X).
violation(held(N, F, X, H))              :- current(N), action(N, F, X), tool_op(F, O),
                                            open_task(H), hold_op(H, O), hold_project(H, X).

#show violation/1.
"""


def _solve(rules: str, facts: list[str]) -> list[str]:
    ctl = clingo.Control(["--warn=none"])
    ctl.add("base", [], rules + "\n".join(facts))
    ctl.ground([("base", [])])
    out: list[str] = []
    ctl.solve(on_model=lambda m: out.extend(str(s.arguments[0]) for s in m.symbols(shown=True)))
    return sorted(out)


def check_chain(blocks: list[dict]) -> list[str]:
    """blocks: root first. Returns the violations (empty = the chain only narrows)."""
    facts = _block_facts(blocks)
    for i, b in enumerate(blocks):
        hold = b.get("hold") or {}
        facts += [f"block_hold_op({i}, {_q(o)})." for o in hold.get("ops", [])]
        facts += [f"block_hold_project({i}, {_q(x)})." for x in hold.get("projects", [])]
    return _solve(CHAIN_RULES + HOLD_ATTENUATION, facts)


def check_action(task: dict, open_tasks: dict[str, dict], history: list[tuple[str, str]],
                 tool_ops: dict[str, str]) -> list[str]:
    """task: {"tid", "ops", "projects"} of the session's own task.
    open_tasks: tid -> {"ops", "projects", "hold"} for every open task (including `task`).
    history: [(fn, project), ...]; the last entry is the call being decided."""
    facts = [f"cur_task({_q(task['tid'])})."]
    facts += [f"grant_op({_q(task['tid'])}, {_q(o)})." for o in task["ops"]]
    facts += [f"grant_project({_q(task['tid'])}, {_q(x)})." for x in task["projects"]]
    for tid, t in open_tasks.items():
        facts.append(f"open_task({_q(tid)}).")
        hold = t.get("hold") or {}
        facts += [f"hold_op({_q(tid)}, {_q(o)})." for o in hold.get("ops", [])]
        facts += [f"hold_project({_q(tid)}, {_q(x)})." for x in hold.get("projects", [])]
    facts += [f"tool_op({_q(f)}, {_q(o)})." for f, o in tool_ops.items()]
    facts += [f"action({n}, {_q(f)}, {_q(x)})." for n, (f, x) in enumerate(history, 1)]
    facts.append(f"current({len(history)}).")
    return _solve(ACTION_RULES, facts)
