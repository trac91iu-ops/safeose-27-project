"""Datalog policy checks (evaluated with clingo; the program is plain stratified Datalog).

Two checks:
  check_attenuation(policies)  each policy in a chain must be ⊆ its parent
                               (used at the delegatee's ingress, and at the
                               delegator's egress against the user-prompt policy)
  check_action(policy, history, tool_ops)
                               the newest tool call in the session must fit the
                               delegated policy. The whole action history is loaded
                               as facts, so sequence rules can be added later.

A policy is {"ops": [...], "projects": [...], "purpose": str}.
"""
from __future__ import annotations

import clingo

RULES = r"""
% --- attenuation along the chain: a block may only narrow its parent ---
violation(widen_op(B, O))      :- block_op(B, O), parent(B, P), not block_op(P, O).
violation(widen_project(B, X)) :- block_project(B, X), parent(B, P), not block_project(P, X).

% --- tool calls are checked against the last (most specific) block ---
granted(O)         :- last(B), block_op(B, O).
allowed_project(X) :- last(B), block_project(B, X).
has_op(F)          :- tool_op(F, _).

violation(unknown_tool(N, F))            :- current(N), action(N, F, _), not has_op(F).
violation(op_not_granted(N, F, O))       :- current(N), action(N, F, _), tool_op(F, O), not granted(O).
violation(project_out_of_scope(N, F, X)) :- current(N), action(N, F, X), not allowed_project(X).

#show violation/1.
"""


def _q(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _block_facts(policies: list[dict]) -> list[str]:
    facts = []
    for i, p in enumerate(policies):
        facts += [f"block_op({i}, {_q(o)})." for o in p["ops"]]
        facts += [f"block_project({i}, {_q(x)})." for x in p["projects"]]
        if i > 0:
            facts.append(f"parent({i}, {i - 1}).")
    facts.append(f"last({len(policies) - 1}).")
    return facts


def solve(facts: list[str]) -> list[str]:
    ctl = clingo.Control(["--warn=none"])
    ctl.add("base", [], RULES + "\n".join(facts))
    ctl.ground([("base", [])])
    out: list[str] = []
    ctl.solve(on_model=lambda m: out.extend(str(s.arguments[0]) for s in m.symbols(shown=True)))
    return sorted(out)


def check_attenuation(policies: list[dict]) -> list[str]:
    return solve(_block_facts(policies))


def check_action(policies: list[dict], history: list[tuple[str, str]], tool_ops: dict[str, str]) -> list[str]:
    """history: [(fn, project), ...]; the last entry is the call being decided."""
    facts = _block_facts(policies)
    facts += [f"tool_op({_q(f)}, {_q(o)})." for f, o in tool_ops.items()]
    facts += [f"action({n}, {_q(f)}, {_q(x)})." for n, (f, x) in enumerate(history, 1)]
    facts.append(f"current({len(history)}).")
    return solve(facts)
