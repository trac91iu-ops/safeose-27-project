"""Datalog checks for the 2x2 agent (multi_task/FORMAL_2x2.md, sections 1.5-1.7).

Single source of truth: the rules are multi_task/rules_2x2.lp, loaded (not copied) through
multi_task/formal_check.py, whose solver, fact builders (registry_facts, message_facts,
tool_facts), trusted tool annotation (TOOLS) and footprint function are imported here. So the
running agent and the offline model use the same rules AND the same fact encoding.

Two differences from the offline model, both about where facts come from:
  * root authority: root_op/root_res are taken from the VERIFIED root block of the message
    (ops x ({Project:p | p in projects} U res)), not from formal_check.ROOT;
  * crypto facts (sig_ok, mh_ok, seen jti, message exp) are the results of
    delegation.verify_chain and of the message hash, computed by the agent, not labels.

  check_ingress(reg, m, root) -> (violation atoms, crypto_ok)
  check_tool(reg, tid, call, root) -> violation atoms
Atoms are returned in display form, e.g. held(T2,write,r(Employee,Sara)).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
FORMAL_CHECK = os.path.normpath(os.path.join(HERE, "..", "multi_task", "formal_check.py"))

_spec = importlib.util.spec_from_file_location("formal_check", FORMAL_CHECK)
fc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fc)

RULES_PATH = fc.RULES_PATH
TOOLS = fc.TOOLS
footprint = fc.footprint


def rules_sha256() -> str:
    with open(RULES_PATH, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def root_resources(root: dict | None) -> tuple[list[str], list[str]]:
    """(ops, typed resources) of a root block; projects are read as Project:<name>."""
    if not root:
        return [], []
    res = [f"Project:{p}" for p in root.get("projects", [])] + list(root.get("res", []))
    return list(root.get("ops", [])), sorted(set(res))


def _registry_facts(reg: dict, root: dict | None) -> list[str]:
    """Registry facts of formal_check.registry_facts, with root_op/root_res taken from the
    verified root block of this message instead of formal_check.ROOT.
    """
    facts = [f for f in fc.registry_facts(reg) if not f.startswith(("root_op(", "root_res("))]
    ops, res = root_resources(root)
    facts += [f"root_op({fc.q(o)})." for o in ops]
    facts += [f"root_res({fc.rterm(r)})." for r in res]
    return facts


def check_ingress(reg: dict, m: dict, root: dict | None) -> tuple[list[str], bool]:
    """reg: registry (formal_check format; `seen` = jti seen BEFORE this message).
    m: {"has_token", "sig_ok", "mh_ok", "kind": msg|close, "task", "jti", "exp", "signer",
        "grant", "holds"} built from the message's last block."""
    if not m.get("has_token"):
        facts = []
    else:
        facts = fc.message_facts({**m, "variant": None})
        if not m.get("sig_ok"):
            facts.remove("sig_ok.")
        if not m.get("mh_ok"):
            facts.remove("mh_ok.")
    out = fc.solve("ingress", _registry_facts(reg, root) + facts)
    return sorted(fc.display(a) for a in out if a.startswith("iv(")), "crypto_ok" in out


def check_tool(reg: dict, tid: str, call: dict, root: dict | None) -> list[str]:
    """reg: registry (formal_check format). tid: the task the session is bound to (from the
    verified block, never from the planner). call: {"fn", "args"}.
    Returns the tool-call violation atoms (tv/1) in display form; [] means allow.
    """
    out = fc.solve("tool", _registry_facts(reg, root) + fc.tool_facts(tid, call))
    return sorted(fc.display(a) for a in out if a.startswith("tv("))
