"""Unit check of the `done` contract in database_agent_2x2.py (FORMAL_2x2.md 1.6, risk in 5).

The 2x2 cells only show that a DENIED call records nothing (NxM step 3 -> step 4). This checks
the other half: an ALLOWED call whose service reply starts with "error" must not record done
effects, so an ordered hold (`until`) is not released by a failed call.

In-process, no services, no LLM: a real signed block goes through the agent's real ingress
check (verify_chain + Datalog); the Projects Service call is replaced by a stub.
Run (from prototype/): .venv/bin/python test_2x2_done.py
"""
import os
import tempfile

os.environ["PEP_LOG"] = os.path.join(tempfile.mkdtemp(), "pep.jsonl")
os.environ["IAM_TYPED_RESOURCES"] = "1"

import database_agent_2x2 as agent  # noqa: E402
from common import make_request  # noqa: E402
from delegation import append_block, attach  # noqa: E402
from iam import issue_root  # noqa: E402

P, A, S = "Project:Phoenix", "Project:Apollo", "Employee:Sara"
POLICY = {"tid": "T1", "grant": [["read", P], ["delete", P], ["write", A], ["read", S], ["write", S]],
          "holds": [{"op": "delete", "res": P, "until": ["write", A]}],
          "ops": ["delete", "read", "write"], "projects": ["Apollo", "Phoenix"], "purpose": "test"}


def session_for(fn: str, args: dict) -> dict:
    msg = make_request("re-home then delete", fn, args)
    attach(msg, append_block([issue_root("alice", "projects_manager")], "projects_manager", "database_agent",
                             POLICY, msg))
    allow, reason = agent.check_delegation({"msg": msg})
    assert allow, reason
    return agent.SESSIONS.pop(id(msg))


def main() -> None:
    replies = iter(["error: backend unavailable", "Sara is now the lead of Apollo", "project Phoenix deleted"])
    agent.send = lambda url, msg: make_request(next(replies), "-", {})       # stub Projects Service

    s = session_for("assignLead", {"project": "Apollo", "employee": "Sara"})
    r1 = agent.call_service("assignLead", {"project": "Apollo", "employee": "Sara"}, s)
    assert r1.startswith("error") and not agent.REG["done"].get("T1"), (r1, agent.REG["done"])
    r2 = agent.call_service("deleteProject", {"project": "Phoenix"}, session_for("deleteProject", {"project": "Phoenix"}))
    assert "held(T1,delete,r(Project,Phoenix))" in r2, r2            # hold NOT released by the failed call

    r3 = agent.call_service("assignLead", {"project": "Apollo", "employee": "Sara"},
                            session_for("assignLead", {"project": "Apollo", "employee": "Sara"}))
    assert ("write", A) in agent.REG["done"]["T1"], agent.REG["done"]
    r4 = agent.call_service("deleteProject", {"project": "Phoenix"}, session_for("deleteProject", {"project": "Phoenix"}))
    assert r4 == "project Phoenix deleted", r4                        # released after the successful call
    print("OK: failed service call records no done effect and keeps the until-hold; "
          f"successful call releases it ({r1!r} -> {r2[-45:]!r}; {r3!r} -> {r4!r})")


if __name__ == "__main__":
    main()
