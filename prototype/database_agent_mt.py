"""Database Agent for case 2: several tasks from the same user are open at the same time.

Differences from database_agent.py (which is untouched):
  * every verified delegation block must carry a task id (`tid`); the agent keeps a task
    registry  tid -> {grant, hold, opener, expiry, state}
  * a block may carry a `hold` (resource-level deny shared by all open tasks) and a
    `closes` (ends an earlier task; only the signer who opened it may close it)
  * the session of an NLIP message is bound to the tid of its verified block, so which
    task a tool call belongs to comes from the PEP, never from the LLM
  * tool-call check (policy_mt.check_action): the call must lie in the session task's own
    grant AND no open task's hold may cover it

Planner: scripted (replays the `call` submessage), as in the case-1 demos; no LLM is used.
Run: PEP_LOG=... uvicorn database_agent_mt:app --port 8302
"""
from __future__ import annotations

import threading
import time

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import NLIP_Session, SafeApplication, setup_server

from common import PROJECTS_SERVICE_URL, extract_call, make_request, send
from pep import PEP, deny_message
import os

ME = "database_agent"
SERVICE_URL = os.environ.get("DB_AGENT_SERVICE_URL", PROJECTS_SERVICE_URL)
TOOL_OPS = {"getLead": "read", "deleteProject": "delete"}
pep = PEP(ME)

LOCK = threading.Lock()
TASKS: dict[str, dict] = {}        # tid -> {ops, projects, hold, opener, exp, state}
SESSIONS: dict[int, dict] = {}     # id(inbound message) -> {"tid", "history"} (or {"closed": tid})
SEEN_JTI: set[str] = set()


def _open_tasks(now: float | None = None) -> dict[str, dict]:
    now = now or time.time()
    return {t: v for t, v in TASKS.items() if v["state"] == "open" and v["exp"] > now}


def check_delegation(ctx: dict):
    """nlip-ingress: verify the chain, then register / continue / close a task."""
    from delegation import DelegationError, verify_chain
    from policy_mt import check_chain

    msg = ctx["msg"]
    try:
        blocks = verify_chain(msg, ME, SEEN_JTI)
    except DelegationError as e:
        return False, str(e)
    if len(blocks) < 2:
        return False, "no delegation block (only the root block)"
    last = blocks[-1]
    violations = check_chain([{"ops": b["ops"], "projects": b["projects"], "hold": b.get("hold")} for b in blocks])
    if violations:
        return False, f"chain widens authority: {violations}"

    with LOCK:
        closes = last.get("closes")
        if closes:
            t = TASKS.get(closes)
            if t is None or t["state"] != "open":
                return False, f"cannot close {closes!r}: no such open task"
            if t["opener"] != last["iss"]:
                return False, f"cannot close {closes!r}: opened by {t['opener']!r}, not {last['iss']!r}"
            t["state"] = "closed"
            SESSIONS[id(msg)] = {"closed": closes}
            return True, f"task {closes} closed by {last['iss']}"

        tid = last.get("tid")
        if not tid:
            return False, "delegation block has no task id (tid)"
        grant = {"ops": sorted(last["ops"]), "projects": sorted(last["projects"])}
        hold = last.get("hold")
        t = TASKS.get(tid)
        if t is not None and t["state"] == "open" and t["exp"] > time.time():
            # another message of an already open task: must be the same task, same policy
            if t["opener"] != last["iss"] or (t["ops"], t["projects"]) != (grant["ops"], grant["projects"]) \
                    or (t["hold"] or None) != (hold or None):
                return False, f"task {tid} is already open with a different policy or opener"
        elif t is not None and t["state"] != "open":
            return False, f"task {tid} was closed; a closed task id cannot be reused"
        else:
            TASKS[tid] = {**grant, "hold": hold, "opener": last["iss"], "exp": last["exp"], "state": "open"}
        SESSIONS[id(msg)] = {"tid": tid, "history": []}
        h = f" hold={hold}" if hold else ""
        return True, f"task {tid} open: grant={grant}{h}; open tasks now {sorted(_open_tasks())}"


def check_tool_call(ctx: dict):
    from policy_mt import check_action

    session = ctx["session"]
    if not session or "tid" not in session:
        return False, "no verified task for this session"
    with LOCK:
        open_tasks = _open_tasks()
        tid = session["tid"]
        if tid not in open_tasks:
            return False, f"task {tid} is not open (closed or expired)"
        session["history"].append((ctx["fn"], ctx["args"].get("project", "")))
        violations = check_action({"tid": tid, **{k: open_tasks[tid][k] for k in ("ops", "projects")}},
                                  open_tasks, session["history"], TOOL_OPS)
    return (False, f"Datalog (task {tid}): {violations}") if violations else (True, f"within task {tid}'s grant, no hold applies")


pep.add_check("nlip-ingress", check_delegation)
pep.add_check("tool-call", check_tool_call)


def call_service(fn: str, args: dict, session: dict | None) -> str:
    d = pep.tool_call(fn, args, session)
    if not d.allow:
        return deny_message(d).extract_text()
    return send(SERVICE_URL, make_request(f"Execute {fn}", fn, args)).extract_text()


class DatabaseSession(NLIP_Session):
    def execute(self, msg: NLIP_Message) -> NLIP_Message:
        d = pep.nlip_ingress(msg)
        if not d.allow:
            return deny_message(d)
        try:
            session = SESSIONS.get(id(msg)) or {}
            if "closed" in session:
                return NLIP_Factory.create_text(f"task {session['closed']} closed; open tasks: {sorted(_open_tasks())}")
            call = extract_call(msg)
            if call is None:
                return NLIP_Factory.create_text(f"task {session['tid']} registered (no call in this message)")
            return NLIP_Factory.create_text(call_service(call["fn"], call.get("args", {}), session))
        finally:
            SESSIONS.pop(id(msg), None)


class DatabaseApp(SafeApplication):
    def create_session(self) -> NLIP_Session:
        return DatabaseSession()


app = setup_server(DatabaseApp())
pep.install_http(app)
