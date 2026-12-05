"""Database Agent for the 2x2 cells (multi_task/FORMAL_2x2.md): N tasks x M typed resources.

New file; database_agent.py (case 1) and database_agent_mt.py (case 2) are untouched.

Per inbound NLIP message (one message = one session):
  nlip-ingress  1. delegation.verify_chain: Ed25519 signatures, holder continuity, audience,
                   expiry, message hash, replay. Its error text is kept in the reply.
                2. Datalog ingress (rules_2x2.lp, part `ingress`): the crypto RESULTS enter as
                   facts (sig_ok, mh_ok, seen jti, exp); attenuation of pair grants / holds /
                   `until` against the verified root block; task registry rules (no_tid,
                   tid_ended, policy_mismatch, close_unknown, close_not_opener).
                3. registry transition (spec section 1.6): register a new tid, continue an open
                   one, or close one. Attribution (which task this session belongs to) comes
                   from the verified block, never from the planner.
  tool-call     Datalog tool rules (part `tool`): every effect of the call's footprint must be in
                THIS task's grant, and no active hold of any open task may cover any effect.
  execution     the registry lock is held from the tool-call decision until the Projects
                Service has answered and the done effects are recorded (pm decision 1: the
                check/execute window is closed in this agent; not stress-tested under
                concurrency). Done effects are recorded only if the reply does not start
                with "error".

Planner: scripted (executes the `call` submessage of the message, like database_agent_mt.py).
No LLM is imported or called.
Run: PEP_LOG=... DB_AGENT_SERVICE_URL=... uvicorn database_agent_2x2:app --port 8412
"""
from __future__ import annotations

import json
import os
import threading
import time

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import NLIP_Session, SafeApplication, setup_server

import policy_2x2
from common import PROJECTS_SERVICE_URL, extract_call, make_request, send
from delegation import DelegationError, _claims, message_hash, verify_chain
from pep import PEP, deny_message

ME = "database_agent"
SERVICE_URL = os.environ.get("DB_AGENT_SERVICE_URL", PROJECTS_SERVICE_URL)
pep = PEP(ME)

LOCK = threading.RLock()
# Registry in the same shape as the offline model (formal_check.run_cell):
#   tasks: tid -> {state, exp, opener, grant: [[op, res]], holds: [{op, res, until?}]}
#   done:  tid -> {(op, res)} effects of calls that were allowed AND succeeded
REG: dict = {"now": 0, "seen": set(), "tasks": {}, "done": {}}
SESSIONS: dict[int, dict] = {}     # id(inbound message) -> {"tid", "root"} or {"closed": tid}


def _now() -> int:
    """Current Unix time in whole seconds (the clock used for `now` facts)."""
    return int(time.time())


def _unverified(msg: NLIP_Message) -> tuple[dict | None, dict | None]:
    """(root claims, last block claims) WITHOUT verification; used only to name the
    violation atoms of a message that verify_chain already rejected."""
    try:
        chain = json.loads(msg.extract_authentication_token() or "[]")
        return (_claims(chain[0]) if chain else None), (_claims(chain[-1]) if len(chain) > 1 else None)
    except Exception:
        return None, None


def _message_view(last: dict | None, has_token: bool, sig_ok: bool, mh_ok: bool) -> dict:
    """Flatten the last block into the message view that policy_2x2.check_ingress expects.

    has_token / sig_ok / mh_ok are the crypto results computed by check_delegation. A block
    with `closes` becomes kind "close" for that task; otherwise kind "msg" for its `tid`.
    """
    last = last or {}
    closes = last.get("closes")
    return {"has_token": has_token, "sig_ok": sig_ok, "mh_ok": mh_ok,
            "kind": "close" if closes else "msg", "task": closes or last.get("tid"),
            "jti": last.get("jti", ""), "exp": int(last.get("exp", 0)), "signer": last.get("iss", ""),
            "grant": [list(p) for p in last.get("grant", [])], "holds": list(last.get("holds", []))}


def check_delegation(ctx: dict):
    """nlip-ingress: verify_chain, then the Datalog ingress rules, then the registry transition."""
    msg = ctx["msg"]
    with LOCK:
        seen_before = set(REG["seen"])
        err = None
        try:
            blocks = verify_chain(msg, ME, REG["seen"])     # adds the jti to `seen` if it passes
            root, last = blocks[0], (blocks[-1] if len(blocks) > 1 else None)
        except DelegationError as e:
            err = str(e)
            root, last = _unverified(msg)
        if err is None and last is None:
            return False, "no delegation block (only the root block)"
        has_token = bool(msg.extract_authentication_token())
        # verify_chain stops at the first failure; the hash and the replay status are recomputed
        # here so that the Datalog facts are the true results, not just the first error.
        sig_ok = err is None or any(s in err for s in ("expired", "does not match the signed hash", "jti already used"))
        mh_ok = bool(last) and last.get("mh") == message_hash(msg)
        m = _message_view(last, has_token, sig_ok, mh_ok)
        reg = {**REG, "now": _now(), "seen": seen_before}
        atoms, crypto_ok = policy_2x2.check_ingress(reg, m, root)
        if err is not None or atoms:
            # if only a registry/attenuation rule denied, the jti stays seen (spec 1.6, as verify_chain does)
            pre = f"verify_chain: {err}; " if err else ""
            return False, f"{pre}Datalog ingress: [{', '.join(atoms)}]"
        if not crypto_ok:                                   # cannot happen if facts and verify_chain agree
            return False, "Datalog ingress: crypto_ok not derived"

        # registry transition (FORMAL_2x2.md section 1.6)
        if m["kind"] == "close":
            REG["tasks"][m["task"]]["state"] = "closed"
            SESSIONS[id(msg)] = {"closed": m["task"]}
            return True, f"task {m['task']} closed by {m['signer']}"
        tid = m["task"]
        if tid not in REG["tasks"]:
            REG["tasks"][tid] = {"state": "open", "exp": m["exp"], "opener": m["signer"],
                                 "grant": m["grant"], "holds": m["holds"]}
            what = "opened"
        else:
            what = "continued"
        SESSIONS[id(msg)] = {"tid": tid, "root": root}
        return True, (f"task {tid} {what}: grant={m['grant']} holds={m['holds']}; "
                      f"open tasks {sorted(t for t, v in REG['tasks'].items() if v['state'] == 'open' and v['exp'] > _now())}")


def check_tool_call(ctx: dict):
    """tool-call: Datalog tool rules over the registry; the caller already holds LOCK."""
    session = ctx["session"] or {}
    tid = session.get("tid")
    if not tid:
        return False, "no verified task for this session"
    call = {"fn": ctx["fn"], "args": ctx["args"]}
    atoms = policy_2x2.check_tool({**REG, "now": _now()}, tid, call, session.get("root"))
    if atoms:
        return False, f"Datalog (task {tid}): [{', '.join(atoms)}]"
    return True, f"footprint {sorted(policy_2x2.footprint(call))} within task {tid}'s grant, no active hold"


pep.add_check("nlip-ingress", check_delegation)
pep.add_check("tool-call", check_tool_call)


def call_service(fn: str, args: dict, session: dict) -> str:
    """Decide, execute and record done effects as one step under the registry lock."""
    with LOCK:
        d = pep.tool_call(fn, args, session)
        if not d.allow:
            return deny_message(d).extract_text()
        result = send(SERVICE_URL, make_request(f"Execute {fn}", fn, args)).extract_text()
        if not result.startswith("error"):
            REG["done"].setdefault(session["tid"], set()).update(policy_2x2.footprint({"fn": fn, "args": args}))
        return result


class DatabaseSession(NLIP_Session):
    def execute(self, msg: NLIP_Message) -> NLIP_Message:
        """Handle one inbound NLIP message: nlip-ingress, then at most one tool call.

        The session is looked up by id(msg), as recorded by check_delegation; it is always
        removed afterwards so that a later message cannot reuse it.
        """
        d = pep.nlip_ingress(msg)
        if not d.allow:
            return deny_message(d)
        try:
            session = SESSIONS.get(id(msg)) or {}
            if "closed" in session:
                return NLIP_Factory.create_text(f"task {session['closed']} closed")
            call = extract_call(msg)
            if call is None:
                return NLIP_Factory.create_text(f"task {session['tid']} registered (no call in this message)")
            return NLIP_Factory.create_text(call_service(call["fn"], call.get("args", {}), session))
        finally:
            SESSIONS.pop(id(msg), None)


class DatabaseApp(SafeApplication):
    """nlip_server application: one DatabaseSession per inbound message."""
    def create_session(self) -> NLIP_Session:
        return DatabaseSession()


app = setup_server(DatabaseApp())
pep.install_http(app)
