"""PEP (Policy Enforcement Point) skeleton with three hooks per endpoint.

  http-ingress  FastAPI middleware, outside nlip_server. Sees only the HTTP method,
                the URL and the headers. Standard DPoP (RFC 9449) is checked here.
  nlip-ingress  Start of Session.execute. Sees the parsed NLIP message: text, the
                call submessage and the auth/conversation tokens. NLIP-bound proofs
                and the authorization policy are checked here.
  nlip-egress   Just before an agent sends a delegated request downstream. Checks
                that what it delegates fits inside the authority it received.
  user-ingress  At the first agent, on the user's prompt: the root task policy is
                inferred here (isolated LLM) and recorded for later checks.
  tool-call     Before every tool call inside an agent (every round of the multi-turn
                loop). Checked against the policy recorded at ingress (Datalog).

Each hook runs a list of checks. A check is a function that takes a context dict
and returns None (no opinion) or (allow: bool, reason: str). The first deny wins.
With no checks installed, every hook allows and only logs what it observed, which
is the skeleton behaviour.

Every decision is appended as one JSON line to $PEP_LOG (default logs/pep.jsonl),
so experiments can be scored from the log afterwards.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Optional

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from common import extract_call, log

HOOKS = ("http-ingress", "nlip-ingress", "nlip-egress", "user-ingress", "tool-call")
Check = Callable[[dict], Optional[tuple]]

LOG_PATH = os.environ.get(
    "PEP_LOG", os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "pep.jsonl")
)


@dataclass
class Decision:
    endpoint: str
    hook: str
    allow: bool
    reason: str
    observed: dict
    elapsed_ms: float
    ts: float = field(default_factory=time.time)


def observe_message(msg: NLIP_Message) -> dict:
    """Summarize what the NLIP layer can see in a message."""
    subs = msg.submessages or []
    return {
        "text": msg.extract_text(),
        "call": extract_call(msg),
        "auth_token": msg.extract_authentication_token(),
        "conversation_token": msg.extract_conversation_token(),
        "submessages": [f"{getattr(s.format, 'value', s.format)}/{s.subformat}" + (f"#{s.label}" if s.label else "") for s in subs],
    }


class PEP:
    def __init__(self, endpoint: str):
        self.endpoint = endpoint
        self.checks: dict[str, list[Check]] = {h: [] for h in HOOKS}

    def add_check(self, hook: str, check: Check) -> None:
        assert hook in HOOKS, hook
        self.checks[hook].append(check)

    # --- core ---------------------------------------------------------------
    def _decide(self, hook: str, ctx: dict, observed: dict) -> Decision:
        start = time.perf_counter()
        allow, reason = True, "no checks installed" if not self.checks[hook] else "all checks passed"
        for check in self.checks[hook]:
            verdict = check(ctx)
            if verdict is not None and not verdict[0]:
                allow, reason = False, f"{getattr(check, '__name__', 'check')}: {verdict[1]}"
                break
        d = Decision(self.endpoint, hook, allow, reason, observed, (time.perf_counter() - start) * 1000)
        self._record(d)
        return d

    def _record(self, d: Decision) -> None:
        tag = "ALLOW" if d.allow else "DENY "
        log.warning("[PEP %s %s] %s %s | %s", d.endpoint, d.hook, tag, d.reason, _short(d.observed))
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(asdict(d), ensure_ascii=False) + "\n")

    # --- hooks --------------------------------------------------------------
    def http_ingress(self, request: Request) -> Decision:
        headers = {k.lower(): v for k, v in request.headers.items()}
        observed = {
            "method": request.method,
            "url": str(request.url),
            "authorization": headers.get("authorization"),
            "dpop": headers.get("dpop"),
        }
        return self._decide("http-ingress", {"request": request, "headers": headers, **observed}, observed)

    def nlip_ingress(self, msg: NLIP_Message) -> Decision:
        observed = observe_message(msg)
        return self._decide("nlip-ingress", {"msg": msg, **observed}, observed)

    def nlip_egress(self, msg: NLIP_Message, target_url: str, inbound: NLIP_Message | None = None,
                    **extra) -> Decision:
        observed = {"target": target_url, **observe_message(msg), **extra}
        ctx = {"msg": msg, "inbound": inbound, **observed}
        return self._decide("nlip-egress", ctx, observed)

    def user_ingress(self, prompt: str, policy: dict, source: str) -> Decision:
        observed = {"prompt": prompt, "policy": policy, "source": source}
        return self._decide("user-ingress", {"prompt": prompt, "policy": policy}, observed)

    def tool_call(self, fn: str, args: dict, session: dict | None) -> Decision:
        observed = {"tool": fn, "args": args}
        return self._decide("tool-call", {"fn": fn, "args": args, "session": session}, observed)

    # --- wiring -------------------------------------------------------------
    def install_http(self, app: FastAPI) -> None:
        """Attach the http-ingress hook to an nlip_server FastAPI app (NLIP route only)."""

        @app.middleware("http")
        async def _pep_http(request: Request, call_next):
            if request.url.path.startswith("/nlip"):
                d = self.http_ingress(request)
                if not d.allow:
                    return JSONResponse(status_code=403, content=deny_message(d).to_dict())
            return await call_next(request)


def deny_message(d: Decision) -> NLIP_Message:
    return NLIP_Factory.create_text(f"denied by PEP at {d.endpoint} ({d.hook}): {d.reason}")


def _short(observed: dict) -> str:
    parts = []
    for k, v in observed.items():
        if v in (None, [], ""):
            continue
        s = json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v
        parts.append(f"{k}={s[:60]}")
    return " ".join(parts)
