"""Shared helpers for the Phoenix NLIP prototype (step 1: plain NLIP, no security).

Message layout (matches the Workflow slide):
  text       -> natural-language instruction
  ③ call     -> structured submessage, label "call": {"fn": ..., "args": {...}}
  ① auth     -> token submessage, subformat "authorization" (added in step 2)
  ② conv     -> token submessage, subformat "conversation" (session correlator)
"""
from __future__ import annotations

import json
import logging

import httpx
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

PROJECTS_SERVICE_URL = "http://127.0.0.1:8103/nlip/"
DATABASE_AGENT_URL = "http://127.0.0.1:8102/nlip/"
DATABASE_AGENT_HALLUCINATING_URL = "http://127.0.0.1:8104/nlip/"

CALL_LABEL = "call"

log = logging.getLogger("phoenix")


def make_request(text: str, fn: str, args: dict) -> NLIP_Message:
    """Build an NLIP message with a text part and a structured call submessage."""
    msg = NLIP_Factory.create_text(text)
    msg.add_json({"fn": fn, "args": args}, label=CALL_LABEL)
    return msg


def extract_call(msg: NLIP_Message) -> dict | None:
    """Return the {"fn", "args"} call carried in the message, if any."""
    calls = msg.extract_field_list("structured", label=CALL_LABEL)
    if not calls:
        return None
    call = calls[0]
    return json.loads(call) if isinstance(call, str) else call


def send(url: str, msg: NLIP_Message, timeout: float = 10.0) -> NLIP_Message:
    """POST an NLIP message and parse the NLIP response."""
    resp = httpx.post(url, json=msg.to_dict(), timeout=timeout)
    resp.raise_for_status()
    return NLIP_Message(**resp.json())


def pretty(msg: NLIP_Message) -> str:
    return json.dumps(msg.to_dict(), indent=2, ensure_ascii=False)
