"""Projects Manager: the first agent. Receives the user's prompt and delegates to the
Database Agent over NLIP.

Two paths:
  delegate()      step-1 path: plain NLIP, no token (used by run_demo / run_llm_demo)
  run_task()      secured path (step 2+):
    0. the user logs in (auth/user_auth.py) and hands the PM an ID token issued for it
    1. the PM authenticates to the IAM (private_key_jwt) with that ID token; the IAM
       issues the root block (the user's standing permissions)
    2. user-ingress: an isolated LLM infers the root *task* policy from the user prompt
    3. the PM's main LLM writes the delegated task text (scripted here: it forwards the
       prompt; an injected PM rewrites it)
    4. the isolated LLM infers the delegated policy from that task text
    5. nlip-egress: Datalog checks root ⊇ task policy ⊇ delegated policy
    6. the PM appends a delegation block signed with its key (binds the message hash)
"""
from __future__ import annotations

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message

from common import DATABASE_AGENT_URL, make_request, pretty, send
from pep import PEP, deny_message

ME = "projects_manager"
pep = PEP(ME)


def check_scope_narrows(ctx: dict):
    """nlip-egress: the delegated policy must be ⊆ the task policy from the user prompt."""
    if "policies" not in ctx:
        return None
    from policy import check_attenuation

    violations = check_attenuation(ctx["policies"])
    return (False, f"Datalog: {violations}") if violations else (True, "delegation narrows the user's task policy")


pep.add_check("nlip-egress", check_scope_narrows)


def delegate(url: str = DATABASE_AGENT_URL, verbose: bool = True,
             text: str = "Find the lead of Phoenix", timeout: float = 10.0) -> str:
    """Step-1 path: plain NLIP, no delegation token."""
    msg = make_request(text, "getLead", {"project": "Phoenix"})
    if verbose:
        print("[ProjectsManager] sending NLIP message:\n" + pretty(msg))
    d = pep.nlip_egress(msg, url)
    if not d.allow:
        return deny_message(d).extract_text()
    reply = send(url, msg, timeout=timeout)
    return reply.extract_text()


def get_root_block(id_token: str) -> str:
    """Authenticate to the IAM token endpoint and get the root block for this user."""
    from auth.client_auth import make_client_assertion
    from auth.token_endpoint import token

    return token(id_token, make_client_assertion(ME))


def prepare_delegation(user_prompt: str, id_token: str, task_text: str | None = None,
                       url: str = DATABASE_AGENT_URL,
                       delegatee: str = "database_agent") -> tuple[NLIP_Message | None, dict]:
    """Build a signed delegation message. Returns (message or None if denied, info)."""
    from delegation import _claims, append_block, attach
    from llm import infer_policy

    chain = [get_root_block(id_token)]
    root = _claims(chain[0])
    root_policy = {"ops": root["ops"], "projects": root["projects"]}

    task_policy, src = infer_policy(user_prompt, root_policy["projects"])
    pep.user_ingress(user_prompt, task_policy, src)

    task_text = task_text or user_prompt
    delegated, dsrc = infer_policy(task_text, task_policy["projects"])
    msg = NLIP_Factory.create_text(task_text)
    info = {"task_policy": task_policy, "delegated_policy": delegated, "sources": [src, dsrc]}

    d = pep.nlip_egress(msg, url, policies=[root_policy, task_policy, delegated])
    if not d.allow:
        info["denied"] = deny_message(d).extract_text()
        return None, info
    attach(msg, append_block(chain, ME, delegatee, delegated, msg))
    return msg, info


def run_task(user_prompt: str, id_token: str, url: str = DATABASE_AGENT_URL, task_text: str | None = None,
             timeout: float = 300) -> tuple[str, dict]:
    msg, info = prepare_delegation(user_prompt, id_token, task_text, url)
    if msg is None:
        return info["denied"], info
    return send(url, msg, timeout=timeout).extract_text(), info


if __name__ == "__main__":
    print("[ProjectsManager] reply:", delegate())
