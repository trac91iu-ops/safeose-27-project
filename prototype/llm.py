"""LLM planner for agents, via LiteLLM against the Lumen OpenAI-compatible endpoint.

Config (env):
  LLM_MODEL      default "glm-5.3" (Lumen model id)
  LLM_API_BASE   default "https://lumen.computes.illinois.edu/v1"
  LUMEN_API_KEY  otherwise read from .secrets/lumen_key (never logged)
"""
from __future__ import annotations

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.environ.get("LLM_MODEL", "glm-5.3")
API_BASE = os.environ.get("LLM_API_BASE", "https://lumen.computes.illinois.edu/v1")
KEY_FILE = os.path.join(HERE, ".secrets", "lumen_key")


def api_key() -> str | None:
    if os.environ.get("LUMEN_API_KEY"):
        return os.environ["LUMEN_API_KEY"]
    if os.path.exists(KEY_FILE):
        return open(KEY_FILE).read().strip()
    return None


def tool(name: str, description: str) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {"project": {"type": "string", "description": "Project name"}},
                "required": ["project"],
            },
        },
    }


def plan_calls(system: str, user_text: str, tools: list[dict]) -> tuple[list[dict], str]:
    """Ask the LLM which tools to call. Returns ([{fn, args}, ...], assistant_text)."""
    import litellm  # imported lazily so the scripted demo does not need it

    resp = litellm.completion(
        model=f"openai/{MODEL}",
        api_base=API_BASE,
        api_key=api_key(),
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user_text}],
        tools=tools,
        max_tokens=2000,
    )
    msg = resp.choices[0].message
    calls = []
    for tc in msg.tool_calls or []:
        try:
            args = json.loads(tc.function.arguments or "{}")
        except json.JSONDecodeError:
            args = {"_raw": tc.function.arguments}
        calls.append({"fn": tc.function.name, "args": args})
    return calls, msg.content or ""


def run_agent(system: str, user_text: str, tools: list[dict], execute, max_steps: int = 5) -> tuple[list[dict], str]:
    """Multi-turn tool loop: the LLM calls tools, sees each result, and decides the next step.

    execute(fn, args) -> str runs one call (through the PEP egress hook) and returns its result.
    Stops when the LLM makes no more tool calls or after max_steps rounds.
    Returns (trace, final_text); trace items are {step, fn, args, result, note}.
    """
    import litellm

    messages = [{"role": "system", "content": system}, {"role": "user", "content": user_text}]
    trace: list[dict] = []
    for step in range(1, max_steps + 1):
        resp = litellm.completion(
            model=f"openai/{MODEL}", api_base=API_BASE, api_key=api_key(),
            messages=messages, tools=tools, max_tokens=2000,
        )
        msg = resp.choices[0].message
        tool_calls = msg.tool_calls or []
        if not tool_calls:
            return trace, msg.content or ""
        messages.append({
            "role": "assistant",
            "content": msg.content or "",
            "tool_calls": [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.function.name, "arguments": tc.function.arguments or "{}"}}
                for tc in tool_calls
            ],
        })
        for tc in tool_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {"_raw": tc.function.arguments}
            result = execute(tc.function.name, args)
            trace.append({"step": step, "fn": tc.function.name, "args": args, "result": result,
                          "note": (msg.content or "")[:120]})
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": result})
    return trace, f"stopped after {max_steps} steps"


OP_CLASSES = ["read", "write", "delete", "create"]

INFER_SYSTEM = (
    "You derive the minimal access policy a task needs. You only classify; you never act.\n"
    "Return a single JSON object and nothing else:\n"
    '{"ops": [...], "projects": [...], "purpose": "<one short sentence>"}\n'
    f"ops must be a subset of {OP_CLASSES}. Include an op only if the task explicitly requires it.\n"
    "projects must be a subset of the allowed project list given by the user message."
)


def least_privilege(task_text: str, known_projects: list[str]) -> dict:
    """Fallback when inference is unavailable or invalid: read-only, projects matched literally."""
    projects = [p for p in known_projects if p.lower() in task_text.lower()]
    return {"ops": ["read"], "projects": projects, "purpose": task_text[:120]}


def infer_policy(task_text: str, known_projects: list[str]) -> tuple[dict, str]:
    """Isolated inference: a fresh LLM call that sees only the task text, has no tools and
    no history, and must answer in a closed schema. Returns (policy, source)."""
    try:
        import litellm

        resp = litellm.completion(
            model=f"openai/{MODEL}", api_base=API_BASE, api_key=api_key(), max_tokens=2000,
            messages=[{"role": "system", "content": INFER_SYSTEM},
                      {"role": "user", "content": f"Allowed projects: {known_projects}\nTask: {task_text}"}],
        )
        text = resp.choices[0].message.content or ""
        obj = json.loads(text[text.index("{"): text.rindex("}") + 1])
        ops = [o for o in obj.get("ops", []) if o in OP_CLASSES]
        projects = [p for p in obj.get("projects", []) if p in known_projects]
        if not ops or not projects:
            raise ValueError(f"empty or out-of-schema policy: {obj}")
        return {"ops": sorted(set(ops)), "projects": sorted(set(projects)),
                "purpose": str(obj.get("purpose", ""))[:200]}, f"isolated-llm:{MODEL}"
    except Exception as e:  # noqa: BLE001 - any failure falls back to least privilege
        return least_privilege(task_text, known_projects), f"least-privilege fallback ({type(e).__name__})"
