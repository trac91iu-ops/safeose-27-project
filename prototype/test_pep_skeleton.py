"""Checks that the PEP skeleton's allow and deny paths work at every hook.

Run: .venv/bin/python test_pep_skeleton.py
The deny checks here are throwaway test stubs, not the real policy.
"""
import os
import tempfile

os.environ["PEP_LOG"] = os.path.join(tempfile.mkdtemp(), "pep.jsonl")

from fastapi.testclient import TestClient  # noqa: E402

import projects_service  # noqa: E402
from common import make_request  # noqa: E402


def deny_delete(ctx):
    call = ctx.get("call") or {}
    return (False, "test stub: delete") if call.get("fn") == "deleteProject" else None


def deny_without_auth_header(ctx):
    return None if ctx.get("authorization") else (False, "test stub: no Authorization header")


def main():
    pep = projects_service.pep
    with TestClient(projects_service.app) as client:
        # 1. No checks: everything is allowed.
        r = client.post("/nlip/", json=make_request("x", "getLead", {"project": "Phoenix"}).to_dict())
        assert r.status_code == 200 and r.json()["content"] == "Sara", r.text

        # 2. nlip-ingress deny: the call never reaches execute_call.
        pep.add_check("nlip-ingress", deny_delete)
        r = client.post("/nlip/", json=make_request("x", "deleteProject", {"project": "Phoenix"}).to_dict())
        assert "denied by PEP" in r.json()["content"], r.text
        assert projects_service.PROJECTS["Phoenix"]["status"] == "active"

        # 3. http-ingress deny: 403 before nlip_server parses the body.
        pep.add_check("http-ingress", deny_without_auth_header)
        r = client.post("/nlip/", json=make_request("x", "getLead", {"project": "Phoenix"}).to_dict())
        assert r.status_code == 403 and "no Authorization header" in r.json()["content"], r.text
        r = client.post("/nlip/", headers={"Authorization": "DPoP dummy"},
                        json=make_request("x", "getLead", {"project": "Phoenix"}).to_dict())
        assert r.status_code == 200, r.text

    lines = open(os.environ["PEP_LOG"]).read().splitlines()
    print(f"OK: allow/deny paths work at http-ingress and nlip-ingress ({len(lines)} decisions logged)")


if __name__ == "__main__":
    main()
