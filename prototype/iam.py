"""Mini IAM: root of trust only. Issues the root block of a delegation chain.

The root block says what a user's agent may do at most (the user's standing
permissions). It knows nothing about the task; task-specific narrowing happens later,
hop by hop, in blocks appended by the delegators (delegation.py).
"""
from __future__ import annotations

import os
import time
import uuid

import jwt

from keys import private_key

USERS = {
    "alice": {"ops": ["read", "write", "delete"], "projects": ["Phoenix", "Apollo"]},
}
# 2x2 extension (multi_task/FORMAL_2x2.md): typed resources. Put into the root block only when
# IAM_TYPED_RESOURCES=1; the default root block is unchanged.
USERS["alice"]["res"] = ["Project:Phoenix", "Project:Apollo", "Employee:Sara", "Employee:Mei", "Employee:Ravi"]


def issue_root(user: str, agent: str, ttl: int = 600) -> str:
    """Sign the root block for `user`, delegated to `agent` (EdDSA, IAM key).

    Claims: iss=iam, sub, aud, ops, projects, iat, exp (now + ttl), jti; plus `res` (typed
    resources) when IAM_TYPED_RESOURCES=1. Called by auth/token_endpoint.py after login.
    """
    perms = USERS[user]
    now = int(time.time())
    claims = {
        "iss": "iam", "sub": user, "aud": agent,
        "ops": perms["ops"], "projects": perms["projects"],
        "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex,
    }
    if os.environ.get("IAM_TYPED_RESOURCES") == "1":
        claims["res"] = perms.get("res", [])
    return jwt.encode(claims, private_key("iam"), algorithm="EdDSA")


if __name__ == "__main__":
    # Issue a root block and show it, then verify it the way a PEP would (IAM public key only).
    import json
    import sys

    from keys import registry_public_key

    user = sys.argv[1] if len(sys.argv) > 1 else "alice"
    agent = sys.argv[2] if len(sys.argv) > 2 else "projects_manager"
    token = issue_root(user, agent)
    print("token (compact JWT):\n " + token + "\n")
    print("header: ", json.dumps(jwt.get_unverified_header(token)))
    claims = jwt.decode(token, registry_public_key("iam"), algorithms=["EdDSA"], options={"verify_aud": False})
    print("payload (signature verified with the IAM public key):")
    print(json.dumps(claims, indent=2))
