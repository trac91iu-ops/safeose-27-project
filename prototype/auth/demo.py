"""Authentication demo: who may obtain a root block from the IAM.

Run from the prototype directory:  .venv/bin/python -m auth.demo
"""
from __future__ import annotations

import jwt

from auth.client_auth import make_client_assertion
from auth.token_endpoint import token
from auth.user_auth import AuthenticationError, login

PM, DB = "projects_manager", "database_agent"


def attempt(name: str, expected: str, fn) -> None:
    try:
        root = fn()
        c = jwt.decode(root, options={"verify_signature": False})
        result = f"ISSUED root block: sub={c['sub']} aud={c['aud']} ops={c['ops']}"
    except AuthenticationError as e:
        result = f"REJECTED: {e}"
    print(f"{name:44s} expect {expected:9s} -> {result}")


def main() -> None:
    alice_for_pm = login("alice", "apple", client_id=PM)

    attempt("A1 alice logs in, PM authenticates", "issued",
            lambda: token(alice_for_pm, make_client_assertion(PM)))
    attempt("A2 wrong password", "rejected",
            lambda: token(login("alice", "wrong", client_id=PM), make_client_assertion(PM)))
    attempt("A3 unknown user", "rejected",
            lambda: token(login("mallory", "x", client_id=PM), make_client_assertion(PM)))
    attempt("A4 attacker claims to be PM (own key)", "rejected",
            lambda: token(alice_for_pm, make_client_assertion(PM, signer="attacker")))
    attempt("A5 unregistered agent", "rejected",
            lambda: token(alice_for_pm, make_client_assertion("attacker")))
    replay = make_client_assertion(PM)
    token(login("alice", "apple", client_id=PM), replay)
    attempt("A6 replayed PM assertion", "rejected", lambda: token(alice_for_pm, replay))
    attempt("A7 alice's ID token reused by DB agent", "rejected",
            lambda: token(alice_for_pm, make_client_assertion(DB)))
    attempt("A8 bob via PM (no consent)", "rejected",
            lambda: token(login("bob", "berry", client_id=PM), make_client_assertion(PM)))


if __name__ == "__main__":
    main()
