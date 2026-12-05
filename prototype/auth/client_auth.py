"""Agent (client) authentication with private_key_jwt (RFC 7523 / OIDC client auth).

The agent signs a short-lived assertion with its own private key:
  iss = sub = agent id, aud = "iam", iat, exp (60 s), jti
The IAM verifies it with the agent's public key from the registry and rejects reuse of
the jti, so a captured assertion cannot be replayed.
"""
from __future__ import annotations

import time
import uuid

import jwt

from auth.user_auth import AuthenticationError
from keys import private_key, registry_public_key

ASSERTION_TTL = 60
AUDIENCE = "iam"


def make_client_assertion(agent: str, signer: str | None = None) -> str:
    """Build the assertion for `agent`. `signer` overrides the signing key (attack tests only)."""
    now = int(time.time())
    claims = {"iss": agent, "sub": agent, "aud": AUDIENCE,
              "iat": now, "exp": now + ASSERTION_TTL, "jti": uuid.uuid4().hex}
    return jwt.encode(claims, private_key(signer or agent), algorithm="EdDSA")


def verify_client_assertion(assertion: str, seen_jti: set) -> str:
    """Return the authenticated agent id, or raise AuthenticationError."""
    try:
        unverified = jwt.decode(assertion, options={"verify_signature": False})
        agent = unverified.get("iss")
        if not agent or unverified.get("sub") != agent:
            raise AuthenticationError("assertion iss and sub must both name the agent")
        claims = jwt.decode(assertion, registry_public_key(agent), algorithms=["EdDSA"],
                            audience=AUDIENCE, options={"require": ["exp", "iat", "jti"]})
    except KeyError as e:
        raise AuthenticationError(e.args[0])
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("client assertion expired")
    except jwt.PyJWTError as e:
        raise AuthenticationError(f"invalid client assertion ({e})")
    if claims["jti"] in seen_jti:
        raise AuthenticationError("client assertion replayed (jti already used)")
    seen_jti.add(claims["jti"])
    return agent
