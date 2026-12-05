"""User authentication: password login at the identity provider ("idp") -> ID token.

Stands in for nlip-iam's OIDC login (Django + django-oauth-toolkit). The ID token is
an EdDSA JWT signed by the idp key, issued for one client (aud = the agent the user is
logging in through), valid for 5 minutes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
import uuid

import jwt

from keys import private_key, registry_public_key

ID_TOKEN_TTL = 300


def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def _make_user(password: str) -> dict:
    salt = os.urandom(16)
    return {"salt": salt, "hash": _hash(password, salt)}


# Demo users (same spirit as nlip-iam's create_std_users.py). Only salted hashes are kept.
USERS = {"alice": _make_user("apple"), "bob": _make_user("berry")}


class AuthenticationError(Exception):
    pass


def login(username: str, password: str, client_id: str) -> str:
    """Check the password and return an ID token for `client_id`."""
    user = USERS.get(username)
    # compare against a dummy hash for unknown users so timing does not reveal them
    expected = user["hash"] if user else _hash("x", b"0" * 16)
    if not hmac.compare_digest(_hash(password, user["salt"] if user else b"0" * 16), expected) or not user:
        raise AuthenticationError("invalid username or password")
    now = int(time.time())
    claims = {"iss": "idp", "sub": username, "aud": client_id,
              "iat": now, "exp": now + ID_TOKEN_TTL, "jti": uuid.uuid4().hex}
    return jwt.encode(claims, private_key("idp"), algorithm="EdDSA")


def verify_id_token(id_token: str, client_id: str) -> str:
    """Return the authenticated username, or raise AuthenticationError."""
    try:
        claims = jwt.decode(id_token, registry_public_key("idp"), algorithms=["EdDSA"],
                            audience=client_id, issuer="idp", options={"require": ["exp", "iat", "sub"]})
    except jwt.InvalidAudienceError:
        raise AuthenticationError(f"ID token was not issued for {client_id!r}")
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("ID token expired")
    except jwt.PyJWTError as e:
        raise AuthenticationError(f"invalid ID token ({e})")
    return claims["sub"]
