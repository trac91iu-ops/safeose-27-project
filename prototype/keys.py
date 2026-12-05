"""Ed25519 key pairs for each principal, plus the public-key registry.

Private keys live in .keys/<name>.pem (generated on first use, chmod 600).
"idp" is the identity provider that logs users in (auth/user_auth.py).
The registry is the set of principals whose public keys every PEP trusts. In a real
deployment the IAM (root of trust) would publish it; here it is a constant.
"attacker" has a key pair but is NOT in the registry.
"""
from __future__ import annotations

import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(HERE, ".keys")
REGISTRY = {"iam", "idp", "projects_manager", "database_agent"}


def private_key(name: str) -> Ed25519PrivateKey:
    path = os.path.join(KEY_DIR, f"{name}.pem")
    if not os.path.exists(path):
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def registry_public_key(name: str) -> Ed25519PublicKey:
    """Public key of a registered principal. Raises KeyError for unknown principals."""
    if name not in REGISTRY:
        raise KeyError(f"principal {name!r} is not in the key registry")
    return private_key(name).public_key()
