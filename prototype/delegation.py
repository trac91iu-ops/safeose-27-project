"""Delegation chain carried in the NLIP auth submessage (subformat "authorization").

Chain = [root block (signed by IAM), delegation block 1 (signed by the holder), ...].
Each block is an EdDSA JWT:
  iss      who signed it (must be the current holder of the authority)
  aud      who receives the authority
  ops      operation classes, e.g. ["read"]
  projects resources
  purpose  free text from the task (informational for now)
  iat/exp  validity; exp is capped by the parent's exp
  jti      unique id (replay protection)
  mh       SHA-256 of the NLIP message it was sent with (auth submessage excluded),
           so the block doubles as the NLIP-level sender proof

A block is created only when a delegation message is sent. Tool calls create none.
Attenuation (child ⊆ parent) is checked in Datalog (policy.py), not here.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid

import jwt
from nlip_sdk.nlip import NLIP_Message

from keys import private_key, registry_public_key

AUTH_SUBFORMAT = "authorization"


class DelegationError(Exception):
    """Raised by verify_chain; the message is the human-readable deny reason."""
    pass


def message_hash(msg: NLIP_Message) -> str:
    """SHA-256 over the canonical JSON of the message WITHOUT its auth submessage.

    This is the `mh` claim: it binds a block to the text and the call submessage it was sent with.
    """
    d = msg.to_dict()
    d["submessages"] = [s for s in d.get("submessages") or []
                        if not (s.get("format") == "token" and s.get("subformat") == AUTH_SUBFORMAT)]
    canon = json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()


def _claims(token: str) -> dict:
    """Decode a block's claims WITHOUT verifying the signature (for reading iss/exp only)."""
    return jwt.decode(token, options={"verify_signature": False})


def append_block(chain: list[str], delegator: str, delegatee: str, policy: dict,
                 msg: NLIP_Message, ttl: int = 300, signer: str | None = None) -> list[str]:
    """Return chain + a new block signed by `signer` (default: the delegator)."""
    parent_exp = _claims(chain[-1])["exp"]
    now = int(time.time())
    block = {
        "iss": delegator, "aud": delegatee,
        "ops": sorted(policy["ops"]), "projects": sorted(policy["projects"]),
        "purpose": policy.get("purpose", ""),
        "iat": now, "exp": min(now + ttl, parent_exp), "jti": uuid.uuid4().hex,
        "mh": message_hash(msg),
    }
    # Multi-task extension (case 2, multi_task/DESIGN.md). All optional; case 1 never sets them.
    if policy.get("tid"):
        block["tid"] = policy["tid"]                       # task id, unique per user task
    if policy.get("hold"):                                 # resource-level deny, shared across tasks
        block["hold"] = {"ops": sorted(policy["hold"]["ops"]), "projects": sorted(policy["hold"]["projects"])}
    if policy.get("closes"):
        block["closes"] = policy["closes"]                 # this block closes an earlier task
    # 2x2 extension (multi_task/FORMAL_2x2.md). Optional; case 1/2 callers never pass them.
    if policy.get("grant"):                                # task grant as a relation of [op, "Type:Name"] pairs
        block["grant"] = sorted([list(p) for p in policy["grant"]])
    if policy.get("holds"):                                # [{op, res, until?: [op, res]}], order kept (index = hold id)
        block["holds"] = [dict(h) for h in policy["holds"]]
    return chain + [jwt.encode(block, private_key(signer or delegator), algorithm="EdDSA")]


def attach(msg: NLIP_Message, chain: list[str]) -> NLIP_Message:
    """Put the chain (JSON list of compact JWTs) into the NLIP auth submessage of msg."""
    msg.add_authentication_token(json.dumps(chain))
    return msg


def verify_chain(msg: NLIP_Message, me: str, seen_jti: set) -> list[dict]:
    """Verify signatures, holder continuity, audience, expiry, message binding and replay.

    Returns the decoded blocks (root first). Raises DelegationError with a reason.
    """
    raw = msg.extract_authentication_token()
    if not raw:
        raise DelegationError("no delegation token in the NLIP auth submessage")
    try:
        chain = json.loads(raw)
        assert isinstance(chain, list) and chain
    except Exception:
        raise DelegationError("malformed delegation token")

    blocks, holder = [], None
    for i, tok in enumerate(chain):
        try:
            iss = _claims(tok).get("iss")
        except jwt.PyJWTError as e:
            raise DelegationError(f"block {i}: unreadable ({e})")
        if i == 0 and iss != "iam":
            raise DelegationError("root block is not issued by the IAM")
        if i > 0 and iss != holder:
            raise DelegationError(f"block {i} signed by {iss!r}, but the authority is held by {holder!r}")
        try:
            claims = jwt.decode(tok, registry_public_key(iss), algorithms=["EdDSA"],
                                options={"verify_aud": False, "require": ["exp", "iat"]})
        except KeyError as e:
            raise DelegationError(f"block {i}: {e.args[0]}")
        except jwt.ExpiredSignatureError:
            raise DelegationError(f"block {i}: expired")
        except jwt.PyJWTError as e:
            raise DelegationError(f"block {i}: invalid signature or claims ({e})")
        blocks.append(claims)
        holder = claims["aud"]

    if holder != me:
        raise DelegationError(f"authority is delegated to {holder!r}, not to {me!r}")
    last = blocks[-1]
    if len(blocks) > 1:
        if last.get("mh") != message_hash(msg):
            raise DelegationError("message does not match the signed hash (tampered in transit)")
        if last["jti"] in seen_jti:
            raise DelegationError("replayed delegation (jti already used)")
        seen_jti.add(last["jti"])
    return blocks
