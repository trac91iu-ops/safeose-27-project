"""IAM token endpoint: authenticate first, then authorize (issue the root block).

  1. verify the user's ID token          -> who the user is
  2. verify the agent's client assertion -> which agent is asking
  3. the ID token must have been issued for that same agent (aud)
  4. the user must have consented to that agent acting for them
  5. only then: iam.issue_root(user, agent)
"""
from __future__ import annotations

from auth.client_auth import verify_client_assertion
from auth.user_auth import AuthenticationError, verify_id_token
from iam import issue_root

# Which agents each user has allowed to act on their behalf.
CONSENTS = {("alice", "projects_manager")}

_SEEN_ASSERTIONS: set[str] = set()


def token(id_token: str, client_assertion: str) -> str:
    """Return a root block, or raise AuthenticationError with the reason."""
    agent = verify_client_assertion(client_assertion, _SEEN_ASSERTIONS)
    user = verify_id_token(id_token, client_id=agent)
    if (user, agent) not in CONSENTS:
        raise AuthenticationError(f"{user!r} has not consented to {agent!r} acting on their behalf")
    return issue_root(user, agent)
