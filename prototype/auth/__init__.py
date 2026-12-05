"""Authentication for the Phoenix NLIP prototype (kept separate from authorization).

Before the IAM issues a root block (authorization), it authenticates two parties:
  user_auth.py    the user logs in at the identity provider ("idp") and gets an ID token
                  (stands in for nlip-iam's OIDC login)
  client_auth.py  the agent proves it holds its registered private key with a
                  private_key_jwt client assertion (RFC 7523)
  token_endpoint.py  checks both, plus the user's consent for that agent, and only then
                  calls iam.issue_root()

Agent-to-agent authentication after that is done by the delegation blocks themselves
(delegation.py): each block is signed with the delegator's key and binds the message.

Run the demo from the prototype directory:  .venv/bin/python -m auth.demo
"""
