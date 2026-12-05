# Changes from upstream nlip-iam

Upstream: https://github.com/nlip-project/nlip-iam at commit `7b9fa9c073c9acb95aa397984c0c4d409285ba92`. The `.git` directory was not copied.

Goal: add **private_key_jwt** client authentication (RFC 7523), which django-oauth-toolkit (DOT) 3.4.1 does not implement.

## Done

- New Django app `nlipiam/clientkeys/`: a `ClientKey` model holding one Ed25519 public key (PEM) per OAuth Application. It is linked one-to-one, so DOT's own Application model is untouched. A key is validated on save and is editable in the admin.
- `settings.py`:
  - `clientkeys` was added to `INSTALLED_APPS`, after `oauth2_provider`.
  - `OAUTH2_PROVIDER_APPLICATION_MODEL = "oauth2_provider.Application"` is now set explicitly, so other apps can reference DOT's model. This is DOT's default value.

## Not done yet

- Verifying client assertions in `nlipiam/validator.py` (`authenticate_client`), plus replay protection (`jti`).
- Advertising `private_key_jwt` in `OIDC_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED`.

Run from this directory using the prototype venv: `../../../.venv/bin/python manage.py runserver 9000`.

- `nlipiam/nlipiam/settings.py`: `SECRET_KEY` now reads the `DJANGO_SECRET_KEY` environment variable instead of the hard-coded upstream default (`django-insecure-…`, upstream commit `7b9fa9c`); if unset it falls back to an explicit dev-only placeholder string. `DEBUG` and the rest are unchanged.
