from django.apps import AppConfig


class ClientKeysConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "clientkeys"
    verbose_name = "Client public keys (private_key_jwt)"
