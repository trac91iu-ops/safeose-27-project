"""Public keys of registered OAuth clients (agents), for private_key_jwt client auth.

django-oauth-toolkit's Application model has no column for a client public key, so we
keep it in a separate table linked one-to-one to the Application, instead of swapping
DOT's model. The IAM looks up the key by client_id to verify a client assertion.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from django.core.exceptions import ValidationError
from django.db import models
from oauth2_provider.settings import oauth2_settings


class ClientKey(models.Model):
    application = models.OneToOneField(oauth2_settings.APPLICATION_MODEL, on_delete=models.CASCADE, related_name="client_key")
    public_key = models.TextField(help_text="Ed25519 public key, PEM (-----BEGIN PUBLIC KEY-----)")
    created = models.DateTimeField(auto_now_add=True)

    def clean(self):
        try:
            key = load_pem_public_key(self.public_key.encode())
        except ValueError as e:
            raise ValidationError({"public_key": f"not a PEM public key: {e}"})
        if not isinstance(key, Ed25519PublicKey):
            raise ValidationError({"public_key": "only Ed25519 keys are supported"})

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.application.client_id} public key"
