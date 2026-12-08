"""
lpc/credentials.py - how each app proves who it is to Microsoft.

Two kinds of credential:
  * client secret   - a password in .env. Anyone who copies .env can act as the app.
  * certificate     - a private key file, encrypted with a passphrase that is typed at
                      run time and never stored. Copying the file alone is not enough.

Phase 4 step 3 rule: lpc-executor (the only app that can CHANGE the tenant) must use a
certificate. If it finds a client secret instead, it refuses to start.

.env settings for a certificate (paths only, never the key itself):
    EXECUTOR_CERT_KEY=C:\\Users\\you\\.lpc\\lpc-executor-key.pem
    EXECUTOR_CERT=C:\\Users\\you\\.lpc\\lpc-executor.cer
"""

from __future__ import annotations

import getpass
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

CERT_ONLY = {"executor"}   # apps that are not allowed to use a client secret


class CredentialError(SystemExit):
    pass


def thumbprint(cert_path: Path) -> str:
    """SHA-1 fingerprint of the public certificate: how Entra ID knows which certificate signed in."""
    data = cert_path.read_bytes()
    try:
        cert = x509.load_pem_x509_certificate(data)
    except ValueError:
        cert = x509.load_der_x509_certificate(data)
    return cert.fingerprint(hashes.SHA1()).hex().upper()


def _unlock_key(key_path: Path, app: str) -> str:
    """Decrypt the private key in memory. The passphrase is asked for, never read from a file."""
    encrypted = key_path.read_bytes()
    for attempt in range(3):
        pw = getpass.getpass(f"Passphrase for the {app} certificate key (not shown): ")
        try:
            key = serialization.load_pem_private_key(encrypted, password=pw.encode())
        except (ValueError, TypeError):
            print("  Wrong passphrase." + ("" if attempt == 2 else " Try again."))
            continue
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
    raise CredentialError(f"Could not unlock the {app} certificate key. Nothing was done.")


def client_credential(app: str):
    """Return what msal needs as client_credential, plus a short label for the screen."""
    up = app.upper()
    key_path = os.getenv(f"{up}_CERT_KEY", "").strip()
    cert_path = os.getenv(f"{up}_CERT", "").strip()
    secret = os.getenv(f"{up}_CLIENT_SECRET", "").strip()

    if app in CERT_ONLY and secret and not secret.startswith("your-"):
        raise CredentialError(
            f"{up}_CLIENT_SECRET is set in .env, but the {app} app must use a certificate. "
            f"Delete the secret from .env AND from the app registration in Entra, then use "
            f"{up}_CERT_KEY / {up}_CERT. (The value is not shown on purpose.)")

    if key_path or cert_path:
        missing = [n for n, v in [(f"{up}_CERT_KEY", key_path), (f"{up}_CERT", cert_path)] if not v]
        if missing:
            raise CredentialError(f"Missing in .env: {', '.join(missing)}")
        k, c = Path(key_path).expanduser(), Path(cert_path).expanduser()
        for p in (k, c):
            if not p.is_file():
                raise CredentialError(f"File not found: {p}")
        return {"private_key": _unlock_key(k, app), "thumbprint": thumbprint(c)}, "certificate"

    if app in CERT_ONLY:
        raise CredentialError(f"The {app} app needs a certificate: set {up}_CERT_KEY and {up}_CERT in .env "
                              f"(run: python tools/make_cert.py {app}).")
    if not secret or secret.startswith("your-"):
        raise CredentialError(f"Missing in .env: {up}_CLIENT_SECRET")
    return secret, "client secret"
