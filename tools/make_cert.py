"""
make_cert.py - create a certificate for an app to sign in with, instead of a client secret.

    python tools/make_cert.py executor

What it makes (in a folder OUTSIDE the project, so Git and the project folder never hold it):
    %USERPROFILE%\\.lpc\\lpc-executor-key.pem   the PRIVATE key, encrypted with your passphrase
    %USERPROFILE%\\.lpc\\lpc-executor.cer       the PUBLIC certificate: upload this one to Entra ID

Why this is safer than a secret:
  * a secret is a password sitting in .env. Copy .env and you ARE the executor.
  * this key is encrypted. Copy the file without the passphrase and it is useless.
  * the passphrase is typed each time and never saved anywhere.
  * the certificate expires in 30 days (short on purpose: make a new one when it does).
"""

from __future__ import annotations

import datetime as dt
import getpass
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DAYS = 30
MIN_PASSPHRASE = 12


def main() -> int:
    app = (sys.argv[1] if len(sys.argv) > 1 else "executor").lower()
    folder = Path.home() / ".lpc"
    folder.mkdir(exist_ok=True)
    key_file = folder / f"lpc-{app}-key.pem"
    cert_file = folder / f"lpc-{app}.cer"
    if key_file.exists():
        print(f"{key_file} already exists. Delete it yourself first if you really want a new one.")
        return 1

    print(f"Choose a passphrase for the lpc-{app} key (at least {MIN_PASSPHRASE} characters).")
    print("It is never saved. If you forget it, just make a new certificate.")
    while True:
        pw = getpass.getpass("Passphrase (not shown): ")
        if len(pw) < MIN_PASSPHRASE:
            print(f"  Too short: use at least {MIN_PASSPHRASE} characters.")
            continue
        if getpass.getpass("Same passphrase again: ") != pw:
            print("  They don't match. Try again.")
            continue
        break

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"lpc-{app}")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)          # self-signed: Entra only checks it matches the upload
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=DAYS))
            .sign(key, hashes.SHA256()))

    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(pw.encode())))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    print(f"\nPrivate key (encrypted): {key_file}")
    print(f"Public certificate:      {cert_file}")
    print(f"Thumbprint:              {cert.fingerprint(hashes.SHA1()).hex().upper()}")
    print(f"Expires:                 {cert.not_valid_after_utc:%Y-%m-%d}")
    print("\nNext:")
    print(f"  1. Entra ID > App registrations > lpc-{app} > Certificates & secrets > Certificates > Upload")
    print(f"     -> choose {cert_file}")
    print("  2. Add these two lines to .env (they are only file paths, not secrets):")
    print(f"     {app.upper()}_CERT_KEY={key_file}")
    print(f"     {app.upper()}_CERT={cert_file}")
    print(f"  3. python tools/check_auth.py {app}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
