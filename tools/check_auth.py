"""
check_auth.py - prove an app identity can sign in to Microsoft Graph, and show
exactly what it is allowed to do.

    python tools/check_auth.py collector
    python tools/check_auth.py seeder
    python tools/check_auth.py executor

What it does:
  1. Reads TENANT_ID and the app's client ID + credential from .env
     (a secret, or for the executor a passphrase-protected certificate)
  2. Asks Microsoft for an access token using the *client credentials* flow
     (application access: the app signs in as itself, no person involved)
  3. Reads the permissions ("roles") written inside the token
  4. Calls GET /users?$top=1 to prove the token works (needs User.Read.All)

It never prints the secret or the token itself.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys

import msal
import requests
from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lpc.credentials import client_credential  # noqa: E402

GRAPH = "https://graph.microsoft.com/v1.0"


def decode_jwt_payload(token: str) -> dict:
    """A JWT is three base64 parts: header.payload.signature. Read the middle one.
    (We only *read* it here; Microsoft Graph is what verifies the signature.)"""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)  # base64 padding
    return json.loads(base64.urlsafe_b64decode(payload))


def main() -> int:
    which = (sys.argv[1] if len(sys.argv) > 1 else "collector").lower()
    if which not in ("collector", "seeder", "executor"):
        print("Usage: python tools/check_auth.py [collector|seeder|executor]")
        return 2

    load_dotenv()
    tenant = os.getenv("TENANT_ID", "").strip()
    client_id = os.getenv(f"{which.upper()}_CLIENT_ID", "").strip()
    missing = [n for n, v in [("TENANT_ID", tenant),
                              (f"{which.upper()}_CLIENT_ID", client_id)]
               if not v or v.startswith("your-")]
    if missing:
        print(f"Missing in .env: {', '.join(missing)}")
        return 1

    # IDs are always GUIDs. If not, something else (often the secret) was pasted there.
    # Stop before Microsoft's error message can echo the value to the screen.
    guid = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    bad = [n for n, v in [("TENANT_ID", tenant), (f"{which.upper()}_CLIENT_ID", client_id)]
           if not guid.fullmatch(v)]
    if bad:
        print(f"In .env, {', '.join(bad)} is not a valid ID (format xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx). "
              "Check you didn't paste the secret there. (The value is not shown on purpose.)")
        return 1

    credential, kind = client_credential(which)   # executor: certificate only (Phase 4 step 3)
    app = msal.ConfidentialClientApplication(
        client_id=client_id,
        client_credential=credential,
        authority=f"https://login.microsoftonline.com/{tenant}",
    )
    # ".default" = "give me whatever application permissions an admin consented to"
    result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])

    if "access_token" not in result:
        print("Sign-in FAILED (authentication).")
        print(f"  error: {result.get('error')}")
        print(f"  description: {result.get('error_description', '').splitlines()[0]}")
        return 1

    token = result["access_token"]
    claims = decode_jwt_payload(token)
    roles = sorted(claims.get("roles", []))

    print(f"Signed in as the '{which}' app (application access, no user) using a {kind}.")
    print(f"  token expires in: {result.get('expires_in')} seconds")
    print(f"  tenant in token matches .env: {claims.get('tid') == tenant}")
    print(f"  permissions inside the token ({len(roles)}):")
    for r in roles:
        print(f"    - {r}")

    resp = requests.get(f"{GRAPH}/users?$top=1&$select=id",
                        headers={"Authorization": f"Bearer {token}"}, timeout=30)
    if resp.status_code == 200:
        print(f"GET /users?$top=1 -> 200 OK (returned {len(resp.json().get('value', []))} user)")
    else:
        print(f"GET /users?$top=1 -> {resp.status_code}: {resp.json().get('error', {}).get('code')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
