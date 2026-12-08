"""
lpc/graph.py - a small, careful Microsoft Graph client shared by every script.

Why a shared client: every script needs the same things done the same safe way:
  * sign in as an app (client credentials) and refresh the token before it expires
  * retry politely when Graph says "slow down" (HTTP 429) or has a hiccup (5xx)
  * follow paging (@odata.nextLink) so large lists aren't silently cut off
  * never print secrets or tokens
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Iterator

import msal
import requests
from dotenv import load_dotenv

from lpc.credentials import client_credential

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
RETRYABLE = {429, 500, 502, 503, 504}


class GraphError(Exception):
    def __init__(self, status: int, code: str, message: str, method: str, path: str):
        self.status, self.code = status, code
        super().__init__(f"{method} {path} -> {status} {code}: {message}")


class GraphClient:
    def __init__(self, app: str):
        """app = 'collector', 'seeder' or 'executor' (selects which credentials to read from .env)."""
        load_dotenv()
        tenant = os.getenv("TENANT_ID", "").strip()
        client_id = os.getenv(f"{app.upper()}_CLIENT_ID", "").strip()
        missing = [n for n, v in [("TENANT_ID", tenant), (f"{app.upper()}_CLIENT_ID", client_id)]
                   if not v or v.startswith("your-")]
        if missing:
            raise SystemExit(f"Missing in .env: {', '.join(missing)}")
        # Tenant and client IDs are always GUIDs. If one isn't, something else (often the secret)
        # was pasted into that line. Stop BEFORE calling Microsoft, whose error message would
        # echo the value back to the screen.
        bad = [n for n, v in [("TENANT_ID", tenant), (f"{app.upper()}_CLIENT_ID", client_id)]
               if not _GUID.fullmatch(v)]
        if bad:
            raise SystemExit(f"In .env, {', '.join(bad)} is not a valid ID (expected the format "
                             f"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx). Check you didn't paste the secret there. "
                             f"(The value is not shown on purpose.)")
        self.app_name = app
        self.tenant_id = tenant
        self.client_id = client_id
        credential, self.credential_kind = client_credential(app)
        self._msal = msal.ConfidentialClientApplication(
            client_id=client_id, client_credential=credential,
            authority=f"https://login.microsoftonline.com/{tenant}")
        self._token: str | None = None
        self._token_expires = 0.0
        self.session = requests.Session()

    # ---- auth -------------------------------------------------------------
    def _bearer(self) -> str:
        if not self._token or time.time() > self._token_expires - 300:
            result = self._msal.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
            if "access_token" not in result:
                raise SystemExit(f"Sign-in failed for '{self.app_name}': {result.get('error')}")
            self._token = result["access_token"]
            self._token_expires = time.time() + int(result.get("expires_in", 3599))
        return self._token

    # ---- core request with retries ---------------------------------------
    def request(self, method: str, path: str, *, json: Any = None,
                retry_404: int = 0, max_retries: int = 6) -> dict | None:
        """path is relative to /v1.0 (e.g. '/users'). retry_404 handles Entra's replication
        delay: an object created a second ago can briefly return 404 elsewhere."""
        url = path if path.startswith("http") else GRAPH_ROOT + path
        attempt, not_found = 0, 0
        while True:
            resp = self.session.request(method, url, json=json, timeout=60, headers={
                "Authorization": f"Bearer {self._bearer()}",
                "ConsistencyLevel": "eventual"})
            if resp.status_code in RETRYABLE and attempt < max_retries:
                wait = int(resp.headers.get("Retry-After", 2 ** attempt))
                time.sleep(min(wait, 60))
                attempt += 1
                continue
            if resp.status_code == 404 and not_found < retry_404:
                time.sleep(3 * (not_found + 1))
                not_found += 1
                continue
            if resp.status_code >= 400:
                try:
                    err = resp.json().get("error", {})
                except ValueError:
                    err = {}
                raise GraphError(resp.status_code, err.get("code", "?"), err.get("message", resp.text[:200]),
                                 method, path.split("?")[0])
            if resp.status_code == 204 or not resp.content:
                return None
            return resp.json()

    def get(self, path: str, **kw) -> dict | None:
        return self.request("GET", path, **kw)

    def post(self, path: str, body: Any, **kw) -> dict | None:
        return self.request("POST", path, json=body, **kw)

    def put(self, path: str, body: Any, **kw) -> dict | None:
        return self.request("PUT", path, json=body, **kw)

    def delete(self, path: str, **kw) -> dict | None:
        return self.request("DELETE", path, **kw)

    def get_all(self, path: str) -> Iterator[dict]:
        """Yield every item across all pages (follows @odata.nextLink)."""
        url: str | None = path
        while url:
            page = self.get(url) or {}
            yield from page.get("value", [])
            url = page.get("@odata.nextLink")
