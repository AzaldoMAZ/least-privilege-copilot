"""
lpc/signing.py - tamper-evident approvals (Phase 4).

approve.py signs every decision with an HMAC-SHA256 key that lives only in .env
(APPROVAL_SIGNING_KEY). The signature covers WHO decided, WHEN, WHAT (the action), and the exact
TARGET (object ID + key) and finding fingerprint of the proposal they saw.

execute.py recomputes the signature from the decision AND the current proposal. If anyone edits
decisions.json (a forged "approved") or proposals.json (a swapped target or action) after the human
approved, the signature no longer matches and execute.py refuses.

Limits: someone who can read .env can sign anything. This protects the files, not the key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

from dotenv import load_dotenv

ENV = "APPROVAL_SIGNING_KEY"
FIELDS = ("finding_id", "fingerprint", "subject_name", "action", "target_id", "target_key",
          "decision", "decided_by", "decided_at", "expires_at")


class SigningError(Exception):
    """No usable signing key in .env."""


def _key() -> bytes:
    load_dotenv()
    k = os.getenv(ENV, "").strip()
    if len(k) < 32:
        raise SigningError(
            f"{ENV} is missing or too short in .env. Create one with\n"
            f"    python -c \"import secrets; print(secrets.token_hex(32))\"\n"
            f"and add it to .env yourself as  {ENV}=<the 64 characters>  (never commit it).")
    return k.encode()


def check_key() -> None:
    _key()


def _payload(d: dict) -> bytes:
    return json.dumps({k: d.get(k) for k in FIELDS}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sign(d: dict) -> str:
    return hmac.new(_key(), _payload(d), hashlib.sha256).hexdigest()


def verify(d: dict, proposal: dict) -> bool:
    """True only if the decision was signed by approve.py for exactly this proposal as it is now."""
    if not d.get("signature"):
        return False
    now = dict(d, fingerprint=proposal["fingerprint"], subject_name=proposal["subject_name"],
               action=proposal["action"], target_id=proposal["target"]["subject_id"],
               target_key=proposal["target"]["key"])
    return hmac.compare_digest(d["signature"], sign(now))
