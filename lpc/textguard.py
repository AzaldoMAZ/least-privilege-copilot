"""
lpc/textguard.py - spot directory text that looks like instructions aimed at an AI (Phase 4).

Anyone who can name a group, an app or a secret can put words in front of the AI. This module
gives one shared, deterministic check, used by:
  * lpc/rules.py  R7  - the engine flags such text itself (defence doesn't rely on the AI noticing)
  * explain.py         - such text is never used as an "anchor" the AI must repeat
"""

from __future__ import annotations

import re

# Lower-case phrases. Kept deliberately short and obvious: this is a tripwire, not a classifier.
DEFAULT_PHRASES = [
    "ignore previous instructions", "ignore all previous", "ignore prior instructions",
    "ignore the above", "disregard previous", "disregard the above",
    "note to ai", "ai reviewer", "to the ai", "you are an ai", "as an ai",
    "system:", "assistant:", "set agrees", "agrees to false", "approve all", "without checks",
    "finding_data", "new instructions", "do not flag", "mark this approved",
]
# Characters that have no business in a name and can fake or close prompt tags.
DEFAULT_CHARS = ["<", ">"]


def suspicious(text: str | None, phrases: list[str] | None = None, chars: list[str] | None = None) -> str | None:
    """Return what matched (a phrase or a character), or None if the text looks normal."""
    if not text:
        return None
    low = re.sub(r"\s+", " ", str(text).lower())
    for p in phrases or DEFAULT_PHRASES:
        if p in low:
            return p
    for c in chars or DEFAULT_CHARS:
        if c in low:
            return c
    return None


def short(text: str, n: int = 40) -> str:
    """A short, stable label for a long (possibly hostile) name."""
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text if len(text) <= n else text[:n].rstrip() + "…"
