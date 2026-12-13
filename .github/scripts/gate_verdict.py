#!/usr/bin/env python3
"""Gate-card verdict parsing (R3-7a, Copilot review round 3).

The merge gate trusts a comment only when it carries the exact verdict
format the orchestrator posts for a gate card:

    line 1 (first non-empty)   `Gate <n>: PASS`   — or `Gate <n>: FAIL`
    last line                  the reviewed head sha the verdict binds to

Everything else is NOT a verdict:

* refusal prose denies a pass — a ``PASS`` mention prefixed by
  "did not" / "not" / "no longer" (or the word FAIL) inside the first
  200 characters means the comment does not open the gate. The old
  substring rule (`"PASS" in body[:200]`) green-lit exactly the
  ``Gate did not PASS`` + head sha shape.
* an anchored ``Gate <n>: FAIL`` line ANYWHERE in the same comment
  retracts a passing first line (the comment is one verdict: its head
  line and its FAIL line must agree).

Stdlib-only so the gate script (review_gate.py) and this repo's test
suite import the same parser.
"""
from __future__ import annotations

import re

# The anchored verdict: only a line-START form (after optional blanks) at
# the first non-empty line of the comment counts.
_GATE_VERDICT = re.compile(r"^\s*Gate\s+(\d+)\s*:\s*(PASS|FAIL)\b")
# A PASS mention that must not count as a pass: refusal prefixes or the
# FAIL word — scanned over the head of the comment (the first 200 chars).
_PASS_DENIAL = re.compile(
    r"\b(?:(?:did\s+not|not|no\s+longer)\s+(?:the\s+)?PASS\b|\bFAIL\b)",
    re.IGNORECASE,
)


def verdict_of(body: str) -> str | None:
    """Parse a gate-card comment body into "PASS", "FAIL" or None.

    None = no verdict (prose, an empty body, or a denial that quotes
    PASS without asserting the anchored verdict).
    """
    if not body:
        return None
    lines = body.splitlines()
    first = next((ln for ln in lines if ln.strip()), "")
    match = _GATE_VERDICT.match(first)
    if match is None:
        # Nothing anchored at the comment start — denial prose (e.g.
        # ``Gate did not PASS`` + sha) is not a verdict.
        return None
    verdict = match.group(2)
    if verdict == "FAIL":
        return "FAIL"
    # A passing head line still loses to an anchored FAIL line anywhere
    # in the same comment ...
    for line in lines:
        m = _GATE_VERDICT.match(line)
        if m is not None and m.group(2) == "FAIL":
            return "FAIL"
    # ... and to a refusal-prefaced PASS inside the first 200 chars (a
    # quoted denial is not a verdict; a gate comment asserting a pass
    # leads with the bare verdict line — see the module contract).
    if _PASS_DENIAL.search(body[:200]):
        return None
    return "PASS"
