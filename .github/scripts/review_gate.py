#!/usr/bin/env python3
"""Merge gate for the pr-tests workflow (2026-12-13 rule: green = merge).

Waits for the review verdict on the current PR and exits non-zero on red.

REVIEW_MODE=copilot  — wait for a GitHub Copilot code-review verdict
                       (user.login == "copilot-pull-request-reviewer[bot]");
                       CHANGES_REQUESTED => red, anything else => green.
REVIEW_MODE=gate     — wait for the code-reviewer gate card's review comment
                       ("Gate <n> ...: PASS") on the PR => green.

Timeout: 15 minutes (GitHub Actions runners poll the review API).
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

REPO = os.environ["GITHUB_REPOSITORY"]
PR = os.environ.get("PR_NUMBER", "")
MODE = os.environ.get("REVIEW_MODE", "gate")
TOKEN = os.environ["GITHUB_TOKEN"]
API = "https://api.github.com"
DEADLINE_S = 15 * 60


def _get(url: str) -> dict | list:
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    req.add_header("User-Agent", "iowap-review-gate")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.load(resp)
        except Exception as exc:  # noqa: BLE001 - retry transport errors
            if attempt == 3:
                raise
            time.sleep(5 * (attempt + 1))
            continue
        return data
    raise RuntimeError(f"GET failed: {url}")


def _reviews(pr: int) -> list[dict]:
    data = _get(f"{API}/repos/{REPO}/pulls/{pr}/reviews")
    assert isinstance(data, list)
    return data


def _issue_comments(pr: int) -> list[dict]:
    data = _get(f"{API}/repos/{REPO}/issues/{pr}/comments")
    assert isinstance(data, list)
    return data


def verdict(pr: int) -> str:
    """Return GREEN, RED, or "" (no verdict yet)."""
    if MODE == "copilot":
        cop = [r for r in _reviews(pr) if r["user"]["login"] == "copilot-pull-request-reviewer[bot]"]
        if not cop:
            return ""
        latest = cop[-1]
        if latest["state"] == "CHANGES_REQUESTED":
            return "RED"
        print(f"Copilot review {latest['id']} — body head:\n{latest['body'][:500]}")
        return "GREEN"
    comments = _issue_comments(pr)
    passed = [c for c in comments if c["body"].startswith("Gate") and "PASS" in c["body"][:120]]
    if passed:
        latest = passed[-1]
        print(f"gate verdict: comment {latest['id']}\n{latest['body'][:500]}")
        return "GREEN"
    return ""


def main() -> int:
    if not PR:
        print("no PR number (push event) — gate applies to PRs only, skipping")
        return 0
    pr = int(PR)
    deadline = time.time() + DEADLINE_S
    while True:
        state = verdict(pr)
        if state == "GREEN":
            print(f"review-gate: GREEN (mode={MODE})")
            return 0
        if state == "RED":
            print(f"review-gate: RED (mode={MODE}) — merge blocked, findings in review")
            return 1
        if time.time() >= deadline:
            print(f"review-gate: no verdict within {DEADLINE_S // 60} min (mode={MODE}) — merge blocked")
            return 1
        time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())
