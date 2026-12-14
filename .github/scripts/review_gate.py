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

from gate_verdict import verdict_of  # the R3-7a anchored-verdict contract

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
        except Exception:  # noqa: BLE001 - retry transport errors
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
        cop = [
            r
            for r in _reviews(pr)
            if r["user"]["login"] == "copilot-pull-request-reviewer[bot]"
        ]
        if not cop:
            return ""
        latest = cop[-1]
        if latest["state"] == "CHANGES_REQUESTED":
            return "RED"
        print(f"Copilot review {latest['id']} — body head:\n{latest['body'][:500]}")
        return "GREEN"
    comments = _issue_comments(pr)
    # Gate-2 of the Copilot round-2 review: verdicts bind to the reviewed
    # head — a stale Gate PASS from an older commit must not keep opening
    # the merge button. A passing comment carries the checked head sha as
    # its LAST line (the orchestrator posts it that way); the gate matches
    # against the PR's current head (prefix-compare, GITHUB_SHA on
    # pull_request = the merge sha — accept it, else fall back to the PR
    # head sha).
    heads = _pr_heads(pr)
    # R3-7a (Copilot review round 3): only the line-anchored
    # `Gate <n>: PASS` verdict at the comment start counts — the old
    # substring rule ("PASS" in body[:200]) green-lit refusal prose
    # bound to the head sha ("Gate did not PASS" + sha). The comment
    # format contract (anchored verdict line 1, head sha last line,
    # no anchored FAIL line retracting the pass) lives in
    # gate_verdict.py — this script and the test suite share it.
    passed = [c for c in comments if verdict_of(c["body"]) == "PASS"]
    for c in reversed(passed):
        for line in reversed(c["body"].strip().splitlines()[-3:]):
            sha = line.strip().lstrip("`").rstrip("`").strip()
            if len(sha) >= 7 and all(ch in "0123456789abcdef" for ch in sha.lower()):
                if any(h.startswith(sha.lower()) for h in heads):
                    print(f"gate verdict: comment {c['id']} binds to head {sha[:8]}")
                    return "GREEN"
                break  # bound to an older head — keep looking
    return ""


def _pr_heads(pr: int) -> list[str]:
    """The PR's head sha — gate verdicts bind to exactly that commit."""
    data = _get(f"{API}/repos/{REPO}/pulls/{pr}")
    if isinstance(data, dict):
        sha = str(data.get("head", {}).get("sha") or "")
        if sha:
            return [sha]
    return []


def _pr_files(pr: int) -> list[dict]:
    data = _get(f"{API}/repos/{REPO}/pulls/{pr}/files")
    assert isinstance(data, list)
    return data


_MARKDOWN_SUFFIXES = (".md",)


def docs_only_shortcut(pr: int) -> bool:
    """2026-12-14 rules update — markdown-only PRs take the short merge
    path. A PR touching only markdown ships no code surface: scan,
    gitleaks and the test suite run as sibling jobs on the same head, so
    waiting for the anchored review verdict would only ritualize the
    merge. The full verdict contract stays for anything that ships code
    (and for copilot MODE, which reviews prose, too)."""
    if MODE != "gate":
        return False
    files = _pr_files(pr)
    if not files:
        return False
    return all(
        str(f.get("filename", "")).lower().endswith(_MARKDOWN_SUFFIXES) for f in files
    )


def main() -> int:
    if not PR:
        print("no PR number (push event) — gate applies to PRs only, skipping")
        return 0
    pr = int(PR)
    if docs_only_shortcut(pr):
        print(
            "review-gate: docs-only PR — short path GREEN (scan/gitleaks/tests still bind)"
        )
        return 0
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
            print(
                f"review-gate: no verdict within {DEADLINE_S // 60} min (mode={MODE}) — merge blocked"
            )
            return 1
        time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())
