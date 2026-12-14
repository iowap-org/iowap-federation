"""Docs-only PRs take the short merge path (2026-12-14 rules update).

The anchored `Gate <n>: PASS` review contract exists for anything that
ships code. A PR touching only markdown has no code surface: scan,
gitleaks and the test suite run as sibling jobs on the same head, so the
review-gate job green-lights immediately instead of waiting for a verdict
comment that would only ritualize the merge.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

_GATE_SCRIPTS = Path(__file__).resolve().parents[1] / ".github" / "scripts"


def _load_gate_module(name: str) -> Any:
    """Import a ``.github/scripts`` module by path (stdlib-only parsers)."""
    import importlib.util

    scripts = str(_GATE_SCRIPTS)
    if scripts not in sys.path:  # review_gate imports its parser sibling
        sys.path.insert(0, scripts)
    spec = importlib.util.spec_from_file_location(name, _GATE_SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fresh_gate(monkeypatch: pytest.MonkeyPatch, mode: str = "gate") -> Any:
    monkeypatch.setenv("GITHUB_REPOSITORY", "iowap-org/iowap-node")
    monkeypatch.setenv("GITHUB_TOKEN", "docs-only-unit-token")
    monkeypatch.setenv("REVIEW_MODE", mode)
    return _load_gate_module("review_gate")


def test_gate_short_path_green_for_markdown_only_prs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A markdown-only PR green-lights WITHOUT polling review comments —
    the verdict contract must not be exercised at all."""
    rg = _fresh_gate(monkeypatch)
    monkeypatch.setattr(
        rg,
        "_pr_files",
        lambda pr: [{"filename": "README.md"}, {"filename": "docs/federation.md"}],
    )

    def _must_not_poll(pr: int) -> list[dict[str, Any]]:
        raise AssertionError("docs-only PR must not wait for verdict comments")

    monkeypatch.setattr(rg, "_issue_comments", _must_not_poll)
    assert rg.docs_only_shortcut(3) is True


def test_gate_short_path_refuses_code_files(monkeypatch: pytest.MonkeyPatch) -> None:
    """One code file (or a binary asset) in the files list = full contract."""
    rg = _fresh_gate(monkeypatch)
    for files in (
        [{"filename": "README.md"}, {"filename": "federation/crypto.py"}],
        [{"filename": "docs/federation.md"}, {"filename": "arch.png"}],
    ):
        monkeypatch.setattr(rg, "_pr_files", lambda pr, _f=files: _f)
        assert rg.docs_only_shortcut(3) is False


def test_gate_short_path_gives_an_empty_files_list_no_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty files payload is not evidence of docs-only — never
    green-light on absent evidence."""
    rg = _fresh_gate(monkeypatch)
    monkeypatch.setattr(rg, "_pr_files", lambda pr: [])
    assert rg.docs_only_shortcut(3) is False


def test_main_short_path_is_gate_mode_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fast path belongs to the orchestrator gate mode; a copilot-mode
    review still runs its own contract (docs can be refused, too)."""
    rg = _fresh_gate(monkeypatch, mode="gate")
    monkeypatch.setenv("PR_NUMBER", "3")
    monkeypatch.setattr(rg, "_pr_files", lambda pr: [{"filename": "README.md"}])
    assert rg.main() == 0

    rg2 = _fresh_gate(monkeypatch, mode="copilot")
    monkeypatch.setenv("PR_NUMBER", "3")
    monkeypatch.setattr(rg2, "_pr_files", lambda pr: [{"filename": "README.md"}])
    called: list[int] = []

    def _reviews(pr: int) -> list[dict[str, Any]]:
        called.append(pr)
        return []  # no copilot verdicts (yet)

    monkeypatch.setattr(rg2, "_reviews", _reviews)
    monkeypatch.setattr(rg2, "time", _FakeTime())
    assert rg2.main() == 1  # empty copilot verdict at an already-past deadline
    assert called == [3]  # the copilot contract was EXERCISED — no fast path


class _FakeTime:
    """time module stub: first call anchors the deadline, later calls are
    past it — the gate's wait loop exits on its next deadline check."""

    def __init__(self) -> None:
        self._calls = 0

    def time(self) -> float:
        self._calls += 1
        return 0.0 if self._calls == 1 else 10.0**9

    @staticmethod
    def sleep(seconds: int) -> None:  # noqa: A003 - mirrors time.sleep
        _ = seconds


def test_main_short_path_uses_pr_number_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fast path still requires a PR number (push events skip, as
    before) — the shortcut must not bypass that guard."""
    rg = _fresh_gate(monkeypatch)
    monkeypatch.delenv("PR_NUMBER", raising=False)
    assert rg.main() == 0
