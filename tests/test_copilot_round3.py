"""Copilot review round 3 (Issue #6, Welle 3-A): repro-first tests.

Every test name carries its finding id. Findings triaged 2026-12-14:

* R3-1 — the identity binding is ATTACHED-only. ``pairings_by_fingerprint``
  filtered no state, so a pending row (an unapproved hello under a NEW
  cluster name, carrying the sender's own keys) attributed envelopes to a
  cluster the peer was never approved for. The gate: the exchange
  attribution and the daemon's correlation binding run attached-only and
  the pending row is rejected — no catalog write, no binding.
* R3-2 — the inbox shed spares unprocessed ACKed files. The rotation shed
  grace-old files before the drain had processed them (the replay guard
  rejects the sender's re-transmissions — shed work is lost work). The
  drain now writes a ``.processed`` sidecar when it consumes/decides a
  file; the rotation sheds only marked (grace-old) candidates, and an
  unprocessed backlog stays in the cap accounting (429, never a shed).
* R3-3 — the result return consumes the correlation ONLY after a real
  write. ``_write_result_file`` returns ``None`` when the route/transport
  or its outbox is missing — the caller consumed the correlation anyway
  and the delivery was lost. ``None`` now defers the ship: the
  correlation stays open and the next cycle retries.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.index import MetadataIndex
from tests.test_federation_node import (
    FakeRelayClient,
    FakeTransport,
    _write_transport_inbox,
    make_routed_daemon,
    register,
)

_FP = "aabbccdd"  # the verified sender fingerprint every row shares


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch):
    """Redirect federation paths into tmp_path (tests never touch ~/.relay)."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


def _b_config(tmp_path: Path) -> NodeConfig:
    """The executor node's config: one recipient (the origin) on http."""
    return NodeConfig(
        node_name="fed-b",
        recipients=[
            Recipient(
                id="fed-a",
                age_recipient="",
                routes=("http~https://fed-a:8790",),
            )
        ],
        offer=[{"capability": "image.gen", "name": "image.gen", "fed": True}],
    )


def _forward_env(message_id: str, stage: str) -> dict[str, Any]:
    """A task forward the ORIGIN (fed-a) sent to node B."""
    return {
        "message_id": message_id,
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": stage,
        "created_at": "2026-12-14T12:00:00+00:00",
        "payload": {"prompt": "draw a cat"},
        "_origin": {"peer": "fed-a", "stage_id": stage, "task_id": "tk-1"},
    }


# --------------------------------------------------------------------- #
# R3-1 — attached-only identity binding
# --------------------------------------------------------------------- #


def _seed_states(idx: MetadataIndex, *, states: dict[str, str]) -> None:
    """One fingerprint bound to several cluster names in several states."""
    for cluster, state in states.items():
        idx.upsert_pairing(
            transport="http",
            cluster_id=cluster,
            fingerprint=_FP,
            state=state,
            route=f"http~https://{cluster}:8790",
            direction="inbound",
        )


def test_r3_1_pairings_by_fingerprint_defaults_to_attached_only(
    tmp_path: Path,
) -> None:
    """The binding view must exclude pending/denied rows by default; the
    explicit ``require_attached=False`` escape hatch still sees them."""
    _attach_index = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        _attach_index,
        states={"fed-a": "attached", "fed-new": "pending", "fed-old": "denied"},
    )
    bound = [
        r["cluster_id"]
        for r in _attach_index.pairings_by_fingerprint(_FP)
    ]
    assert bound == ["fed-a"]
    everything = [
        r["cluster_id"]
        for r in
        _attach_index.pairings_by_fingerprint(_FP, require_attached=False)
    ]
    assert sorted(everything) == ["fed-a", "fed-new", "fed-old"]


def test_r3_1_pending_row_does_not_attribute_the_exchange(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The Copilot scenario: attached peer A registered an unapproved hello
    under a NEW cluster name (the pending row with its own keys) and then
    claims that NEW cluster in a exchange — the gate rejects: no catalog
    write, and the state the row is in decides, not just the fingerprint."""
    from federation.exchange import EXCHANGE_TYPE, ExchangeManager

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        idx, states={"fed-a": "attached", "fed-clone": "pending"}
    )
    env: dict[str, Any] = {
        "message_id": "ex-1",
        "type": EXCHANGE_TYPE,
        "direction": EXCHANGE_TYPE,
        "capability": "",
        "created_at": "2026-12-14T12:00:00+00:00",
        "payload": {
            "cluster_id": "fed-clone",
            "offers": [
                {"capability": "cap-hijack", "input_schema": {}, "fed": True}
            ],
            "subscriptions": [],
            "routes": ["http~https://fed-clone:9999"],
        },
        "route": "http~https://fed-b:8790",
        "_origin": {"peer": "fed-clone"},
        # the VERIFIED sender fingerprint (the listener/decrypt stamp)
        "_sender_fp": _FP,
    }
    exchange = ExchangeManager(cluster_id="fed-b", index=idx)
    with caplog.at_level(logging.INFO):
        assert exchange.process_exchange(env) == "rejected"
    # the claimed catalog was never written — the pending row attributes nothing
    assert idx.exchange_state("fed-clone") is None
    assert idx.remote_offers("fed-clone") == []
    assert any("MESSAGE_REJECTED" in r.message for r in caplog.records)
    # control: the SAME fingerprint claiming its ATTACHED cluster applies
    env["payload"]["cluster_id"] = "fed-a"
    env["_origin"]["peer"] = "fed-a"
    assert exchange.process_exchange(env) == "exchange"


def test_r3_1_pending_row_never_completes_a_correlation_claim(
    tmp_path: Path,
) -> None:
    """The daemon's correlation binding (B1) is attached-only: a claim to a
    pending (or denied) cluster name carries no attribution."""
    from types import SimpleNamespace

    import federation.federation_node as fn

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        idx,
        states={"fed-a": "attached", "fed-new": "pending", "fed-old": "denied"},
    )
    fake = SimpleNamespace(index=idx)
    for peer, expect in (
        ("fed-a", "fed-a"),  # the attached control still attributes
        ("fed-new", ""),  # a pending row binds nothing
        ("fed-old", ""),  # a denied row binds nothing either
    ):
        env = {"_origin": {"peer": peer}, "_sender_fp": _FP}
        assert (
            fn.FederationDaemon._correlation_scope(fake, None, env) == expect
        )


# --------------------------------------------------------------------- #
# R3-2 — the inbox shed spares unprocessed ACKed files
# --------------------------------------------------------------------- #


def test_r3_2_rotate_inbox_refuses_to_shed_unprocessed_acked_backlog(
    tmp_path: Path,
) -> None:
    """Cap-saturated inbox, all excess files grace-old but UNPROCESSED (no
    drain marker): the rotation must still refuse with 429 — an ACKed
    unprocessed file keeps its processing promise, nothing is deleted."""
    from federation.listener import _rotate_inbox

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    old = time.time() - 700  # past any default grace
    for i in range(3):
        p = inbox / f"m-{i}.json"
        p.write_text('{"message_id": "acked"}')
        os.utime(p, (old, old))
    with pytest.raises(HTTPException) as excinfo:
        _rotate_inbox(inbox, 2, grace_seconds=600.0, now=time.time())
    assert excinfo.value.status_code == 429
    assert sorted(p.name for p in inbox.glob("*.json")) == [
        "m-0.json",
        "m-1.json",
        "m-2.json",
    ]


def test_r3_2_drain_marks_processed_files_and_rotation_spares_the_rest(
    isolated_fs, tmp_path: Path
) -> None:
    """The drain writes the processed marker for every file it DECIDED on
    (kept skips included); the next overflow sheds exactly the marked,
    grace-old candidates — a fresh unprocessed file stays."""
    from federation.ack import inbox_file_processed, inbox_file_processed_mark

    d = make_routed_daemon(
        FakeRelayClient(), _b_config(isolated_fs), isolated_fs, FakeTransport()
    )
    # two decided-skip files the drain KEEPS (unreadable / no message_id):
    junk = tmp_path / "junk.json"
    junk.write_text("not-json")
    no_id = tmp_path / "no-id.json"
    no_id.write_text('{"payload": {"gone": true}}')
    fresh = tmp_path / "fresh-acked.json"
    fresh.write_text('{"message_id": "fresh-acked"}')
    assert d._process_inbox_file(None, junk) == "skipped"
    assert d._process_inbox_file(None, no_id) == "skipped"
    assert junk.exists() and inbox_file_processed(junk)
    assert no_id.exists() and inbox_file_processed(no_id)
    assert not inbox_file_processed(fresh)  # unprocessed: never marked

    old = time.time() - 700
    for p in (junk, no_id):
        os.utime(p, (old, old))
    # cap 1 with three files: excess 2 → the two marked grace-old files
    # are shed, the marker sidecars go with them, the fresh file stays.
    from federation.listener import _rotate_inbox

    assert _rotate_inbox(tmp_path, 1, grace_seconds=600.0, now=time.time()) == 2
    assert not junk.exists() and not inbox_file_processed_mark(junk).exists()
    assert not no_id.exists()
    assert fresh.exists()


def test_r3_2_consumed_decisions_leave_no_marked_residue(
    isolated_fs, tmp_path: Path
) -> None:
    """Terminal consumption (submitted + the duplicate re-delivery) removes
    the file AND its marker — the rotation sees no phantom residue."""
    from federation.ack import inbox_file_processed

    d = make_routed_daemon(
        FakeRelayClient(), _b_config(isolated_fs), isolated_fs, FakeTransport()
    )
    f1 = _write_transport_inbox(
        "http", isolated_fs, _forward_env("m-r2-1", "st-r2-1")
    )
    assert d._process_inbox_file(None, f1) == "submitted"
    assert not f1.exists() and not inbox_file_processed(f1)
    # the sender's re-transmission of the SAME message lands at a new path
    f2 = _write_transport_inbox(
        "http", isolated_fs, _forward_env("m-r2-1", "st-r2-1")
    )
    assert d._process_inbox_file(None, f2) == "duplicate"
    assert not f2.exists() and not inbox_file_processed(f2)


class PollClient(FakeRelayClient):
    """FakeRelayClient with pollable task views + a completion flip."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.task_views: dict[str, dict[str, Any]] = {}

    def submit_simple_task(
        self,
        capability: str,
        payload: dict[str, Any],
        *,
        name: str = "",
        priority: int = 0,
        owner_node_id: str | None = None,
    ) -> dict[str, Any]:
        response = super().submit_simple_task(
            capability, payload, name=name, priority=priority,
            owner_node_id=owner_node_id,
        )
        task_id = str(response.get("task_id") or "")
        if task_id:
            self.task_views.setdefault(
                task_id,
                {
                    "task": {"task_id": task_id, "status": "pending"},
                    "stages": [
                        {
                            "stage_id": "local-s%s" % len(self.submit_calls),
                            "status": "pending",
                            "result": None,
                        }
                    ],
                },
            )
        return {"task_id": task_id, "stage_id": "local-s1"}

    def get_task(self, task_id: str) -> dict[str, Any]:
        self.get_task_calls.append(task_id)
        return self.task_views.get(task_id) or {
            "error": "not found",
            "task_id": task_id,
        }

    def complete_local(
        self, task_id: str, stage_id: str, result: dict[str, Any]
    ) -> None:
        """Flip the task view to completed (the executor finished)."""
        self.task_views[task_id] = {
            "task": {"task_id": task_id, "status": "completed"},
            "stages": [
                {
                    "stage_id": stage_id,
                    "status": "completed",
                    "result": dict(result),
                }
            ],
        }


# --------------------------------------------------------------------- #
# R3-3 — result return consumes only after a real write
# --------------------------------------------------------------------- #


def test_r3_3_result_return_without_a_write_keeps_the_correlation_open(
    isolated_fs, tmp_path: Path
) -> None:
    """No registered transport → ``_write_result_file`` returns None → the
    correlation stays open across N cycles; with the route restored the
    next cycle ships and consumes."""
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    register(isolated_fs, "http")
    client = PollClient()
    d = make_routed_daemon(
        client, _b_config(isolated_fs), isolated_fs, FakeTransport(), index=idx
    )
    f = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-1", "st-10")
    )
    assert d._process_inbox_file(None, f) == "submitted"
    assert len(idx.list_open_result_returns()) == 1
    outbox = isolated_fs / "federation" / "outbox" / "http"
    # the executor finished, but the delivery channel is gone for now
    client.complete_local("local-1", "local-s1", {"answer": "a cat, drawn"})
    d.registry.unregister("http")
    for _ in range(3):
        assert d._result_return_cycle() == 0
    assert len(idx.list_open_result_returns()) == 1  # the promise stays open
    assert not list(outbox.rglob("*.json"))
    assert d.results_sent == 0

    # the transport comes back → the next cycle ships for real
    d.registry.reconcile()
    assert d._result_return_cycle() == 1
    (result_file,) = list(outbox.rglob("*.json"))
    assert json.loads(result_file.read_text())["remote_task_id"] == "st-10"
    assert idx.list_open_result_returns() == []
    assert d.results_sent == 1
