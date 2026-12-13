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
* R3-4 — the mirror's in-flight reservations are PERSISTENT and the
  result-return's terminal states release. The parallel-slot counter
  was memory-only (a daemon restart reset it while the tasks it
  reserved still ran → over-admission), and a relay task that FAILED
  (or vanished) never completed its stage: the slot leaked forever.
  The counter now rides the node_level ``state.db``
  (``fairuse_inflight``, loaded on construction, written through on
  claim/release), and the completion poll releases + consumes on the
  terminal statuses (``failed``/``error``) and on a missing task, with
  an audit line.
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
    make_daemon,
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


# --------------------------------------------------------------------- #
# R3-4 — persistent in-flight reservations + terminal-state release
# --------------------------------------------------------------------- #


class FailingPollClient(PollClient):
    """PollClient whose correlated relay task can TERMINATE in place."""

    def fail_local(self, task_id: str, stage_id: str) -> None:
        """Flip the task view to failed (the mirror task died)."""
        self.task_views[task_id] = {
            "task": {"task_id": task_id, "status": "failed"},
            "stages": [
                {"stage_id": stage_id, "status": "failed", "result": None}
            ],
        }

    def drop_local(self, task_id: str) -> None:
        """Make the relay forget the task (cleaned up before completion)."""
        self.task_views.pop(task_id, None)


def _daemon_with_poll_client(
    isolated_fs: Path, tmp_path: Path, client: PollClient
):
    """The round-3 executor harness: a routed daemon with an index."""
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    register(isolated_fs, "http")
    d = make_routed_daemon(
        client, _b_config(isolated_fs), isolated_fs, FakeTransport(), index=idx
    )
    return d, idx


def test_r3_4_fairuse_inflight_persists_across_a_restart(tmp_path: Path) -> None:
    """R3-4 (1): the mirror's in-flight reservations live in the node_level
    state.db — a daemon restart loads the persisted stand instead of the
    reset (memory-only) one, so the restart cannot over-admit past the
    parallel cap while the tasks it reserved still run."""
    from federation.fairuse import FairUseRegistry, REASON_PARALLEL

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    registry = FairUseRegistry(counters=idx)
    policy = registry.for_cap("fed-a", "image.gen")
    assert policy is not None
    assert policy.claim_reasoned()[0]
    assert policy.claim_reasoned()[0]
    assert policy.in_flight == 2

    # the restart: a fresh registry over the same store loads the stand
    reborn_idx = MetadataIndex(tmp_path / "state" / "state.db")
    reborn = FairUseRegistry(counters=reborn_idx)
    reborn_policy = reborn.for_cap("fed-a", "image.gen")
    assert reborn_policy is not None
    assert reborn_policy.in_flight == 2
    assert reborn_policy.block_reason() == REASON_PARALLEL

    # a release persists its_delta the same way
    reborn_policy.release()
    assert reborn_policy.in_flight == 1
    assert idx.fairuse_inflight_count("fed-a", "image.gen") == 1


def test_r3_4_failed_task_releases_the_mirror_slot_and_frees_the_next_submit(
    isolated_fs, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R3-4 (2): a relay task that FAILED terminates the stage scope — the
    mirror's in-flight slot is released (the persisted stand follows), the
    correlation is consumed, and the next submit from the same sender
    ADMITS again instead of queueing behind a dead slot forever."""
    client = FailingPollClient()
    d, idx = _daemon_with_poll_client(isolated_fs, tmp_path, client)
    fwd = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r4-1", "st-r4-1")
    )
    assert d._process_inbox_file(None, fwd) == "submitted"
    policy = d.fairuse.for_cap("fed-a", "image.gen")
    assert policy is not None
    assert policy.in_flight == 1  # the admission reserved the slot
    assert len(idx.list_open_result_returns()) == 1

    client.fail_local("local-1", "local-s1")
    with caplog.at_level(logging.WARNING):
        assert d._result_return_cycle() == 0
    assert idx.list_open_result_returns() == []  # the stage scope ended
    assert policy.in_flight == 0  # the slot is free (in memory AND on disk)
    assert idx.fairuse_inflight_count("fed-a", "image.gen") == 0
    assert any(
        "RESULT_RETURN_ABANDONED" in r.message for r in caplog.records
    )

    # the next submit from the same sender ADMITS (not held by the cap)
    fwd2 = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r4-2", "st-r4-2")
    )
    assert d._process_inbox_file(None, fwd2) == "submitted"


def test_r3_4_missing_task_releases_and_audits(
    isolated_fs, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R3-4 (2, coverage): a task the RELAY no longer knows (404/removed —
    the error view) is terminal too: the slot releases (with an audit log)
    and the correlation is consumed instead of polling a ghost forever."""

    class GhostPollClient(PollClient):
        def get_task(self, task_id: str) -> dict[str, Any]:
            # the missing-task shape the relay answers for unknown ids
            self.get_task_calls.append(task_id)
            return {"error": "not found", "task_id": task_id}

    client = GhostPollClient()
    d, idx = _daemon_with_poll_client(isolated_fs, tmp_path, client)
    fwd = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r4-3", "st-r4-3")
    )
    assert d._process_inbox_file(None, fwd) == "submitted"
    policy = d.fairuse.for_cap("fed-a", "image.gen")
    assert policy is not None
    assert policy.in_flight == 1
    assert len(idx.list_open_result_returns()) == 1

    with caplog.at_level(logging.WARNING):
        assert d._result_return_cycle() == 0
    assert idx.list_open_result_returns() == []
    assert policy.in_flight == 0
    assert "RESULT_RETURN_ABANDONED" in caplog.text


def test_r3_4_relay_down_still_stays_open(
    isolated_fs, tmp_path: Path
) -> None:
    """The CONTROL: a transport-LEVEL failure (the relay unreachable — an
    exception, no error view) is NOT terminal: the correlation stays open
    for the next cycle and the slot stays reserved."""

    class DownClient(PollClient):
        def get_task(self, task_id: str) -> dict[str, Any]:
            self.get_task_calls.append(task_id)
            raise RuntimeError("relay down")

    client = DownClient()
    d, idx = _daemon_with_poll_client(isolated_fs, tmp_path, client)
    fwd = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r4-4", "st-r4-4")
    )
    assert d._process_inbox_file(None, fwd) == "submitted"
    policy = d.fairuse.for_cap("fed-a", "image.gen")
    assert policy is not None
    assert d._result_return_cycle() == 0
    assert len(idx.list_open_result_returns()) == 1
    assert policy.in_flight == 1


# --------------------------------------------------------------------- #
# R3-5 — routed polling: sanitize + route-scope + populate + tokenless
# --------------------------------------------------------------------- #


class _RegTransport(FakeTransport):
    """A FakeTransport with the R3-5 poll-registration surface."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        # id → the bound route (None = the legacy flat form)
        self.pending_ids: dict[str, str | None] = {}

    def register_pending_ids(self, mapping: dict[str, str | None]) -> None:
        self.pending_ids = {**self.pending_ids, **mapping}


def test_r3_5_poll_rejects_remote_controlled_message_ids(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R3-5 (a): the body's ``message_id`` is REMOTE-controlled — an id
    outside the admitted message-id class (no leading dot, no separator, no
    traversal, ≤128 chars) is rejected BEFORE any write: no file, a warning,
    ``[]`` from the sync cycle, never a crash."""
    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    served: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        mid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(
            200, json={"message_id": served.get("id", mid), "payload": {}}
        )

    t._mock_transport = httpx.MockTransport(handler)
    t.connect("https://peer.example", "tok")
    for evil in ("../../etc/evil", "/abs", "a/b", ".leading", "sp ace", "x/y/../z"):
        served["id"] = evil
        t.pending_ids = {"probe"}
        inbox2 = tmp_path / f"inbox-{abs(hash(evil))}"
        with caplog.at_level(logging.WARNING):
            assert t.sync_inbox(inbox2) == []
        assert inbox2.is_dir() and list(inbox2.rglob("*")) == []
        assert not (tmp_path / "etc" / "evil.json").exists()
        assert not (tmp_path / "abs.json").exists()
        assert "RESULT_POLL" in caplog.text
    t.close()


def test_r3_5_poll_writes_the_fallback_mid_only_when_safe(tmp_path: Path) -> None:
    """R3-5 (a): the fallback (no ``message_id`` in the body) writes OUR
    own sanitized polled id — the contract T-095 had (unchanged behavior)."""
    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"payload": {"r": 1}})

    t._mock_transport = httpx.MockTransport(handler)
    t.connect("https://peer.example", "tok")
    t.pending_ids = {"probe"}
    inbox = tmp_path / "inbox"
    assert t.sync_inbox(inbox) == ["probe"]
    assert (inbox / "probe.json").exists()
    t.close()


def test_r3_5_poll_never_requests_an_unsafe_pending_id(tmp_path: Path) -> None:
    """R3-5 (a): a pending id outside the admitted class never reaches the
    wire (our ids are self-generated — the sanitize asserts it anyway)."""
    import httpx

    from federation.transports.http_transport import HttpTransport

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/fed/v1/discover":
            return httpx.Response(200, json=[])  # connect()'s own probe
        raise AssertionError(f"a poll went out with the unsafe id: {request.url}")

    t = HttpTransport({})
    t._mock_transport = httpx.MockTransport(handler)
    t.connect("https://peer.example", "tok")
    t.pending_ids = {"../weird"}
    inbox = tmp_path / "inbox"
    assert t.sync_inbox(inbox) == []
    assert list(inbox.rglob("*")) == []
    t.close()


def test_r3_5_route_bound_pending_ids_poll_only_their_route(tmp_path: Path) -> None:
    """R3-5 (b): a route-bound poll id is pulled through EXACTLY its own
    route's client — a second configured route never polls foreign ids."""
    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.route_config = {
        "http~https://ra": ("https://ra:8791", "ta"),
        "http~https://rb": ("https://rb:8791", "tb"),
    }
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url.host))
        return httpx.Response(404)

    t._mock_transport = httpx.MockTransport(handler)
    t.pending_ids = {"mine-a": "http~https://ra", "mine-b": "http~https://rb"}
    assert t.sync_inbox(tmp_path / "inbox") == []
    assert sorted(calls) == ["ra", "rb"]  # both pulled, never crossed


def test_r3_5_flat_pending_ids_keep_polling_every_route(tmp_path: Path) -> None:
    """R3-5 (b) compat: the legacy flat form (a set) keeps the pre-R3-5
    every-configured-route pull (the round-2 A3 contract stays green)."""
    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.route_config = {
        "http~https://ra": ("https://ra:8791", "ta"),
        "http~https://rb": ("https://rb:8791", "tb"),
    }
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url.host))
        return httpx.Response(404)

    t._mock_transport = httpx.MockTransport(handler)
    t.pending_ids = {"res-flat"}
    t.sync_inbox(tmp_path / "inbox")
    assert sorted(calls) == ["ra", "rb"]


def test_r3_5_submit_registers_the_result_poll_on_the_origins_transport(
    isolated_fs, tmp_path: Path
) -> None:
    """R3-5 (c): the submit's poll registration — after the C1 correlation
    the daemon has registered the origin's stage id on ITS channel's
    transport (no manual ``pending_ids`` setup anywhere)."""
    client = PollClient()
    transport = _RegTransport()
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    register(isolated_fs, "http")
    d = make_routed_daemon(
        client, _b_config(isolated_fs), isolated_fs, transport, index=idx
    )
    fwd = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r5c-1", "st-r5c-1")
    )
    assert d._process_inbox_file(None, fwd) == "submitted"
    assert transport.pending_ids.get("st-r5c-1") == "http~https://fed-a:8790"


def test_r3_5_refresh_result_polls_follows_the_open_correlations(
    isolated_fs, tmp_path: Path
) -> None:
    """R3-5 (c): the per-cycle poll list IS the index's open result-return
    rows — consumed rows drop out, open ones stay, every cycle."""
    client = PollClient()
    transport = _RegTransport()
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    register(isolated_fs, "http")
    d = make_routed_daemon(
        client, _b_config(isolated_fs), isolated_fs, transport, index=idx
    )
    f1 = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r5c-2", "st-r5c-2")
    )
    f2 = _write_transport_inbox(
        "http", isolated_fs, _forward_env("fwd-r5c-3", "st-r5c-3")
    )
    assert d._process_inbox_file(None, f1) == "submitted"
    assert d._process_inbox_file(None, f2) == "submitted"
    d._refresh_result_polls()
    assert transport.pending_ids == {
        "st-r5c-2": "http~https://fed-a:8790",
        "st-r5c-3": "http~https://fed-a:8790",
    }

    # one task completes + ships → its correlation is consumed → the
    # NEXT refresh drops its poll id; the still-open one stays
    client.complete_local("local-1", "local-s1", {"answer": "ok"})
    assert d._result_return_cycle() == 1
    d._refresh_result_polls()
    assert transport.pending_ids == {"st-r5c-3": "http~https://fed-a:8790"}


def test_r3_5_sync_inbox_tokenless_is_quiet(tmp_path: Path) -> None:
    """R3-5 (d): the EMPTY route map (every route tokenless) never builds a
    client and answers ``[]``; an empty poll list answers ``[]`` in BOTH
    modes — the unconnected legacy transport is never touched for nothing."""
    from federation.transports.http_transport import HttpTransport

    # the empty route map with a bound id: no client build, no raise
    t = HttpTransport({})
    t.route_config = {}
    t.pending_ids = {"s": "http~https://x"}
    assert t.sync_inbox(tmp_path / "inbox") == []
    assert t._routed_clients == {}
    # empty poll list, routed mode: quiet []
    t2 = HttpTransport({})
    t2.route_config = {"http~https://ra": ("https://ra:8791", "ta")}
    t2.pending_ids = set()
    assert t2.sync_inbox(tmp_path / "inbox") == []
    # empty poll list, LEGACY unconnected: quiet [] (no RuntimeError)
    t3 = HttpTransport({})
    t3.pending_ids = set()
    assert t3.sync_inbox(tmp_path / "inbox") == []


def test_r3_5_tokenless_daemon_keeps_an_empty_route_map(
    isolated_fs, tmp_path: Path
) -> None:
    """R3-5 (d): a recipient without a token leaves the transport with an
    EMPTY route map — which stays ROUTED (not collapsed to a legacy None):
    the sync cycle answers quietly instead of crashing the cycle."""
    from federation.transports.http_transport import HttpTransport

    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", age_recipient="", routes=("http~https://fed-b:8791",))
        ],
        offer=[{"capability": "image.gen", "name": "image.gen", "fed": True}],
    )

    def factory(manifest: Any) -> HttpTransport:
        return HttpTransport({})

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    register(isolated_fs, "http")
    d = make_daemon(
        FakeRelayClient(), cfg, isolated_fs, transport_factory=factory, index=idx
    )
    d.registry.reconcile()
    assert d._sync_one_transport(d.registry.transports["http"]) == {
        "sent": [],
        "received": [],
    }
    t = d._transports["http"]
    assert getattr(t, "route_config") == {}  # the None-gate: { } stays routed


# ---------------------------------------------------------------------------
# R3-7a — the merge gate trusts only the anchored `Gate <n>: PASS` verdict
# ---------------------------------------------------------------------------

_GATE_SCRIPTS = Path(__file__).resolve().parents[1] / ".github" / "scripts"


def _load_gate_module(name: str) -> Any:
    """Import a ``.github/scripts`` module by path (stdlib-only parsers)."""
    import importlib.util
    import sys

    scripts = str(_GATE_SCRIPTS)
    if scripts not in sys.path:  # review_gate imports its parser sibling
        sys.path.insert(0, scripts)
    spec = importlib.util.spec_from_file_location(name, _GATE_SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_r3_7_gate_verdict_of_reads_the_anchored_line_only() -> None:
    """R3-7a: the comment-format contract (the orchestrator's gate
    comment: first non-empty line = ``Gate <n>: PASS`` or ``Gate <n>:
    FAIL``, the last line the checked head sha) — ONLY the anchored
    first line is a verdict. A ``PASS`` mention further down or in
    prose that is not the anchored line is not."""
    verdict_of = _load_gate_module("gate_verdict").verdict_of
    sha = "aaaabbbbccccdddd1111"
    assert verdict_of(f"Gate 4: PASS\nfindings 1–3 resolved\n{sha}") == "PASS"
    assert verdict_of(f"Gate 4: FAIL (finding 2)\n{sha}") == "FAIL"
    # no anchored verdict line → no verdict (never a pass)
    assert verdict_of("") is None
    assert verdict_of("plain findings note") is None
    assert verdict_of(f"a note about Gate 4: PASS prose\n{sha}") is None
    assert verdict_of(f"Gate 4 passed ✓\n{sha}") is None


def test_r3_7_gate_verdict_of_denies_the_refusal_shapes() -> None:
    """R3-7a: the old substring rule (``PASS`` in body[:200]) green-lit
    refusal prose bound to the head sha — ``Gate did not PASS`` + sha
    opened the merge. Every refusal-prefaced ``PASS`` (did not / not /
    no longer / FAIL) reads as no- verdict, an anchored ``Gate <n>:
    FAIL`` line anywhere in the same comment retracts a passing first
    line, and a denial quoted under a real PASS head line is not a
    pass either."""
    verdict_of = _load_gate_module("gate_verdict").verdict_of
    sha = "aaaabbbbccccdddd1111"
    for body in (
        f"Gate did not PASS — finding 2\n{sha}",
        f"Gate 4 did not PASS\n{sha}",
        f"Gate 4 not PASS yet\n{sha}",
        f"Gate 4 no longer PASS\n{sha}",
        f"Gate 4: FAIL — the report claimed PASS\n{sha}",
    ):
        assert verdict_of(body) != "PASS", body
    # denial quoted INSIDE the head of a pass-shaped comment: no pass
    assert (
        verdict_of(
            f"Gate 4: PASS\n(the earlier run said the gate did not PASS)\n{sha}"
        )
        is None
    )
    # an anchored FAIL line anywhere in the comment retracts the pass
    assert (
        verdict_of(f"Gate 4: PASS\n...\nGate 4: FAIL (reopened)\n{sha}") == "FAIL"
    )


def test_r3_7_gate_script_verdict_binds_the_exact_comment_at_the_head(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-7a: the script's ``verdict()`` opens GREEN only for a comment
    whose anchored verdict line is a ``Gate <n>: PASS`` AND whose last
    line binds the PR's current head sha. The ``Gate did not PASS`` +
    sha shape (the reported false positive) and a stale sha stay shut."""
    import os as _os

    _os.environ.setdefault("GITHUB_REPOSITORY", "iowap-org/iowap-node")
    _os.environ.setdefault("GITHUB_TOKEN", "r3-7-unit-token")
    rg = _load_gate_module("review_gate")
    head = "aaaabbbbccccdddd1111"

    def comments(pr: int) -> list[dict[str, Any]]:
        return [
            {"id": 1, "body": f"Gate 4: PASS\nfindings 1–2 resolved\n{head}"},
            {"id": 2, "body": f"Gate did not PASS — finding 3\n{head}"},
            {"id": 3, "body": "Gate 4: PASS\nfindings resolved\n9999888877776666"},
            {"id": 4, "body": f"Gate 4: PASS\n...\nGate 4: FAIL (reopened)\n{head}"},
        ]

    monkeypatch.setattr(rg, "_issue_comments", comments)
    monkeypatch.setattr(rg, "_pr_heads", lambda pr: [head])
    assert rg.verdict(3) == "GREEN"  # comment 1: anchored PASS + head sha
    for cid in (2, 3, 4):  # denial prose, stale sha, FAIL retraction

        def only(pr: int) -> list[dict[str, Any]]:
            return [c for c in comments(pr) if c["id"] == cid]

        monkeypatch.setattr(rg, "_issue_comments", only)
        assert rg.verdict(3) == "", cid


# ---------------------------------------------------------------------------
# R3-6 — the clean first boot: dict mode without peering, refuse with it
# ---------------------------------------------------------------------------
def test_r3_6_clean_first_boot_without_peering_boots_dict_mode(
    isolated_fs: Path, tmp_path: Path
) -> None:
    """R3-6: a completely empty pairing DB with NO configured peering
    (``federation.recipients`` empty) is a legal HANDSHAKE-ONLY boot —
    the daemon entry must not refuse, and the body gate must ride the
    A5 close (dict mode, not the legacy crypto-less ``None``): a plain
    task is a 400, only the pairing hello is accepted."""
    from datetime import UTC, datetime

    from fastapi.testclient import TestClient
    from nacl.public import PrivateKey as _X25519

    from federation.crypto import encode_public_key, public_key_fingerprint
    from federation.listener import create_app_from_config_file

    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(
        "node_name: fed-b\n" "federation:\n" "  listener_token: tok-r36\n"
    )  # no recipients — the clean first start
    app = create_app_from_config_file(str(cfg_path))  # must not raise
    state = app.state.fed
    assert state["crypto"] == {}  # dict mode — never the pre-T-101 None

    client = TestClient(app)
    auth = {"Authorization": "Bearer tok-r36"}
    # handshake-only: the pairing hello rides plaintext (W2) ...
    pk = _X25519.generate()
    hello = {
        "message_id": "r36-hello-1",
        "type": "handshake",
        "direction": "handshake",
        "capability": "",
        "created_at": datetime.now(UTC).isoformat(),
        "payload": {
            "cluster_id": "fed-a",
            "fingerprint": public_key_fingerprint(bytes(pk.public_key)),
            "key_offer": encode_public_key(bytes(pk.public_key)),
        },
        "route": "http~https://fed-a:8791",
    }
    r = client.post("/fed/v1/inbox", json=hello, headers=auth)
    assert r.status_code == 202, r.json()
    assert (tmp_path / "federation" / "_self" / "inbox" / "r36-hello-1.json").exists()
    # ... while the plaintext TASK stays closed (the A5 close, 400):
    task = {
        "message_id": "r36-plain-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "created_at": datetime.now(UTC).isoformat(),
        "payload": {"prompt": "hi"},
    }
    r2 = client.post("/fed/v1/inbox", json=task, headers=auth)
    assert r2.status_code == 400, r2.json()
    assert "plaintext-closed" in r2.json()["detail"]
    assert not any((tmp_path / "federation" / "_self" / "inbox").glob("r36-plain*"))


def test_r3_6_peering_configured_empty_db_still_refuses(
    isolated_fs: Path, tmp_path: Path
) -> None:
    """R3-6 control (the F8 rule stays, the config's view): peering is
    configured (``federation.recipients`` non-empty) with a COMPLETELY
    empty pairing DB — nothing attached, nothing pending — so the
    daemon entry refuses to boot (no silent plaintext task processing
    against configured peers)."""
    from federation.listener import create_app_from_config_file
    from tests.test_listener_security import _b3_keypairs, _b3_yaml

    tx = _b3_keypairs()["tx"]
    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(_b3_yaml(tx["static_pk_b64"], tx["sign_pk_b64"]))
    with pytest.raises(RuntimeError, match="F8 fail-closed"):
        create_app_from_config_file(str(cfg_path))
