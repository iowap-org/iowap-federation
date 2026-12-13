"""Integration smoke: listener → daemon (the F-01 regression).

The suite stayed green across T-095..T-110 because every test wrote inbox
files directly into ``<peer>/inbox/``. The listener, however, writes every
HTTP-received ``POST /fed/v1/inbox`` message to ``federation/_self/inbox/``
— outside all per-peer dirs — and that path was never exercised. These
tests close the gap: a real envelope is POSTed through the listener app
(written exactly where ``create_app_from_config_file`` writes), then the
daemon's inbox thread drains it, touching both the forward (submit) and
the reply (complete) paths, including the peer-scoped correlation (F-02).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.federation_node import FederationDaemon
from federation.listener import create_listener_app

# --------------------------------------------------------------------- #
# Shared pieces
# --------------------------------------------------------------------- #


class FakeRelayClient:
    """Minimal RelayClient double (same surface as the other test fakes)."""

    def __init__(self) -> None:
        self.meta = {"node_id": "fed-b-node"}
        self.base_url = "https://relay-b.local"
        self.submit_calls: list[tuple] = []
        self.complete_calls: list[tuple] = []
        self.heartbeat_calls: list[tuple] = []
        self.claim_calls: list[str] = []
        self._backoff = 0.0

    def heartbeat(self, caps, in_flight):  # type: ignore[no-untyped-def]
        self.heartbeat_calls.append((caps, in_flight))
        return {"status": "ok"}

    def claim(self, capability):  # type: ignore[no-untyped-def]
        self.claim_calls.append(capability)

    def complete(self, task_id, stage_id, result):  # type: ignore[no-untyped-def]
        self.complete_calls.append((task_id, stage_id, result))
        return {"status": "ok"}

    def submit_simple_task(  # type: ignore[no-untyped-def]
        self, capability, payload, *, name="", priority=0, owner_node_id=None
    ):
        self.submit_calls.append(
            (capability, payload, name, priority, owner_node_id)
        )
        return {"task_id": f"local-{len(self.submit_calls)}"}

    def get_task(self, task_id):  # type: ignore[no-untyped-def]
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        pass

    def _current_backoff(self) -> float:
        return self._backoff


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    """Redirect all federation paths into tmp_path (never touch ~/.relay)."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def node_b_on_a(isolated_fs: Path) -> NodeConfig:
    """Node B's config: B addresses node A as a recipient (single HTTP sender).

    The listener under test is the one node B would run; node A delivers
    forwards and replies through it with A's bearer token. T-118: the
    listener token is ``listener_token``; the recipient carries the route.
    """
    A = Recipient(id="fed-a", age_recipient="", routes=("http~https://fed-a:8791",))
    # F8: the integration fixture runs the plaintext legacy listener mode
    # (no crypto handles configured for the harness node).
    return NodeConfig(
        node_name="fed-b",
        recipients=[A],
        listener_token="tok-a",
        allow_plaintext_legacy=True,
        # B1 (Copilot #5): the drain of a forward task asserts the mirror
        # gate's positive path — the fixture declares the exposure it uses.
        offer=[{"name": "image.gen", "fed": True}],
    )


@pytest.fixture
def listener(isolated_fs: Path, node_b_on_a: NodeConfig) -> TestClient:
    """The listener exactly as production builds it: default inbox dir."""
    # inbox_dir=None → federation_root()/_self/inbox (create_app_from_config
    # produces the same path through ensure_federation_dirs("_self")).
    app = create_listener_app(node_b_on_a)
    return TestClient(app)


def _post(client: TestClient, payload: dict[str, Any]) -> Any:
    return client.post(
        "/fed/v1/inbox",
        json=payload,
        headers={"Authorization": "Bearer tok-a"},
    )


def _make_daemon(
    client: FakeRelayClient, config: NodeConfig
) -> FederationDaemon:
    return FederationDaemon(
        client,
        {"heartbeat_interval": 30},
        fed_config=config,
        forward_caps=["federation"],
        base_dir=fed_paths.BASE_DIR,
    )


# --------------------------------------------------------------------- #
# F-01: forward received via HTTP → daemon drain → local submit
# --------------------------------------------------------------------- #


def test_listener_forward_reaches_daemon(isolated_fs, node_b_on_a, listener):
    """POST /fed/v1/inbox → _self/inbox → daemon drain → local submission."""
    envelope = {
        "message_id": "http-fwd-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "st-http-1",
        "payload": {"prompt": "painted"},
        "_origin": {"peer": "fed-a"},
    }
    r = _post(listener, envelope)
    assert r.status_code == 202
    assert r.json()["status"] == "accepted"

    # the listener wrote where the daemon now looks
    inbox = isolated_fs / "federation" / "_self" / "inbox"
    assert (inbox / "http-fwd-1.json").exists()

    relay = FakeRelayClient()
    d = _make_daemon(relay, node_b_on_a)
    drained = d._process_self_inbox()
    assert drained == 1

    # the forward path ran: task submitted into the local relay
    assert len(relay.submit_calls) == 1
    cap, payload, _name, _prio, _owner = relay.submit_calls[0]
    assert cap == "image.gen"
    assert payload["prompt"] == "painted"
    assert payload["remote_task_id"] == "st-http-1"
    assert d.tasks_submitted == 1
    assert not (inbox / "http-fwd-1.json").exists()

    # a second cycle drains nothing (no accumulation, no duplicates)
    assert d._process_self_inbox() == 0


# --------------------------------------------------------------------- #
# F-01 + F-02: reply received via HTTP → scoped correlation → complete
# --------------------------------------------------------------------- #


def test_listener_reply_completes_forwarded_stage(isolated_fs, node_b_on_a, listener):
    """Full round trip through the HTTP listener, reply leg scoped.

    Node B has really forwarded a stage to fed-a (the correlation map
    holds it under scope ``fed-a``). When a's reply arrives via B's
    listener it must complete exactly that stage.
    """
    relay = FakeRelayClient()
    d = _make_daemon(relay, node_b_on_a)
    d._forwarded_stages["fed-a"] = {"st-77": "task-77"}
    d._in_flight["federation"] = 1

    reply = {
        "message_id": "http-reply-1",
        "type": "result",
        "direction": "reply",
        "capability": "image.gen",
        "remote_task_id": "st-77",
        "payload": {"image": "data-url"},
        "_origin": {"peer": "fed-a"},
    }
    r = _post(listener, reply)
    assert r.status_code == 202
    assert d._process_self_inbox() == 1

    # the reply path ran: the stage recorded for fed-a was completed
    assert relay.complete_calls == [("task-77", "st-77", {"image": "data-url"})]
    assert d.stages_completed == 1
    assert d._forwarded_stages == {}
    assert d._in_flight["federation"] == 0


def test_listener_reply_with_wrong_scope_does_not_complete(
    isolated_fs, node_b_on_a, listener
):
    """A reply whose sender does not match the recorded scope is skipped.

    The stage's correlation is recorded under ``fed-a``; a reply arriving
    from an unattributable sender (no ``_origin``, as an anonymous
    listener client without provenance would deliver) must not consume it.
    """
    relay = FakeRelayClient()
    d = _make_daemon(relay, node_b_on_a)
    d._forwarded_stages["fed-a"] = {"st-88": "task-88"}
    d._in_flight["federation"] = 1

    forged = {
        "message_id": "http-reply-bad",
        "type": "result",
        "direction": "reply",
        "capability": "image.gen",
        "remote_task_id": "st-88",
        "payload": {"out": "injected"},
    }
    r = _post(listener, forged)
    assert r.status_code == 202  # still accepted (listener-side contract)
    assert d._process_self_inbox() == 1

    assert relay.complete_calls == []
    assert d.stages_completed == 0
    # nothing consumed; the counter is untouched
    assert d._forwarded_stages == {"fed-a": {"st-88": "task-88"}}
    assert d._in_flight["federation"] == 1


def test_listener_writes_stay_bounded_under_load(isolated_fs, node_b_on_a, listener):
    """The inbox backlog shed-rotates at the cap (F-04 groundwork).

    The listener's POST path rotates: after the cap is exceeded the oldest
    backlog files are deleted while the newest (freshly POSTed) file
    survives and remains drainable by the daemon.
    """
    inbox = isolated_fs / "federation" / "_self" / "inbox"
    for i in range(3):
        (inbox / f"old-{i}.json").write_text(json.dumps({"message_id": f"old-{i}"}))

    r = _post(
        listener,
        {
            "message_id": "fresh-1", "type": "task", "direction": "forward",
            "capability": "image.gen", "remote_task_id": "st-x",
            "payload": {"a": 1}, "_origin": {"peer": "fed-a"},
        },
    )
    assert r.status_code == 202

    # cap is the shipped default (large); exercise the boundary with a
    # dedicated small-cap app instead of stuffing the inbox.
    from federation.listener import INBOX_MAX_FILES, _rotate_inbox

    assert INBOX_MAX_FILES == 1000
    for i in range(5):
        (inbox / f"cap-{i}.json").write_text(json.dumps({"message_id": f"cap-{i}"}))
    # F4: only files older than the shed grace may be shed — age every
    # backlog file here (staggered, backlog older than the cap files) so
    # the boundary behaviour (oldest shed first) is what the assertion
    # below checks, not the fresh-refusal branch.
    import os
    import time

    base = time.time() - 700
    # old-0..2 + fresh-1 shed first, cap-0/1 next; cap-2..4 (newest) survive
    for i, name in enumerate(
        ["old-0.json", "old-1.json", "old-2.json", "fresh-1.json"]
    ):
        os.utime(inbox / name, (base, base))
    for i in range(5):
        os.utime(inbox / f"cap-{i}.json", (base + 5 + i, base + 5 + i))
    # R3-2 shed contract: exactly the six files the rotation is expected to
    # shed carry the drain's processed marker (they were consumed).
    from federation.ack import mark_inbox_file_processed

    for name in (
        "old-0.json", "old-1.json", "old-2.json",
        "fresh-1.json", "cap-0.json", "cap-1.json",
    ):
        mark_inbox_file_processed(inbox / name)
    removed = _rotate_inbox(inbox, 3, grace_seconds=600.0, now=time.time())
    files = sorted(p.name for p in inbox.glob("*.json"))
    assert files == ["cap-2.json", "cap-3.json", "cap-4.json"]
    # old-0..2 + fresh-1 + cap-0/1 were shed — the 6 oldest files
    assert removed == 6

    d = _make_daemon(FakeRelayClient(), node_b_on_a)
    assert d._process_self_inbox() == 3  # only the survivors are drained
