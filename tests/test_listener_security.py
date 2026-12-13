"""Listener security hardening (Issue #4, security review 2026-12-13).

Repro-first tests for the F1..F10 findings: each finding lands a failing
test here (plus amendments to the existing suites where a fixture must
follow the new contract), then the fix. Test names carry the finding id.

Findings and their anchors:

* F1 — path traversal: ``message_id`` becomes a filename component (inbox
  write) and a lookup key (ack / results); a crafted id must be rejected
  with 400 before anything happens, and the write target must stay inside
  the inbox directory (defence in depth).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from federation.config import NodeConfig
from federation.listener import create_listener_app

AUTH = {"Authorization": "Bearer fed_t_secret"}


def _plain_config() -> NodeConfig:
    """The legacy plaintext listener: shared token, no recipients.

    Recipients stay empty so the fixture keeps exercising the legacy
    plaintext mode (the F8 fail-closed guard keys on non-empty peering).
    A5 (Copilot-Runde 2): that legacy leg is now EXPLICIT — the plaintext
    gate stays closed unless the operator opts in with the hatch, so the
    fixture opts in on its own behalf.
    """
    return NodeConfig(
        node_name="fed-a",
        recipients=[],
        listener_token="fed_t_secret",
        allow_plaintext_legacy=True,
    )


@pytest.fixture
def client(tmp_path, _plain_config_placeholder=None):
    cfg = _plain_config()
    app = create_listener_app(cfg, inbox_dir=tmp_path / "inbox")
    return TestClient(app), tmp_path / "inbox"


def _post(client_or_tc, envelope: dict):
    tc = client_or_tc if not isinstance(client_or_tc, tuple) else client_or_tc[0]
    return tc.post("/fed/v1/inbox", json=envelope, headers=AUTH)


# ---------------------------------------------------------------------------
# F1 — path traversal
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "traversal_id",
    [
        "../escape",
        "../../escape",
        "sub/escape",
        "sub/escape.json",
        ".hidden",
        "..",
        ".",
        "a..b/../c",
        "..%2fescape",
    ],
)
def test_f1_inbox_rejects_traversal_message_id(client, traversal_id):
    """Crafted message_ids are refused with 400 — nothing is written."""
    tc, inbox = client
    r = _post(tc, {"message_id": traversal_id, "type": "task", "payload": {}})
    assert r.status_code == 400, r.json()
    # nothing landed inside the inbox ...
    assert list(inbox.iterdir()) == [], sorted(p.name for p in inbox.iterdir())


def test_f1_inbox_traversal_writes_nothing_outside_the_inbox(tmp_path):
    """A traversal id must not create files anywhere near the temp tree."""
    cfg = _plain_config()
    app = create_listener_app(cfg, inbox_dir=tmp_path / "inbox")
    tc = TestClient(app)
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "../escape", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 400
    assert (tmp_path / "escape.json").exists() is False
    assert (tmp_path / "escape").exists() is False


def test_f1_valid_message_ids_still_accepted(client):
    """The validator admits the sane alphabet: uuid4, dots, dashes, underscores."""
    for mid in ("abc-123", "A_9z._-", "u" * 128):
        r = _post(client, {"message_id": mid, "type": "task", "payload": {}})
        assert r.status_code == 202, (mid, r.json())


def test_f1_message_id_over_128_chars_rejected(client):
    long_id = "a" * 129
    r = _post(client, {"message_id": long_id, "type": "task", "payload": {}})
    assert r.status_code == 400


def test_f1_ack_rejects_traversal_message_id(client):
    tc, _inbox = client
    r = tc.post(
        "/fed/v1/ack",
        json={"message_id": "../escape", "status": "accepted"},
        headers=AUTH,
    )
    assert r.status_code == 400


def test_f1_results_rejects_traversal_id(client):
    """A decoded traversal-ish path param is validated before any store
    lookup: dot-leading and ``..``-containing ids are a 400, never 200."""
    tc, _inbox = client
    for bad in ("..escape", ".hidden", "sub..escape", "%2e%2eescape"):
        r = tc.get(f"/fed/v1/results/{bad}", headers=AUTH)
        assert r.status_code in (400, 404), bad
        assert r.status_code != 200, bad


def test_f1_write_target_containment_belt(tmp_path):
    """Defence in depth at the write site: even a name that slips past the
    id validator is refused unless its resolution stays under the inbox."""
    from federation.listener import _assert_write_under

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    with pytest.raises(HTTPException):
        _assert_write_under(inbox, "../escape.json")


# ---------------------------------------------------------------------------
# F3 — peer binding: token→peer attribution, results scoping, ack
# attribution, verified-sender identity on the pin check
# ---------------------------------------------------------------------------
def _peer_config() -> NodeConfig:
    """Two attributable peers (per-recipient tokens) + the shared token."""
    from federation.config import Recipient

    return NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", routes=("http~https://b",), http_token="tok-b"),
            Recipient(id="fed-c", routes=("http~https://c",), http_token="tok-c"),
        ],
        listener_token="fed_t_share",
        # F8: these F3 tests exercise token binding in plaintext mode (the
        # fail-closed guard has its own tests below).
        allow_plaintext_legacy=True,
    )


def test_f3_tokens_map_to_their_peers_on_the_index(tmp_path):
    """The accepted-token map attributes each bearer token to its peer;
    an accepted message's index row records the VERIFIED sender (the
    authenticated peer), never ``config.node_name`` (that was the bug)."""
    from federation.index import MetadataIndex

    cfg = _peer_config()
    idx = MetadataIndex(tmp_path / "state.db")
    app = create_listener_app(
        cfg, inbox_dir=tmp_path / "inbox", index=idx
    )
    tc = TestClient(app)
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "pb-1", "type": "task", "payload": {}},
        headers={"Authorization": "Bearer tok-b"},
    )
    assert r.status_code == 202
    assert idx.get("pb-1")["remote"] == "fed-b"
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "pc-1", "type": "task", "payload": {}},
        headers={"Authorization": "Bearer tok-c"},
    )
    assert r.status_code == 202
    assert idx.get("pc-1")["remote"] == "fed-c"
    # legacy shared token: no attribution — the sender slot stays empty
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "ps-1", "type": "task", "payload": {}},
        headers={"Authorization": "Bearer fed_t_share"},
    )
    assert r.status_code == 202
    assert (idx.get("ps-1") or {"remote": ""})["remote"] in ("", None)


def test_f3_results_scoped_to_the_peer(tmp_path):
    """A peer can only poll results recorded on its own channel; a foreign
    (but EXISTING) id is a 404, not a leak."""
    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state.db")
    idx.set_result(
        "res-b", remote_task_id="st-b", remote="fed-b",
        capability="image.gen", envelope={"message_id": "res-b"},
    )
    app = create_listener_app(
        _peer_config(), inbox_dir=tmp_path / "inbox", result_store=idx
    )
    tc = TestClient(app)
    own = tc.get(
        "/fed/v1/results/res-b", headers={"Authorization": "Bearer tok-b"}
    )
    assert own.status_code == 200
    foreign = tc.get(
        "/fed/v1/results/res-b", headers={"Authorization": "Bearer tok-c"}
    )
    assert foreign.status_code == 404, foreign.json()
    share = tc.get(
        "/fed/v1/results/res-b", headers={"Authorization": "Bearer fed_t_share"}
    )
    assert share.status_code == 200  # legacy shared mode retained


def test_f3_ack_only_frees_own_peer_ids(tmp_path):
    """post_ack: only ids attributed to the authenticated peer are freed;
    a foreign id (or an unknown id) is a 403."""
    from federation.index import MetadataIndex

    cfg = _peer_config()
    idx = MetadataIndex(tmp_path / "state.db")
    idx.insert("msg-b", state="ACKED", remote="fed-b")
    idx.insert("msg-c", state="ACKED", remote="fed-c")
    app = create_listener_app(
        cfg, inbox_dir=tmp_path / "inbox", index=idx
    )
    tc = TestClient(app)
    foreign = tc.post(
        "/fed/v1/ack",
        json={"message_id": "msg-b", "status": "accepted"},
        headers={"Authorization": "Bearer tok-c"},
    )
    assert foreign.status_code == 403, foreign.json()
    unknown = tc.post(
        "/fed/v1/ack",
        json={"message_id": "msg-never", "status": "accepted"},
        headers={"Authorization": "Bearer tok-c"},
    )
    assert unknown.status_code == 403
    own = tc.post(
        "/fed/v1/ack",
        json={"message_id": "msg-b", "status": "accepted"},
        headers={"Authorization": "Bearer tok-b"},
    )
    assert own.status_code == 200, own.json()
    # legacy shared token: prior behaviour retained (ack any known id)
    legacy = tc.post(
        "/fed/v1/ack",
        json={"message_id": "msg-c", "status": "accepted"},
        headers={"Authorization": "Bearer fed_t_share"},
    )
    assert legacy.status_code == 200


def test_f3_forged_origin_peer_is_a_403_identity_mismatch(tmp_path):
    """Claim≠Identity on the task leg: a v2 message whose meta signature
    pins the sender to pairing (fed-b, sign_fp) but whose ``_origin.peer``
    claims another cluster is refused with 403 PAIRING_IDENTITY_MISMATCH."""
    from federation.envelope import build_plaintext_envelope, seal
    from federation.index import MetadataIndex

    from tests.test_listener import _v2_listener_fixtures

    fx = _v2_listener_fixtures()
    pairing_store = MetadataIndex(tmp_path / "pairing.db")
    pairing_store.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint="0" * 16,
        state="attached",
        direction="inbound",
        sign_fingerprint=fx["sender_v2"].local_fingerprint,
    )
    app = create_listener_app(
        _peer_config(),
        inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v2"],
        index=pairing_store,
    )
    tc = TestClient(app)

    def _post(claim: str, mid: str):
        plaintext = build_plaintext_envelope(
            type="task", direction="forward", capability="image.gen",
            payload={}, message_id=mid,
        )
        plaintext["_origin"] = {"peer": claim}
        return tc.post(
            "/fed/v1/inbox",
            json=seal(fx["sender_v2"], plaintext, route="http~b"),
            headers={"Authorization": "Bearer tok-b"},
        )

    forged = _post("fed-x", "forge-1")
    assert forged.status_code == 403, forged.json()
    assert "PAIRING_IDENTITY_MISMATCH" in forged.json()["detail"]
    # the honest claim verifies against the same pin and passes
    honest = _post("fed-b", "forge-2")
    assert honest.status_code == 202, honest.json()


def test_f3_identity_check_requires_a_verified_channel(tmp_path):
    """Plaintext legacies (no crypto) cannot verify a sender — the identity
    check is skipped, the schema-pin verdict keeps its prior semantics."""
    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state.db")
    app = create_listener_app(
        _peer_config(), inbox_dir=tmp_path / "inbox", index=idx
    )
    tc = TestClient(app)
    r = tc.post(
        "/fed/v1/inbox",
        json={
            "message_id": "fb-1", "type": "task", "direction": "forward",
            "capability": "image.gen", "payload": {},
            "_origin": {"peer": "fed-x"},
        },
        headers={"Authorization": "Bearer tok-b"},
    )
    assert r.status_code == 202, r.json()


def test_f3_legacy_shared_mode_warns_on_results_and_ack(tmp_path, caplog):
    """The legacy shared mode is retained, with its warning when the
    un-attributed results/ack surfaces are used."""
    import logging

    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state.db")
    idx.set_result(
        "res-l", remote_task_id="st-l", remote="fed-b", envelope={"a": 1}
    )
    app = create_listener_app(
        _plain_config(), inbox_dir=tmp_path / "inbox", result_store=idx,
        index=MetadataIndex(tmp_path / "msg.db"),
    )
    tc = TestClient(app)
    with caplog.at_level(logging.WARNING):
        r = tc.get("/fed/v1/results/res-l", headers=AUTH)
        assert r.status_code == 200
        r = tc.post(
            "/fed/v1/ack",
            json={"message_id": "res-l", "status": "accepted"},
            headers=AUTH,
        )
        assert r.status_code == 200
    assert any("legacy shared" in rec.message for rec in caplog.records)

# ---------------------------------------------------------------------------
# F4 — rotation instead of shedding: a grace window protects fresh ACKed
# messages; only aged backlog is shed beyond the cap, otherwise 429
# ---------------------------------------------------------------------------
def test_f4_fresh_backlog_over_cap_is_refused_429(tmp_path):
    """Flood constellation: the inbox is at cap with FRESH files — the new
    POST gets 429 (Retry-After) instead of shedding fresh ACKed work."""
    import os
    import time

    cfg = _plain_config()
    inbox = tmp_path / "inbox"
    app = create_listener_app(cfg, inbox_dir=inbox, inbox_max_files=2)
    tc = TestClient(app)
    for i in range(2):
        (inbox / f"fresh-{i}.json").write_text('{"message_id": "f"}')
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "flood-1", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 429, r.json()
    assert int(r.headers.get("Retry-After", "0")) > 0
    # nothing was deleted, nothing was written
    assert sorted(p.name for p in inbox.glob("*.json")) == [
        "fresh-0.json",
        "fresh-1.json",
    ]
    assert not (inbox / "flood-1.json").exists()
    # the refused message can retry cleanly (no replay-slot leak): age the
    # backlog artificially and post again
    old = time.time() - 700
    for p in inbox.glob("*.json"):
        os.utime(p, (old, old))
    # R3-2 shed contract: the retry only gets through because the drain
    # consumed this backlog (its processed markers decide the shed).
    from federation.ack import mark_inbox_file_processed

    for p in inbox.glob("*.json"):
        mark_inbox_file_processed(p)
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "flood-1", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 202, r.json()


def test_f4_aged_backlog_is_shed_not_refused(tmp_path):
    """An aged backlog file beyond the cap is shed to make room — the fresh
    POST lands (202), the oldest aged file is gone, fresh ones survive."""
    import os
    import time

    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, inbox_max_files=2
    )
    tc = TestClient(app)
    old = time.time() - 700
    (inbox / "old-1.json").write_text('{"message_id": "o"}')
    os.utime(inbox / "old-1.json", (old, old))
    (inbox / "fresh-1.json").write_text('{"message_id": "n"}')
    # R3-2 shed contract: the drain consumed old-1 (its marker decides the
    # shed); fresh-1 stays an unprocessed promise and is spared.
    from federation.ack import mark_inbox_file_processed

    mark_inbox_file_processed(inbox / "old-1.json")
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "new-1", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 202
    names = sorted(p.name for p in inbox.glob("*.json"))
    assert names == ["fresh-1.json", "new-1.json"]


def test_f4_shed_grace_is_configurable(tmp_path):
    """federation.inbox_shed_grace_seconds (default 600 s) drives the
    window: a tighter grace lets a 120 s-old file be shed."""
    import os
    import time

    from federation.config import NodeConfig

    inbox = tmp_path / "inbox"
    cfg = NodeConfig(
        node_name="fed-a", recipients=[], listener_token="fed_t_secret",
        inbox_shed_grace_seconds=60.0,
        # A5: the legacy plaintext leg, explicitly opted in.
        allow_plaintext_legacy=True,
    )
    app = create_listener_app(cfg, inbox_dir=inbox, inbox_max_files=1)
    tc = TestClient(app)
    recent = time.time() - 120  # older than the 60 s grace, fresher than 600 s
    (inbox / "recent.json").write_text('{"message_id": "r"}')
    os.utime(inbox / "recent.json", (recent, recent))
    # R3-2 shed contract: the drain consumed recent.json (its marker makes
    # it a shed-candidate under the tighter grace).
    from federation.ack import mark_inbox_file_processed

    mark_inbox_file_processed(inbox / "recent.json")
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "new-1", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 202, r.json()
    assert [p.name for p in inbox.glob("*.json")] == ["new-1.json"]


def test_f4_rotate_inbox_429s_when_nothing_is_aged(tmp_path):
    """The rotation helper raises the 429 (Retry-After) itself when the
    excess candidates are all fresh — and sheds the aged ones otherwise."""
    import os
    import time

    from federation.listener import _rotate_inbox

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    for i in range(3):
        (inbox / f"m-{i}.json").write_text("{}")
    with pytest.raises(HTTPException) as excinfo:
        _rotate_inbox(inbox, 2, grace_seconds=600.0, now=time.time())
    assert excinfo.value.status_code == 429
    old = time.time() - 700
    os.utime(inbox / "m-0.json", (old, old))
    from federation.ack import mark_inbox_file_processed

    mark_inbox_file_processed(inbox / "m-0.json")  # R3-2: consumed
    assert _rotate_inbox(inbox, 2, grace_seconds=600.0, now=time.time()) == 1

def _fresh_v2_fixtures(tmp_path: Path):
    """A→B key material (B is the listener, A the sender) + a v2 listener."""
    from tests.test_listener import _listener_config, _v2_listener_fixtures

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox", crypto=fx["receiver_v2"]
    )
    return fx, TestClient(app), tmp_path / "inbox"


def _iso(dt) -> str:
    return dt.isoformat()


def test_f2_parse_created_at_contract():
    """parse_created_at never raises: None/invalid -> None, RFC3339 parses."""
    from datetime import UTC, datetime, timedelta

    from federation.envelope import parse_created_at

    assert parse_created_at(None) is None
    assert parse_created_at("") is None
    assert parse_created_at("not-a-date") is None
    now = datetime.now(UTC)
    assert parse_created_at(_iso(now)) == now
    assert parse_created_at(now.strftime("%Y-%m-%dT%H:%M:%SZ")) == now.replace(
        microsecond=0
    )
    offset = datetime.now(UTC).astimezone(UTC) + timedelta(hours=2)
    assert parse_created_at(_iso(offset)) is not None


def test_f2_v2_envelope_with_unparseable_created_at_rejected_409(tmp_path):
    from federation.envelope import build_plaintext_envelope, seal

    fx, tc, _inbox = _fresh_v2_fixtures(tmp_path)
    sealed = seal(
        fx["sender_v2"],
        build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={}, message_id="stale-badts",
        ),
        created_at="not-a-date",
    )
    r = tc.post("/fed/v1/inbox", json=sealed, headers=AUTH)
    assert r.status_code == 409, r.json()
    assert r.json()["reason"] == "stale"
    assert not (_inbox / "stale-badts.json").exists()


def test_f2_v2_envelope_older_than_default_48h_rejected_409(tmp_path):
    from datetime import UTC, datetime, timedelta

    from federation.envelope import build_plaintext_envelope, seal

    fx, tc, inbox = _fresh_v2_fixtures(tmp_path)
    old = datetime.now(UTC) - timedelta(hours=49)
    sealed = seal(
        fx["sender_v2"],
        build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={}, message_id="stale-old",
        ),
        created_at=_iso(old),
    )
    r = tc.post("/fed/v1/inbox", json=sealed, headers=AUTH)
    assert r.status_code == 409, r.json()
    assert r.json()["reason"] == "stale"
    assert not (inbox / "stale-old.json").exists()


def test_f2_v2_envelope_in_future_beyond_300s_rejected_409(tmp_path):
    from datetime import UTC, datetime, timedelta

    from federation.envelope import build_plaintext_envelope, seal

    fx, tc, inbox = _fresh_v2_fixtures(tmp_path)
    future = datetime.now(UTC) + timedelta(seconds=3600)
    sealed = seal(
        fx["sender_v2"],
        build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={}, message_id="stale-future",
        ),
        created_at=_iso(future),
    )
    r = tc.post("/fed/v1/inbox", json=sealed, headers=AUTH)
    assert r.status_code == 409, r.json()
    assert r.json()["reason"] == "stale"
    assert not (inbox / "stale-future.json").exists()


def test_f2_age_window_is_configurable(tmp_path):
    """federation.max_message_age_seconds (default 48 h): a 2 h-old v2
    envelope passes the default window and is stale under a 1 h window."""
    from datetime import UTC, datetime, timedelta

    from federation.config import NodeConfig
    from federation.envelope import build_plaintext_envelope, seal
    from tests.test_listener import _v2_listener_fixtures

    fx = _v2_listener_fixtures()

    def _make(max_age_seconds):
        kwargs = {}
        if max_age_seconds is not None:
            kwargs["max_message_age_seconds"] = max_age_seconds
        cfg = NodeConfig(
            node_name="fed-a", recipients=[], listener_token="fed_t_secret",
            **kwargs,
        )
        return TestClient(
            create_listener_app(
                cfg, inbox_dir=tmp_path / "inbox", crypto=fx["receiver_v2"]
            )
        )

    sealed = lambda tc, mid: tc.post(  # noqa: E731
        "/fed/v1/inbox",
        json=seal(
            fx["sender_v2"],
            build_plaintext_envelope(
                type="task", direction="forward", capability="c",
                payload={}, message_id=mid,
            ),
            created_at=_iso(datetime.now(UTC) - timedelta(hours=2)),
        ),
        headers=AUTH,
    )
    assert sealed(_make(None), "age-default").status_code == 202
    # rebuild with a 1 h window: the same-freshness family is now stale
    r = sealed(_make(3600.0), "age-tight")
    assert r.status_code == 409
    assert r.json()["reason"] == "stale"


def test_replay_guard_persists_across_listener_rebuild(tmp_path):
    """F2: the durable replay guard (node-level state.db) remembers seen
    ids across an app rebuild — a replayed POST gets the 409 it deserves."""
    from federation.lifecycle import PersistentReplayGuard

    cfg = _plain_config()
    db_path = tmp_path / "state.db"
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        cfg, inbox_dir=inbox, db_path=db_path, replay_guard=PersistentReplayGuard(db_path)
    )
    tc = TestClient(app)
    assert _post(tc, {"message_id": "persist-1", "type": "task"}).status_code == 202

    rebuilt = TestClient(
        create_listener_app(
            cfg, inbox_dir=inbox, db_path=db_path,
            replay_guard=PersistentReplayGuard(db_path),
        )
    )
    r = _post(rebuilt, {"message_id": "persist-1", "type": "task"})
    assert r.status_code == 409, r.json()
    assert r.json()["reason"] == "replay"


def test_persistent_replay_guard_release_frees_the_slot(tmp_path):
    """F6 contract on the persistent guard: release() deletes the row so a
    rolled-back write can retry."""
    from federation.lifecycle import PersistentReplayGuard

    guard = PersistentReplayGuard(tmp_path / "state.db")
    assert guard.check_and_add("m-1") is True
    assert guard.check_and_add("m-1") is False
    guard.release("m-1")
    assert guard.check_and_add("m-1") is True


# ---------------------------------------------------------------------------
# F6 — write-failure rollback: release the replay slot + 503 Retry-After
# ---------------------------------------------------------------------------
def test_f6_write_failure_releases_replay_slot_and_503(tmp_path, monkeypatch):
    """A failing inbox write must NOT leak its replay slot: the response is
    503 (Retry-After), and writing the SAME message again after the disk
    is repaired gets a fresh guard check (202) — never a wrong 409."""
    from federation import listener as listener_mod
    from federation.lifecycle import ReplayGuard

    real_write = listener_mod.atomic_write_bytes
    guard = ReplayGuard()
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, replay_guard=guard
    )
    tc = TestClient(app)
    envelope = {"message_id": "rb-1", "type": "task", "payload": {}}

    def _boom(path, data):
        raise OSError("disk full")

    monkeypatch.setattr(listener_mod, "atomic_write_bytes", _boom)
    r1 = tc.post("/fed/v1/inbox", json=envelope, headers=AUTH)
    assert r1.status_code == 503, r1.status_code
    assert r1.headers.get("Retry-After") == "5"
    assert not (inbox / "rb-1.json").exists()
    # the handler released the guard slot for the rolled-back id
    assert "rb-1" not in guard

    # repair the "disk" and retry: the same id enters cleanly (202)
    monkeypatch.setattr(listener_mod, "atomic_write_bytes", real_write)
    r2 = tc.post("/fed/v1/inbox", json=envelope, headers=AUTH)
    assert r2.status_code == 202, r2.json()


# ---------------------------------------------------------------------------
# F5 — request body cap: Content-Length precheck + chunked read with a hard
# ceiling (64 MiB default, param for tests)
# ---------------------------------------------------------------------------
def test_f5_inbox_body_over_max_is_413(tmp_path):
    """A body past the configured ceiling is refused with 413 before any
    parse — nothing written, no replay slot consumed."""
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, max_body_bytes=128
    )
    tc = TestClient(app)
    fat_json = json.dumps(  # a valid-looking envelope, 300+ bytes
        {"message_id": "fat-1", "type": "task", "payload": {"x": "y" * 300}}
    ).encode()
    assert len(fat_json) > 128
    r = tc.post("/fed/v1/inbox", content=fat_json, headers=AUTH)
    assert r.status_code == 413, r.status_code
    assert list(inbox.glob("*.json")) == []


def test_f5_ack_body_over_max_is_413(tmp_path):
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, max_body_bytes=32
    )
    tc = TestClient(app)
    fat = json.dumps({"message_id": "a" * 64, "status": "accepted"}).encode()
    r = tc.post("/fed/v1/ack", content=fat, headers=AUTH)
    assert r.status_code == 413


def test_f5_content_length_precheck_fires_before_reading(tmp_path):
    """Content-Length over the cap → 413 even with a tiny body (the stream
    is never consumed)."""
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, max_body_bytes=16
    )
    tc = TestClient(app)
    r = tc.post(
        "/fed/v1/inbox",
        content=b'{"message_id":"ok","type":"task"}',
        headers={**AUTH, "Content-Length": str(1 << 30)},
    )
    assert r.status_code == 413
    assert list(inbox.glob("*.json")) == []


def test_f5_bodies_inside_the_cap_pass(tmp_path):
    inbox = tmp_path / "inbox"
    app = create_listener_app(
        _plain_config(), inbox_dir=inbox, max_body_bytes=4096
    )
    tc = TestClient(app)
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "ok-1", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 202
    assert (inbox / "ok-1.json").exists()


# ---------------------------------------------------------------------------
# F7 — pairing sign-required gate: an approved pairing without a verifiable
# sign offer is NOT attached; the row stays approved-waiting
# ---------------------------------------------------------------------------
def _f7_pairing_setup(tmp_path, remote, *, sign_required: bool):
    """A PairingManager on a fresh index with the F7 flag wired."""
    from federation.pairing import PairingManager
    from federation.index import MetadataIndex
    from tests.test_pairing import fresh_keypair

    idx = MetadataIndex(tmp_path / "state.db")
    return PairingManager(
        cluster_id="fed-a",
        identity_sk=fresh_keypair()[1],
        index=idx,
        sign_required=sign_required,
    ), idx


def _f7_sign_block(envelope: dict, sign_pk):
    """Attach a consistent T-252 sign offer block to a hello envelope."""
    from federation.crypto import encode_public_key, signing_fingerprint

    envelope["payload"]["sign_public_key"] = encode_public_key(sign_pk)
    envelope["payload"]["sign_fingerprint"] = signing_fingerprint(sign_pk)
    return envelope


def test_f7_sign_required_blocks_attach_without_sign_offer(tmp_path, caplog):
    """F7: required + hello without a sign offer → the approved row stays
    approved-waiting; the pairing is never attached, no keys pinned."""
    import logging

    from federation.pairing import APPROVED, ATTACHED
    from tests.test_pairing import fresh_keypair, hello_env

    remote = fresh_keypair()
    pm, idx = _f7_pairing_setup(tmp_path, remote, sign_required=True)
    env = hello_env(remote)
    fp = env["payload"]["fingerprint"]
    assert pm.process_hello(env) == "pending"
    with caplog.at_level(logging.WARNING):
        newly = pm.apply_decisions(
            [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
        )
    assert newly == []
    rows = idx.pairings_for_cluster("fed-b")
    assert rows and all(r["state"] == APPROVED for r in rows)
    assert not any(r["state"] == ATTACHED for r in rows)
    assert pm.pairing_counts()["attached"] == 0
    assert pm.pinned_sign_key("fed-b") is None
    assert "PAIRING_SIGN_REQUIRED" in caplog.text


def test_f7_sign_required_attaches_with_a_valid_sign_offer(tmp_path, caplog):
    """F7: required + hello WITH a verifiable sign offer → attach as usual."""
    import logging

    from federation.crypto import generate_signing_keypair
    from federation.pairing import ATTACHED
    from tests.test_pairing import fresh_keypair, hello_env

    remote = fresh_keypair()
    sign_pk, _seed = generate_signing_keypair()
    pm, idx = _f7_pairing_setup(tmp_path, remote, sign_required=True)
    env = _f7_sign_block(hello_env(remote), sign_pk)
    assert pm.process_hello(env) == "pending"
    with caplog.at_level(logging.WARNING):
        newly = pm.apply_decisions(
            [{
                "cluster_id": "fed-b",
                "fingerprint": env["payload"]["fingerprint"],
                "decision": "approved",
            }]
        )
    assert newly == ["fed-b"]
    assert any(
        r["state"] == ATTACHED for r in idx.pairings_for_cluster("fed-b")
    )
    assert pm.pinned_sign_key("fed-b") == sign_pk
    assert "PAIRING_SIGN_REQUIRED" not in caplog.text


def test_f7_default_false_keeps_the_fallback_attach(tmp_path):
    """F7: default (not required) keeps the migration affordance — a hello
    without a sign offer still attaches (sign-unpinned, warned elsewhere)."""
    from federation.pairing import ATTACHED
    from tests.test_pairing import fresh_keypair, hello_env

    remote = fresh_keypair()
    pm, idx = _f7_pairing_setup(tmp_path, remote, sign_required=False)
    env = hello_env(remote)
    assert pm.process_hello(env) == "pending"
    pm.apply_decisions(
        [{
            "cluster_id": "fed-b",
            "fingerprint": env["payload"]["fingerprint"],
            "decision": "approved",
        }]
    )
    assert any(
        r["state"] == ATTACHED for r in idx.pairings_for_cluster("fed-b")
    )


def test_f7_config_implies_sign_required_with_v2_only():
    """F7: ``envelope_v2_only`` implies ``pairing_sign_required=True``
    unless it is explicitly overridden in node.yaml."""
    from federation.config import load_node_config_from_dict

    implied = load_node_config_from_dict(
        {"federation": {"envelope_v2_only": True}}
    )
    assert implied.pairing_sign_required is True
    overridden = load_node_config_from_dict(
        {"federation": {"envelope_v2_only": True,
                        "pairing_sign_required": False}}
    )
    assert overridden.pairing_sign_required is False
    plain = load_node_config_from_dict({"federation": {}})
    assert plain.pairing_sign_required is False


# ---------------------------------------------------------------------------
# F8 — fail-closed crypto: a peering config without crypto handles refuses
# to build the listener (RuntimeError) unless the escape hatch is set
# ---------------------------------------------------------------------------
def test_f8_fail_closed_without_crypto_handles(tmp_path):
    """A listener with configured peers but NO crypto handle refuses to
    boot; the escape hatch and a real handle both allow the build."""
    from federation.config import Recipient

    peered = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", routes=("http~https://b",), http_token="t-b")
        ],
    )
    with pytest.raises(RuntimeError):
        create_listener_app(peered, inbox_dir=tmp_path / "inbox")

    hatched = NodeConfig(
        node_name="fed-a",
        recipients=list(peered.recipients),
        allow_plaintext_legacy=True,
    )
    app = create_listener_app(hatched, inbox_dir=tmp_path / "inbox2")
    assert app is not None

    crypto_cfg = NodeConfig(node_name="fed-a", recipients=[])
    # no peering → the guard is not consulted, the legacy listener builds
    assert create_listener_app(
        crypto_cfg, inbox_dir=tmp_path / "inbox3"
    ) is not None


def test_f8_escape_hatch_flag_is_configurable_from_node_yaml():
    from federation.config import load_node_config_from_dict

    on = load_node_config_from_dict(
        {"federation": {
            "recipients": [{"id": "fed-b", "routes": ["http~https://b"]}],
            "allow_plaintext_legacy": True,
        }}
    )
    assert on.allow_plaintext_legacy is True
    off = load_node_config_from_dict({"federation": {}})
    assert off.allow_plaintext_legacy is False


# ---------------------------------------------------------------------------
# F9 — plaintext-HTTP transports log a loud warning (no block)
# ---------------------------------------------------------------------------
def test_f9_connect_warns_on_plain_http_with_token(caplog):
    import logging

    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    # B2: the F9 warning path means the plaintext opt-in is on.
    t.allow_http = True
    # connect() probes the discover endpoint — answer it without a socket.
    t._mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=[])
    )
    with caplog.at_level(logging.WARNING, logger="federation.http"):
        t.connect("http://127.0.0.1:9999", "sekrit-token")
    assert "token over unencrypted http" in caplog.text


def test_f9_routed_mode_warns_on_plain_http_target(caplog):
    import logging

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    # B2: the warning path is the explicit opt-in.
    t.allow_http = True
    t.route_config = {"http~http://r": ("http://remote:8791", "tok-r")}
    with caplog.at_level(logging.WARNING, logger="federation.http"):
        client = t._client_for_route("http~http://r")
    assert client is not None
    assert "token over unencrypted http" in caplog.text


# ---------------------------------------------------------------------------
# F10 — bearer-token comparison is constant-time (hmac.compare_digest loop)
# ---------------------------------------------------------------------------
def test_f10_token_comparison_goes_through_hmac_compare_digest(
    client, monkeypatch
):
    """The auth path compares candidate tokens with a constant-time
    primitive instead of a dict lookup (the accepted map's slots must not
    leak through timing)."""
    import hmac as hmac_mod

    from federation import listener as listener_mod

    real = hmac_mod.compare_digest
    calls: list[tuple[str, str]] = []

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(listener_mod.hmac, "compare_digest", spy)
    tc, _inbox = client
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "f10-ok", "type": "task", "payload": {}},
        headers=AUTH,
    )
    assert r.status_code == 202
    assert calls, "auth must use hmac.compare_digest, not dict lookups"


def test_f10_wrong_token_is_still_401(client):
    """Constant-time comparison must keep rejecting unknown tokens."""
    tc, _inbox = client
    r = tc.post(
        "/fed/v1/inbox",
        json={"message_id": "f10-bad", "type": "task", "payload": {}},
        headers={"Authorization": "Bearer not-the-token"},
    )
    assert r.status_code == 401


# ------------------------------------------------------------------ #
# Copilot review 2026-12-13: B1 (correlation bind), B2 (http enforce),
# B3 (F8 relocation: the daemon entry builds the receiver handles)
# ------------------------------------------------------------------ #

def _b3_yaml(r_static_b64: str, r_sign_b64: str) -> str:
    return (
        "node_name: fed-b\n"
        "federation:\n"
        "  listener_token: tok-a\n"
        "  recipients:\n"
        "    - id: fed-a\n"
        f"      peer_public_key: \"{r_static_b64}\"\n"
        f"      sign_public_key: \"{r_sign_b64}\"\n"
        "      routes:\n"
        "        - http~https://fed-a:8791\n"
    )


def _b3_keypairs() -> "dict[str, dict[str, Any]]":
    from nacl.public import PrivateKey as _X25519
    from nacl.signing import SigningKey as _Ed
    from federation.crypto import encode_public_key, public_key_fingerprint

    def one(box_key: object, sign_key: object) -> dict[str, object]:
        return {
            "static_sk": bytes(box_key),  # private half
            "static_pk": bytes(box_key.public_key),
            "seed": bytes(sign_key),  # 32-byte seed
            "sign_pk": bytes(sign_key.verify_key),
            "static_pk_b64": encode_public_key(bytes(box_key.public_key)),
            "sign_pk_b64": encode_public_key(bytes(sign_key.verify_key)),
            "sign_fp": public_key_fingerprint(bytes(sign_key.verify_key)),
        }

    return {
        "rx": one(_X25519.generate(), _Ed.generate()),
        "tx": one(_X25519.generate(), _Ed.generate()),
    }


def test_b3_daemon_entry_refuses_without_attached_pairing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Copilot B3: peering config + no attached pairing + no opt-in => the
    daemon entry point refuses to boot (previously it refused ALWAYS,
    including healthy mesh boots — the fix keeps the guard, correct site)."""
    from federation import paths as fed_paths
    from federation.listener import create_app_from_config_file

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    keys = _b3_keypairs()
    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(
        _b3_yaml(keys["tx"]["static_pk_b64"], keys["tx"]["sign_pk_b64"])
    )
    with pytest.raises(RuntimeError, match="F8 fail-closed"):
        create_app_from_config_file(str(cfg_path))


def test_b3_daemon_entry_boots_and_decrypts_sealed_v2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Copilot B3: with an attached pairing the entry point builds the
    receiver handles, boots, and decrypts a sealed v2 task (E2E)."""
    import json as _json

    from federation import envelope as envelope_mod
    from federation import paths as fed_paths
    from federation.crypto import V2Crypto
    from federation.index import MetadataIndex
    from federation.listener import create_app_from_config_file
    from federation.paths import node_state_db_path

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    keys = _b3_keypairs()
    tx = keys["tx"]

    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(_b3_yaml(tx["static_pk_b64"], tx["sign_pk_b64"]))
    # First boot: the entry creates the node's own identity keys (auto-gen,
    # written back into node.yaml) and refuses — no attached pairing yet.
    with pytest.raises(RuntimeError, match="F8 fail-closed"):
        create_app_from_config_file(str(cfg_path))
    import yaml as _yaml
    from nacl.public import PrivateKey as _X25519
    from nacl.signing import SigningKey as _Ed

    from federation.crypto import decode_public_key

    raw_cfg = _yaml.safe_load(cfg_path.read_text())
    identity_sk = decode_public_key(raw_cfg["federation"]["pairing"]["identity_key"])
    signing_seed = decode_public_key(raw_cfg["federation"]["crypto"]["signing_seed"])

    index = MetadataIndex(node_state_db_path())
    # Copilot round 2 (A1): the REAL row shape a handshake leaves behind —
    # ``fingerprint`` is the X25519 STATIC fingerprint (the hello's identity
    # claim), ``sign_fingerprint`` the Ed25519 verify-key fingerprint. The
    # old upsert wrote fingerprint=sign_fp, which hid the A1 bug (the
    # receiver-handle map keyed by the static fingerprint would 400 every
    # genuine v2 message). Decrypt must STILL work.
    from federation.crypto import public_key_fingerprint as _pk_fp

    index.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        fingerprint=_pk_fp(tx["static_pk"]),
        state="attached",
        route="http~https://fed-a:8791",
        key_offer=tx["static_pk_b64"],
        sign_public_key=tx["sign_pk_b64"],
        sign_fingerprint=tx["sign_fp"],
        direction="inbound",
    )

    app = create_app_from_config_file(str(cfg_path))
    client = TestClient(app)
    # The sender seals with OUR identity pk (the entry's auto-generated key).
    sender_crypto = V2Crypto(
        static_sk=tx["static_sk"],  # type: ignore[arg-type]
        sign_seed=tx["seed"],  # type: ignore[arg-type]
        remote_static_pk=bytes(_X25519(identity_sk).public_key),
        remote_sign_pk=bytes(_Ed(signing_seed).verify_key),
    )
    plain = {
        "message_id": "msg-b3-e2e",
        "type": "task",
        "direction": "forward",
        "capability": "cap-x",
        "remote_task_id": "s1",
        "payload": {"n": 1},
        "_origin": {"peer": "fed-a"},
    }
    sealed = envelope_mod.seal(
        sender_crypto, plain, message_id="msg-b3-e2e", route="http~https://fed-a:8791"
    )
    resp = client.post(
        "/fed/v1/inbox", json=sealed, headers={"Authorization": "Bearer tok-a"}
    )
    assert resp.status_code == 202, resp.json()
    # The stored file is the plaintext inner envelope — decryption worked.
    from federation.paths import federation_root

    stored = (federation_root() / "_self" / "inbox" / "msg-b3-e2e.json").read_text()
    assert _json.loads(stored)["payload"] == {"n": 1}
    # B1 companion: the verified fingerprint rides the stored message.
    assert _json.loads(stored)["_sender_fp"] == tx["sign_fp"]


def test_b2_connect_rejects_http_by_default() -> None:
    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    with pytest.raises(ValueError, match="insecure transport denied"):
        t.connect("http://fed-a:8791", "tok")
    assert t._client is None


def test_b2_connect_allows_http_on_explicit_opt_in() -> None:
    import httpx as _httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.allow_http = True

    def handler(request: _httpx.Request) -> _httpx.Response:
        return _httpx.Response(200, json={"ok": True})

    t._mock_transport = _httpx.MockTransport(handler)
    t.connect("http://fed-a:8791", "tok")  # must not raise
    assert t._client is not None


def test_b2_routed_http_target_refused_without_optin() -> None:
    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.route_config = {"http~fed-a": ("http://fed-a:8791", "tok")}
    assert t._client_for_route("http~fed-a") is None  # stays queued


def test_b1_correlation_binds_claim_to_verified_fp() -> None:
    """A v2 message's claimed peer must be bound to the verified fingerprint
    before it completes a correlation (B1)."""
    from types import SimpleNamespace

    import federation.federation_node as fn

    rows = [{"cluster_id": "fed-a", "fingerprint": "aabbccdd"}]
    fake = SimpleNamespace(
        index=SimpleNamespace(pairings_by_fingerprint=lambda fp, **kw: rows)
    )
    env = {"_origin": {"peer": "fed-a"}, "_sender_fp": "aabbccdd"}
    assert fn.FederationDaemon._correlation_scope(fake, None, env) == "fed-a"
    # Unbound: the claim carries no attribution.
    fake.index = SimpleNamespace(pairings_by_fingerprint=lambda fp, **kw: rows)
    env2 = {"_origin": {"peer": "fed-z"}, "_sender_fp": "aabbccdd"}
    assert fn.FederationDaemon._correlation_scope(fake, None, env2) == ""
