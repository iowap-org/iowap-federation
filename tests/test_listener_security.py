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

from pathlib import Path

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
    """
    return NodeConfig(
        node_name="fed-a",
        recipients=[],
        listener_token="fed_t_secret",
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
# F2 — envelope freshness (created_at mandated for v2, age window) + the
# persistent replay guard
# ---------------------------------------------------------------------------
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

