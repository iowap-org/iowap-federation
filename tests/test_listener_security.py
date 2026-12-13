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
# F2 — envelope freshness + persistent replay guard (appended below)
# ---------------------------------------------------------------------------
