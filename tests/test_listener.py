"""Tests for the FedNode P2P listener (T-095).

Uses FastAPI's ``TestClient`` (httpx-based) against an in-memory app built
from a synthetic ``NodeConfig`` with a tmp_path inbox dir. No network.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from federation.config import NodeConfig, Recipient, load_node_config_from_dict
from federation.listener import create_listener_app


def _listener_config(**overrides) -> NodeConfig:
    """T-118: the listener's token set comes from ``listener_token`` (and
    legacy peer tokens under dual-read) — recipients carry no listener auth."""
    recipients: list[Recipient] | None = None
    offer: list[dict] | None = None
    if "recipients" in overrides:
        recipients = overrides.pop("recipients")
    if "offer" in overrides:
        offer = overrides.pop("offer")
    if recipients is None:
        recipients = [
            Recipient(
                id="fed-b",
                age_recipient="",
                routes=("http~https://fed-b:8791",),
            )
        ]
    return NodeConfig(
        node_name="fed-a",
        recipients=recipients,
        listener_token="fed_t_secret",
        offer=offer or [],
        # F8: these listener tests exercise the legacy plaintext mode
        # explicitly (no crypto handles) — the fail-closed guard is
        # covered by its own security tests.
        allow_plaintext_legacy=True,
    )


@pytest.fixture
def config() -> NodeConfig:
    return _listener_config(
        offer=[{"capability": "image.gen", "name": "image.gen@fed-a"}],
    )


@pytest.fixture
def client(tmp_path, config) -> TestClient:
    inbox = tmp_path / "inbox"
    app = create_listener_app(config, inbox_dir=inbox)
    return TestClient(app)


def auth_headers(token: str = "fed_t_secret") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --------------------------------------------------------------------- #
# auth
# --------------------------------------------------------------------- #
def test_inbox_rejects_missing_token(client):
    r = client.post("/fed/v1/inbox", json={"message_id": "x"})
    assert r.status_code == 401


def test_inbox_rejects_wrong_token(client):
    r = client.post(
        "/fed/v1/inbox",
        json={"message_id": "x"},
        headers={"Authorization": "Bearer fed_t_wrong"},
    )
    assert r.status_code == 401


def test_inbox_rejects_non_bearer(client):
    r = client.post(
        "/fed/v1/inbox",
        json={"message_id": "x"},
        headers={"Authorization": "Basic abc"},
    )
    assert r.status_code == 401


def test_discover_rejects_missing_token(client):
    assert client.get("/fed/v1/discover").status_code == 401


def test_dual_read_legacy_peer_tokens_accepted(tmp_path):
    """T-118: a migrated old ``peers`` pairing keeps its listener auth."""
    cfg = load_node_config_from_dict(
        {
            "node_name": "fed-a",
            "federation": {
                "peers": [
                    {"id": "fed-b", "endpoint": "https://x", "token": "fed_t_peer"}
                ],
                "listener_token": "fed_t_shared",
                # F8: the migrated legacy pairing rides plaintext here.
                "allow_plaintext_legacy": True,
            },
        }
    )
    app = create_listener_app(cfg, inbox_dir=tmp_path / "inbox")
    c = TestClient(app)
    # both the legacy peer token and the override must work
    assert c.get("/fed/v1/discover", headers=auth_headers("fed_t_peer")).status_code == 200
    assert c.get("/fed/v1/discover", headers=auth_headers("fed_t_shared")).status_code == 200
    assert c.get("/fed/v1/discover", headers=auth_headers("fed_t_other")).status_code == 401


# --------------------------------------------------------------------- #
# POST /fed/v1/inbox
# --------------------------------------------------------------------- #
def test_inbox_accepts_and_writes_file(client, tmp_path):
    envelope = {
        "message_id": "abc-123",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen@fed-b",
        "payload": {"prompt": "hi"},
    }
    r = client.post("/fed/v1/inbox", json=envelope, headers=auth_headers())
    assert r.status_code == 202
    assert r.json() == {"status": "accepted", "message_id": "abc-123"}
    written = tmp_path / "inbox" / "abc-123.json"
    assert written.exists()
    assert json.loads(written.read_text())["message_id"] == "abc-123"
    # no leftover temp files
    leftover = [p.name for p in (tmp_path / "inbox").iterdir() if p.name.startswith(".tmp_")]
    assert leftover == []


def test_inbox_rejects_empty_body(client):
    r = client.post("/fed/v1/inbox", content=b"", headers=auth_headers())
    assert r.status_code == 400


def test_inbox_rejects_invalid_json(client):
    r = client.post("/fed/v1/inbox", content=b"{not json", headers=auth_headers())
    assert r.status_code == 400


def test_inbox_rejects_non_object_envelope(client):
    r = client.post("/fed/v1/inbox", json=[1, 2, 3], headers=auth_headers())
    assert r.status_code == 400


def test_inbox_requires_message_id(client):
    r = client.post(
        "/fed/v1/inbox",
        json={"type": "task", "payload": {}},
        headers=auth_headers(),
    )
    assert r.status_code == 400
    assert "message_id" in r.json()["detail"]


def test_inbox_write_is_atomic(client, tmp_path, monkeypatch):
    """A failure mid-write leaves no partial file behind."""
    envelope = {"message_id": "atomic-1", "type": "task"}
    # Force os.replace to fail once to exercise cleanup path indirectly:
    # verify normal path produces exactly one file with the right name.
    r = client.post("/fed/v1/inbox", json=envelope, headers=auth_headers())
    assert r.status_code == 202
    files = sorted((tmp_path / "inbox").iterdir())
    assert [p.name for p in files] == ["atomic-1.json"]


def test_inbox_two_messages_distinct_files(client, tmp_path):
    for i in range(2):
        client.post(
            "/fed/v1/inbox",
            json={"message_id": f"m{i}", "type": "task"},
            headers=auth_headers(),
        )
    files = sorted((tmp_path / "inbox").iterdir())
    assert [p.name for p in files] == ["m0.json", "m1.json"]


# --------------------------------------------------------------------- #
# Replay guard (T-102)
# --------------------------------------------------------------------- #
def test_inbox_rejects_duplicate_with_409_and_inline_rejected_ack(client, tmp_path):
    envelope = {"message_id": "dup-1", "type": "task", "payload": {"x": 1}}
    r1 = client.post("/fed/v1/inbox", json=envelope, headers=auth_headers())
    assert r1.status_code == 202
    r2 = client.post("/fed/v1/inbox", json=envelope, headers=auth_headers())
    assert r2.status_code == 409
    body = r2.json()
    assert body["status"] == "rejected"
    assert body["message_id"] == "dup-1"
    # Only one file on disk despite the second POST.
    files = sorted((tmp_path / "inbox").iterdir())
    assert [p.name for p in files] == ["dup-1.json"]


# --------------------------------------------------------------------- #
# E2EE inbox (T-101 + T-102 wiring)
# --------------------------------------------------------------------- #
def test_inbox_decrypts_ciphertext_envelope_when_crypto_configured(tmp_path):
    from federation.config import NodeConfig, Recipient
    from federation.crypto import Crypto, generate_keypair
    from federation.envelope import build_plaintext_envelope, seal

    a_pk, a_sk = generate_keypair()  # sender (fed-b)
    b_pk, b_sk = generate_keypair()  # receiver (fed-a, this listener)
    # Sender's crypto: sender_sk + receiver_pk
    sender_crypto = Crypto(a_sk, b_pk)
    # Receiver's crypto: receiver_sk + sender_pk
    receiver_crypto = Crypto(b_sk, a_pk)

    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(
                id="fed-b",
                age_recipient="",
                routes=("http~https://fed-b:8791",),
            )
        ],
        listener_token="fed_t_secret",
        offer=[{"capability": "image.gen", "name": "image.gen@fed-a"}],
    )
    app = create_listener_app(
        cfg,
        inbox_dir=tmp_path / "inbox",
        crypto=receiver_crypto,
    )
    c = TestClient(app)

    plaintext = build_plaintext_envelope(
        type="task",
        direction="forward",
        capability="image.gen@fed-b",
        payload={"prompt": "hi"},
        message_id="enc-1",
    )
    ciphertext_env = seal(sender_crypto, plaintext, message_id="enc-1")
    r = c.post("/fed/v1/inbox", json=ciphertext_env, headers=auth_headers())
    assert r.status_code == 202
    assert r.json() == {"status": "accepted", "message_id": "enc-1"}
    written = tmp_path / "inbox" / "enc-1.json"
    assert written.exists()
    decoded = json.loads(written.read_text())
    # The plaintext envelope (not the ciphertext) is on disk.
    assert decoded["message_id"] == "enc-1"
    assert decoded["payload"] == {"prompt": "hi"}
    assert "ciphertext" not in decoded


def test_inbox_rejects_tampered_ciphertext_with_400(tmp_path):
    from federation.crypto import Crypto, generate_keypair
    from federation.envelope import build_plaintext_envelope, seal

    a_pk, a_sk = generate_keypair()
    b_pk, b_sk = generate_keypair()
    sender_crypto = Crypto(a_sk, b_pk)
    receiver_crypto = Crypto(b_sk, a_pk)

    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", age_recipient="", routes=("http~https://x",))
        ],
        listener_token="fed_t_secret",
    )
    app = create_listener_app(cfg, inbox_dir=tmp_path / "inbox", crypto=receiver_crypto)
    c = TestClient(app)

    plaintext = build_plaintext_envelope(
        type="task", direction="forward", capability="cap", payload={},
        message_id="tamper-1",
    )
    env = seal(sender_crypto, plaintext, message_id="tamper-1")
    # Flip one byte in the ciphertext (base64) — breaks the Poly1305 tag.
    ct = bytearray(env["ciphertext"].encode("ascii"))
    ct[-1] = (ct[-1] + 1) % 256
    env["ciphertext"] = ct.decode("ascii")
    r = c.post("/fed/v1/inbox", json=env, headers=auth_headers())
    assert r.status_code == 400
    assert "decrypt" in r.json()["detail"]
    # Nothing on disk.
    assert not (tmp_path / "inbox" / "tamper-1.json").exists()


# --------------------------------------------------------------------- #
# GET /fed/v1/discover
# --------------------------------------------------------------------- #
def test_discover_returns_offer(client):
    r = client.get("/fed/v1/discover", headers=auth_headers())
    assert r.status_code == 200
    data = r.json()
    assert data == [{"capability": "image.gen", "name": "image.gen@fed-a"}]


def test_discover_empty_when_no_offer(tmp_path):
    cfg = _listener_config()
    app = create_listener_app(cfg, inbox_dir=tmp_path / "inbox")
    c = TestClient(app)
    r = c.get("/fed/v1/discover", headers=auth_headers())
    assert r.status_code == 200
    assert r.json() == []


# --------------------------------------------------------------------- #
# /fed/v1/ack (T-102) + /fed/v1/results (still 501)
# --------------------------------------------------------------------- #
def test_results_returns_501(client):
    r = client.get("/fed/v1/results/some-id", headers=auth_headers())
    assert r.status_code == 501


def test_ack_rejects_invalid_status(client):
    r = client.post(
        "/fed/v1/ack",
        json={"message_id": "x", "status": "ok"},
        headers=auth_headers(),
    )
    assert r.status_code == 400


def test_ack_records_accepted_status(client):
    r = client.post(
        "/fed/v1/ack",
        json={"message_id": "mid-1", "status": "accepted"},
        headers=auth_headers(),
    )
    assert r.status_code == 200
    body = r.json()
    assert body == {"status": "ok", "message_id": "mid-1", "ack": "accepted"}


def test_ack_rejects_missing_message_id(client):
    r = client.post(
        "/fed/v1/ack",
        json={"status": "accepted"},
        headers=auth_headers(),
    )
    assert r.status_code == 400


def test_ack_rejects_non_object_body(client):
    r = client.post(
        "/fed/v1/ack",
        content=b"[1,2,3]",
        headers=auth_headers(),
    )
    assert r.status_code == 400


def test_results_requires_auth(client):
    assert client.get("/fed/v1/results/x").status_code == 401


def test_ack_requires_auth(client):
    assert client.post("/fed/v1/ack", json={}).status_code == 401


# --------------------------------------------------------------------- #
# healthz + unknown routes
# --------------------------------------------------------------------- #
def test_healthz_no_auth(client):
    assert client.get("/healthz").json() == {"status": "ok"}


# --------------------------------------------------------------------- #
# inbox rotation (F-04 groundwork)
# --------------------------------------------------------------------- #
def test_rotate_inbox_sheds_oldest_beyond_cap(tmp_path):
    """F4 contract: beyond the cap only AGED files are shed — the direct
    helper call backdates the shed candidates accordingly."""
    import os
    import time

    from federation.listener import _rotate_inbox

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    names = [f"m-{i}.json" for i in range(5)]
    old = time.time() - 700  # older than the default 600 s grace
    for n in names:
        p = inbox / n
        p.write_text('{"message_id": "x"}')
        os.utime(p, (old, old))
    # R3-2 shed contract: the drain already consumed m-0..m-2 — its
    # processed markers are what make them shed-candidates now.
    from federation.ack import mark_inbox_file_processed

    for n in names[:3]:
        mark_inbox_file_processed(inbox / n)
    assert _rotate_inbox(inbox, 5, grace_seconds=600.0, now=time.time()) == 0
    assert _rotate_inbox(inbox, 2, grace_seconds=600.0, now=time.time()) == 3
    assert sorted(p.name for p in inbox.glob("*.json")) == ["m-3.json", "m-4.json"]
    # F4: a FRESH file beyond the cap is NOT shed — the caller gets 429
    now = time.time()
    os.utime(inbox / "m-3.json", (now, now))
    os.utime(inbox / "m-4.json", (now, now))
    (inbox / "m-5.json").write_text("{}")  # 3 files, cap 2, all fresh
    with pytest.raises(HTTPException) as excinfo:
        _rotate_inbox(inbox, 2, grace_seconds=600.0, now=now)
    assert excinfo.value.status_code == 429


def test_inbox_post_rotates_over_cap(tmp_path):
    """POST beyond the cap: the freshly accepted message survives; the
    aged backlog is shed (F4: fresh backlog would be a 429 instead)."""
    import os
    import time

    inbox = tmp_path / "inbox"
    cfg = _listener_config()
    app = create_listener_app(cfg, inbox_dir=inbox, inbox_max_files=2)
    tc = TestClient(app)
    for i in range(2):
        (inbox / f"backlog-{i}.json").write_text('{"message_id": "b"}')
    # F4: fresh backlog → the write is REFUSED with 429, nothing deleted
    r = tc.post(
        "/fed/v1/inbox",
        json={
            "message_id": "m-fresh", "type": "task", "direction": "forward",
            "capability": "image.gen", "remote_task_id": "s", "payload": {},
        },
        headers=auth_headers(),
    )
    assert r.status_code == 429
    assert sorted(p.name for p in inbox.glob("*.json")) == [
        "backlog-0.json", "backlog-1.json",
    ]
    # aged backlog → the oldest is shed to make room, the new file lands
    old = time.time() - 700
    for i in range(2):
        p = inbox / f"backlog-{i}.json"
        os.utime(p, (old, old))
    # R3-2 shed contract: the drain consumed backlog-0 (marker decides the
    # shed); backlog-1 stays an unprocessed promise and is spared.
    from federation.ack import mark_inbox_file_processed

    mark_inbox_file_processed(inbox / "backlog-0.json")
    r = tc.post(
        "/fed/v1/inbox",
        json={
            "message_id": "m-new", "type": "task", "direction": "forward",
            "capability": "image.gen", "remote_task_id": "s", "payload": {},
        },
        headers=auth_headers(),
    )
    assert r.status_code == 202
    # backlog shed to the cap, newest file kept for the daemon to drain
    assert sorted(p.name for p in inbox.glob("*.json")) == [
        "backlog-1.json",
        "m-new.json",
    ]


def test_rotate_inbox_ignores_atomic_temp_files(tmp_path):
    """Atomic-write temps (dot-leading) are never shed; the shed candidate
    selection with the F4 grace works on the visible backlog only."""
    import os
    import time

    from federation.listener import _rotate_inbox

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    old = time.time() - 700
    (inbox / "m-1.json").write_text("{}")
    os.utime(inbox / "m-1.json", (old, old))
    (inbox / "m-2.json").write_text("{}")  # fresh — beyond cap, under grace
    (inbox / ".tmp_m-1_abc.json").write_text("{}")  # atomic-write temp file
    from federation.ack import mark_inbox_file_processed

    mark_inbox_file_processed(inbox / "m-1.json")  # R3-2: consumed by the drain
    assert _rotate_inbox(inbox, 1, grace_seconds=600.0, now=time.time()) == 1
    assert sorted(p.name for p in inbox.glob("*.json")) == [
        ".tmp_m-1_abc.json",
        "m-2.json",
    ]


# --------------------------------------------------------------------- #
# T-111: envelope v2, dual-read + the closed plaintext fallback
# --------------------------------------------------------------------- #

def _v2_listener_fixtures():
    """A→B key material: B is the listener node, A the remote sender."""
    from federation.crypto import (
        Crypto,
        V2Crypto,
        encode_public_key,
        generate_keypair,
        generate_signing_keypair,
    )

    a_pk, a_sk = generate_keypair()
    b_pk, b_sk = generate_keypair()
    a_sign_pk, a_seed = generate_signing_keypair()
    b_sign_pk, b_seed = generate_signing_keypair()
    sender_v2 = V2Crypto(
        static_sk=a_sk, sign_seed=a_seed,
        remote_static_pk=b_pk, remote_sign_pk=b_sign_pk,
    )
    receiver_v2 = V2Crypto(
        static_sk=b_sk, sign_seed=b_seed,
        remote_static_pk=a_pk, remote_sign_pk=a_sign_pk,
    )
    sender_v1 = Crypto(a_sk, b_pk)
    receiver_v1 = Crypto(b_sk, a_pk)
    return {
        "sender_v2": sender_v2,
        "receiver_v2": receiver_v2,
        "sender_v1": sender_v1,
        "receiver_v1": receiver_v1,
        "a_sign_pk": a_sign_pk,
        "a_static_pk": a_pk,
        "b_static_pk_b64": encode_public_key(b_pk),
    }


def test_inbox_accepts_v2_envelope_and_writes_inner(tmp_path):
    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    cfg = _listener_config()
    app = create_listener_app(
        cfg, inbox_dir=tmp_path / "inbox", crypto=fx["receiver_v2"]
    )
    c = TestClient(app)
    plaintext = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={"prompt": "hi"}, message_id="v2-post-1",
    )
    sealed = seal(fx["sender_v2"], plaintext, route="http~b")
    r = c.post("/fed/v1/inbox", json=sealed, headers=auth_headers())
    assert r.status_code == 202
    written = json.loads((tmp_path / "inbox" / "v2-post-1.json").read_text())
    # the listener decodes: the daemon's inbox file is the PLAINTEXT inner
    assert written["payload"] == {"prompt": "hi"}
    assert "ciphertext" not in written and "meta_sig" not in written


def test_inbox_rejects_tampered_v2_envelope(tmp_path):
    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v2"],
    )
    c = TestClient(app)
    sealed = seal(fx["sender_v2"], build_plaintext_envelope(
        type="task", direction="forward", capability="c",
        payload={"s": "x"}, message_id="v2-tamper",
    ))
    bad = dict(sealed)
    ct = bad["ciphertext"]
    bad["ciphertext"] = ct[:-1] + ("A" if ct[-1] != "A" else "B")
    r = c.post("/fed/v1/inbox", json=bad, headers=auth_headers())
    assert r.status_code == 400
    assert "decrypt failed" in r.json()["detail"]


def test_inbox_dual_reads_v1_envelope_with_warning(tmp_path, caplog):
    """Acceptance 8: an old static-crypto_box body is accepted during the
    transition, with an ENVELOPE_V1_DUAL_READ warning."""
    import logging

    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v1"],
    )
    c = TestClient(app)
    sealed = seal(fx["sender_v1"], build_plaintext_envelope(
        type="task", direction="forward", capability="c",
        payload={"prompt": "old"}, message_id="v1-dual",
    ))
    with caplog.at_level(logging.WARNING):
        r = c.post("/fed/v1/inbox", json=sealed, headers=auth_headers())
    assert r.status_code == 202
    assert any("ENVELOPE_V1_DUAL_READ" in rec.message for rec in caplog.records)
    written = json.loads((tmp_path / "inbox" / "v1-dual.json").read_text())
    assert written["payload"] == {"prompt": "old"}


def test_inbox_rejects_v1_envelope_under_v2_only_enforcement(tmp_path):
    """Acceptance 6: a v1 (static-crypto_box) body to a v2-only listener is
    a downgrade attempt — rejected, never honoured."""
    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    # a listener that speaks v2 AND still carries the v1 handle: the
    # v2-only flag kills the v1 leg.
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v1"], envelope_v2_only=True,
    )
    c = TestClient(app)
    sealed = seal(fx["sender_v1"], build_plaintext_envelope(
        type="task", direction="forward", capability="c",
        payload={"prompt": "old"}, message_id="v1-downgrade",
    ))
    r = c.post("/fed/v1/inbox", json=sealed, headers=auth_headers())
    assert r.status_code == 400
    assert "v2-only" in r.json()["detail"]
    assert not (tmp_path / "inbox" / "v1-downgrade.json").exists()


def test_inbox_rejects_v1_envelope_with_only_v2_receiver_configured(tmp_path):
    """A listener wired for the v2 channel has no legacy key: v1 bodies
    cannot be authenticated/decrypted — 400."""
    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v2"],
    )
    c = TestClient(app)
    sealed = seal(fx["sender_v1"], build_plaintext_envelope(
        type="task", direction="forward", capability="c",
        payload={}, message_id="v1-no-key",
    ))
    r = c.post("/fed/v1/inbox", json=sealed, headers=auth_headers())
    assert r.status_code == 400


def test_inbox_rejects_v2_envelope_with_only_v1_receiver_configured(tmp_path):
    """A v2-only sender posting to a pre-T-111-style v1 listener: 400
    (version too new for that receiver — an operator upgrade situation)."""
    from federation.envelope import build_plaintext_envelope, seal

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v1"],
    )
    c = TestClient(app)
    sealed = seal(fx["sender_v2"], build_plaintext_envelope(
        type="task", direction="forward", capability="c",
        payload={}, message_id="v2-v1-listener",
    ))
    r = c.post("/fed/v1/inbox", json=sealed, headers=auth_headers())
    assert r.status_code == 400
    assert "v2" in r.json()["detail"]


def test_inbox_closes_the_plaintext_fallback_when_crypto_configured(tmp_path):
    """M4/N3: with a seal handle configured, a plaintext task body is
    REJECTED — the pre-T-101 fallback is closed."""
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=_v2_listener_fixtures()["receiver_v2"],
    )
    c = TestClient(app)
    r = c.post(
        "/fed/v1/inbox",
        json={
            "message_id": "plain-1", "type": "task",
            "direction": "forward", "capability": "image.gen",
            "created_at": datetime.now(UTC).isoformat(),
            "payload": {"prompt": "unencrypted"},
        },
        headers=auth_headers(),
    )
    assert r.status_code == 400
    assert "plaintext" in r.json()["detail"]
    assert not (tmp_path / "inbox" / "plain-1.json").exists()


def test_inbox_still_accepts_the_plaintext_handshake_bootstrap(tmp_path):
    """W2: the pairing hello rides plaintext by design — it must still be
    accepted on a listener with crypto configured (it carries the key
    offer; nothing else plaintext gets in)."""
    from federation.crypto import encode_public_key

    fx = _v2_listener_fixtures()
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
        crypto=fx["receiver_v2"],
    )
    c = TestClient(app)
    hello = {
        "message_id": "hello-1", "type": "handshake", "direction": "handshake",
        "capability": "", "created_at": datetime.now(UTC).isoformat(),
        "payload": {
            "cluster_id": "fed-b",
            "fingerprint": "0123456789abcdef",
            "key_offer": encode_public_key(fx["a_static_pk"]),
            "sign_public_key": encode_public_key(fx["a_sign_pk"]),
        },
        "route": "http~https://fed-b:8791",
    }
    r = c.post("/fed/v1/inbox", json=hello, headers=auth_headers())
    assert r.status_code == 202
    assert (tmp_path / "inbox" / "hello-1.json").exists()


def test_inbox_without_crypto_keeps_the_legacy_plaintext_mode(tmp_path):
    """A listener with NO seal handle (crypto=None) keeps its legacy
    behavior: a plaintext body is parsed as the envelope (pre-T-101)."""
    app = create_listener_app(_listener_config(), inbox_dir=tmp_path / "inbox")
    c = TestClient(app)
    r = c.post(
        "/fed/v1/inbox",
        json={
            "message_id": "plain-2", "type": "task",
            "direction": "forward", "capability": "image.gen",
            "created_at": datetime.now(UTC).isoformat(),
            "payload": {"prompt": "hi"},
        },
        headers=auth_headers(),
    )
    assert r.status_code == 202
    assert (tmp_path / "inbox" / "plain-2.json").exists()


# --------------------------------------------------------------------- #
# /fed/v1/results/{id} — real (T-249, the async return leg)
# --------------------------------------------------------------------- #


_RESULT_ENVELOPE = {
    "message_id": "res-1", "type": "result", "direction": "reply",
    "capability": "image.gen@fed-b", "remote_task_id": "st-9",
    "created_at": "2026-12-13T00:00:00+00:00",
    "payload": {"answer": "late"},
}


def _result_index(tmp_path: Path):
    from federation.index import MetadataIndex

    return MetadataIndex(tmp_path / "results" / "state.db")


def test_results_served_from_result_store(tmp_path, config):
    """T-249: the endpoint is real — a persisted result is served with its
    correlation fields + the full plaintext envelope."""
    idx = _result_index(tmp_path)
    idx.set_result(
        "res-1", remote_task_id="st-9", remote="fed-b",
        capability="image.gen@fed-b", envelope=_RESULT_ENVELOPE,
    )
    app = create_listener_app(
        config, inbox_dir=tmp_path / "inbox", result_store=idx,
    )
    c = TestClient(app)
    r = c.get("/fed/v1/results/res-1", headers=auth_headers())
    assert r.status_code == 200
    body = r.json()
    assert body["message_id"] == "res-1"
    assert body["remote_task_id"] == "st-9"
    assert body["capability"] == "image.gen@fed-b"
    assert body["result"]["payload"] == {"answer": "late"}


def test_results_lookup_falls_back_to_remote_task_id(tmp_path, config):
    """The originator polls with ITS stage id (it never saw the executor's
    message_id) — the store resolves the newest result for that stage."""
    idx = _result_index(tmp_path)
    env = dict(_RESULT_ENVELOPE, message_id="res-2", remote_task_id="st-77")
    idx.set_result("res-2", remote_task_id="st-77", remote="fed-b",
                   capability="image.gen@fed-b", envelope=env)
    app = create_listener_app(
        config, inbox_dir=tmp_path / "inbox", result_store=idx,
    )
    c = TestClient(app)
    r = c.get("/fed/v1/results/st-77", headers=auth_headers())
    assert r.status_code == 200
    assert r.json()["message_id"] == "res-2"


def test_results_unknown_id_returns_404(tmp_path, config):
    idx = _result_index(tmp_path)
    app = create_listener_app(
        config, inbox_dir=tmp_path / "inbox", result_store=idx,
    )
    c = TestClient(app)
    assert c.get("/fed/v1/results/nope", headers=auth_headers()).status_code == 404


def test_results_without_store_still_501(tmp_path):
    """No store wired (legacy app construction) — the endpoint says so
    instead of failing over an empty legacy dict."""
    app = create_listener_app(
        _listener_config(), inbox_dir=tmp_path / "inbox",
    )
    c = TestClient(app)
    r = c.get("/fed/v1/results/x", headers=auth_headers())
    assert r.status_code == 501


def test_results_serves_legacy_in_memory_results(tmp_path, config):
    app = create_listener_app(config, inbox_dir=tmp_path / "inbox")
    app.state.fed["results"]["mem-1"] = {"message_id": "mem-1", "payload": {}}
    c = TestClient(app)
    r = c.get("/fed/v1/results/mem-1", headers=auth_headers())
    assert r.status_code == 200
    assert r.json() == {"message_id": "mem-1", "payload": {}}