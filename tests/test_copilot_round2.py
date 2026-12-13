"""Copilot review round 2 (Issue #5): Class A transport/boot + D2/D3.

Repro-first tests, one per finding; every test name carries its finding
id. Findings triaged against PR #3 code (2026-12-13):

* A1 — the listener receiver handles are keyed by the X25519 *static*
  fingerprint while the v2 wire ``sender_fp`` names the *signing*
  fingerprint: a genuine handshake-pinned v2 message must decrypt anyway.
* A2 — the daemon entry passes the node-level state.db only as
  ``result_store``; ``state["index"]`` (schema-pin gate, peer binding)
  must be wired too.
* A3 — routed-mode ``sync_inbox`` still calls ``_require_client()`` —
  every routed sync cycle raises instead of pulling results per route.
* A4 — a sealed v2 file in a shared transport inbox correlates on the
  encrypted ``_origin`` (scope resolves empty) and misses the
  ``_cryptos`` map — the drain deleted VALID work. The clear ``sender_fp``
  header picks the receiver handle instead; a handle-less file stays for
  a retry (after N missed cycles it is quarantined, never deleted).
* A5 — fail-closed at the body gate: plaintext tasks are rejected
  (``plaintext-closed``) unless NO crypto is configured AND the
  ``allow_plaintext_legacy`` hatch is set; the boot refusal is gone —
  fresh nodes boot and receive their first (plaintext) hello.
* D2 — ``PersistentReplayGuard.check_and_add`` claims in ONE atomic
  statement (two guards sharing one db agree on exactly one claim).
* D3 — ``node.yaml`` (and the recipients writer) are written 0600.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from federation.index import MetadataIndex


def _round2_keys() -> dict[str, Any]:
    """Two-sides key material: ``own`` (receiver) + ``tx`` (sender).

    Naming follows the b3 fixtures: the SENDER side (``tx``) holds the
    static X25519 pair AND the Ed25519 seed; the receiver side (``own``)
    holds the node's identity + signing material. Fingerprints carry the
    A1 semantics: ``static_fp`` is the X25519 identity fingerprint, the
    ``sign_fp`` is what the v2 wire sends in ``sender_fp``.
    """
    from federation.crypto import (
        encode_public_key,
        public_key_fingerprint,
    )
    from nacl.public import PrivateKey
    from nacl.signing import SigningKey

    tx_static = PrivateKey.generate()
    tx_sign_key = SigningKey.generate()
    own_static = PrivateKey.generate()
    own_sign_key = SigningKey.generate()
    tx_sign_pk = bytes(tx_sign_key.verify_key)
    return {
        "own_sk": bytes(own_static),
        "self_pk": bytes(own_static.public_key),
        "own_seed": bytes(own_sign_key),
        "own_sign_pk": bytes(own_sign_key.verify_key),
        "tx_sk": bytes(tx_static),
        "tx_pk": bytes(tx_static.public_key),
        "tx_seed": bytes(tx_sign_key),
        "tx_sign_pk": tx_sign_pk,
        "tx_pk_b64": encode_public_key(bytes(tx_static.public_key)),
        "tx_sign_b64": encode_public_key(tx_sign_pk),
        "sign_fp": public_key_fingerprint(tx_sign_pk),
        "static_fp": public_key_fingerprint(bytes(tx_static.public_key)),
    }


def _own_v2_crypto(keys: dict[str, Any]):
    """The receiver handle for ``tx`` messages, built the way the pinned
    pairing rows provide it (V2Crypto: own static sk + own seed + the
    sender's pinned static/sign keys)."""
    from federation.crypto import V2Crypto

    return V2Crypto(
        static_sk=keys["own_sk"],
        sign_seed=keys["own_seed"],
        remote_static_pk=keys["tx_pk"],
        remote_sign_pk=keys["tx_sign_pk"],
    )


def _tx_v2_sender(keys: dict[str, Any]):
    """The SENDER-side v2 handle (``tx`` seals to the ``own`` node)."""
    from federation.crypto import V2Crypto

    return V2Crypto(
        static_sk=keys["tx_sk"],
        sign_seed=keys["tx_seed"],
        remote_static_pk=keys["self_pk"],
        remote_sign_pk=keys["own_sign_pk"],
    )


# ---------------------------------------------------------------------------
# A1 — listener handles keyed by the SIGNING fingerprint
# ---------------------------------------------------------------------------
def test_a1_listener_handles_keyed_by_the_signing_fingerprint(tmp_path):
    """A real pairing row carries fingerprint=<static fp> AND
    sign_fingerprint=<sign fp>; the receiver handles must key by the
    SIGNING fingerprint (the v2 wire's ``sender_fp``) and decrypt a
    genuine sealed envelope."""
    from federation.envelope import build_plaintext_envelope
    from federation.envelope import open as envelope_open
    from federation.envelope import seal
    from federation.pairing import (
        PairingManager,
        make_listener_crypto_handles,
    )

    keys = _round2_keys()
    index = MetadataIndex(tmp_path / "state.db")
    pairing = PairingManager(
        cluster_id="fed-a",
        identity_sk=keys["own_sk"],
        index=index,
        sign_seed=keys["own_seed"],
    )
    # The REAL row shape a handshake leaves behind: fingerprint = the
    # X25519 static fp (the hello's identity claim), sign_fingerprint =
    # the Ed25519 verify-key fp (the T-252 offer). The OLD test upserted
    # fingerprint=sign_fp, which hid exactly this bug.
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=keys["static_fp"],
        state="attached",
        route="http~https://fed-b:8791",
        key_offer=keys["tx_pk_b64"],
        sign_public_key=keys["tx_sign_b64"],
        sign_fingerprint=keys["sign_fp"],
        direction="inbound",
    )

    handles = make_listener_crypto_handles(
        pairing, local_sk=keys["own_sk"], sign_seed=keys["own_seed"]
    )
    # A1: the map keys by the SIGNING fingerprint — for a real row the
    # static one is a DIFFERENT string, so the old keying misses.
    assert list(handles) == [keys["sign_fp"]]

    # The proof: a sealed v2 task from that sender decrypts via its handle.
    sender = _tx_v2_sender(keys)
    sent = build_plaintext_envelope(
        type="task",
        direction="forward",
        capability="cap-x",
        payload={"n": 11},
        message_id="a1-sealed-1",
    )
    sealed = seal(sender, sent, message_id="a1-sealed-1")
    handle = handles[sealed["sender_fp"]]
    inner, header = envelope_open(handle, sealed)
    assert inner["payload"] == {"n": 11}
    assert header["sender_fp"] == keys["sign_fp"]


# ---------------------------------------------------------------------------
# A2 — the daemon entry wires ``index`` (schema-pin gate live)
# ---------------------------------------------------------------------------
def _b3_boot_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, dict[str, Any], dict[str, dict[str, Any]]]:
    """The b3 constellation, READY to boot: node.yaml + an attached
    (A1-real-shape) pairing row + the same-fs pin store."""
    from federation import paths as fed_paths
    from federation.crypto import public_key_fingerprint
    from federation.paths import node_state_db_path
    from tests.test_listener_security import _b3_keypairs, _b3_yaml

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    keys = _b3_keypairs()
    tx = keys["tx"]
    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(_b3_yaml(tx["static_pk_b64"], tx["sign_pk_b64"]))
    index = MetadataIndex(node_state_db_path())
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        fingerprint=public_key_fingerprint(tx["static_pk"]),
        state="attached",
        route="http~https://fed-a:8791",
        key_offer=tx["static_pk_b64"],
        sign_public_key=tx["sign_pk_b64"],
        sign_fingerprint=tx["sign_fp"],
        direction="inbound",
    )
    return cfg_path, tx, keys


def test_a2_daemon_entry_wires_the_index_and_the_pin_gate_is_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The daemon entry must pass the node-level state.db as ``index`` too:
    ``state["index"]`` becomes non-None and the T-117 schema-pin gate runs
    LIVE (a drifting schema_hash on a pinned instance is a 409)."""
    from fastapi.testclient import TestClient
    from nacl.public import PrivateKey
    from nacl.signing import SigningKey

    import yaml as _yaml

    from federation.crypto import decode_public_key
    from federation.envelope import build_plaintext_envelope
    from federation.envelope import seal
    from federation.index import MetadataIndex
    from federation.listener import create_app_from_config_file
    from federation.paths import node_state_db_path
    from federation.crypto import V2Crypto

    cfg_path, tx, keys = _b3_boot_ready(tmp_path, monkeypatch)
    # pin the (fed-a, cap-x) instance to its honest form BEFORE the boot
    index = MetadataIndex(node_state_db_path())
    index.import_pin_check("fed-a", "cap-x", "hash-ok")

    app = create_app_from_config_file(str(cfg_path))
    # A2: the listener state carries the index now (the pin gate's source)
    assert app.state.fed["index"] is not None

    raw_cfg = _yaml.safe_load(cfg_path.read_text())
    identity_sk = decode_public_key(raw_cfg["federation"]["pairing"]["identity_key"])
    signing_seed = decode_public_key(raw_cfg["federation"]["crypto"]["signing_seed"])
    sender = V2Crypto(
        static_sk=tx["static_sk"],
        sign_seed=tx["seed"],
        remote_static_pk=bytes(PrivateKey(identity_sk).public_key),
        remote_sign_pk=bytes(SigningKey(signing_seed).verify_key),
    )

    def _post(mid: str, schema_hash: str) -> Any:
        task = build_plaintext_envelope(
            type="task", direction="forward", capability="cap-x",
            payload={"n": 1}, message_id=mid,
        )
        task["schema_hash"] = schema_hash
        task["_origin"] = {"peer": "fed-a"}
        return TestClient(app).post(
            "/fed/v1/inbox",
            json=seal(sender, task, message_id=mid, route="http~https://fed-a:8791"),
            headers={"Authorization": "Bearer tok-a"},
        )

    drifting = _post("a2-drift-1", "hash-drift")
    assert drifting.status_code == 409, drifting.json()
    assert drifting.json()["reason"] == "schema-pin"
    honest = _post("a2-pin-1", "hash-ok")
    assert honest.status_code == 202, honest.json()


# ---------------------------------------------------------------------------
# A3 — routed sync_inbox pulls per route (no _require_client crash)
# ---------------------------------------------------------------------------
def test_a3_routed_sync_inbox_pulls_per_route_and_skips_denied_route(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Routed mode must pull the pending results through each route's own
    client — the legacy-only ``_require_client()`` must stop crashing every
    production sync cycle. A route whose client is refused (B2: plaintext
    http:// without the opt-in) is SKIPPED with a warning, not fatal."""
    import logging

    import httpx

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.route_config = {
        "http~https://ok-side": ("https://ok-side:8791", "tok-ok"),
        "http~http://denied-side": ("http://denied-side:8791", "tok-bad"),
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "ok-side"
        mid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json={"message_id": mid, "payload": {"r": 1}})

    t._mock_transport = httpx.MockTransport(handler)
    t.pending_ids = {"res-a3-1"}

    inbox = tmp_path / "inbox"
    with caplog.at_level(logging.DEBUG, logger="federation.http"):
        pulled = t.sync_inbox(inbox)  # must NOT raise RuntimeError

    assert pulled == ["res-a3-1"]
    assert (inbox / "res-a3-1.json").exists()
    # the denied route was skipped with its loud log — no client was built
    assert "FED_HTTP_DENIED" in caplog.text
    assert list(t._routed_clients) == ["http~https://ok-side"]


def test_a3_routed_sync_inbox_no_pending_and_denied_only_route_is_quiet(
    tmp_path: Path,
) -> None:
    """Routed mode with nothing to pull answers [] — and no crash when the
    only configured route is the refused plaintext one."""

    from federation.transports.http_transport import HttpTransport

    t = HttpTransport({})
    t.route_config = {"http~http://denied-side": ("http://denied:8791", "t")}
    t.pending_ids = set()
    assert t.sync_inbox(tmp_path / "inbox") == []  # no RuntimeError


# ---------------------------------------------------------------------------
# A4 — shared-drain sealed v2: receiver handles by sender_fp, never a delete
# ---------------------------------------------------------------------------
@pytest.fixture
def _round2_fs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Redirect the federation paths into tmp_path (the isolated_fs base)."""
    from federation import paths as fed_paths

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def _fake_client():
    from tests.test_federation_node import FakeRelayClient

    return FakeRelayClient()


@pytest.fixture
def _fed_cfg():
    """A peered fed-node config; the image.gen instance is exposed (B1)."""
    from federation.config import NodeConfig, Recipient

    return NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", age_recipient="", routes=("http~https://fed-b:8791",))
        ],
        offer=[{"capability": "image.gen", "name": "image.gen", "fed": True}],
    )


def _a4_write_transport_inbox(
    fs: Path, transport: str, body: dict[str, Any]
) -> Path:
    """Write a file the way a shared transport delivery lands in the
    transport tree (``<federation_root>/inbox/<transport>/``)."""
    import json

    inbox = fs / "federation" / "inbox" / transport
    inbox.mkdir(parents=True, exist_ok=True)
    f = inbox / f"{body['message_id']}.json"
    f.write_text(json.dumps(body))
    return f


def _a4_daemon(fs, client, cfg, *, handles: "dict[str, Any] | None"):
    """The daemon wired the way main() does (A4): index + the SAME
    listener-side receiver handles (make_listener_crypto_handles with the
    node's own keys), built from the same pairing source."""
    from federation.federation_node import FederationDaemon
    from federation.index import MetadataIndex
    from federation.pairing import PairingManager, make_listener_crypto_handles
    from tests.test_copilot_round2 import _round2_keys

    keys = _round2_keys()
    index = MetadataIndex(fs / "federation" / "state.db")
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=keys["static_fp"],
        state="attached",
        route="http~https://fed-b:8791",
        key_offer=keys["tx_pk_b64"],
        sign_public_key=keys["tx_sign_b64"],
        sign_fingerprint=keys["sign_fp"],
        direction="inbound",
    )
    pairing = PairingManager(
        cluster_id="fed-a",
        identity_sk=keys["own_sk"],
        index=index,
        sign_seed=keys["own_seed"],
    )
    if handles is None:  # the real source, same as the listener entry
        handles = make_listener_crypto_handles(
            pairing, local_sk=keys["own_sk"], sign_seed=keys["own_seed"]
        )
    d = FederationDaemon(
        client,
        {"heartbeat_interval": 30},
        fed_config=cfg,
        forward_caps=["image.gen"],
        base_dir=fs,
        index=index,
        receiver_handles=handles,
    )
    return d, keys


def test_a4_shared_drain_sealed_v2_task_uses_receiver_handle_by_sender_fp(
    _round2_fs, _fake_client, _fed_cfg
) -> None:
    """A sealed v2 file in a shared transport inbox cannot correlate on its
    encrypted ``_origin`` — the drain selects the RECEIVER handle by the
    clear ``sender_fp`` (the wire's signing fingerprint) and processes the
    task. The old path deleted VALID work (``_cryptos['']`` miss)."""
    from federation.envelope import build_plaintext_envelope
    from federation.envelope import seal

    from tests.test_copilot_round2 import _tx_v2_sender

    d, keys = _a4_daemon(_round2_fs, _fake_client, _fed_cfg, handles=None)
    assert keys["sign_fp"] in d._receiver_handles  # A4 architecture: by sign fp

    sender = _tx_v2_sender(keys)
    task = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={"marker": "a4"}, message_id="a4-sealed-1",
    )
    task["_origin"] = {"peer": "fed-b"}
    sealed = seal(
        sender, task, message_id="a4-sealed-1", route="http~https://fed-b:8791"
    )
    f = _a4_write_transport_inbox(_round2_fs, "http", sealed)

    assert d._process_transport_inbox("http") == 1
    # the drain processed it — the local task carries the plaintext payload
    assert _fake_client.submit_calls, _fake_client.submit_calls
    assert _fake_client.submit_calls[0][1]["marker"] == "a4"
    assert not f.exists()  # consumed by processing, not deleted by a miss


def test_a4_shared_drain_sealed_v2_without_handle_stays_and_quarantines(
    _round2_fs, _fake_client, _fed_cfg, caplog
) -> None:
    """Without a handle the sealed file STAYS (retry — the pairing may
    attach later); only after N=5 missed drain cycles it is moved to the
    quarantine directory — never deleted."""
    import json
    import logging

    from federation.envelope import build_plaintext_envelope
    from federation.envelope import seal

    from tests.test_copilot_round2 import _tx_v2_sender

    d, keys = _a4_daemon(
        _round2_fs, _fake_client, _fed_cfg, handles={}
    )  # deliberately no receiver handles
    sender = _tx_v2_sender(keys)
    task = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={}, message_id="a4-sealed-nh-1",
    )
    task["_origin"] = {"peer": "fed-b"}
    sealed = seal(sender, task, message_id="a4-sealed-nh-1")
    f = _a4_write_transport_inbox(_round2_fs, "http", sealed)

    with caplog.at_level(logging.ERROR, logger="federation.federation_node"):
        for _ in range(5):
            d._process_transport_inbox("http")
    assert not f.exists()
    quarantined = list(
        (_round2_fs / "federation" / "_quarantine").glob("a4-sealed-nh-1*.json")
    )
    assert quarantined, "the sealed file must be quarantined, never deleted"
    assert json.loads(quarantined[0].read_text())["sender_fp"] == keys["sign_fp"]
    assert "INBOX_SEALED_NO_HANDLE" in caplog.text
    assert "INBOX_QUARANTINED" in caplog.text
    assert _fake_client.submit_calls == []  # nothing was wrongly executed


# ---------------------------------------------------------------------------
# D2 — PersistentReplayGuard claims in ONE atomic statement
# ---------------------------------------------------------------------------
def test_d2_replay_guard_claims_atomically_across_instances(tmp_path):
    """Two guard instances sharing ONE state.db must agree on exactly one
    claim. The old SELECT-then-INSERT raced across instances (separate
    locks, two connections): barrier-released threads on the same id
    double-claimed. Now the claim is ONE SQLite statement per call."""
    import threading

    from federation.lifecycle import PersistentReplayGuard

    db = tmp_path / "state.db"
    guard_a = PersistentReplayGuard(db, ttl=3600.0)
    guard_b = PersistentReplayGuard(db, ttl=3600.0)
    ids = [f"d2-race-{i}" for i in range(25)]  # 50 claim rounds across both
    claims: dict[str, int] = {}
    barrier = threading.Barrier(2)  # one waiting thread per guard
    lock = threading.Lock()

    def hammer(guard):
        def run():
            for mid in ids:
                barrier.wait()  # full field on the line, every round
                try:
                    claimed = guard.check_and_add(mid)
                except Exception:
                    claimed = False
                if claimed:
                    with lock:
                        claims[mid] = claims.get(mid, 0) + 1
        return run

    threads = [threading.Thread(target=hammer(guard_a)) for _ in range(1)]
    threads += [threading.Thread(target=hammer(guard_b)) for _ in range(1)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # each id is claimed EXACTLY once across both guard instances
    assert all(claims.get(mid, 0) == 1 for mid in ids), claims
    for mid in ids:
        assert mid in guard_a and mid in guard_b

    # the contract intact: release opens the slot again (F6)
    guard_a.release("d2-race-0")
    assert guard_a.check_and_add("d2-race-0") is True


def test_d2_replay_guard_expired_claim_rearms_and_corrupt_stays_closed(tmp_path):
    """A row past its TTL re-arms (the old per-row re-arm semantic); a row
    with an unparseable expiry never reopens (fail-closed, like the
    historical _parse_stored rule)."""
    from datetime import UTC, datetime, timedelta

    from federation.lifecycle import PersistentReplayGuard

    db = tmp_path / "state.db"
    guard = PersistentReplayGuard(db, ttl=3600.0)
    now = guard._now()
    old_expiry = datetime.now(UTC) - timedelta(seconds=10)
    with guard._conn:  # noqa: SIM115 — test-only direct seed
        guard._conn.execute(
            "INSERT INTO replay_seen (message_id, seen_at, expires_at) "
            "VALUES ('d2-expired', ?, ?)",
            (now.isoformat(), old_expiry.isoformat()),
        )
        guard._conn.execute(
            "INSERT INTO replay_seen (message_id, seen_at, expires_at) "
            "VALUES ('d2-corrupt', ?, 'garbage')",
            (now.isoformat(),),
        )
    assert guard.check_and_add("d2-expired") is True  # TTL past → fresh claim
    assert guard.check_and_add("d2-corrupt") is False  # never reopened
    with guard._conn:  # noqa: SIM115
        row = guard._conn.execute(
            "SELECT expires_at FROM replay_seen WHERE message_id = 'd2-corrupt'"
        ).fetchone()
    assert row["expires_at"] == "garbage"  # the closed row was not re-armed


# ---------------------------------------------------------------------------

def test_a1_sign_unpinned_pairing_builds_no_v2_handle(tmp_path, caplog):
    """A row without ANY sign material (pre-T-252 remote) is skipped: no
    sign fingerprint → no v2 handle — warned, never a wrong key."""
    import logging

    from federation.crypto import encode_public_key, public_key_fingerprint
    from federation.pairing import (
        PairingManager,
        make_listener_crypto_handles,
    )
    from nacl.public import PrivateKey

    own = PrivateKey.generate()
    index = MetadataIndex(tmp_path / "state.db")
    pairing = PairingManager(
        cluster_id="fed-a", identity_sk=bytes(own), index=index
    )
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=public_key_fingerprint(bytes(own.public_key)),
        state="attached",
        key_offer=encode_public_key(bytes(own.public_key)),
        direction="inbound",
    )
    with caplog.at_level(logging.WARNING, logger="federation.pairing"):
        handles = make_listener_crypto_handles(
            pairing, local_sk=bytes(own), sign_seed=None
        )
    assert handles == {}
    assert "v2 receiver handle" in caplog.text


# ---------------------------------------------------------------------------
# A5 — the plaintext gate closes; a pending pairing keeps the boot open
# ---------------------------------------------------------------------------
def _a5_config(**kw: Any) -> Any:
    """A listener config with NO peering and NO hatch (override freely)."""
    from federation.config import NodeConfig

    return NodeConfig(node_name="fed-a", listener_token="fed_t_secret", **kw)


def _a5_auth() -> dict[str, str]:
    return {"Authorization": "Bearer fed_t_secret"}


def _a5_plain_task(mid: str) -> dict[str, Any]:
    from datetime import UTC, datetime

    return {
        "message_id": mid,
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "created_at": datetime.now(UTC).isoformat(),
        "payload": {"prompt": "hi"},
    }


def test_a5_cryptoless_gate_rejects_the_plaintext_task(tmp_path, caplog):
    """A listener with NO crypto configured rejects a plaintext TASK
    (400 + MESSAGE_REJECTED reason=``plaintext-closed``) unless the
    operator opted into the plaintext-only legacy mode. The old gate let
    the body pass whenever the looked-up handle was ``None`` — including
    the dict-mode miss and the crypto-less listener."""
    import logging

    from fastapi.testclient import TestClient

    from federation.listener import create_listener_app

    app = create_listener_app(_a5_config(), inbox_dir=tmp_path / "inbox")
    with caplog.at_level(logging.INFO):
        r = TestClient(app).post(
            "/fed/v1/inbox",
            json=_a5_plain_task("a5-closed-1"),
            headers=_a5_auth(),
        )
    assert r.status_code == 400, r.json()
    assert "plaintext-closed" in r.json()["detail"]
    assert "MESSAGE_REJECTED" in caplog.text
    assert "plaintext-closed" in caplog.text  # reason='plaintext-closed'
    assert not (tmp_path / "inbox" / "a5-closed-1.json").exists()


def test_a5_hatch_keeps_the_plaintext_only_legacy_listener_open(tmp_path):
    """The explicit hatch keeps the legacy leg: crypto=None +
    ``allow_plaintext_legacy`` → a plaintext task still reaches the inbox
    (the pre-T-101 operators opted in)."""
    from fastapi.testclient import TestClient

    from federation.listener import create_listener_app

    app = create_listener_app(
        _a5_config(allow_plaintext_legacy=True), inbox_dir=tmp_path / "inbox"
    )
    r = TestClient(app).post(
        "/fed/v1/inbox", json=_a5_plain_task("a5-legacy-1"), headers=_a5_auth()
    )
    assert r.status_code == 202, r.json()
    assert (tmp_path / "inbox" / "a5-legacy-1.json").exists()


def test_a5_dict_handle_miss_keeps_the_gate_closed(tmp_path):
    """674 core: with per-pairing handles (dict mode) a plaintext task
    that names no known sender must NOT ride the look-up miss as an
    allowed plaintext — the gate closes it (400 plaintext-closed)."""
    from fastapi.testclient import TestClient

    from federation.listener import create_listener_app

    keys = _round2_keys()
    app = create_listener_app(
        _a5_config(),
        inbox_dir=tmp_path / "inbox",
        crypto={keys["sign_fp"]: _own_v2_crypto(keys)},  # the pinned sender only
    )
    r = TestClient(app).post(
        "/fed/v1/inbox", json=_a5_plain_task("a5-miss-1"), headers=_a5_auth()
    )
    assert r.status_code == 400, r.json()
    assert "plaintext-closed" in r.json()["detail"]


def test_a5_the_plaintext_handshake_bootstrap_still_rides_plaintext(tmp_path):
    """The pairing hello stays plaintext-by-design (W2): it is accepted
    on a dict-handles listener that closes every other plaintext body."""
    from datetime import UTC, datetime

    from fastapi.testclient import TestClient

    from federation.crypto import encode_public_key
    from federation.listener import create_listener_app

    keys = _round2_keys()
    app = create_listener_app(
        _a5_config(),
        inbox_dir=tmp_path / "inbox",
        crypto={keys["sign_fp"]: _own_v2_crypto(keys)},
    )
    hello = {
        "message_id": "a5-hello-1",
        "type": "handshake",
        "direction": "handshake",
        "capability": "",
        "created_at": datetime.now(UTC).isoformat(),
        "payload": {
            "cluster_id": "fed-b",
            "fingerprint": keys["static_fp"],
            "key_offer": encode_public_key(bytes.fromhex("ab" * 32)),
            "sign_public_key": keys["tx_sign_b64"],
        },
        "route": "http~https://fed-b:8791",
    }
    r = TestClient(app).post("/fed/v1/inbox", json=hello, headers=_a5_auth())
    assert r.status_code == 202, r.json()
    assert (tmp_path / "inbox" / "a5-hello-1.json").exists()


def test_a5_entry_boots_handshake_only_when_a_pairing_is_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """1101: the entry's boot refuse fires only when NOTHING is attached
    AND NOTHING is pending — a peered config that awaits its first hello
    boots (dict mode: the sealed gate stays closed until the pairing
    attaches and the E2 refresh serves the handle)."""
    from federation import paths as fed_paths
    from federation.crypto import public_key_fingerprint
    from federation.listener import create_app_from_config_file
    from federation.paths import node_state_db_path
    from tests.test_listener_security import _b3_keypairs, _b3_yaml

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    tx = _b3_keypairs()["tx"]
    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text(_b3_yaml(tx["static_pk_b64"], tx["sign_pk_b64"]))
    index = MetadataIndex(node_state_db_path())
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        fingerprint=public_key_fingerprint(tx["static_pk"]),
        state="pending",  # the hello is in flight — NOT attached yet
        route="http~https://fed-a:8791",
        key_offer=tx["static_pk_b64"],
        sign_public_key=tx["sign_pk_b64"],
        sign_fingerprint=tx["sign_fp"],
        direction="inbound",
    )
    app = create_app_from_config_file(str(cfg_path))  # must not raise
    state = app.state.fed
    assert state["crypto"] == {}  # dict mode — the body gate stays fail-closed
    assert state["index"] is not None  # A2 regression: still wired


# ---------------------------------------------------------------------------
# D3 — node.yaml (and the recipients writer) rest at 0600
# ---------------------------------------------------------------------------
def test_d3_node_yaml_writer_is_umask_proof_0600(tmp_path):
    """D3: ``node.yaml`` (listener token + identity/sign keys) is written
    0600 REGARDLESS of the process umask — private temp → chmod →
    os.replace, never a rights-drop window; a weaker pre-existing mode is
    swapped out, not widened."""
    import os

    import yaml

    from federation.pairing import _write_node_yaml

    raw = {"node_name": "fed-a", "federation": {"listener_token": "s3cret"}}
    old = os.umask(0)
    try:
        p = tmp_path / "sub" / "node.yaml"
        _write_node_yaml(p, raw)
        assert (p.stat().st_mode & 0o777) == 0o600
        assert yaml.safe_load(p.read_text()) == raw  # round-trip intact
        p.chmod(0o644)  # a pre-existing weaker file …
        _write_node_yaml(p, raw)
        assert (p.stat().st_mode & 0o777) == 0o600  # … is replaced, not widened
        assert not (tmp_path / "sub" / "node.yaml.tmp").exists()  # no leftover
    finally:
        os.umask(old)


def test_d3_key_and_recipients_writers_rest_the_file_0600(tmp_path):
    """The D3 anchors: the boot-time signing-seed writer and the
    recipients manager both land their node.yaml at 0600 under a hostile
    umask (the old ``tmp.write_text`` inherited it — world-readable keys)."""
    import os

    from federation.pairing import load_or_create_signing_seed
    from federation.recipients import RecipientManager

    old = os.umask(0)  # maximally permissive: the helper must not care
    try:
        seed_file = tmp_path / "node.yaml"
        seed = load_or_create_signing_seed(seed_file)
        assert len(seed) == 32
        assert (seed_file.stat().st_mode & 0o777) == 0o600

        mgr = RecipientManager(str(tmp_path / "recipients.yaml"))
        mgr.add("fed-b", routes=("http~https://fed-b:8791",))
        assert (mgr.path.stat().st_mode & 0o777) == 0o600
    finally:
        os.umask(old)
