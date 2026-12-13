"""Copilot-Runde 2 (issue #5) — repro-first tests for Class C + D1 + E1/E2.

* C1 — the result-return wiring (federation_node): an inbound forward is
  re-submitted into the local relay; the completion poll ships the executor
  result back to the origin and persists it (END-TO-END: task in → submit
  local → fake-completion → result message in the outbox + RESULT_PERSISTED).
* D1 — catalog attribution via the verified fingerprint: a sealed exchange
  claiming a cluster that the verified ``sender_fp`` is not bound to is
  rejected without touching any catalog (legacy plaintext keeps the
  documented sender-supplied attribution).
* E1 — the v2 frame traversal keeps O(n) copy cost (8 MiB correctness with
  frames/tags as the main contract + a soft scaling check, never a hard
  time assert on absolute machine speed).
* E2 — receiver-handle cache: a pairing approved after the boot snapshot is
  served on the next POST without a listener restart.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import pytest

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from tests.test_federation_node import (
    FakeRelayClient,
    FakeTransport,
    _two_node_v2_handles,
    _write_transport_inbox,
    make_routed_daemon,
    register,
)


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch):
    """Redirect federation paths into tmp_path so tests never touch ~/.relay."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path

# --------------------------------------------------------------------- #
# Shared fakes / helpers
# --------------------------------------------------------------------- #


class PollRelayClient(FakeRelayClient):
    """FakeRelayClient with pollable task views (the executor's own relay)."""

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
            capability,
            payload,
            name=name,
            priority=priority,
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
                            "stage_id": "local-s%d" % len(self.submit_calls),
                            "status": "pending",
                            "result": None,
                        }
                    ],
                },
            )
        return {"task_id": task_id, "stage_id": "local-s%d" % len(self.submit_calls)}

    def get_task(self, task_id: str) -> dict[str, Any]:
        self.get_task_calls.append(task_id)
        return self.task_views.get(task_id) or {
            "error": "not found",
            "task_id": task_id,
        }

    def complete_local(
        self, task_id: str, stage_id: str, result: dict[str, Any]
    ) -> None:
        """Flip the task view to completed (the 'executor finished' event)."""
        self.task_views[task_id] = {
            "task": {"task_id": task_id, "status": "completed"},
            "stages": [
                {"stage_id": stage_id, "status": "completed", "result": dict(result)}
            ],
        }


def _b_config(tmp_path: Path) -> NodeConfig:
    """Node B's config: one recipient (the origin A) with an http route."""
    return NodeConfig(
        node_name="fed-b",
        recipients=[
            Recipient(id="fed-a", age_recipient="", routes=("http~https://fed-a:8790",))
        ],
        # the executor side exposes the federated capability (the Expose ∩
        # Grant gate requires the ``fed: true`` offer entry on accept).
        offer=[{"capability": "image.gen", "name": "image.gen", "fed": True}],
    )


def _forward_envelope() -> dict[str, Any]:
    """A task forward the ORIGIN (fed-a) sent to node B (T-109/T-110 wire)."""
    return {
        "message_id": "fwd-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "st-10",
        "created_at": "2026-12-13T12:00:00+00:00",
        "payload": {"prompt": "draw a cat"},
        "_origin": {"peer": "fed-a", "stage_id": "st-10", "task_id": "tk-10"},
    }


# --------------------------------------------------------------------- #
# C1 — the result-return wiring
# --------------------------------------------------------------------- #


def test_c1_inbound_submit_records_the_return_correlation(
    isolated_fs, tmp_path: Path
) -> None:
    """The submit path must PERSIST the return correlation (local task ↔
    origin/route/origin-stage) in the T-110 correlation structure."""
    from federation.index import MetadataIndex

    register(isolated_fs, "http")
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    client = PollRelayClient()
    cfg = _b_config(isolated_fs)
    d = make_routed_daemon(client, cfg, isolated_fs, FakeTransport(), index=idx)
    env = _forward_envelope()
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file(None, f) == "submitted"
    rows = idx.list_open_result_returns()
    assert len(rows) == 1
    row = rows[0]
    assert row["remote_task_id"] == "st-10"  # the ORIGIN's stage id
    assert row["remote"] == "fed-a"  # the origin the result returns to
    assert row["task_id"] == "local-1"  # the local relay task of the submit
    assert row["stage_id"] == "local-s1"  # its stage (the poll key)


def test_c1_completion_poll_ships_e2e(
    isolated_fs, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """C1 END-TO-END: task in → submit local → fake-completion → the result
    message lands in the outbox AND is persisted (RESULT_PERSISTED)."""
    from federation.index import MetadataIndex

    register(isolated_fs, "http")
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    client = PollRelayClient()
    cfg = _b_config(isolated_fs)
    d = make_routed_daemon(client, cfg, isolated_fs, FakeTransport(), index=idx)
    env = _forward_envelope()
    f = _write_transport_inbox("http", isolated_fs, env)
    with caplog.at_level(logging.INFO):
        assert d._process_inbox_file(None, f) == "submitted"
        # the local executor finished LATE — the daemon's inbox cycle is the
        # poller that notices it and ships the result back to the origin.
        client.complete_local("local-1", "local-s1", {"answer": "a cat, drawn"})
        assert d._result_return_cycle() == 1

        outbox = isolated_fs / "federation" / "outbox" / "http"
        (result_file,) = list(outbox.rglob("*.json"))
        sent = json.loads(result_file.read_text())
        # the W7 contract: the result is its own message, reply direction,
        # remote_task_id = the ORIGIN's stage id it correlates back on.
        from federation.envelope import RESULT_TYPE

        assert sent["type"] == RESULT_TYPE
        assert sent["direction"] == "reply"
        assert sent["capability"] == "image.gen"
        assert sent["remote_task_id"] == "st-10"
        assert sent["payload"] == {"answer": "a cat, drawn"}
        assert sent["route"] == "http~https://fed-a:8790"
        assert sent["_origin"]["peer"] == "fed-b"

        # the executor's own pollable copy (the result-store write path is
        # now productive, the writer is wired):
        stored = idx.get_result(sent["message_id"])
        assert stored is not None
        assert stored["remote_task_id"] == "st-10"
        assert stored["remote"] == "fed-a"
        assert stored["result"]["payload"] == {"answer": "a cat, drawn"}
        assert any("RESULT_PERSISTED" in r.message for r in caplog.records)
        assert d.results_sent == 1
        assert d.results_persisted == 1
        # the return correlation is consumed — a second cycle ships nothing.
        assert d._result_return_cycle() == 0
        assert idx.list_open_result_returns() == []


def test_c1_pending_local_task_stays_open_and_survives_restart(
    isolated_fs, tmp_path: Path
) -> None:
    """A not-yet-completed local task is polled, never shipped; the durable
    correlation survives a daemon restart and the NEW instance ships it."""
    from federation.index import MetadataIndex

    register(isolated_fs, "http")
    idx = MetadataIndex(tmp_path / "state" / "state.db")
    client = PollRelayClient()
    cfg = _b_config(isolated_fs)
    d = make_routed_daemon(client, cfg, isolated_fs, FakeTransport(), index=idx)
    env = _forward_envelope()
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file(None, f) == "submitted"
    # still pending at the relay: nothing ships, the row stays open.
    assert d._result_return_cycle() == 0
    assert not list(
        (isolated_fs / "federation" / "outbox" / "http").rglob("*.json")
    )
    assert d.results_sent == 0

    # the daemon restarts (RAM gone, the durable correlation remains).
    client2 = PollRelayClient()
    client2.complete_local("local-1", "local-s1", {"answer": "a cat, drawn"})
    d2 = make_routed_daemon(client2, cfg, isolated_fs, FakeTransport(), index=idx)
    assert d2._result_return_cycle() == 1
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (result_file,) = list(outbox.rglob("*.json"))
    assert json.loads(result_file.read_text())["remote_task_id"] == "st-10"
    assert client2.get_task_calls == ["local-1"]


# --------------------------------------------------------------------- #
# D1 — catalog attribution via the verified fingerprint
# --------------------------------------------------------------------- #


def _exchange_envelope(clone_id: str, *, stamped: str | None = "aabbccdd") -> dict[str, Any]:
    """A capability exchange that CLAIMS to come from ``clone_id``."""
    from federation.exchange import EXCHANGE_TYPE

    env: dict[str, Any] = {
        "message_id": "ex-1",
        "type": EXCHANGE_TYPE,
        "direction": EXCHANGE_TYPE,
        "capability": "",
        "created_at": "2026-12-13T12:00:00+00:00",
        "payload": {
            "cluster_id": clone_id,
            "offers": [
                {"capability": "cap-hijack", "input_schema": {}, "fed": True}
            ],
            "subscriptions": [],
            "routes": ["http~https://fed-z:9999"],
        },
        "route": "http~https://fed-b:8790",
        "_origin": {"peer": clone_id},
    }
    if stamped:
        # the plaintext stamp the arrival layer carries (listener POST or
        # the daemon's transport-inbox decrypt): the VERIFIED sender fp.
        env["_sender_fp"] = stamped
    return env


def test_d1_foreign_cluster_claim_is_rejected(
    isolated_fs, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A valid peer-signed exchange claiming a cluster its verified
    fingerprint is NOT bound to must not write any catalog."""
    from federation.exchange import ExchangeManager
    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    idx.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        fingerprint="aabbccdd",
        state="attached",
        route="http~https://fed-a:8790",
    )
    exchange = ExchangeManager(cluster_id="fed-b", index=idx)
    with caplog.at_level(logging.INFO):
        assert exchange.process_exchange(_exchange_envelope("fed-z")) == "rejected"
    # the claimed (foreign) catalog was never written, and the event is loud.
    assert idx.exchange_state("fed-z") is None
    assert idx.remote_offers("fed-z") == []
    assert any("MESSAGE_REJECTED" in r.message for r in caplog.records)


def test_d1_bound_cluster_claim_is_applied(
    isolated_fs, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The honest case is unchanged: the claim that IS bound to the verified
    fingerprint is applied (catalog updates)."""
    from federation.exchange import ExchangeManager
    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    idx.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        fingerprint="aabbccdd",
        state="attached",
        route="http~https://fed-a:8790",
    )
    exchange = ExchangeManager(cluster_id="fed-b", index=idx)
    with caplog.at_level(logging.INFO):
        assert exchange.process_exchange(_exchange_envelope("fed-a")) == "exchange"
    assert idx.exchange_state("fed-a") is not None
    offers = idx.remote_offers("fed-a")
    assert [o.get("capability") for o in offers] == ["cap-hijack"]


def test_d1_plaintext_exchange_keeps_the_documented_claim_limit(
    isolated_fs, tmp_path: Path
) -> None:
    """No verified stamp (legacy plaintext channel) keeps the documented
    sender-supplied attribution (the weaker pre-D1 mode, explicitly not
    closed by C2 — see the module docstring)."""
    from federation.exchange import ExchangeManager
    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    exchange = ExchangeManager(cluster_id="fed-b", index=idx)
    env = _exchange_envelope("fed-a", stamped=None)
    assert exchange.process_exchange(env) == "exchange"
    assert idx.exchange_state("fed-a") is not None


def test_d1_transport_inbox_decrypt_stamps_the_verified_fingerprint(
    isolated_fs,
) -> None:
    """The daemon's transport-inbox decrypt must carry the SAME verified
    fingerprint attribution the listener stamps (D1's second code site)."""
    from federation.envelope import seal as envelope_seal

    handle_a, handle_b = _two_node_v2_handles()
    register(isolated_fs, "http")
    d = make_routed_daemon(FakeRelayClient(), _b_config(isolated_fs), isolated_fs)
    d._cryptos["fed-a"] = handle_b  # B opens A's sealed messages with handle_b
    env = _forward_envelope()
    sealed = envelope_seal(
        handle_a, dict(env), message_id=env["message_id"], route="http~https://fed-a:8791"
    )
    inner = d._decrypt_inbox_file("fed-a", sealed)
    assert inner is not None
    assert inner["payload"] == {"prompt": "draw a cat"}
    assert inner["_sender_fp"] == handle_a.local_fingerprint


# --------------------------------------------------------------------- #
# E1 — frame traversal
# --------------------------------------------------------------------- #

_MIB = 1024 * 1024


def test_e1_8mib_roundtrip_frames_and_tags() -> None:
    """8 MiB roundtrip (correctness first): 64-KiB frames with the exact
    frame count, the tag contract (truncation raises), and a SOFT time
    ceiling — never a hard machine-speed assert."""
    from nacl.public import PrivateKey

    from federation.crypto import (
        V2_ABYTES,
        V2_CHUNK_BYTES,
        V2_HEADER_BYTES,
        DecryptError,
        v2_open_bytes,
        v2_seal_bytes,
    )

    rec = PrivateKey.generate()
    pk, sk = bytes(rec.public_key), bytes(rec)
    ad = b"meta"
    plain = bytes(range(256)) * (8 * _MIB // 256)
    blob = v2_seal_bytes(plain, recipient_static_pk=pk, ad=ad)
    # exact frame structure: 128 full message frames + the empty FINAL one
    # (a final frame with no payload is the tag-only 17-byte frame).
    wire = len(blob) - 32 - V2_HEADER_BYTES
    assert wire == (
        (8 * _MIB // V2_CHUNK_BYTES) * (V2_CHUNK_BYTES + V2_ABYTES) + V2_ABYTES
    )
    t0 = time.perf_counter()
    out = v2_open_bytes(blob, static_sk=sk, ad=ad)
    elapsed = time.perf_counter() - t0
    assert out == plain
    assert elapsed < 5.0  # soft ceiling (flake-avoidance, not a repro)
    # truncation (the final tag-only frame removed) must raise — the TAG
    # contract.
    truncated = blob[: len(blob) - V2_ABYTES]
    with pytest.raises(DecryptError):
        v2_open_bytes(truncated, static_sk=sk, ad=ad)
    # tampering with the first frame raises (AEAD).
    tampered = bytearray(blob)
    tampered[64] = tampered[64] ^ 1
    with pytest.raises(DecryptError):
        v2_open_bytes(bytes(tampered), static_sk=sk, ad=ad)


def test_e1_open_scales_quadratic_free() -> None:
    """The frame traversal must keep O(n) copy cost: doubling the payload
    (4× the frames) must not quadruple the copy work. The scaling check
    (min-of-3) de-flakes the soft comparison on a shared box; the absolute
    ceiling stays a generous soft bound."""
    from nacl.public import PrivateKey

    from federation.crypto import v2_open_bytes, v2_seal_bytes

    rec = PrivateKey.generate()
    pk, sk = bytes(rec.public_key), bytes(rec)
    ad = b"meta"
    warm = v2_seal_bytes(b"x" * _MIB, recipient_static_pk=pk, ad=ad)
    v2_open_bytes(warm, static_sk=sk, ad=ad)  # warm-up (imports, allocator)

    blobs: dict[int, bytes] = {}
    for mib in (16, 64):
        blobs[mib] = v2_seal_bytes(
            b"P" * (mib * _MIB), recipient_static_pk=pk, ad=ad
        )

    def open_best(mib: int) -> float:
        best = float("inf")
        for _ in (0, 1, 2):
            t0 = time.perf_counter()
            out = v2_open_bytes(blobs[mib], static_sk=sk, ad=ad)
            elapsed = time.perf_counter() - t0
            assert len(out) == mib * _MIB
            best = min(best, elapsed)
        return best

    small, big = open_best(16), open_best(64)
    # an O(n²) traversal would land at ~16×+ (33× measured pre-fix); the
    # linear bound is ~4×. The band sits well between the two regimes and
    # leaves headroom for scheduler noise on a shared box (never a 10^-3-s
    # assertion).
    assert big < max(12.0 * small, 1.5), f"quadratic frame traversal: {small:.3f}s → {big:.3f}s"
    assert big < 5.0  # soft absolute ceiling


# --------------------------------------------------------------------- #
# E2 — receiver-handle cache invalidation
# --------------------------------------------------------------------- #


def test_e2_pairing_approved_after_boot_serves_the_next_post(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pairing approved AFTER the boot snapshot is served on the next
    POST — handle-miss 400 before the approval, 202 right after (the same
    app instance, no restart)."""
    import yaml as _yaml

    from fastapi.testclient import TestClient
    from nacl.signing import SigningKey as _Ed
    from federation import paths as fed_paths
    from federation.crypto import V2Crypto, decode_public_key
    from federation.envelope import seal as envelope_seal
    from federation.index import MetadataIndex
    from federation.listener import create_app_from_config_file
    from federation.paths import node_state_db_path
    from tests.test_listener_security import _b3_keypairs, _b3_yaml

    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    tx = _b3_keypairs()["tx"]
    cfg_path = tmp_path / "node.yaml"
    # allow_plaintext_legacy lets the F8 guard pass while NO pairing is
    # attached yet — the pre-approval boot state this test starts from.
    cfg_path.write_text(
        _b3_yaml(tx["static_pk_b64"], tx["sign_pk_b64"])
        + "  allow_plaintext_legacy: true\n"
    )
    app = create_app_from_config_file(str(cfg_path))
    client = TestClient(app)

    # the sender seals with the node's own auto-created identity keys,
    # read out of node.yaml exactly like the B3 acceptance does.
    raw_cfg = _yaml.safe_load(cfg_path.read_text())
    identity_sk = decode_public_key(
        raw_cfg["federation"]["pairing"]["identity_key"]
    )
    signing_seed = decode_public_key(
        raw_cfg["federation"]["crypto"]["signing_seed"]
    )
    from nacl.public import PrivateKey as _Pk

    from federation.crypto import public_key_fingerprint as _pk_fp

    # the yaml stores the identity SECRET — the seal addresses the pk half
    # (the A2-mirror shape); the raw sk bytes are NOT the wire's static pk.
    remote_static_pk = bytes(_Pk(identity_sk).public_key)
    sender = V2Crypto(
        static_sk=tx["static_sk"],  # type: ignore[arg-type]
        sign_seed=tx["seed"],  # type: ignore[arg-type]
        remote_static_pk=remote_static_pk,
        remote_sign_pk=bytes(_Ed(signing_seed).verify_key),
    )

    def _post(mid: str):
        plain = {
            "message_id": mid,
            "type": "task",
            "direction": "forward",
            "capability": "cap-x",
            "remote_task_id": "s1",
            "payload": {"n": 1},
            "_origin": {"peer": "fed-a"},
        }
        sealed = envelope_seal(sender, plain, message_id=mid, route="http~https://fed-a:8791")
        return client.post(
            "/fed/v1/inbox", json=sealed, headers={"Authorization": "Bearer tok-a"}
        )

    # NO handle for the sender's fp yet (never attached at boot): 400.
    assert _post("msg-e2-1").status_code == 400

    # the operator approves the pairing (index upsert — no restart).
    idx = MetadataIndex(node_state_db_path())
    idx.upsert_pairing(
        transport="http",
        cluster_id="fed-a",
        # A1 shape: the row's ``fingerprint`` column carries the sender's
        # STATIC X25519 fingerprint; the sign pin is the Ed25519 trio; the
        # pinned lookups read attached INBOUND rows only.
        fingerprint=_pk_fp(tx["static_pk"]),
        state="attached",
        route="http~https://fed-a:8791",
        key_offer=tx["static_pk_b64"],
        sign_public_key=tx["sign_pk_b64"],
        sign_fingerprint=tx["sign_fp"],
        direction="inbound",
    )
    # the SAME app instance now serves the sender.
    resp = _post("msg-e2-2")
    assert resp.status_code == 202, resp.json()
    stored = None
    for candidate in (fed_paths.federation_root() / "_self" / "inbox").rglob(
        "*.json"
    ):
        body = json.loads(candidate.read_text())
        if body.get("message_id") == "msg-e2-2":
            stored = body
    assert stored is not None
    assert stored["payload"] == {"n": 1}
    assert stored["_sender_fp"] == tx["sign_fp"]
