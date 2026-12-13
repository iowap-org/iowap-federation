"""Pairing gate wiring in the FederationDaemon (T-113).

Daemon-level tests for the handshake/pairing gate:

* the dashboard approval flow runs through the **heartbeat**: hello →
  ``pending`` → mirror in the heartbeat payload → ``pairing_decisions`` in
  the heartbeat response → keys pinned (fingerprint-checked) → ``attached``;
* the pairing cycle auto-hellos configured recipients (no manual key copy);
* spoof hellos are rejected at the drain; status reports the pairing counts;
* the milestone test (concept roadmap step 1 + "The pairing gate"): two
  FedNodes configured against each other complete a handshake through the
  pairing gate — every hello approved in the simulated dashboard, no manual
  key copy anywhere — and then exchange messages encrypted with the pinned
  keys; plus the attach case (second channel, same fingerprint → same
  identity) and the spoof case (foreign fingerprint → alarm, no pin).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.crypto import (
    Crypto,
    decode_public_key,
    encode_public_key,
    generate_keypair,
    public_key_fingerprint,
)
from federation.envelope import seal as envelope_seal
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.listener import create_listener_app
from federation.pairing import (
    ATTACHED,
    PairingManager,
    make_recipient_crypto_factory,
)
from tests.test_federation_node import FakeTransport, register

# --------------------------------------------------------------------- #
# Fakes + fixtures (mirroring test_federation_node.py conventions)
# --------------------------------------------------------------------- #


class GatedRelayClient:
    """Relay client double that records the pairing mirror kwarg."""

    def __init__(self) -> None:
        self.meta = {"node_id": "fed-a-node"}
        self.base_url = "https://relay-a.local"
        self.heartbeat_calls: list[tuple[list, dict, Any]] = []
        self.hb_response: dict[str, Any] = {"status": "ok"}
        self.claim_calls: list[str] = []
        self.submit_calls: list[tuple] = []
        self.complete_calls: list[tuple] = []
        self._backoff = 0.0

    def heartbeat(self, caps, in_flight, pairings=None):
        self.heartbeat_calls.append((caps, in_flight, pairings))
        return dict(self.hb_response)

    def claim(self, capability):
        self.claim_calls.append(capability)

    def complete(self, task_id, stage_id, result):
        self.complete_calls.append((task_id, stage_id, result))
        return {"status": "ok"}

    def submit_simple_task(self, capability, payload, *, name="", priority=0,
                           owner_node_id=None):
        self.submit_calls.append(
            (capability, payload, name, priority, owner_node_id)
        )
        return {"task_id": f"local-{len(self.submit_calls)}"}

    def get_task(self, task_id):
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        pass

    def _current_backoff(self) -> float:
        return self._backoff


class LegacyRelayClient(GatedRelayClient):
    """Pre-T-113 client signature: heartbeat(caps, in_flight) only."""

    def heartbeat(self, caps, in_flight):
        self.heartbeat_calls.append((caps, in_flight, None))
        return {"status": "ok"}


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def gate_b(isolated_fs: Path):
    """A pairing store + manager for node ``fed-a`` facing recipient fed-b."""
    index = MetadataIndex(isolated_fs / "federation" / "pairing-state.db")
    local = generate_keypair()
    pm = PairingManager(cluster_id="fed-a", identity_sk=local[1], index=index)
    return pm, index, local


def make_gated_daemon(
    client,
    isolated_fs: Path,
    gate: PairingManager,
    *,
    node_name: str = "fed-a",
    remote_id: str = "fed-b",
    index: MetadataIndex | None = None,
    transport_factory=None,
) -> FederationDaemon:
    cfg = NodeConfig(
        node_name=node_name,
        recipients=[
            Recipient(id=remote_id, age_recipient="",
                      routes=("http~https://" + remote_id + ":8791",))
        ],
    )
    d = FederationDaemon(
        client,
        {"heartbeat_interval": 30},
        fed_config=cfg,
        forward_caps=[],
        base_dir=isolated_fs,
        pairing=gate,
        index=index,
        transport_factory=transport_factory,
    )
    d.registry.reconcile()
    return d


def write_inbox_file(base: Path, name: str, envelope: dict) -> Path:
    inbox = base / "federation" / "_self" / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    path = inbox / f"{name}.json"
    path.write_text(json.dumps(envelope))
    return path


def remote_hello(remote_pair, *, remote_cluster: str = "fed-b",
                 route: str = "http~https://fed-b:8791",
                 message_id: str = "hello-1") -> dict:
    pk, _sk = remote_pair
    return {
        "message_id": message_id,
        "type": "handshake",
        "direction": "handshake",
        "capability": "",
        "route": route,
        "payload": {
            "cluster_id": remote_cluster,
            "fingerprint": public_key_fingerprint(pk),
            "key_offer": encode_public_key(pk),
        },
    }


# --------------------------------------------------------------------- #
# Heartbeat mirror + response decisions
# --------------------------------------------------------------------- #


def test_hello_drain_registers_pending_and_mirrors_in_heartbeat(
    isolated_fs, gate_b
) -> None:
    pm, _idx, _local = gate_b
    client = GatedRelayClient()
    d = make_gated_daemon(client, isolated_fs, pm)

    remote = generate_keypair()
    path = write_inbox_file(isolated_fs, "hello-1",
                            remote_hello(remote, remote_cluster="fed-b"))
    assert d._process_inbox_file(None, path) == "pending"
    assert not path.exists()  # consumed after processing

    # the mirror rides the heartbeat — adaptive kwarg (no key material)
    d._heartbeat_once()
    assert len(client.heartbeat_calls) == 1
    _caps, _inflight, pairings = client.heartbeat_calls[0]
    assert pairings is not None and len(pairings) == 1
    entry = pairings[0]
    assert entry["transport"] == "http"
    assert entry["cluster_id"] == "fed-b"
    assert entry["fingerprint"] == public_key_fingerprint(remote[0])
    assert "key_offer" not in json.dumps(pairings)


def test_heartbeat_response_decision_pins_and_rebuilds_crypto(
    isolated_fs, gate_b
) -> None:
    pm, _idx, local = gate_b
    client = GatedRelayClient()
    register(isolated_fs, "http")
    d = make_gated_daemon(client, isolated_fs, pm,
                          transport_factory=lambda m: FakeTransport())

    remote = generate_keypair()
    fp = public_key_fingerprint(remote[0])
    path = write_inbox_file(isolated_fs, "hello-1",
                            remote_hello(remote, remote_cluster="fed-b"))
    d._process_inbox_file(None, path)

    # a stale crypto entry exists (would be the legacy plaintext cache)
    d._cryptos["fed-b"] = object()  # type: ignore[assignment]

    # simulated dashboard approval returns in the heartbeat response
    client.hb_response = {
        "status": "ok",
        "pairing_decisions": [
            {"cluster_id": "fed-b", "fingerprint": fp,
             "decision": "approved", "transport": "http"},
        ],
    }
    d._heartbeat_once()

    row = pm.pairings_for("fed-b")[0]
    assert row["state"] == ATTACHED
    assert pm.pinned_key("fed-b") == remote[0]
    # the crypto cache was invalidated → rebuilt with the pinned key
    assert "fed-b" not in d._cryptos
    # (production wires the crypto factory through the pairing store)
    from federation.pairing import make_recipient_crypto_factory

    d.crypto_factory = make_recipient_crypto_factory(local_sk=local[1], pairing=pm)
    manifest = d.registry.route_for("http~https://fed-b:8791")
    assert manifest is not None
    d._get_transport(manifest)
    assert "fed-b" in d._cryptos
    rebuilt = d._cryptos["fed-b"]
    assert rebuilt is not None
    assert rebuilt.remote_fingerprint == fp


def test_legacy_client_signature_still_heartbeats(isolated_fs, gate_b) -> None:
    """The adaptive call: a client without the ``pairings`` kwarg works."""
    pm, _idx, _local = gate_b
    client = LegacyRelayClient()
    d = make_gated_daemon(client, isolated_fs, pm)

    remote = generate_keypair()
    write_inbox_file(isolated_fs, "hello-1",
                     remote_hello(remote, remote_cluster="fed-b"))
    d._heartbeat_once()
    assert len(client.heartbeat_calls) == 1  # no crash, mirror dropped


# --------------------------------------------------------------------- #
# Auto-hello pairing cycle
# --------------------------------------------------------------------- #


def test_pairing_cycle_writes_hello_once(isolated_fs, gate_b) -> None:
    pm, _idx, local = gate_b
    client = GatedRelayClient()
    register(isolated_fs, "http")
    d = make_gated_daemon(client, isolated_fs, pm)

    assert d._pairing_cycle() == 1
    outbox = isolated_fs / "federation" / "outbox" / "http"
    files = [f for f in outbox.iterdir() if f.name.endswith(".json")]
    assert len(files) == 1
    env = json.loads(files[0].read_text())
    assert env["type"] == "handshake"
    assert env["route"] == "http~https://fed-b:8791"
    assert env["payload"]["cluster_id"] == "fed-a"
    # our fingerprint matches OUR offered key (fingerprint-geprüft)
    assert env["payload"]["fingerprint"] == public_key_fingerprint(local[0])
    assert decode_public_key(env["payload"]["key_offer"]) == local[0]

    # a pending row exists → the second cycle re-sends nothing
    assert d._pairing_cycle() == 0
    assert len(list(outbox.iterdir())) == 1


def test_pairing_cycle_skips_denied_and_never_reoffers(isolated_fs, gate_b) -> None:
    pm, _idx, local = gate_b
    client = GatedRelayClient()
    register(isolated_fs, "http")
    d = make_gated_daemon(client, isolated_fs, pm)
    pm.index.upsert_pairing(
        transport="http", cluster_id="fed-b",
        fingerprint="ab" * 8, state="denied", route="", key_offer="",
    )
    # a denial of the partner's hello on this channel refuses the offer too
    assert d._pairing_cycle() == 0
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert not outbox.exists() or not any(outbox.iterdir())

    # an attached pairing does NOT stop our own reverse hello: that hello is
    # its own gate unit (the remote's operator approves it to pin OUR key).
    # But the offer is made exactly once per channel:
    pm.index.upsert_pairing(
        transport="http", cluster_id="fed-b",
        fingerprint="ab" * 8, state="attached", route="", key_offer="",
    )
    assert pm.offer_status("http", "fed-b") == "open"
    assert d._pairing_cycle() == 1
    assert pm.offer_status("http", "fed-b") == "offered"
    assert d._pairing_cycle() == 0
    files = [f for f in outbox.iterdir() if f.name.endswith(".json")] \
        if outbox.exists() else []
    assert len(files) == 1


def test_pairing_cycle_needs_registered_transport(isolated_fs, gate_b) -> None:
    pm, _idx, _local = gate_b
    client = GatedRelayClient()
    d = make_gated_daemon(client, isolated_fs, pm)
    # no registry/<name>.yaml manifest → the route is not usable
    assert d._pairing_cycle() == 0
    assert pm.pairings_for("fed-b") == []


def test_daemon_without_gate_skips_hello(isolated_fs) -> None:
    client = GatedRelayClient()
    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[Recipient(id="fed-b", routes=("http~https://fed-b",))],
    )
    d = FederationDaemon(client, {"heartbeat_interval": 30}, fed_config=cfg,
                         forward_caps=[], base_dir=isolated_fs)
    remote = generate_keypair()
    path = write_inbox_file(isolated_fs, "hello-1",
                            remote_hello(remote, remote_cluster="fed-b"))
    assert d._process_inbox_file(None, path) == "skipped"
    assert not path.exists()
    d._heartbeat_once()  # mirror is empty — must not crash
    assert client.heartbeat_calls[0][2] is None


# --------------------------------------------------------------------- #
# Status + spoof at the drain
# --------------------------------------------------------------------- #


def test_status_file_reports_pairing_counts(isolated_fs, gate_b) -> None:
    pm, _idx, _local = gate_b
    client = GatedRelayClient()
    d = make_gated_daemon(client, isolated_fs, pm)
    remote = generate_keypair()
    write_inbox_file(isolated_fs, "hello-1",
                     remote_hello(remote, remote_cluster="fed-b"))
    d._process_self_inbox()

    d._write_status()
    status = json.loads(
        (isolated_fs / "federation_status.json").read_text()
    )
    assert status["pairings"]["pending"] == 1
    assert status["pairings"]["attached"] == 0
    assert status["pairings"]["offered"] == 0


def test_spoof_hello_is_rejected_at_the_drain(isolated_fs, gate_b) -> None:
    pm, _idx, _local = gate_b
    client = GatedRelayClient()
    d = make_gated_daemon(client, isolated_fs, pm)

    remote = generate_keypair()
    path = write_inbox_file(isolated_fs, "hello-1",
                            remote_hello(remote, remote_cluster="fed-b"))
    d._process_inbox_file(None, path)
    impostor = generate_keypair()
    path2 = write_inbox_file(
        isolated_fs, "hello-evil",
        remote_hello(impostor, remote_cluster="fed-b",
                     message_id="hello-evil"),
    )
    assert d._process_inbox_file(None, path2) == "spoof"
    assert not path2.exists()
    assert pm.spoof_alarms == 1
    assert len(pm.pairings_for("fed-b")) == 1  # the legit pairing only


# --------------------------------------------------------------------- #
# MILESTONE TEST (concept roadmap step 1 + "The pairing gate")
# --------------------------------------------------------------------- #


class _Node:
    """One FedNode under test: its own pairing store + config + daemon."""

    def __init__(self, tmp: Path, name: str, remote: str, remote_route: str,
                 listener_token: str, offer: list | None = None) -> None:
        self.name = name
        self.remote = remote
        self.index = MetadataIndex(tmp / f"{name}" / "pairing-state.db")
        from nacl.public import PrivateKey

        _pk, sk = generate_keypair()
        self.sk = sk
        self.public = bytes(PrivateKey(sk).public_key)
        self.fingerprint = public_key_fingerprint(self.public)
        self.pairing = PairingManager(cluster_id=name, identity_sk=sk,
                                      index=self.index)
        self.client = GatedRelayClient()
        self.config = NodeConfig(
            node_name=name,
            recipients=[
                Recipient(id=remote, age_recipient="", routes=(remote_route,))
            ],
            listener_token=listener_token,
            offer=offer or [],
        )
        self.daemon = FederationDaemon(
            self.client,
            {"heartbeat_interval": 30},
            fed_config=self.config,
            forward_caps=[],
            base_dir=tmp / name,
            pairing=self.pairing,
        )

    def approve_all(self) -> None:
        """The simulated dashboard: approve every pending mirror entry."""
        pending = self.pairing.mirror_requests()
        decisions = [
            {"cluster_id": e["cluster_id"], "fingerprint": e["fingerprint"],
             "decision": "approved", "transport": e["transport"]}
            for e in pending
        ]
        self.pairing.apply_decisions(decisions)


def test_two_nodes_handshake_through_the_pairing_gate_and_exchange_encrypted(
    isolated_fs,
) -> None:
    """Concept step 1, verbatim: two federation nodes, configured against
    each other, complete a handshake through the pairing gate — every hello
    approved in the relay dashboard (here: the simulated one), no manual key
    copy anywhere in the setup — and exchange messages encrypted with the
    pinned keys. Includes the attach case and the spoof case."""
    a = _Node(isolated_fs, "fed-a", "fed-b", "http~https://fed-b:8791",
              "tok-b")
    b = _Node(isolated_fs, "fed-b", "fed-a", "http~https://fed-a:8791",
              "tok-a",
              offer=[{"name": "image.gen", "fed": True}])  # B1: exposure

    def deliver(envelope: dict, to: _Node, name: str) -> str:
        path = write_inbox_file(isolated_fs / to.name, name, envelope)
        action = to.daemon._process_inbox_file(None, path)
        return action

    # --- the gate: A hellos B, B hellos A ---------------------------- #
    hello_a = a.pairing.hello_envelope("http~https://fed-b:8791")
    hello_b = b.pairing.hello_envelope("http~https://fed-a:8791")
    assert deliver(hello_a, b, "hello-a") == "pending"
    assert deliver(hello_b, a, "hello-b") == "pending"

    # every hello is approved in ITS relay's dashboard (two approvals)
    b.approve_all()
    a.approve_all()

    assert b.pairing.pinned_key("fed-a") == a.public
    assert a.pairing.pinned_key("fed-b") == b.public
    assert [r["state"] for r in a.pairing.pairings_for("fed-b")] == [ATTACHED]
    assert [r["state"] for r in b.pairing.pairings_for("fed-a")] == [ATTACHED]
    assert a.pairing.mirror_requests() == []
    assert b.pairing.mirror_requests() == []

    # --- attach case: a second channel, same cluster + fingerprint ---- #
    hello_a_matrix = a.pairing.hello_envelope("matrix~@fed-a")
    hello_a_matrix["message_id"] = "m-1"
    # (A is addressed over a hypothetical second transport on B)
    assert deliver(hello_a_matrix, b, "hello-a-matrix") == "pending"
    assert len(b.pairing.pairings_for("fed-a")) == 2
    b.approve_all()  # second approval — the attach request
    rows = b.pairing.pairings_for("fed-a")
    assert {r["state"] for r in rows} == {ATTACHED}
    assert b.pairing.pinned_key("fed-a") == a.public  # same identity key

    # --- spoof case: same cluster, foreign fingerprint ---------------- #
    # A structurally valid (self-consistent) hello from an impostor pair:
    # the cluster id claims to be fed-a, but its key fingerprint is not.
    impostor_pair = generate_keypair()

    spoof_env = {
        "message_id": "evil-1",
        "type": "handshake",
        "direction": "handshake",
        "capability": "",
        "route": "email~fed-a@evil.example",
        "payload": {
            "cluster_id": "fed-a",
            "fingerprint": public_key_fingerprint(impostor_pair[0]),
            "key_offer": encode_public_key(impostor_pair[0]),
        },
    }
    assert deliver(spoof_env, b, "hello-evil") == "spoof"
    assert b.pairing.spoof_alarms == 1
    assert len(b.pairing.pairings_for("fed-a")) == 2  # unchanged
    assert b.pairing.pinned_key("fed-a") == a.public  # no new pin

    # --- encrypted exchange with the pinned keys ---------------------- #
    # B's listener is built the way production would: the pinned key is the
    # recipient crypto (no `age_recipient` was ever configured by hand).
    from federation.pairing import make_recipient_crypto_factory

    b_crypto = make_recipient_crypto_factory(
        local_sk=b.sk, pairing=b.pairing
    )(
        Recipient(id="fed-a", age_recipient="",
                  routes=("http~https://fed-a:8791",))
    )
    assert isinstance(b_crypto, Crypto)

    listener = TestClient(create_listener_app(
        b.config,
        inbox_dir=isolated_fs / "fed-b" / "federation" / "_self" / "inbox",
        crypto=b_crypto,
    ))
    a_crypto = make_recipient_crypto_factory(
        local_sk=a.sk, pairing=a.pairing
    )(
        Recipient(id="fed-b", age_recipient="",
                  routes=("http~https://fed-b:8791",))
    )
    task_env = {
        "message_id": "enc-task-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "st-1",
        "payload": {"prompt": "draw a cat"},
        "_origin": {"peer": "fed-a", "stage_id": "st-1", "task_id": "task-1"},
    }
    sealed = envelope_seal(a_crypto, task_env)
    r = listener.post("/fed/v1/inbox", json=sealed,
                      headers={"Authorization": "Bearer tok-a"})
    assert r.status_code == 202

    # B drains its own inbox with a daemon whose crypto comes from the pin
    b_daemon = FederationDaemon(
        b.client,
        {"heartbeat_interval": 30},
        fed_config=b.config,
        forward_caps=[],
        base_dir=isolated_fs / "fed-b",
        pairing=b.pairing,
    )
    inbox_dir = isolated_fs / "fed-b" / "federation" / "_self" / "inbox"
    for f in sorted(inbox_dir.rglob("*.json")):
        if not f.is_file() or f.name.startswith("."):
            continue
        b_daemon._process_inbox_file("_self", f)
    # the decrypt happened INSIDE the listener (pinned key); the daemon saw
    # the plaintext forward and submitted it into B's local relay.
    assert len(b.client.submit_calls) == 1
    cap, payload, _name, _prio, _owner = b.client.submit_calls[0]
    assert cap == "image.gen"
    assert payload["prompt"] == "draw a cat"
    assert payload["remote_task_id"] == "st-1"


# --------------------------------------------------------------------- #
# T-252 (T-113-Nachtrag): the mixed-mesh upgrade — v1-config pairs ride
# the gate and then ascend to v2 purely from the handshake (no manual
# config key copy anywhere)
# --------------------------------------------------------------------- #


def test_mixed_mesh_upgrade_v1_config_gate_then_v2_only(
    isolated_fs, caplog
) -> None:
    """Abnahme 4 (T-252): a Mixed-Mesh pair — the recipient configured the
    v1 way (manual ``age_recipient``, NO ``sign_public_key`` anywhere) —
    handshakes through the gate and then resolves the v2 sealed channel
    purely from the pinned handshake keys. The hello carries both keys, the
    attach stays idempotent for both, and the config sign key stays empty."""
    import logging

    from federation.crypto import V2Crypto, generate_signing_keypair

    # --- the node doubles: identity pair + sign pair per node --------- #
    class _SignedNode(_Node):
        def __init__(self, tmp, name, remote, remote_route, listener_token,
                     offer=None):
            super().__init__(tmp, name, remote, remote_route, listener_token,
                             offer=offer)
            _pk, seed = generate_signing_keypair()
            self.sign_seed = seed
            self.sign_pk = bytes(_pk)
            # upgrade the node's gate: the W10 hello offers sign keys
            self.pairing = PairingManager(
                cluster_id=name,
                identity_sk=self.sk,
                index=self.index,
                sign_seed=seed,
            )
            # rebuild the daemon around the upgraded gate
            self.daemon = FederationDaemon(
                self.client,
                {"heartbeat_interval": 30},
                fed_config=self.config,
                forward_caps=[],
                base_dir=tmp / name,
                pairing=self.pairing,
            )

    a = _SignedNode(isolated_fs, "fed-a", "fed-b",
                    "http~https://fed-b:8791", "tok-b")
    b = _SignedNode(isolated_fs, "fed-b", "fed-a",
                    "http~https://fed-a:8791", "tok-a",
                    offer=[{"name": "image.gen", "fed": True}])  # B1: exposure

    def deliver(envelope: dict, to: _Node, name: str) -> str:
        path = write_inbox_file(isolated_fs / to.name, name, envelope)
        return to.daemon._process_inbox_file(None, path)

    # --- Abnahme 1: the hello carries BOTH keys + fingerprints -------- #
    hello_a = a.pairing.hello_envelope("http~https://fed-b:8791")
    assert decode_public_key(hello_a["payload"]["sign_public_key"]) == a.sign_pk
    assert hello_a["payload"]["sign_fingerprint"] == (
        public_key_fingerprint(a.sign_pk)
    )
    assert decode_public_key(hello_a["payload"]["key_offer"]) == a.public
    # the mirror of the peer still carries no key material
    assert deliver(hello_a, b, "hello-a") == "pending"
    assert b.pairing.mirror_requests()
    assert "sign_public_key" not in json.dumps(b.pairing.mirror_requests())

    hello_b = b.pairing.hello_envelope("http~https://fed-a:8791")
    assert deliver(hello_b, a, "hello-b") == "pending"

    # the v1-config state before approval: A's recipient is configured the
    # v1 way (manual static key = the mixed mesh, no sign key anywhere)
    a_recipient = Recipient(
        id="fed-b",
        age_recipient=encode_public_key(b.public),  # the v1 manual key copy
        routes=("http~https://fed-b:8791",),
    )
    assert a_recipient.sign_public_key == ""

    # --- the gate: both dashboards approve --------------------------- #
    b.approve_all()
    a.approve_all()

    # both pins landed fingerprint-checked — static AND sign
    assert a.pairing.pinned_key("fed-b") == b.public
    assert a.pairing.pinned_sign_key("fed-b") == b.sign_pk
    assert b.pairing.pinned_key("fed-a") == a.public
    assert b.pairing.pinned_sign_key("fed-a") == a.sign_pk

    # --- the upgrade: v2 is resolved WITHOUT any configured sign key -- #
    factory = make_recipient_crypto_factory(
        local_sk=a.sk, pairing=a.pairing, sign_seed=a.sign_seed
    )
    with caplog.at_level(logging.WARNING):
        a_crypto = factory(a_recipient)
    assert isinstance(a_crypto, V2Crypto)
    assert a_recipient.sign_public_key == ""  # the config was NEVER copied
    assert a_crypto.remote_sign_pk == b.sign_pk  # the handshake drove it
    assert a_crypto.remote_static_pk == b.public  # ...and the static half
    assert not any("PAIRING_SIGN_UNPINNED" in rec.message
                   for rec in caplog.records)

    # the mirrored handle on B opens the v2 sealed body B-style
    b_crypto = V2Crypto(
        static_sk=b.sk,
        sign_seed=b.sign_seed,
        remote_static_pk=a.public,
        remote_sign_pk=a.sign_pk,
    )
    from federation.envelope import seal as envelope_seal

    task_env = {
        "message_id": "v2-only-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "st-v2-1",
        "payload": {"prompt": "upgrade me"},
    }
    listener = TestClient(create_listener_app(
        b.config,
        inbox_dir=isolated_fs / "fed-b" / "federation" / "_self" / "inbox",
        crypto=b_crypto,
        envelope_v2_only=True,  # the cut-over state: v1 rejected outright
    ))
    sealed = envelope_seal(a_crypto, task_env)
    r = listener.post("/fed/v1/inbox", json=sealed,
                      headers={"Authorization": "Bearer tok-a"})
    assert r.status_code == 202

    # --- the attach stays idempotent for BOTH keys (Abnahme 3) ------- #
    hello_a_matrix = a.pairing.hello_envelope("matrix~@fed-a")
    hello_a_matrix["message_id"] = "m-sig-1"
    assert deliver(hello_a_matrix, b, "hello-a-matrix") == "pending"
    b.approve_all()
    rows = b.pairing.pairings_for("fed-a")
    assert {row["state"] for row in rows} == {ATTACHED}
    assert b.pairing.pinned_key("fed-a") == a.public
    assert b.pairing.pinned_sign_key("fed-a") == a.sign_pk

    # the upgrade is durable in B's drain too: the submitted task exists
    b_daemon = FederationDaemon(
        b.client,
        {"heartbeat_interval": 30},
        fed_config=b.config,
        forward_caps=[],
        base_dir=isolated_fs / "fed-b",
        pairing=b.pairing,
    )
    inbox_dir = isolated_fs / "fed-b" / "federation" / "_self" / "inbox"
    for f in sorted(inbox_dir.rglob("*.json")):
        if not f.is_file() or f.name.startswith("."):
            continue
        b_daemon._process_inbox_file("_self", f)
    assert len(b.client.submit_calls) == 1
    _cap, payload, _n, _p, _o = b.client.submit_calls[0]
    assert payload["prompt"] == "upgrade me"
