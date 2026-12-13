"""Capability-Exchange heartbeat (T-114) — encrypted, interval-based, deduped.

Covers SPEC S-7: two FedNodes exchange their capability catalog (fed-visible
offers, open subscriptions, routes) as a regular per-interval heartbeat on
the SAME channel as the tasks (the same envelope pipeline, sealed by the
route's recipient crypto like every other message). The exchange is
deduplicated per interval: the sender sends one exchange per recipient per
interval (a recipient reachable over several transports gets one exchange
that carries all its routes), and the receiver applies identical content
exactly once — no double entries on repeated heartbeats, no double entries
across transports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from federation import paths as fed_paths
from federation.config import (
    NodeConfig,
    Recipient,
    load_node_config_from_dict,
)
from federation.crypto import (
    encode_public_key,
    generate_keypair,
    public_key_fingerprint,
)
from federation.envelope import open as envelope_open
from federation.envelope import seal as envelope_seal
from federation.exchange import EXCHANGE_TYPE, ExchangeManager
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.listener import create_listener_app
from federation.pairing import (
    ATTACHED,
    PairingManager,
    make_recipient_crypto_factory,
)
from tests.test_federation_node import register
from tests.test_pairing_gate import GatedRelayClient, write_inbox_file

# --------------------------------------------------------------------- #
# Fixtures + helpers (mirroring the pairing-gate test conventions)
# --------------------------------------------------------------------- #

@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


def outgoing_exchange(
    mgr: ExchangeManager,
    *,
    route: str = "http~https://fed-b:8791",
    offers: Any = None,
    subscriptions: Any = None,
    routes: Any = None,
) -> dict[str, Any]:
    return mgr.exchange_envelope(
        route=route,
        offers=list(offers or []),
        subscriptions=list(subscriptions or []),
        routes=list(routes or []),
    )


def incoming_exchange(
    mgr: ExchangeManager,
    *,
    cluster_id: str = "fed-b",
    route: str = "http~https://fed-b:8791",
    offers: Any = None,
    subscriptions: Any = None,
    routes: Any = None,
    origin_peer: str | None = None,
) -> dict[str, Any]:
    """Build an inbound exchange envelope the way the channel delivers it.

    ``_origin.peer`` defaults to the payload's cluster id — the provenance
    the channel attributes (pass ``origin_peer`` to test the mismatch path).
    """
    env = outgoing_exchange(
        mgr, route=route, offers=offers, subscriptions=subscriptions, routes=routes
    )
    env["payload"]["cluster_id"] = cluster_id
    env["_origin"] = {"peer": cluster_id if origin_peer is None else origin_peer}
    return env


def open_sealed_outbox(pm: PairingManager, remote_pair, sealed: dict) -> dict:
    """Open a sealed outbox file the way the REMOTE receiver would.

    Since T-111 (M2) the outbox file on disk is sealed at the write
    point — a sending-side test opens it with the receiver's handle
    (the remote's secret key + our identity public key) to inspect the
    inner envelope.
    """
    from nacl.public import PrivateKey

    from federation.crypto import Crypto

    recv = Crypto(
        remote_pair[1],
        bytes(PrivateKey(pm.identity_sk).public_key),
    )
    return envelope_open(recv, sealed)[0]


def attach_pairing(pm: PairingManager, remote_pair, *, transport: str,
                   remote_cluster: str) -> None:
    """Pin the remote's key directly (the handshake result this task builds on)."""
    pk = remote_pair[0]
    pm.index.upsert_pairing(
        transport=transport,
        cluster_id=remote_cluster,
        direction="inbound",
        fingerprint=public_key_fingerprint(pk),
        state=ATTACHED,
        route="",
        key_offer=encode_public_key(pk),
    )


def _exchange_daemon(
    isolated_fs: Path,
    pm: PairingManager,
    exchange: ExchangeManager | None,
    *,
    remote_pair=None,
    routes: tuple[str, ...] = ("http~https://fed-b:8791",),
    subscriptions: tuple = (),
    exchange_interval: float | None = None,
    offer: list[dict] | None = None,
    intervals: dict[str, float] | None = None,
) -> FederationDaemon:
    """A fed-a daemon with a crypto factory that resolves via the pairing pin."""
    if remote_pair is not None:
        attach_pairing(pm, remote_pair, transport=routes[0].split("~", 1)[0],
                       remote_cluster="fed-b")
    cfg = NodeConfig(
        node_name="fed-a",
        offer=offer if offer is not None else [{"name": "image.mflux", "fed": True}],
        recipients=[
            Recipient(
                id="fed-b",
                age_recipient="",
                routes=routes,
                subscriptions=subscriptions,
                exchange_interval=exchange_interval,
            )
        ],
    )
    d = FederationDaemon(
        GatedRelayClient(),
        intervals or {"heartbeat_interval": 30},
        fed_config=cfg,
        forward_caps=[],
        base_dir=isolated_fs,
        pairing=pm,
        exchange=exchange,
        crypto_factory=make_recipient_crypto_factory(local_sk=pm.identity_sk,
                                                     pairing=pm),
    )
    d.registry.reconcile()
    return d


# --------------------------------------------------------------------- #
# The envelope contract
# --------------------------------------------------------------------- #

def test_exchange_envelope_carries_the_contract_fields() -> None:
    """The T-114 (node↔node / W8-contract) field names, verbatim."""
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    offers = [{"name": "image.mflux", "fed": True}]
    env = outgoing_exchange(
        mgr,
        route="http~https://fed-b",
        offers=offers,
        subscriptions=["image.gen"],
        routes=["http~https://fed-b", "matrix~@fed-b"],
    )
    assert env["type"] == EXCHANGE_TYPE == "exchange"
    assert env["direction"] == "exchange"
    assert env["capability"] == ""
    assert env["route"] == "http~https://fed-b"
    assert env["_origin"] == {"peer": "fed-a"}
    assert env["message_id"] and env["created_at"]
    payload = env["payload"]
    assert payload["cluster_id"] == "fed-a"
    assert payload["offers"] == offers  # verbatim pass-through
    assert payload["subscriptions"] == ["image.gen"]
    # a multi-transport recipient is ONE exchange carrying ALL its routes
    assert payload["routes"] == ["http~https://fed-b", "matrix~@fed-b"]


# --------------------------------------------------------------------- #
# Receive side: apply + per-interval dedupe (state.db-backed)
# --------------------------------------------------------------------- #

def test_process_exchange_applies_and_marks_state() -> None:
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    env = incoming_exchange(
        mgr,
        offers=[{"name": "image.mflux", "fed": True}],
        subscriptions=["image.gen"],
        routes=["http~https://fed-b"],
    )
    assert mgr.process_exchange(env) == "exchange"
    idx = mgr.index
    offers = idx.remote_offers("fed-b")
    assert [(o["capability"], o["offer"]) for o in offers] == [
        ("image.mflux", {"name": "image.mflux", "fed": True})
    ]
    assert [
        (s["capability"], s["subscription"])
        for s in idx.remote_subscriptions("fed-b")
    ] == [("image.gen", "image.gen")]
    state = idx.exchange_state("fed-b")
    assert state["content_hash"] and state["applied_at"]
    assert state["sender_routes"] == ["http~https://fed-b"]


def test_repeated_exchange_is_deduped_regardless_of_arrival_route() -> None:
    """Same content again (fresh message_id, second transport) → one entry."""
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    env = incoming_exchange(mgr, offers=[{"name": "image.mflux", "fed": True}])
    assert mgr.process_exchange(env) == "exchange"
    env2 = incoming_exchange(
        mgr, route="matrix~@fed-b", offers=[{"name": "image.mflux", "fed": True}]
    )
    env2["message_id"] = "ex-2"
    assert mgr.process_exchange(env2) == "duplicate"
    assert len(mgr.index.remote_offers("fed-b")) == 1  # never a double entry
    assert mgr.index.exchange_state("fed-b")["arrival_route"] == "http~https://fed-b:8791"


def test_changed_content_replaces_the_previous_set() -> None:
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    first = incoming_exchange(
        mgr, offers=[{"name": "image.mflux", "fed": True}], subscriptions=["image.gen"]
    )
    assert mgr.process_exchange(first) == "exchange"
    second = incoming_exchange(
        mgr,
        offers=[{"name": "image.mflux", "fed": True},
                {"name": "text.summarize", "fed": True}],
        subscriptions=[],
    )
    second["message_id"] = "ex-2"
    assert mgr.process_exchange(second) == "exchange"
    caps = {o["capability"] for o in mgr.index.remote_offers("fed-b")}
    assert caps == {"image.mflux", "text.summarize"}  # replaced, no double row
    assert mgr.index.remote_subscriptions("fed-b") == []  # unsubscribe wins


def test_malformed_self_or_mismatched_exchanges_are_rejected() -> None:
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    # no payload dict
    assert mgr.process_exchange({"message_id": "x"}) == "rejected"
    # missing cluster id
    no_cluster = incoming_exchange(mgr)
    no_cluster["payload"].pop("cluster_id")
    assert mgr.process_exchange(no_cluster) == "rejected"
    # self-echo
    assert mgr.process_exchange(incoming_exchange(mgr, cluster_id="fed-a")) == "rejected"
    # offers is not a list
    bad_offers = incoming_exchange(mgr)
    bad_offers["payload"]["offers"] = {"name": "x"}
    assert mgr.process_exchange(bad_offers) == "rejected"
    # _origin provenance contradicts the claimed cluster
    forge = incoming_exchange(mgr, cluster_id="fed-b", origin_peer="evil")
    assert mgr.process_exchange(forge) == "rejected"
    # nothing was stored
    assert mgr.index.remote_offers("fed-b") == []
    assert mgr.index.exchange_state("fed-b") is None


def test_dedupe_survives_reopen(tmp_path: Path) -> None:
    """The dedupe state lives in state.db, not in RAM."""
    db = tmp_path / "state.db"
    idx1 = MetadataIndex(db)
    mgr1 = ExchangeManager(cluster_id="fed-a", index=idx1)
    env = incoming_exchange(mgr1, offers=[{"name": "image.mflux", "fed": True}])
    assert mgr1.process_exchange(env) == "exchange"
    idx1.close()

    idx2 = MetadataIndex(db)
    mgr2 = ExchangeManager(cluster_id="fed-a", index=idx2)
    assert mgr2.process_exchange(env) == "duplicate"
    assert len(mgr2.index.remote_offers("fed-b")) == 1
    idx2.close()


# --------------------------------------------------------------------- #
# Config: subscriptions + per-recipient interval override
# --------------------------------------------------------------------- #

def test_recipient_subscription_and_interval_config() -> None:
    cfg = load_node_config_from_dict(
        {
            "node_name": "fed-a",
            "federation": {
                "recipients": [
                    {
                        "id": "fed-b",
                        "routes": ["http~https://fed-b"],
                        "subscriptions": ["image.gen", {"capability": "x"}],
                        "exchange_interval": 15,
                    }
                ]
            },
        }
    )
    r = cfg.recipients[0]
    assert r.subscriptions == ("image.gen", {"capability": "x"})
    assert r.exchange_interval == 15.0

    with pytest.raises(ValueError):
        # a negative interval is a config typo, not a valid cadence
        load_node_config_from_dict(
            {
                "node_name": "fed-a",
                "federation": {
                    "recipients": [
                        {"id": "fed-b", "routes": ["http~https://fed-b"],
                         "exchange_interval": -1}
                    ]
                },
            }
        )


# --------------------------------------------------------------------- #
# Daemon: the sender's interval cycle
# --------------------------------------------------------------------- #

def test_exchange_cycle_sends_once_per_interval_and_dedupes_multi_transport(
    isolated_fs, monkeypatch
) -> None:
    """One envelope per recipient per interval — a recipient reachable over
    two transports receives ONE exchange carrying both routes."""
    import federation.federation_node as fed_node

    clock = [0.0]
    monkeypatch.setattr(fed_node.time, "monotonic", lambda: clock[0])

    register(isolated_fs, "http")
    register(isolated_fs, "matrix")
    remote_pair = generate_keypair()
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    d = _exchange_daemon(
        isolated_fs, pm, mgr,
        remote_pair=remote_pair,
        routes=("http~https://fed-b:8791", "matrix~@fed-b"),
        exchange_interval=10.0,  # the recipient's own interval
    )

    assert d._exchange_cycle() == 1
    outbox = isolated_fs / "federation" / "outbox" / "http"
    files = [f for f in outbox.rglob("*.json") if f.is_file()]
    assert len(files) == 1
    env = json.loads(files[0].read_text())
    # T-111: the file on disk is sealed at the write point — route rides
    # in the clear (the transport resolves it), the body needs the B handle.
    assert env["v"] == 1
    assert env["route"] == "http~https://fed-b:8791"  # first registered route
    inner = open_sealed_outbox(pm, remote_pair, env)
    assert inner["type"] == "exchange"
    assert inner["payload"]["cluster_id"] == "fed-a"
    assert inner["payload"]["offers"] == [{"name": "image.mflux", "fed": True}]
    assert inner["payload"]["routes"] == ["http~https://fed-b:8791", "matrix~@fed-b"]

    # inside the interval: no second envelope, and the second transport
    # never gets its own exchange
    clock[0] = 5.0
    assert d._exchange_cycle() == 0
    matrix_outbox = isolated_fs / "federation" / "outbox" / "matrix"
    assert not matrix_outbox.exists() or not any(matrix_outbox.rglob("*.json"))

    # after the recipient's interval elapses it is sent again
    clock[0] = 11.0
    assert d._exchange_cycle() == 1


def test_exchange_cycle_requires_a_sealed_channel(isolated_fs) -> None:
    """S-7: no crypto for the recipient → no exchange (never a plaintext leg)."""
    remote_pair = generate_keypair()
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    register(isolated_fs, "http")
    # no attached pairing, age_recipient empty → the crypto factory resolves
    # to None: the exchange refuses to travel unencrypted
    d = _exchange_daemon(isolated_fs, pm, mgr)
    assert d._exchange_cycle() == 0
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert not outbox.exists() or not any(outbox.rglob("*.json"))

    # once the handshake pinned the key the cycle becomes due and sends
    attach_pairing(pm, remote_pair, transport="http", remote_cluster="fed-b")
    d._cryptos.pop("fed-b", None)  # rebuilt after a pin, like the daemon does
    assert d._exchange_cycle() == 1


def test_exchange_cycle_needs_registered_transport(isolated_fs) -> None:
    """Manifest gate (T-118): an unregistered transport is never addressed."""
    remote_pair = generate_keypair()
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    d = _exchange_daemon(isolated_fs, pm, mgr, remote_pair=remote_pair)
    assert d._exchange_cycle() == 0
    assert not (isolated_fs / "federation" / "outbox" / "http").exists()


def test_only_fed_visible_offers_travel(isolated_fs) -> None:
    """Expose (T-116): only ``federation.offer`` entries with fed-true go out,
    verbatim — later limit fields ride along untouched."""
    register(isolated_fs, "http")
    remote_pair = generate_keypair()
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    offer = [
        {"name": "internal.tool"},                      # not fed-visible
        {"name": "image.mflux", "fed": True, "max_daily": 2},
        {"capability": "text.summarize", "fed": True},  # legacy "capability" key form
    ]
    d = _exchange_daemon(isolated_fs, pm, mgr, remote_pair=remote_pair, offer=offer)
    assert d._exchange_cycle() == 1
    env = json.loads(
        next((isolated_fs / "federation" / "outbox" / "http").rglob("*.json"))
        .read_text()
    )
    # T-111: sealed at the write point → open with the receiver's handle.
    inner = open_sealed_outbox(pm, remote_pair, env)
    assert inner["payload"]["offers"] == [
        {"name": "image.mflux", "fed": True, "max_daily": 2},
        {"capability": "text.summarize", "fed": True},
    ]


def test_daemon_without_exchange_manager_skips_exchange(isolated_fs) -> None:
    """A daemon built before this feature is inert: no send, no inbox action."""
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    d = _exchange_daemon(isolated_fs, pm, None)
    register(isolated_fs, "http")
    assert d._exchange_cycle() == 0

    remote = ExchangeManager(cluster_id="fed-b", index=MetadataIndex(":memory:"))
    env = incoming_exchange(
        remote, cluster_id="fed-b", offers=[{"name": "image.mflux", "fed": True}]
    )
    path = write_inbox_file(isolated_fs, "ex-1", env)
    assert d._process_inbox_file(None, path) == "skipped"
    assert not path.exists()


def test_inbox_drain_records_exchange_and_status_counters(isolated_fs) -> None:
    register(isolated_fs, "http")
    remote_pair = generate_keypair()
    pm = PairingManager(
        cluster_id="fed-a",
        identity_sk=generate_keypair()[1],
        index=MetadataIndex(":memory:"),
    )
    attach_pairing(pm, remote_pair, transport="http", remote_cluster="fed-b")
    mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
    d = _exchange_daemon(isolated_fs, pm, mgr, remote_pair=remote_pair)
    assert d._exchange_cycle() == 1  # one sent

    env = incoming_exchange(mgr, offers=[{"name": "image.gen", "fed": True}])
    path = write_inbox_file(isolated_fs, "ex-1", env)
    assert d._process_inbox_file(None, path) == "exchange"
    again = incoming_exchange(mgr, offers=[{"name": "image.gen", "fed": True}])
    again["message_id"] = "ex-again"
    path2 = write_inbox_file(isolated_fs, "ex-2", again)
    assert d._process_inbox_file(None, path2) == "duplicate"

    d._write_status()
    status = json.loads((isolated_fs / "federation_status.json").read_text())
    assert status["exchange"] == {"sent": 1, "received": 2, "duplicates": 1}


# --------------------------------------------------------------------- #
# MILESTONE TEST (concept roadmap step 1, the capability-exchange sentence)
# --------------------------------------------------------------------- #

class _ExNode:
    """One FedNode under test: pairing gate + exchange + its own config."""

    def __init__(self, tmp: Path, name: str, remote: str, listener_token: str,
                 *, offer=None, subscriptions=(), exchange_interval=None):
        from nacl.public import PrivateKey

        self.name = name
        self.remote = remote
        root = tmp / name
        self.index = MetadataIndex(root / "node-state.db")
        _pk, sk = generate_keypair()
        self.sk = sk
        self.public = bytes(PrivateKey(sk).public_key)
        self.pairing = PairingManager(cluster_id=name, identity_sk=sk,
                                      index=self.index)
        self.exchange = ExchangeManager(cluster_id=name, index=self.index)
        self.client = GatedRelayClient()
        self.config = NodeConfig(
            node_name=name,
            offer=offer if offer is not None else [],
            listener_token=listener_token,
            recipients=[
                Recipient(
                    id=remote,
                    age_recipient="",
                    routes=(f"http~https://{remote}:8791",),
                    subscriptions=tuple(subscriptions),
                    exchange_interval=exchange_interval,
                )
            ],
        )
        self.daemon = FederationDaemon(
            self.client,
            {"heartbeat_interval": 30},
            fed_config=self.config,
            forward_caps=[],
            base_dir=root,
            pairing=self.pairing,
            exchange=self.exchange,
            crypto_factory=make_recipient_crypto_factory(local_sk=sk,
                                                         pairing=self.pairing),
        )
        self.daemon.registry.reconcile()

    def approve_all(self) -> None:
        """The simulated dashboard: approve every pending mirror entry."""
        pending = self.pairing.mirror_requests()
        decisions = [
            {"cluster_id": e["cluster_id"], "fingerprint": e["fingerprint"],
             "decision": "approved", "transport": e["transport"]}
            for e in pending
        ]
        self.pairing.apply_decisions(decisions)

    def recipient_crypto(self):
        return make_recipient_crypto_factory(local_sk=self.sk,
                                             pairing=self.pairing)(
            Recipient(id=self.remote, age_recipient="",
                      routes=(f"http~https://{self.remote}:8791",)))


def _post(node_listener: TestClient, env: dict, token: str) -> Any:
    return node_listener.post(
        "/fed/v1/inbox", json=env,
        headers={"Authorization": f"Bearer {token}"},
    )


def test_milestone_two_nodes_exchange_capabilities_within_interval_deduped(
    isolated_fs,
) -> None:
    """Concept step 1, verbatim: after the handshake two FedNodes exchange
    what they can do — encrypted, on the same channel as the tasks, within
    the interval, deduplicated. A capability exposed (fed-true) on one side
    shows up on the other; a capability subscribed on one side shows up as a
    request on the other; repeated heartbeats create no double entries."""
    register(isolated_fs, "http")  # one shared transport tree (file channel)
    a = _ExNode(isolated_fs, "fed-a", "fed-b", "tok-a",
                offer=[{"name": "image.mflux", "fed": True},
                       {"name": "internal.tool"}],
                exchange_interval=3600)
    b = _ExNode(isolated_fs, "fed-b", "fed-a", "tok-b",
                subscriptions=["image.mflux"],
                exchange_interval=3600)

    def hello_env(sender: _ExNode, message_id: str) -> dict:
        return {
            "message_id": message_id,
            "type": "handshake",
            "direction": "handshake",
            "capability": "",
            "created_at": "2026-12-13T00:00:00",
            "payload": {
                "cluster_id": sender.name,
                "fingerprint": public_key_fingerprint(sender.public),
                "key_offer": encode_public_key(sender.public),
            },
            "route": f"http~https://{sender.remote}:8791",
        }

    def deliver(envelope: dict, to: _ExNode, name: str) -> str:
        path = write_inbox_file(isolated_fs / to.name, name, envelope)
        return to.daemon._process_inbox_file("_self", path)

    # --- the gate (built by W2): every hello approved, no manual key copy ---
    assert deliver(hello_env(a, "hello-a"), b, "hello-a") == "pending"
    assert deliver(hello_env(b, "hello-b"), a, "hello-b") == "pending"
    b.approve_all()
    a.approve_all()
    assert b.pairing.pinned_key("fed-a") == a.public
    assert a.pairing.pinned_key("fed-b") == b.public

    # the same channel as the tasks: each listener decrypts with the pinned key
    listener_a = TestClient(create_listener_app(
        a.config,
        inbox_dir=isolated_fs / "fed-a" / "federation" / "_self" / "inbox",
        crypto=a.recipient_crypto(),
    ))
    listener_b = TestClient(create_listener_app(
        b.config,
        inbox_dir=isolated_fs / "fed-b" / "federation" / "_self" / "inbox",
        crypto=b.recipient_crypto(),
    ))

    def drain(node: _ExNode) -> list[str]:
        inbox = isolated_fs / node.name / "federation" / "_self" / "inbox"
        return [
            node.daemon._process_inbox_file("_self", f)
            for f in sorted(inbox.rglob("*.json"))
            if f.is_file() and not f.name.startswith(".")
        ]

    # --- A's exchange: the exposed catalogue reaches B, encrypted ----------- #

    assert a.daemon._exchange_cycle() == 1
    # T-111: the outbox file is sealed at the write point (M2) — route in
    # the clear (the transport resolves it), the body needs B's handle.
    # Both nodes share one transport tree: pin the file BEFORE B's cycle so
    # the later reads cannot pick B's file (uuid sort order is random).
    a_outbox = isolated_fs / "federation" / "outbox" / "http"
    a_path = next(f for f in sorted(a_outbox.rglob("*.json")) if f.is_file())
    a_sealed = json.loads(a_path.read_text())
    assert "ciphertext" in a_sealed and "payload" not in a_sealed
    assert a_sealed["route"] == f"http~https://{a.remote}:8791"
    a_inner = envelope_open(b.recipient_crypto(), a_sealed)[0]
    assert a_inner["payload"]["offers"] == [{"name": "image.mflux", "fed": True}]
    assert a_inner["payload"]["routes"] == [f"http~https://{a.remote}:8791"]

    # encrypted on the wire: opaque ciphertext, no catalogue content in clear;
    # the transport moves the sealed file body opaquely
    assert _post(listener_b, a_sealed, "tok-b").status_code == 202
    assert drain(b) == ["exchange"]

    offers = b.exchange.index.remote_offers("fed-a")
    assert [(o["capability"], o["offer"]) for o in offers] == [
        ("image.mflux", {"name": "image.mflux", "fed": True})
    ]

    # --- B's exchange: the open subscription request reaches A ------------- #

    assert b.daemon._exchange_cycle() == 1
    # B's cycle added one file to the shared tree — the one NOT read for A.
    b_path = next(
        f
        for f in sorted(a_outbox.rglob("*.json"))
        if f.is_file() and f.name != a_path.name
    )
    b_sealed = json.loads(b_path.read_text())
    b_inner = envelope_open(a.recipient_crypto(), b_sealed)[0]
    assert b_inner["payload"]["subscriptions"] == ["image.mflux"]

    assert _post(listener_a, b_sealed, "tok-a").status_code == 202
    assert drain(a) == ["exchange"]

    subs = a.exchange.index.remote_subscriptions("fed-b")
    assert [(s["capability"], s["subscription"]) for s in subs] == [
        ("image.mflux", "image.mflux")
    ]

    # --- dedupe: repeated heartbeats / second transports fill in nothing ---- #

    assert a.daemon._exchange_cycle() == 0  # inside the interval: nothing new
    assert b.daemon._exchange_cycle() == 0

    repeat = json.loads(json.dumps(a_inner))  # identical catalog
    repeat["message_id"] = "ex-a-second-arrival"
    repeat["route"] = "matrix~@fed-b"  # a second transport's arrival
    assert _post(
        listener_b, envelope_seal(a.recipient_crypto(), repeat), "tok-b"
    ).status_code == 202
    assert drain(b) == ["duplicate"]
    assert [(o["capability"], o["offer"]) for o in b.exchange.index.remote_offers("fed-a")] == [
        ("image.mflux", {"name": "image.mflux", "fed": True})
    ]
