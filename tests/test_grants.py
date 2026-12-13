"""Grants + bilateral fair-use (T-116/T-119/T-120/T-121 — SPEC S-9/S-10).

The model is the intersection of three independent decisions —
Expose (node-op) ∩ Grant (server-op for the target cluster) ∩ Subscribe
(node-op of the receiving cluster). The grant travels as fields of the
capability description (DEC 2026-10-22/23: limit + target cluster = two
fields of the offer entry, verbatim through the T-114 exchange):

* ``target_cluster`` — the consuming cluster the grant names (strict:
  everyone else is *not granted*),
* ``max_rate_per_min`` / ``max_daily`` / ``max_parallel`` — the limit axes
  (T-119), optional per grant; a declared subset wins over the defaults.

Grant-key = (cluster, capability) — never a route. Enforcement follows
visibility: the offering server declares, both fed nodes enforce — the
consuming node gates the outbound claim (from the mirrored grant), the
offering node mirrors the enforcement on inbound tasks (queue with a Frist
on rate/parallel, hard reject on the daily budget), never a silent drop.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient, load_node_config_from_dict
from federation.exchange import ExchangeManager
from federation.fairuse import (
    FairUseRegistry,
    LimitQueue,
    parse_grant,
)
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.pairing import (
    PairingManager,
    make_recipient_crypto_factory,
)
from tests.test_federation_node import register
from tests.test_pairing_gate import write_inbox_file

# --------------------------------------------------------------------- #
# Local doubles (the W2/W3/W5 fixture conventions, claim-capable)
# --------------------------------------------------------------------- #

class QueueingRelayClient:
    """Relay client double with a claim queue + recorded calls."""

    def __init__(self) -> None:
        self.meta = {"node_id": "local-node"}
        self.base_url = "https://relay.local"
        self._claims: list[dict[str, Any]] = []
        self.claim_calls: list[str] = []
        self.submit_calls: list[tuple] = []
        self.complete_calls: list[tuple] = []
        self.heartbeat_calls: list[tuple[list, dict, Any]] = []
        self._backoff = 0.0

    def heartbeat(self, caps, in_flight, pairings=None):
        self.heartbeat_calls.append((caps, in_flight, pairings))
        return {"status": "ok"}

    def claim(self, capability):
        self.claim_calls.append(capability)
        if self._claims:
            return self._claims.pop(0)
        return None

    def complete(self, task_id, stage_id, result):
        self.complete_calls.append((task_id, stage_id, result))
        return {"status": "ok"}

    def submit_simple_task(self, capability, payload, *, name="", priority=0,
                           owner_node_id=None):
        self.submit_calls.append((capability, payload, name, priority))
        return {"task_id": f"local-{len(self.submit_calls)}"}

    def get_task(self, task_id):
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        pass

    def _current_backoff(self) -> float:
        return self._backoff


def utc(y: int, m: int, d: int, hh: int = 0, mm: int = 0) -> datetime:
    return datetime(y, m, d, hh, mm, tzinfo=UTC)


class FixedClock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: int) -> None:
        self.now = self.now + timedelta(**kw)


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


class _GrantNode:
    """One FedNode: pairing gate + exchange + a claim-capable client."""

    def __init__(self, tmp: Path, name: str, remote: str, *,
                 offer=None, routes=("http~https://fed-a:8791",),
                 clock=None, enforce=True):
        from nacl.public import PrivateKey

        self.name = name
        self.remote = remote
        root = tmp / name
        self.base_dir = root
        # The node-level state.db carries the catalog mirror AND the
        # fair-use counters (T-121: one durable place per node).
        self.index = MetadataIndex(root / "node-state.db")
        _pk, sk = generate_keypair()
        self.sk = sk
        self.public = bytes(PrivateKey(sk).public_key)
        self.pairing = PairingManager(cluster_id=name, identity_sk=sk,
                                      index=self.index)
        self.exchange = ExchangeManager(cluster_id=name, index=self.index)
        self.client = QueueingRelayClient()
        self.config = NodeConfig(
            node_name=name,
            offer=offer if offer is not None else [],
            listener_token=f"tok-{name}",
            recipients=[Recipient(id=remote, age_recipient="", routes=routes)],
        )
        self.fairuse = FairUseRegistry(
            enforce=enforce, counters=self.index, clock=clock,
        )
        self.daemon = FederationDaemon(
            self.client,
            {"heartbeat_interval": 30},
            fed_config=self.config,
            forward_caps=[],
            base_dir=root,
            pairing=self.pairing,
            exchange=self.exchange,
            fairuse_registry=self.fairuse,
            crypto_factory=make_recipient_crypto_factory(local_sk=sk,
                                                         pairing=self.pairing),
        )
        self.daemon.registry.reconcile()


def generate_keypair():
    from federation.crypto import generate_keypair as _gen
    return _gen()


def feed_exchange(node: _GrantNode, cluster: str, offers, message_id: str) -> str:
    """Deliver an inbound exchange from ``cluster`` into ``node``'s drain."""
    mgr = ExchangeManager(cluster_id=cluster, index=MetadataIndex(":memory:"))
    env = mgr.exchange_envelope(
        route="http~https://fed-a:8791",
        offers=list(offers),
        subscriptions=[],
        routes=["http~https://fed-a:8791"],
    )
    env["payload"]["cluster_id"] = cluster
    env["_origin"] = {"peer": cluster}
    env["message_id"] = message_id
    path = write_inbox_file(node.base_dir, message_id, env)
    return node.daemon._process_inbox_file(None, path)


def inbox_task(base: Path, envelope: dict) -> Path:
    path = write_inbox_file(base, envelope["message_id"], envelope)
    return path


# --------------------------------------------------------------------- #
# The grant fields of the capability description (T-243 concurrent draft)
# --------------------------------------------------------------------- #

class TestParseGrant:
    def test_legacy_entry_has_no_grant(self) -> None:
        """A pre-grants offer entry (T-116 expose only) grants nothing
        strictly — every consumer may use it (legacy compat, warned)."""
        grant = parse_grant({"name": "image.mflux", "fed": True})
        assert grant is not None
        assert grant.strict is False
        assert grant.grants_to("anyone") is True
        assert grant.limits_dict() == {}

    def test_strict_grant_names_the_target(self) -> None:
        entry = {"name": "image.mflux", "fed": True,
                 "target_cluster": "fed-b", "max_rate_per_min": 1,
                 "max_daily": 5}
        grant = parse_grant(entry)
        assert grant.strict is True
        assert grant.target == "fed-b"
        assert grant.grants_to("fed-b") is True
        assert grant.grants_to("fed-c") is False
        assert grant.limits_dict() == {"max_rate_per_min": 1, "max_daily": 5}

    def test_non_dict_entries_grant_nothing(self) -> None:
        assert parse_grant("image.mflux") is None
        assert parse_grant(None) is None


class TestWithoutGrantImportBlocked:
    """Acceptance 1: a cluster without a grant → the import is blocked."""

    def test_ungranted_instance_not_claimable_and_claim_skipped(
        self, isolated_fs: Path, caplog,
    ) -> None:
        register(isolated_fs, "http")
        # A strict grant naming fed-c — WE are fed-b, so we are not granted.
        offers = [{"name": "image.mflux", "fed": True,
                   "target_cluster": "fed-c", "max_daily": 5}]
        node = _GrantNode(isolated_fs, "fed-b", "fed-a")
        assert feed_exchange(node, "fed-a", offers, "ns-ex-1") == "exchange"

        # the instance exists in the mirror (verbatim) ...
        rows = node.exchange.index.remote_offers("fed-a")
        assert [(r["capability"], r["offer"]["target_cluster"]) for r in rows] == [
            ("image.mflux", "fed-c")
        ]
        # ... but the usage is blocked: not reported claimable, no claim
        caps = node.daemon._imported_claim_caps()
        assert caps == []

        node.client._claims = [{
            "stage_id": "s1", "task_id": "t1",
            "capability": "federation:fed-a:image.mflux", "payload": {},
        }]
        with caplog.at_level(logging.WARNING, logger="federation.federation_node"):
            node.daemon._claim_and_forward("federation:fed-a:image.mflux")
        # no silent import: the claim never polled the relay for this cap
        assert node.client.claim_calls == []
        assert node.daemon.tasks_forwarded == 0
        assert any("GRANT_MISSING" in r.getMessage() for r in caplog.records)


class TestBilateralEnforcement:
    """Acceptance 3 (the mirror leg): inbound tasks are held in a bounded
    queue with a Frist; the daily budget rejects hard; no silent drop."""

    def _task(self, mid: str, cap: str = "image.mflux",
              stage: str = "st-1") -> dict[str, Any]:
        return {
            "message_id": mid, "type": "task", "direction": "forward",
            "capability": cap, "remote_task_id": stage,
            "payload": {"prompt": "draw"},
            "_origin": {"peer": "fed-b"},
        }

    def _node_with_limits(self, isolated_fs: Path, rate: int = 1, daily: int = 5):
        entry = {"name": "image.mflux", "fed": True,
                 "target_cluster": "fed-b",
                 "max_rate_per_min": rate, "max_daily": daily}
        node = _GrantNode(isolated_fs, "fed-a", "fed-b", offer=[entry])
        return node

    def test_rate_exhaustion_holds_task_with_frist(self, isolated_fs: Path, caplog) -> None:
        node = self._node_with_limits(isolated_fs, rate=1)
        first = self._task("m-in-1", stage="st-1")
        p1 = inbox_task(isolated_fs, first)
        assert node.daemon._process_inbox_file("_self", p1) == "submitted"
        second = self._task("m-in-2", stage="st-2")
        p2 = inbox_task(isolated_fs, second)
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        node.daemon.limit_queue = LimitQueue(queue_seconds=3600,
                                             queue_capacity=10, clock=clock)
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            action = node.daemon._process_inbox_file("_self", p2)
        assert action == "held"
        # the file is NOT consumed (hold ≠ drop)
        assert p2.exists()
        queued = [r for r in caplog.records if "FAIRUSE_QUEUED" in r.getMessage()]
        assert queued and "image.mflux" in queued[-1].getMessage()
        # the Frist (deadline) is IN the log
        assert (utc(2026, 10, 22, 15, 0)).isoformat() in queued[-1].getMessage()
        # visibility: the queue shows one held entry
        snap = node.daemon.limit_queue.snapshot()
        assert snap.get("fed-b:image.mflux") == 1

    def test_queue_expiry_rejects_structured_never_silent(
        self, isolated_fs: Path, caplog,
    ) -> None:
        node = self._node_with_limits(isolated_fs, rate=1)
        node.client._claims = []
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        node.daemon.limit_queue = LimitQueue(queue_seconds=3600,
                                             queue_capacity=10, clock=clock)
        node.daemon._process_inbox_file("_self", inbox_task(
            isolated_fs, self._task("m-in-1")))
        held = inbox_task(isolated_fs, self._task("m-in-2", stage="st-2"))
        assert node.daemon._process_inbox_file("_self", held) == "held"
        # the budget stays exhausted until the Frist expires
        clock.advance(hours=2)
        with caplog.at_level(logging.INFO, logger="federation.federation_node"):
            with caplog.at_level(logging.INFO, logger="federation.fairuse"):
                node.daemon._fairuse_queue_sweep()
        expired = [
            r for r in caplog.records if "FAIRUSE_QUEUE_EXPIRED" in r.getMessage()
        ]
        assert expired, "expiry must be logged, never dropped silently"
        assert not held.exists()
        assert node.client.submit_calls and len(node.client.submit_calls) == 1
        snap = node.daemon.limit_queue.snapshot()
        assert snap.get("fed-b:image.mflux", 0) == 0

    def test_daily_budget_rejects_hard(self, isolated_fs: Path, caplog) -> None:
        node = self._node_with_limits(isolated_fs, rate=10, daily=1)
        first = inbox_task(isolated_fs, self._task("m-in-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        second = inbox_task(isolated_fs, self._task("m-in-2", stage="st-2"))
        with caplog.at_level(logging.INFO):
            assert node.daemon._process_inbox_file("_self", second) == "skipped"
        assert second.exists() is False
        rejected = [
            r for r in caplog.records if "FAIRUSE_REJECTED" in r.getMessage()
        ]
        assert rejected and "reason=daily" in rejected[-1].getMessage()

    def test_grant_violation_on_inbound_task(self, isolated_fs: Path, caplog) -> None:
        """A task from a cluster the grant does not name is rejected — the
        grant's target is enforced on the offering side too."""
        entry = {"name": "image.mflux", "fed": True,
                 "target_cluster": "fed-c", "max_daily": 5}
        node = _GrantNode(isolated_fs, "fed-a", "fed-b", offer=[entry])
        task = inbox_task(isolated_fs, self._task("m-in-ghost"))
        with caplog.at_level(logging.WARNING, logger="federation.federation_node"):
            assert node.daemon._process_inbox_file("_self", task) == "skipped"
        assert node.client.submit_calls == []
        assert any("FAIRUSE_GRANT_VIOLATION" in r.getMessage()
                   for r in caplog.records)


# --------------------------------------------------------------------- #
# MILESTONE TEST — grants + transport-change + drift-queue + budget
# --------------------------------------------------------------------- #

def test_milestone_grants_and_bilateral_fair_use(isolated_fs: Path) -> None:
    """Concept step 4 (grants), verbatim: a capability can be offered to one
    side WITH a limit, neither side can widen that limit on its own, the
    budget is per (cluster, capability) — a transport change never opens a
    second budget — and a drifted limit turns into a queued wait with a
    Frist on the enforcing side, never a silent drop."""
    register(isolated_fs, "http")
    register(isolated_fs, "matrix")

    clock = FixedClock(utc(2026, 10, 22, 14, 0))
    grants = [{
        "name": "image.mflux", "fed": True,
        "target_cluster": "fed-b",
        "max_rate_per_min": 2, "max_daily": 5,
        "schema_hash": "h1",
    }]

    consumer = _GrantNode(
        isolated_fs, "fed-b", "fed-a",
        routes=("http~https://fed-a:8791", "matrix~@fed-a"),
        clock=clock,
    )

    # --- 1: the granted offer imports and is claimable ------------------- #
    assert feed_exchange(consumer, "fed-a", grants, "ns-ex-1") == "exchange"
    consumer.daemon._heartbeat_once()
    caps, _in, _pairings = consumer.client.heartbeat_calls[-1]
    assert any(c["name"] == "federation:fed-a:image.mflux" and c["claimable"]
               for c in caps)

    def claim_stage(stage_id: str, route: str) -> bool:
        consumer.client._claims = [{
            "stage_id": stage_id, "task_id": f"t-{stage_id}",
            "capability": "federation:fed-a:image.mflux",
            "payload": {"route": route},
        }]
        before = len(consumer.client.claim_calls)
        consumer.daemon._claim_and_forward("federation:fed-a:image.mflux")
        # a claim happened only when the gate let it through
        return len(consumer.client.claim_calls) > before

    # --- 2: two claims through DIFFERENT transports hit ONE budget ------- #
    assert claim_stage("s-http", "http~https://fed-a:8791") is True
    assert claim_stage("s-matrix", "matrix~@fed-a") is True
    idx = consumer.index
    # one budget: exactly ONE rate window and ONE day window for the key —
    # the route never entered the key
    rows = idx.fairuse_rows("fed-a", "image.mflux")
    by_kind = {r["kind"]: r["count"] for r in rows}
    assert by_kind == {"rate": 2, "day": 2}

    # --- 3: rate exhausted → queue entry with a Frist (never a drop) ----- #
    consumer.client._claims = [{
        "stage_id": "s-3", "task_id": "t-3",
        "capability": "federation:fed-a:image.mflux",
        "payload": {"route": "http~https://fed-a:8791"},
    }]
    consumer.daemon._claim_and_forward("federation:fed-a:image.mflux")
    # the 3rd demand is NOT claimed; it is accounted as queued demand
    assert consumer.client.claim_calls.count("federation:fed-a:image.mflux") == 2
    snapshot = consumer.daemon.limit_queue.snapshot()
    assert snapshot.get("fed-a:image.mflux") == 1
    expired = consumer.daemon.limit_queue.expire(clock())
    assert expired == []  # inside the Frist nothing is dropped

    # --- 4: limit drift — the mirrored limit changes, the queue survives -- #
    tightened = [dict(grants[0], max_rate_per_min=1, schema_hash="h2")]
    assert feed_exchange(consumer, "fed-a", tightened, "ns-ex-2") == "exchange"
    # the daemon resolves its grant view from the fresh mirror ...
    _cluster, _cap, grant, granted = consumer.daemon._claim_grant_view(
        "federation:fed-a:image.mflux"
    )
    assert granted and grant is not None
    assert grant.limits_dict()["max_rate_per_min"] == 1
    # ... and the registry rebuilds the policy on the next application of
    # the mirror — budget windows persist (nothing is reset by the drift).
    new_pol = consumer.fairuse.for_cap(
        "fed-a", "image.mflux", limits=grant.limits_dict()
    )
    assert new_pol.max_rate_per_min == 1
    assert new_pol.daily_count == 2
    # the queued entry from step 3 was NOT silently dropped by the drift
    assert consumer.daemon.limit_queue.snapshot().get("fed-a:image.mflux") == 1

    # --- 4b: the rebuild carried the open reservations (B2/B3) — the two
    # stages forwarded in step 2 still hold their parallel slots on the
    # successor policy (the in-flight count travels, it is not reset), so
    # the queued demand stays held until one of the stages completes. The
    # reply leg frees its slot.
    pol = consumer.fairuse.for_cap("fed-a", "image.mflux")
    assert pol is not None and pol.in_flight == 2
    reply = inbox_task(isolated_fs, {
        "message_id": "ns-rep-1", "type": "result", "direction": "reply",
        "capability": "federation:fed-a:image.mflux",
        "remote_task_id": "s-http",
        "payload": {"output": "ok"},
        "_origin": {"peer": "fed-a"},
    })
    assert consumer.daemon._process_inbox_file("_self", reply) == "completed"
    pol = consumer.fairuse.for_cap("fed-a", "image.mflux")
    assert pol is not None and pol.in_flight == 1

    # --- 5: after the minute rolls, the tightened grant lets the queue ---- #
    #       entry's demand through again; the daily budget keeps counting.
    clock.advance(minutes=1)
    consumer.client._claims = [{
        "stage_id": "s-4", "task_id": "t-4",
        "capability": "federation:fed-a:image.mflux",
        "payload": {"route": "http~https://fed-a:8791"},
    }]
    consumer.daemon._claim_and_forward("federation:fed-a:image.mflux")
    rows = idx.fairuse_rows("fed-a", "image.mflux")
    by_kind = {r["kind"]: r["count"] for r in rows}
    assert by_kind == {"rate": 1, "day": 3}  # day carries the full day budget


# --------------------------------------------------------------------- #
# Acceptance 4: enforcement default ON, old configs compatible (warn)
# --------------------------------------------------------------------- #

class TestEnforcementDefault:
    def test_old_config_without_fairuse_section_defaults_on(self) -> None:
        cfg = load_node_config_from_dict({"node_name": "fed-a"})
        assert cfg.fairuse.enforce is True
        assert cfg.fairuse.explicit is False

    def test_explicit_enforce_false_is_honoured(self) -> None:
        cfg = load_node_config_from_dict({
            "node_name": "fed-a",
            "federation": {
                "fairuse": {
                    "enforce": False, "queue_seconds": 30, "queue_capacity": 4,
                },
            },
        })
        assert cfg.fairuse.enforce is False
        assert cfg.fairuse.queue_seconds == 30
        assert cfg.fairuse.queue_capacity == 4
        assert cfg.fairuse.explicit is True

    def test_daemon_wires_enforcement_on_and_warns_old_configs(
        self, isolated_fs: Path, caplog,
    ) -> None:
        from tests.test_federation_node import FakeRelayClient

        register(isolated_fs, "http")
        # an old-style config: no fairuse section anywhere
        cfg = load_node_config_from_dict({
            "node_name": "fed-a",
            "federation": {
                "recipients": [{
                    "id": "fed-b", "routes": ["http~https://fed-b:8791"],
                }],
            },
        })
        client = FakeRelayClient()
        with caplog.at_level(logging.WARNING):
            d = FederationDaemon(
                client, {"heartbeat_interval": 30}, fed_config=cfg,
                forward_caps=["image.gen"], base_dir=isolated_fs,
            )
        assert d.fairuse.enforce is True
        warned = [
            r for r in caplog.records
            if "fair-use" in r.getMessage().lower()
        ]
        assert warned, "an old config without a fairuse section must be warned"

    def test_status_file_mirrors_the_enforcement(self, isolated_fs: Path) -> None:
        from tests.test_federation_node import FakeRelayClient

        register(isolated_fs, "http")
        cfg = NodeConfig(node_name="fed-a", recipients=[
            Recipient(id="fed-b", age_recipient="", routes=("http~https://b",)),
        ])
        d = FederationDaemon(
            FakeRelayClient(), {"heartbeat_interval": 30}, fed_config=cfg,
            forward_caps=[], base_dir=isolated_fs,
        )
        d._write_status()
        status = json.loads((isolated_fs / "federation_status.json").read_text())
        assert status["fairuse"]["enforce"] is True
        assert "queued" in status["fairuse"]
