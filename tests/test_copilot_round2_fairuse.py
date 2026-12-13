"""Copilot round 2, Class B — fair-use / grant enforcement (Issue #5).

Reproduction-first tests for the five Class B findings:

* **B1** — the Expose ∩ Grant gate: an inbound task for a capability that
  is not fed-exposed (``fed: true`` in our own ``federation.offer``) must
  be rejected (``not-offered``) and must not tick a budget.
* **B2** — ``max_parallel`` is enforced inbound: admission reserves an
  in-flight slot until the mirror leg completes (submit failure or the
  T-249 return leg); at the cap the task is queued, never silently
  admitted.
* **B3** — a policy rebuild preserves the reservations: the in-flight
  count travels to the rebuilt policy and the (possibly stale) release
  path releases the new object, so parallel usage never exceeds the
  capacity a work item was admitted under.
* **B4** — relay-confirmed limits (the heartbeat echo) win over the
  ``node.yaml`` grant values on the next inbound task; the gate reuses
  the confirmed policy instead of rebuilding it.
* **B5** — ``_fairuse_queue_sweep`` runs once per inbox cycle: held tasks
  resume when the budget fits and expire fristgerecht at the deadline.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.exchange import ExchangeManager
from federation.fairuse import (
    FairUse,
    FairUseRegistry,
    day_window_key,
)
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.pairing import PairingManager
from tests.test_pairing_gate import write_inbox_file

# --------------------------------------------------------------------- #
# Local doubles (the W2/W3/W5/W6 fixture conventions, self-contained)
# --------------------------------------------------------------------- #


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    """Redirect all federation paths into tmp_path (never touch ~/.relay)."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


def utc(y: int, m: int, d: int, hh: int = 0, mm: int = 0) -> datetime:
    return datetime(y, m, d, hh, mm, tzinfo=UTC)


class FixedClock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: int) -> None:
        self.now = self.now + timedelta(**kw)


class QueueingRelayClient:
    """Relay client double with a claim queue + recorded calls."""

    def __init__(self) -> None:
        self.meta = {"node_id": "local-node"}
        self.base_url = "https://relay.local"
        self._claims: list[dict[str, Any]] = []
        self.claim_calls: list[str] = []
        self.submit_calls: list[tuple] = []
        self.complete_calls: list[tuple] = []
        self.heartbeat_calls: list[tuple] = []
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


class _R2Node:
    """One FedNode with pairing gate + exchange + a claimable client."""

    def __init__(self, tmp: Path, name: str, remote: str, *,
                 offer=None, clock=None, enforce=True,
                 queue_seconds: float | None = None,
                 queue_capacity: int | None = None):
        from federation.crypto import generate_keypair

        from federation.pairing import make_recipient_crypto_factory
        from nacl.public import PrivateKey

        self.name = name
        self.remote = remote
        root = tmp / name
        self.base_dir = root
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
            recipients=[Recipient(id=remote, age_recipient="",
                                  routes=(f"http~https://{remote}:8791",))],
        )
        kwargs: dict[str, Any] = {
            "enforce": enforce, "clock": clock, "counters": self.index,
        }
        if queue_seconds is not None:
            kwargs["queue_seconds"] = queue_seconds
        if queue_capacity is not None:
            kwargs["queue_capacity"] = queue_capacity
        self.fairuse = FairUseRegistry(**kwargs)
        self.daemon = FederationDaemon(
            self.client,
            {"heartbeat_interval": 30},
            fed_config=self.config,
            forward_caps=[],
            base_dir=root,
            pairing=self.pairing,
            exchange=self.exchange,
            fairuse_registry=self.fairuse,
            crypto_factory=make_recipient_crypto_factory(
                local_sk=sk, pairing=self.pairing),
        )
        self.daemon.registry.reconcile()

    def mirror_key_policy(self, cap: str = "image.mflux", **axis: Any) -> FairUse:
        """A policy registered under the mirror grant key of ``cap``."""
        policy = FairUse(cap, cluster=self.remote, **axis)
        self.fairuse.register(policy)
        return policy


def mirror_task(mid: str, cap: str = "image.mflux", stage: str = "st-1",
                peer: str = "fed-b") -> dict[str, Any]:
    return {
        "message_id": mid, "type": "task", "direction": "forward",
        "capability": cap, "remote_task_id": stage,
        "payload": {"prompt": "draw"},
        "_origin": {"peer": peer},
    }


# --------------------------------------------------------------------- #
# B1 — the Expose ∩ Grant gate
# --------------------------------------------------------------------- #


class TestB1ExposeGrantGate:
    """B1 (federation_node.py:1210): a private / not-fed-exposed capability
    is NOT reachable for inbound federation tasks."""

    def test_inbound_task_for_unoffered_capability_rejected(
        self, isolated_fs: Path, caplog,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        task = mirror_task("m-private", cap="secret.local.cap", stage="st-p")
        path = write_inbox_file(isolated_fs, "m-private", task)
        with caplog.at_level(logging.INFO, logger="federation.daemon"):
            with caplog.at_level(logging.INFO, logger="federation.lifecycle"):
                action = node.daemon._process_inbox_file("_self", path)
        assert action == "skipped"
        # the file is consumed (rejected, not held)
        assert not path.exists()
        # nothing was submitted into the local relay
        assert node.client.submit_calls == []
        # NO budget tick on the private capability: neither window moved
        from federation.fairuse import rate_window_key

        for window in (day_window_key(), rate_window_key()):
            assert node.index.fairuse_window_count(
                "fed-b", "secret.local.cap", window,
            ) == 0
        rejected = [
            r for r in caplog.records if "FAIRUSE_REJECTED" in r.getMessage()
        ]
        assert rejected and "reason=not-offered" in rejected[-1].getMessage()
        # the structured reject rides the event surface too (like the
        # listener's other reject reasons)
        events = [
            r for r in caplog.records if "MESSAGE_REJECTED" in r.getMessage()
        ]
        assert events and "not-offered" in events[-1].getMessage()

    def test_inbound_task_for_fed_false_offer_rejected(
        self, isolated_fs: Path, caplog,
    ) -> None:
        """A capability listed in the offer but marked ``fed: false`` is a
        local-only expose: the mirror leg rejects it identically."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.generate.local-only", "fed": False},
            {"name": "image.mflux", "fed": True},
        ])
        task = mirror_task(
            "m-local-only", cap="image.generate.local-only", stage="st-lo",
        )
        path = write_inbox_file(isolated_fs, "m-local-only", task)
        with caplog.at_level(logging.INFO, logger="federation.daemon"):
            action = node.daemon._process_inbox_file("_self", path)
        assert action == "skipped"
        assert not path.exists()
        assert node.client.submit_calls == []
        assert node.index.fairuse_window_count(
            "fed-b", "image.generate.local-only", day_window_key(),
        ) == 0
        rejected = [
            r for r in caplog.records if "FAIRUSE_REJECTED" in r.getMessage()
        ]
        assert rejected and "reason=not-offered" in rejected[-1].getMessage()

    def test_inbound_task_for_offer_entry_without_fed_flag_rejected(
        self, isolated_fs: Path,
    ) -> None:
        """DEC 2026-12-12: the Expose decision is ``offer[].fed: true`` — an
        entry whose fed flag is absent is a local manifest entry, not an
        exposure. The mirror leg must not admit it."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "plain.bridged.cap"},
        ])
        task = mirror_task("m-bridged", cap="plain.bridged.cap", stage="st-b")
        path = write_inbox_file(isolated_fs, "m-bridged", task)
        assert node.daemon._process_inbox_file("_self", path) == "skipped"
        assert node.client.submit_calls == []

    def test_inbound_task_for_offered_capability_passes(
        self, isolated_fs: Path,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        task = mirror_task("m-ok", stage="st-1")
        path = write_inbox_file(isolated_fs, "m-ok", task)
        action = node.daemon._process_inbox_file("_self", path)
        assert action == "submitted"
        assert len(node.client.submit_calls) == 1
        assert node.client.submit_calls[0][0] == "image.mflux"
        # the budget was ticked exactly once for the admitted task
        assert node.index.fairuse_window_count(
            "fed-b", "image.mflux", day_window_key(),
        ) == 1

    def test_namespaced_inbound_name_resolves_to_our_own_offer(
        self, isolated_fs: Path,
    ) -> None:
        """An inbound task naming OUR instance in its namespaced form
        (``federation:fed-a:image.mflux``) resolves to the raw offer."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        task = mirror_task(
            "m-ns", cap="federation:fed-a:image.mflux", stage="st-ns",
        )
        path = write_inbox_file(isolated_fs, "m-ns", task)
        assert node.daemon._process_inbox_file("_self", path) == "submitted"
        # the instance travels under the offering side's raw name, not the
        # importer's namespace view
        assert node.client.submit_calls[0][0] == "image.mflux"
        foreign = mirror_task(
            "m-ns-foreign", cap="federation:fed-c:image.mflux", stage="st-nf",
        )
        fpath = write_inbox_file(isolated_fs, "m-ns-foreign", foreign)
        assert node.daemon._process_inbox_file("_self", fpath) == "skipped"
