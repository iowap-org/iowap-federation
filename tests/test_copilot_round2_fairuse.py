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
    LimitQueue,
    day_window_key,
)
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.pairing import PairingManager
from tests.test_federation_node import register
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
        self.fairuse = FairUseRegistry(counters=self.index, **{
            k: v for k, v in kwargs.items() if k in ("enforce", "clock")}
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
            crypto_factory=make_recipient_crypto_factory(
                local_sk=sk, pairing=self.pairing),
        )
        self.daemon.registry.reconcile()
        # B5/B2: a test-controlled hold queue (Frist + capacity) rides the
        # node fixture the same way test_grants wires it.
        if queue_seconds is not None and hasattr(self.daemon, "limit_queue"):
            from federation.fairuse import LimitQueue as _LQ

            self.daemon.limit_queue = _LQ(
                queue_seconds=queue_seconds,
                queue_capacity=queue_capacity or 16,
                clock=clock,
            )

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


# --------------------------------------------------------------------- #
# B2 — max_parallel enforced inbound (slot reserved until completion)
# --------------------------------------------------------------------- #


class TestB2ParallelInbound:
    def test_parallel_cap_queues_inbound_task(
        self, isolated_fs: Path, caplog,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        policy = node.mirror_key_policy(max_parallel=1)
        first = write_inbox_file(
            isolated_fs, "m-b2-1", mirror_task("m-b2-1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        assert policy.in_flight == 1  # the admission reserved the slot
        # The cap is reached → the second task is queued, never through.
        second = write_inbox_file(
            isolated_fs, "m-b2-2", mirror_task("m-b2-2", stage="st-2"))
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        node.daemon.limit_queue = LimitQueue(
            queue_seconds=3600, queue_capacity=10, clock=clock)
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            action = node.daemon._process_inbox_file("_self", second)
        assert action == "held"
        assert second.exists()  # held ≠ dropped
        assert len(node.client.submit_calls) == 1
        # the queued demand sits in the bounded queue with a Frist
        assert node.daemon.limit_queue.size(("fed-b", "image.mflux")) == 1

        # The slot frees again (completion) → the queued task is processed
        # by the sweep (B5): the cap gate is load-bearing, not decorative.
        assert node.daemon._release_inbound_slot("st-1") is True
        assert policy.in_flight == 0
        changed = node.daemon._fairuse_queue_sweep()
        assert changed >= 1
        assert len(node.client.submit_calls) == 2
        assert node.daemon.limit_queue.size(("fed-b", "image.mflux")) == 0

    def test_submit_failure_releases_the_reserved_slot(self, isolated_fs) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        policy = node.mirror_key_policy(max_parallel=5)

        def _boom(*_a: Any, **_k: Any) -> dict[str, str]:
            raise RuntimeError("relay down")

        node.client.submit_simple_task = _boom  # type: ignore[method-assign]
        task = mirror_task("m-b2-fail", stage="st-f")
        path = write_inbox_file(isolated_fs, "m-b2-fail", task)
        assert node.daemon._process_inbox_file("_self", path) == "skipped"
        # the slot is released, not leaked; the credit stands (a claimed
        # arrival counts toward the day's budget even when it failed fast)
        assert policy.in_flight == 0

    def test_return_leg_write_releases_the_mirror_slot(self, isolated_fs) -> None:
        """The T-249 return leg is the mirror task's completion: writing a
        result for the sender's stage frees the slot that admission took."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        policy = node.mirror_key_policy(max_parallel=1)
        register(isolated_fs, "http")
        node.daemon.registry.reconcile()  # late registration → re-reconcile
        first = write_inbox_file(
            isolated_fs, "m-b2-r1", mirror_task("m-b2-r1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        assert policy.in_flight == 1
        result_mid = node.daemon._write_result_file(
            node.daemon.fed_config.recipients[0],
            "http~https://fed-b:8791",
            {
                "message_id": "m-result-1", "type": "result",
                "direction": "reply", "capability": "image.mflux",
                "remote_task_id": "st-1", "payload": {"done": True},
                "_origin": {"peer": "fed-a", "stage_id": "st-1",
                            "task_id": ""},
            },
        )
        assert result_mid is not None  # the result shipped through http
        assert policy.in_flight == 0  # released by the completion leg
        # an unknown stage id releases nothing
        assert node.daemon._release_inbound_slot("never-bound") is False

    def test_policy_is_not_created_for_not_offered_capability(
        self, isolated_fs: Path,
    ) -> None:
        """B1 ∩ B2 seam: the reject precedes the registry — no policy, no
        slot, no window credit for a capability we never exposed."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        task = mirror_task("m-nope", cap="ghost.cap", stage="st-x")
        path = write_inbox_file(isolated_fs, "m-nope", task)
        assert node.daemon._process_inbox_file("_self", path) == "skipped"
        assert node.daemon.fairuse.for_cap("fed-b", "ghost.cap") is None \
            or node.index.fairuse_window_count(
                "fed-b", "ghost.cap", day_window_key(),
            ) == 0


# --------------------------------------------------------------------- #
# B3 — reservations survive the policy rebuild (fairuse.py:683)
# --------------------------------------------------------------------- #


class TestB3RebuildCarriesReservations:
    def test_rebuild_carries_in_flight_and_stale_release_reaches_new_policy(
        self,
    ) -> None:
        reg = FairUseRegistry(enforce=True)
        policy = reg.for_cap("fed-b", "image.mflux", limits={"max_parallel": 1})
        assert policy.claim() is True

        # limit drift during the running stage: the policy is rebuilt ...
        rebuilt = reg.for_cap(
            "fed-b", "image.mflux", limits={"max_parallel": 3},
        )
        assert rebuilt is not policy
        # ... and the in-flight count travels with the grant key
        assert rebuilt.in_flight == 1
        assert rebuilt.limits_sig == (0, 50, 3)

        # the stale (pre-rebuild) reference still releases the NEW policy
        assert policy.release() == 0
        assert rebuilt.in_flight == 0
        assert policy.in_flight == 1  # the old object keeps its snapshot

    def test_parallel_never_exceeds_cap_across_limit_drifts(self) -> None:
        """Property: while limits drift during running stages, parallel
        usage never exceeds the capacity a work item was admitted under —
        the carried count fills the new (smaller) cap until drained."""
        reg = FairUseRegistry(enforce=True)
        policies: list[FairUse] = []

        first = reg.for_cap("fed-b", "image.mflux", limits={"max_parallel": 1})
        assert first.claim() is True
        policies.append(first)

        # drift UP: the carried count stays and the wider cap admits one more
        wider = reg.for_cap("fed-b", "image.mflux", limits={"max_parallel": 3})
        assert wider.in_flight == 1
        assert wider.claim() is True
        assert wider.in_flight == 2
        policies.append(wider)

        # drift DOWN while 2 stages are in flight: admissions are gated —
        # the new cap 1 rejects new claims (the carried work drains first)
        narrower = reg.for_cap(
            "fed-b", "image.mflux", limits={"max_parallel": 1},
        )
        assert narrower.in_flight == 2
        assert narrower.can_claim() is False
        assert narrower.claim() is False
        assert narrower.in_flight == 2

        # both release paths (one stale, the current) drain the SAME policy
        assert policies[0].release() == 1
        assert narrower.in_flight == 1  # released on the CURRENT policy
        assert narrower.release() == 0
        assert narrower.can_claim() is True

        # a third rebuild starts from the drained position — nothing leaked
        drained = reg.for_cap("fed-b", "image.mflux", limits={"max_daily": 9})
        assert drained.in_flight == 0

    def test_rebuild_without_running_stages_starts_at_zero(self) -> None:
        reg = FairUseRegistry(enforce=True)
        policy = reg.for_cap("fed-b", "image.mflux", limits={"max_parallel": 2})
        rebuilt = reg.for_cap("fed-b", "image.mflux", limits={"max_daily": 5})
        assert rebuilt.in_flight == 0
        assert rebuilt.max_daily == 5
        assert rebuilt.max_parallel == 2
        assert rebuilt is not policy


# --------------------------------------------------------------------- #
# B4 — relay-confirmed limits win over node.yaml on the inbound gate
# --------------------------------------------------------------------- #


class TestB4ConfirmedLimitsWin:
    def test_confirmed_daily_cap_survives_inbound_gate(
        self, isolated_fs: Path, caplog,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True,
             "target_cluster": "fed-b", "max_daily": 5},
        ])
        # the relay confirmed a stricter daily budget for fed-b
        node.daemon._apply_fed_limits({
            "fed_limits": {
                "set_hash": "sha256:" + "1a" * 32,
                "exposures": [{
                    "capability": "image.mflux",
                    "fed_target_cluster": "fed-b",
                    "limits": {"max_daily": 1},
                }],
            },
        })
        confirmed = node.fairuse.for_cap("fed-b", "image.mflux")
        assert confirmed is not None
        assert confirmed.max_daily == 1

        first = write_inbox_file(
            isolated_fs, "m-b4-1", mirror_task("m-b4-1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        with caplog.at_level(logging.INFO):
            second = write_inbox_file(
                isolated_fs, "m-b4-2", mirror_task("m-b4-2", stage="st-2"))
            assert node.daemon._process_inbox_file("_self", second) == \
                "skipped"
        # the confirmed max_daily:1 held — NOT the node.yaml max_daily:5
        rejected = [
            r for r in caplog.records if "FAIRUSE_REJECTED" in r.getMessage()
        ]
        assert rejected and "reason=daily" in rejected[-1].getMessage()
        assert node.fairuse.for_cap("fed-b", "image.mflux").max_daily == 1
        assert node.client.submit_calls and len(node.client.submit_calls) == 1

    def test_explicit_exposure_update_still_rebuilds_the_policy(
        self, isolated_fs: Path,
    ) -> None:
        """The echo remains authoritative only until the next explicit
        update: a NEW set_hash with other limits rebuilds the policy."""
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True,
             "target_cluster": "fed-b", "max_daily": 50},
        ])
        node.daemon._apply_fed_limits({
            "fed_limits": {
                "set_hash": "sha256:" + "1a" * 32,
                "exposures": [{
                    "capability": "image.mflux",
                    "fed_target_cluster": "fed-b",
                    "limits": {"max_daily": 2},
                }],
            },
        })
        # inbound task with the node.yaml grant values must NOT rebuild
        first = write_inbox_file(
            isolated_fs, "m-b4-x1", mirror_task("m-b4-x1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        assert node.fairuse.for_cap("fed-b", "image.mflux").max_daily == 2
        # the next echo tightens further — the explicit update wins
        node.daemon._apply_fed_limits({
            "fed_limits": {
                "set_hash": "sha256:" + "2b" * 32,
                "exposures": [{
                    "capability": "image.mflux",
                    "fed_target_cluster": "fed-b",
                    "limits": {"max_daily": 2, "max_parallel": 1},
                }],
            },
        })
        policy = node.fairuse.for_cap("fed-b", "image.mflux")
        assert policy.max_daily == 2
        assert policy.max_parallel == 1


# --------------------------------------------------------------------- #
# B5 — the queue sweep runs per inbox cycle
# --------------------------------------------------------------------- #


class TestB5QueueSweepInInboxCycle:
    def test_sweep_runs_once_per_inbox_cycle(
        self, isolated_fs: Path, monkeypatch,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])
        calls: list[int] = []
        monkeypatch.setattr(
            node.daemon, "_fairuse_queue_sweep", lambda: calls.append(1))
        node.daemon._inbox_cycle()
        node.daemon._inbox_cycle()
        assert len(calls) == 2

    def test_sweep_failure_is_contained_like_the_neighbours(
        self, isolated_fs: Path, monkeypatch, caplog,
    ) -> None:
        node = _R2Node(isolated_fs, "fed-a", "fed-b", offer=[
            {"name": "image.mflux", "fed": True},
        ])

        def _boom() -> int:
            raise RuntimeError("sweep crashed")

        monkeypatch.setattr(node.daemon, "_fairuse_queue_sweep", _boom)
        with caplog.at_level(logging.ERROR, logger="federation.federation_node"):
            node.daemon._inbox_cycle()  # must not raise
        assert any("sweep" in r.getMessage().lower()
                   for r in caplog.records)

    def test_held_task_resumes_after_rate_window_reset(
        self, isolated_fs: Path,
    ) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        node = _R2Node(isolated_fs, "fed-a", "fed-b", clock=clock, offer=[
            {"name": "image.mflux", "fed": True,
             "target_cluster": "fed-b", "max_rate_per_min": 1,
             "max_daily": 5},
        ], queue_seconds=3600)
        first = write_inbox_file(
            isolated_fs, "m-b5-1", mirror_task("m-b5-1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        second = write_inbox_file(
            isolated_fs, "m-b5-2", mirror_task("m-b5-2", stage="st-2"))
        assert node.daemon._process_inbox_file("_self", second) == "held"

        # the rate window resets (next minute) → one inbox cycle resumes it
        clock.advance(minutes=1)
        assert node.daemon._inbox_cycle() >= 0
        assert len(node.client.submit_calls) == 2
        assert node.daemon.limit_queue.size(("fed-b", "image.mflux")) == 0
        assert not second.exists()

    def test_held_task_expires_fristgerecht_at_deadline(
        self, isolated_fs: Path, caplog,
    ) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        node = _R2Node(isolated_fs, "fed-a", "fed-b", clock=clock, offer=[
            {"name": "image.mflux", "fed": True,
             "target_cluster": "fed-b", "max_rate_per_min": 1,
             "max_daily": 50},
        ], queue_seconds=60)
        first = write_inbox_file(
            isolated_fs, "m-b5-e1", mirror_task("m-b5-e1", stage="st-1"))
        assert node.daemon._process_inbox_file("_self", first) == "submitted"
        held = write_inbox_file(
            isolated_fs, "m-b5-e2", mirror_task("m-b5-e2", stage="st-2"))
        assert node.daemon._process_inbox_file("_self", held) == "held"

        # the Frist passes (60 s) → the cycle drops the held task
        # fristgerecht: logged, never silent
        clock.advance(minutes=2)
        with caplog.at_level(logging.INFO):
            node.daemon._inbox_cycle()
        expired = [
            r for r in caplog.records
            if "FAIRUSE_QUEUE_EXPIRED" in r.getMessage()
        ]
        assert expired, "expiry must be logged, never dropped silently"
        assert not held.exists()
        assert len(node.client.submit_calls) == 1  # only the first task ran
        assert node.daemon.limit_queue.size(("fed-b", "image.mflux")) == 0
