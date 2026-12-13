"""Fair-Use Policy enforcement (T-099) + T-119/T-121 extensions.

T-121 (SPEC S-10): the fair-use budget is a credit budget per
``(cluster, capability, window)`` persisted in ``state.db``
(``fairuse_counters``) — the loose JSON files are gone, the index-backed
store is the single source of truth. T-119 adds the rate axis
(``max_rate_per_min``, a UTC-minute window) with the decided overrun
semantics (DEC 2026-10-22/23):

* daily budget = hard cap → reject,
* minute rate = pacing limit → queue (an entry with a deadline — the Frist),
* the queue itself is bounded (capacity + Frist) → overflow/expiry = reject.

T-116/T-120: policies are keyed per (cluster, capability) — the grant key —
never per route (a transport change must not open a second budget), and the
registry enforces by default (``enforce=True``).
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from federation.index import MetadataIndex
from federation.fairuse import (
    DEFAULT_MAX_DAILY,
    DEFAULT_MAX_PARALLEL,
    DEFAULT_MAX_RATE_PER_MIN,
    FairUse,
    FairUseRegistry,
    LimitQueue,
    day_window_key,
    rate_window_key,
)


# --------------------------------------------------------------------- #
# Construction / validation
# --------------------------------------------------------------------- #

class TestConstruction:
    def test_defaults_match_plan(self, tmp_path: Path) -> None:
        fu = FairUse("image.gen@fed-b")
        assert fu.capability == "image.gen@fed-b"
        assert fu.max_parallel == DEFAULT_MAX_PARALLEL == 2
        assert fu.max_daily == DEFAULT_MAX_DAILY == 50
        # T-119: the new rate axis, 0 = unbounded.
        assert fu.max_rate_per_min == DEFAULT_MAX_RATE_PER_MIN == 0

    def test_cluster_scopes_the_policy(self) -> None:
        fu = FairUse("cap", cluster="fed-a", max_daily=7, max_rate_per_min=3)
        assert fu.cluster == "fed-a"
        assert fu.max_daily == 7
        assert fu.max_rate_per_min == 3

    def test_zero_means_unbounded(self) -> None:
        fu = FairUse("cap", max_parallel=0, max_daily=0, max_rate_per_min=0)
        assert fu.can_claim() is True
        for _ in range(100):
            assert fu.claim() is True
        for _ in range(100):
            fu.release()
        assert fu.in_flight == 0

    def test_rejects_empty_capability(self) -> None:
        with pytest.raises(ValueError):
            FairUse("")

    @pytest.mark.parametrize("kw", ["max_parallel", "max_daily", "max_rate_per_min"])
    def test_rejects_negative(self, kw: str) -> None:
        with pytest.raises(ValueError):
            FairUse("cap", **{kw: -1})


# --------------------------------------------------------------------- #
# T-121: the budget is a credit budget in state.db (fairuse_counters)
# --------------------------------------------------------------------- #

class TestCountersInStateDb:
    def test_persisted_in_fairuse_counters_table(self, tmp_path: Path) -> None:
        idx = MetadataIndex(tmp_path / "state.db")
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        fu = FairUse("cap", cluster="fed-a", max_daily=5, counters=idx, clock=clock)
        fu.claim()
        fu.claim()
        row = idx.fairuse_window_count("fed-a", "cap", day_window_key(clock()))
        assert row == 2
        # the window key uses the decided ``day:`` shape
        assert day_window_key(clock()) == "day:2026-10-22"

    def test_budget_survives_restart_via_store(self, tmp_path: Path) -> None:
        idx = MetadataIndex(tmp_path / "state.db")
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        fu1 = FairUse("cap", cluster="fed-a", max_parallel=0, max_daily=5,
                      counters=idx, clock=clock)
        fu1.claim()
        fu1.claim()
        fu1.claim()
        # A new process re-opens the same state.db → the budget continues.
        idx2 = MetadataIndex(tmp_path / "state.db")
        fu2 = FairUse("cap", cluster="fed-a", max_parallel=0, max_daily=5,
                      counters=idx2, clock=clock)
        assert fu2.daily_count == 3
        assert fu2.claim() is True
        assert fu2.daily_count == 4
        assert fu2.claim() is True
        assert fu2.claim() is False  # the 5th (daily) is blocked — no reset

    def test_window_keys_are_never_per_route(self, tmp_path: Path) -> None:
        """T-116/T-120: the budget key is (cluster, capability) — a route or
        transport NEVER enters the counter key (transport-change attack)."""
        idx = MetadataIndex(tmp_path / "state.db")
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        # Two "transports": the SAME instance claims under different routes —
        # the key carries no route, so both claims hit one budget.
        a = FairUse("image.mflux", cluster="fed-a", max_daily=10, counters=idx,
                    clock=clock)
        a.claim()
        b = FairUse("image.mflux", cluster="fed-a", max_daily=10, counters=idx,
                    clock=clock)
        b.claim()
        rows = idx.fairuse_rows("fed-a", "image.mflux")
        # exactly ONE rate window + ONE day window, count 2 each — no route
        # dimension anywhere
        kinds = sorted(r["kind"] for r in rows)
        assert kinds == ["day", "rate"]
        assert all(r["count"] == 2 for r in rows)

    def test_rate_window_rolls_minute(self, tmp_path: Path) -> None:
        idx = MetadataIndex(tmp_path / "state.db")
        clock = FixedClock(utc(2026, 10, 22, 14, 37))
        fu = FairUse("cap", cluster="fed-a", max_parallel=0, max_rate_per_min=2,
                     counters=idx, clock=clock)
        assert fu.claim() is True
        assert fu.claim() is True
        assert fu.rate_count == 2
        # next minute: a fresh rate window, the old minute's budget is gone
        clock.advance(minutes=1)
        assert fu.claim_reasoned() == (True, None)


# --------------------------------------------------------------------- #
# T-119: the rate axis (3 tasks/min) — pacing limit
# --------------------------------------------------------------------- #

class TestRateCap:
    def test_blocks_fourth_claim_in_window(self) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        fu = FairUse("cap", max_parallel=50, max_daily=100, max_rate_per_min=3,
                     clock=clock)
        for _ in range(3):
            assert fu.claim() is True
        ok, reason = fu.claim_reasoned()
        assert (ok, reason) == (False, "rate")

    def test_rate_unbounded_by_default(self) -> None:
        fu = FairUse("cap", max_parallel=0, max_daily=0, max_rate_per_min=0)
        for _ in range(25):
            assert fu.claim() is True

    def test_release_does_not_refund_rate(self, tmp_path: Path) -> None:
        fu = FairUse("cap", max_parallel=10, max_daily=100, max_rate_per_min=1)
        fu.claim()
        fu.release()
        ok, reason = fu.claim_reasoned()
        assert (ok, reason) == (False, "rate")

    def test_claim_order_daily_hard_then_rate_parallel(self) -> None:
        """T-119 (d): daily first (hard), then rate, then parallel."""
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        fu = FairUse("cap", max_parallel=0, max_daily=1, max_rate_per_min=100,
                     clock=clock)
        fu.claim()
        # both daily and rate are exhausted → daily wins the verdict (hard)
        assert fu.block_reason() == "daily"
        fu2 = FairUse("cap", max_parallel=1, max_daily=0, max_rate_per_min=100,
                      clock=clock)
        fu2.claim()
        assert fu2.block_reason() == "parallel"


# --------------------------------------------------------------------- #
# The queue with a Frist (deadline) — LimitQueue
# --------------------------------------------------------------------- #

class TestLimitQueue:
    def test_hold_creates_entry_with_deadline_log(self, caplog) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            verdict = q.hold(("fed-a", "cap"), entry_id="st-1")
        assert verdict == "held"
        queued = [r for r in caplog.records if "FAIRUSE_QUEUED" in r.getMessage()]
        assert len(queued) == 1
        msg = queued[0].getMessage()
        assert "fed-a" in msg and "cap" in msg
        # the Frist is IN the log (deadline = now + queue_seconds)
        assert (utc(2026, 10, 22, 15, 0)).isoformat() in msg

    def test_same_entry_does_not_double_queue(self, caplog) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        assert q.hold(("fed-a", "cap"), entry_id="st-1") == "held"
        assert q.hold(("fed-a", "cap"), entry_id="st-1") == "held"
        assert q.size(("fed-a", "cap")) == 1

    def test_same_key_second_demand_reuses_open_entry(self) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        assert q.hold(("fed-a", "cap"), entry_id="st-1") == "held"
        # demand keyed only (no specific message): the open entry is reused
        assert q.hold(("fed-a", "cap")) == "open"
        assert q.size(("fed-a", "cap")) == 1

    def test_capacity_overflow_rejects_loudly(self, caplog) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=2, clock=clock)
        for i in range(2):
            assert q.hold(("fed-a", "cap"), entry_id=f"st-{i}") == "held"
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            assert q.hold(("fed-a", "cap"), entry_id="st-2") == "overflow"
        rejected = [
            r for r in caplog.records if "FAIRUSE_REJECTED" in r.getMessage()
        ]
        assert rejected and "reason=queue-overflow" in rejected[-1].getMessage()

    def test_expiry_returns_entries_and_logs_frist(self, caplog) -> None:
        """No silent drop: an expired queue entry is logged, never lost."""
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        q.hold(("fed-a", "cap"), entry_id="st-1")
        clock.advance(hours=2)
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            expired = q.expire(clock())
        assert len(expired) == 1
        assert expired[0]["entry_id"] == "st-1"
        expired_logs = [
            r for r in caplog.records if "FAIRUSE_QUEUE_EXPIRED" in r.getMessage()
        ]
        assert len(expired_logs) == 1
        assert q.size(("fed-a", "cap")) == 0

    def test_resolve_pops_and_logs(self, caplog) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        q.hold(("fed-a", "cap"), entry_id="st-1")
        with caplog.at_level(logging.INFO, logger="federation.fairuse"):
            assert q.resolve(("fed-a", "cap")) == 1
        assert q.size(("fed-a", "cap")) == 0
        resolved = [r for r in caplog.records if "FAIRUSE_QUEUE_RESOLVED" in r.getMessage()]
        assert resolved

    def test_snapshot_counts_per_key(self) -> None:
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        q = LimitQueue(queue_seconds=3600, queue_capacity=4, clock=clock)
        q.hold(("fed-a", "cap"), entry_id="st-1")
        q.hold(("fed-a", "other"), entry_id="st-2")
        assert q.snapshot() == {"fed-a:cap": 1, "fed-a:other": 1}


# --------------------------------------------------------------------- #
# The registry: per-(cluster, capability) policies + grant limits
# --------------------------------------------------------------------- #

class TestRegistry:
    def test_enforced_by_default(self) -> None:
        """T-121: enforcement is ON by default (the old default was off)."""
        assert FairUseRegistry().enforce is True

    def test_enforce_false_still_short_circuits(self) -> None:
        reg = FairUseRegistry(enforce=False)
        assert reg.for_cap("cap") is None

    def test_legacy_single_key_policy_still_gates_local_caps(self) -> None:
        pol = FairUse("cap", max_parallel=1, max_daily=1)
        reg = FairUseRegistry(enforce=True, policies={"cap": pol})
        assert reg.for_cap("", "cap") is pol
        assert reg.for_cap("cap") is pol          # legacy one-arg call form
        assert reg.for_cap("fed-a", "cap") is not pol

    def test_for_cap_with_limits_builds_the_grant_policy(self) -> None:
        reg = FairUseRegistry(counters=MetadataIndex(":memory:"))
        pol = reg.for_cap(
            "fed-a", "image.mflux",
            limits={"max_rate_per_min": 1, "max_daily": 5},
        )
        assert pol.max_rate_per_min == 1
        assert pol.max_daily == 5
        assert pol.max_parallel == DEFAULT_MAX_PARALLEL
        assert reg.for_cap("fed-a", "image.mflux") is pol

    def test_limit_drift_rebuilds_policy_budget_continues(self, tmp_path: Path) -> None:
        """T-120 (d): the mirrored limits change → the policy is rebuilt with
        the new axes; the budget windows (counters) persist."""
        idx = MetadataIndex(tmp_path / "state.db")
        clock = FixedClock(utc(2026, 10, 22, 14, 0))
        reg = FairUseRegistry(counters=idx, clock=clock, enforce=True)
        pol = reg.for_cap("fed-a", "cap", limits={"max_rate_per_min": 1})
        pol.claim()
        assert pol.claim() is False          # exhausted at 1/min
        new = reg.for_cap("fed-a", "cap", limits={"max_rate_per_min": 3})
        assert new is not pol
        assert new.max_rate_per_min == 3
        # budget continuity: the day/rate counters were NOT reset
        assert new.rate_count == 1
        assert new.claim() is True


def utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


class FixedClock:
    """A controllable UTC clock for window/queue tests (T-119/T-121)."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: int) -> None:
        self.now = self.now + timedelta(**kwargs)
