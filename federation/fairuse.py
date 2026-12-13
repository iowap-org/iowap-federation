"""Fair-Use Policy enforcement (T-099) + Grants & bilateral fair-use
(T-116/T-119/T-120/T-121 — SPEC S-9/S-10).

The fair-use budget is a **credit budget** per ``(cluster, capability,
window)`` — NOT a parallel slot ("one task per hour" = one *start* per
hour, DECISIONS 2026-10-21). The budget key is the **Grant-Key**:
``(cluster, capability)`` — a route or transport NEVER enters the key,
so a transport change cannot open a second budget (DEC 2026-10-22).

Windows (T-119) — decided overrun semantics (DEC 2026-10-22/23):

* ``day:<YYYY-MM-DD>`` (UTC) — the **hard** daily budget → exceeded means
  **reject**;
* ``rate:<YYYY-MM-DDTHH:MM>`` (UTC minute) — the **pacing** limit
  (``max_rate_per_min``) → exceeded means **queue** with a Frist
  (:class:`LimitQueue`); the queue itself is bounded (capacity + Frist) —
  overflow or expiry means **reject**.

Persistence (T-121 — SPEC S-10): the budget lives in the node's
``state.db`` (``fairuse_counters``, see :mod:`federation.index`) — the
loose per-day JSON files are gone; the store is the single source of
truth. Without a store the counters stay in-process (unit tests), never
a second durable format.

Grants (T-116/T-120): the limits ride as fields of the **capability
description** (verbatim through the T-114 exchange mirror) —
``parse_grant`` reads ``target_cluster`` plus the limit axes. The
grant-key ``(cluster, capability)`` is exactly the import instance key
(T-117 contract). Enforcement follows visibility: the offering server
declares, the consuming node gates the outbound claim and the offering
node mirrors the enforcement on inbound tasks.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

log = logging.getLogger("federation.fairuse")

# Default limits (plan contracts).
DEFAULT_MAX_PARALLEL = 2
DEFAULT_MAX_DAILY = 50
#: T-119: the pacing axis; ``0`` = unbounded (the rate binds only where a
#: grant or config declares it).
DEFAULT_MAX_RATE_PER_MIN = 0

# Overrun semantics (DEC 2026-10-22/23) — the reason strings.
REASON_DAILY = "daily"
REASON_RATE = "rate"
REASON_PARALLEL = "parallel"

#: The default queue Frist (seconds) and capacity
#: (DEC 2026-10-22/23: "wenn queue überläuft oder das task nicht innerhalb
#: von zeit X dran kommen kann → reject").
DEFAULT_QUEUE_SECONDS = 3600.0
DEFAULT_QUEUE_CAPACITY = 16

#: The grant fields of the capability description (T-116/T-120; the
#: T-243 server-side contract reads the same names). ``target_cluster``
#: names the consuming cluster; the axes are the T-119 limits.
GRANT_FIELDS = ("target_cluster", "max_rate_per_min", "max_daily", "max_parallel")
_LIMIT_AXES = ("max_rate_per_min", "max_daily", "max_parallel")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def day_window_key(now: datetime | None = None) -> str:
    """UTC daily window key (``day:<YYYY-MM-DD>``) for the hard budget."""
    return "day:" + (now or _utcnow()).strftime("%Y-%m-%d")


def rate_window_key(now: datetime | None = None) -> str:
    """UTC minute window key (``rate:<YYYY-MM-DDTHH:MM>``) for the pacing
    limit. Same clock, same semantics as the daily bucket (UTC) so the
    rate cannot drift against the day."""
    return "rate:" + (now or _utcnow()).strftime("%Y-%m-%dT%H:%M")


# --------------------------------------------------------------------------- #
# Grants — the fields of the capability description (T-116/T-120)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Grant:
    """The grant part of a capability description (offer entry).

    ``target is None`` (no grant fields at all) = a legacy expose-only
    entry (T-116 ``fed: true`` without limits): used at default limits,
    warned (alt-config compatibility). ``strict`` = the entry carries
    grant fields — then ``target`` names THE consuming cluster the grant
    is for; every other cluster is not granted.
    """

    capability: str = ""
    target: str | None = None
    max_rate_per_min: int | None = None
    max_daily: int | None = None
    max_parallel: int | None = None

    @property
    def strict(self) -> bool:
        """True when the entry carries ANY grant field."""
        return self.target is not None or any(
            axis is not None
            for axis in (self.max_rate_per_min, self.max_daily, self.max_parallel)
        )

    def grants_to(self, cluster: str) -> bool:
        """Is ``cluster`` (the consuming side) allowed to use this offer?

        Legacy entries (no grant fields) grant everyone (compat); a strict
        grant grants exactly its named target cluster.
        """
        if not self.strict:
            return True
        return bool(self.target is not None and self.target == cluster)

    def limits_dict(self) -> dict[str, int]:
        """The declared limit axes (absent axes are omitted)."""
        out: dict[str, int] = {}
        for name, value in (
            ("max_rate_per_min", self.max_rate_per_min),
            ("max_daily", self.max_daily),
            ("max_parallel", self.max_parallel),
        ):
            if value is not None:
                out[name] = value
        return out


def parse_grant(entry: Any, capability: str = "") -> Grant | None:
    """Parse the grant fields of an offer entry (verbatim, leniently).

    Returns ``None`` for non-dict entries. Invalid limit values are treated
    as absent (the description rides verbatim; a broken field never raises).
    """
    if not isinstance(entry, dict):
        return None

    def _int(key: str) -> int | None:
        value = entry.get(key)
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            log.debug(
                "grant field %r is not an int (%r) — treated as absent",
                key, value,
            )
            return None

    target = entry.get("target_cluster")
    if target is not None:
        target = str(target)
    return Grant(
        capability=capability,
        target=target,
        max_rate_per_min=_int("max_rate_per_min"),
        max_daily=_int("max_daily"),
        max_parallel=_int("max_parallel"),
    )


# --------------------------------------------------------------------------- #
# Window counters — the budget store
# --------------------------------------------------------------------------- #


def _prune_keys_below(keys: Iterable[str], current: str) -> list[str]:
    """Keys (of the same prefix kind) that ended before ``current``."""
    kind = current.split(":", 1)[0] + ":"
    return [k for k in keys if k.startswith(kind) and k < current]


class MemoryFairUseCounters:
    """In-process window counters (the no-store fallback for unit tests).

    Mirrors the ``MetadataIndex`` counter surface — never a durable
    format, never a file.
    """

    def __init__(self) -> None:
        self._counts: dict[tuple[str, str, str], int] = {}
        # R3-4: the in-flight counter's persistent stand, mirrored in-process
        self._inflight: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def bump_fairuse_window(
        self, cluster: str, capability: str, window_key: str, *, amount: int = 1
    ) -> int:
        with self._lock:
            key = (cluster, capability, window_key)
            self._counts[key] = self._counts.get(key, 0) + amount
            count = self._counts[key]
            keys = [k[2] for k in self._counts]      # the window keys
            for stale in _prune_keys_below(keys, window_key):
                for k in [k for k in self._counts if k[2] == stale]:
                    self._counts.pop(k, None)
            return count

    def fairuse_window_count(
        self, cluster: str, capability: str, window_key: str
    ) -> int:
        with self._lock:
            return self._counts.get((cluster, capability, window_key), 0)

    def fairuse_inflight_count(self, cluster: str, capability: str) -> int:
        """Read one grant key's in-flight stand (R3-4 surface, in-process)."""
        with self._lock:
            return self._inflight.get((cluster, capability), 0)

    def bump_fairuse_inflight(
        self, cluster: str, capability: str, *, delta: int = 0
    ) -> int:
        """Apply the in-flight counter's delta (R3-4 surface, clamped at 0)."""
        with self._lock:
            value = self._inflight.get((cluster, capability), 0) + int(delta)
            if value < 0:
                value = 0
            self._inflight[(cluster, capability)] = value
            return value


# --------------------------------------------------------------------------- #
# FairUse — one policy per (cluster, capability)
# --------------------------------------------------------------------------- #

class FairUse:
    """Enforces the credit budget for one grant key.

    One instance per forwarded (cluster, capability). ``cluster`` is the
    Grant-Key's cluster side: on the consuming node it is the remote
    cluster whose capability is imported; on the mirror (offering) side it
    is the consuming remote cluster. ``cluster=""`` is the legacy
    un-scoped form of a local capability.

    Claim order (T-119 (d)): daily budget first (hard → reject), then the
    minute rate (pacing → queue), then the parallel cap.

    ``counters`` — the durable store (``MetadataIndex``); ``None`` uses an
    in-process counter set (unit tests only).
    """

    def __init__(
        self,
        capability: str,
        *,
        cluster: str = "",
        max_parallel: int = DEFAULT_MAX_PARALLEL,
        max_daily: int = DEFAULT_MAX_DAILY,
        max_rate_per_min: int = DEFAULT_MAX_RATE_PER_MIN,
        clock: Any = None,
        counters: Any = None,
    ) -> None:
        if not capability:
            raise ValueError("capability must be non-empty")
        if max_parallel < 0:
            raise ValueError("max_parallel must be >= 0")
        if max_daily < 0:
            raise ValueError("max_daily must be >= 0")
        if max_rate_per_min < 0:
            raise ValueError("max_rate_per_min must be >= 0")
        self.capability = capability
        self.cluster = cluster or ""
        self.max_parallel = max_parallel
        self.max_daily = max_daily
        self.max_rate_per_min = max_rate_per_min

        self._clock = clock or _utcnow
        self._lock = threading.Lock()
        self._in_flight = 0
        # B3 (Copilot #5): when the registry rebuilds this policy (limit
        # drift), the in-flight reservations travel — the new object starts
        # at this counter's position and THIS object's release path
        # delegates to the successor, so a stale stage binding releases the
        # rebuilt policy.
        self._successor: FairUse | None = None
        # T-121: one budget store — state.db when wired, in-process
        # counters otherwise (never a JSON file).
        self._counters = counters if counters is not None else MemoryFairUseCounters()
        # R3-4 (Copilot-Runde 3): the in-flight counter is PERSISTED with the
        # budget (the same T-121 store). A fresh construction loads the
        # persisted stand — a daemon restart must not reset the parallel cap
        # while the mirror tasks it reserved still run. ``_rebuild`` follows
        # below with the live carried value (the successor's truth), so the
        # load only matters when no previous object exists (a process start).
        self._in_flight = self._load_persisted_inflight()

    # ------------------------------------------------------------------ #
    # window reads
    # ------------------------------------------------------------------ #

    def _window_count(self, window_key: str) -> int:
        try:
            return self._counters.fairuse_window_count(
                self.cluster, self.capability, window_key
            )
        except Exception as exc:  # noqa: BLE001 — a store failure never crashes the gate
            log.debug(
                "window read failed for %s/%s: %s",
                self.cluster, self.capability, exc,
            )
            return 0

    def _bump(self, window_key: str) -> int:
        try:
            return int(
                self._counters.bump_fairuse_window(
                    self.cluster, self.capability, window_key
                )
            )
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "window bump failed for %s/%s (%s): %s — the budget does "
                "not count this claim durably",
                self.cluster, self.capability, window_key, exc,
            )
            return 0

    def _load_persisted_inflight(self) -> int:
        """R3-4: the persisted in-flight stand for this grant key (a restart's
        load). A store without the in-flight surface (an older counters
        duck-type) and a failing store both read as 0."""
        load = getattr(self._counters, "fairuse_inflight_count", None)
        if load is None:
            return 0
        try:
            return max(int(load(self.cluster, self.capability)), 0)
        except Exception as exc:  # noqa: BLE001 — the store must not break the gate
            log.debug(
                "in-flight load failed for %s: %s", self.grant_key, exc
            )
            return 0

    def _persist_inflight_delta(self, delta: int) -> None:
        """R3-4: write the in-flight counter's delta through to the store.

        Best-effort (never breaks the gate — only the durable stand lags
        until the next claim/release). A counters object without the
        in-flight surface skips silently (the pre-R3-4 surfaces)."""
        bump = getattr(self._counters, "bump_fairuse_inflight", None)
        if bump is None:
            return
        try:
            bump(self.cluster, self.capability, delta=delta)
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "in-flight persistence failed for %s (%+d): %s",
                self.grant_key, delta, exc,
            )

    @property
    def daily_count(self) -> int:
        """The current UTC day's budget count for this grant key."""
        return self._window_count(day_window_key(self._clock()))

    @property
    def rate_count(self) -> int:
        """The current UTC minute's count for this grant key."""
        return self._window_count(rate_window_key(self._clock()))

    def _block_reason_locked(self) -> str | None:
        today = self._window_count(day_window_key(self._clock()))
        if self.max_daily != 0 and today >= self.max_daily:
            return REASON_DAILY
        if self.max_rate_per_min != 0:
            rate = self._window_count(rate_window_key(self._clock()))
            if rate >= self.max_rate_per_min:
                return REASON_RATE
        if self.max_parallel != 0 and self._in_flight >= self.max_parallel:
            return REASON_PARALLEL
        return None

    def block_reason(self) -> str | None:
        """Why a claim would fail right now, without mutating anything.

        ``daily`` / ``rate`` / ``parallel`` / ``None`` — the caller decides
        the overrun action (reject vs queue) per the DEC semantics.
        """
        with self._lock:
            return self._block_reason_locked()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def check_daily(self) -> bool:
        """Return ``True`` if the daily budget is not yet exhausted."""
        with self._lock:
            if self.max_daily == 0:
                return True
            return self._window_count(day_window_key(self._clock())) < self.max_daily

    def can_claim(self) -> bool:
        """Return ``True`` iff a new claim fits daily, rate and parallel.

        Does **not** mutate state — call ``claim()`` to actually reserve.
        """
        with self._lock:
            return self._block_reason_locked() is None

    def claim_reasoned(self) -> tuple[bool, str | None]:
        """Reserve one credit; return ``(ok, reason)``.

        Reasons follow the DEC 2026-10-22/23 semantics: ``daily`` = the
        hard budget (reject), ``rate`` = pacing (the caller queues),
        ``parallel`` = concurrent cap (the caller defers). On success the
        rate AND day windows are credited and the in-flight slot reserved.
        """
        with self._lock:
            reason = self._block_reason_locked()
            if reason is not None:
                log.info(
                    "FAIRUSE_REJECTED capability=%s cluster=%s reason=%s "
                    "in_flight=%d daily_count=%d max_daily=%d — grant-key=%s",
                    self.capability, self.cluster, reason, self._in_flight,
                    self._window_count(day_window_key(self._clock())),
                    self.max_daily, self.grant_key,
                )
                return (False, reason)
            self._in_flight += 1
            # R3-4: the reservation is durable — the persisted stand follows
            # every claim (a restart loads it instead of the reset one).
            self._persist_inflight_delta(1)
            self._bump_budget_locked()
            log.debug(
                "FAIRUSE_CLAIM capability=%s cluster=%s in_flight=%d "
                "rate_count=%d",
                self.capability, self.cluster, self._in_flight,
                self._window_count(rate_window_key(self._clock())),
            )
            return (True, None)

    def _bump_budget_locked(self) -> tuple[int, int]:
        """Credit the claim to BOTH windows (rate + day); return counts."""
        rate_count = self._bump(rate_window_key(self._clock()))
        day_count = self._bump(day_window_key(self._clock()))
        return (rate_count, day_count)

    def bump_budget(self) -> tuple[int, int]:
        """Credit one arrival to the windows WITHOUT an in-flight slot.

        A pure credit primitive (the outbound claim loop and tests use it;
        since B2 the mirror leg Admits through ``claim_reasoned`` instead —
        its parallel axis reserves a real in-flight slot).
        """
        with self._lock:
            return self._bump_budget_locked()

    def claim(self) -> bool:
        """Reserve one credit (``claim_reasoned()[0]``)."""
        return self.claim_reasoned()[0]

    def release(self) -> int:
        """Release one in-flight slot (a forward completed or was aborted).

        Decrements the in-flight counter, never below 0. Returns the new
        in-flight count. Does **not** refund the budget — a forwarded task
        still counts toward the day's budget even if it failed fast.

        B3 (Copilot #5): when this policy was rebuilt since the stage
        captured its reference, the release reaches the REBUILT policy —
        the reservations traveled with the grant key and the counter that
        matters lives on the successor.
        """
        successor = self._successor
        if successor is not None:
            return successor.release()
        with self._lock:
            if self._in_flight > 0:
                self._in_flight -= 1
                # R3-4: the release is durable — the persisted stand follows
                # every release (clamped at 0 inside the store's upsert).
                self._persist_inflight_delta(-1)
            log.debug(
                "FAIRUSE_RELEASE capability=%s cluster=%s in_flight=%d",
                self.capability, self.cluster, self._in_flight,
            )
            return self._in_flight

    # ------------------------------------------------------------------ #
    # Introspection
    # ------------------------------------------------------------------ #

    @property
    def in_flight(self) -> int:
        return self._in_flight

    @property
    def grant_key(self) -> tuple[str, str]:
        return (self.cluster, self.capability)

    @property
    def limits_sig(self) -> tuple[int, int, int]:
        """The effective limit axes (the grant-drift comparison key)."""
        return (self.max_rate_per_min, self.max_daily, self.max_parallel)


def _effective_limits_sig(limits: dict[str, Any] | None) -> tuple[int, int, int]:
    """Compare a limit dict against a policy's effective axes.

    Absent/None axes fall back to the registry defaults, exactly as a
    policy would be **created** from the dict — so a dict without explicit
    axes never spuriously rebuilds a policy.
    """
    limits = limits or {}
    rate = limits.get("max_rate_per_min")
    daily = limits.get("max_daily")
    parallel = limits.get("max_parallel")
    return (
        DEFAULT_MAX_RATE_PER_MIN if rate is None else int(rate),
        DEFAULT_MAX_DAILY if daily is None else int(daily),
        DEFAULT_MAX_PARALLEL if parallel is None else int(parallel),
    )


# --------------------------------------------------------------------------- #
# The bounded hold queue with a Frist (DEC 2026-10-22/23)
# --------------------------------------------------------------------------- #

class LimitQueue:
    """One bounded hold queue per grant key — capacity AND a Frist.

    Overrun semantics (DECISIONS 2026-10-22/23): a rate/parallel-exhausted
    hold waits here until the budget fits, but never beyond ``queue_seconds``
    — expiry (and capacity overflow) is a structured, logged **reject**,
    never a silent drop. Outbound (consuming side): an entry tallies the
    deferred claim demand; the stage itself stays with the relay. Inbound
    (mirroring side): each held task is its own entry (entry_id = the
    message id; the file stays in the inbox until the queue resolves).
    """

    def __init__(
        self,
        *,
        queue_seconds: float = DEFAULT_QUEUE_SECONDS,
        queue_capacity: int = DEFAULT_QUEUE_CAPACITY,
        clock: Any = None,
    ) -> None:
        if queue_seconds <= 0:
            raise ValueError("queue_seconds must be > 0")
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        self.queue_seconds = float(queue_seconds)
        self.queue_capacity = queue_capacity
        self._clock = clock or _utcnow
        self._entries: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._lock = threading.Lock()

    # -- helpers ------------------------------------------------------- #

    @staticmethod
    def format_key(key: tuple[str, str]) -> str:
        return f"{key[0]}:{key[1]}"

    def _deadline(self, now: datetime) -> str:
        return (now + timedelta(seconds=self.queue_seconds)).isoformat()

    # -- API ------------------------------------------------------------ #

    def hold(
        self,
        key: tuple[str, str],
        *,
        entry_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> str:
        """Hold a demand for ``key``; return ``held`` / ``open`` / ``overflow``.

        ``held``  — a new entry with the Frist (``FAIRUSE_QUEUED`` logged);
        ``open``  — a same-key entry already exists (dedupe; no double
                    counting, the first Frist stays);
        ``held`` for a repeated ``entry_id`` (an inbound task re-holding
        keeps its one entry).
        ``overflow`` — the key's queue is at capacity ('FAIRUSE_REJECTED
        reason=queue-overflow', the bound of the DEC).
        """
        now = self._clock()
        # pure demand (no entry_id) reuses an already-open entry's slot —
        # a second tally must not double count or double arm the Frist
        demand_only = entry_id is None
        entry_id = entry_id or str(uuid.uuid4())
        with self._lock:
            entries = self._entries.setdefault(key, [])
            for entry in entries:
                if entry["entry_id"] == entry_id:
                    # the same hold queued again (an inbound task retried
                    # while still rate-limited) — one entry, one Frist
                    return "held"
            if demand_only and entries:
                return "open"
            if len(entries) >= self.queue_capacity:
                log.info(
                    "FAIRUSE_REJECTED capability=%s cluster=%s reason=queue-overflow "
                    "queue_key=%s capacity=%d — the bounded queue rejected the "
                    "hold (DEC 2026-10-22/23)",
                    key[1], key[0], self.format_key(key), self.queue_capacity,
                )
                return "overflow"
            entry = {
                "entry_id": entry_id,
                "detail": dict(detail or {}),
                "created_at": now.isoformat(),
                "deadline": self._deadline(now),
            }
            entries.append(entry)
        log.info(
            "FAIRUSE_QUEUED queue_key=%s entry=%s deadline=%s (frist_s=%d) "
            "— held, not dropped",
            self.format_key(key), entry_id, entry["deadline"],
            int(self.queue_seconds),
        )
        return "held"

    def expire(self, now: datetime | None = None) -> list[dict[str, Any]]:
        """Drop + return the entries past their Frist (logged, never silent)."""
        now = now or self._clock()
        expired: list[dict[str, Any]] = []
        with self._lock:
            for key, entries in list(self._entries.items()):
                keep: list[dict[str, Any]] = []
                for entry in entries:
                    try:
                        deadline = datetime.fromisoformat(entry["deadline"])
                    except (TypeError, ValueError):
                        deadline = now - timedelta(seconds=1)
                    if deadline <= now:
                        entry = dict(entry)
                        entry["key"] = key
                        expired.append(entry)
                    else:
                        keep.append(entry)
                if keep:
                    self._entries[key] = keep
                else:
                    self._entries.pop(key, None)
        for entry in expired:
            log.info(
                "FAIRUSE_QUEUE_EXPIRED queue_key=%s entry=%s deadline=%s — "
                "the Frist passed, the hold was rejected (structured, never "
                "a silent drop)",
                self.format_key(entry["key"]), entry["entry_id"],
                entry["deadline"],
            )
        return expired

    def resolve(self, key: tuple[str, str], entry_id: str | None = None) -> int:
        """Pop one resolved entry (the budget finally fit); logs it."""
        with self._lock:
            entries = self._entries.get(key)
            if not entries:
                return 0
            if entry_id is not None:
                remaining = [e for e in entries if e["entry_id"] != entry_id]
                popped = len(entries) - len(remaining)
                if remaining:
                    self._entries[key] = remaining
                else:
                    self._entries.pop(key, None)
            else:
                popped = 1
                if len(entries) > 1:
                    self._entries[key] = entries[:-1]
                else:
                    self._entries.pop(key, None)
        if popped:
            log.info(
                "FAIRUSE_QUEUE_RESOLVED queue_key=%s — the budget fit again, "
                "the hold released",
                self.format_key(key),
            )
        return popped

    def size(self, key: tuple[str, str]) -> int:
        with self._lock:
            return len(self._entries.get(key, ()))

    def snapshot(self) -> dict[str, int]:
        """Open entries per grant key (the status-file mirror)."""
        with self._lock:
            return {self.format_key(k): len(v) for k, v in self._entries.items()}


# --------------------------------------------------------------------------- #
# The registry — policies per grant key, grant-driven limits
# --------------------------------------------------------------------------- #

class FairUseRegistry:
    """Per-(cluster, capability) fair-use policies.

    Enforcement is ON by default (T-121): without a policy the daemon gets
    default-limited gating; a grant's limits (T-116) are applied per
    ``for_cap(cluster, capability, limits=...)``. When the mirrored limits
    change (limit drift), the policy is rebuilt with the new axes — the
    budget windows live in the store and are never reset by the rebuild.
    """

    def __init__(
        self,
        policies: dict[str | tuple[str, str], FairUse] | None = None,
        *,
        counters: Any = None,
        default_max_parallel: int = DEFAULT_MAX_PARALLEL,
        default_max_daily: int = DEFAULT_MAX_DAILY,
        default_max_rate_per_min: int = DEFAULT_MAX_RATE_PER_MIN,
        enforce: bool = True,
        clock: Any = None,
    ) -> None:
        self._counters = counters
        self.default_max_parallel = default_max_parallel
        self.default_max_daily = default_max_daily
        self.default_max_rate_per_min = default_max_rate_per_min
        self.enforce = enforce
        self._clock = clock
        self._lock = threading.Lock()
        self._policies: dict[Any, FairUse] = {}
        # B4 (Copilot #5): grant keys whose policy was set by the relay
        # echo (``_apply_fed_limits``) — the confirmed limits win over the
        # node.yaml grant values until the next explicit echo update.
        self._confirmed: set[tuple[str, str]] = set()
        for key, policy in (policies or {}).items():
            self._policies[key] = policy
            if isinstance(key, str):
                self._policies[("", key)] = policy

    @staticmethod
    def _limit_policy_kwargs(limits: dict[str, Any] | None) -> dict[str, int]:
        """Constructor kwargs from a grant's limit dict (absent → default)."""
        limits = limits or {}
        return {
            "max_rate_per_min": (
                DEFAULT_MAX_RATE_PER_MIN if limits.get("max_rate_per_min") is None
                else int(limits["max_rate_per_min"])
            ),
            "max_daily": (
                DEFAULT_MAX_DAILY if limits.get("max_daily") is None
                else int(limits["max_daily"])
            ),
            "max_parallel": (
                DEFAULT_MAX_PARALLEL if limits.get("max_parallel") is None
                else int(limits["max_parallel"])
            ),
        }

    def _rebuild(
        self, key: tuple[str, str], limits: dict[str, Any] | None
    ) -> FairUse:
        cluster, capability = key
        previous = self._policies.get(key)
        kwargs = self._limit_policy_kwargs(limits)
        policy = FairUse(
            capability,
            cluster=cluster,
            clock=self._clock,
            counters=self._counters,
            **kwargs,
        )
        if previous is not None:
            # B3 (Copilot #5): the rebuild must not drop the running
            # stages' reservations. The in-flight count travels with the
            # grant key — the new policy starts exactly at the old
            # counter's position and the old object's release path
            # delegates to the new one (a stale stage binding releases the
            # rebuilt policy, never a phantom counter).
            with previous._lock:
                carried = previous._in_flight
            with policy._lock:
                policy._in_flight = carried
            previous._successor = policy
        self._policies[key] = policy
        return policy

    def for_cap(
        self,
        cluster_or_cap: str,
        capability: str | None = None,
        *,
        limits: dict[str, Any] | None = None,
        confirm: bool = False,
    ) -> FairUse | None:
        """Policy for a grant key (or ``None`` when not enforced).

        ``for_cap(cap)`` is the legacy one-arg form for local capabilities
        (cluster ``""`` — the un-scoped key). ``limits`` applies the grant's
        axes on creation; when they change (limit drift), the policy is
        rebuilt against the durable counters (budget continuity).

        B4 (Copilot #5): ``confirm=True`` marks the grant key
        **relay-confirmed** (the heartbeat echo's limit set). For a
        confirmed key the plain (non-confirm) callers — the inbound mirror
        gate re-feeding the node.yaml grant values — do NOT rebuild: the
        confirmed echo stays in force until the next explicit echo update.
        """
        if not self.enforce:
            return None
        if capability is None:
            cluster, capability = "", cluster_or_cap
        else:
            cluster = cluster_or_cap or ""
        with self._lock:
            key = (cluster, capability)
            policy = self._policies.get(key)
            if policy is None and cluster == "":
                # legacy str-keyed policies (pre-T-116 registrations)
                policy = self._policies.get(capability)
            if policy is None:
                policy = self._rebuild(key, limits)
                if confirm:
                    self._confirmed.add(key)
                if cluster == "":
                    self._policies[capability] = policy
                return policy
            rebuild_drift = confirm or (
                key not in self._confirmed
                and limits is not None
                and any(
                    limits.get(axis) is not None for axis in _LIMIT_AXES
                )
                and _effective_limits_sig(limits) != policy.limits_sig
            )
            if rebuild_drift:
                rebuilt = self._rebuild(key, limits)
                if confirm:
                    self._confirmed.add(key)
                if cluster == "":
                    self._policies[capability] = rebuilt
                log.info(
                    "GRANT_LIMITS_UPDATED cluster=%s capability=%s%s — the "
                    "limit set %r is in force (%s); the policy was rebuilt, "
                    "the budget windows persist",
                    cluster, capability,
                    " (relay-confirmed)" if confirm else "",
                    rebuilt.limits_sig,
                    "echo update" if confirm else "mirrored drift",
                )
                return rebuilt
            return policy

    def register(self, policy: FairUse) -> None:
        """Register/replace an explicit policy for its capability."""
        with self._lock:
            self._policies[(policy.cluster, policy.capability)] = policy
            if not policy.cluster:
                self._policies[policy.capability] = policy

    def known(self) -> list[str]:
        with self._lock:
            out = [
                k if isinstance(k, str) else f"{k[0]}:{k[1]}"
                for k in self._policies
            ]
            seen: set[str] = set()
            return [k for k in out if not (k in seen or seen.add(k))]
