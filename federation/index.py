"""SQLite metadata index + hash-partitioned file layout (T-103).

The federation node stores **message payloads** as files (inbox/outbox) and
**message metadata** in a small SQLite database. Files are hash-partitioned
by the first two hex chars of ``SHA256(message_id)`` so a single directory
never grows without bound::

    outbox/<SHA256(message_id)[:2]>/<message_id>.json
    inbox/<SHA256(message_id)[:2]>/<message_id>.json
    archive/<message_id>.json            # flat (terminal-state, pruned later)

Schema (master plan, locked)::

    messages(
        message_id      TEXT PRIMARY KEY,
        state           TEXT NOT NULL,        -- MessageState value
        type            TEXT,                 -- "task" | "result"
        remote          TEXT,                 -- peer id / node name
        capability      TEXT,
        retry_count     INTEGER NOT NULL DEFAULT 0,
        created_at      TEXT NOT NULL,        -- RFC3339 / ISO8601 UTC
        updated_at      TEXT NOT NULL,
        size            INTEGER,              -- payload file size in bytes
        remote_task_id  TEXT,                  -- correlation id (our stage_id)
        schema_hash     TEXT,                 -- optional interface fingerprint
        processed       INTEGER NOT NULL DEFAULT 0  -- receiver-side dedupe flag
    )

Index operations (master plan contract):

    insert, get_state, update_state, count_in_flight, count_today,
    increment_retry, mark_processed, prune_ttl

plus a few helpers the daemon/transport need to wire it in:
``get``, ``get_by_remote_task_id``, ``is_processed``, ``archive_terminal``,
``delete``.

Thread-safety: SQLite is opened with ``check_same_thread=False`` and every
operation takes an internal ``threading.Lock`` — the daemon drives it from
four threads (heartbeat / claim / sync / inbox). The lock is held for the
whole statement so we get serialised access without relying on WAL.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from federation.lifecycle import TERMINAL_STATES, MessageState
from federation.namespace import namespaced

log = logging.getLogger("federation.index")

# States that count as "in flight": created but not yet terminal and not
# fully completed/archived. COMPLETED is excluded (it's done, just not yet
# archived); ARCHIVED/FAILED/EXPIRED/REJECTED are terminal.
IN_FLIGHT_STATES: frozenset[str] = frozenset(
    {
        MessageState.CREATED.value,
        MessageState.ENCRYPTED.value,
        MessageState.QUEUED.value,
        MessageState.SENT.value,
        MessageState.PENDING_REMOTE_RESPONSE.value,
        MessageState.ACKED.value,
    }
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    message_id      TEXT PRIMARY KEY,
    state           TEXT NOT NULL,
    type            TEXT,
    remote          TEXT,
    capability      TEXT,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    size            INTEGER,
    remote_task_id  TEXT,
    schema_hash     TEXT,
    processed       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_messages_state          ON messages(state);
CREATE INDEX IF NOT EXISTS idx_messages_remote         ON messages(remote);
CREATE INDEX IF NOT EXISTS idx_messages_capability     ON messages(capability);
CREATE INDEX IF NOT EXISTS idx_messages_remote_task_id ON messages(remote_task_id);
CREATE INDEX IF NOT EXISTS idx_messages_created_at     ON messages(created_at);
CREATE INDEX IF NOT EXISTS idx_messages_processed      ON messages(processed);
CREATE TABLE IF NOT EXISTS correlations (
    remote          TEXT NOT NULL DEFAULT '',
    remote_task_id  TEXT,
    message_id      TEXT NOT NULL,
    task_id         TEXT NOT NULL,
    stage_id        TEXT,
    created_at      TEXT NOT NULL,
    -- C1 (Copilot-Runde 2): the flow the row belongs to — 'forward' (the
    -- reply completes it via remote_task_id) vs 'result_return' (an inbound
    -- task re-submitted into the local relay; the completion poll lists
    -- exactly these rows and ships the executor result to the origin).
    kind            TEXT NOT NULL DEFAULT 'forward',
    -- F-02: two peers can legitimately hold the same remote_task_id on a
    -- shared index — the correlation key is (remote, remote_task_id).
    PRIMARY KEY (remote, remote_task_id)
);
CREATE INDEX IF NOT EXISTS idx_correlations_message ON correlations(message_id);
-- T-113 pairing gate: one row per Hello (Transport × Partner). The
-- approve unit is the hello, so the key is (transport, cluster_id); a
-- second channel (same cluster_id + same fingerprint on another
-- transport) is its own row. States: pending/approved/attached/denied.
-- ``direction`` separates the INBOUND hello (a remote pairing with us —
-- our relay's dashboard decides it, keys are pinned on approval) from
-- the OUTBOUND offer (our own hello, bookkeeping so it is offered once;
-- never mirrored, never pinned). Default = inbound.
CREATE TABLE IF NOT EXISTS pairings (
    transport     TEXT NOT NULL,
    cluster_id    TEXT NOT NULL,
    direction     TEXT NOT NULL DEFAULT 'inbound',
    fingerprint   TEXT NOT NULL,
    state         TEXT NOT NULL,
    route         TEXT,
    key_offer     TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    sign_public_key   TEXT NOT NULL DEFAULT '',
    sign_fingerprint  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (transport, cluster_id, direction)
);
CREATE INDEX IF NOT EXISTS idx_pairings_cluster ON pairings(cluster_id);
CREATE INDEX IF NOT EXISTS idx_pairings_state   ON pairings(state);
-- T-114 capability exchange: the receiver-side dedupe state (one row per
-- sender cluster — identical content is applied once, whichever transport,
-- replay or re-send delivered it) plus the remote capability catalog the
-- exchanges mirror in (per-(cluster, capability) primary keys: a capability
-- is ONE row per cluster, never a double entry). Replace-mode: a fresh
-- exchange for a cluster replaces its whole previous set.
CREATE TABLE IF NOT EXISTS exchanges (
    cluster_id    TEXT PRIMARY KEY,
    content_hash  TEXT NOT NULL,
    sender_routes TEXT,               -- JSON list: the sender's routes toward us
    arrival_route TEXT,               -- the route the last exchange ran on
    applied_at    TEXT NOT NULL
);
-- T-117 schema-hash pinning: the expected interface form of every imported
-- capability, keyed (cluster_id, capability) — exactly the instance
-- granularity of the drift rule: the pinned form is what an applied
-- exchange's offer/schema_hash must match, drift INVALIDATES the instance
-- (state 'invalid') until the pinned form returns, and only that instance.
-- An empty schema_hash pins the form as "unknown" (the first concrete
-- form seen at import is adopted once, then guarded).
CREATE TABLE IF NOT EXISTS capability_pins (
    cluster_id  TEXT NOT NULL,
    capability  TEXT NOT NULL,
    schema_hash TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL,
    pinned_at   TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (cluster_id, capability)
);
CREATE INDEX IF NOT EXISTS idx_capability_pins_state ON capability_pins(state);
CREATE TABLE IF NOT EXISTS remote_offers (
    cluster_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    offer      TEXT,                  -- verbatim JSON of the offer entry
    updated_at TEXT NOT NULL,
    PRIMARY KEY (cluster_id, capability)
);
CREATE INDEX IF NOT EXISTS idx_remote_offers_cluster ON remote_offers(cluster_id);
CREATE TABLE IF NOT EXISTS remote_subscriptions (
    cluster_id   TEXT NOT NULL,
    capability   TEXT NOT NULL,
    subscription TEXT,                -- verbatim JSON of the subscription entry
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (cluster_id, capability)
);
CREATE INDEX IF NOT EXISTS idx_remote_subscriptions_cluster
    ON remote_subscriptions(cluster_id);
-- T-116/T-119/T-121: the fair-use credit budget per (cluster, capability)
-- and window (``window_key`` = ``day:<YYYY-MM-DD>`` for the daily budget,
-- ``rate:<YYYY-MM-DDTHH:MM>`` for the UTC-minute pacing window). One
-- durable place instead of loose JSON files; the budget key is
-- (cluster, capability) — a route/transport never enters it, so a
-- transport change cannot open a second budget (Grant-Key contract).
CREATE TABLE IF NOT EXISTS fairuse_counters (
    cluster     TEXT NOT NULL,
    capability  TEXT NOT NULL,
    window_key  TEXT NOT NULL,
    count       INTEGER NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (cluster, capability, window_key)
);
CREATE INDEX IF NOT EXISTS idx_fairuse_counters_key
    ON fairuse_counters(cluster, capability);
-- R3-4 (Copilot-Runde 3): the mirror's in-flight reservations are DURABLE
-- — a daemon restart loads the persisted stand instead of the reset one
-- (the tasks it reserved keep running). The grant key is
-- (cluster, capability) — the same budget key the windows use.
CREATE TABLE IF NOT EXISTS fairuse_inflight (
    cluster     TEXT NOT NULL,
    capability  TEXT NOT NULL,
    n           INTEGER NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (cluster, capability)
);
-- T-249: the async return leg — a result arriving with no open stage is
-- PERSISTED (never silently dropped) and becomes pollable via
-- GET /fed/v1/results/{id}. Keyed by the result message's own
-- ``message_id`` (the wire jti); ``remote_task_id`` carries the originator's
-- stage id so that side can also poll by correlation. ``payload`` stores
-- the full plaintext envelope (the result message itself).
CREATE TABLE IF NOT EXISTS results (
    message_id     TEXT PRIMARY KEY,
    remote_task_id TEXT NOT NULL DEFAULT '',
    remote         TEXT NOT NULL DEFAULT '',
    capability     TEXT,
    payload        TEXT,
    received_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_remote_task_id
    ON results(remote_task_id);
"""


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _utcnow_iso() -> str:
    return _utcnow().isoformat()


def _today_prefix() -> str:
    """UTC date prefix (``YYYY-MM-DD``) for ``count_today``."""
    return _utcnow().strftime("%Y-%m-%d")


def _state_value(state: MessageState | str) -> str:
    """Normalise a state to its stored string value."""
    if isinstance(state, MessageState):
        return state.value
    return str(state)


# ---------------------------------------------------------------------------
# Hash partitioning
# ---------------------------------------------------------------------------

def partition_subdir(message_id: str, *, depth: int = 2) -> str:
    """Return the 2-char (default) SHA256 partition subdir for ``message_id``.

    ``SHA256(message_id)[:2]`` → 256 buckets (``00``..``ff``). ``depth`` is
    exposed so a future layout can widen the prefix without a rewrite.
    """
    return hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:depth]


def partition_dir(base: Path | str, message_id: str, *, depth: int = 2) -> Path:
    """Return ``<base>/<partition_subdir>`` (not created)."""
    return Path(base) / partition_subdir(message_id, depth=depth)


def partition_path(
    base: Path | str, message_id: str, *, suffix: str = ".json", depth: int = 2
) -> Path:
    """Return the partitioned file path ``<base>/<xx>/<message_id><suffix>``.

    The directory is **not** created here; callers that write use
    :func:`ensure_partition_dir` (or the atomic writers, which ``mkdir``).
    """
    return partition_dir(base, message_id, depth=depth) / f"{message_id}{suffix}"


def ensure_partition_dir(base: Path | str, message_id: str, *, depth: int = 2) -> Path:
    """Create + return the partition directory for ``message_id``."""
    d = partition_dir(base, message_id, depth=depth)
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------------------
# MetadataIndex
# ---------------------------------------------------------------------------

class MetadataIndex:
    """SQLite-backed metadata index for federation messages.

    One instance per ``state.db`` (per remote, per the master-plan file
    layout). Thread-safe; the connection is opened with
    ``check_same_thread=False`` and every call is serialised by an internal
    lock so the daemon's four threads can share it.

    Parameters
    ----------
    db_path:
        Path to ``state.db``. Parent dirs are created. Pass ``:memory:`` (or
        a path whose name is ``:memory:``) for an in-memory index used by
        tests — note SQLite ``:memory:`` is process-local but shared across
        threads on the same connection here.
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path) if not isinstance(db_path, str) or db_path != ":memory:" else db_path
        if isinstance(self.db_path, Path):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,  # autocommit; we manage txns explicitly below
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        # F-02 migration: DBs created before the peer-scoped correlations
        # have no ``remote`` column — add it so the scoped queries below
        # work on existing state.db files. Legacy rows keep ``remote = ''``
        # and resolve against any scope (documented migration compromise;
        # the in-memory daemon map is the strict layer).
        with self._lock:
            cols = {
                r["name"]
                for r in self._conn.execute(
                    "PRAGMA table_info(correlations)"
                ).fetchall()
            }
            if "remote" not in cols:
                self._conn.execute(
                    "ALTER TABLE correlations "
                    "ADD COLUMN remote TEXT NOT NULL DEFAULT ''"
                )
            # C1 (Copilot-Runde 2): DBs created before the result-return
            # wiring have no ``kind`` column — every row was a forward
            # correlation. Existing rows keep ``kind = 'forward'``; the
            # executor's submit path writes its rows with the
            # result-return kind (the completion poll lists those only).
            if "kind" not in cols:
                self._conn.execute(
                    "ALTER TABLE correlations "
                    "ADD COLUMN kind TEXT NOT NULL DEFAULT 'forward'"
                )
            # T-113 migration: pairings tables created before the
            # direction split have no ``direction`` column — add it and
            # index the existing rows as inbound (they were inbound hellos).
            p_cols = {
                r["name"]
                for r in self._conn.execute(
                    "PRAGMA table_info(pairings)"
                ).fetchall()
            }
            if p_cols and "direction" not in p_cols:
                self._conn.execute(
                    "ALTER TABLE pairings "
                    "ADD COLUMN direction TEXT NOT NULL DEFAULT 'inbound'"
                )
            # T-252 migration: pairings tables created before the sign-key
            # offer (T-113-Nachtrag) have no sign columns — pre-existing
            # rows mount unpinned (no sign key: the resolution falls back
            # to the configured ``sign_public_key`` with a warning).
            for sign_col in ("sign_public_key", "sign_fingerprint"):
                if p_cols and sign_col not in p_cols:
                    self._conn.execute(
                        f"ALTER TABLE pairings "
                        f"ADD COLUMN {sign_col} TEXT NOT NULL DEFAULT ''"
                    )
        # PRAGMAs for durability on cheap single-writer workloads.
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            # WAL may be unavailable (e.g. :memory:) — fall back silently.
            pass

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass

    def __enter__(self) -> MetadataIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    # write operations
    # ------------------------------------------------------------------ #

    def insert(
        self,
        message_id: str,
        *,
        state: MessageState | str = MessageState.CREATED,
        type: str | None = None,
        remote: str | None = None,
        capability: str | None = None,
        size: int | None = None,
        remote_task_id: str | None = None,
        schema_hash: str | None = None,
        created_at: str | None = None,
    ) -> bool:
        """Insert a message row. Idempotent on ``message_id`` (INSERT OR IGNORE).

        Returns ``True`` if a row was inserted, ``False`` if it already
        existed (no overwrite — use :meth:`update_state` to mutate).
        ``created_at`` defaults to now (UTC ISO8601); ``updated_at`` is set
        to the same value.
        """
        if not message_id:
            raise ValueError("message_id must be non-empty")
        ts = created_at or _utcnow_iso()
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO messages "
                "(message_id, state, type, remote, capability, retry_count, "
                " created_at, updated_at, size, remote_task_id, schema_hash, processed) "
                "VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, 0)",
                (
                    message_id,
                    _state_value(state),
                    type,
                    remote,
                    capability,
                    ts,
                    ts,
                    size,
                    remote_task_id,
                    schema_hash,
                ),
            )
            return cur.rowcount > 0

    def update_state(
        self, message_id: str, state: MessageState | str
    ) -> bool:
        """Set ``state`` + refresh ``updated_at``. Returns ``True`` if a row
        was updated, ``False`` if the message_id is unknown."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE messages SET state = ?, updated_at = ? WHERE message_id = ?",
                (_state_value(state), _utcnow_iso(), message_id),
            )
            return cur.rowcount > 0

    def increment_retry(self, message_id: str) -> int:
        """Atomically ``retry_count += 1`` and return the new count.

        Returns ``-1`` if the message_id is unknown (caller should treat as
        "not tracked"). Also refreshes ``updated_at``.
        """
        with self._lock:
            cur = self._conn.execute(
                "UPDATE messages SET retry_count = retry_count + 1, updated_at = ? "
                "WHERE message_id = ?",
                (_utcnow_iso(), message_id),
            )
            if cur.rowcount == 0:
                return -1
            row = self._conn.execute(
                "SELECT retry_count FROM messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            return int(row["retry_count"]) if row else -1

    def mark_processed(self, message_id: str) -> bool:
        """Mark a message as processed on the receiver side (dedupe flag).

        Returns ``True`` if the flag was newly set, ``False`` if the message
        was unknown or already processed. Combined with :meth:`is_processed`
        this is the SQLite-backed replay guard for receivers that prefer
        durable dedupe over the in-memory :class:`ReplayGuard` (both can
        coexist; the listener uses the in-memory guard, the index offers a
        durable alternative for crash recovery).
        """
        with self._lock:
            cur = self._conn.execute(
                "UPDATE messages SET processed = 1, updated_at = ? "
                "WHERE message_id = ? AND processed = 0",
                (_utcnow_iso(), message_id),
            )
            return cur.rowcount > 0

    def delete(self, message_id: str) -> bool:
        """Delete a message row. Returns ``True`` if a row was removed."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM messages WHERE message_id = ?", (message_id,)
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------ #
    # read operations
    # ------------------------------------------------------------------ #

    def _row_to_dict(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "message_id": row["message_id"],
            "state": row["state"],
            "type": row["type"],
            "remote": row["remote"],
            "capability": row["capability"],
            "retry_count": row["retry_count"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "size": row["size"],
            "remote_task_id": row["remote_task_id"],
            "schema_hash": row["schema_hash"],
            "processed": bool(row["processed"]),
        }

    def get(self, message_id: str) -> dict[str, Any] | None:
        """Return the full message row, or ``None``."""
        with self._lock:
            return self._row_to_dict(
                self._conn.execute(
                    "SELECT * FROM messages WHERE message_id = ?", (message_id,)
                ).fetchone()
            )

    def get_state(self, message_id: str) -> str | None:
        """Return the state string, or ``None`` if unknown."""
        with self._lock:
            row = self._conn.execute(
                "SELECT state FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            return row["state"] if row else None

    def is_processed(self, message_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT processed FROM messages WHERE message_id = ?", (message_id,)
            ).fetchone()
            return bool(row["processed"]) if row else False

    def get_by_remote_task_id(
        self, remote_task_id: str, *, remote: str | None = None
    ) -> dict[str, Any] | None:
        """Find a message by its ``remote_task_id`` (reply correlation).

        F-02: with ``remote``, the row must belong to that peer scope
        (messages always carry their scope in ``remote``; ``None`` keeps the
        unscoped first-match behaviour for callers without a peer context).
        ``None`` if not found.
        """
        if remote:
            query = (
                "SELECT * FROM messages WHERE remote_task_id = ? "
                "AND remote = ? ORDER BY created_at DESC LIMIT 1"
            )
            params: tuple[str, ...] = (remote_task_id, remote)
        else:
            query = (
                "SELECT * FROM messages WHERE remote_task_id = ? "
                "ORDER BY created_at DESC LIMIT 1"
            )
            params = (remote_task_id,)
        with self._lock:
            return self._row_to_dict(self._conn.execute(query, params).fetchone())

    # ------------------------------------------------------------------ #
    # forward correlation (T-110)
    # ------------------------------------------------------------------ #

    #: Correlation ``kind`` of the rows the FORWARD path records (the reply
    #: completes them via ``remote_task_id``).
    CORRELATION_KIND_FORWARD = "forward"
    #: Correlation ``kind`` of the rows the RESULT-RETURN wiring records
    #: (Copilot-Runde 2 — C1): an inbound federated task re-submitted into
    #: the local relay. The daemon's completion poll iterates exactly these
    #: rows (never the forward rows) and ships the executor's result to the
    #: origin.
    CORRELATION_KIND_RESULT_RETURN = "result_return"

    def set_correlation(
        self,
        message_id: str,
        *,
        task_id: str,
        stage_id: str,
        remote_task_id: str | None = None,
        remote: str | None = None,
        kind: str = "forward",
    ) -> bool:
        """Record the stage -> task correlation for a forwarded task.

        The correlation is what lets a reply (which carries only the
        ``remote_task_id`` = our ``stage_id``) be routed back to the local
        task. It is stored durably because the reply can arrive hours or days
        later — after a node restart, when the in-memory map is empty.

        ``remote_task_id`` defaults to ``stage_id`` (the common case: the
        forward message's correlation id IS our stage id).

        F-02: ``remote`` is the peer id the task was forwarded to. Replies
        must resolve against the same scope — without the peer key, a reply
        from one peer could complete a stage forwarded to a different peer.
        Legacy rows (``remote = ''``, pre-F-02) resolve for every scope.

        ``kind`` marks the flow the row belongs to:
        :data:`CORRELATION_KIND_FORWARD` (the default — the reply path's
        rows, unchanged behaviour) vs
        :data:`CORRELATION_KIND_RESULT_RETURN` (the executor's result-return
        wiring: an inbound task re-submitted into the local relay; the
        completion poll lists exactly these — C1).

        Returns ``True`` when the row was written.
        """
        if not message_id:
            raise ValueError("message_id must be non-empty")
        if not task_id:
            raise ValueError("task_id must be non-empty")
        if not remote:
            raise ValueError(
                "remote must be non-empty (the peer the task was forwarded to)"
            )
        corr_id = remote_task_id or stage_id
        if not corr_id:
            raise ValueError("stage_id (or remote_task_id) must be non-empty")
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR REPLACE INTO correlations "
                "(remote, remote_task_id, message_id, task_id, stage_id, created_at, kind) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    remote,
                    corr_id,
                    message_id,
                    task_id,
                    stage_id,
                    _utcnow_iso(),
                    kind or self.CORRELATION_KIND_FORWARD,
                ),
            )
            return cur.rowcount > 0

    def resolve_correlation(
        self, remote_task_id: str, *, remote: str | None = None
    ) -> dict[str, Any] | None:
        """Resolve a ``remote_task_id`` to its task/stage correlation.

        Returns ``None`` when the correlation is unknown. This is the durable
        replacement for the in-memory ``_forwarded_stages`` map.

        F-02: ``remote`` scopes the lookup to the peer whose inbox the reply
        arrived in — a reply from another peer must not resolve a correlation
        recorded for this scope. Rows with the legacy ``remote = ''`` still
        resolve for every scope (pre-F-02 migrations). ``remote=None``
        keeps the legacy (unscoped) behaviour for callers without a known
        peer context.
        """
        if not remote_task_id:
            return None
        if remote:
            query = (
                "SELECT * FROM correlations WHERE remote_task_id = ? "
                "AND (remote = ? OR remote = '')"
            )
            params: tuple[str, ...] = (remote_task_id, remote)
        else:
            query = "SELECT * FROM correlations WHERE remote_task_id = ?"
            params = (remote_task_id,)
        with self._lock:
            row = self._conn.execute(query, params).fetchone()
        if row is None:
            return None
        return {
            "remote_task_id": row["remote_task_id"],
            "message_id": row["message_id"],
            "task_id": row["task_id"],
            "stage_id": row["stage_id"],
            "created_at": row["created_at"],
            "remote": row["remote"],
            "kind": row["kind"] if "kind" in row.keys() else "forward",
        }

    def delete_correlation(
        self, remote_task_id: str, *, remote: str | None = None
    ) -> bool:
        """Remove a correlation row (decision D-06 — best-effort cleanup).

        ADDITIVE (T-110): called after the reply's task completes.
        F-02: with ``remote``, only the correlation recorded for that
        peer scope (or a legacy ``remote = ''`` row) is deleted.
        Returns ``False`` when the correlation is unknown.
        """
        if not remote_task_id:
            return False
        if remote:
            query = (
                "DELETE FROM correlations WHERE remote_task_id = ? "
                "AND (remote = ? OR remote = '')"
            )
            params: tuple[str, ...] = (remote_task_id, remote)
        else:
            query = "DELETE FROM correlations WHERE remote_task_id = ?"
            params = (remote_task_id,)
        with self._lock:
            cur = self._conn.execute(query, params)
            return (cur.rowcount or 0) > 0

    def list_open_result_returns(self) -> list[dict[str, Any]]:
        """The open result-return correlations (C1, Copilot-Runde 2).

        The executor's completion poll iterates exactly these rows (never
        the forward path's rows): one row per inbound federated task that
        was re-submitted into the local relay and whose result has not been
        shipped to the origin yet. Oldest first — FIFO order for the poll.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM correlations WHERE kind = ? "
                "ORDER BY created_at ASC",
                (self.CORRELATION_KIND_RESULT_RETURN,),
            ).fetchall()
        return [
            {
                "remote_task_id": row["remote_task_id"],
                "message_id": row["message_id"],
                "task_id": row["task_id"],
                "stage_id": row["stage_id"],
                "created_at": row["created_at"],
                "remote": row["remote"],
                "kind": row["kind"],
            }
            for row in rows
        ]

    # ------------------------------------------------------------------ #
    # results store (T-249 — the async return leg)
    # ------------------------------------------------------------------ #

    def set_result(
        self,
        message_id: str,
        *,
        remote_task_id: str = "",
        remote: str = "",
        capability: str = "",
        envelope: dict[str, Any],
    ) -> None:
        """Persist a result message with no open stage (T-249).

        A result that arrives whenever it suits the channel — with no
        correlation left to resolve — must LAND, not be dropped: the row is
        keyed by the result message's own ``message_id`` and is served by
        ``GET /fed/v1/results/{id}`` afterwards (persist + poll;
        ``envelope`` is the full plaintext result message). An idempotent
        upsert: a re-delivered message (after the replay guard's TTL) stores
        the same row again.
        """
        if not message_id:
            raise ValueError("message_id must be non-empty")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO results "
                "(message_id, remote_task_id, remote, capability, payload, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    message_id,
                    remote_task_id,
                    remote,
                    capability or None,
                    json.dumps(envelope, sort_keys=True, separators=(",", ":")),
                    _utcnow_iso(),
                ),
            )

    def get_result(self, lookup_id: str) -> dict[str, Any] | None:
        """Fetch a persisted result (T-249).

        ``lookup_id`` is the result message's own ``message_id``; when no
        such row exists the store falls back to the originator's
        ``remote_task_id`` (the stage id it correlates on — the originator
        never saw the executor's message id), newest first.

        Returns the stored record as
        ``{message_id, remote_task_id, remote, capability, result, received_at}``
        (``result`` = the decrypted plaintext envelope). ``None`` when the
        id is unknown.
        """
        if not lookup_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM results WHERE message_id = ?", (lookup_id,)
            ).fetchone()
            if row is None:
                row = self._conn.execute(
                    "SELECT * FROM results WHERE remote_task_id = ? "
                    "ORDER BY received_at DESC, message_id ASC LIMIT 1",
                    (lookup_id,),
                ).fetchone()
        return self._result_row_to_dict(row)

    def get_result_for_peer(
        self, lookup_id: str, peer: str
    ) -> dict[str, Any] | None:
        """Peer-scoped :meth:`get_result` (F3 — the authenticated peer may
        only poll results recorded on its own channel: the row's ``remote``
        (the attribution the result message carried with it at arrival)
        must match. The un-scoped lookup stays for the legacy shared mode).
        """
        if not lookup_id or not peer:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM results WHERE message_id = ? AND remote = ?",
                (lookup_id, peer),
            ).fetchone()
            if row is None:
                row = self._conn.execute(
                    "SELECT * FROM results WHERE remote_task_id = ? "
                    "AND remote = ? "
                    "ORDER BY received_at DESC, message_id ASC LIMIT 1",
                    (lookup_id, peer),
                ).fetchone()
        return self._result_row_to_dict(row)

    def _result_row_to_dict(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            envelope = json.loads(row["payload"]) if row["payload"] else {}
        except (json.JSONDecodeError, TypeError):
            envelope = {}
        return {
            "message_id": row["message_id"],
            "remote_task_id": row["remote_task_id"],
            "remote": row["remote"],
            "capability": row["capability"],
            "result": envelope,
            "received_at": row["received_at"],
        }

    # ------------------------------------------------------------------ #
    # aggregate queries
    # ------------------------------------------------------------------ #

    def count_in_flight(
        self,
        *,
        remote: str | None = None,
        capability: str | None = None,
    ) -> int:
        """Count messages in a non-terminal, non-completed state.

        ``IN_FLIGHT_STATES`` = CREATED, ENCRYPTED, QUEUED, SENT,
        PENDING_REMOTE_RESPONSE, ACKED. Optional ``remote`` / ``capability``
        filters scope the count to one peer/capability (the daemon uses this
        for the heartbeat ``in_flight`` map and the status file).
        """
        clauses = [f"state IN ({_placeholders(IN_FLIGHT_STATES)})"]
        params: list[Any] = list(IN_FLIGHT_STATES)
        if remote is not None:
            clauses.append("remote = ?")
            params.append(remote)
        if capability is not None:
            clauses.append("capability = ?")
            params.append(capability)
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM messages WHERE {where}", params
            ).fetchone()
            return int(row["n"]) if row else 0

    def count_today(
        self,
        *,
        remote: str | None = None,
        capability: str | None = None,
    ) -> int:
        """Count messages created today (UTC).

        Uses a prefix match on ``created_at`` (``YYYY-MM-DD``) so the index
        on ``created_at`` is usable. The daemon uses this for fair-use daily
        accounting when an index is wired in.
        """
        prefix = _today_prefix()
        clauses = ["created_at LIKE ?"]
        params: list[Any] = [f"{prefix}%"]
        if remote is not None:
            clauses.append("remote = ?")
            params.append(remote)
        if capability is not None:
            clauses.append("capability = ?")
            params.append(capability)
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM messages WHERE {where}", params
            ).fetchone()
            return int(row["n"]) if row else 0

    def count_in_state(
        self,
        state: MessageState | str,
        *,
        remote: str | None = None,
    ) -> int:
        """Count messages in a specific state (used by the status file)."""
        clauses = ["state = ?"]
        params: list[Any] = [_state_value(state)]
        if remote is not None:
            clauses.append("remote = ?")
            params.append(remote)
        where = " AND ".join(clauses)
        with self._lock:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM messages WHERE {where}", params
            ).fetchone()
            return int(row["n"]) if row else 0

    # ------------------------------------------------------------------ #
    # fair-use counters (T-116/T-119/T-121 — the credit budget in state.db)
    # ------------------------------------------------------------------ #

    @staticmethod
    def _fairuse_kind(window_key: str) -> str | None:
        """``"rate"`` / ``"day"`` / ``None`` for an unknown window key."""
        if window_key.startswith("rate:"):
            return "rate"
        if window_key.startswith("day:"):
            return "day"
        return None

    def fairuse_window_count(
        self, cluster: str, capability: str, window_key: str
    ) -> int:
        """Read one fair-use window's budget count (no mutation)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT count FROM fairuse_counters "
                "WHERE cluster = ? AND capability = ? AND window_key = ?",
                (cluster, capability, window_key),
            ).fetchone()
            return int(row["count"]) if row else 0

    def bump_fairuse_window(
        self,
        cluster: str,
        capability: str,
        window_key: str,
        *,
        amount: int = 1,
    ) -> int:
        """Credit one claim to a fair-use window; return the new count.

        Atomic upsert (one ``INSERT ... ON CONFLICT`` per call). The write
        also rolls the window: stale windows of the SAME kind for the same
        (cluster, capability) key are pruned on every bump, so the counter
        table stays bounded to the current window (+ the day's history) —
        the same rolling semantics as the removed per-day JSON files.
        """
        with self._lock:
            self._conn.execute(
                "INSERT INTO fairuse_counters "
                "(cluster, capability, window_key, count, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(cluster, capability, window_key) "
                "DO UPDATE SET count = count + excluded.count, "
                "updated_at = excluded.updated_at",
                (cluster, capability, window_key, amount, _utcnow_iso()),
            )
            row = self._conn.execute(
                "SELECT count FROM fairuse_counters "
                "WHERE cluster = ? AND capability = ? AND window_key = ?",
                (cluster, capability, window_key),
            ).fetchone()
            count = int(row["count"]) if row else 0
            kind = self._fairuse_kind(window_key)
            if kind is not None and amount > 0:
                # rolling: windows of the same kind that ended before this
                # one are history (ISO window keys compare lexicographically
                # in chronological order)
                self._conn.execute(
                    "DELETE FROM fairuse_counters "
                    "WHERE cluster = ? AND capability = ? "
                    "AND window_key LIKE ? AND window_key < ?",
                    (cluster, capability, f"{kind}:%", window_key),
                )
            return count

    def fairuse_inflight_count(self, cluster: str, capability: str) -> int:
        """Read one grant key's persisted in-flight stand (R3-4, no mutation)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT n FROM fairuse_inflight "
                "WHERE cluster = ? AND capability = ?",
                (cluster, capability),
            ).fetchone()
            return int(row["n"]) if row else 0

    def bump_fairuse_inflight(
        self, cluster: str, capability: str, *, delta: int = 0
    ) -> int:
        """Persist the in-flight counter's delta for one grant key (R3-4).

        Atomic upsert; the counter clamps at 0 (a release never drives the
        durable stand negative). Returns the new persisted stand.
        """
        with self._lock:
            self._conn.execute(
                "INSERT INTO fairuse_inflight "
                "(cluster, capability, n, updated_at) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT(cluster, capability) "
                "DO UPDATE SET n = MAX(0, n + excluded.n), "
                "updated_at = excluded.updated_at",
                (cluster, capability, int(delta), _utcnow_iso()),
            )
            row = self._conn.execute(
                "SELECT n FROM fairuse_inflight "
                "WHERE cluster = ? AND capability = ?",
                (cluster, capability),
            ).fetchone()
            return int(row["n"]) if row else 0

    def fairuse_rows(self, cluster: str, capability: str) -> list[dict[str, Any]]:
        """Introspection: every window row of one budget key.

        ``[{kind, window_key, count}]`` — used by tests and the dashboard.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT window_key, count FROM fairuse_counters "
                "WHERE cluster = ? AND capability = ? "
                "ORDER BY window_key",
                (cluster, capability),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            out.append(
                {
                    "kind": self._fairuse_kind(str(row["window_key"])) or "other",
                    "window_key": str(row["window_key"]),
                    "count": int(row["count"]),
                }
            )
        return out

    # ------------------------------------------------------------------ #
    # pairing gate (T-113) — one row per Hello (Transport × Partner)
    # ------------------------------------------------------------------ #

    DIRECTION_INBOUND = "inbound"
    DIRECTION_OUTBOUND = "outbound"

    @staticmethod
    def _pairing_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "transport": row["transport"],
            "cluster_id": row["cluster_id"],
            # Rows from a pre-direction-split DB migrate as inbound.
            "direction": row["direction"] if "direction" in row.keys() else "inbound",
            "fingerprint": row["fingerprint"],
            "state": row["state"],
            "route": row["route"] or "",
            "key_offer": row["key_offer"] or "",
            # T-252: the offered Ed25519 sign key + its claimed fingerprint
            # (pre-T-252 rows read empty = unpinned, config fallback).
            "sign_public_key": row["sign_public_key"]
            if "sign_public_key" in row.keys() else "",
            "sign_fingerprint": row["sign_fingerprint"]
            if "sign_fingerprint" in row.keys() else "",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_pairing(
        self,
        *,
        transport: str,
        cluster_id: str,
        fingerprint: str,
        state: str,
        route: str = "",
        key_offer: str = "",
        sign_public_key: str = "",
        sign_fingerprint: str = "",
        created_at: str | None = None,
        direction: str = "inbound",
    ) -> bool:
        """Insert or replace one pairing row.

        Key: ``(transport, cluster_id, direction)`` — the inbound hello (a
        remote pairing with us) and the outbound offer (our own hello) are
        different gate units on the same channel. ``created_at`` defaults to
        now; on replace the original ``created_at`` is kept. The sign fields
        (T-252) carry the hello's offered Ed25519 verify key + stamped
        fingerprint (empty for a pre-W10 remote = unpinned).
        """
        ts = created_at or _utcnow_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT created_at FROM pairings WHERE transport = ? "
                "AND cluster_id = ? AND direction = ?",
                (transport, cluster_id, direction),
            ).fetchone()
            if existing is not None and existing["created_at"]: 
                ts = existing["created_at"]
            cur = self._conn.execute(
                "INSERT OR REPLACE INTO pairings "
                "(transport, cluster_id, direction, fingerprint, state, "
                " route, key_offer, sign_public_key, sign_fingerprint, "
                " created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (transport, cluster_id, direction, fingerprint, state,
                 route, key_offer, sign_public_key, sign_fingerprint,
                 ts, _utcnow_iso()),
            )
            return cur.rowcount > 0

    def pairing_get(
        self,
        transport: str,
        cluster_id: str,
        *,
        direction: str = "inbound",
    ) -> dict[str, Any] | None:
        """Return one pairing row (default: the inbound hello), or ``None``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pairings WHERE transport = ? AND cluster_id = ? "
                "AND direction = ?",
                (transport, cluster_id, direction),
            ).fetchone()
        return self._pairing_row_to_dict(row) if row else None

    def pairings_for_cluster(self, cluster_id: str) -> list[dict[str, Any]]:
        """All pairing rows for one remote cluster (every transport).

        Both directions are returned; callers that care about the inbound
        hello (pinning, spoof checks, mirror) filter on ``direction``.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pairings WHERE cluster_id = ? "
                "ORDER BY created_at ASC",
                (cluster_id,),
            ).fetchall()
        return [self._pairing_row_to_dict(r) for r in rows]

    def pairings_by_fingerprint(
        self,
        fingerprint: str,
        *,
        direction: str = "inbound",
        require_attached: bool = True,
    ) -> list[dict[str, Any]]:
        """Pairing rows bound to one key fingerprint (F3 identity check).

        Matches the identity ``fingerprint`` **and** the T-252
        ``sign_fingerprint`` column (a v2 envelope's ``sender_fp`` is the
        fingerprint of the sender's Ed25519 verify key; a v1 channel's is
        the static identity key's). Inbound rows by default.

        R3-1 (Copilot-Runde 3): the default view counts only **attached**
        rows — a pending row (an unapproved hello registered under a NEW
        cluster name, carrying the sender's own keys) and a denied row are
        identity *requests*, never bindings: they must not attribute an
        exchange to the cluster name they claim and must not complete a
        correlation claim. The exchange attribution and the daemon's
        correlation binding run on this default view. The explicit
        ``require_attached=False`` escape hatch exists for callers that
        must see the raw request rows (none today — the approval flow
        reads requests via :meth:`pairings_by_state`).
        """
        query = (
            "SELECT * FROM pairings WHERE direction = ? "
            "AND (fingerprint = ? OR sign_fingerprint = ?)"
        )
        args: list[Any] = [direction, fingerprint, fingerprint]
        if require_attached:
            query += " AND state = ?"
            args.append("attached")
        with self._lock:
            rows = self._conn.execute(query, tuple(args)).fetchall()
        return [self._pairing_row_to_dict(r) for r in rows]

    def pairings_by_state(
        self,
        state: str,
        *,
        direction: str = "inbound",
    ) -> list[dict[str, Any]]:
        """All pairing rows in ``state`` (default: inbound only).

        The heartbeat mirror reads inbound/pending; the pairing cycle reads
        outbound offers with ``direction="outbound"``.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pairings WHERE state = ? AND direction = ? "
                "ORDER BY created_at ASC",
                (state, direction),
            ).fetchall()
        return [self._pairing_row_to_dict(r) for r in rows]

    def update_pairing_state(
        self,
        transport: str,
        cluster_id: str,
        state: str,
        *,
        direction: str = "inbound",
    ) -> bool:
        """Set a pairing's state (+ ``updated_at``). ``False`` if unknown."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE pairings SET state = ?, updated_at = ? "
                "WHERE transport = ? AND cluster_id = ? AND direction = ?",
                (state, _utcnow_iso(), transport, cluster_id, direction),
            )
            return cur.rowcount > 0

    def pairing_state_counts(
        self,
        *,
        direction: str = "inbound",
    ) -> dict[str, int]:
        """Row counts per pairing state (status-file summary)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT state, COUNT(*) AS n FROM pairings WHERE direction = ? "
                "GROUP BY state",
                (direction,),
            ).fetchall()
        return {str(r["state"]): int(r["n"]) for r in rows}

    def delete_pairing(
        self,
        transport: str,
        cluster_id: str,
        *,
        direction: str = "inbound",
    ) -> bool:
        """Remove one pairing row. Returns ``True`` if removed."""
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM pairings WHERE transport = ? AND cluster_id = ? "
                "AND direction = ?",
                (transport, cluster_id, direction),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------ #
    # capability exchange (T-114) — dedupe state + remote catalog
    # ------------------------------------------------------------------ #

    @staticmethod
    def _offer_capability(entry: Any) -> str:
        """The capability key of an offer/subscription entry (name wins)."""
        if isinstance(entry, dict):
            return str(entry.get("name") or entry.get("capability") or "")
        if isinstance(entry, str):
            return entry
        return ""

    def exchange_state(self, cluster_id: str) -> dict[str, Any] | None:
        """The last processed exchange of a sender cluster, or ``None``."""
        if not cluster_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM exchanges WHERE cluster_id = ?", (cluster_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            routes = json.loads(row["sender_routes"]) if row["sender_routes"] else []
        except (json.JSONDecodeError, TypeError):
            routes = []
        return {
            "cluster_id": row["cluster_id"],
            "content_hash": row["content_hash"],
            "sender_routes": routes,
            "arrival_route": row["arrival_route"] or "",
            "applied_at": row["applied_at"],
        }

    def record_exchange(
        self,
        cluster_id: str,
        content_hash: str,
        *,
        sender_routes: list[Any] | None = None,
        arrival_route: str = "",
    ) -> bool:
        """Upsert the dedupe state of a sender cluster (INSERT OR REPLACE)."""
        if not cluster_id:
            raise ValueError("cluster_id must be non-empty")
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR REPLACE INTO exchanges "
                "(cluster_id, content_hash, sender_routes, arrival_route, applied_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    cluster_id,
                    content_hash,
                    json.dumps(sender_routes or [], sort_keys=True),
                    arrival_route,
                    _utcnow_iso(),
                ),
            )
            return cur.rowcount > 0

    def _replace_remote_entries(
        self,
        table: str,
        cluster_id: str,
        entries: list[Any],
        *,
        column: str,
    ) -> int:
        """Replace one cluster's mirrored entries (transactional, one lock)."""
        stored: list[tuple[str, str]] = []
        for entry in entries:
            capability = self._offer_capability(entry)
            if not capability:
                log.warning("skipping unnamed %s entry for %s", table, cluster_id)
                continue
            stored.append(
                (capability, json.dumps(entry, sort_keys=True, default=str))
            )
        with self._lock:
            self._conn.execute(
                f"DELETE FROM {table} WHERE cluster_id = ?", (cluster_id,)
            )
            ts = _utcnow_iso()
            for capability, blob in stored:
                self._conn.execute(
                    f"INSERT INTO {table} "
                    f"(cluster_id, capability, {column}, updated_at) "
                    "VALUES (?, ?, ?, ?)",
                    (cluster_id, capability, blob, ts),
                )
            return len(stored)

    def replace_remote_offers(self, cluster_id: str, offers: list[Any]) -> int:
        """Mirror a sender's offered capabilities, replacing its whole set.

        Key (cluster_id, capability): a capability reachable over several
        routes or arriving twice is ONE row (T-114 dedupe at the storage
        layer). Returns the number of stored offers.
        """
        return self._replace_remote_entries(
            "remote_offers", cluster_id, list(offers or []), column="offer"
        )

    def replace_remote_subscriptions(
        self, cluster_id: str, subscriptions: list[Any]
    ) -> int:
        """Mirror a sender's open subscriptions, replacing its whole set."""
        return self._replace_remote_entries(
            "remote_subscriptions", cluster_id, list(subscriptions or []),
            column="subscription",
        )

    @staticmethod
    def _remote_entries(
        rows: list[sqlite3.Row], *, column: str, extra: str
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                blob = json.loads(row[column]) if row[column] else None
            except (json.JSONDecodeError, TypeError):
                blob = row[column]
            out.append(
                {
                    "cluster_id": row["cluster_id"],
                    "capability": row["capability"],
                    extra: blob,
                    "updated_at": row["updated_at"],
                }
            )
        return out

    def remote_offers(
        self, cluster_id: str | None = None
    ) -> list[dict[str, Any]]:
        """The mirrored remote offers (all clusters when ``None``)."""
        with self._lock:
            if cluster_id:
                rows = self._conn.execute(
                    "SELECT * FROM remote_offers WHERE cluster_id = ? "
                    "ORDER BY cluster_id, capability",
                    (cluster_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM remote_offers ORDER BY cluster_id, capability"
                ).fetchall()
        return self._remote_entries(rows, column="offer", extra="offer")

    def remote_subscriptions(
        self, cluster_id: str | None = None
    ) -> list[dict[str, Any]]:
        """The mirrored remote open subscriptions (all clusters when ``None``)."""
        with self._lock:
            if cluster_id:
                rows = self._conn.execute(
                    "SELECT * FROM remote_subscriptions WHERE cluster_id = ? "
                    "ORDER BY cluster_id, capability",
                    (cluster_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM remote_subscriptions "
                    "ORDER BY cluster_id, capability"
                ).fetchall()
        return self._remote_entries(
            rows, column="subscription", extra="subscription"
        )

    # ------------------------------------------------------------------ #
    # schema-hash pinning (T-117) — the expected form of imported caps
    # ------------------------------------------------------------------ #

    PIN_PINNED = "pinned"
    PIN_INVALID = "invalid"

    @staticmethod
    def _schema_hash_text(schema_hash: object) -> str:
        """Normalise an arriving fingerprint to its stored (`''`-able) form."""
        if isinstance(schema_hash, str):
            return schema_hash
        if schema_hash is None:
            return ""
        return str(schema_hash)

    def import_pin_check(
        self, cluster_id: str, capability: str, schema_hash: object
    ) -> str:
        """The import gate: pin the expected form, detect drift (T-117).

        Applied on every fresh exchange import for each offer entry. The
        arriving ``schema_hash`` is compared against the pinned (expected)
        form of this instance — ``(cluster_id, capability)``:

        * no pin yet → the arriving form is pinned (an empty form pins
          "form unknown", state ``pinned``);
        * pin without a concrete form and the import carries one → the
          first form seen is ADOPTED (one-shot — an unknown form cannot
          guard anything yet);
        * arriving form equals the pinned one → ``pinned`` (after drift,
          only the exact pinned form revives the instance);
        * anything else (drift) → ``INVALID``: the instance is invalidated,
          the pinned expectation is kept (the form is guarded, never moved).

        Returns the resulting state, ``PIN_PINNED`` or ``PIN_INVALID``. The
        remote-offer mirror is untouched — the pin verdict only decides the
        instance's usability (the claimable report, the claim routing and
        the listener's task gate).
        """
        if not cluster_id or not capability:
            raise ValueError(
                "import_pin_check needs a cluster_id and a capability"
            )
        arriving = self._schema_hash_text(schema_hash)
        now = _utcnow_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT schema_hash, state FROM capability_pins "
                "WHERE cluster_id = ? AND capability = ?",
                (cluster_id, capability),
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO capability_pins "
                    "(cluster_id, capability, schema_hash, state, "
                    " pinned_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (cluster_id, capability, arriving, self.PIN_PINNED,
                     now, now),
                )
                return self.PIN_PINNED
            expected = row["schema_hash"] or ""
            if arriving and not expected:
                # first concrete form for an instance pinned as "unknown"
                self._conn.execute(
                    "UPDATE capability_pins SET schema_hash = ?, state = ?, "
                    "updated_at = ? WHERE cluster_id = ? AND capability = ?",
                    (arriving, self.PIN_PINNED, now, cluster_id, capability),
                )
                return self.PIN_PINNED
            if arriving and expected:
                if arriving == expected:
                    self._conn.execute(
                        "UPDATE capability_pins SET state = ?, updated_at = ? "
                        "WHERE cluster_id = ? AND capability = ?",
                        (self.PIN_PINNED, now, cluster_id, capability),
                    )
                    return self.PIN_PINNED
                # drift: the expectation stays, the instance dies
                self._conn.execute(
                    "UPDATE capability_pins SET state = ?, updated_at = ? "
                    "WHERE cluster_id = ? AND capability = ?",
                    (self.PIN_INVALID, now, cluster_id, capability),
                )
                return self.PIN_INVALID
            # no fingerprint in the import → the pin is untouched (form
            # unknown legs stay readable, never adopted backwards)
            return (
                row["state"]
                if row["state"] in (self.PIN_PINNED, self.PIN_INVALID)
                else self.PIN_PINNED
            )

    def task_pin_check(
        self, cluster_id: str, capability: str, schema_hash: object
    ) -> str | None:
        """The task-leg compare: read-only, never writes the pin (T-117).

        Returns ``"mismatch"`` when the arriving ``schema_hash`` disagrees
        with the pinned form — or when the pinned instance is invalidated —
        and ``None`` when the task may pass (no pin, no arriving fingerprint
        to compare, or the pinned form). The compare is the listener's
        check; only an applied exchange can change the pin.
        """
        if not cluster_id or not capability:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT schema_hash, state FROM capability_pins "
                "WHERE cluster_id = ? AND capability = ?",
                (cluster_id, capability),
            ).fetchone()
        if row is None:
            return None
        if row["state"] == self.PIN_INVALID:
            return "mismatch"
        expected = row["schema_hash"] or ""
        arriving = self._schema_hash_text(schema_hash)
        if not expected or not arriving:
            return None
        return None if arriving == expected else "mismatch"

    def imported_caps(self) -> list[dict[str, Any]]:
        """The import view of the remote catalog (T-117).

        Every mirrored offer (``remote_offers``) joined with its pin:
        ``{"cluster_id", "capability", "name", "schema_hash", "state",
        "offer"}`` — the namespaced ``name`` is the DEC form
        ``federation:<cluster_id>:<capability>``, ``offer`` is the mirrored
        entry verbatim (the grant fields T-116 read; ``None`` when the
        mirror predates the feature). Rows whose mirror predates the pin
        resolve to an empty fingerprint and the ``pinned`` state
        (status-quo-ante: claimable, form unknown). The full table is
        returned — CALLERS decide by ``state`` (and by the grant fields)
        what is usable (drifted instances stay visible for the dashboard,
        unused for claims).
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT o.cluster_id AS cluster_id, o.capability AS capability,"
                " p.schema_hash AS schema_hash, p.state AS state,"
                " o.offer AS offer_blob"
                " FROM remote_offers o"
                " LEFT JOIN capability_pins p"
                "   ON o.cluster_id = p.cluster_id"
                "  AND o.capability = p.capability"
                " ORDER BY o.cluster_id, o.capability"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            blob = row["offer_blob"]
            try:
                offer = json.loads(blob) if blob else None
            except (json.JSONDecodeError, TypeError):
                offer = None
            out.append(
                {
                    "cluster_id": row["cluster_id"],
                    "capability": row["capability"],
                    "name": namespaced(row["cluster_id"], row["capability"]),
                    "schema_hash": row["schema_hash"] or "",
                    "offer": offer,
                    "state": (
                        row["state"]
                        if row["state"] in (self.PIN_PINNED, self.PIN_INVALID)
                        else self.PIN_PINNED
                    ),
                }
            )
        return out


    # ------------------------------------------------------------------ #
    # maintenance
    # ------------------------------------------------------------------ #

    def prune_ttl(self, ttl_seconds: float) -> int:
        """Delete processed rows older than ``ttl_seconds``.

        "Processed" = the receiver has handled the message
        (``processed = 1``). Age is measured against ``created_at`` (when the
        message arrived), mirroring the in-memory :class:`ReplayCache.prune`
        semantics — a TTL is about message age, not "time since last state
        bump". Returns the number of rows deleted. This bounds the index
        size for long-running nodes.

        Also deletes terminal-state rows older than the TTL so the index
        does not accumulate archived/failed/expired/rejected metadata
        forever (aggressive cleanup per the master plan).
        """
        # created_at is ISO8601 with timezone; comparing lexicographically
        # against an ISO8601 cutoff is safe.
        cutoff_dt = datetime.fromtimestamp(
            _utcnow().timestamp() - ttl_seconds, tz=UTC
        )
        cutoff = cutoff_dt.isoformat()
        terminal = [s.value for s in TERMINAL_STATES]
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM messages WHERE "
                " (processed = 1 AND created_at < ?) "
                " OR (state IN (" + ",".join("?" * len(terminal)) + ") AND created_at < ?)",
                [cutoff, *terminal, cutoff],
            )
            return int(cur.rowcount)

    def terminal_messages(
        self, *, remote: str | None = None, limit: int = 1000
    ) -> list[dict[str, Any]]:
        """Return rows in a terminal state (for archival sweeps).

        The daemon's cleanup cycle calls this, archives the matching payload
        files, then ``delete()``s the rows (or lets ``prune_ttl`` reap them).
        """
        terminal = [s.value for s in TERMINAL_STATES]
        clauses = [f"state IN ({_placeholders(terminal)})"]
        params: list[Any] = list(terminal)
        if remote is not None:
            clauses.append("remote = ?")
            params.append(remote)
        where = " AND ".join(clauses)
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM messages WHERE {where} ORDER BY updated_at ASC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_dict(r) for r in rows if r is not None]  # type: ignore[arg-type]

    # ------------------------------------------------------------------ #
    # archive helper (file side — the index owns the "which files to reap"
    # question; this helper performs the atomic move)
    # ------------------------------------------------------------------ #

    @staticmethod
    def archive_payload(
        base_dir: Path | str,
        message_id: str,
        archive_dir: Path | str,
        *,
        suffix: str = ".json",
    ) -> Path | None:
        """Move a partitioned payload file to ``archive_dir`` (flat).

        Returns the archive path on success, ``None`` if the source file did
        not exist. Uses ``os.replace`` (atomic on the same filesystem); falls
        back to copy+delete across filesystems. The archive directory is
        created if needed. This is the "aggressive cleanup/archival after
        terminal state" primitive.
        """
        src = partition_path(base_dir, message_id, suffix=suffix)
        if not src.exists():
            return None
        archive_dir = Path(archive_dir)
        archive_dir.mkdir(parents=True, exist_ok=True)
        dest = archive_dir / f"{message_id}{suffix}"
        try:
            src.replace(dest)
        except OSError:
            try:
                data = src.read_bytes()
                fd, tmp = _mktemp(archive_dir, message_id, suffix)
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(data)
                    os.replace(tmp, dest)
                finally:
                    try:
                        src.unlink(missing_ok=True)
                    except OSError:
                        pass
            except OSError as exc:
                log.warning("archive_payload failed for %s: %s", message_id, exc)
                return None
        return dest

    @staticmethod
    def remove_payload(
        base_dir: Path | str, message_id: str, *, suffix: str = ".json"
    ) -> bool:
        """Remove a partitioned payload file. Returns ``True`` if removed."""
        src = partition_path(base_dir, message_id, suffix=suffix)
        if not src.exists():
            return False
        try:
            src.unlink()
            return True
        except OSError:
            return False


def _placeholders(values: Iterable[Any]) -> str:
    """Return a ``?,?,?`` placeholder list for ``IN (...)`` clauses."""
    return ",".join("?" for _ in values)


def _mktemp(archive_dir: Path, message_id: str, suffix: str) -> tuple[int, str]:
    import tempfile
    return tempfile.mkstemp(
        prefix=f".tmp_{message_id}_", dir=str(archive_dir), suffix=suffix
    )