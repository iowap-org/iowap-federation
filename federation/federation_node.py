"""Federation Daemon (T-096 / T-101 / T-102 / T-118 address model).

The daemon that runs the claim/forward/complete loop + sync cycle. It is the
bridge between a local AI-Relay and remote recipients over registered
transports.

Architecture (threads, mirrors ``nodes.common.node_daemon``)::

    Thread 1: Heartbeat  — heartbeats ``federation`` + the approved forward
              capabilities to the local relay (``RelayClient``), plus the
              T-113 pairing mirror (``pairings``) and the T-251/T-244
              fed-external mirror (``fed_external`` → the relay's
              ``fed_external_clusters``) with the T-243 ``fed_limits`` /
              ``fed_target_cluster`` grant declaration on the caps rows; the
              response's ``fed_limits`` echo (T-243d) lands in the fair-use
              enforcement path (T-120 drift detection).
    Thread 2: Claim loop — claims stages for the approved forward caps; on
              claim, resolves the recipient + route and writes a forward
              envelope into the route's transport outbox.
    Thread 3: Sync cycle — reconcile the transport registry, then for every
              registered transport: ``sync_outbox()`` → ``sync_inbox()``,
              and an archive/prune sweep per remote scope.
    Thread 4: Inbox processing — drains the listener's ``_self/inbox`` and
              every registered transport's ``inbox/<transport>/``: a
              ``task``/``forward`` message is re-submitted as a normal task
              into the local relay (``submit_simple_task``); a
              ``result``/``reply`` message completes the originator's own
              stage when the correlation resolves (the sync path, T-110) —
              and a result with NO open stage still lands: it is persisted
              into the node-level results store and becomes pollable via
              ``GET /fed/v1/results/{id}`` (the async return leg, T-249).

T-118 address model: the daemon does NOT know peers. It knows the
configured **recipients** (``federation.recipients``: id, age key, routes
``<transport>~<recipient>``) and the **transport registry**
(``registry/<name>.yaml`` — file presence means registered). Routing
resolves recipient → route; a transport without a manifest entry is never
addressed, and the manifest's ``max_task_bytes`` is enforced BEFORE the task
is routed (an overshoot is terminal — the stage is dropped, never retried).
Per-transport directories (``<root>/{inbox,outbox,status,media}/<name>/``)
are created by the registry on registration — nothing else creates them.

The pure logic (``_route_for_stage`` / ``_build_forward_envelope`` /
``_claim_and_forward`` / ``_process_inbox_file`` / ``_sync_one_transport``)
is kept free of threads and network so unit tests exercise it directly with
a fake ``RelayClient``.

Entry point: console script ``federation-daemon`` (``[project.scripts]``).
Config from ``~/.relay/node.yaml`` (``federation`` section, T-095/T-118).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from federation.ack import (
    clear_inbox_file_processed,
    mark_inbox_file_processed,
)
from federation.config import NodeConfig, Recipient, load_node_config
from federation.crypto import Crypto, CryptoError, V2Crypto
from federation.envelope import (
    RESULT_TYPE,
    _is_v2_envelope,
)
from federation.envelope import open as envelope_open
from federation.envelope import seal as envelope_seal
from federation.errors import TaskTooLargeForRoute
from federation.exchange import EXCHANGE_TYPE, ExchangeManager
from federation.fairuse import (
    FairUse,
    FairUseRegistry,
    Grant,
    LimitQueue,
    parse_grant,
)
from federation.index import (
    MetadataIndex,
    ensure_partition_dir,
)
from federation.index import partition_path as _partition_path
from federation.lifecycle import (
    Lifecycle,
    LifecycleRegistry,
    MessageState,
    ReplayGuard,
    RetryPolicy,
    atomic_write_json,
    emit_event,
)
from federation.manifest import TransportManifest
from federation.namespace import namespaced, split_namespaced
from federation.pairing import (
    HANDSHAKE_TYPE,
    RESPONSE_FIELD,
    PairingManager,
)
from federation.paths import archive_dir as _archive_dir
from federation.paths import (
    ensure_federation_dirs,
    federation_root,
    remote_dirs,
    transport_dirs,
)
from federation.registry import TransportRegistry
from federation.routing import RouteError, parse_route

log = logging.getLogger("federation.daemon")

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

HEARTBEAT_INTERVAL = 30.0      # seconds, like the node daemon
CLAIM_INTERVAL = 2.0           # poll the scheduler for claimable stages
SYNC_INTERVAL = 5.0            # outbox→inbox sweep per transport
INBOX_INTERVAL = 1.0           # drain the inboxes
EXCHANGE_INTERVAL = 60.0       # T-114 capability-exchange cadence (fed channel)
_SHUTDOWN_GRACE = 5.0          # join timeout per thread

# The synthetic capability this FedNode advertises to its local relay.
FEDERATION_CAP = "federation"

# T-251: the heartbeat mirror-field names. ``FED_EXTERNAL_FIELD`` is the
# sender kwarg (the T-244 mirror the relay stores in ``fed_external_clusters``,
# replace-mode like ``forward_slots``); ``FED_LIMITS_FIELD`` is the response
# field carrying the limit set the FedNode must enforce + its set hash
# (T-243d, T-120 drift detection).
FED_EXTERNAL_FIELD = "fed_external"
FED_LIMITS_FIELD = "fed_limits"

# Not a remote recipient: the name of the remote connection the listener
# writes to. Every HTTP-received ``POST /fed/v1/inbox`` message lands in
# ``federation/_self/inbox/`` and the inbox thread drains it back (F-01).
_SELF_REMOTE = "_self"

#: A4 (Copilot review round 2): drain cycles a SEALED inbox file may stay
#: un-decryptable while the receiver handle is missing. The pairing may
#: attach the handle on a later boot — the file is in-flight work, never a
#: delete. After this many missed cycles the file moves to the quarantine
#: directory (``<federation_root>/_quarantine/``, kept, never deleted).
SEALED_QUARANTINE_CYCLES = 5
QUARANTINE_DIR_NAME = "_quarantine"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _utcnow_str() -> str:
    return _utcnow().isoformat()


# ---------------------------------------------------------------------------
# Atomic JSON write (mirrors the listener/transport helpers)
# ---------------------------------------------------------------------------

def _atomic_write_json(path: Path, obj: dict[str, Any]) -> None:
    """Write ``obj`` as JSON to ``path`` atomically: tmp file + ``os.replace``.

    Thin wrapper over :func:`federation.lifecycle.atomic_write_json` so
    the daemon uses the single source of truth for atomic I/O.
    """
    atomic_write_json(path, obj)


def _read_json(path: Path) -> dict[str, Any] | None:
    """Read a JSON file, returning ``None`` if unreadable/invalid."""
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as e:
        log.warning("could not read %s: %s", path, e)
        return None


# ---------------------------------------------------------------------------
# RelayClient protocol (for typing + fake clients in tests)
# ---------------------------------------------------------------------------

class RelayClientLike(Protocol):
    """The subset of ``RelayClient`` the daemon uses.

    The real ``nodes.common.relay_client.RelayClient`` satisfies this; tests
    pass a fake with the same method signatures.
    """

    meta: dict[str, Any]
    base_url: str

    def heartbeat(
        self,
        caps: list[dict[str, Any]],
        in_flight: dict[str, int],
        pairings: list[dict[str, Any]] | None = ...,
        fed_external: list[dict[str, Any]] | None = ...,
    ) -> dict[str, Any]: ...

    def claim(self, capability: str) -> dict[str, Any] | None: ...

    def complete(
        self, task_id: str, stage_id: str, result: dict[str, Any]
    ) -> dict[str, Any]: ...

    def submit_simple_task(
        self,
        capability: str,
        payload: dict[str, Any],
        *,
        name: str = ...,
        priority: int = ...,
        owner_node_id: str | None = ...,
    ) -> dict[str, Any]: ...

    def get_task(self, task_id: str) -> dict[str, Any]: ...

    def maybe_refresh_token(self) -> None: ...

    def _current_backoff(self) -> float: ...


# A transport the sync cycle can drive. Mirrors ``federation.transport.Transport``
# but kept as a structural protocol so tests can pass a minimal fake.
class TransportLike(Protocol):
    def sync_outbox(self, outbox_dir: Path) -> list[str]: ...
    def sync_inbox(self, inbox_dir: Path) -> list[str]: ...
    def close(self) -> None: ...


# Factory: build a connected transport wrapper for a registered transport
# (T-118: one wrapper per transport NAME, from its manifest). ``main``
# supplies the real factory (the HTTP wrapper); tests inject a fake.
TransportFactory = Callable[[TransportManifest], TransportLike]

# Factory: build a :class:`federation.crypto.Crypto` for a recipient
# (T-101 E2EE). Returns ``None`` when no crypto is configured (plaintext).
CryptoFactory = Callable[[Recipient], "Crypto | None"]


# ---------------------------------------------------------------------------
# FederationDaemon
# ---------------------------------------------------------------------------

class FederationDaemon:
    """The claim/forward/complete + sync cycle daemon.

    The pure helpers (``_route_for_stage``, ``_build_forward_envelope``,
    ``_claim_and_forward``, ``_process_inbox_file``,
    ``_sync_one_transport``, ``_archive_terminal``) do not touch threads or
    the network and are the unit-test surface. ``run()`` starts the four
    threads described in the module docstring.
    """

    def __init__(
        self,
        client: RelayClientLike,
        cfg: dict[str, Any],
        *,
        fed_config: NodeConfig | None = None,
        forward_caps: list[str] | None = None,
        transport_factory: TransportFactory | None = None,
        crypto_factory: CryptoFactory | None = None,
        base_dir: Path | None = None,
        intervals: dict[str, float] | None = None,
        fairuse_registry: FairUseRegistry | None = None,
        retry_policy: RetryPolicy | None = None,
        index: MetadataIndex | None = None,
        registry: TransportRegistry | None = None,     # T-109 transport registry
        pairing: PairingManager | None = None,       # T-113 pairing gate
        exchange: ExchangeManager | None = None,     # T-114 capability exchange
        result_store: MetadataIndex | None = None,   # T-249 async return leg
        receiver_handles: "dict[str, V2Crypto] | None" = None,  # A4 (round 2)
    ) -> None:
        self.client = client
        self.cfg = cfg
        self.fed_config = fed_config or load_node_config()
        # Capabilities whose stages this FedNode forwards to a remote side.
        # In production these are the admin-approved remote capabilities from
        # node.yaml; tests pass an explicit list.
        self.forward_caps = list(forward_caps) if forward_caps else []
        self.transport_factory = transport_factory
        self.crypto_factory = crypto_factory
        self.base_dir = Path(base_dir) if base_dir else federation_root()

        # T-102 lifecycle: per-message state tracker + TTL-pruned replay
        # guard. The registry is shared with the transport so the ACK
        # handler can advance state.
        self.lifecycle = LifecycleRegistry()
        self.replay_guard = ReplayGuard()
        self.retry_policy = retry_policy or RetryPolicy()

        # T-103 SQLite metadata index. Optional: when ``None`` the daemon
        # keeps the in-memory counters + correlation (T-096 behaviour). When
        # supplied, the daemon mirrors message metadata into it, uses it for
        # durable in-flight / today counts (replacing the in-memory
        # ``_in_flight`` for the heartbeat), advances state via
        # ``update_state`` on every transition, and runs an aggressive
        # archive+prune sweep on the sync cycle.
        self.index = index

        # T-109: transports self-register via ``registry/<name>.yaml`` under
        # the federation root. ``root`` IS the federation root — deliberately
        # NOT ``self.base_dir`` (decision D-02); tests run on bare tmp_path
        # without patching BASE_DIR and base_dir ≠ federation_root().
        self.registry = registry or TransportRegistry(federation_root())

        # T-113: the pairing gate. ``None`` = inert (no handshake processing;
        # inbound hellos are skipped with a warning). ``main`` wires it with
        # the node-level state.db + the identity key from node.yaml.
        self.pairing = pairing

        # T-114: the capability-exchange heartbeat. ``None`` = inert (no
        # exchange sent, inbound exchanges skipped with a warning). ``main``
        # wires it with the node-level state.db (shared with the pairing
        # store — the dedupe state and the remote catalog are durable).
        self.exchange = exchange

        # T-116/T-121: fair-use enforcement is ON by default (SPEC S-10) —
        # the old default (``enforce=False``, nothing was ever gated) is
        # retired. An old config without a ``federation.fairuse`` section
        # keeps working; the default-on switch is WARNED so operators know
        # the behaviour changed. The budget counters come from the
        # node-level state.db when it is wired (the catalog store).
        if fairuse_registry is not None:
            self.fairuse = fairuse_registry
        else:
            self.fairuse = FairUseRegistry(
                enforce=self.fed_config.fairuse.enforce,
                counters=self.exchange.index if self.exchange is not None
                else self.index,
            )
        if self.fed_config.fairuse.enforce and not self.fed_config.fairuse.explicit:
            log.warning(
                "FAIRUSE_DEFAULT_ON: fair-use enforcement is enabled "
                "(T-121, SPEC S-10) — limits follow the grants and the "
                "defaults (parallel=%d, daily=%d). Declare "
                "federation.fairuse.enforce=false to keep the legacy "
                "off-behaviour.",
                self.fairuse.default_max_parallel,
                self.fairuse.default_max_daily,
            )

        # T-116/T-120: the bounded hold queue with a Frist (queue_seconds,
        # queue_capacity from node.yaml ``federation.fairuse``).
        self.limit_queue = LimitQueue(
            queue_seconds=self.fed_config.fairuse.queue_seconds,
            queue_capacity=self.fed_config.fairuse.queue_capacity,
        )
        # Held inbound tasks (the mirror's queue → the inbox file): message
        # id → {"key", "path", "scope"} (the sweep re-tries / expires them).
        self._fair_held: dict[str, dict[str, Any]] = {}
        # Stage → policy binding for the reply-side release (the claim
        # reserved the credit before the forward; the reply completes it).
        self._forward_policy_by_stage: dict[str, FairUse] = {}
        # B2 (Copilot #5): the mirror leg's admitted tasks hold an
        # in-flight slot each — keyed by the sender's remote_task_id (their
        # stage correlation id, message-id fallback); released at the
        # completion legs (``_release_inbound_slot``).
        self._inbound_policy_by_stage: dict[str, FairUse] = {}

        iv = intervals or {}
        self.heartbeat_interval = iv.get("heartbeat", HEARTBEAT_INTERVAL)
        self.claim_interval = iv.get("claim", CLAIM_INTERVAL)
        self.sync_interval = iv.get("sync", SYNC_INTERVAL)
        self.inbox_interval = iv.get("inbox", INBOX_INTERVAL)
        # T-114: the exchange cadence (daemon default; a per-recipient
        # ``exchange_interval`` override wins per recipient).
        self.exchange_interval = float(iv.get("exchange", EXCHANGE_INTERVAL))

        # T-103: TTL for the index prune sweep (seconds). Default 7 days —
        # long enough for forensics, short enough to bound the index. The
        # terminal-state archival happens immediately on every sync cycle;
        # this TTL only controls when the *metadata rows* are reaped.
        self._ttl_seconds = float(iv.get("index_ttl", 7 * 24 * 3600))

        # Thread coordination.
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

        # In-flight forward stages per capability (heartbeat in_flight dict).
        self._in_flight: dict[str, int] = {}
        self._lock = threading.Lock()

        # Reply correlation, scope-scoped (F-02): ``recipient id`` →
        # ``remote_task_id`` → ``task_id`` (the stage WE claimed and
        # forwarded to that recipient; we complete it when a reply arrives
        # in that scope). In-memory cache; the durable shadow lives in
        # the index correlation table (same scoping).
        self._forwarded_stages: dict[str, dict[str, str]] = {}

        # Connected transport wrappers per transport name (T-118: one per
        # registered transport, lazily built on the first sync cycle).
        self._transports: dict[str, TransportLike] = {}
        # Per-recipient Crypto (T-101), built lazily alongside transports.
        self._cryptos: dict[str, Crypto | V2Crypto | None] = {}
        # A4 (Copilot review round 2): receiver handles for the shared/
        # listener-side drains keyed by the SENDER's signing fingerprint
        # (the clear v2 ``sender_fp``) — the same map the daemon entry
        # builds for the listener (``make_listener_crypto_handles`` with
        # the node's own keys), same pairing source, built at daemon start.
        self._receiver_handles: dict[str, V2Crypto] = dict(receiver_handles or {})
        # A4: sealed inbox files whose receiver handle is still missing —
        # file path → missed drain cycles. After SEALED_QUARANTINE_CYCLES
        # the file is quarantined (never deleted).
        self._sealed_retries: dict[str, int] = {}

        # T-114: per-recipient exchange due times (``time.monotonic``) — a
        # recipient is sent at most one exchange per interval; only a
        # successful send arms the due time, so skipped recipients retry on
        # the next tick (e.g. right after their handshake pinned a key).
        self._exchange_due: dict[str, float] = {}
        # Exchange observability counters (status file).
        self.exchanges_sent = 0
        self.exchanges_received = 0
        self.exchanges_deduped = 0

        # T-249: the async return leg. ``result_store`` decides where a
        # result arriving with NO open stage lands (persist + poll; the
        # listener's GET /fed/v1/results/{id} serves it). Defaults to the
        # metadata index -- production wires the node-level state.db as
        # both (one durable source like the fair-use counters, T-121).
        self._result_store = result_store if result_store is not None else index
        self.results_persisted = 0
        self.results_sent = 0

        # T-251: the tail-heartbeat mirror fields. ``fed_external`` rides
        # every beat when the capability exchange is wired (replace-mode
        # semantics, like ``forward_slots``); the response's fed-limit set
        # (T-243d) is applied to the fair-use registry with T-120 drift
        # detection keyed on the server's ``set_hash``.
        self.fed_external_mirrored = 0
        self.fed_limits_applied = 0
        self.fed_limits_drifts = 0
        self._fed_limits_hash: str | None = None

        # Observability counters (status file / smoke test).
        self.tasks_forwarded = 0
        self.tasks_submitted = 0
        self.stages_completed = 0
        self.last_heartbeat_status = "unknown"
        self._started_at = _utcnow()

    # ------------------------------------------------------------------ #
    # Pure helpers — the unit-test surface
    # ------------------------------------------------------------------ #

    def _route_for_stage(self, stage: dict[str, Any]) -> tuple[Recipient, str] | None:
        """Resolve which recipient + route a claimed stage is forwarded to.

        Resolution order:
        1. explicit ``stage["payload"]["route"]`` (``<transport>~<recipient>``)
           — the recipient is the one whose routes own that route string;
        2. ``stage["payload"]["remote"]`` — the recipient id; the route comes
           from that recipient's routes;
        3. exactly one configured recipient → that recipient;
        4. ``None`` (unroutable — log + skip).

        The **manifest gate**: a route is only usable when its transport
        segment has a manifest in the registry. A recipient whose routes all
        point at unregistered transports is unroutable (the stage is left
        claimed, not re-queued). A recipient with several registered routes
        is addressed via the first one (config order).
        """
        payload = stage.get("payload") or {}
        recipients = self.fed_config.recipients
        if not recipients:
            return None
        explicit_route = str(payload.get("route") or "")
        remote = payload.get("remote")
        recipient: Recipient | None = None
        route = ""
        if explicit_route:
            for r in recipients:
                if explicit_route in r.routes:
                    recipient = r
                    route = explicit_route
                    break
            if recipient is None:
                log.warning(
                    "stage route %r is not owned by any configured recipient",
                    explicit_route,
                )
                return None
        elif remote:
            try:
                recipient = self.fed_config.recipient(str(remote))
            except KeyError:
                log.warning("stage references unknown recipient %r", remote)
                return None
        if recipient is None:
            namespace = split_namespaced(str(stage.get("capability") or ""))
            if namespace is not None:
                # T-117: a namespaced capability names EXACTLY one cluster —
                # the recipient whose id is the cluster segment. Its route
                # is the remote's (the cluster route), never a local
                # capability, so the import never shadows the local claim
                # paths. There is no single-recipient fallback for imports.
                try:
                    recipient = self.fed_config.recipient(namespace[0])
                except KeyError:
                    log.warning(
                        "stage for a namespaced capability %r is unroutable: "
                        "no configured recipient for cluster %r",
                        stage.get("capability"), namespace[0],
                    )
                    return None
            elif len(recipients) == 1:
                recipient = recipients[0]
            else:
                return None

        if not route:
            registered = [
                rt for rt in recipient.routes
                if self.registry.route_for(rt) is not None
            ]
            if len(registered) == 1:
                route = registered[0]
            elif len(registered) > 1:
                route = registered[0]
                log.info(
                    "recipient %r is reachable via %d registered routes — "
                    "using the first one: %r",
                    recipient.id, len(registered), route,
                )
        # Manifest gate (final): a chosen route must name a registered
        # transport, else the stage is not addressed.
        if not route or self.registry.route_for(route) is None:
            log.warning(
                "stage for recipient %r not routable: its route's transport "
                "is not registered — drop a registry/<transport>.yaml "
                "manifest to register it",
                recipient.id,
            )
            return None
        return recipient, route

    @staticmethod
    def _forward_capability(
        stage: dict[str, Any], recipient: Recipient
    ) -> str | None:
        """The wire form of a claimed stage's capability for ``recipient``.

        T-117: a namespaced capability (``federation:<cluster>:<cap>``) is
        the importer's local view — the envelope that travels to the cluster
        names the remote's verbatim capability (the raw segment), so the
        remote's re-submission into its own relay is unprefixed. Only when
        the resolved recipient IS the named cluster (otherwise the stage was
        addressed explicitly, and the claimed name is what the claimed
        stage said).
        """
        namespace = split_namespaced(str(stage.get("capability") or ""))
        if namespace is not None and namespace[0] == recipient.id:
            return namespace[1]
        return None

    def _correlation_scope(
        self, drain_scope: str | None, envelope: dict[str, Any]
    ) -> str:
        """Resolve the scope a reply may complete a correlation for.

        Per-recipient inbox context (legacy ``<recipient>/inbox/`` drain):
        the scope is the recipient id taken from the directory.

        Listener messages (``_self`` inbox — ``POST /fed/v1/inbox``) and
        shared-transport inboxes: the channel cannot attribute a sender by
        itself, so the sender is resolved from the envelope's
        ``_origin.peer`` provenance. A forged ``_origin`` can only complete
        a stage that was *genuinely forwarded to the named recipient* — the
        (scope, ``remote_task_id``) pair must exist in the recorded
        correlation map and the ``task_id`` is taken from that map, never
        from the envelope (F-02).
        """
        if not drain_scope or drain_scope == _SELF_REMOTE:
            peer_claim = str((envelope.get("_origin") or {}).get("peer") or "")
            # Copilot review 2026-12-13 (B1): for v2 envelopes the wire's
            # ``sender_fp`` (plaintext header) must be BOUND to the claimed
            # peer in the pairing store — a claim without a matching pinned
            # fingerprint carries no attribution (the reply correlation
            # stays open). Legacy plaintext keep the documented claim
            # limit (F-02: the task_id always comes from the correlation
            # map, never the envelope, so a forged claim can only complete
            # a genuinely forwarded stage).
            # R3-1 (Copilot-Runde 3): the binding view is ATTACHED-only —
            # a pending (unapproved) row never completes the claim.
            sender_fp = str(
                envelope.get("_sender_fp") or envelope.get("sender_fp") or ""
            )
            if sender_fp and self.index is not None:
                try:
                    rows = self.index.pairings_by_fingerprint(sender_fp)
                except Exception:  # noqa: BLE001 — store failure degrades to empty
                    rows = []
                bound = {str(r.get("cluster_id") or "") for r in rows}
                if peer_claim not in bound:
                    log.warning(
                        "CORRELATION_UNBOUND_CLAIM peer=%s fp=%s — claimed "
                        "peer is not bound to the verified fingerprint; no "
                        "attribution",
                        peer_claim or "<empty>", sender_fp,
                    )
                    return ""
            return peer_claim
        return drain_scope

    # ------------------------------------------------------------------ #
    # The async return leg (T-249) — results as their own message
    # ------------------------------------------------------------------ #

    def _persist_unclaimed_result(
        self,
        message_id: str,
        envelope: dict[str, Any],
        capability: str,
        resolved_scope: str,
        drain_scope: str | None,
    ) -> str:
        """Land a result that arrived with no open stage (T-249).

        The node picks up results ``whenever they arrive`` — with the
        correlation already consumed (a raced cleanup), a lost forward row
        or a purged index, there is nothing to complete any more, but the
        result itself is WORK: it is persisted into the node-level results
        store (one durable source, like the fair-use counters) and becomes
        pollable via ``GET /fed/v1/results/{id}`` (the listener serves it).
        Never a silent drop: the landing is logged (``RESULT_PERSISTED``)
        and mirrored into the status file.

        Returns ``"persisted"`` when stored; the prior ``"skipped"``
        behaviour stays for nodes without a store (an index-less daemon
        keeps the T-096 semantics — the log line names the store gap).
        """
        store = self._result_store
        if store is None:
            log.warning(
                "RESULT_UNCLAIMED message_id=%s — no result store wired; "
                "the result has no open stage and is not persisted "
                "(wire index/result_store to the node-level state.db, T-249)",
                message_id,
            )
            return "skipped"
        try:
            store.set_result(
                message_id,
                remote_task_id=str(envelope.get("remote_task_id") or ""),
                remote=resolved_scope or drain_scope or "",
                capability=capability or str(envelope.get("capability") or ""),
                envelope=envelope,
            )
        except Exception as exc:  # noqa: BLE001 — the store must not kill the drain
            log.error(
                "RESULT_PERSIST_FAILED message_id=%s: %s", message_id, exc
            )
            return "skipped"
        self.results_persisted += 1
        log.info(
            "RESULT_PERSISTED message_id=%s remote_task_id=%s scope=%s — "
            "result arrived without an open stage; kept for polling "
            "(GET /fed/v1/results/%s)",
            message_id,
            str(envelope.get("remote_task_id") or "-"),
            resolved_scope or drain_scope or "-",
            message_id,
        )
        if self.index is not None:
            try:
                self.index.mark_processed(message_id)
            except Exception as exc:  # noqa: BLE001
                log.debug("index mark_processed %s: %s", message_id, exc)
        return "persisted"

    def _record_result_return(
        self,
        message_id: str,
        envelope: dict[str, Any],
        capability: str,
        resolved_scope: str,
        drain_scope: str | None,
        submitted: dict[str, Any] | None,
    ) -> bool:
        """Record the result-return correlation of an inbound submit (C1).

        The executor's return leg needs to know, when the local relay's task
        completes, WHERE the result must travel: the origin peer (the scope
        the forward arrived in) and the origin's stage id (the correlation
        the origin recorded at forward time). The map exists since T-110 —
        this stores the submit's counterpart in the SAME correlation table
        with the result-return kind (no new schema), so it survives a daemon
        restart the same way the forward correlations do.

        Best-effort (the return leg must never break the submit): a submit
        without a usable task id, an empty correlation id or an
        unattributable origin keeps the task running — the result just
        cannot be wired back (the warning names the gap).
        """
        if self.index is None:
            return False
        submitted = submitted if isinstance(submitted, dict) else {}
        local_task_id = str(submitted.get("task_id") or "")
        remote_task_id = str(envelope.get("remote_task_id") or "")
        origin = resolved_scope or str(drain_scope or "")
        if not local_task_id or not remote_task_id or not origin:
            log.warning(
                "RESULT_RETURN_UNWIRED message_id=%s — no submit task id, "
                "correlation id or origin; the result of task %s cannot be "
                "routed back",
                message_id, local_task_id or "-",
            )
            return False
        try:
            recorded = bool(
                self.index.set_correlation(
                    message_id,
                    task_id=local_task_id,
                    stage_id=str(submitted.get("stage_id") or local_task_id),
                    remote_task_id=remote_task_id,
                    remote=origin,
                    kind=MetadataIndex.CORRELATION_KIND_RESULT_RETURN,
                )
            )
        except Exception as exc:  # noqa: BLE001 — the store must not kill the drain
            log.error(
                "RESULT_RETURN_RECORD_FAILED message_id=%s: %s", message_id, exc
            )
            return False
        if recorded:
            # R3-5 (c): the poll registration rides the submit — the
            # origin's stage id becomes a routable poll id NOW (no manual
            # pending_ids setup anywhere). Best-effort: a registration
            # failure never breaks the submit.
            try:
                self._register_result_poll(origin, remote_task_id)
            except Exception as exc:  # noqa: BLE001 — the registration must not break the submit
                log.debug(
                    "result poll registration failed for stage %s: %s",
                    remote_task_id, exc,
                )
        return recorded

    def _register_result_poll(self, origin: str, stage: str) -> bool:
        """Register ONE result poll id at submit time (R3-5 (c)).

        The id (the origin's stage id — the ``remote_task_id`` this node
        correlates on) is bound to the route the RESULT will travel (the
        same resolution :meth:`_ship_result_return` uses), on the transport
        of that route. A transport without the poll surface (a fake/legacy
        one) is skipped. Returns ``True`` when registered.
        """
        if not origin or not stage:
            return False
        try:
            resolved = self._route_for_stage({"payload": {"remote": origin}})
        except Exception:  # noqa: BLE001 — config errors must not break the submit
            resolved = None
        if resolved is None:
            return False
        _recipient, route = resolved
        manifest = self.registry.route_for(route)
        if manifest is None:
            return False
        transport = self._get_transport(manifest)
        if transport is None or not hasattr(transport, "register_pending_ids"):
            return False
        transport.register_pending_ids({stage: route})
        log.info(
            "RESULT_POLL_REGISTERED stage=%s route=%s — the origin's result "
            "poll is bound to its own channel",
            stage, route,
        )
        return True

    def _result_return_cycle(self) -> int:
        """The executor's completion poll (C1, Copilot-Runde 2).

        Runs in the inbox cycle (thread 4): for every OPEN result-return
        correlation (never the forward rows), poll the local relay exactly
        for the correlated local task. A completed task builds its result
        message (the W7 contract), persists a pollable copy in the
        node-level results store (``RESULT_PERSISTED``) and ships it back
        to the origin over the same sealed channel the forward used
        (:meth:`_write_result_file`). The shipped correlation is consumed;
        a not-yet-completed or unroutable one stays open; a FAILED/removed
        task ends the stage scope (R3-4: release + consume + audit).

        Returns the number of results shipped.
        """
        if self.index is None:
            return 0
        try:
            rows = self.index.list_open_result_returns()
        except Exception as exc:  # noqa: BLE001 — a store failure must not kill the drain
            log.error("result return poll failed: %s", exc)
            return 0
        if not rows:
            return 0
        shipped = 0
        for row in rows:
            if self._ship_result_return(row):
                shipped += 1
        return shipped

    def _ship_result_return(self, row: dict[str, Any]) -> bool:
        """Ship ONE open result-return correlation; ``True`` when shipped.

        Completion predicate: the correlated local task's correlated stage
        (``stage_id`` from the submit response) reads ``completed`` at the
        relay; the ship payload is that stage's result. A relay that does
        not know the task (cleaned up before completion) or a task whose
        status is a terminal failure (``failed``/``error``) ends the stage
        scope: the mirror's in-flight slot is released, the correlation is
        consumed and the outcome is audited (R3-4) — a poll that stays open
        forever would leak the slot it reserved. A transport-LEVEL failure
        (the relay down — an exception) is NOT terminal: it stays open and
        retries next cycle.
        """
        row_remote = str(row.get("remote") or "")
        row_remote_task_id = str(row.get("remote_task_id") or "")
        row_task_id = str(row.get("task_id") or "")
        row_stage_id = str(row.get("stage_id") or "")
        row_message_id = str(row.get("message_id") or "")
        try:
            view = self.client.get_task(row_task_id)
        except Exception as exc:  # noqa: BLE001 — the relay may be down; retry next cycle
            log.warning(
                "result return poll for task %s failed: %s — stays open",
                row_task_id, exc,
            )
            return False
        if not isinstance(view, dict) or view.get("error"):
            # R3-4 (Copilot-Runde 3): the relay ANSWERING for the task it no
            # longer knows (404/removed — the error view) is terminal: the
            # stage scope is over. Release the mirror's in-flight slot the
            # admission reserved (B2), consume the correlation (it can never
            # ship) and audit. An exception above (the relay DOWN) stays a
            # retry — it is a transport failure, not a task verdict.
            self._abandon_result_return(
                row, reason="task missing at the relay (error view)"
            )
            return False
        stages = view.get("stages") or [] if isinstance(view.get("stages"), list) else []
        target = next(
            (s for s in stages if str(s.get("stage_id") or "") == row_stage_id),
            None,
        )
        status = str(
            (target or {}).get("status")
            or str((view.get("task") or {}).get("status") or "")
        )
        if status != "completed":
            if status in ("failed", "error"):
                # R3-4: the poll's terminal statuses — the task will never
                # complete, the stage scope ends NOW: release the mirror's
                # in-flight slot (the failed submission would hold it
                # forever) + consume the correlation + the audit line.
                self._abandon_result_return(
                    row, reason=f"task status={status!r}"
                )
            return False
        result_payload = (target or {}).get("result") if target is not None else None
        if not isinstance(result_payload, dict):
            result_payload = {}
        # The capability of the result message: the correlated inbound
        # message's name (the origin's verbatim name); a pruned metadata
        # row degrades to the empty name (the correlation id still routes).
        capability = ""
        if self.index is not None:
            try:
                inbound = self.index.get(row_message_id)
                if inbound is not None:
                    capability = str(inbound.get("capability") or "")
            except Exception:  # noqa: BLE001 — a lookup failure must not block the ship
                capability = ""
        if not capability:
            log.debug(
                "result return for task %s ships with an empty capability "
                "name (the inbound message's metadata row is gone)",
                row_task_id,
            )
        try:
            resolved = self._route_for_stage({"payload": {"remote": row_remote}})
        except Exception:  # noqa: BLE001 — config errors must not kill the poll
            resolved = None
        if resolved is None:
            log.warning(
                "RESULT_RETURN_UNROUTABLE message_id=%s remote=%s — the "
                "origin has no configured, registered route; the result "
                "stays open (task %s completed)",
                row_message_id, row_remote or "-", row_task_id,
            )
            return False
        recipient, route = resolved
        envelope = self._build_result_envelope(
            capability=capability,
            remote_task_id=row_remote_task_id,
            payload=result_payload,
            route=route,
        )
        # The pollable copy FIRST: a route failure never loses the result.
        self._persist_shipped_result(envelope, row_remote)
        written: str | None = None
        try:
            written = self._write_result_file(recipient, route, envelope)
        except TaskTooLargeForRoute as exc:
            # T-118 (D-08) symmetry: structurally undeliverable = terminal.
            # The result is not lost — the store copy keeps it (above).
            log.error(
                "result too large for route %s — dropping as terminal " "(kept in the results store): %s",
                route, exc,
            )
        except OSError as exc:
            log.error(
                "result write failed for route %s: %s — stays open "
                "(retry next cycle, the store copy is kept)",
                route, exc,
            )
            return False
        # R3-3 (Copilot-Runde 3): consume ONLY on a real write. The write
        # returns None when the route's transport (or its outbox) is
        # missing — deleting the correlation there closed the retry for
        # good and the delivery was lost. A deferred ship keeps the
        # correlation open; the next cycle retries the write.
        if not written:
            log.warning(
                "RESULT_RETURN_DEFERRED message_id=%s remote_task_id=%s "
                "route=%s — nothing was written (transport/outbox missing); "
                "the correlation stays open, the ship retries next cycle",
                envelope.get("message_id"), row_remote_task_id, route,
            )
            return False
        shipped_message_id = envelope["message_id"]
        if self.index is not None:
            try:
                self.index.delete_correlation(
                    row_remote_task_id, remote=row_remote
                )
                self.index.mark_processed(shipped_message_id)
            except Exception as exc:  # noqa: BLE001 — bookkeeping stays best-effort
                log.debug("result return consumption %s: %s", shipped_message_id, exc)
        log.info(
            "RESULT_RETURNED message_id=%s remote_task_id=%s origin=%s "
            "task=%s route=%s — the executor's result is on its way back",
            shipped_message_id, row_remote_task_id, row_remote or "-",
            row_task_id, route,
        )
        emit_event(
            "MESSAGE_COMPLETED",
            message_id=shipped_message_id,
            recipient=recipient.id,
            route=route,
            capability=capability,
            stage=row_remote_task_id,
        )
        return True

    def _abandon_result_return(
        self, row: dict[str, Any], *, reason: str
    ) -> None:
        """Terminal bookkeeping for a result return that can never ship.

        R3-4 (Copilot-Runde 3): the correlated local relay task FAILED (the
        poll's ``failed``/``error`` status) or the relay no longer knows it
        (the error view — 404/removed). The stage scope is over, so:

        * the mirror's in-flight slot the ADMISSION reserved for this stage
          (B2, ``_inbound_policy_by_stage``) is released — the submission
          that failed must not hold the parallel cap open forever;
        * the result-return correlation is consumed — a row for a task that
          will never complete would be polled (and logged) forever;
        * one audit line names the reason and whether a slot was actually
          held (pre-restart stages ride the persisted stand without a live
          binding — see :class:`FairUse`'s R3-4 — those release nothing).

        Best-effort: a bookkeeping failure never crashes the poll loop.
        """
        row_remote = str(row.get("remote") or "")
        row_remote_task_id = str(row.get("remote_task_id") or "")
        stage_key = row_remote_task_id or str(row.get("message_id") or "")
        released = self._release_inbound_slot(stage_key)
        if self.index is not None and row_remote_task_id:
            try:
                self.index.delete_correlation(
                    row_remote_task_id,
                    remote=row_remote or None,
                )
            except Exception as exc:  # noqa: BLE001 — bookkeeping stays best-effort
                log.debug(
                    "result return abandon consume %s: %s",
                    row_remote_task_id, exc,
                )
        log.warning(
            "RESULT_RETURN_ABANDONED message_id=%s remote_task_id=%s "
            "task=%s reason=%s slot_released=%s — the task will never "
            "complete; the stage scope ended",
            row.get("message_id") or "-",
            row_remote_task_id or "-",
            str(row.get("task_id") or "") or "-",
            reason,
            "yes" if released else "no live binding",
        )

    def _refresh_result_polls(self) -> int:
        """The per-cycle poll list (R3-5 (c)): the index's OPEN result-return
        correlations.

        The poll list is rebuilt from the durable correlation table every
        inbox cycle: each open row's ``remote_task_id`` (the id this executor
        correlates on) is bound to the route the ship rides, on that route's
        transport. Consumed rows (shipped/abandoned) drop their poll id at
        the next cycle; the transports' legacy flat entries (route ``None``)
        survive untouched.

        Returns the number of transports refreshed.
        """
        if self.index is None:
            return 0
        try:
            rows = self.index.list_open_result_returns()
        except Exception as exc:  # noqa: BLE001 — a store failure must not kill the drain
            log.error("result poll refresh failed: %s", exc)
            return 0
        per_transport: dict[str, dict[str, str]] = {}
        for row in rows:
            remote = str(row.get("remote") or "")
            stage = str(row.get("remote_task_id") or "")
            if not remote or not stage:
                continue
            try:
                resolved = self._route_for_stage({"payload": {"remote": remote}})
            except Exception:  # noqa: BLE001 — config errors must not kill the cycle
                resolved = None
            if resolved is None:
                continue
            _recipient, route = resolved
            manifest = self.registry.route_for(route)
            if manifest is None:
                continue
            per_transport.setdefault(manifest.name, {})[stage] = route
        refreshed = 0
        for name, routed in per_transport.items():
            manifest = self.registry.transports.get(name)
            if manifest is None:
                continue
            transport = self._get_transport(manifest)
            if transport is None or not hasattr(transport, "pending_ids"):
                continue
            merged = {
                mid: bound
                for mid, bound in dict(transport.pending_ids).items()
                # the legacy flat form survives the index-driven rebuild
                if bound is None
            }
            merged.update(routed)
            transport.pending_ids = merged
            refreshed += 1
        return refreshed

    def _persist_shipped_result(
        self, envelope: dict[str, Any], origin: str
    ) -> None:
        """The result-store write of the shipped result (C1).

        ``_persist_unclaimed_result`` lands results the ORIGINATOR side can
        not claim; this is the EXECUTOR's own mirror of the same W7 result
        row: keyed by the result message's id (``remote_task_id`` = the
        origin's stage id, ``remote`` = the origin), pollable via
        ``GET /fed/v1/results/{id}`` — the writer the async return leg was
        missing in production.
        """
        store = self._result_store
        envelope_id = str(envelope.get("message_id") or "")
        if store is None:
            log.warning(
                "RESULT_UNSTORED message_id=%s — no result store wired; "
                "the shipped result is not mirrored locally",
                envelope_id or "-",
            )
            return
        try:
            store.set_result(
                envelope_id,
                remote_task_id=str(envelope.get("remote_task_id") or ""),
                remote=origin,
                capability=str(envelope.get("capability") or ""),
                envelope=envelope,
            )
        except Exception as exc:  # noqa: BLE001 — the store must not kill the ship
            log.error(
                "RESULT_PERSIST_FAILED message_id=%s: %s", envelope_id, exc
            )
            return
        self.results_persisted += 1
        log.info(
            "RESULT_PERSISTED message_id=%s remote_task_id=%s scope=%s — "
            "result completed locally; shipped + kept for polling "
            "(GET /fed/v1/results/%s)",
            envelope_id,
            str(envelope.get("remote_task_id") or "-"),
            origin or "-",
            envelope_id,
        )

    def _build_result_envelope(
        self,
        *,
        capability: str,
        remote_task_id: str,
        payload: dict[str, Any] | None = None,
        route: str = "",
    ) -> dict[str, Any]:
        """Build the result message of the async return leg (T-249).

        The result travels as its OWN message over the same channel the
        forward went out on: a fresh ``message_id`` (the receiver-side
        dedupe key), ``type=`` :data:`~federation.envelope.RESULT_TYPE`,
        ``direction=`` ``reply``. ``remote_task_id`` carries the
        the originator's stage id (the correlation the originator recorded at
        forward time) — a missing id cannot travel: without it the
        originator has nothing to resolve the landing against.

        ``_origin`` carries the executor's provenance: ``peer`` decides the
        reply scope on arrival (``_correlation_scope``), ``stage_id``
        mirrors the correlation id for log readability.
        """
        if not remote_task_id:
            raise ValueError(
                "remote_task_id must be non-empty — a result without its "
                "correlation id cannot be routed back by the originator"
            )
        return {
            "message_id": str(uuid.uuid4()),
            "type": RESULT_TYPE,
            "direction": "reply",
            "capability": capability,
            "remote_task_id": remote_task_id,
            "created_at": _utcnow_str(),
            "payload": dict(payload or {}),
            "route": route,
            "_origin": {
                "peer": self.fed_config.node_name,
                "stage_id": remote_task_id,
                "task_id": "",
            },
        }

    def _write_result_file(
        self, recipient: Recipient, route: str, envelope: dict[str, Any]
    ) -> str | None:
        """Write the result message into the route's transport outbox (T-249).

        The executor's return leg mirrors ``_write_forward_file`` (same
        gate, same seal-at-write-point) minus the correlation bookkeeping:
        the originator owns the correlation, the executor only ships the
        result. Returns the ``message_id`` (``None`` when the route is not
        backed by a registered transport). Raises
        :class:`~federation.errors.TaskTooLargeForRoute` when the payload
        exceeds the manifest (terminal, like the forward); a seal failure
        is never a plaintext fallback — it raises.

        B2 (Copilot #5): this write point IS the mirror task's completion —
        releasing the in-flight slot its admission reserved (the executor's
        result for the sender's stage id frees it before the write).
        """
        self._release_inbound_slot(
            str(envelope.get("remote_task_id") or "")
        )
        manifest = self.registry.route_for(route)
        if manifest is None:
            log.warning(
                "route %r has no registered transport — result not written",
                route,
            )
            return None
        _t_inbox, outbox = transport_dirs(manifest.name)[:2]
        if not outbox.is_dir():
            log.error(
                "transport %r is registered but its outbox directory is "
                "missing — re-register the transport to recreate it",
                manifest.name,
            )
            return None
        envelope["route"] = route
        message_id = envelope["message_id"]
        # Same metric as the forward (decision D-09): the serialized
        # plaintext payload, checked BEFORE the seal.
        limit = manifest.max_task_bytes
        if limit is not None:
            size = len(json.dumps(
                envelope.get("payload") or {}, sort_keys=True
            ).encode("utf-8"))
            if size > limit:
                raise TaskTooLargeForRoute(route, size, limit)
        dest = self._outbox_path(outbox, message_id)
        crypto = self._ensure_recipient_crypto(recipient)
        writable: dict[str, Any] = envelope
        if crypto is not None:
            try:
                writable = envelope_seal(crypto, envelope, route=route)
            except Exception as exc:
                log.error(
                    "result seal failed for %s (route %s, recipient %s): %s "
                    "— refusing to write it in plaintext",
                    message_id, route, recipient.id, exc,
                )
                raise
        atomic_write_json(dest, writable)
        lc = Lifecycle(message_id=message_id, state=MessageState.CREATED)
        try:
            self.lifecycle.register(lc)
            emit_event(
                "MESSAGE_CREATED",
                message_id=message_id,
                recipient=recipient.id,
                route=route,
                capability=envelope["capability"],
                stage=str((envelope.get("_origin") or {}).get("stage_id") or ""),
            )
            lc.queued()
        except ValueError:
            lc = self.lifecycle.get(message_id)
            if lc is not None:
                try:
                    lc.queued()
                except Exception:  # noqa: BLE001
                    pass
        # T-249: mirror the result message's metadata into the index. No
        # correlation: the result message is not a forward the originator
        # completes by — the ORIGINATOR's correlation already exists there.
        if self.index is not None:
            try:
                self.index.insert(
                    message_id,
                    state=MessageState.QUEUED,
                    type=RESULT_TYPE,
                    remote=recipient.id,
                    capability=envelope.get("capability"),
                    remote_task_id=envelope.get("remote_task_id"),
                    created_at=envelope.get("created_at"),
                )
                self.index.update_state(message_id, MessageState.QUEUED)
            except Exception as exc:  # noqa: BLE001 — index must not break the flow
                log.warning("index insert failed for %s: %s", message_id, exc)
        self.results_sent += 1
        log.info(
            "MESSAGE_CREATED message_id=%s recipient=%s route=%s capability=%s "
            "type=result (async return leg, stage=%s)",
            message_id, recipient.id, route, envelope["capability"],
            str((envelope.get("_origin") or {}).get("stage_id") or ""),
        )
        return message_id

    def _build_forward_envelope(
        self,
        stage: dict[str, Any],
        *,
        capability_override: str | None = None,
    ) -> dict[str, Any]:
        """Build a plaintext forward envelope for a claimed stage.

        ``remote_task_id`` carries OUR ``stage_id`` so the remote's reply can
        correlate back to this stage (see ``_process_inbox_file``).

        ``capability_override`` (T-117): when the claimed capability was
        namespaced and resolved to its cluster's recipient, the envelope
        names the REMOTE's verbatim capability — the namespace is the
        importer's local view; on the wire between clusters a capability
        travels under its offering side's unprefixed name.

        T-109: the stage payload may name a ``route``
        (``<transport>~<recipient>``); it is lifted into top-level
        ``"route"`` and stripped from the payload (D-05) so the key does not
        leak into the remote's re-submitted task, where it could seed a
        re-forward loop on a third node. Absent value → ``""``.
        """
        stage_id = str(stage.get("stage_id") or "")
        task_id = str(stage.get("task_id") or "")
        capability = str(
            capability_override if capability_override
            else stage.get("capability") or ""
        )
        payload = dict(stage.get("payload") or {})
        route = str(payload.pop("route", "") or "")
        # If the payload already carries the remote task id (a re-forward),
        # keep it; otherwise it is the originating stage's id.
        remote_task_id = str(payload.get("remote_task_id") or stage_id)
        return {
            "message_id": str(uuid.uuid4()),
            "type": "task",
            "direction": "forward",
            "capability": capability,
            "remote_task_id": remote_task_id,
            "created_at": _utcnow_str(),
            "payload": payload,
            # The route names the transport and the recipient address on it.
            "route": route,
            # Provenance for the remote's inbox processor.
            "_origin": {
                "peer": self.fed_config.node_name,
                "stage_id": stage_id,
                "task_id": task_id,
            },
        }

    def _write_forward_file(
        self, recipient: Recipient, route: str, stage: dict[str, Any]
    ) -> str | None:
        """Write a forward envelope into the route's transport outbox.

        Returns ``message_id``, or ``None`` if the route is not backed by a
        registered transport (manifest gate). Raises
        :class:`~federation.errors.TaskTooLargeForRoute` when the stage
        exceeds the transport manifest's ``max_task_bytes`` — the caller
        treats that as **terminal** (the stage is dropped, never re-queued).

        T-103: when an index is wired, the outbox file is written to the
        hash-partitioned path
        ``<root>/outbox/<transport>/<SHA256(message_id)[:2]>/<id>.json``
        and a metadata row is inserted into the index (attributed to the
        recipient scope).
        """
        manifest = self.registry.route_for(route)
        if manifest is None:
            log.warning(
                "route %r has no registered transport — stage not written", route
            )
            return None
        _t_inbox, outbox = transport_dirs(manifest.name)[:2]
        if not outbox.is_dir():
            # The manifest exists but the tree was removed out-of-band — the
            # registry owns directory creation; refuse rather than recreate.
            log.error(
                "transport %r is registered but its outbox directory is "
                "missing — re-register the transport to recreate it",
                manifest.name,
            )
            return None
        envelope = self._build_forward_envelope(
            stage,
            capability_override=self._forward_capability(stage, recipient),
        )
        # T-118: the resolved route is THE address of this message. When the
        # stage payload carried no explicit route, the envelope still names
        # the chosen one (from the recipient's routes).
        envelope["route"] = route
        message_id = envelope["message_id"]
        stage_id = envelope["_origin"]["stage_id"]
        task_id = envelope["_origin"]["task_id"]
        # T-109 (re-confirmed by T-118): enforce the transport's declared
        # task-size limit BEFORE the task is routed. The ceiling is a
        # manifest property — never the crypto layer's. Metric = serialized
        # plaintext payload (decision D-09).
        limit = manifest.max_task_bytes
        if limit is not None:
            size = len(json.dumps(
                envelope.get("payload") or {}, sort_keys=True
            ).encode("utf-8"))
            if size > limit:
                raise TaskTooLargeForRoute(route, size, limit)
        dest = self._outbox_path(outbox, message_id)
        # T-111 (M2): the envelope is sealed at the Outbox write point —
        # the file on disk is sealed BEFORE the transport touches it. When
        # the recipient has no crypto resolved (legacy keyless pairing),
        # the plaintext write stays (the handshake pins the key). The
        # bookkeeping below reads the PLAINTEXT envelope (the sealed
        # container only mirrors the routing fields).
        crypto = self._ensure_recipient_crypto(recipient)
        writable: dict[str, Any] = envelope
        if crypto is not None:
            try:
                writable = envelope_seal(crypto, envelope, route=route)
            except Exception as exc:
                log.error(
                    "envelope seal failed for %s (route %s, recipient %s): %s "
                    "— refusing to write it in plaintext",
                    message_id, route, recipient.id, exc,
                )
                raise
        atomic_write_json(dest, writable)
        # Register + advance the lifecycle tracker.
        lc = Lifecycle(message_id=message_id, state=MessageState.CREATED)
        try:
            self.lifecycle.register(lc)
            emit_event(
                "MESSAGE_CREATED",
                message_id=message_id,
                recipient=recipient.id,
                route=route,
                capability=envelope["capability"],
                stage=stage_id,
            )
            lc.queued()
        except ValueError:
            # Already registered (rare re-entrance) — fetch + re-queue.
            lc = self.lifecycle.get(message_id)
            if lc is not None:
                try:
                    lc.queued()
                except Exception:  # noqa: BLE001
                    pass
        # T-103: mirror metadata into the index (state QUEUED). Idempotent
        # insert (INSERT OR IGNORE); update_state advances if it existed.
        if self.index is not None:
            try:
                self.index.insert(
                    message_id,
                    state=MessageState.QUEUED,
                    type=envelope.get("type"),
                    remote=recipient.id,
                    capability=envelope.get("capability"),
                    remote_task_id=envelope.get("remote_task_id"),
                    schema_hash=envelope.get("schema_hash"),
                    created_at=envelope.get("created_at"),
                )
                self.index.update_state(message_id, MessageState.QUEUED)
            except Exception as exc:  # noqa: BLE001 — index must not crash the flow
                log.warning("index insert failed for %s: %s", message_id, exc)
            # Record the correlation durably (T-110). The reply carries only
            # the remote_task_id (our stage_id) — without this, a reply that
            # arrives after a restart could not be routed back to the local
            # task. The in-memory map below stays as a cache.
            try:
                self.index.set_correlation(
                    message_id,
                    task_id=task_id,
                    stage_id=stage_id,
                    remote_task_id=str(envelope.get("remote_task_id") or stage_id),
                    remote=recipient.id,
                )
            except Exception as exc:  # noqa: BLE001 — index must not break the forward
                log.warning("index set_correlation failed for %s: %s", message_id, exc)
        # Record correlation so the reply can complete our stage.
        if stage_id:
            with self._lock:
                self._forwarded_stages.setdefault(recipient.id, {})[
                    stage_id
                ] = task_id
                self._in_flight[FEDERATION_CAP] = (
                    self._in_flight.get(FEDERATION_CAP, 0) + 1
                )
        log.info(
            "MESSAGE_CREATED message_id=%s recipient=%s route=%s capability=%s stage=%s",
            message_id, recipient.id, route, envelope["capability"], stage_id,
        )
        return message_id

    def _outbox_path(self, outbox: Path, message_id: str) -> Path:
        """Return the outbox file path for ``message_id``.

        T-103: hash-partitioned when an index is wired (so reads/writes/
        archival all use the partitioned layout); flat (legacy) otherwise so
        existing tests/transport paths keep working unchanged.
        """
        if self.index is not None:
            ensure_partition_dir(outbox, message_id)
            return _partition_path(outbox, message_id)
        return outbox / f"{message_id}.json"

    def _claim_and_forward(self, capability: str) -> None:
        """Claim one stage for ``capability`` and route it to a recipient.

        Pure-ish (only touches the relay client + filesystem); safe to call
        from a test without threads. On a 204 (``claim`` returns ``None``) it
        is a no-op.

        T-116 Grant-Gate: a namespaced capability is only claimed when its
        imported instance is granted (Grant-Key = (cluster, capability)); a
        strict offer that does not name this cluster blocks the claim — no
        silent import. The fair-use gate consults the grant's limits; the
        minute-rate axis queues with a Frist (T-120) instead of failing the
        claim, the daily budget rejects hard.
        """
        key_cluster, cap_key, grant, granted = self._claim_grant_view(capability)
        if not granted:
            log.warning(
                "GRANT_MISSING cluster=%s capability=%s — the mirrored "
                "offer does not grant this cluster; import (claim) stays "
                "blocked",
                key_cluster, cap_key,
            )
            return
        # Fair-use gate (T-099 + T-119/T-120): the grant's limits decide.
        policy = self.fairuse.for_cap(
            key_cluster, cap_key,
            limits=(grant.limits_dict() if grant is not None else None),
        )
        if policy is not None:
            block = policy.block_reason()
            if block == "rate":
                # DEC 2026-10-22/23: the pacing limit → the demand waits in
                # the bounded queue with a Frist; the stage stays with the
                # relay (the relay is its queue) until the budget fits.
                self.limit_queue.hold((key_cluster, cap_key))
                return
            if block is not None:
                log.info(
                    "FAIRUSE_SKIP capability=%s cluster=%s reason=%s — "
                    "cap exhausted",
                    cap_key, key_cluster or "-", block,
                )
                return
        try:
            stage = self.client.claim(capability)
        except Exception as exc:  # noqa: BLE001 — never crash the claim loop
            log.error("claim %s failed: %s", capability, exc)
            return
        if stage is None:
            return
        # Reserve the fair-use credit only after a successful claim. If the
        # reservation fails (e.g. raced between the gate and the claim), the
        # stage is left claimed-but-unforwarded and no credit is consumed.
        # This is conservative — a re-run will re-claim later.
        stage_id = str(stage.get("stage_id") or "")
        if policy is not None:
            ok, reason = policy.claim_reasoned()
            if not ok:
                if reason == "rate":
                    # the pacing limit: hold the demand with a Frist
                    self.limit_queue.hold((key_cluster, cap_key))
                log.warning(
                    "FAIRUSE_RACE capability=%s — stage claimed but slot "
                    "denied (%s); leaving stage claimed (will be retried by "
                    "scheduler)",
                    capability, reason,
                )
                return
            # the release binding: the reply completes the credit by stage id
            self._forward_policy_by_stage[stage_id] = policy
        resolved = self._route_for_stage(stage)
        if resolved is None:
            log.warning(
                "claimed stage %s for %s but no routable recipient — leaving claimed",
                stage.get("stage_id"), capability,
            )
            # We consumed a fair-use credit for nothing — release it.
            self._release_forward_policy(stage_id, policy)
            return
        recipient, route = resolved
        try:
            message_id = self._write_forward_file(recipient, route, stage)
        except TaskTooLargeForRoute as exc:
            # T-118 (T-109 D-08): the stage is dropped (terminal) — the
            # claim thread must NOT die, and the oversize stage is not
            # re-queued (retrying the same payload cannot succeed).
            log.error("task too large for route — dropping (terminal): %s", exc)
            message_id = None
        except OSError as exc:
            # I/O failure (full disk, vanished transport dir) — the stage
            # stays claimed; the scheduler may hand it out again later.
            log.error("forward write failed for route %s: %s", route, exc)
            message_id = None
        if message_id is not None:
            self.tasks_forwarded += 1
            self.limit_queue.resolve((key_cluster, cap_key))
            log.info(
                "forwarded stage %s → recipient %s via route %s (message_id=%s)",
                stage.get("stage_id"), recipient.id, route, message_id,
            )
        else:
            # Forward failed (unroutable mid-write) — release the credit.
            self._release_forward_policy(stage_id, policy)

    def _release_forward_policy(
        self, stage_id: str, policy: FairUse | None
    ) -> None:
        """Release the credit a claimed stage reserved (by stage id).

        Also drops the reply-side release binding — a stage that never
        shipped completes no credit.
        """
        if policy is not None:
            policy.release()
        if stage_id:
            self._forward_policy_by_stage.pop(stage_id, None)

    def _catalog_index(self) -> MetadataIndex | None:
        """The node-level catalog store (the T-114 exchange mirror)."""
        return self.exchange.index if self.exchange is not None else None

    def _claim_grant_view(
        self, capability: str
    ) -> tuple[str, str, Grant | None, bool]:
        """Resolve the grant view of a claimed capability name.

        Returns ``(key_cluster, capability_key, grant, granted)``:

        * a local (un-namespaced) capability → the legacy un-scoped key
          (cluster ``""``), no grant (defaults), granted;
        * a namespaced instance whose offer carries no grant fields →
          legacy mode (compat, warned at import), granted;
        * a strict grant naming this cluster → granted (with its limits);
        * a strict grant naming someone else → ``granted=False`` (the
          claim is blocked — no silent import).

        ``grant`` is the parsed :class:`~federation.fairuse.Grant` (or
        ``None`` when no catalog/grant information exists).
        """
        ns = split_namespaced(capability)
        if ns is None:
            return "", capability, None, True
        cluster, raw = ns
        catalog = self._catalog_index()
        if catalog is None:
            # No capability exchange wired — no grant information exists;
            # legacy behaviour (defaults, no grant gate).
            return cluster, raw, None, True
        try:
            rows = catalog.remote_offers(cluster)
        except Exception as exc:  # noqa: BLE001 — a store failure never blocks a claim
            log.warning("remote_offers read failed for %s: %s", cluster, exc)
            return cluster, raw, None, True
        entry: dict[str, Any] | None = None
        for row in rows:
            if str(row.get("capability") or "") == raw:
                blob = row.get("offer")
                entry = blob if isinstance(blob, dict) else None
                break
        if entry is None:
            # Nothing mirrored for the instance (yet) — an import lag is
            # NOT a grant violation; legacy-claim it (defaults).
            return cluster, raw, None, True
        grant = parse_grant(entry, capability=raw)
        if grant is None:
            return cluster, raw, None, True
        if grant.strict and not grant.grants_to(self.fed_config.node_name):
            return cluster, raw, grant, False
        return cluster, raw, grant, True

    def _mirror_capability(self, capability: str) -> str:
        """The raw mirror name of an inbound capability (T-117).

        The namespace is the importer's view: an inbound task that names
        OUR instance in its namespaced form
        (``federation:<our-node>:<cap>``) resolves to the raw name the
        offer carries; a foreign instance's namespace stays verbatim (it
        is not our capability and the expose gate rejects it).
        """
        ns = split_namespaced(capability)
        if ns is None:
            return capability
        prefix_cluster, raw = ns
        if prefix_cluster == self.fed_config.node_name:
            return raw
        return capability

    def _local_offer_entry(
        self, capability: str
    ) -> tuple[dict[str, Any] | None, Grant | None]:
        """Our own offer entry (+ its parsed grant) for ``capability``.

        The mirror-side lookup of exactly what the exchange carried out: the
        capability description in our own ``federation.offer`` (T-118
        manifest shape, the per-entry ``fed`` flag is the Expose decision,
        DEC 2026-12-12). ``capability`` is the raw (already mirror-resolved)
        name — the caller resolves a namespaced inbound name via
        :meth:`_mirror_capability` first.

        Returns ``(None, None)`` when the capability has no offer entry.
        """
        for entry in self.fed_config.offer:
            if not isinstance(entry, dict):
                continue
            if MetadataIndex._offer_capability(entry) != capability:
                continue
            return entry, parse_grant(entry, capability=capability)
        return None, None

    def _inbound_fairuse_gate(
        self,
        drain_scope: str | None,
        resolved_scope: str | None,
        envelope: dict[str, Any],
        capability: str,
        path: Path,
    ) -> str | None:
        """The mirror-side grant/limit gate for an inbound task (T-120).

        The sender is attributed by the channel's provenance; our own
        offer entry's grant fields decide (the same fields the exchange
        carried out). A strict grant naming another cluster is a
        violation → the task is rejected. The T-119 axes apply: the daily
        budget rejects hard, the rate (and the parallel cap) hold the
        task in the bounded queue with a Frist.

        Returns ``None`` when the task may pass, ``"held"`` when the
        message id was queued, ``"skipped"`` when the task is done with
        (rejected on the grant or the bounds).
        """
        if self.fairuse is None:
            return None
        sender = resolved_scope or drain_scope or ""
        mirror_cap = self._mirror_capability(capability)
        offer_entry, grant = self._local_offer_entry(mirror_cap)
        # B1 (Copilot #5): the Expose ∩ Grant gate. A capability that is
        # not fed-exposed in our own ``federation.offer`` is private — the
        # default-budget fallback must never make it reachable. The entry's
        # ``fed: true`` flag IS the exposure decision (T-116, DEC 2026-12-12:
        # "offer[].fed: true"): absent/falsy = local-only, rejected here
        # before any policy is created or budget ticked.
        message_id = str(envelope.get("message_id") or "")
        if offer_entry is None or not offer_entry.get("fed"):
            log.info(
                "FAIRUSE_REJECTED capability=%s sender=%s reason=not-offered "
                "— the capability has no ``fed: true`` offer entry; the "
                "task is rejected (private/local-only)",
                capability, sender or "-",
            )
            emit_event(
                "MESSAGE_REJECTED",
                message_id=message_id,
                reason="not-offered",
            )
            self._discard_inbox_file(path)
            return "skipped"
        if sender and grant is not None and grant.strict and not grant.grants_to(sender):
            log.warning(
                "FAIRUSE_GRANT_VIOLATION capability=%s sender=%s target=%s — "
                "the capability is granted to %r; the task is rejected",
                capability, sender, grant.target, grant.target,
            )
            self._discard_inbox_file(path)
            return "skipped"
        policy = self.fairuse.for_cap(
            sender, mirror_cap,
            limits=(grant.limits_dict() if grant is not None else None),
        )
        if policy is None:
            return None
        stage_key = str(envelope.get("remote_task_id") or "") or message_id
        key = (sender, mirror_cap)
        block = policy.block_reason()
        if block == "daily":
            # hard budget → reject (the DEC: no queue for the day's end)
            log.info(
                "FAIRUSE_REJECTED capability=%s sender=%s reason=daily — "
                "the daily budget is exhausted (hard cap, no queue)",
                mirror_cap, sender or "-",
            )
            self._discard_inbox_file(path)
            return "skipped"
        if block is None:
            # B2 (Copilot #5): admission reserves an in-flight slot NOW —
            # ``claim_reasoned`` takes the parallel slot AND credits both
            # budget windows atomically. The slot is held until the mirror
            # task completes (its result ships on the T-249 return leg,
            # ``_release_inbound_slot``) or the submission failed; at the
            # parallel cap the task is queued below — no silent-through
            # (the old bump-and-pass admitted over the cap, counters only).
            ok, race = policy.claim_reasoned()
            if ok:
                self._inbound_policy_by_stage[stage_key] = policy
                return None
            # raced into exhaustion after the check — the same DEC
            # semantics decide the overrun action per axis
            block = race
        # rate (or a raced parallel miss) → hold the task in the bounded
        # queue with a Frist — the cap is enforced inbound, not only on
        # the outbound claim loop
        verdict = self.limit_queue.hold(
            key, entry_id=message_id,
            detail={"path": str(path), "scope": drain_scope},
        )
        if verdict == "overflow":
            log.warning(
                "FAIRUSE_REJECTED capability=%s sender=%s reason=queue-overflow "
                "queue_key=%s — the bounded queue is at capacity; the task "
                "is rejected",
                mirror_cap, sender or "-", LimitQueue.format_key(key),
            )
            self._discard_inbox_file(path)
            return "skipped"
        if block == "parallel":
            log.debug(
                "FAIRUSE_HELD capability=%s sender=%s — the parallel cap is "
                "reached; the task waits for a slot to free (bounded queue)",
                mirror_cap, sender,
            )
        self._fair_held[message_id] = {
            "key": key, "path": str(path), "scope": drain_scope,
        }
        return "held"

    def _discard_inbox_file(self, path: Path) -> None:
        """Remove a rejected inbound task file (best effort).

        R3-2: the removal follows a CONSUMED decision — the processed
        marker precedes the unlink and is cleared only on success.
        """
        mark_inbox_file_processed(path)
        try:
            path.unlink()
        except OSError as exc:
            log.warning("could not remove inbox file %s: %s", path, exc)
        else:
            clear_inbox_file_processed(path)

    def _release_inbound_slot(self, stage_key: str) -> bool:
        """Release the mirror-leg slot a submission's admission took (B2).

        ``stage_key`` is the sender's ``remote_task_id`` (their stage
        correlation id, message-id fallback — the key the admission bound
        the policy under). The completion legs call this: the T-249 return
        leg at the result write point (the executor's completion), and the
        submission-failure path. A stale (pre-rebuild) reference releases
        the rebuilt policy (B3 — the reservation travels with the grant
        key). Returns ``True`` when a slot was actually released.
        """
        if not stage_key:
            return False
        policy = self._inbound_policy_by_stage.pop(stage_key, None)
        if policy is None:
            return False
        policy.release()
        return True

    def _fairuse_queue_sweep(self) -> int:
        """Maintenance pass over the hold queue (the Frist + re-tries).

        Expired entries (past the Frist) are dropped with a structured
        log and their task file removed — never a silent drop. Surviving
        held tasks are re-evaluated: when the budget fits they are
        submitted, otherwise they keep their hold (one entry, one Frist).
        Returns the number of queue entries that changed state.
        """
        expired = self.limit_queue.expire()
        for entry in expired:
            message_id = str(entry["entry_id"])
            detail = self._fair_held.pop(message_id, None)
            if detail is None:
                # an outbound demand entry — the stage stayed with the
                # relay; nothing else to clean up
                continue
            path = Path(detail["path"])
            if path.is_file():
                # R3-2: the Frist expiration IS a consumed decision — mark
                # before the unlink so a failed remove stays shed-eligible
                mark_inbox_file_processed(path)
                try:
                    path.unlink()
                except OSError as exc:
                    log.warning(
                        "could not remove expired task file %s: %s", path, exc,
                    )
                else:
                    clear_inbox_file_processed(path)
            log.info(
                "FAIRUSE_QUEUE_EXPIRED message_id=%s queue_key=%s — the "
                "task file was dropped after the Frist (structured reject)",
                message_id, LimitQueue.format_key(detail["key"]),
            )
        changed = len(expired)
        for message_id, detail in list(self._fair_held.items()):
            path = Path(detail["path"])
            if not path.is_file():
                self._fair_held.pop(message_id, None)
                continue
            action = self._process_inbox_file(
                detail["scope"], path, allow_held=True
            )
            if action == "held":
                changed += 1
                continue
            # resolved (submitted), rejected, duplicate or skipped — the
            # file is consumed either way; clear the hold
            self._fair_held.pop(message_id, None)
            if action == "submitted":
                self.limit_queue.resolve(detail["key"], entry_id=message_id)
            changed += 1
        return changed

    def _decrypt_inbox_file(self, scope: str, raw: dict[str, Any]) -> dict[str, Any] | None:
        """Decrypt an inbox file body if it is a ciphertext envelope.

        The listener writes plaintext envelopes to disk (after decrypting
        inbound POSTs), so in the normal path this is a no-op. However, a
        daemon may also pick up files placed by other means (e.g. a mail
        transport drops a ciphertext envelope). When a Crypto is
        configured for the scope (sender or recipient), decrypt it here.

        T-111: sealed (v1 AND v2) envelopes are both handled — a v2-shaped
        body needs a v2-capable handle (V2Crypto: the node's static key +
        the sender's pinned signing key); a v1-shaped body is dual-read
        with a warning during the transition (and skipped entirely when
        ``envelope_v2_only`` is enforced).

        Returns the plaintext envelope dict, or ``None`` on decrypt
        failure (the caller skips the file). When the body is already
        plaintext, it is returned unchanged.
        """
        if not isinstance(raw, dict):
            return None
        if _is_v2_envelope(raw):
            crypto = self._cryptos.get(scope)
            if not isinstance(crypto, V2Crypto):
                # A4 (Copilot review round 2): a SHARED-transport sealed
                # file cannot name its scope — the ``_origin`` it would
                # correlate on is ENCRYPTED, so the scope resolves empty
                # and the per-recipient map cannot hit. The wire's clear
                # ``sender_fp`` names the sender's signing fingerprint:
                # pick the RECEIVER handle from the listener-side handles
                # (one per attached pairing, same source as the daemon
                # entry builds them — A4 architecture, ``self
                # ._receiver_handles``). Still no handle → the caller
                # keeps the file (in-flight work, never a delete).
                receiver = self._receiver_handles.get(
                    str(raw.get("sender_fp") or "")
                )
                if not isinstance(receiver, V2Crypto):
                    log.error(
                        "INBOX_SEALED_NO_HANDLE sender_fp=%s scope=%s — no "
                        "v2 receiver handle for this sender (the pairing "
                        "may still attach); the file stays for a retry",
                        str(raw.get("sender_fp") or "-"),
                        scope or "-",
                    )
                    return None
                crypto = receiver
            try:
                inner, header = envelope_open(crypto, raw)
            except CryptoError as e:
                log.error("inbox v2 decrypt failed for scope %s: %s", scope, e)
                return None
            # D1 (Copilot-Runde 2): the same verified-fingerprint attribute
            # the listener stamps on _self delivery rides the daemon-side
            # transport-inbox decrypt too — the seal was verified against
            # the pinned handle, so header["sender_fp"] is the VERIFIED
            # sender (D1's attribution gate consumes it).
            inner["_sender_fp"] = str(header.get("sender_fp") or "")
            emit_event("MESSAGE_DECRYPTED", message_id=header["message_id"])
            return inner
        if "ciphertext" not in raw or "nonce" not in raw:
            return raw  # plaintext path
        if self.fed_config.envelope_v2_only:
            log.warning(
                "inbox file is a legacy v:1 envelope and this node enforces "
                "v2-only — skipping (scope %s)",
                scope or "-",
            )
            return None
        crypto = self._cryptos.get(scope)
        if crypto is None:
            # File looks encrypted but we have no key for this scope — skip.
            log.warning(
                "inbox file is ciphertext but no crypto for scope %s — skipping",
                scope or "-",
            )
            return None
        if isinstance(crypto, V2Crypto):
            log.warning(
                "inbox file is a legacy v:1 envelope but scope %s only has a "
                "v2 handle — skipping (legacy keys are no longer configured)",
                scope or "-",
            )
            return None
        try:
            inner, header = envelope_open(crypto, raw)
        except CryptoError as e:
            log.error("inbox decrypt failed for scope %s: %s", scope, e)
            return None
        # D1 (Copilot-Runde 2): the v1 dual-read also carries the verified
        # sender fingerprint (the seal proves the static key, the clear
        # header names it — checked against the pinned handle at open).
        inner["_sender_fp"] = str(header.get("sender_fp") or "")
        log.warning(
            "ENVELOPE_V1_DUAL_READ message_id=%s — legacy static-crypto_box "
            "envelope accepted during the T-111 transition (no forward "
            "secrecy, unsigned meta)",
            header["message_id"],
        )
        emit_event("MESSAGE_DECRYPTED", message_id=header["message_id"])
        return inner

    def _sealed_without_receiver(self, raw: dict[str, Any], scope: str) -> bool:
        """A4: the body is a sealed v2 envelope with NO usable receiver
        handle — in-flight work the drain must keep (the pairing may
        attach later). A genuine handle that FAILED to decrypt is not
        pending (tampered/mismatched); the caller deletes those."""
        if not _is_v2_envelope(raw):
            return False
        if isinstance(self._cryptos.get(scope), V2Crypto):
            return False  # a real handle existed: the decrypt miss is final
        return not isinstance(
            self._receiver_handles.get(str(raw.get("sender_fp") or "")),
            V2Crypto,
        )

    def _note_sealed_no_handle(self, path: Path) -> None:
        """A4: count one more missed drain cycle for this sealed file.

        Below the threshold: ERROR-log the pending work and keep the file.
        At the threshold: atomic-move it into
        ``<federation_root>/<QUARANTINE_DIR_NAME>/`` — kept for the
        operator, never deleted. Bookkeeping resets when the file leaves
        the inbox (consumed or moved)."""
        key = str(path)
        try:
            hits = self._sealed_retries.get(key, 0) + 1
            self._sealed_retries[key] = hits
        except Exception:  # noqa: BLE001 — bookkeeping must never kill the drain
            log.error("INBOX_SEALED_NO_HANDLE file=%s (retained)", path)
            return
        if not path.exists():
            # consumed between cycles — the pending state is irrelevant
            self._sealed_retries.pop(key, None)
            return
        if hits < SEALED_QUARANTINE_CYCLES:
            log.error(
                "INBOX_SEALED_NO_HANDLE file=%s cycles=%d/%d — the receiver "
                "handle for the sender is missing; the sealed file stays "
                "for a retry (quarantine after %d cycles)",
                path, hits, SEALED_QUARANTINE_CYCLES, SEALED_QUARANTINE_CYCLES,
            )
            return
        quarantine = federation_root() / QUARANTINE_DIR_NAME
        try:
            quarantine.mkdir(parents=True, exist_ok=True)
            target = quarantine / path.name
            suffix = 0
            while target.exists():
                suffix += 1
                target = quarantine / f"{path.stem}.{suffix}{path.suffix}"
            os.replace(path, target)
        except OSError as exc:
            log.error(
                "INBOX_QUARANTINE_MOVE_FAILED file=%s: %s — retained in place",
                path, exc,
            )
            return
        self._sealed_retries.pop(key, None)
        log.error(
            "INBOX_QUARANTINED file=%s → %s after %d un-decryptable cycles "
            "— moved, never deleted (the receiver handle may still arrive)",
            path, target, SEALED_QUARANTINE_CYCLES,
        )

    def _process_inbox_file(
        self, drain_scope: str | None, path: Path, *, allow_held: bool = False
    ) -> str | None:
        """Process a single inbox file. Returns the action taken or ``None``.

        Actions: ``"submitted"`` (forward → local task), ``"completed"``
        (reply → complete our stage), ``"persisted"`` (result with no open
        stage → kept in the results store for polling, T-249),
        ``"duplicate"`` (replay), ``"held"`` (queued: the fair-use budget
        exhausted — the file stays until the sweep resolves or the Frist
        expires it), ``"skipped"``.

        ``drain_scope`` is the attribute the channel gives us: the recipient
        id for the legacy per-recipient dirs, ``"_self"`` for the listener
        inbox, ``None`` for a shared transport inbox. The correlation scope
        is resolved per message via :meth:`_correlation_scope`.

        T-102: replay dedupe uses the TTL-pruned :class:`ReplayGuard`.
        Encrypted inbox files are decrypted via :meth:`_decrypt_inbox_file`
        when a Crypto is configured for the resolved scope.
        ``allow_held=True`` is the fair-use sweep's retry leg: the held
        check is bypassed (the file is being re-evaluated), the replay
        guard stays skipped for the already-registered message.
        """
        raw = _read_json(path)
        if raw is None:
            # R3-2: a decided-unreadable file carries its marker — the
            # inbox rotation may reclaim it at the next overflow (the file
            # itself is kept: every inbound writers' body arrives atomically,
            # so unreadable here means unreadable to any pass).
            mark_inbox_file_processed(path)
            return "skipped"
        message_id_probe = (
            str(raw.get("message_id") or "") if isinstance(raw, dict) else ""
        )
        # T-116/T-120: a held (queued) task file stays in the inbox until the
        # budget fits or the Frist expires; the drain skips it, the sweep
        # re-evaluates it (``allow_held``).
        if message_id_probe and message_id_probe in self._fair_held and not allow_held:
            return "held"
        retry_held = allow_held and message_id_probe in self._fair_held
        scope = self._correlation_scope(drain_scope, raw if isinstance(raw, dict) else {})
        envelope = self._decrypt_inbox_file(scope, raw)
        if envelope is None:
            # A4 (Copilot review round 2): a SEALED v2 body whose receiver
            # handle is still missing is in-flight work — the pairing may
            # attach on a later boot. Keep the file and count the missed
            # cycles; only after SEALED_QUARANTINE_CYCLES it moves to the
            # quarantine directory (kept, never deleted). Every other
            # decrypt miss keeps the delete semantics (a tampered body has
            # a handle and is a genuine failure).
            if isinstance(raw, dict) and self._sealed_without_receiver(raw, scope):
                self._note_sealed_no_handle(path)
                self._fair_held.pop(message_id_probe, None)
                return "skipped"
            # a genuinely undecryptable body: decided junk (R3-2 marker)
            mark_inbox_file_processed(path, message_id=message_id_probe)
            try:
                path.unlink()
            except OSError:
                pass
            else:
                clear_inbox_file_processed(path)
            self._fair_held.pop(message_id_probe, None)
            return "skipped"
        message_id = str(envelope.get("message_id") or "")
        if not message_id:
            log.warning("inbox file %s has no message_id — skipping", path.name)
            # R3-2: decided-undeliverable (an id the guard can never claim)
            mark_inbox_file_processed(path)
            return "skipped"
        # Replay dedupe (T-102: TTL-pruned ReplayGuard). T-103 adds a durable
        # ``mark_processed`` flag as a crash-recoverable second layer.
        # A held-then-retried message consumed its guard slot on the first
        # pass — the retry must not fall through as a duplicate.
        if not retry_held and not self.replay_guard.check_and_add(message_id):
            log.info("duplicate message_id=%s — ignoring", message_id)
            # R3-2: the file was already replayed once — decided work the
            # rotation may reclaim when its unlink below fails
            mark_inbox_file_processed(path, message_id=message_id)
            try:
                path.unlink()
            except OSError:
                pass
            else:
                clear_inbox_file_processed(path)
            self._fair_held.pop(message_id, None)
            return "duplicate"

        direction = str(envelope.get("direction") or "")
        etype = str(envelope.get("type") or "")
        capability = str(envelope.get("capability") or "")
        payload = envelope.get("payload") or {}
        # F-02: the scope correlations are resolved against (see
        # :meth:`_correlation_scope`).
        resolved_scope = scope

        # T-103: index the incoming message (receiver side). ``mark_processed``
        # is set after the action succeeds; here we insert the metadata row.
        # ``remote_task_id`` is stored only for forward/task messages — a
        # reply's ``remote_task_id`` is the *sender's* stage correlation id,
        # and indexing it would shadow the forward message's row in
        # ``get_by_remote_task_id`` (used to advance the forward to COMPLETED).
        if self.index is not None:
            is_task = direction == "forward" or etype == "task"
            try:
                self.index.insert(
                    message_id,
                    state=MessageState.CREATED,
                    type=etype or None,
                    remote=resolved_scope or drain_scope or "",
                    capability=capability or None,
                    remote_task_id=(
                        str(envelope.get("remote_task_id") or "")
                        or None
                    ) if is_task else None,
                    schema_hash=envelope.get("schema_hash"),
                    created_at=envelope.get("created_at"),
                )
            except Exception as exc:  # noqa: BLE001
                log.debug("index insert (inbox) failed for %s: %s", message_id, exc)

        if etype == HANDSHAKE_TYPE:
            # T-113: a hello goes through the pairing gate — never the task
            # paths, never key pinning without the relay's approval.
            if self.pairing is None:
                log.info(
                    "hello message_id=%s ignored: the pairing gate is not "
                    "wired (no pairing manager) — skipping",
                    message_id,
                )
                action = "skipped"
            else:
                try:
                    action = self.pairing.process_hello(envelope)
                except Exception as exc:  # noqa: BLE001 — a bad hello must not kill the drain
                    log.error(
                        "hello processing failed for message_id=%s: %s",
                        message_id, exc,
                    )
                    action = "skipped"
                if self.index is not None:
                    try:
                        self.index.mark_processed(message_id)
                    except Exception as exc:  # noqa: BLE001
                        log.debug("index mark_processed %s: %s", message_id, exc)
        elif etype == EXCHANGE_TYPE or direction == EXCHANGE_TYPE:
            # T-114: a capability-exchange heartbeat — same channel as the
            # tasks, same decrypt/dedupe machinery, but never the task paths.
            if self.exchange is None:
                log.info(
                    "exchange message_id=%s ignored: the capability exchange "
                    "is not wired (no exchange manager) — skipping",
                    message_id,
                )
                action = "skipped"
            else:
                try:
                    action = self.exchange.process_exchange(envelope)
                    if action == "exchange":
                        self.exchanges_received += 1
                    elif action == "duplicate":
                        self.exchanges_received += 1
                        self.exchanges_deduped += 1
                except Exception as exc:  # noqa: BLE001 — a bad exchange must not kill the drain
                    log.error(
                        "exchange processing failed for message_id=%s: %s",
                        message_id, exc,
                    )
                    action = "skipped"
                if self.index is not None:
                    try:
                        self.index.mark_processed(message_id)
                    except Exception as exc:  # noqa: BLE001
                        log.debug("index mark_processed %s: %s", message_id, exc)
        elif direction == "forward" or etype == "task":
            # Remote sent us a task → re-submit as a normal task into our
            # own relay. The remote's stage_id rides in ``remote_task_id``
            # so a later result can correlate back.
            # T-116/T-120: the mirror-side gate — the exposed grant's
            # target is enforced, its limits applied (hold with a Frist on
            # rate/parallel, hard reject on the daily budget).
            gate_action = self._inbound_fairuse_gate(
                drain_scope, resolved_scope, envelope, capability, path,
            )
            if gate_action is not None:
                return gate_action
            # B1/T-117: the local task runs under the offering side's raw
            # name — a namespaced inbound name resolved to its verbatim
            # capability before the gate.
            mirror_cap = self._mirror_capability(capability)
            try:
                submit_payload = dict(payload)
                # Carry the origin correlation through the local relay so
                # the eventual result can be routed back to the remote.
                if envelope.get("remote_task_id"):
                    submit_payload.setdefault(
                        "remote_task_id", envelope["remote_task_id"]
                    )
                submit_payload.setdefault("remote", self.fed_config.node_name)
                submitted = self.client.submit_simple_task(
                    mirror_cap,
                    submit_payload,
                    name=f"federated:{message_id}",
                    owner_node_id=str(self.client.meta.get("node_id") or "")
                    or None,
                )
                self.tasks_submitted += 1
                # C1 (Copilot-Runde 2): the return leg's submit correlation —
                # the local task id ↔ (origin, origin's stage id) record the
                # completion poll needs. Durably (T-110 correlation table,
                # result-return kind); without it a completed executor task
                # would never produce a result message for the origin. The
                # correlation rides the INBOUND capability name (the origin's
                # name — the result message travels back verbatim), not the
                # mirror-resolved local one.
                self._record_result_return(
                    message_id, envelope, capability, resolved_scope,
                    drain_scope, submitted,
                )
                log.info(
                    "MESSAGE_DECRYPTED→SUBMITTED message_id=%s capability=%s",
                    message_id, capability,
                )
                action = "submitted"
                if self.index is not None:
                    try:
                        self.index.mark_processed(message_id)
                    except Exception as exc:  # noqa: BLE001
                        log.debug("index mark_processed %s: %s", message_id, exc)
            except Exception as exc:  # noqa: BLE001
                log.error(
                    "submit_simple_task failed for message_id=%s: %s",
                    message_id, exc,
                )
                # B2: the admission reserved an in-flight slot for nothing —
                # release it (no leaked slot on a failed submission).
                self._release_inbound_slot(
                    str(envelope.get("remote_task_id") or "") or message_id
                )
                action = "skipped"
        elif direction == "reply" or etype == RESULT_TYPE:
            # T-249 — the return leg. The async form: results travel as
            # their own message over the same channel and are picked up
            # whenever they arrive, not only in answer to a request we are
            # still waiting for. With a resolvable correlation this IS the
            # sync path (unchanged: complete the stage); without one the
            # result still lands — persisted for polling, never dropped.
            remote_task_id = str(envelope.get("remote_task_id") or "")
            if not remote_task_id:
                action = self._persist_unclaimed_result(
                    message_id, envelope, capability, resolved_scope,
                    drain_scope,
                )
            else:
                # F-02: resolve the correlation durably (index = source of
                # truth, RAM = cache), SCOPED to the reply's sender. Index
                # lookup FIRST (read-only), then the RAM pop (only when a
                # scope is known) — keeps the status file's
                # ``pending_replies`` counter accurate (decision D-07).
                # Without a scope the pop is skipped entirely: a reply whose
                # sender cannot be attributed must not consume any recorded
                # correlation.
                task_id = ""
                if resolved_scope:
                    if self.index is not None:
                        try:
                            corr = self.index.resolve_correlation(
                                remote_task_id, remote=resolved_scope
                            )
                            if corr is not None:
                                task_id = str(corr.get("task_id") or "")
                        except Exception as exc:  # noqa: BLE001 — index failure must not drop the reply path
                            log.warning(
                                "index resolve_correlation failed for %s: %s",
                                remote_task_id, exc,
                            )
                    with self._lock:
                        scope_map = self._forwarded_stages.get(resolved_scope)
                        if scope_map is not None:
                            ram_task_id = scope_map.pop(remote_task_id, "")
                            if not scope_map:
                                del self._forwarded_stages[resolved_scope]
                            if not task_id:
                                task_id = ram_task_id
                if not task_id:
                    # T-249: no open stage (the correlation is gone — raced
                    # cleanup, a lost forward row, a purged index) does NOT
                    # lose the result: persist + poll.
                    action = self._persist_unclaimed_result(
                        message_id, envelope, capability, resolved_scope,
                        drain_scope,
                    )
                else:
                    # In-flight bookkeeping only for a real correlation: a
                    # reply that resolves nothing has consumed no stage
                    # (F-02 — the counter must not decrement blind).
                    with self._lock:
                        cur = self._in_flight.get(FEDERATION_CAP, 0)
                        if cur > 0:
                            self._in_flight[FEDERATION_CAP] = cur - 1
                    try:
                        self.client.complete(task_id, remote_task_id, dict(payload))
                        self.stages_completed += 1
                        log.info(
                            "MESSAGE_COMPLETED message_id=%s stage=%s task=%s "
                            "scope=%s",
                            message_id, remote_task_id, task_id, resolved_scope,
                        )
                        # T-102: advance the forward message's lifecycle
                        # to COMPLETED (the reply correlates via
                        # remote_task_id == our stage_id).
                        lc = self.lifecycle.get(remote_task_id)
                        if lc is not None:
                            try:
                                lc.completed()
                            except Exception:  # noqa: BLE001
                                pass
                        # Fair-use release (T-099 + T-116): the forwarded
                        # task is done — free the credit its claim reserved.
                        # The stage binding names the exact policy (the
                        # claimed key) — a reply for a namespaced claim
                        # releases the same (cluster, capability) budget.
                        rel_policy = self._forward_policy_by_stage.pop(
                            remote_task_id, None
                        )
                        if rel_policy is None:
                            # compat fallback: a policy registered under the
                            # (legacy) capability name
                            rel_policy = self.fairuse.for_cap(capability)
                        if rel_policy is not None:
                            rel_policy.release()
                        action = "completed"
                        # T-103: mark the reply message processed (receiver
                        # side) + advance the forward message's index row to
                        # COMPLETED (correlated via remote_task_id).
                        if self.index is not None:
                            try:
                                self.index.delete_correlation(
                                    remote_task_id, remote=resolved_scope
                                )  # D-06 — best-effort cleanup
                                self.index.mark_processed(message_id)
                                fwd_row = self.index.get_by_remote_task_id(
                                    remote_task_id, remote=resolved_scope
                                )
                                if fwd_row is not None:
                                    self.index.update_state(
                                        fwd_row["message_id"], MessageState.COMPLETED
                                    )
                            except Exception as exc:  # noqa: BLE001
                                log.debug("index reply-completion %s: %s", message_id, exc)
                    except Exception as exc:  # noqa: BLE001
                        # Put it back so a later retry can complete.
                        with self._lock:
                            self._forwarded_stages.setdefault(
                                resolved_scope, {}
                            )[remote_task_id] = task_id
                            self._in_flight[FEDERATION_CAP] = (
                                self._in_flight.get(FEDERATION_CAP, 0) + 1
                            )
                        log.error(
                            "complete failed for stage=%s: %s",
                            remote_task_id, exc,
                        )
                        action = "skipped"
        else:
            log.warning(
                "inbox message_id=%s unknown direction/type — skipping",
                message_id,
            )
            action = "skipped"

        # T-096: remove once processed. T-102 lifecycle keeps the *sender's*
        # outbox file until ACK; the receiver's inbox file is consumed here.
        # R3-2: the processed marker precedes the unlink so a failed remove
        # (or a crash in this window) leaves a reclaimable residue instead
        # of work the rotation then destroys.
        mark_inbox_file_processed(path, message_id=message_id)
        try:
            path.unlink()
        except OSError as exc:
            log.warning("could not remove processed inbox file %s: %s", path, exc)
        else:
            clear_inbox_file_processed(path)
        return action

    def _process_recurse(self, inbox: Path, drain_scope: str | None) -> int:
        """Drain all ``*.json`` files under ``inbox`` (flat + partitioned)."""
        count = 0
        for f in sorted(inbox.rglob("*.json")):
            if not f.is_file() or f.name.startswith("."):
                continue
            self._process_inbox_file(drain_scope, f)
            count += 1
        return count

    def _process_transport_inbox(self, transport_name: str) -> int:
        """Drain one registered transport's inbox (``inbox/<transport>/``).

        The channel is shared — the sender attribution comes from each
        envelope's ``_origin.peer`` provenance.
        """
        inbox, _ = transport_dirs(transport_name)[:2]
        if not inbox.is_dir():
            return 0
        return self._process_recurse(inbox, None)

    def _process_legacy_recipient_inbox(self, recipient_id: str) -> int:
        """Drain a pre-migration per-recipient inbox (dual-read continuity).

        Old daemons wrote replies into ``federation/<recipient>/inbox/``;
        in-flight files there are still consumed under their directory
        scope so a mid-migration restart loses nothing.
        """
        inbox, _ = remote_dirs(recipient_id)
        if not inbox.is_dir():
            return 0
        return self._process_recurse(inbox, recipient_id)

    def _process_self_inbox(self) -> int:
        """Drain the listener's own inbox (F-01): ``federation/_self/inbox``.

        The listener writes every validated ``POST /fed/v1/inbox`` body to
        ``_self/inbox`` — outside every transport tree. Processing
        semantics match the transport drains (replay guard,
        decrypt-if-ciphertext, index insert, unlink after processing); the
        reply correlation scope is resolved per message from the envelope's
        ``_origin.peer`` provenance. Runs the same archive/prune sweep as a
        sync cycle (``_archive_terminal``).
        """
        inbox, _ = ensure_federation_dirs(_SELF_REMOTE)
        count = self._process_recurse(inbox, _SELF_REMOTE)
        if self.index is not None:
            try:
                self._archive_terminal(_SELF_REMOTE)
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the drain
                log.warning("self-inbox archive sweep failed: %s", exc)
        return count

    # ------------------------------------------------------------------ #
    # Transports (sync cycle)
    # ------------------------------------------------------------------ #

    def _get_transport(self, manifest: TransportManifest) -> TransportLike | None:
        """Lazily build + cache the wrapper for a registered transport.

        Also wires (mirroring T-102/T-103 attribute wiring):

        * ``route_config`` — ``{route: (target, token)}`` for per-route
          wrapper config (T-118: the HTTP wrapper reads the endpoint from
          the route's recipient segment and the bearer token from the
          owning recipient's ``http_token``);
        * ``registry`` / ``retry_policy`` / ``index`` (T-102/T-103).

        Since T-111 the wrapper carries NO crypto: the envelopes are
        sealed at the Outbox write point (M2) — the transport moves the
        sealed file opaquely.
        """
        name = manifest.name
        if name in self._transports:
            return self._transports[name]
        if self.transport_factory is None:
            return None
        try:
            t = self.transport_factory(manifest)
        except Exception as exc:  # noqa: BLE001
            log.warning("transport %r failed to build: %s", name, exc)
            return None
        route_config: dict[str, tuple[str, str]] = {}
        for recipient in self.fed_config.recipients:
            if recipient.id not in self._cryptos and self.crypto_factory is not None:
                try:
                    self._cryptos[recipient.id] = self.crypto_factory(recipient)
                except Exception:  # noqa: BLE001
                    self._cryptos[recipient.id] = None
            for route in recipient.routes:
                try:
                    parsed = parse_route(route)
                except RouteError:
                    continue
                if parsed.transport != name:
                    continue
                if recipient.http_token:
                    route_config[route] = (parsed.recipient, recipient.http_token)
        for attr, value in (
            ("route_config", route_config),
            # R3-5 (d): an EMPTY route map (no token-bearing route) stays
            # ROUTED — collapsing it to None would make the transport look
            # legacy-unconnected and crash every sync cycle on the legacy
            # ``_require_client()`` (the tokenless node must sync quietly).
            ("archive_dir", federation_root() / "archive" / name),
            ("registry", self.lifecycle),
            ("retry_policy", self.retry_policy),
            ("index", self.index),  # T-103: transport mirrors state in the index
            # B2: plaintext http:// only when the node.yaml opts in.
            ("allow_http", bool(self.fed_config.allow_http_transports)),
        ):
            if hasattr(t, attr):
                setattr(t, attr, value)
        self._transports[name] = t
        return t

    def _sync_one_transport(self, manifest: TransportManifest) -> dict[str, list[str]]:
        """Run one sync cycle for a registered transport: outbox → inbox.

        Returns ``{"sent": [...], "received": [...]}``. T-102: the
        transport drives the ACK/retry lifecycle internally; here we
        advance any tracked messages from ``QUEUED`` → ``SENT`` for the
        ids the transport reports as accepted, and move async ones to
        ``PENDING_REMOTE_RESPONSE``.

        T-103: when an index is wired, mirror the SENT state into the index
        for accepted sends.
        """
        inbox, outbox = transport_dirs(manifest.name)[:2]
        transport = self._get_transport(manifest)
        if transport is None:
            return {"sent": [], "received": []}
        sent = transport.sync_outbox(outbox)
        received = transport.sync_inbox(inbox)
        # Advance lifecycle for accepted sends: the transport's ACK handler
        # already moved them through ACKED→COMPLETED→ARCHIVED, so we only
        # need to catch messages the transport could not track (no
        # registry wiring on a fake transport).
        for mid in sent:
            lc = self.lifecycle.get(mid)
            if lc is not None and lc.state is MessageState.QUEUED:
                try:
                    lc.sent()
                except Exception:  # noqa: BLE001
                    pass
            # T-103: mirror SENT into the index (the transport may already
            # have advanced it further via the ACK handler).
            if self.index is not None:
                try:
                    cur = self.index.get_state(mid)
                    if cur in (None, MessageState.QUEUED.value):
                        self.index.update_state(mid, MessageState.SENT)
                except Exception as exc:  # noqa: BLE001
                    log.debug("index SENT mirror %s: %s", mid, exc)
        return {"sent": list(sent), "received": list(received)}

    def _archive_terminal(self, scope: str) -> int:
        """Archive payload files for terminal-state messages + prune TTL.

        For each terminal-state row in the index for this scope: move the
        payload file to ``archive/`` (flat), then let ``prune_ttl`` reap
        the metadata rows. The search space covers the per-transport
        message trees (post-T-118) and the legacy per-recipient dirs
        (pre-migration in-flight leftovers). Returns the number of
        payloads archived.

        Aggressive cleanup per the master plan: a message that has reached
        ARCHIVED/FAILED/EXPIRED/REJECTED has no live work; its payload file
        is dead weight and is moved out of the message dirs immediately.
        """
        if self.index is None:
            return 0
        archived = 0
        try:
            rows = self.index.terminal_messages(remote=scope)
        except Exception as exc:  # noqa: BLE001
            log.warning("index terminal_messages failed: %s", exc)
            return 0
        archive = _archive_dir(scope)
        search_outbox: list[Path] = [remote_dirs(scope)[1]]
        search_inbox: list[Path] = [remote_dirs(scope)[0]]
        for name in self.registry.transports:
            t_inbox, t_outbox = transport_dirs(name)[:2]
            search_outbox.append(t_outbox)
            search_inbox.append(t_inbox)
        for row in rows:
            mid = row["message_id"]
            for dir_ in search_outbox:
                if MetadataIndex.archive_payload(dir_, mid, archive):
                    archived += 1
                    break
            for dir_ in search_inbox:
                if MetadataIndex.archive_payload(dir_, mid, archive):
                    archived += 1
                    break
        # Reap terminal + processed rows older than the TTL. A long TTL
        # (default 7d) keeps forensic history; the sweep above already
        # moved files, so the prune only removes metadata rows.
        try:
            self.index.prune_ttl(self._ttl_seconds)
        except Exception as exc:  # noqa: BLE001
            log.debug("index prune_ttl failed: %s", exc)
        return archived

    def _archive_terminal_all(self) -> None:
        """Sweep archive for every remote scope (recipients + ``_self``)."""
        if self.index is None:
            return
        scopes = [r.id for r in self.fed_config.recipients] + [_SELF_REMOTE]
        for scope in scopes:
            try:
                self._archive_terminal(scope)
            except Exception as exc:  # noqa: BLE001 — a sweep must not kill the loop
                log.warning("archive sweep for %s failed: %s", scope, exc)

    # ------------------------------------------------------------------ #
    # Status
    # ------------------------------------------------------------------ #

    def _write_status(self, error: str | None = None) -> None:
        status_path = self.base_dir / "federation_status.json"
        backoff = 0.0
        try:
            backoff = float(self.client._current_backoff())
        except Exception:  # noqa: BLE001
            backoff = 0.0
        status = {
            "pid": os.getpid(),
            "node_id": self.client.meta.get("node_id"),
            "daemon": "federation-daemon",
            "started_at": self._started_at.isoformat(),
            "last_heartbeat": _utcnow_str(),
            "heartbeat_status": self.last_heartbeat_status,
            "forward_caps": list(self.forward_caps),
            # T-118: the addressed parties are recipients (peer list retired)
            "recipients": [r.id for r in self.fed_config.recipients],
            # T-118: registered transports (manifest presence)
            "transports": sorted(self.registry.transports),
            "in_flight": dict(self._in_flight),
            "tasks_forwarded": self.tasks_forwarded,
            "tasks_submitted": self.tasks_submitted,
            "stages_completed": self.stages_completed,
            # T-249: the async return leg observability.
            "results": {
                "sent": self.results_sent,
                "persisted": self.results_persisted,
            },
            # T-113: the pairing gate summary (all zeros without a gate).
            "pairings": (
                self.pairing.pairing_counts() if self.pairing is not None
                else {
                    "pending": 0, "approved": 0, "attached": 0,
                    "denied": 0, "offered": 0,
                }
            ),
            "spoof_alarms": self.pairing.spoof_alarms if self.pairing else 0,
            # T-114: the capability-exchange counters (fed-side channel).
            "exchange": {
                "sent": self.exchanges_sent,
                "received": self.exchanges_received,
                "duplicates": self.exchanges_deduped,
            },
            # T-251: the tail-heartbeat mirror observability (fed series).
            "fed_external": {
                "sent": self.fed_external_mirrored,
            },
            "fed_limits": {
                "applied": self.fed_limits_applied,
                "drifts": self.fed_limits_drifts,
                "applied_hash": self._fed_limits_hash,
            },
            "pending_replies": sum(
                len(v) for v in self._forwarded_stages.values()
            ),
            # T-116/T-120: enforcement + hold-queue visibility (S-10).
            "fairuse": {
                "enforce": bool(self.fairuse.enforce),
                "queued": self.limit_queue.snapshot(),
            },
            "lifecycle": {
                "tracked": len(self.lifecycle),
                "queued": self.lifecycle.count_in_state(MessageState.QUEUED),
                "sent": self.lifecycle.count_in_state(MessageState.SENT),
                "pending_remote_response": self.lifecycle.count_in_state(
                    MessageState.PENDING_REMOTE_RESPONSE
                ),
                "acked": self.lifecycle.count_in_state(MessageState.ACKED),
                "completed": self.lifecycle.count_in_state(MessageState.COMPLETED),
                "archived": self.lifecycle.count_in_state(MessageState.ARCHIVED),
                "failed": self.lifecycle.count_in_state(MessageState.FAILED),
                "rejected": self.lifecycle.count_in_state(MessageState.REJECTED),
                "expired": self.lifecycle.count_in_state(MessageState.EXPIRED),
            },
            "replay_cache_size": len(self.replay_guard),
            "error": error,
            "auth_backoff_seconds": backoff,
        }
        # T-103: index-backed counts when a MetadataIndex is wired.
        if self.index is not None:
            try:
                status["index"] = {
                    "tracked": sum(
                        self.index.count_in_state(s)
                        for s in (
                            MessageState.CREATED, MessageState.ENCRYPTED,
                            MessageState.QUEUED, MessageState.SENT,
                            MessageState.PENDING_REMOTE_RESPONSE,
                            MessageState.ACKED, MessageState.COMPLETED,
                            MessageState.ARCHIVED, MessageState.FAILED,
                            MessageState.EXPIRED, MessageState.REJECTED,
                        )
                    ),
                    "in_flight": self.index.count_in_flight(),
                    "today": self.index.count_today(),
                    "archived": self.index.count_in_state(MessageState.ARCHIVED),
                    "failed": self.index.count_in_state(MessageState.FAILED),
                    "rejected": self.index.count_in_state(MessageState.REJECTED),
                }
            except Exception as exc:  # noqa: BLE001
                log.debug("status index counts failed: %s", exc)
        try:
            _atomic_write_json(status_path, status)
        except OSError as exc:
            log.warning("could not write status file: %s", exc)

    # ------------------------------------------------------------------ #
    # Threads
    # ------------------------------------------------------------------ #

    def _heartbeat_loop(self) -> None:
        """Thread 1: heartbeat ``federation`` + approved forward caps."""
        while not self._stop_event.is_set():
            self._heartbeat_once()
            self._sleep(self.heartbeat_interval + backoff_of(self.client))

    def _heartbeat_once(self) -> None:
        """One heartbeat iteration (tests drive it directly).

        Sends capabilities + the in-flight map, **plus the pairing mirror**
        (T-113): pending pairing requests travel as the ``pairings`` field,
        **plus the fed-external mirror** (T-251): the mirrored remote
        capability catalog (grouped per cluster, verbatim) travels as the
        ``fed_external`` field whenever the capability exchange is wired —
        replace-mode semantics, like ``forward_slots``. The caps rows carry
        the T-243 fed-field declaration (``fed_limits`` /
        ``fed_target_cluster``) of our own grant-bearing offers.

        The response is consumed for ``pairing_decisions`` — an approved
        decision makes the daemon pin the keys (inside the pairing manager)
        and invalidate the recipient crypto caches — and for the
        ``fed_limits`` echo (T-243d): the relay-confirmed limit set lands in
        the fair-use enforcement path, a changed set hash is the T-120
        limit-drift signal.
        """
        caps = [{"name": FEDERATION_CAP, "claimable": True}] + [
            {"name": c, "claimable": True} for c in self.forward_caps
        ]
        # T-117: the imported instances ride the SAME report with their
        # namespaced names — the relay makes them claimable exactly as the
        # local ones. Only pinned (drift-free) instances are reported; a
        # namespaced name can never collide with an unprefixed local cap,
        # but the report dedupes defensively anyway.
        reported = {c["name"] for c in caps}
        for entry in self._imported_claim_caps():
            if entry["name"] not in reported:
                caps.append(entry)
                reported.add(entry["name"])
        # T-243: the grant declaration rides the reported capability rows
        # (flat dict fields — additional keys need no schema rework).
        caps = self._declare_grant_caps(caps)
        error: str | None = None
        try:
            self.client.maybe_refresh_token()
            inflight = self._in_flight_map()
            pairings = (
                self.pairing.mirror_requests() if self.pairing is not None else []
            )
            fed_external = self._fed_external_mirror()
            hb = self._heartbeat_call(caps, inflight, pairings, fed_external)
            self.last_heartbeat_status = str(hb.get("status", "ok"))
            log.info("heartbeat %s", self.last_heartbeat_status)
            self._apply_pairing_decisions(hb)
            self._apply_fed_limits(hb)
        except Exception as exc:  # noqa: BLE001 — daemon must survive
            error = str(exc)
            log.error("heartbeat error: %s", exc)
        self._write_status(error=error)

    def _heartbeat_call(
        self,
        caps: list[dict[str, Any]],
        in_flight: dict[str, int],
        pairings: list[dict[str, Any]],
        fed_external: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        """Call the relay client's heartbeat, with the mirror fields.

        The mirror fields ride optional kwargs (the T-113 ``pairings`` and
        the T-251 ``fed_external`` contracts, consumed by the server's
        T-242/T-244). Signature-adaptive, like ``pairings[]``: a client
        without a kwarg keeps heartbeating — the mirror is dropped and the
        next cycle retries. The ladder drops the newest contract first
        (``fed_external``), then the ``pairings`` mirror. Nothing
        key-shaped ever leaves the node through either field.
        """
        kwargs: dict[str, Any] = {}
        if pairings:
            kwargs["pairings"] = pairings
        if fed_external is not None:
            kwargs[FED_EXTERNAL_FIELD] = fed_external
        if not kwargs:
            return self.client.heartbeat(caps, in_flight)
        try:
            hb = self.client.heartbeat(caps, in_flight, **kwargs)
            if FED_EXTERNAL_FIELD in kwargs:
                self.fed_external_mirrored += 1
            return hb
        except TypeError:
            log.debug(
                "relay client rejected the full mirror kwargs (%s) — "
                "stepping the adaptive ladder down",
                sorted(kwargs),
            )
        # Step 2: the T-113 pairing mirror alone (its contract predates the
        # T-244 mirror).
        if "pairings" in kwargs:
            try:
                return self.client.heartbeat(
                    caps, in_flight, pairings=kwargs["pairings"]
                )
            except TypeError:
                log.debug(
                    "relay client pre-T-113 heartbeat signature — pairing "
                    "mirror dropped (%d request(s) stayed pending)",
                    len(pairings),
                )
        # Step 3: the T-251 fed mirror alone.
        if FED_EXTERNAL_FIELD in kwargs:
            try:
                hb = self.client.heartbeat(
                    caps, in_flight, **{FED_EXTERNAL_FIELD: kwargs[FED_EXTERNAL_FIELD]}
                )
                self.fed_external_mirrored += 1
                return hb
            except TypeError:
                log.debug(
                    "relay client pre-T-244 heartbeat signature — fed_external "
                    "mirror dropped (%d entries)",
                    len(fed_external or []),
                )
        return self.client.heartbeat(caps, in_flight)

    def _apply_pairing_decisions(self, hb: Any) -> None:
        """Consume ``pairing_decisions`` from the heartbeat response (T-113).

        Approved decisions pin the offered keys (fingerprint-checked, inside
        the :class:`~federation.pairing.PairingManager`); newly attached
        identities rebuild the recipient crypto caches so the next forward
        is sealed with the pinned key.
        """
        if self.pairing is None or not isinstance(hb, dict):
            return
        decisions = hb.get(RESPONSE_FIELD)
        if not decisions:
            return
        try:
            attached = self.pairing.apply_decisions(decisions)
        except Exception as exc:  # noqa: BLE001 — a bad response must not kill the loop
            log.warning("pairing_decisions processing failed: %s", exc)
            return
        if attached:
            log.info(
                "PAIRING_ATTACHED clusters=%s — rebuilding recipient crypto "
                "caches", attached,
            )
            self._invalidate_crypto_caches(attached)

    def _invalidate_crypto_caches(self, cluster_ids: list[str]) -> None:
        """Drop cached cryptos + transports for newly pinned identities.

        ``_get_transport`` builds the per-route cryptos once per transport —
        after a pin the transport wrapper is rebuilt so the pinned key is
        used instead of the legacy (manual `age_recipient`) key.
        """
        affected = {c for c in cluster_ids if c}
        if not affected:
            return
        for rid in affected:
            self._cryptos.pop(rid, None)
        affected_transports: set[str] = set()
        for recipient in self.fed_config.recipients:
            if recipient.id not in affected:
                continue
            for route in recipient.routes:
                try:
                    parsed = parse_route(route)
                except RouteError:
                    continue
                affected_transports.add(parsed.transport)
        for name, tp in list(self._transports.items()):
            if name in affected_transports:
                self._transports.pop(name)
                try:
                    tp.close()
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------------ #
    # T-251: the tail-heartbeat mirror fields (fed_external[] + the
    # fed-limit set round-trip)
    # ------------------------------------------------------------------ #

    def _fed_external_mirror(self) -> list[dict[str, Any]] | None:
        """The external-cluster mirror for the heartbeat (T-244 sender side).

        Source is the capability exchange's mirrored catalog:
        :meth:`~federation.index.MetadataIndex.remote_offers` and
        :meth:`~federation.index.MetadataIndex.remote_subscriptions`
        (``cluster_id=None`` — every cluster), each row mapped verbatim
        ({cluster_id, capability, offer|subscription, updated_at} — the W3
        field contract) and grouped **per cluster**:
        ``{cluster_id, label, capabilities, pairing?}`` — the exact shape
        the relay's replace-mode parser accepts (W8). The nested ``pairing``
        is the partner pairing's CURRENT lifecycle state (all states, so the
        server's Approve-Card tracks approvals and the decision echo stops
        by itself once the decided state is re-mirrored), stripped of any
        key material like the T-113 ``pairings`` field.

        Replace-mode semantics (like ``forward_slots``): the field is the
        FULL mirror. When the capability exchange is wired the field rides
        every beat — an EMPTY catalog rides as ``[]`` (an explicit clear);
        without an exchange the field is omitted (``None`` → the server
        keeps its rows). A store read failure never breaks the beat (logged,
        field omitted).
        """
        catalog = self._catalog_index()
        if catalog is None:
            return None
        try:
            offers = catalog.remote_offers(None)
            subscriptions = catalog.remote_subscriptions(None)
        except Exception as exc:  # noqa: BLE001 — the mirror must not break the beat
            log.warning("fed_external mirror read failed: %s", exc)
            return None
        groups: dict[str, list[dict[str, Any]]] = {}
        for kind, rows in (("offer", offers), ("subscription", subscriptions)):
            for row in rows:
                cluster_id = str(row.get("cluster_id") or "")
                capability = str(row.get("capability") or "")
                if not cluster_id or not capability:
                    continue
                item: dict[str, Any] = {
                    "cluster_id": cluster_id,
                    "capability": capability,
                    "updated_at": row.get("updated_at"),
                }
                blob = row.get(kind)
                if blob is not None:
                    item[kind] = blob  # verbatim (the exchange carried it)
                groups.setdefault(cluster_id, []).append(item)
        pairings = self._pairing_mirror_states()
        out: list[dict[str, Any]] = []
        for cluster_id in sorted(set(groups) | set(pairings)):
            if not cluster_id:
                continue
            items = sorted(
                groups.get(cluster_id) or [],
                key=lambda item: (
                    item["capability"],
                    "offer" if "offer" in item else (
                        "subscription" if "subscription" in item else ""
                    ),
                ),
            )
            entry: dict[str, Any] = {
                "cluster_id": cluster_id,
                "label": cluster_id,
                "capabilities": items,
            }
            mirror = pairings.get(cluster_id)
            if mirror is not None:
                entry["pairing"] = mirror
            out.append(entry)
        return out

    def _pairing_mirror_states(self) -> dict[str, dict[str, Any]]:
        """The partner pairing's current state per cluster (T-244 nested).

        The full lifecycle rides (pending/approved/attached/denied — the
        server's Approve-Card reads it and :meth:
        `_apply_pairing_decisions` consumes the response echo, whose
        ``pending`` gate expires once the decided state is re-mirrored).
        Only INBOUND rows (the partner's hello — the pairing gate's approve
        unit) are mirrored; our own outbound offers are daemon-internal
        bookkeeping. Per cluster the newest row wins, and the field set is
        exactly the T-113 mirror — no ``key_offer``, nothing key-shaped.
        """
        if self.pairing is None:
            return {}
        states: dict[str, dict[str, Any]] = {}
        for recipient in self.fed_config.recipients:
            cluster_id = recipient.id
            try:
                rows = [
                    r for r in self.pairing.pairings_for(cluster_id)
                    if str(r.get("direction") or "inbound") != "outbound"
                ]
            except Exception as exc:  # noqa: BLE001 — the mirror must not break the beat
                log.warning(
                    "pairing mirror read failed for %s: %s", cluster_id, exc
                )
                continue
            latest: dict[str, Any] | None = None
            for row in rows:
                if (
                    latest is None
                    or str(row.get("created_at") or "")
                    > str(latest.get("created_at") or "")
                ):
                    latest = row
            if latest is None:
                continue
            states[cluster_id] = {
                "transport": latest.get("transport"),
                "cluster_id": cluster_id,
                "fingerprint": latest.get("fingerprint"),
                "route": latest.get("route"),
                "state": latest.get("state"),
                "requested_at": latest.get("created_at"),
            }
        return states

    def _declare_grant_caps(
        self, caps: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Add the T-243 fed-field declaration to the reported caps.

        The limits and the target cluster are **2 fields of the capability
        description** (T-243b): our own ``federation.offer`` entries that
        carry grant fields declare them as the flat dict fields
        ``fed_limits`` + ``fed_target_cluster`` on the same-named cap row.
        Only ``fed: true`` entries (the Expose of the grant model, T-116)
        declare; ``fed_limits`` carries just the axes at least 1 (W6: a
        ``0`` axis is unlimited — the relay's exposures parser would loudly
        reject it) and an entry with limit axes but NO target is not
        declarable (an exposure needs WHERE and HOW-MUCH together —
        warned). Production derives ``forward_caps`` from the same offer
        list, so every declarable entry has its cap row; a grant-bearing
        entry whose cap is not reported (an explicit forward_caps override)
        contributes nothing.
        """
        for entry in self.fed_config.offer:
            if not entry.get("fed"):
                continue
            capability = str(MetadataIndex._offer_capability(entry) or "")
            if not capability:
                continue
            grant = parse_grant(entry, capability=capability)
            if grant is None or not grant.strict:
                continue
            target = grant.target or ""
            limits = {
                axis: value
                for axis, value in grant.limits_dict().items()
                if int(value) >= 1
            }
            if not target:
                if limits:
                    log.warning(
                        "GRANT_TARGET_MISSING capability=%s — the offer "
                        "declares %s but no target_cluster; it cannot become "
                        "an exposure (T-243 needs both fields together)",
                        capability, sorted(limits),
                    )
                continue
            for cap in caps:
                if cap.get("name") == capability:
                    cap["fed_limits"] = dict(limits)
                    cap["fed_target_cluster"] = target
                    break
        return caps

    def _apply_fed_limits(self, hb: Any) -> None:
        """Consume the heartbeat response's fed-limit set (T-243d, T-120).

        The relay echoes ``{"set_hash": "sha256:<hex>", "exposures": [...]}``
        — the limit set declared through the T-243 heartbeat fields and
        confirmed in ``fed_exposures`` (the operator's view may have edited
        it). Application feeds the **enforcement path**: every exposure is
        registered on the fair-use registry under its grant key
        (``(fed_target_cluster, capability)`` — the same key the outbound
        claim gate and the inbound mirror gate use), with the registry's
        rebuild-on-drift budget continuity. A CHANGED ``set_hash`` is the
        T-120 limit-drift signal: logged, counted, applied. Fields are
        omitted by pre-W8 relays (plain-worker responses) — a no-op.
        """
        if not isinstance(hb, dict):
            return
        limit_set = hb.get(FED_LIMITS_FIELD)
        if limit_set is None:
            if self._fed_limits_hash is not None:
                log.info(
                    "FED_LIMITS_CLEAR — the heartbeat response no longer "
                    "carries a fed-limit set (previous hash %s); enforcement "
                    "falls back to the config grants until the next echo",
                    self._fed_limits_hash,
                )
                self._fed_limits_hash = None
            return
        if not isinstance(limit_set, dict):
            log.warning("heartbeat response %s is not a mapping — ignored", FED_LIMITS_FIELD)
            return
        exposures = limit_set.get("exposures")
        set_hash = str(limit_set.get("set_hash") or "")
        if not isinstance(exposures, list):
            log.warning(
                "heartbeat response %s carries no exposures list — ignored",
                FED_LIMITS_FIELD,
            )
            return
        applied = 0
        for exposure in exposures:
            if not isinstance(exposure, dict):
                log.warning(
                    "fed_limits exposure %r is not a mapping — skipped", exposure
                )
                continue
            capability = str(exposure.get("capability") or "")
            target = str(exposure.get("fed_target_cluster") or "")
            if not capability or not target:
                log.warning(
                    "fed_limits exposure without capability/target_cluster "
                    "— skipped: %r", exposure,
                )
                continue
            self.fairuse.for_cap(
                target, capability,
                limits=(exposure.get("limits") or {}),
                # B4 (Copilot #5): the echo is the CONFIRMED limit set —
                # the grant key is marked, so the mirror gate cannot wipe
                # it back to the node.yaml values on the next inbound task.
                confirm=True,
            )
            applied += 1
        previous = self._fed_limits_hash
        if set_hash and set_hash != previous:
            if previous is not None:
                self.fed_limits_drifts += 1
                log.info(
                    "FED_LIMITS_DRIFT — the enforced limit set changed "
                    "(%s → %s); %d exposure(s) re-applied at the grant keys",
                    previous, set_hash, applied,
                )
            else:
                log.info(
                    "FED_LIMITS_APPLIED hash=%s exposures=%d — the relay "
                    "echo's limit set is in force",
                    set_hash, applied,
                )
            self._fed_limits_hash = set_hash
        self.fed_limits_applied += 1

    def _in_flight_map(self) -> dict[str, int]:
        """Build the ``in_flight`` heartbeat map.

        T-103: when an index is wired, the durable ``count_in_flight``
        supersedes the in-memory ``_in_flight`` dict (a crashed in-flight
        task is re-claimed on restart, so the in-memory counter is only an
        approximation). We still blend the in-memory count for the
        synthetic ``federation`` capability (it has no index rows of its
        own — the index tracks per-message forwards, the heartbeat wants
        the aggregate). When no index is wired, fall back to the
        in-memory dict (T-096 behaviour).
        """
        with self._lock:
            mem = dict(self._in_flight)
        if self.index is None:
            return mem
        # Index-backed: count in-flight messages per capability across all
        # scopes, plus the synthetic federation aggregate.
        try:
            caps = set(self.forward_caps) | {c for c in mem if c != FEDERATION_CAP}
            out: dict[str, int] = {FEDERATION_CAP: 0}
            for cap in caps:
                if not cap:
                    continue
                out[cap] = self.index.count_in_flight(capability=cap)
            # The federation aggregate: in-memory counter (claimed but not
            # yet forwarded) is the source of truth for the synthetic cap.
            out[FEDERATION_CAP] = mem.get(FEDERATION_CAP, 0)
            return out
        except Exception as exc:  # noqa: BLE001 — index must not break the heartbeat
            log.warning("index count_in_flight failed: %s — using in-memory", exc)
            return mem

    def _claim_loop(self) -> None:
        """Thread 2: claim stages for approved caps → route → transport outbox."""
        while not self._stop_event.is_set():
            # T-117: the sources are recomputed per cycle — a fresh exchange
            # imports (or invalidates) instances without a daemon restart.
            for cap in self._claim_sources():
                if self._stop_event.is_set():
                    break
                self._claim_and_forward(cap)
            self._sleep(self.claim_interval)

    def _sync_loop(self) -> None:
        """Thread 3: reconcile the registry, then a sync cycle per transport."""
        while not self._stop_event.is_set():
            # T-109: pick up newly registered (or removed) transports — once
            # per sync cycle, before the sweep. A bad manifest must
            # not kill the loop.
            try:
                self.registry.reconcile()
            except Exception as exc:  # noqa: BLE001 — a bad manifest must not kill the loop
                log.warning("registry reconcile failed: %s", exc)
            for name, manifest in list(self.registry.transports.items()):
                if self._stop_event.is_set():
                    break
                try:
                    self._sync_one_transport(manifest)
                except Exception as exc:  # noqa: BLE001
                    log.error("sync cycle for transport %s failed: %s", name, exc)
            self._archive_terminal_all()
            # T-113: offer handshakes to recipients without a pairing.
            try:
                self._pairing_cycle()
            except Exception as exc:  # noqa: BLE001 — the gate must not kill the loop
                log.error("pairing cycle failed: %s", exc)
            self._sleep(self.sync_interval)

    def _pairing_cycle(self) -> int:
        """Offer a handshake to every (recipient × route) without an offer.

        T-113: the node initiates to its configured recipients — the hello
        is the pairing request; no manual key copy anywhere. Each offer is
        recorded (``direction="outbound"``) so it is offered **once** per
        channel; the transport's own at-least-once retry covers delivery.
        A route whose transport is not registered (manifest gate) or whose
        outbox tree is missing is skipped. An operator denial of the
        partner's inbound hello on the same channel also stops the offer —
        the relationship was refused there, offering back would contradict
        it. A second channel (a new route) opens its own offer.
        """
        if self.pairing is None:
            return 0
        sent = 0
        for recipient in self.fed_config.recipients:
            for route in recipient.routes:
                manifest = self.registry.route_for(route)
                if manifest is None:
                    # Manifest gate: an unregistered transport is never
                    # addressed (T-118).
                    continue
                _t_inbox, outbox = transport_dirs(manifest.name)[:2]
                if not outbox.is_dir():
                    log.error(
                        "transport %r is registered but its outbox directory "
                        "is missing — re-register the transport to recreate it",
                        manifest.name,
                    )
                    continue
                status = self.pairing.offer_status(manifest.name, recipient.id)
                if status != "open":
                    continue
                envelope = self.pairing.hello_envelope(route)
                dest = self._outbox_path(outbox, envelope["message_id"])
                atomic_write_json(dest, envelope)
                self.pairing.record_offer(manifest.name, recipient.id, route)
                log.info(
                    "HELLO_OFFERED cluster=%s route=%s message_id=%s — "
                    "pairing request will be mirrored on the next heartbeat",
                    recipient.id, route, envelope["message_id"],
                )
                sent += 1
        return sent


    # ------------------------------------------------------------------ #
    # T-114: the capability-exchange heartbeat
    # ------------------------------------------------------------------ #

    def _exchange_loop(self) -> None:
        """Thread 5: the fed-side capability-exchange heartbeat (T-114).

        Wakes at the shortest configured exchange interval and sends each
        recipient its due exchange (at most one per interval). An inbound
        exchange never comes through here — the inbox drain processes it.
        """
        while not self._stop_event.is_set():
            try:
                self._exchange_cycle()
            except Exception as exc:  # noqa: BLE001 — the exchange must not kill the loop
                log.error("exchange cycle failed: %s", exc)
            self._sleep(self._exchange_tick_interval())

    def _exchange_tick_interval(self) -> float:
        """The loop cadence: the shortest interval any recipient is due on."""
        cadence = self.exchange_interval
        for recipient in self.fed_config.recipients:
            override = recipient.exchange_interval
            if override is not None and 0 < override < cadence:
                cadence = override
        return max(0.1, cadence)

    def _exchange_cycle(self) -> int:
        """Send the due capability exchanges; returns how many were sent.

        T-114, sender side: at most one exchange per recipient per interval —
        a recipient reachable over several transports is deduplicated to one
        exchange that carries all its routes (in the payload's ``routes``
        field). The cadence is a federation property: the per-recipient
        ``exchange_interval`` override wins, the daemon default otherwise.

        The send is skipped — without arming the due time — when the route's
        transport is not registered (the manifest gate, T-118) or when no
        recipient crypto can be resolved (S-7: the exchange travels
        encrypted, like every other message; there is no plaintext leg).
        """
        if self.exchange is None:
            return 0
        sent = 0
        now = time.monotonic()
        for recipient in self.fed_config.recipients:
            if self._exchange_due.get(recipient.id, 0.0) > now:
                continue
            if self._send_exchange(recipient):
                interval = (
                    recipient.exchange_interval
                    if recipient.exchange_interval is not None
                    else self.exchange_interval
                )
                self._exchange_due[recipient.id] = time.monotonic() + interval
                sent += 1
        return sent

    def _send_exchange(self, recipient: Recipient) -> bool:
        """Write one exchange envelope for ``recipient`` into its outbox.

        The route is the recipient's first registered route (the same route a
        forward task would take); the envelope carries the recipient's every
        configured route (deduplication evidence for the peer). Only the
        ``federation.offer`` entries with ``fed: true`` travel (T-116
        expose), plus this recipient's configured open subscriptions.
        """
        if self.exchange is None:
            return False
        route = ""
        for candidate in recipient.routes:
            if self.registry.route_for(candidate) is not None:
                route = candidate
                break
        if not route:
            log.info(
                "exchange for recipient %r skipped: no registered transport "
                "among its routes (manifest gate)",
                recipient.id,
            )
            return False
        manifest = self.registry.route_for(route)
        assert manifest is not None  # just resolved above
        _t_inbox, outbox = transport_dirs(manifest.name)[:2]
        if not outbox.is_dir():
            log.error(
                "transport %r is registered but its outbox directory is "
                "missing — re-register the transport to recreate it",
                manifest.name,
            )
            return False
        crypto = self._ensure_recipient_crypto(recipient)
        if crypto is None:
            # S-7: no crypto → no exchange. The handshake (T-113) pins the
            # key that makes the sealed channel available.
            log.info(
                "exchange for recipient %r skipped: no recipient crypto "
                "resolved — the exchange travels encrypted, like every "
                "other message",
                recipient.id,
            )
            return False
        envelope = self.exchange.exchange_envelope(
            route=route,
            offers=self._fed_offers(),
            subscriptions=list(recipient.subscriptions),
            routes=list(recipient.routes),
        )
        dest = self._outbox_path(outbox, envelope["message_id"])
        # T-111 (M2): sealed at the Outbox write point, like every message.
        # The resolved crypto is a precondition of this send (S-7) — a seal
        # failure aborts the send, never writes plaintext.
        try:
            sealed = envelope_seal(crypto, envelope, route=route)
        except Exception as exc:  # noqa: BLE001 — never fall back to plaintext
            log.error(
                "exchange seal failed for recipient %s: %s — send aborted",
                recipient.id, exc,
            )
            return False
        atomic_write_json(dest, sealed)
        # Same-channel bookkeeping as task forwards: the lifecycle tracker +
        # the metadata index (no correlation — an exchange names no stage).
        message_id = envelope["message_id"]
        lc = Lifecycle(message_id=message_id, state=MessageState.CREATED)
        try:
            self.lifecycle.register(lc)
            lc.queued()
        except Exception:  # noqa: BLE001 — bookkeeping must not fail the send
            pass
        if self.index is not None:
            try:
                self.index.insert(
                    message_id,
                    state=MessageState.QUEUED,
                    type=EXCHANGE_TYPE,
                    remote=recipient.id,
                    created_at=envelope.get("created_at"),
                )
            except Exception as exc:  # noqa: BLE001
                log.debug("index insert (exchange) failed for %s: %s", message_id, exc)
        self.exchanges_sent += 1
        log.info(
            "EXCHANGE_SENT message_id=%s recipient=%s route=%s offers=%d "
            "subscriptions=%d routes=%d",
            message_id, recipient.id, route,
            len(envelope["payload"]["offers"]),
            len(envelope["payload"]["subscriptions"]),
            len(envelope["payload"]["routes"]),
        )
        return True

    def _fed_offers(self) -> list[dict[str, Any]]:
        """The federation-visible offer entries (T-116: ``offer[].fed``).

        Entries with a truthy ``fed`` flag travel verbatim (a later limit
        field rides along); everything else stays local.
        """
        return [dict(e) for e in self.fed_config.offer if e.get("fed")]

    # ------------------------------------------------------------------ #
    # T-117: the namespaced import view of the remote capability catalog
    # ------------------------------------------------------------------ #

    def _imported_claim_caps(self) -> list[dict[str, Any]]:
        """Valid imported instances as claimable heartbeat entries (T-117).

        The import view of the exchange's remote catalog: one heartbeat entry
        per mirrored offer whose pin is ``pinned`` —
        ``{"name": "federation:<cluster_id>:<capability>", "claimable": True}``.
        Two visibility rules: drift instances (pin ``invalid``) are absent —
        dead until the pinned form returns on a fresh exchange — and strict
        grants that do not name this cluster are absent (T-116: not granted
        → not claimable, the mirror itself stays verbatim). Requires the
        capability exchange wired (the import path owns the catalog store).
        """
        if self.exchange is None or self.exchange.index is None:
            return []
        try:
            rows = self.exchange.index.imported_caps()
        except Exception as exc:  # noqa: BLE001 — the report must never break the heartbeat
            log.warning("imported_caps view failed: %s", exc)
            return []
        out: list[dict[str, Any]] = []
        for row in rows:
            if row.get("state") != MetadataIndex.PIN_PINNED:
                continue
            if not row.get("cluster_id") or not row.get("capability"):
                continue
            # T-116: a strict grant that names another cluster is never
            # claimable (no silent import); missing grant fields = legacy
            # (compat, claimed at the default limits).
            grant = parse_grant(row.get("offer"), capability=str(row["capability"]))
            if (
                grant is not None
                and grant.strict
                and not grant.grants_to(self.fed_config.node_name)
            ):
                continue
            out.append(
                {
                    "name": namespaced(
                        str(row["cluster_id"]), str(row["capability"])
                    ),
                    "claimable": True,
                }
            )
        return out

    def _claim_sources(self) -> list[str]:
        """The capabilities the claim loop polls (T-117).

        The configured forward caps first (order stable), then every valid
        imported instance under its namespaced name. Local caps stay
        unprefixed — a namespaced name can never shadow one.
        """
        caps = list(self.forward_caps)
        for entry in self._imported_claim_caps():
            name = str(entry["name"])
            if name not in caps:
                caps.append(name)
        return caps

    def _ensure_recipient_crypto(self, recipient: Recipient) -> Crypto | V2Crypto | None:
        """Resolve (and cache) the recipient crypto for the sealed channel.

        Mirrors ``_get_transport``'s wiring: the factory result is cached in
        ``_cryptos`` (the pinned key wins in production); a ``None`` factory
        means crypto is never resolvable. Since T-111 the factory prefers a
        :class:`V2Crypto` (secretstream hybrid) when the node signs and the
        remote's verify key is known; the legacy v1 ``Crypto`` is the
        transition fallback.
        """
        crypto = self._cryptos.get(recipient.id)
        if crypto is not None:
            return crypto
        if self.crypto_factory is None:
            return None
        if recipient.id in self._cryptos:
            # A cached None: the factory already resolved nothing for it.
            return None
        try:
            crypto = self.crypto_factory(recipient)
        except Exception as exc:  # noqa: BLE001
            log.warning("crypto factory failed for recipient %s: %s", recipient.id, exc)
            crypto = None
        self._cryptos[recipient.id] = crypto
        return crypto

    def _inbox_loop(self) -> None:
        """Thread 4: drain the ``_self`` inbox + every transport's inbox.

        F-01: the listener's ``_self`` inbox (HTTP-received messages) is
        drained first, every cycle — it is not part of any transport tree.
        Legacy per-recipient dirs (pre-migration files) are drained last.
        """
        while not self._stop_event.is_set():
            self._inbox_cycle()
            for name in list(self.registry.transports):
                if self._stop_event.is_set():
                    break
                try:
                    self._process_transport_inbox(name)
                except Exception as exc:  # noqa: BLE001
                    log.error("inbox processing for transport %s failed: %s", name, exc)
            for recipient in self.fed_config.recipients:
                if self._stop_event.is_set():
                    break
                try:
                    self._process_legacy_recipient_inbox(recipient.id)
                except Exception as exc:  # noqa: BLE001
                    log.error(
                        "legacy inbox processing for %s failed: %s",
                        recipient.id, exc,
                    )
            # C1 (Copilot-Runde 2): the executor's completion poll — a light
            # check per inbox cycle for the open result-return correlations
            # (the local tasks a federated forward was re-submitted as). A
            # completed local task's result rides back to its origin from
            # here; the poll is a no-op SELECT when nothing is open.
            try:
                self._result_return_cycle()
            except Exception as exc:  # noqa: BLE001 — the poll must not kill the drain
                log.error("result return cycle failed: %s", exc)
            # R3-5 (c): the poll list follows the open result-return
            # correlations each cycle (routes ride with them; consumed rows
            # drop their poll id).
            try:
                self._refresh_result_polls()
            except Exception as exc:  # noqa: BLE001 — the refresh must not kill the drain
                log.error("result poll refresh failed: %s", exc)
            self._sleep(self.inbox_interval)

    def _inbox_cycle(self) -> int:
        """One inbox cycle (B5, split out of ``_inbox_loop`` for tests).

        F-01: the listener's ``_self`` inbox (HTTP-received messages) is
        drained first, every cycle — it is not part of any transport tree.
        Right after it the fair-use hold queue SWEEPS once per cycle
        (``_fairuse_queue_sweep``): held tasks resume when the budget fits
        and expire fristgerecht at the Frist — without the sweep they
        would die quietly in the inbox (Copilot round 2 #5-B5). Returns
        the number of queue entries that changed state (0 when the sweep
        failed — the drain keeps running).
        """
        try:
            self._process_self_inbox()
        except Exception as exc:  # noqa: BLE001 — a bad message must not kill the drain
            log.error("inbox processing for %s failed: %s", _SELF_REMOTE, exc)
        # B5 (Copilot #5): the sweep rides the inbox cycle, fenced
        # try/except like its neighbours — a sweep failure never kills
        # the drain.
        try:
            changed = self._fairuse_queue_sweep()
        except Exception as exc:  # noqa: BLE001 — the sweep must not kill the drain
            log.error("fair-use queue sweep failed: %s", exc)
            return 0
        return int(changed or 0)

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    def _sleep(self, seconds: float) -> None:
        """Sleep that stays responsive to ``_stop_event``."""
        deadline = time.monotonic() + max(0.0, seconds)
        while not self._stop_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(0.2, remaining))

    def _install_signal_handlers(self) -> None:
        # signal.signal() only works in the main thread of the main
        # interpreter. When the daemon is driven from a worker thread (e.g.
        # the smoke test) we skip installation — shutdown is still possible
        # via ``stop()``.
        if threading.current_thread() is not threading.main_thread():
            return
        signal.signal(signal.SIGTERM, self._on_term)
        signal.signal(signal.SIGINT, self._on_term)

    def _on_term(self, *_: Any) -> None:
        log.info("received shutdown signal, stopping federation-daemon …")
        self._stop_event.set()

    def run(self) -> None:
        """Start the four threads and block until shutdown."""
        self._install_signal_handlers()
        log.info(
            "federation-daemon starting (node=%s base_url=%s recipients=%s "
            "transports=%s forward_caps=%s)",
            self.client.meta.get("node_id"),
            getattr(self.client, "base_url", ""),
            [r.id for r in self.fed_config.recipients],
            sorted(self.registry.transports),
            self.forward_caps,
        )
        self.base_dir.mkdir(parents=True, exist_ok=True)
        # T-118: reconcile before the threads start so the manifest gate and
        # the transport directories are consistent from stage one.
        try:
            self.registry.reconcile()
        except Exception as exc:  # noqa: BLE001 — a bad manifest must not kill the start
            log.warning("startup registry reconcile failed: %s", exc)
        self._write_status()

        for name, target in (
            ("heartbeat", self._heartbeat_loop),
            ("claim", self._claim_loop),
            ("sync", self._sync_loop),
            ("inbox", self._inbox_loop),
            ("exchange", self._exchange_loop),
        ):
            t = threading.Thread(target=target, daemon=True, name=name)
            t.start()
            self._threads.append(t)

        try:
            while not self._stop_event.is_set():
                time.sleep(0.5)
        finally:
            self._stop_event.set()
            for t in self._threads:
                if t.is_alive():
                    t.join(timeout=_SHUTDOWN_GRACE)
            # Close any connected transports.
            for tp in self._transports.values():
                try:
                    tp.close()
                except Exception:  # noqa: BLE001
                    pass
            self._write_status()
            log.info("federation-daemon stopped")

    def stop(self) -> None:
        """Request a graceful shutdown from outside the process."""
        self._stop_event.set()


def backoff_of(client: RelayClientLike) -> float:
    """Best-effort read of the relay client's auth backoff (0 if unknown)."""
    try:
        return float(client._current_backoff())
    except Exception:  # noqa: BLE001
        return 0.0


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="federation-daemon",
        description="IOWAP Federation Node daemon — bridges capabilities between relays.",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="Log level (DEBUG/INFO/WARNING/ERROR). Default: env RELAY_LOG_LEVEL or INFO.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to node.yaml (default: ~/.relay/node.yaml).",
    )
    return parser


def _setup_logging(level: str | None) -> None:
    lvl = level or os.environ.get("RELAY_LOG_LEVEL", "INFO")
    numeric = getattr(logging, lvl.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _default_forward_caps(fed_config: NodeConfig) -> list[str]:
    """Derive the forward capability list from the node config.

    The ``federation.forward_caps`` list in node.yaml is the explicit source;
    falling back to the capability names of the local ``offer`` (the caps
    this node bridges to recipients). Tests pass an explicit list directly.
    """
    # ``load_node_config_from_dict`` does not currently parse ``forward_caps``;
    # read it from the offer capability names as a sensible default.
    caps: list[str] = []
    for entry in fed_config.offer:
        name = entry.get("name") or entry.get("capability")
        if name and name not in caps:
            caps.append(str(name))
    return caps


def _build_transport_factory(cfg: dict[str, Any]) -> TransportFactory:
    """Build the real transport factory from relay cfg (T-118).

    One wrapper per registered transport NAME. The HTTP wrapper is used in
    its routed mode: it reads ``outbox/<transport>/`` and resolves the
    endpoint + bearer token per file from the envelope's route (the daemon
    wires ``route_config``/``route_cryptos`` onto the wrapper). No
    ``connect()`` — nothing peer-shaped is needed.
    """
    from federation.transports.http_transport import HttpTransport

    def factory(manifest: TransportManifest) -> TransportLike:
        if manifest.name == "http":
            wrapper = HttpTransport(cfg)
            return wrapper  # type: ignore[return-value]
        raise LookupError(
            f"no transport wrapper implemented for {manifest.name!r} "
            "(drop a wrapper or register a implemented transport)"
        )

    return factory


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.log_level)
    try:
        from nodes.common.node_utils import load_meta
        from nodes.common.relay_client import RelayClient, _effective_config

        meta = load_meta()
        cfg = _effective_config()
        client: RelayClientLike = RelayClient(meta, cfg)  # type: ignore[assignment]
    except Exception as exc:  # noqa: BLE001
        print(f"federation-daemon: failed to initialise relay client: {exc}",
              file=sys.stderr)
        return 1

    fed_config = load_node_config(args.config)
    if not fed_config.recipients:
        print(
            "federation-daemon: no recipients configured in node.yaml "
            "(federation.recipients)",
            file=sys.stderr,
        )
        return 1

    # T-113: the pairing gate — one identity key per node (auto-generated in
    # node.yaml), one node-level state.db for the pairing store.
    from federation.pairing import (
        PairingManager,
        load_or_create_identity_key,
        load_or_create_signing_seed,
        make_listener_crypto_handles,
        make_recipient_crypto_factory,
    )
    from federation.paths import node_state_db_path

    try:
        identity_sk = load_or_create_identity_key(args.config)
        # T-111: the node's Ed25519 signing seed (auto-generated in
        # node.yaml) — the v2 envelopes are signed detached with it (M6).
        signing_seed = load_or_create_signing_seed(args.config)
        pairing_store = MetadataIndex(node_state_db_path())
        pairing = PairingManager(
            cluster_id=fed_config.node_name,
            identity_sk=identity_sk,
            index=pairing_store,
            # T-252: the hello offers the Ed25519 verify key alongside the
            # identity key — the v2 mesh ascends from the handshake without
            # a manual sign-key copy.
            sign_seed=signing_seed,
            # F7: attach gate — hellos without a verifiable sign offer do
            # not pin/attach (implied True by envelope_v2_only in config).
            sign_required=fed_config.pairing_sign_required,
        )
        # T-114: the exchange shares the pairing's node-level state.db —
        # the dedupe state and the remote capability catalog are durable.
        from federation.exchange import ExchangeManager

        exchange = ExchangeManager(
            cluster_id=fed_config.node_name, index=pairing_store
        )
    except Exception as exc:  # noqa: BLE001
        print(f"federation-daemon: failed to initialise the pairing gate: {exc}",
              file=sys.stderr)
        return 1

    forward_caps = _default_forward_caps(fed_config)
    # T-121: the fair-use budget persists in the node-level state.db (the
    # same store as the catalog mirrors) and enforcement is ON by default
    # (the explicit-off escape hatch is ``federation.fairuse.enforce``).
    from federation.fairuse import FairUseRegistry as _FairUseRegistry

    fairuse_registry = _FairUseRegistry(
        enforce=fed_config.fairuse.enforce,
        counters=pairing_store,
    )
    daemon = FederationDaemon(
        client,
        cfg,
        fed_config=fed_config,
        forward_caps=forward_caps,
        transport_factory=_build_transport_factory(cfg),
        pairing=pairing,
        exchange=exchange,
        # T-249: the node-level state.db is also the metadata index (T-110:
        # the reply correlation must survive a restart in production, not
        # only in the tests that wire it explicitly — the async return leg
        # completes stages through this same durable source) and the results
        # store of the async return leg. One durable source per concern,
        # sharing the fair-use counters' db (T-121).
        index=pairing_store,
        result_store=pairing_store,
        # T-113: the handshake provides the recipient key (pinned after the
        # relay's approval); the manual ``age_recipient`` stays the fallback.
        # T-111: the signing seed upgrades a pinned pairing to the v2
        # sealed channel (the remote's ``sign_public_key`` decides).
        crypto_factory=make_recipient_crypto_factory(
            local_sk=identity_sk, pairing=pairing, sign_seed=signing_seed
        ),
        fairuse_registry=fairuse_registry,
        # A4 (Copilot review round 2): the daemon owns the SAME receiver
        # handles the listener entry builds — one per attached pairing,
        # keyed by the sender's signing fingerprint (the v2 sender_fp) —
        # so the shared-transport drain decrypts sealed files instead of
        # deleting them on the empty-scope miss.
        receiver_handles=make_listener_crypto_handles(
            pairing, local_sk=identity_sk, sign_seed=signing_seed
        ),
    )
    daemon.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
