"""HTTP/HTTPS federation transport backend (V1, T-095 / T-101 / T-102).

The transport talks **only** to the remote FedNode's own HTTP listener
(``POST {endpoint}/fed/v1/inbox``, ``GET {endpoint}/fed/v1/results/{id}``,
``POST {endpoint}/fed/v1/ack``, ``GET {endpoint}/fed/v1/discover``). It
never reaches a remote relay's scheduler directly — that is the job of the
remote FedNode, which re-submits the task into its own local relay.

What this version does:

* ``connect`` stores an ``httpx.Client`` session; raises on unreachable.
* ``sync_outbox`` POSTs each pending outbox file to ``/fed/v1/inbox``
  exactly as written (since T-111 the node seals the envelope at the
  Outbox write point — M2 — so the transport moves the sealed body
  opaquely). The receiver returns an inline ACK
  (``accepted``/``rejected``/``failed``); on ``accepted`` the outbox
  file is moved to ``archive/`` and a ``POST /fed/v1/ack`` is sent back
  so the receiver can free state (T-102). On ``rejected`` the file is
  archived (terminal). On ``failed`` or no-ACK the file stays and is
  retried per :class:`RetryPolicy` (exponential backoff + full jitter).
* ``sync_inbox`` polls ``/fed/v1/results/{id}`` for pending ids and
  writes any 200-response payload as an inbox file atomically.
* ``discover_capabilities`` GETs ``/fed/v1/discover`` and returns the
  parsed JSON list.

Atomic file I/O (``.tmp_<id>`` + ``os.replace``) is used for inbox
writes and outbox archival via :mod:`federation.lifecycle` helpers.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx

from federation.ack import (
    ACK_STATUS_ACCEPTED,
    ACK_STATUS_REJECTED,
    SenderAck,
)
from federation.index import MetadataIndex
from federation.lifecycle import (
    LifecycleRegistry,
    MessageState,
    RetryPolicy,
    atomic_write_json,
)
from federation.transport import Transport

log = logging.getLogger("federation.http")

# Endpoints (P2P API, served by both FedNodes identically).
INBOX_PATH = "/fed/v1/inbox"
RESULTS_PATH = "/fed/v1/results"  # /{message_id} appended
DISCOVER_PATH = "/fed/v1/discover"
ACK_PATH = "/fed/v1/ack"

# R3-5 (Copilot-Runde 3, the docs security posture): the admitted
# message-id class — the same rule the listener validates on every wire id
# (F1: ``GET /fed/v1/results/{id}``). The sync_inbox write site names the
# LOCAL inbox file from an id the PEER CONTROLS, so the same class + the
# containment belts apply here (no leading dot, no separator, no ``..``).
_MESSAGE_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")


def _safe_message_id(mid: str) -> bool:
    """Is ``id`` inside the admitted naming class (a filename-safe role)?"""
    if not mid:
        return False
    return bool(_MESSAGE_ID_RE.match(mid)) and ".." not in mid

# Default per-request timeout. The listener is on a trusted peer; a few
# seconds is plenty and keeps a hung peer from blocking the sync cycle.
DEFAULT_TIMEOUT = 10.0


class HttpTransport(Transport):
    """HTTP transport — talks to the remote FedNode's P2P listener."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self._client: httpx.Client | None = None
        self._url: str = ""
        self._token: str = ""
        # Pending remote task ids the caller wants results polled for.
        # R3-5 (Copilot-Runde 3): ``{id: route}`` — each id is polled
        # through EXACTLY its bound route's client; ``route=None`` is the
        # legacy flat form (a set) which keeps the pre-R3-5
        # every-configured-route pull. Set via the :prop:`pending_ids`
        # property (both forms normalize), the daemon's
        # :meth:`register_pending_ids` (the C1 submit's poll registration)
        # or :meth:`FederationDaemon._refresh_result_polls` (the per-cycle
        # index-driven registration) — minimal T-095 contract; the full
        # poll loop is T-096.
        self._pending_ids: dict[str, str | None] = {}
        # Optional injected httpx transport (MockTransport in tests).
        self._mock_transport: httpx.BaseTransport | None = None
        # T-118 routed mode. ``route_config`` maps a full route
        # (``<transport>~<target>``) → ``(target, bearer_token)``; when
        # wired by the daemon the wrapper works WITHOUT ``connect()`` and
        # resolves endpoint + token per outbox file from its route.
        # Since T-111 the wrapper carries NO crypto: the envelope is
        # sealed at the Outbox write point (M2) and moved opaquely here.
        self.route_config: dict[str, tuple[str, str]] | None = None
        self._routed_clients: dict[str, httpx.Client] = {}
        # Copilot review 2026-12-13 (B2): plaintext http:// is denied by
        # default; the daemon wires this from
        # ``federation.allow_http_transports`` (explicit opt-in).
        self.allow_http: bool = False
        # Optional explicit archive directory for outbox files after
        # acceptance (wired by the daemon: ``<root>/archive/<transport>``).
        # Default (None) keeps the legacy ``outbox_dir.parent / "archive"``.
        self.archive_dir: Path | None = None
        # Lifecycle (T-102). Optional registry + retry policy.
        self.registry: LifecycleRegistry | None = None
        self.retry_policy: RetryPolicy = RetryPolicy()
        # T-103 metadata index. When wired (by the daemon), the transport
        # mirrors state transitions into it on every ACK outcome. Optional
        # — the transport works without it (pre-T-103 behaviour).
        self.index: MetadataIndex | None = None
        # SenderACK ledger is created lazily per sync_outbox call (needs
        # the outbox/ + archive/ dirs). Kept on the instance for status.
        self.sender_ack: SenderAck | None = None

    # ------------------------------------------------------------------ #
    # Connection
    # ------------------------------------------------------------------ #
    def connect(self, url: str, token: str) -> None:
        """Open a session to the remote FedNode listener.

        Raises ``httpx.HTTPError`` (or a subclass) if the peer is
        unreachable. ``url`` is the peer endpoint base (e.g.
        ``https://fed-b:8791``); trailing slashes are normalised.
        """
        if not url:
            raise ValueError("connect: url must be non-empty")
        if not token:
            raise ValueError("connect: token must be non-empty")
        # B2 (Copilot review 2026-12-13): a bearer token over plain http
        # rides the wire unencrypted. Denied by default — the explicit
        # opt-in (``federation.allow_http_transports``) warms the LAN-intent
        # case with a loud warning only.
        if url.lower().startswith("http://"):
            if not self.allow_http:
                log.error(
                    "FED_HTTP_DENIED: %s targets unencrypted http:// — "
                    "bearer tokens and federation payloads would ride in "
                    "the clear. Set federation.allow_http_transports: true "
                    "in node.yaml to opt in explicitly.",
                    url,
                )
                raise ValueError(
                    f"insecure transport denied: {url} uses http:// "
                    "(opt in via federation.allow_http_transports)"
                )
            log.warning(
                "FED_HTTP_PLAINTEXT: bearer token over unencrypted http "
                "(target=%s) — move the pairing to https:// or an "
                "encrypted transport",
                url,
            )
        self._url = url.rstrip("/")
        self._token = token
        headers = {"Authorization": f"Bearer {token}"}
        self._client = httpx.Client(
            base_url=self._url,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
            transport=self._mock_transport,
        )
        # Probe the peer with a cheap GET. The listener's discover endpoint
        # is the lightest reachable route; an unreachable peer raises here.
        # We swallow 401/403 (still "reachable") but bubble network errors.
        try:
            self._client.get(DISCOVER_PATH).raise_for_status()
        except httpx.HTTPStatusError as e:
            # 4xx means the peer is up but auth/config is wrong — still a
            # connect failure for our purposes, but distinct from a network
            # error. Close the half-open client and re-raise with context.
            self._client.close()
            self._client = None
            raise ConnectionError(
                f"peer {self._url} reachable but rejected probe: {e.response.status_code}"
            ) from e
        except httpx.HTTPError:
            # Network-level failure: close the half-open client and re-raise.
            self._client.close()
            self._client = None
            raise

    def _require_client(self) -> httpx.Client:
        if self._client is None:
            raise RuntimeError("HttpTransport not connected — call connect() first")
        return self._client

    # ------------------------------------------------------------------ #
    # R3-5: the poll list (id → route binding)
    # ------------------------------------------------------------------ #
    @property
    def pending_ids(self) -> dict[str, str | None]:
        """The poll list — ``{id: route}`` (``None`` = the legacy flat form:
        that id is pulled through EVERY configured route as before R3-5;
        a route string binds the id to exactly that route's client)."""
        return self._pending_ids

    @pending_ids.setter
    def pending_ids(self, value: Any) -> None:
        self._pending_ids = self._normalize_pending(value)

    @staticmethod
    def _normalize_pending(value: Any) -> dict[str, str | None]:
        if value is None:
            return {}
        if isinstance(value, dict):
            return {
                str(mid): (None if route is None else str(route))
                for mid, route in value.items()
            }
        if isinstance(value, (set, frozenset, list, tuple)):
            return {str(mid): None for mid in value}
        raise TypeError("pending_ids: a set (flat form) or a {id: route} dict")

    def register_pending_ids(
        self, mapping: dict[str, str | None]
    ) -> None:
        """R3-5 (c): merge/overwrite id→route poll bindings.

        The daemon's submit-time poll registration: the origin's stage id
        becomes a routable poll id the moment its result-return correlation
        is recorded. Existing bindings for OTHER ids (and the legacy flat
        entries) stay untouched."""
        for mid, route in mapping.items():
            self._pending_ids[str(mid)] = None if route is None else str(route)

    def _client_for_route(self, route: str) -> httpx.Client | None:
        """Resolve the client for one outbox file's route (T-118 routed mode).

        Routed mode (``route_config`` wired): the route's entry supplies
        target + bearer token; the client is built lazily and cached per
        route. A route without a configured entry → ``None`` (the file stays
        queued — the operator may add the config later).

        Legacy mode (``connect()`` called): the single client serves every
        file.
        """
        if self.route_config is not None:
            if route not in self.route_config:
                return None
            if route not in self._routed_clients:
                target, token = self.route_config[route]
                # B2 (Copilot review 2026-12-13): plaintext http:// routes
                # are denied by default (the opt-in keeps the LAN-intent
                # case with a warning).
                if target.lower().startswith("http://") and not self.allow_http:
                    log.error(
                        "FED_HTTP_DENIED: route %s targets unencrypted "
                        "http:// (bearer token in the clear) — set "
                        "federation.allow_http_transports: true to opt in "
                        "explicitly. The route stays queued.",
                        route,
                    )
                    return None
                # F9: same loud warning for the routed mode's per-token
                # clients (config chooses plaintext on purpose — warn).
                if token and target.lower().startswith("http://"):
                    log.warning(
                        "FED_HTTP_PLAINTEXT: bearer token over unencrypted "
                        "http (route=%s target=%s) — move the pairing to "
                        "https:// or an encrypted transport",
                        route, target,
                    )
                self._routed_clients[route] = httpx.Client(
                    base_url=target.rstrip("/"),
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=DEFAULT_TIMEOUT,
                    transport=self._mock_transport,
                )
            return self._routed_clients[route]
        return self._client

    # ------------------------------------------------------------------ #
    # sync_outbox
    # ------------------------------------------------------------------ #
    def sync_outbox(self, outbox_dir: Path) -> list[str]:
        """Send each pending outbox file to the remote via POST /fed/v1/inbox.

        Returns the list of ``message_id``s the remote **accepted** (HTTP
        202 + ``status=accepted`` inline ACK). On a non-202 response, or
        when the inline ACK is ``failed``/missing, the file is left in
        place and retried per :class:`RetryPolicy` (backoff + jitter); a
        message past ``max_attempts`` is moved to ``FAILED`` and left for
        the daemon to archive. ``rejected`` ACKs archive the file
        immediately (terminal). A network error stops the cycle and
        re-raises so the daemon can back off the whole peer.

        Each file is POSTed exactly as the node wrote it — since T-111
        that body is the sealed envelope (M2, sealed at the Outbox write
        point); legacy plaintext files (keyless recipients) ride as-is.
        """
        client = None
        routed = self.route_config is not None
        if not routed:
            client = self._require_client()
        outbox_dir = Path(outbox_dir)
        if not outbox_dir.is_dir():
            return []
        archive_dir = self.archive_dir or (outbox_dir.parent / "archive")
        archive_dir = Path(archive_dir)
        archive_dir.mkdir(parents=True, exist_ok=True)
        sender_ack = SenderAck(
            outbox_dir=outbox_dir,
            archive_dir=archive_dir,
            registry=self.registry,
        )
        self.sender_ack = sender_ack

        # Collect outbox files, recursing into hash-partition subdirs (T-103).
        outbox_files = sorted(
            f for f in outbox_dir.rglob("*.json") if f.is_file()
        )
        accepted: list[str] = []
        for f in outbox_files:
            if f.name.startswith("."):
                continue
            try:
                payload = json.loads(f.read_text())
            except (json.JSONDecodeError, OSError) as e:
                log.warning("skipping unreadable outbox file %s: %s", f, e)
                continue
            message_id = payload.get("message_id")
            if not message_id:
                log.warning("outbox file %s has no message_id; skipping", f)
                continue

            # T-118 routed mode: each file names its route; the endpoint +
            # bearer token come from that route's per-route config.
            route = str(payload.get("route") or "")
            if routed:
                if not route:
                    log.warning(
                        "routed outbox file %s carries no route — leaving queued",
                        f.name,
                    )
                    continue
                client = self._client_for_route(route)
                if client is None:
                    log.warning(
                        "route %r has no configured endpoint/token — "
                        "leaving %s queued (the config may appear later)",
                        route, f.name,
                    )
                    continue

            # T-111: no sealing here — the node sealed the envelope at the
            # Outbox write point (M2). The file body goes on the wire
            # opaquely; the transport only needs the clear ``message_id``
            # (dedupe) and ``route`` (endpoint) routing fields.
            wire_payload: Any = payload

            # Send + handle the inline ACK. Per-file narrowing: legacy mode
            # resolved the client in _require_client(); routed mode via the
            # per-route config above. A missing client leaves the file
            # queued instead of crashing the cycle.
            send_client: httpx.Client | None = client
            if send_client is None:
                log.warning(
                    "no endpoint for route %r — leaving %s queued", route, f.name
                )
                continue
            try:
                resp = send_client.post(INBOX_PATH, json=wire_payload)
            except httpx.HTTPError as e:
                log.warning("POST /fed/v1/inbox failed for %s: %s", message_id, e)
                self._record_failure(message_id, "network_error")
                raise
            if resp.status_code == 202:
                try:
                    ack_body = resp.json()
                except json.JSONDecodeError:
                    ack_body = None
                status = sender_ack.handle_inbox_response(
                    message_id, ack_body, outbox_file=f
                )
                self._mirror_index_state(message_id, status)
                if status == ACK_STATUS_ACCEPTED:
                    accepted.append(message_id)
                    self._post_ack_back(message_id, status, send_client)
                elif status == ACK_STATUS_REJECTED:
                    self._post_ack_back(message_id, status, send_client)
                else:
                    # failed / unknown — retry path.
                    self._record_failure(message_id, f"ack={status}")
            elif resp.status_code == 409:
                # Receiver rejected as replay. Treat as a rejected ACK:
                # archive the file (terminal) so we don't loop forever.
                log.warning(
                    "peer rejected %s as replay — archiving", message_id
                )
                sender_ack.handle_inbox_response(
                    message_id,
                    {"status": ACK_STATUS_REJECTED, "message_id": message_id},
                    outbox_file=f,
                )
                self._mirror_index_state(message_id, ACK_STATUS_REJECTED)
                self._post_ack_back(message_id, ACK_STATUS_REJECTED, send_client)
            elif resp.status_code == 413:
                # T-109: the peer rejected the payload as too large. This is
                # terminal — the same payload cannot succeed on a retry, so
                # the message must not be re-queued. Mirror the 409 path:
                # archive + index mirror REJECTED + ack-back.
                log.warning(
                    "peer rejected %s as too large — terminal", message_id
                )
                sender_ack.handle_inbox_response(
                    message_id,
                    {"status": ACK_STATUS_REJECTED, "message_id": message_id},
                    outbox_file=f,
                )
                self._mirror_index_state(message_id, ACK_STATUS_REJECTED)
                self._post_ack_back(message_id, ACK_STATUS_REJECTED, send_client)
            else:
                log.warning(
                    "peer rejected %s: %s %s",
                    message_id,
                    resp.status_code,
                    resp.text[:200],
                )
                self._record_failure(message_id, f"http={resp.status_code}")
        return accepted

    def _mirror_index_state(self, message_id: str, ack_status: str) -> None:
        """T-103: mirror the sender's view of the state into the index.

        Maps the ACK outcome to a lifecycle state and updates the index row
        (if a transport has one wired). The mapping mirrors
        :meth:`SenderAck._advance_lifecycle` so the index stays in lock-step
        with the in-memory registry. Best-effort — a failure here is logged
        but never raised.
        """
        if self.index is None:
            return
        if ack_status == ACK_STATUS_ACCEPTED:
            target = MessageState.ARCHIVED
        elif ack_status == ACK_STATUS_REJECTED:
            target = MessageState.REJECTED
        else:
            return  # failed/unknown handled by _record_failure retry path
        try:
            self.index.update_state(message_id, target)
        except Exception as exc:  # noqa: BLE001
            log.debug("index mirror %s → %s failed: %s", message_id, target, exc)

    def _record_failure(self, message_id: str, reason: str) -> None:
        """Record a send failure; advance retry counter via the registry.

        T-103: the retry increment + FAILED mirror are also written to the
        index (best-effort), independent of the in-memory registry so the
        index stays consistent even when the transport has no registry
        wired (e.g. a transport used standalone).
        """
        # T-103: mirror the retry increment into the index.
        new_count = -1
        if self.index is not None:
            try:
                new_count = self.index.increment_retry(message_id)
            except Exception as exc:  # noqa: BLE001
                log.debug("index increment_retry %s failed: %s", message_id, exc)

        # In-memory registry path (advance the Lifecycle).
        if self.registry is not None:
            lc = self.registry.get(message_id)
            if lc is not None and lc.state in (
                MessageState.QUEUED, MessageState.SENT, MessageState.PENDING_REMOTE_RESPONSE
            ):
                delay = lc.record_retry(self.retry_policy)
                if delay < 0:
                    log.warning("message %s exhausted retries: %s", message_id, reason)
                else:
                    log.info(
                        "message %s will retry in %.1fs (reason=%s)",
                        message_id, delay, reason,
                    )

        # T-103: mirror FAILED into the index when retries are exhausted,
        # independent of the registry. We detect exhaustion by either the
        # in-memory record_retry returning -1 OR the index retry_count
        # reaching the policy's max_attempts.
        exhausted = False
        if self.registry is not None:
            lc = self.registry.get(message_id)
            if lc is not None and lc.state is MessageState.FAILED:
                exhausted = True
        if not exhausted and new_count >= 0 and new_count + 1 >= self.retry_policy.max_attempts:
            exhausted = True
        if exhausted and self.index is not None:
            try:
                self.index.update_state(message_id, MessageState.FAILED)
            except Exception as exc:  # noqa: BLE001
                log.debug("index FAILED mirror %s: %s", message_id, exc)

    def _post_ack_back(
        self, message_id: str, status: str, client: httpx.Client | None = None
    ) -> None:
        """POST /fed/v1/ack to the receiver so it can free state.

        Best-effort: a failure here is logged but does not raise — the
        sender's outbox file is already archived; the receiver's ledger
        entry will TTL-prune. ``client`` defaults to the legacy single
        session (``connect()`` mode); routed mode passes the per-route
        client.
        """
        client = client or self._client
        if client is None:
            return
        body = self.sender_ack.build_ack_request(message_id, status) if self.sender_ack else {
            "message_id": message_id,
            "status": status,
        }
        try:
            resp = client.post(ACK_PATH, json=body)
            if resp.status_code != 200:
                log.debug(
                    "ack-back for %s returned %s (non-fatal)", message_id, resp.status_code
                )
        except httpx.HTTPError as e:
            log.debug("ack-back for %s failed (non-fatal): %s", message_id, e)

    # ------------------------------------------------------------------ #
    # sync_inbox (minimal — full poll loop is T-096)
    # ------------------------------------------------------------------ #
    def _poll_one(self, client: httpx.Client, mid: str, inbox_dir: Path) -> str | None:
        """Poll one pending id via ``client`` and store a 200 body.

        Shared by the legacy and routed sync_inbox legs (A3): identical
        endpoint/format semantics — ``GET /fed/v1/results/{id}``, 404 →
        not ready (None), other non-200 → logged skip, non-JSON → logged
        skip, else the atomic inbox write. Returns the written id.

        R3-5 (a): the REMOTE controls the body's ``message_id`` (only the
        FALLBACK is our own generated pending id) — and either lands in a
        LOCAL file name. Outside the admitted message-id class (no leading
        dot, no separator, no ``..`` — the listener's F1 rule) an id is
        rejected BEFORE any write: the peer-supplied id writes NOTHING (a
        warning + None), and an unsafe pending id is never even requested.
        """
        if not _safe_message_id(mid):
            log.warning(
                "RESULT_POLL unsafe pending id %r — not requested, nothing written",
                mid,
            )
            return None
        try:
            resp = client.get(f"{RESULTS_PATH}/{mid}")
        except httpx.HTTPError as e:
            log.warning("GET /fed/v1/results/%s failed: %s", mid, e)
            raise
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            log.warning(
                "result poll for %s returned %s", mid, resp.status_code
            )
            return None
        try:
            body = resp.json()
        except json.JSONDecodeError as e:
            log.warning("result body for %s not JSON: %s", mid, e)
            return None
        # Use the message_id from the body if present, else the polled id —
        # R3-5 (a): sanitized either way; the peer's id is untrusted input.
        written_id = body.get("message_id", mid)
        written_id = "" if written_id is None else str(written_id)
        if not _safe_message_id(written_id):
            log.warning(
                "RESULT_POLL unsafe message_id %r from the peer (polled %s) "
                "— rejected, nothing written",
                written_id, mid,
            )
            return None
        _atomic_write_json(inbox_dir / f"{written_id}.json", body)
        return written_id

    def sync_inbox(self, inbox_dir: Path) -> list[str]:
        """Poll pending remote task results and write any as inbox files.

        Minimal T-095 contract: iterate the poll list (``pending_ids``),
        GET ``/fed/v1/results/{id}``, and on 200 write the body as an inbox
        file atomically. 404 → skip (not ready yet). Returns the ids newly
        written.

        Copilot review 2026-12-13, round 2 (A3): routed mode
        (``route_config`` wired) pulls through EACH configured route's own
        client (endpoint/format logic identical, the client is per route) —
        it no longer calls the legacy-only ``_require_client()`` which made
        every routed sync cycle raise. A route whose client is refused
        (e.g. the B2 plaintext-http:// denial) is skipped with a warning,
        like the routed ``sync_outbox``. Legacy mode (``connect()``) is
        unchanged.

        R3-5 (Copilot-Runde 3): the poll list is ROUTE-SCOPED — a bound id
        (``pending_ids[id]`` = a route) is pulled through exactly its own
        route's client, never across foreign routes (the legacy flat
        ``None`` entries keep the every-route pull). An EMPTY poll list (or
        an empty route map — the tokenless node) answers ``[]`` quietly
        before any client is built or required.
        """
        inbox_dir = Path(inbox_dir)
        inbox_dir.mkdir(parents=True, exist_ok=True)
        new_ids: list[str] = []
        pending = dict(self._pending_ids)
        if not pending:
            log.info("sync_inbox: nothing pending to poll")
            return []
        if self.route_config is not None:
            routes = sorted(self.route_config)
            if not routes:
                # R3-5 (d): the tokenless-all case — an EMPTY route map has
                # no channel to pull through; never build a client.
                log.info(
                    "sync_inbox: no configured routes (empty route map) — "
                    "nothing to poll"
                )
                return []
            clients = {
                route: self._client_for_route(route)
                for route in routes
            }
            for route in routes:
                client = clients[route]
                if client is None:
                    log.warning(
                        "route %r has no usable client — sync_inbox skips "
                        "it (the config may appear later)",
                        route,
                    )
                    continue
                for mid in sorted(pending):
                    bound = pending[mid]
                    # R3-5 (b): route-bound ids poll ONLY their route; the
                    # legacy flat (None) entries keep the every-route pull.
                    if bound is not None and bound != route:
                        continue
                    written = self._poll_one(client, mid, inbox_dir)
                    if written is not None and written not in new_ids:
                        new_ids.append(written)
            return new_ids
        client = self._require_client()
        for mid in sorted(pending):
            written = self._poll_one(client, mid, inbox_dir)
            if written is not None:
                new_ids.append(written)
        return new_ids

    # ------------------------------------------------------------------ #
    # discover
    # ------------------------------------------------------------------ #
    def discover_capabilities(self) -> list[dict[str, Any]]:
        """GET /fed/v1/discover → remote peer's capability offer list."""
        client = self._require_client()
        resp = client.get(DISCOVER_PATH)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, list):
            raise ValueError(
                f"discover: expected list, got {type(data).__name__}"
            )
        return data

    # ------------------------------------------------------------------ #
    # teardown
    # ------------------------------------------------------------------ #
    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
        for rc in self._routed_clients.values():
            try:
                rc.close()
            except Exception:  # noqa: BLE001
                pass
        self._routed_clients.clear()


# ---------------------------------------------------------------------- #
# helpers
# ---------------------------------------------------------------------- #
def _atomic_write_json(path: Path, obj: dict[str, Any]) -> None:
    """Write JSON to ``path`` atomically: tmp file + ``os.replace``.

    Thin wrapper over :func:`federation.lifecycle.atomic_write_json` so
    the transport uses the single source of truth.
    """
    atomic_write_json(path, obj)