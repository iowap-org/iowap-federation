"""FedNode P2P HTTP listener (T-095 / T-101 / T-102).

Serves the Peer-to-Peer API described in the master plan:

| Endpoint                  | Method | Behaviour                              |
|---------------------------|--------|----------------------------------------|
| ``/fed/v1/inbox``         | POST   | validate bearer, replay-check, decrypt (T-101), write to inbox/, 202 + inline ACK |
| ``/fed/v1/discover``      | GET    | return capability offer from node.yaml  |
| ``/fed/v1/results/{id}``  | GET    | serve a persisted result (T-249): 200 + correlation fields + envelope, 404 unknown, 501 without a result store |
| ``/fed/v1/ack``           | POST   | record sender's ACK, free state (T-102) |

Auth: every request carries ``Authorization: Bearer fed_t_<token>``. The
listener validates it against the set of tokens configured for the node's
peers (any configured peer may talk to us) — or against an explicit
``listener_token`` override.

E2EE (T-101): when a :class:`federation.crypto.Crypto` is supplied via
``crypto=`` (one per accepted sender fingerprint), incoming inbox bodies
are ciphertext envelopes that are decrypted *after* the cheap structural
checks and *before* the inbox write. Plaintext JSON is still accepted
(crypto-less mode) so the pre-T-101 tests keep passing.

Lifecycle (T-102): every accepted inbox POST runs through a
:class:`federation.lifecycle.ReplayGuard` — a duplicate ``message_id`` is
rejected with ``409`` + an inline ``rejected`` ACK *before* the inbox
write. ``POST /fed/v1/ack`` records the sender's confirmation that it
received our inline ACK (so we can free state). Writes are atomic
(``.tmp_<id>`` + ``os.replace``).

The listener is symmetric: both ends serve the same API. The remote
FedNode re-submits the task as a normal task into its own relay — that step
is the daemon's job (T-096), not the listener's.

The FastAPI app is constructed via ``create_listener_app(config)`` so tests
can pass an in-memory ``NodeConfig``; ``create_app_from_config_file(path)``
is the filesystem entry point for the daemon.
"""

from __future__ import annotations

import hmac
import json
import logging
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse

from federation.ack import (
    ACK_STATUS_ACCEPTED,
    ReceiverAck,
    clear_inbox_file_processed,
    inbox_accepted,
    inbox_file_processed,
    inbox_rejected,
    parse_ack_body,
)
from federation.config import NodeConfig, load_node_config
from federation.crypto import Crypto, CryptoError, SizeGuard, V2Crypto
from federation.envelope import (
    ENVELOPE_VERSION_V2,
    _is_v2_envelope,
    parse_created_at,
)
from federation.envelope import open as envelope_open
from federation.index import MetadataIndex
from federation.lifecycle import (
    MessageState,
    PersistentReplayGuard,
    ReplayGuard,
    atomic_write_bytes,
    emit_event,
)
from federation.pairing import HANDSHAKE_TYPE
from federation.paths import ensure_federation_dirs, federation_root

log = logging.getLogger("federation.listener")

# Header name for the bearer token. Stored as ``str | None``.
_AUTH = "Authorization"

# F1 (security review 2026-12-13): the ``message_id`` is a filename
# component on the inbox write (``<message_id>.json``) and a lookup key on
# the ack/results endpoints — a crafted id (``..``, a leading dot, a
# separator) must never leak out of these roles. The admitted alphabet is
# exactly what the wire uses in practice (uuid4, dots, dashes, underscores,
# ≤128 bytes — the same bound :class:`SizeGuard.check_envelope` asserts);
# the write site keeps its own containment belt (:func:`_assert_write_under`).
_MESSAGE_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")


# F-04 groundwork (kept deliberately small): an authenticated peer can POST
# an unbounded stream of unique ``message_id``s — every accepted POST writes
# one file. The daemon drains this directory, but while consumption is slow
# (or broken) the backlog must not grow until the disk fills. The cap sheds
# the *oldest* backlog files: a bounded, rotating inbox.
INBOX_MAX_FILES = 1000

# F5 (security review 2026-12-13): the hard ceiling of a request body. An
# authenticated peer could previously drive the process to buffer an
# arbitrarily large POST — Content-Length is prechecked and the read is
# chunked with the cap enforced mid-stream (413 on the first excess byte).
MAX_BODY_BYTES = 64 * 1024 * 1024

# F3 (security review 2026-12-13): bearer tokens carry a PEER attribution —
# the accepted tokens map to the cluster they belong to so results/ack and
# the pin check can scoping-check instead of trusting the shared channel.
# Two "not really a peer" markers exist for the back-compatible surfaces:
# the ``listener_token`` override (this node's own listener usage) and the
# dual-read legacy peer tokens (identity unknowable) — auth stays valid,
# attribution is None ⇒ legacy shared mode (behaviour of before, warned on
# the results/ack surfaces).
_LISTENER_PEER_ID = "__listener__"
_LEGACY_PEER_ID = "__legacy__"


def _accepted_token_peers(config: NodeConfig) -> dict[str, str]:
    """Build the ``{token: peer_id}`` map from the config sources (F3).

    ``Recipient.http_token`` of every configured recipient is the token
    that recipient presents on our listener (symmetric pairing token) and
    attributes to the recipient's cluster id. The explicit
    ``listener_token`` override maps to the special ``__listener__`` mark,
    the dual-read legacy peer tokens to ``__legacy__`` (identity unknown).
    First mapping wins on a double-wired token (a recipient token that is
    also the listener override stays attributable).
    """
    peers: dict[str, str] = {}
    for recipient in config.recipients:
        if recipient.http_token:
            peers.setdefault(recipient.http_token, recipient.id)
    for token in config.legacy_peer_tokens:
        peers.setdefault(str(token), _LEGACY_PEER_ID)
    if config.listener_token:
        peers.setdefault(config.listener_token, _LISTENER_PEER_ID)
    return peers


def _validate_message_id(mid: str) -> None:
    """Reject a ``message_id`` that would escape its naming role.

    Raises ``HTTP 400`` for anything outside ``^[A-Za-z0-9_][A-Za-z0-9._-]
    {0,127}$`` with no ``..`` inside — no leading dot, no separator, no
    traversal. Applied on every envelope/message id that reaches a
    filesystem or store path: inbox write, ``POST /fed/v1/ack``, ``GET
    /fed/v1/results/{id}``.
    """
    if not _MESSAGE_ID_RE.match(mid) or ".." in mid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"invalid message_id {mid!r}: allowed are up to 128 chars "
                "of [A-Za-z0-9_][A-Za-z0-9._-] without a leading dot or '..'"
            ),
        )


def _assert_write_under(inbox_dir: Path, name: str) -> Path:
    """Belt-and-braces path containment for the inbox write (F1).

    The ``message_id`` validator (F1) already keeps ids separator-free;
    this belt keeps the write honest regardless: the resolved target must
    stay under the resolved inbox directory (symlink/hardlink games and
    any future caller bug included). Raises ``HTTP 400`` (rejected, not
    stored) on the first escaping attempt.
    """
    root = Path(inbox_dir).resolve()
    resolved = (Path(inbox_dir) / name).resolve()
    if resolved != root and root not in resolved.parents:
        log.error(
            "MESSAGE_PATH_ESCAPE inbox=%s target=%s — write refused",
            inbox_dir,
            resolved,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="message path escapes the inbox directory",
        )
    return Path(inbox_dir) / name


def _bearer(authorization: str | None) -> str | None:
    """Extract the token from an ``Authorization: Bearer <tok>`` header."""
    if not authorization:
        return None
    if not authorization.lower().startswith("bearer "):
        return None
    return authorization.split(" ", 1)[1].strip() or None


def _rotate_inbox(
    inbox_dir: Path,
    max_files: int,
    grace_seconds: float = 600.0,
    *,
    now: float | None = None,
    reserve: int = 0,
) -> int:
    """Rotate (shed) the inbox backlog beyond the cap — AGED files only.

    F4 (security review 2026-12-13): the old behaviour shed the oldest
    files unconditionally, but those are the freshly ACKed messages a
    slow-draining peer is re-transmitting — shedding them destroys work
    the replay guard already forgot (a lost message, silently). Only
    files whose ``mtime < now - grace_seconds`` are shed; when the excess
    candidates are ALL still fresh, this raises ``HTTP 429`` with a
    ``Retry-After: grace_seconds`` header — the sender backs off, the
    backlog ages out, the daemon drains.

    ``reserve`` counts the message the caller is about to write: the
    rotation makes room for ``len(files) + reserve`` vs ``max_files`` so
    the cap holds *after* the accepted write.

    Returns the number of files removed. Never deletes a fresh file, and
    (R3-2) never an unprocessed one: a candidate is shed only when it is
    past the grace window AND carries the drain's processed marker — an
    ACKed backlog the daemon has not consumed yet keeps its promise.
    """
    max_files = max(1, int(max_files))
    grace = max(0.0, float(grace_seconds))
    now_ts = time.time() if now is None else float(now)
    try:
        files = [
            p
            for p in inbox_dir.glob("*.json")
            if p.is_file() and not p.name.startswith(".")
        ]
    except OSError as exc:
        log.warning("inbox rotation: could not list %s: %s", inbox_dir, exc)
        return 0
    excess = len(files) + max(0, int(reserve)) - max_files
    if excess <= 0:
        return 0
    ordered: list[tuple[int, str, Path]] = []
    for p in files:
        try:
            key = (p.stat().st_mtime_ns, p.name)
        except OSError:
            key = (0, p.name)  # unstatable → oldest-first (delete candidate)
        ordered.append((key[0], key[1], p))
    ordered.sort()
    candidates = ordered[:excess]
    # F4: only files past the grace window may be shed. A candidate whose
    # stat failed is mtime-0 (ancient) → sheddable.
    #
    # R3-2 (Copilot-Runde 3): grace alone is not the shed contract — the
    # candidate must also be WORK THE DRAIN ALREADY HANDLED (its processed
    # marker). The old rotation shed ACKed but unprocessed files: the
    # replay guard rejects the sender's re-transmissions, so shed work
    # was lost work. Unprocessed candidates stay in the cap accounting
    # (the 429 below counts them) and keep their processing promise.
    sheddable: list[Path] = []
    for _mtime, _name, p in candidates:
        try:
            mtime = p.stat().st_mtime
        except OSError:
            mtime = 0.0
        if mtime < now_ts - grace and inbox_file_processed(p):
            sheddable.append(p)
    if not sheddable:
        log.warning(
            "INBOX_CAP_GRACE dir=%s cap=%d files=%d — backlog beyond the "
            "cap but every excess candidate is either fresher than %.0fs "
            "or still unprocessed by the drain (no processed marker); "
            "refusing the message (429)",
            inbox_dir, max_files, len(files), grace,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "inbox backlog is over the cap and every excess file is "
                "still inside the shed grace window — retry later"
            ),
            headers={"Retry-After": str(int(grace) if grace >= 1 else 1)},
        )
    removed = 0
    for p in sheddable:
        try:
            p.unlink()
            removed += 1
        except OSError as exc:
            # the marker stays: a consumed file that refuses to leave keeps
            # its shed candidacy for the next overflow event
            log.warning("inbox rotation: could not remove %s: %s", p, exc)
            continue
        clear_inbox_file_processed(p)  # the shed file's marker is stale now
    if removed:
        log.warning(
            "INBOX_ROTATED dir=%s removed=%d over cap=%d (grace=%.0fs)",
            inbox_dir, removed, max_files, grace,
        )
    return removed


def _task_pin_verdict(
    index: MetadataIndex | None,
    envelope: Any,
    *,
    verified_sender_fp: str | None = None,
) -> str | None:
    """The T-117 import check on the task leg: compare against the pin.

    Only task envelopes (``type == "task"`` / ``direction == "forward"``)
    carry a capability form that can be misused; the sender cluster comes
    from the envelope's ``_origin.peer`` provenance, the capability from the
    envelope. Everything that cannot name a pin (no index, no cluster, no
    capability, no fingerprint on either side) passes — the compare is
    read-only and stateless.

    F3 identity leg: ``verified_sender_fp`` is the sender fingerprint the
    decryption channel PROVED (the v1/v2 open path checked it against the
    sender's own key) — the ``_origin.peer`` claim is unverifiable noise.
    When the pairing store binds that fingerprint to real clusters, the
    claim must be one of them (``"identity"`` verdict → 403
    ``PAIRING_IDENTITY_MISMATCH``); a fingerprint without any binding or
    an unverified plaintext channel keeps the legacy semantics.
    """
    if index is None or not isinstance(envelope, dict):
        return None
    etype = str(envelope.get("type") or "")
    direction = str(envelope.get("direction") or "")
    if etype != "task" and direction != "forward":
        return None
    peer = str((envelope.get("_origin") or {}).get("peer") or "")
    capability = str(envelope.get("capability") or "")
    # F3: claim ≠ identity — the claim must carry the verified channel's
    # fingerprint before the schema pin is even consulted.
    if verified_sender_fp and peer and capability:
        bound = index.pairings_by_fingerprint(verified_sender_fp)
        if bound and peer not in {row["cluster_id"] for row in bound}:
            return "identity"
    if not peer or not capability:
        return None
    return index.task_pin_check(
        peer, capability, envelope.get("schema_hash")
    )


def create_listener_app(
    config: NodeConfig,
    *,
    inbox_dir: Path | None = None,
    crypto: Crypto | V2Crypto | dict[str, Any] | None = None,
    size_guard: SizeGuard | None = None,
    replay_guard: ReplayGuard | PersistentReplayGuard | None = None,
    receiver_ack: ReceiverAck | None = None,
    index: MetadataIndex | None = None,
    inbox_max_files: int | None = None,
    envelope_v2_only: bool | None = None,
    result_store: MetadataIndex | None = None,
    db_path: Path | str | None = None,
    max_body_bytes: int | None = None,
    crypto_refresh: Callable[[], dict[str, Any]] | None = None,
) -> FastAPI:
    """Build the FedNode listener FastAPI app.

    ``inbox_dir`` overrides the default inbox directory (used by tests with a
    tmp_path). Defaults to ``federation_root() / "_self" / "inbox"`` — the
    "_self" remote is this node's own inbox for incoming federated messages.
    The daemon's inbox thread drains exactly this directory (F-01),
    so listener and daemon stay consistent on both entries: the
    ``create_listener_app`` default and the daemon.

    ``inbox_max_files`` caps the durable inbox backlog (F-04 groundwork):
    after every accepted write the oldest ``.json`` files beyond the cap are
    deleted. Defaults to :data:`INBOX_MAX_FILES`.

    E2EE (T-101 + T-111):
    * ``crypto`` — the seal handle for the expected sender: a
      :class:`federation.crypto.V2Crypto` (v2, the secretstream hybrid) or a
      :class:`federation.crypto.Crypto` (legacy v1 static box, dual-read).
      When supplied, inbox bodies are treated as ciphertext envelopes and
      decrypted after structural checks; the PLAINTEXT fallback is closed
      (M4/N3) — a plaintext body is rejected with 400 *unless* it is a
      ``handshake`` hello (the pairing bootstrap, W2).
    * ``envelope_v2_only`` — reject legacy v:1 envelopes outright
      (cut-over enforcement; T-111). Defaults to the node config's
      ``envelope_v2_only`` (False — the dual-read transition keeps v1
      readable, with a warning).
    * ``result_store`` — the :class:`~federation.index.MetadataIndex` the
      real ``GET /fed/v1/results/{id}`` (T-249) serves persisted results
      from (the async return leg: a result landing with no open stage is
      persisted into the node-level ``state.db`` and becomes pollable).
      Falls back to the legacy in-memory ``results`` dict; without any
      store the endpoint still answers 501.
    * ``size_guard`` — optional :class:`federation.crypto.SizeGuard` for
      the cheap pre-decryption DoS checks. Defaults to a fresh guard
      (NO default size ceiling — M7).

    Lifecycle (T-102 + F2):
    * ``replay_guard`` — optional :class:`federation.lifecycle.ReplayGuard`.
      Defaults to a fresh guard (1 h TTL). A duplicate ``message_id`` is
      rejected with ``409`` and an inline ``rejected`` ACK before the
      inbox write. When no explicit guard is passed, the app builds a
      :class:`federation.lifecycle.PersistentReplayGuard` (30 d TTL) over
      the durable database — the ``db_path`` param, falling back to the
      wired ``index``'s ``db_path`` — so dedupe survives a restart; with
      neither available the in-memory guard stays.
    * ``receiver_ack`` — optional :class:`federation.ack.ReceiverAck`
      ledger. Defaults to a fresh one. ``POST /fed/v1/ack`` records the
      sender's confirmation here.

    Freshness (F2): incoming envelopes carry ``created_at``; a v2 envelope
    without a parseable stamp is stale (409), and anything with a
    parseable stamp older than ``max_message_age_seconds`` (config,
    default 48 h) or more than 300 s in the future is rejected the same
    way (state key ``max_message_age_s``).
    """
    # F8 (security review 2026-12-13): FAIL CLOSED — a listener that faces
    # configured peers but has no crypto handle configured accepts nothing
    # but plaintext (and plaintext is closed for everything but the
    # handshake, M4/N3), so the build itself must fail loudly: peers CAN be
    # configured, the channel cannot deliver sealed envelopes without the
    # receiver handles. The explicit escape hatch
    # (``federation.allow_plaintext_legacy: true``) documents the
    # plaintext-only legacy listener.
    if (
        crypto is None
        and (config.recipients or config.legacy_peer_tokens)
        and not config.allow_plaintext_legacy
    ):
        raise RuntimeError(
            "F8 fail-closed: peering is configured but no crypto handles "
            "(crypto=) — this listener would silently refuse every sealed "
            "envelope. Configure the receiver crypto handles for your "
            "pairings, or set federation.allow_plaintext_legacy: true to "
            "explicitly run plaintext-only."
        )
    app = FastAPI(title="IOWAP FedNode", version="0.1.0")

    accepted = _accepted_token_peers(config)
    if inbox_dir is None:
        inbox_dir = federation_root() / "_self" / "inbox"
    inbox_dir = Path(inbox_dir)
    inbox_dir.mkdir(parents=True, exist_ok=True)

    guard = size_guard or SizeGuard()
    # F2: the durable replay guard when a node-level state.db is available
    # (explicit ``db_path`` param, else the wired index's db path) — the
    # in-memory guard forgets every seen id on a listener restart, an
    # at-least-once re-send after a crash would be accepted twice.
    if replay_guard is not None:
        replay = replay_guard
    else:
        replay_db: Any = db_path
        if replay_db is None and index is not None:
            replay_db = getattr(index, "db_path", None)
        if (
            replay_db is not None
            and str(replay_db) != ":memory:"
            and (isinstance(replay_db, str) or isinstance(replay_db, Path))
        ):
            replay = PersistentReplayGuard(replay_db)  # type: ignore[arg-type]
        else:
            replay = ReplayGuard()
    ack_ledger = receiver_ack or ReceiverAck()
    # T-111: the v2-only cut-over flag (config default + explicit override).
    v2_only = (
        config.envelope_v2_only if envelope_v2_only is None else envelope_v2_only
    )

    state: dict[str, Any] = {
        "config": config,
        "accepted_tokens": accepted,
        "inbox_dir": inbox_dir,
        "inbox_max_files": (
            int(inbox_max_files) if inbox_max_files is not None else INBOX_MAX_FILES
        ),
        "crypto": crypto,
        "envelope_v2_only": v2_only,
        "size_guard": guard,
        "replay_guard": replay,
        # F2: the freshness window (config federation.max_message_age_seconds,
        # default 48 h) — the staleness check in ``post_inbox``.
        "max_message_age_s": float(config.max_message_age_seconds),
        # F4: the inbox shed grace (config inbox_shed_grace_seconds).
        "inbox_shed_grace_s": float(config.inbox_shed_grace_seconds),
        # F5: the hard request-body ceiling (Content-Length precheck +
        # chunked read; 64 MiB default).
        "fed_max_body_bytes": int(
            max_body_bytes if max_body_bytes is not None else MAX_BODY_BYTES
        ),
        "receiver_ack": ack_ledger,
        # T-103 metadata index (optional). When wired, every accepted inbox
        # POST inserts a metadata row (receiver side) + is marked processed.
        "index": index,
        # Results the local relay has produced and exposed for polling.
        # T-095/T-096: populating this is the daemon's job; the listener
        # only needs to return them when present.
        "results": {},
        # T-249: the results store of the async return leg — the endpoint
        # serves persisted results from it (node-level state.db in prod).
        "result_store": result_store,
        # E2 (Copilot-Runde 2): the receiver handles are a BOOT SNAPSHOT —
        # a pairing approved after the boot never appears in it. The
        # daemon entry point wires the factory that rebuilds the map from
        # the pairing store; ``_extract_envelope`` rechecks on a handle
        # miss (per lookup: the SELECT is cheap, and the alternative — a
        # 30-s recheck tick — would keep a freshly approved sender waiting
        # for the whole interval).
        "crypto_refresh": crypto_refresh,
    }
    app.state.fed = state

    def _refresh_crypto_handles() -> None:
        """E2: re-check the pairing store for newly approved pairs.

        Rebuilds the handle map via the wired factory (the daemon entry
        point's ``make_listener_crypto_handles`` closure), then swaps it
        in atomically — only when it actually differs from the snapshot
        (an approval without a new handle keeps the snapshot). The
        factory is read-only (store SELECT + key decode), so a benign
        concurrent rebuild is the worst case.
        """
        factory = state.get("crypto_refresh")
        if not callable(factory):
            return
        try:
            fresh = factory() or {}
        except Exception as exc:  # noqa: BLE001 — a broken store must not kill the POST
            log.warning("listener crypto-handle refresh failed: %s", exc)
            return
        if not isinstance(fresh, dict):
            return
        if fresh != state["crypto"]:
            state["crypto"] = fresh
            log.info(
                "LISTENER_HANDLES_REFRESHED count=%d — a pairing attached "
                "after the boot snapshot is now served",
                len(fresh),
            )

    def _resolve_handle_for(
        raw: dict[str, Any],
    ) -> "Crypto | V2Crypto | None":
        """Resolve the receiver handle for an inbox body (E2 refresh leg).

        The snapshot lookup by the clear ``sender_fp`` (v2: the wire's
        routing field); on a miss the pairing store is rechecked once —
        a pairing approved AFTER the boot is served on the next POST,
        without a listener restart.
        """
        box: Crypto | V2Crypto | dict[str, Any] | None = state["crypto"]
        if isinstance(box, dict):
            box = box.get(str(raw.get("sender_fp") or ""))
            if box is not None:
                return box
            # a stamped map that does not contain the sender is a miss
            # exactly like the None case — both recheck.
        if _is_v2_envelope(raw):
            _refresh_crypto_handles()
            box = state["crypto"]
            if isinstance(box, dict):
                return box.get(str(raw.get("sender_fp") or ""))
        return box

    def _match_accepted_token(tok: str) -> str | None:
        """F3/F10: constant-time token lookup over the accepted map.

        The comparison loop is the only token check: a dict subscript on
        the raw token would leak slot-position timing; the accepted map
        must be probed with ``hmac.compare_digest`` over every entry.
        Returns the matched token's peer id (``None`` when nothing matched
        or the entry is one of the "not really a peer" markers, which the
        caller reads as legacy shared mode).
        """
        for candidate, peer in state["accepted_tokens"].items():
            if hmac.compare_digest(tok, candidate):
                return peer
        return None

    def _check_auth(authorization: str | None) -> None:
        tok = _bearer(authorization)
        if not tok or _match_accepted_token(tok) is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid or missing bearer token",
            )

    def _auth_peer(authorization: str | None) -> str | None:
        """F3: resolve the authenticated token to its peer id.

        ``None`` ⇒ legacy shared mode (the token is the listener override,
        a dual-read legacy token, or unattributable) — endpoint behaviour
        falls back to the pre-F3 semantics.
        """
        tok = _bearer(authorization)
        if not tok:
            return None
        peer = _match_accepted_token(tok)
        if peer in (None, _LISTENER_PEER_ID, _LEGACY_PEER_ID):
            return None
        return peer

    async def _read_body_capped(request: Request) -> bytes:
        """F5: the request body under a hard ceiling.

        The Content-Length header is prechecked (413 before a byte is read
        — an attacker's claimed size is free), then the body is read
        chunk-by-chunk with the ceiling enforced mid-stream: a reader never
        buffers more than ``state["fed_max_body_bytes"]``.
        """
        cap = int(state["fed_max_body_bytes"])
        length = request.headers.get("content-length")
        if length:
            try:
                declared = int(length)
            except ValueError:
                declared = -1
            if declared > cap:
                log.warning(
                    "BODY_TOO_LARGE declared=%d cap=%d — refused before read",
                    declared, cap,
                )
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=(
                        f"request body too large: declared {declared} bytes "
                        f"(limit {cap})"
                    ),
                )
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                log.warning("BODY_TOO_LARGE streamed=%d cap=%d", size, cap)
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=(
                        f"request body too large (limit {cap} bytes)"
                    ),
                )
            chunks.append(chunk)
        return b"".join(chunks)

    def _extract_envelope(
        body: bytes,
    ) -> tuple[dict[str, Any], str, dict[str, Any] | None]:
        """Parse + (optionally) decrypt the inbox body.

        Returns ``(plaintext_envelope, message_id, header)`` where
        ``header`` is the clear routing header of a ciphertext envelope
        (``None`` for a plaintext body). Raises ``HTTPException``
        (400/409-equivalent for crypto failures) on a malformed or
        tampered body. The cheap structural checks run *before* decryption
        (DoS guard).

        T-111 version dispatch by SHAPE (the wire carries its version in
        the clear — ``v``/``meta_sig``):

        * v2-shaped → opened with the v2 handle (signature first, then the
          secretstream hybrid). A listener whose handle is v1-only
          rejects the body (it cannot authenticate/decrypt v2).
        * v1-shaped (``nonce`` + ``ciphertext``) → legacy dual-read with a
          warning when the handle is v1; rejected when v2-only is
          enforced or no v1 handle exists.
        * plaintext body → accepted ONLY when it is a ``handshake`` hello
          (the pairing bootstrap) or no crypto is configured at all
          (legacy listeners); otherwise 400 — the E2EE fallback is
          closed (M4/N3).
        """
        crypto_box: Crypto | V2Crypto | None = state["crypto"]
        try:
            raw = json.loads(body)
        except json.JSONDecodeError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid JSON: {e.msg}",
            ) from e
        if not isinstance(raw, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="envelope must be a JSON object",
            )
        if isinstance(crypto_box, dict):
            # Copilot review 2026-12-13: the v2 wire carries ``sender_fp``
            # in the clear precisely so the receiver can pick the matching
            # handle (one per attached pairing).
            fp = str(raw.get("sender_fp") or "")
            crypto_box = crypto_box.get(fp)
        # E2 (Copilot-Runde 2): the receiver handles are a BOOT SNAPSHOT —
        # on a v2 miss the pairing store is rechecked once, so a pairing
        # approved AFTER the boot is served on the next POST (no restart).
        if _is_v2_envelope(raw) and crypto_box is None:
            crypto_box = _resolve_handle_for(raw)
        # (the v2/v1/plain branches below run on the parsed ``raw``)
        if _is_v2_envelope(raw):
            if not isinstance(crypto_box, V2Crypto):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "v:2 envelope but this listener has no v2 receiver "
                        "configured (signing key pin for the sender is "
                        "missing, T-111)"
                    ),
                )
            try:
                inner, header = envelope_open(crypto_box, raw, size_guard=guard)
            except CryptoError as e:
                # Tamper / wrong key / bad size — surface as a 400 so the
                # sender can move the message to REJECTED. Auth-bound
                # (only an authenticated peer can reach here).
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"decrypt failed: {e}",
                ) from e
            _validate_message_id(str(header["message_id"]))
            emit_event("MESSAGE_DECRYPTED", message_id=header["message_id"])
            return inner, header["message_id"], header
        # Heuristic: a v1 ciphertext envelope carries ``ciphertext`` +
        # ``nonce``; a plaintext envelope carries ``type``/``payload``.
        if crypto_box is not None and "ciphertext" in raw and "nonce" in raw:
            if state["envelope_v2_only"]:
                # T-111 acceptance 6: a v1 body to a v2-only listener is a
                # downgrade attempt, never honoured.
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="legacy v:1 envelope rejected (v2-only enforcement)",
                )
            if isinstance(crypto_box, V2Crypto):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "legacy v:1 envelope but no v1 receiver key is "
                        "configured for this pairing"
                    ),
                )
            try:
                inner, header = envelope_open(crypto_box, raw, size_guard=guard)
            except CryptoError as e:
                # Tamper / wrong key / bad size — surface as a 400 so the
                # sender can move the message to REJECTED. Auth-bound
                # (only an authenticated peer can reach here).
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"decrypt failed: {e}",
                ) from e
            log.warning(
                "ENVELOPE_V1_DUAL_READ message_id=%s — legacy static-"
                "crypto_box envelope accepted during the T-111 transition "
                "(no forward secrecy, unsigned meta)",
                header["message_id"],
            )
            _validate_message_id(str(header["message_id"]))
            emit_event("MESSAGE_DECRYPTED", message_id=header["message_id"])
            return inner, header["message_id"], header
        # Plaintext fallback — A5 (Copilot-Runde 2): the gate is closed by
        # CONFIGURATION, not by the look-up result. A plaintext body is
        # tolerated only for the handshake hello (the pairing bootstrap
        # rides plaintext by design, W2) or on an explicitly plaintext-only
        # listener: NO crypto configured at all AND the
        # ``federation.allow_plaintext_legacy`` hatch. A dict-mode handle
        # miss (unknown ``sender_fp``) or a crypto-less listener without
        # the hatch no longer rides the ``crypto_box is None`` pass-through
        # — a plaintext TASK is a 400 (+ MESSAGE_REJECTED).
        etype = str(raw.get("type") or "")
        if etype != HANDSHAKE_TYPE and not (
            not state["crypto"]
            and bool(getattr(state["config"], "allow_plaintext_legacy", False))
        ):
            raw_mid = raw.get("message_id")
            emit_event(
                "MESSAGE_REJECTED",
                message_id=raw_mid if isinstance(raw_mid, str) else "unknown",
                reason="plaintext-closed",
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "plaintext envelope rejected (plaintext-closed): this "
                    "listener enforces end-to-end encryption (v2 sealed "
                    "channel); only the handshake bootstrap rides plaintext"
                ),
            )
        message_id = raw.get("message_id")
        if not message_id or not isinstance(message_id, str):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="envelope.message_id is required",
            )
        _validate_message_id(message_id)
        return raw, message_id, None

    # ------------------------------------------------------------------ #
    # POST /fed/v1/inbox
    # ------------------------------------------------------------------ #
    @app.post("/fed/v1/inbox", status_code=status.HTTP_202_ACCEPTED)
    async def post_inbox(request: Request, authorization: str | None = Header(None)):
        _check_auth(authorization)
        # F3: resolve the authenticated peer BEFORE any side effects — the
        # index attribution and the identity checks rely on it.
        peer = _auth_peer(authorization)
        # F5: the body under the hard ceiling (413 before any parse).
        body = await _read_body_capped(request)
        if not body:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="empty body",
            )
        envelope, message_id, header = _extract_envelope(body)

        # F2 freshness: the envelope must be stamped with a plausible
        # ``created_at``. A v2 envelope is MANDATED to carry a parseable one
        # (absent/unparseable → stale); any message with a parseable stamp
        # must fit the age window (default 48 h; config
        # ``federation.max_message_age_seconds``) and no more than 300 s
        # into the future. A stale/forged-stamp message is a replay tool
        # (the receiver's dedupe TTL must not be outlived) — 409 + inline
        # rejected ACK, never written to the inbox.
        created_at_raw = (
            header.get("created_at") if header else envelope.get("created_at")
        )
        created_dt = parse_created_at(created_at_raw)
        now = datetime.now(UTC)
        if header is not None and header.get("v") == ENVELOPE_VERSION_V2:
            if created_dt is None:
                log.warning(
                    "MESSAGE_STALE message_id=%s — v2 envelope without a "
                    "parseable created_at (required)",
                    message_id,
                )
                emit_event(
                    "MESSAGE_REJECTED", message_id=message_id, reason="stale"
                )
                return JSONResponse(
                    status_code=status.HTTP_409_CONFLICT,
                    content=inbox_rejected(message_id, reason="stale"),
                )
        if created_dt is not None:
            age_s = (now - created_dt).total_seconds()
            future_s = (created_dt - now).total_seconds()
            if age_s > float(state["max_message_age_s"]) or future_s > 300.0:
                log.warning(
                    "MESSAGE_STALE message_id=%s age_s=%.0f future_s=%.0f "
                    "(window %.0fs)",
                    message_id, age_s, future_s, float(state["max_message_age_s"]),
                )
                emit_event(
                    "MESSAGE_REJECTED", message_id=message_id, reason="stale"
                )
                return JSONResponse(
                    status_code=status.HTTP_409_CONFLICT,
                    content=inbox_rejected(message_id, reason="stale"),
                )

        # T-117: the schema-pin gate — a task envelope whose ``schema_hash``
        # disagrees with the pinned form of the (sender cluster, capability)
        # pair is rejected rather than silently misused (the check the
        # concept's step 3 demands; the pin lives in the same index). The
        # compare is READ-ONLY — only an applied exchange imports a form —
        # and it runs BEFORE the replay guard so a rejection never consumes
        # the message's dedupe slot. F3: the verdict also carries the
        # VERIFIED sender fingerprint (the decryption channel proved it);
        # a forged ``_origin.peer`` claim against a bound fingerprint is an
        # identity mismatch, refused with 403 before anything else.
        verified_sender_fp = (
            str(header.get("sender_fp")) if header and header.get("sender_fp") else None
        )
        if verified_sender_fp:
            # Copilot review 2026-12-13 (B1): the drain-side correlation
            # binds attribution on this provenance — the file carries the
            # VERIFIED fingerprint next to the sender's own claim.
            envelope["_sender_fp"] = verified_sender_fp
        verdict = _task_pin_verdict(
            state["index"], envelope, verified_sender_fp=verified_sender_fp
        )
        if verdict == "identity":
            log.error(
                "PAIRING_IDENTITY_MISMATCH message_id=%s — the envelope's "
                "_origin.peer claim does not match the sender fingerprint "
                "the verified channel proved (claim≠identity)",
                message_id,
            )
            emit_event(
                "PAIRING_IDENTITY_MISMATCH",
                message_id=message_id,
                claimed=str((envelope.get("_origin") or {}).get("peer") or ""),
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "status": "rejected",
                    "message_id": message_id,
                    "reason": "pairing-identity",
                    "detail": "PAIRING_IDENTITY_MISMATCH: the _origin.peer "
                    "claim does not match the verified sender identity",
                },
            )
        if verdict == "mismatch":
            log.warning(
                "SCHEMA_PIN_REJECTED message_id=%s — the task envelope's "
                "schema_hash disagrees with the pinned form of the imported "
                "instance",
                message_id,
            )
            emit_event(
                "MESSAGE_REJECTED", message_id=message_id, reason="schema-pin"
            )
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content=inbox_rejected(message_id, reason="schema-pin"),
            )

        # F4: make room BEFORE the write (and BEFORE the replay guard — a
        # refused POST must not consume a dedupe slot). An aged backlog is
        # shed; a fully fresh backlog over the cap refuses the POST with
        # 429 Retry-After and deletes nothing.
        try:
            _rotate_inbox(
                Path(state["inbox_dir"]),
                int(state["inbox_max_files"]),
                float(state["inbox_shed_grace_s"]),
                reserve=1,
            )
        except HTTPException:
            # deliberate refusal — propagate as 429 without side effects
            raise
        except Exception as exc:  # noqa: BLE001 — rotation must not kill the POST
            log.warning("inbox rotation failed: %s", exc)

        # Replay guard — reject a duplicate *before* the inbox write. The
        # guard emits MESSAGE_REJECTED on its own; we surface an inline
        # ``rejected`` ACK so the sender can move the outbox file to
        # archive without retrying.
        if not state["replay_guard"].check_and_add(message_id):
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content=inbox_rejected(message_id, reason="replay"),
            )

        # Write the *plaintext* envelope to the inbox so the daemon's
        # inbox processor does not need to know about crypto. The body on
        # disk is the canonical inner envelope. F1: the write target is
        # belt-checked (containment) on top of the id validator.
        try:
            dest = _assert_write_under(
                Path(state["inbox_dir"]), f"{message_id}.json"
            )
        except HTTPException:
            emit_event(
                "MESSAGE_REJECTED", message_id=message_id, reason="path-escape"
            )
            raise
        payload_bytes = json.dumps(envelope, sort_keys=True).encode("utf-8")
        # F6: a failed write rolls back the replay slot — the message was
        # never stored, so a retry must re-enter cleanly (never a wrong
        # 409 replay); the caller backs off with 503 Retry-After.
        try:
            atomic_write_bytes(dest, payload_bytes)
        except Exception as exc:
            released = state["replay_guard"].release(message_id)
            log.error(
                "INBOX_WRITE_FAILED message_id=%s (%s) — replay slot "
                "released=%s; the sender must retry (503)",
                message_id, exc, released,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="inbox write failed — retry the message",
                headers={"Retry-After": "5"},
            ) from exc
        # F-04 groundwork: bound the durable backlog after every accepted
        # write — F4 moved the rotation before the write (a fresh backlog
        # refuses the POST, an aged one is shed); this after-call is the
        # belt for a directory the daemon drained while we rotated.
        try:
            _rotate_inbox(
                Path(state["inbox_dir"]),
                int(state["inbox_max_files"]),
                float(state["inbox_shed_grace_s"]),
            )
        except Exception:  # noqa: BLE001 — never fail the accepted POST
            pass
        # T-103: index the accepted message (receiver side). ``mark_processed``
        # is set here because the inbox write *is* the durable record; the
        # daemon's inbox processor will re-confirm via its own ``mark_processed``.
        idx: MetadataIndex | None = state["index"]
        if idx is not None:
            try:
                idx.insert(
                    message_id,
                    state=MessageState.ACKED,
                    type=envelope.get("type") if isinstance(envelope, dict) else None,
                    # F3: the ``remote`` slot is the SENDER — the peer the
                    # bearer token (and the crypto channel) attributed,
                    # never this node's own name. Empty when unattributable
                    # (legacy shared mode).
                    remote=peer or "",
                    capability=(
                        envelope.get("capability") if isinstance(envelope, dict) else None
                    ),
                    remote_task_id=(
                        str(envelope.get("remote_task_id") or "")
                        or None
                    ) if isinstance(envelope, dict) else None,
                    schema_hash=(
                        envelope.get("schema_hash") if isinstance(envelope, dict) else None
                    ),
                    size=len(payload_bytes),
                )
                idx.mark_processed(message_id)
            except Exception as exc:  # noqa: BLE001 — index must not break the listener
                log.warning("index insert (inbox) failed for %s: %s", message_id, exc)
        emit_event(
            "MESSAGE_ACKED",
            message_id=message_id,
            side="receiver",
            ack_status=ACK_STATUS_ACCEPTED,
        )
        log.info("MESSAGE_RECEIVED message_id=%s bytes=%d", message_id, len(body))
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content=inbox_accepted(message_id),
        )

    # ------------------------------------------------------------------ #
    # GET /fed/v1/discover
    # ------------------------------------------------------------------ #
    @app.get("/fed/v1/discover")
    async def discover(authorization: str | None = Header(None)):
        _check_auth(authorization)
        return JSONResponse(content=list(state["config"].offer))

    # ------------------------------------------------------------------ #
    # GET /fed/v1/results/{message_id}  — the async return leg (T-249)
    # ------------------------------------------------------------------ #
    @app.get("/fed/v1/results/{message_id}")
    async def get_results(message_id: str, authorization: str | None = Header(None)):
        _check_auth(authorization)
        # F1: the id is a store lookup key — validate before any query.
        _validate_message_id(message_id)
        # F3: an attributable peer polls results on ITS channel only.
        peer = _auth_peer(authorization)
        # T-249: a result the daemon persisted (it arrived with no open
        # stage) is served here — by its own message_id, or, as the
        # originator's view, by the stage id it correlates on (the
        # store's newest match). The legacy in-memory dict stays as the
        # daemon-populated fallback; without any store the endpoint says
        # so instead of pretending the id is unknown.
        store: MetadataIndex | None = state.get("result_store") or state["index"]
        if store is not None:
            if peer is None:
                log.warning(
                    "RESULTS_POLL_UNATTRIBUTED id=%s — legacy shared mode "
                    "(no peer binding for this token); serving unscoped",
                    message_id,
                )
                row = store.get_result(message_id)
            else:
                row = store.get_result_for_peer(message_id, peer)
            if row is not None:
                return JSONResponse(content=row)
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": f"no result for {message_id}"},
            )
        if peer is None:
            log.warning(
                "RESULTS_POLL_UNATTRIBUTED id=%s — legacy shared mode "
                "(no peer binding for this token)", message_id,
            )
        legacy = state["results"].get(message_id)
        if legacy is not None:
            return JSONResponse(content=legacy)
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=(
                "no result store wired — the async return leg "
                "(T-249) needs the node-level state.db as the result store"
            ),
        )

    # ------------------------------------------------------------------ #
    # POST /fed/v1/ack  — sender confirms it received our inline ACK
    # ------------------------------------------------------------------ #
    @app.post("/fed/v1/ack")
    async def post_ack(request: Request, authorization: str | None = Header(None)):
        _check_auth(authorization)
        # F3: an attributable peer frees only ids on its own channel; the
        # legacy shared mode keeps the prior behaviour (with its warning).
        peer = _auth_peer(authorization)
        if peer is None:
            log.warning(
                "ACK_UNATTRIBUTED — legacy shared mode (no peer binding "
                "for this token); ack accepted unscoped"
            )
        try:
            body = await _read_body_capped(request)
        except HTTPException:
            raise
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid JSON: {e.msg}",
            ) from e
        try:
            message_id, ack_status = parse_ack_body(parsed)
        except ValueError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e),
            ) from e
        # F1: the ack body's id is a ledger/free key — same validator.
        _validate_message_id(message_id)
        if peer is not None:
            # The attribution lives in the index: the row of the message
            # this id acks must name the authenticated peer as its sender.
            idx: MetadataIndex | None = state["index"]
            row = idx.get(message_id) if idx is not None else None
            if row is None or str(row.get("remote") or "") != peer:
                log.warning(
                    "ACK_FOREIGN message_id=%s peer=%s — the acked id does "
                    "not belong to the authenticated peer (403)",
                    message_id, peer,
                )
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": (
                            "ack denied: the message was not accepted from "
                            "the authenticated peer"
                        )
                    },
                )
        resp = state["receiver_ack"].record(message_id, ack_status)
        log.info(
            "ACK_RECEIVED message_id=%s status=%s", message_id, ack_status
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=resp,
        )

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok"}

    return app


def create_app_from_config_file(path: str | None = None) -> FastAPI:
    """Build the listener app from ``node.yaml`` (daemon entry point).

    Copilot review 2026-12-13 (F8 relocation): the receiver crypto handles
    are built HERE — one per attached inbound pairing, keyed by the
    sender fingerprint (the v2 wire carries ``sender_fp`` in the clear, so the
    lookup works). Copilot round 2 (A5): the refuse fires only when
    NOTHING is attached AND NOTHING is pending — a config that awaits its
    first hello boots handshake-only (dict mode; the sealed gate stays
    closed until the attach). A peering config with no attached pairing,
    no pending one and no ``federation.allow_plaintext_legacy`` still
    refuses to boot (fail-closed, F8) — the check must live at the daemon
    entry point, not in the generic ``create_listener_app`` factory,
    which has no access to the node's identity keys (that refusal broke
    every production boot).
    """
    config = load_node_config(path)
    # Ensure the default inbox directory exists. The daemon drains this
    # same directory (``_self`` inbox, F-01) — listener write target and
    # daemon drain target are the same path.
    inbox, _ = ensure_federation_dirs("_self")
    # T-249: the results endpoint is real — wire the node-level state.db
    # as the result store so a result persisted by the daemon's inbox
    # processor (no open stage at arrival) becomes pollable.
    from federation.index import MetadataIndex
    from federation.pairing import (
        PairingManager,
        load_or_create_identity_key,
        load_or_create_signing_seed,
        make_listener_crypto_handles,
    )
    from federation.paths import node_state_db_path

    index = MetadataIndex(node_state_db_path())
    identity_sk: bytes | None = None
    signing_seed: bytes | None = None
    pairing: PairingManager | None = None
    try:
        identity_sk = load_or_create_identity_key(path)
        signing_seed = load_or_create_signing_seed(path)
        pairing = PairingManager(
            cluster_id=config.node_name,
            identity_sk=identity_sk,
            index=index,
            sign_seed=signing_seed,
            sign_required=config.pairing_sign_required,
        )
    except Exception as exc:  # pragma: no cover - broken key store
        raise RuntimeError(f"federation listener boot failed: {exc}") from exc

    handles = make_listener_crypto_handles(
        pairing, local_sk=identity_sk, sign_seed=signing_seed
    )
    # A5 (Copilot-Runde 2) + R3-6 (Copilot-Runde 3): the entry ALWAYS
    # boots in DICT mode — an empty handle map is the fail-closed body
    # gate (plaintext tasks → 400 plaintext-closed; a v2 miss → E2
    # refresh) while handshake-only boots — the first hello rides
    # plaintext, the attach follows and the E2 refresh serves the real
    # handles — and attached-but-unpinned pairings keep the listener
    # alive. The legacy ``None`` (pre-T-101 crypto-less listener) only
    # ever comes from ``create_listener_app``'s default, never from this
    # daemon entry: a completely EMPTY pairing DB (the clean first
    # start, before any pairing row or outbound offer record exists)
    # must stay bootable, its body gate closed. The refuse below fires
    # ONLY for a peering config (recipients non-empty) with NOTHING
    # attached AND NOTHING pending (F8: the node could not serve any of
    # its configured peers — no silent plaintext task processing).
    crypto_arg: dict[str, Any] = handles
    if config.recipients and not handles and not config.allow_plaintext_legacy:
        rows = [
            row
            for state_name in ("attached", "pending")
            for direction in ("inbound", "outbound")
            for row in pairing.index.pairings_by_state(
                state_name, direction=direction
            )
        ]
        if not rows:
            raise RuntimeError(
                "F8 fail-closed: peering is configured but the node has no "
                "attached (or pending) pairing yet — the listener could not "
                "serve any peer. Attach the pairing pair(s) first "
                "(handshake) or set federation.allow_plaintext_legacy: true "
                "to explicitly run pre-T-101."
            )

    return create_listener_app(
        config,
        inbox_dir=inbox,
        # Copilot review 2026-12-13, round 2 (A2): the same index is the
        # listener-state's metadata index — without it the T-117 schema-pin
        # gate, the F3 identity check and the peer-bound ACKs are dead
        # (``state["index"]`` stayed None).
        index=index,
        result_store=index,
        # F2: the durable replay guard lives in the same node-level
        # state.db — dedupe survives a listener restart.
        db_path=node_state_db_path(),
        crypto=crypto_arg,
        # E2 (Copilot-Runde 2): the receiver handles above are a boot
        # snapshot — wire the SAME factory the snapshot used, so a pairing
        # approved after the boot is rebuilt on a handle miss (the POST
        # path rechecks once) instead of failing until the next restart.
        crypto_refresh=lambda: make_listener_crypto_handles(
            pairing, local_sk=identity_sk, sign_seed=signing_seed
        ),
    )