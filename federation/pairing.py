"""The pairing gate (T-113) — handshake state machine + key pinning.

Implements the concept's "The pairing gate" paragraph verbatim:

    A hello names a transport and a partner — every hello is its own
    approval decision, per transport times partner, not per registered
    transport. The hello carries the cluster id and the sender's key
    fingerprint; the federation node reports the pairing request to its
    relay, and the relay operator approves it in the dashboard the same
    way node self-registration is approved. The relay flips an
    administrative state and returns the decision in the heartbeat
    response; it never holds or exchanges keys. Only after approval does
    the federation node pin the keys and complete the handshake. A second
    channel arriving with the same cluster id and the same fingerprint is
    an attach request — another approval, but it binds to the existing
    cluster identity and opens no second budget. The same cluster id with
    a different fingerprint is a spoof alarm, never an attach.

State machine (``pairings`` table in the node-level ``state.db``):

* ``pending``  — hello registered, approval mirrored to the relay; keys are
  held only as the *offered* key (never pinned, never exchanged again).
* ``approved`` — the heartbeat response carried ``approved``; pinning is
  pending. This is the landing state when the fingerprint check fails
  (the offered key does not hash to the approved fingerprint) — no pin,
  alarm logged.
* ``attached`` — keys pinned (fingerprint-checked), handshake complete. A
  second channel's approval binds to the **same** identity: the pin is
  idempotent, no second key, no second budget.
* ``denied``   — the relay operator denied the request; key offer dropped.

The identity keypair is the fed node's own X25519 keypair (auto-generated
once and stored in ``node.yaml`` under ``federation.pairing.identity_key``).
Its public key is what a hello of ours offers; its fingerprint is what the
remote's relay dashboard sees. The relay never sees any key material — the
mirror lists only ``(transport, cluster_id, fingerprint, route, state)``.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any, Callable

import yaml
from nacl.public import PrivateKey

from federation.config import Recipient, _node_yaml_path
from federation.crypto import (
    Crypto,
    CryptoError,
    V2Crypto,
    crypto_for_recipient,
    decode_public_key,
    encode_public_key,
    generate_signing_keypair,
    public_key_fingerprint,
)
from federation.index import MetadataIndex
from federation.lifecycle import emit_event
from federation.routing import RouteError, parse_route

log = logging.getLogger("federation.pairing")

# Envelope type of a hello (T-113).
HANDSHAKE_TYPE = "handshake"

# Pairing states (verbatim — also stored in state.db).
PENDING = "pending"
APPROVED = "approved"
ATTACHED = "attached"
DENIED = "denied"

_DECISION_APPROVED = "approved"
_DECISION_DENIED = "denied"

#: Heartbeat mirror field (node → relay): pending pairing requests.
HEARTBEAT_FIELD = "pairings"
#: Heartbeat response field (relay → node): the operator's decisions.
RESPONSE_FIELD = "pairing_decisions"


class PairingError(Exception):
    """Base class for pairing-gate failures."""


class PairingManager:
    """The state machine + pinning store behind the pairing gate.

    Pure of threads and network: it reads/writes the ``pairings`` table via
    the :class:`~federation.index.MetadataIndex` and builds/validates hello
    envelopes. The daemon drives it from the heartbeat and inbox threads and
    owns the filesystem/transport side.

    The recipient binding is ``cluster_id == recipient.id``: the remote
    federation node names itself in the hello with its cluster id, and the
    local node addresses it by the same name in ``federation.recipients``.
    """

    def __init__(
        self,
        *,
        cluster_id: str,
        identity_sk: bytes,
        index: MetadataIndex,
    ) -> None:
        if not cluster_id:
            raise PairingError("cluster_id must be non-empty")
        if len(identity_sk) != 32:
            raise PairingError(
                f"identity_sk must be 32 bytes, got {len(identity_sk)}"
            )
        self.cluster_id = cluster_id
        self.identity_sk = bytes(identity_sk)
        self.identity_pk = bytes(PrivateKey(self.identity_sk).public_key)
        self.identity_fingerprint = public_key_fingerprint(self.identity_pk)
        self.index = index
        #: Count of spoof alarms observed by :meth:`process_hello`.
        self.spoof_alarms = 0

    # ------------------------------------------------------------------ #
    # Outbound hello (the daemon writes it into the transport outbox)
    # ------------------------------------------------------------------ #

    def hello_envelope(self, route: str) -> dict[str, Any]:
        """Build the hello envelope this node offers on ``route``.

        Plaintext by design — the handshake is the bootstrap (no shared key
        exists yet). It is the first thing that must not be forgeable, and
        it is the pairing gate that provides that: the key material is only
        pinned after the relay operator approved this exact fingerprint.
        """
        return {
            "message_id": str(uuid.uuid4()),
            "type": HANDSHAKE_TYPE,
            "direction": HANDSHAKE_TYPE,
            "capability": "",
            "created_at": _utcnow_iso(),
            "payload": {
                "cluster_id": self.cluster_id,
                "fingerprint": self.identity_fingerprint,
                "key_offer": encode_public_key(self.identity_pk),
            },
            "route": route,
        }

    # ------------------------------------------------------------------ #
    # Inbound hello (driven by the daemon's inbox thread)
    # ------------------------------------------------------------------ #

    def process_hello(self, envelope: dict[str, Any]) -> str:
        """Process an inbound hello envelope; return the action taken.

        Actions: ``"pending"`` (pairing request registered — attach request
        for a second channel), ``"duplicate"`` (known pairing, idempotent),
        ``"spoof"`` (same cluster_id, foreign fingerprint — rejected, alarm
        raised, never an attach), ``"rejected"`` (structurally invalid).
        No pin ever happens here — pinning follows the relay's approval.
        """
        if not isinstance(envelope, dict):
            return "rejected"
        payload = envelope.get("payload") or {}
        route = str(envelope.get("route") or "")
        cluster_id = str(payload.get("cluster_id") or "")
        fingerprint = str(payload.get("fingerprint") or "")
        key_offer = str(payload.get("key_offer") or "")

        if not cluster_id or not fingerprint or not key_offer or not route:
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=missing-fields",
                envelope.get("message_id"),
            )
            return "rejected"
        if cluster_id == self.cluster_id:
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=self-hello cluster=%s",
                envelope.get("message_id"), cluster_id,
            )
            return "rejected"
        try:
            transport = parse_route(route).transport
        except RouteError:
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=bad-route route=%r",
                envelope.get("message_id"), route,
            )
            return "rejected"
        try:
            key = decode_public_key(key_offer)
        except CryptoError as exc:
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=bad-key %s",
                envelope.get("message_id"), exc,
            )
            return "rejected"
        if public_key_fingerprint(key) != fingerprint:
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=fingerprint-mismatch "
                "cluster=%s",
                envelope.get("message_id"), cluster_id,
            )
            return "rejected"

        rows = [
            r for r in self.index.pairings_for_cluster(cluster_id)
            if r["direction"] == "inbound"
        ]
        known_fps = {r["fingerprint"] for r in rows}
        if known_fps and fingerprint not in known_fps:
            # Spoof alarm: same cluster id, foreign fingerprint. Never an
            # attach, never a pin — reject + log, the identity is unchanged.
            self.spoof_alarms += 1
            for r in rows:
                if r["fingerprint"] != fingerprint:
                    log.error(
                        "PAIRING_SPOOF_ALARM cluster=%s transport=%s "
                        "known_fingerprint=%s hello_fingerprint=%s message_id=%s "
                        "— rejecting hello, no pin, never an attach",
                        cluster_id, transport, r["fingerprint"], fingerprint,
                        envelope.get("message_id"),
                    )
                    break
            emit_event(
                "PAIRING_SPOOF_ALARM",
                cluster_id=cluster_id,
                transport=transport,
                hello_fingerprint=fingerprint,
            )
            return "spoof"

        existing = self.index.pairing_get(transport, cluster_id)
        if existing is not None:
            # Re-delivery of the same hello (same transport × partner) —
            # idempotent, whatever its state (pending/approved/attached/
            # denied stay as the operator's decision made them).
            return "duplicate"

        self.index.upsert_pairing(
            transport=transport,
            cluster_id=cluster_id,
            fingerprint=fingerprint,
            state=PENDING,
            route=route,
            key_offer=key_offer,
        )
        log.info(
            "PAIRING_REQUESTED cluster=%s transport=%s fingerprint=%s route=%s "
            "attach=%s — mirroring to the relay for approval (keys withheld "
            "until approval)",
            cluster_id, transport, fingerprint, route,
            bool(known_fps),
        )
        return "pending"

    # ------------------------------------------------------------------ #
    # Heartbeat mirror + relay decisions
    # ------------------------------------------------------------------ #

    def mirror_requests(self) -> list[dict[str, Any]]:
        """Pending pairing requests for the heartbeat mirror.

        The mirror is what the relay dashboard shows (DEC 2026-12-12):
        transport × partner with the cluster id and the fingerprint. It
        **never** carries key material — the server does not hold or
        exchange keys.
        """
        return [
            {
                "transport": r["transport"],
                "cluster_id": r["cluster_id"],
                "fingerprint": r["fingerprint"],
                "route": r["route"],
                "state": r["state"],
                "requested_at": r["created_at"],
            }
            for r in self.index.pairings_by_state(PENDING)
        ]

    def apply_decisions(self, decisions: list[dict[str, Any]]) -> list[str]:
        """Apply ``pairing_decisions`` from the heartbeat response.

        Each decision echoes one mirror entry: ``{cluster_id, fingerprint,
        decision: approved|denied, transport?}``. ``transport`` is optional:
        absent, every pending pairing of that identity is decided (the
        dashboard normally echoes the transport, keeping the approve unit
        per Hello).

        Returns the list of cluster ids that were **newly attached** (their
        keys were pinned) — the daemon uses it to rebuild the recipient
        crypto caches.
        """
        newly_attached: list[str] = []
        if not isinstance(decisions, list):
            log.warning("pairing_decisions is not a list — ignored")
            return newly_attached
        for decision in decisions:
            if not isinstance(decision, dict):
                continue
            cluster_id = str(decision.get("cluster_id") or "")
            fingerprint = str(decision.get("fingerprint") or "")
            verdict = str(decision.get("decision") or "")
            transport = decision.get("transport") or None
            if not cluster_id or not fingerprint or not verdict:
                log.warning(
                    "PAIRING_DECISION_IGNORED reason=missing-fields "
                    "decision=%r", decision,
                )
                continue
            rows = [
                r for r in self.index.pairings_for_cluster(cluster_id)
                if r["direction"] == "inbound"
            ]
            if transport:
                rows = [r for r in rows if r["transport"] == transport]
            matched = [
                r for r in rows
                if r["state"] == PENDING and r["fingerprint"] == fingerprint
            ]
            if not matched:
                log.warning(
                    "PAIRING_DECISION_UNMATCHED cluster=%s transport=%s "
                    "fingerprint=%s — no pending pairing for this identity",
                    cluster_id, transport or "-", fingerprint,
                )
                continue

            for row in matched:
                if verdict == _DECISION_DENIED:
                    self.index.upsert_pairing(
                        transport=row["transport"],
                        cluster_id=row["cluster_id"],
                        fingerprint=row["fingerprint"],
                        state=DENIED,
                        route=row["route"],
                        key_offer="",  # the denied offer is dropped
                        created_at=row["created_at"],
                    )
                    log.info(
                        "PAIRING_DENIED cluster=%s transport=%s "
                        "fingerprint=%s",
                        row["cluster_id"], row["transport"],
                        row["fingerprint"],
                    )
                    continue
                if verdict != _DECISION_APPROVED:
                    log.warning(
                        "PAIRING_DECISION_IGNORED reason=unknown-verdict "
                        "verdict=%r", verdict,
                    )
                    continue
                # approved → approved, then pin (fingerprint-checked).
                self.index.update_pairing_state(
                    row["transport"], row["cluster_id"], APPROVED
                )
                try:
                    pinned = decode_public_key(row["key_offer"])
                except CryptoError:
                    pinned = None
                if (
                    pinned is None
                    or public_key_fingerprint(pinned) != row["fingerprint"]
                ):
                    # Fingerprint-geprüft: no matching key → no pin. The
                    # row stays ``approved`` (decided) and unpinned.
                    log.error(
                        "PAIRING_PIN_FAILED cluster=%s transport=%s — "
                        "stored key does not hash to the approved "
                        "fingerprint; NOT pinned",
                        row["cluster_id"], row["transport"],
                    )
                    continue
                self.index.update_pairing_state(
                    row["transport"], row["cluster_id"], ATTACHED
                )
                log.info(
                    "PAIRING_ATTACHED cluster=%s transport=%s "
                    "fingerprint=%s — keys pinned after approval",
                    row["cluster_id"], row["transport"], row["fingerprint"],
                )
                if row["cluster_id"] not in newly_attached:
                    newly_attached.append(row["cluster_id"])
        return newly_attached

    # ------------------------------------------------------------------ #
    # Pinned-key lookup + counts (daemon integration)
    # ------------------------------------------------------------------ #

    def pinned_key(self, cluster_id: str) -> bytes | None:
        """The pinned public key for a cluster, or ``None``.

        Only ``attached`` **inbound** pairings carry a pin (the pin happens
        after the relay's approval, fingerprint-checked). Multiple channels
        of the same identity share the same key — the first attached row
        wins.
        """
        for row in self.index.pairings_for_cluster(cluster_id):
            if (
                row["direction"] != "inbound"
                or row["state"] != ATTACHED
                or not row["key_offer"]
            ):
                continue
            try:
                return decode_public_key(row["key_offer"])
            except CryptoError as exc:
                log.warning(
                    "pinned key for %s is unreadable: %s", cluster_id, exc
                )
        return None

    def pairings_for(self, cluster_id: str) -> list[dict[str, Any]]:
        """All pairing rows for one cluster (daemon pairing cycle).

        Includes **both** directions: the inbound hellos (the pairing gate's
        approve units) and the outbound offers (bookkeeping). Callers that
        mean the inbound hello filter on ``direction``.
        """
        return self.index.pairings_for_cluster(cluster_id)

    # ------------------------------------------------------------------ #
    # Outbound offers (our own hello, offered once per channel)
    # ------------------------------------------------------------------ #

    def offer_status(self, transport: str, cluster_id: str) -> str:
        """Whether the node may still offer its hello on ``(transport, cluster)``.

        ``"offered"`` — we already sent a hello on this channel (never
        re-offer within the pairing workflow; the transport's own
        at-least-once retry covers delivery).
        ``"denied"`` — the operator denied the inbound hello of this
        partner on this channel: the relationship was refused, we do not
        offer.
        ``"open"`` — no offer yet, no refusal: offering is due.
        """
        offer = self.index.pairing_get(
            transport, cluster_id, direction="outbound"
        )
        if offer is not None:
            return "offered"
        inbound = self.index.pairing_get(transport, cluster_id)
        if inbound is not None and inbound["state"] == DENIED:
            return "denied"
        return "open"

    def record_offer(self, transport: str, cluster_id: str, route: str) -> None:
        """Record the outbound hello of ``(transport, cluster)`` as offered."""
        self.index.upsert_pairing(
            transport=transport,
            cluster_id=cluster_id,
            direction="outbound",
            fingerprint=self.identity_fingerprint,
            state=PENDING,  # "offered" — pending is inbound-only in the mirror
            route=route,
            key_offer="",  # the identity key never rides the pairing store
        )

    def pairing_counts(self) -> dict[str, int]:
        """State → row count for the status file.

        The four gate states count **inbound** hellos; ``offered`` counts
        the outbound offers (bookkeeping, never mirrored).
        """
        counts = {s: 0 for s in (PENDING, APPROVED, ATTACHED, DENIED)}
        counts.update(self.index.pairing_state_counts(direction="inbound"))
        counts["offered"] = len(
            self.index.pairings_by_state(PENDING, direction="outbound")
        )
        return counts


# --------------------------------------------------------------------------- #
# Recipient crypto integration: the handshake makes the key available
# --------------------------------------------------------------------------- #

CryptoFactory = Callable[[Recipient], "Crypto | V2Crypto | None"]


def make_recipient_crypto_factory(
    *,
    local_sk: bytes,
    pairing: PairingManager | None = None,
    sign_seed: bytes | None = None,
) -> CryptoFactory:
    """Build the daemon's ``crypto_factory`` wiring (T-113 → T-118, T-111).

    Resolution order per recipient — **v2 first** (T-111, DEC 2026-12-12):

    1. the remote's static X25519 key: the **pinned** key of the attached
       pairing whose ``cluster_id`` is the recipient id (the handshake
       provides the key — no manual copy), else the manually configured
       ``age_recipient`` (pre-handshake setups);
    2. the remote's Ed25519 verify key: the recipient's configured
       ``sign_public_key``;
    3. when the node's own signing seed AND both remote keys exist → a
       :class:`~federation.crypto.V2Crypto` (the envelope-v2 hybrid);
    4. otherwise the legacy v:1 :class:`~federation.crypto.Crypto` (static
       crypto_box) when a static remote key exists — the dual-read
       transition keeps v1 pairs sending;
    5. ``None`` (no crypto — legacy plaintext path).

    A recipient whose id matches an attached pairing is therefore encrypted
    to the pinned key even if a (stale) manual key is configured.
    """

    def factory(recipient: Recipient) -> Crypto | V2Crypto | None:
        rid = getattr(recipient, "id", "?")
        static_pk: bytes | None = None
        if pairing is not None:
            static_pk = pairing.pinned_key(rid)
        if static_pk is None:
            try:
                crypto_for_recipient(local_sk, recipient)
                static_pk = _decode_recipient_static_pk(recipient)
            except CryptoError:
                static_pk = None
        if static_pk is None:
            return None
        # v2 when the node signs (its seed exists) and the remote's verify
        # key is known for this pairing.
        if sign_seed is not None:
            remote_sign_pk = _decode_recipient_sign_pk(recipient)
            if remote_sign_pk is not None:
                return V2Crypto(
                    static_sk=local_sk,
                    sign_seed=sign_seed,
                    remote_static_pk=static_pk,
                    remote_sign_pk=remote_sign_pk,
                )
        return Crypto(local_sk, static_pk)

    return factory


def _decode_recipient_static_pk(recipient: Recipient) -> bytes | None:
    """The remote's static X25519 key (``age_recipient``), if readable."""
    pk_b64 = getattr(recipient, "age_recipient", None) or ""
    if not pk_b64:
        return None
    try:
        return decode_public_key(str(pk_b64))
    except CryptoError:
        return None


def _decode_recipient_sign_pk(recipient: Recipient) -> bytes | None:
    """The remote's Ed25519 verify key (``sign_public_key``), if readable."""
    pk_b64 = getattr(recipient, "sign_public_key", None) or ""
    if not pk_b64:
        return None
    try:
        return decode_public_key(str(pk_b64))
    except CryptoError:
        return None


# --------------------------------------------------------------------------- #
# Identity key (the fed node's own X25519 keypair, persisted in node.yaml)
# --------------------------------------------------------------------------- #

_IDENTITY_KEY_PATH = ("federation", "pairing", "identity_key")


def load_or_create_identity_key(path: str | Path | None = None) -> bytes:
    """Return the fed node's identity secret key, creating it once.

    The key lives in ``node.yaml`` under ``federation.pairing
    .identity_key`` (base64 X25519 secret) — the same file that already
    carries the listener token, and the "node configuration gains the
    federation pairing and the keys" shape the concept describes. A missing
    key is generated on the spot; an existing key is read as-is.

    Returns the raw 32-byte secret key.
    """
    cfg_path = _node_yaml_path(path)
    raw: dict[str, Any] = {}
    if cfg_path.exists():
        raw = yaml.safe_load(cfg_path.read_text()) or {}
    fed = raw.get("federation") or {}
    pairing_cfg = fed.get("pairing") or {}
    existing = str(pairing_cfg.get("identity_key") or "")
    if existing:
        # decode_public_key validates base64 + the 32-byte length; it is the
        # key codec for both halves of the X25519 identity keypair.
        return decode_public_key(existing)
    pk, sk = _generate_identity()
    fed_section = raw.setdefault("federation", {})
    pairing_section = dict(fed_section.get("pairing") or {})
    pairing_section["identity_key"] = encode_public_key(sk)
    fed_section["pairing"] = pairing_section
    _write_node_yaml(cfg_path, raw)
    return sk


def _generate_identity() -> tuple[bytes, bytes]:
    sk = PrivateKey.generate()
    return bytes(sk.public_key), bytes(sk)


def load_or_create_signing_seed(path: str | Path | None = None) -> bytes:
    """Return the node's Ed25519 signing seed, creating it once (T-111).

    The v2 envelope crypto signs the clear meta detached (M6); the seed is
    the node's own private half, stored in ``node.yaml`` under
    ``federation.crypto.signing_seed`` (base64, 32 bytes) — auto-generated
    on first use so no operator manual step exists. The corresponding
    public half is what peers pin as the recipient's ``sign_public_key``.

    Returns the raw 32-byte seed.
    """
    cfg_path = _node_yaml_path(path)
    raw: dict[str, Any] = {}
    if cfg_path.exists():
        raw = yaml.safe_load(cfg_path.read_text()) or {}
    fed = raw.get("federation") or {}
    crypto_section = dict(fed.get("crypto") or {})
    existing = str(crypto_section.get("signing_seed") or "")
    if existing:
        # decode_public_key validates base64 + the 32-byte length; it is
        # the key codec for both halves of the X25519 identity keypair and
        # for the Ed25519 seed.
        return decode_public_key(existing)
    _pk, seed = generate_signing_keypair()
    fed_section = raw.setdefault("federation", {})
    fed_section["crypto"] = {
        **crypto_section,
        "signing_seed": encode_public_key(seed),
    }
    _write_node_yaml(cfg_path, raw)
    return seed


def _write_node_yaml(cfg_path: Path, raw: dict[str, Any]) -> None:
    """Atomically write ``node.yaml`` preserving key order."""
    parent = cfg_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg_path.with_name(cfg_path.name + ".tmp")
    tmp.write_text(yaml.safe_dump(raw, sort_keys=False, default_flow_style=False))
    tmp.replace(cfg_path)


def _utcnow_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
