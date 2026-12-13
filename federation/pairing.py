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

T-252 (the T-113-Nachtrag from the Gate-2 review): the hello offers the
sender's **Ed25519 verify key** alongside the identity key —
``payload.sign_public_key`` (base64) + ``payload.sign_fingerprint``
(``SHA256(verify pk)[:8].hex``, the same form as the v2 ``sender_fp``).
Pinning is fingerprint-checked for BOTH keys: a stored sign key that does
not hash to its claimed fingerprint is never pinned
(``PAIRING_SIGN_PIN_FAILED``). Same cluster + same identity fingerprint but
a foreign sign key is a spoof alarm (identical logic to the identity key).
A pairing whose hello carried no sign offer (pre-T-252 remote / migration
rows) stays sign-unpinned: the recipient resolution falls back to the
configured ``sign_public_key`` with a ``PAIRING_SIGN_UNPINNED`` warning.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import UTC
from pathlib import Path
from typing import Any

import yaml
from nacl.public import PrivateKey
from nacl.signing import SigningKey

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
    signing_fingerprint,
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
        sign_seed: bytes | None = None,
        sign_required: bool = False,
    ) -> None:
        if not cluster_id:
            raise PairingError("cluster_id must be non-empty")
        if len(identity_sk) != 32:
            raise PairingError(
                f"identity_sk must be 32 bytes, got {len(identity_sk)}"
            )
        self.cluster_id = cluster_id
        # F7 (security review 2026-12-13): when set, an approved pairing
        # without a verifiable sign offer is NOT attached (the row stays
        # approved-waiting, ``PAIRING_SIGN_REQUIRED``). The config loader
        # implies True from ``envelope_v2_only`` unless explicitly set.
        self.sign_required = bool(sign_required)
        self.identity_sk = bytes(identity_sk)
        self.identity_pk = bytes(PrivateKey(self.identity_sk).public_key)
        self.identity_fingerprint = public_key_fingerprint(self.identity_pk)
        self.index = index
        # T-252: the node's Ed25519 half. When a signing seed exists the
        # hello offers the verify key (fingerprint-stamped); without one the
        # hellos keep the legacy shape (pre-W10 remote).
        if sign_seed is not None:
            if len(sign_seed) != 32:
                raise PairingError(
                    f"sign_seed must be 32 bytes, got {len(sign_seed)}"
                )
            self.sign_seed: bytes | None = bytes(sign_seed)
            self.sign_public_key: bytes | None = bytes(
                SigningKey(self.sign_seed).verify_key
            )
            self.sign_fingerprint: str | None = signing_fingerprint(
                self.sign_public_key
            )
        else:
            self.sign_seed = None
            self.sign_public_key = None
            self.sign_fingerprint = None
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

        T-252: with a signing seed the key offer block carries BOTH public
        keys — ``key_offer`` (the X25519 identity) plus ``sign_public_key``
        (the Ed25519 verify key, base64) with its ``sign_fingerprint``
        (``SHA256(verify pk)[:8].hex``, like the v2 ``sender_fp``).
        """
        payload: dict[str, Any] = {
            "cluster_id": self.cluster_id,
            "fingerprint": self.identity_fingerprint,
            "key_offer": encode_public_key(self.identity_pk),
        }
        if self.sign_public_key is not None:
            payload["sign_public_key"] = encode_public_key(self.sign_public_key)
            payload["sign_fingerprint"] = self.sign_fingerprint
        return {
            "message_id": str(uuid.uuid4()),
            "type": HANDSHAKE_TYPE,
            "direction": HANDSHAKE_TYPE,
            "capability": "",
            "created_at": _utcnow_iso(),
            "payload": payload,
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

        T-252: the sign offer (``sign_public_key`` + ``sign_fingerprint``)
        rides as one block — half of it is rejected, and a sign fingerprint
        that does not hash to the offered key is rejected like the identity
        fingerprint. A foreign sign key under a known identity fingerprint
        is a spoof alarm (identical logic to the identity key).
        """
        if not isinstance(envelope, dict):
            return "rejected"
        payload = envelope.get("payload") or {}
        route = str(envelope.get("route") or "")
        cluster_id = str(payload.get("cluster_id") or "")
        fingerprint = str(payload.get("fingerprint") or "")
        key_offer = str(payload.get("key_offer") or "")
        sign_offer = str(payload.get("sign_public_key") or "")
        sign_claim = str(payload.get("sign_fingerprint") or "")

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

        # T-252: the sign offer rides as a block, self-consistently hashed.
        if bool(sign_offer) != bool(sign_claim):
            log.warning(
                "PAIRING_REJECTED message_id=%s reason=bad-sign-offer "
                "cluster=%s — sign_public_key and sign_fingerprint ride "
                "together",
                envelope.get("message_id"), cluster_id,
            )
            return "rejected"
        offered_sign: bytes | None = None
        if sign_offer:
            try:
                offered_sign = decode_public_key(sign_offer)
            except CryptoError as exc:
                log.warning(
                    "PAIRING_REJECTED message_id=%s reason=bad-sign-key %s",
                    envelope.get("message_id"), exc,
                )
                return "rejected"
            if signing_fingerprint(offered_sign) != sign_claim:
                log.warning(
                    "PAIRING_REJECTED message_id=%s "
                    "reason=sign-fingerprint-mismatch cluster=%s — "
                    "the offered verify key does not hash to its "
                    "sign_fingerprint",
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
            self._raise_spoof_alarm(cluster_id, transport, fingerprint,
                                    envelope.get("message_id"),
                                    "hello_fingerprint")
            return "spoof"
        # F7b (security review 2026-12-13) — ENTWARNUNG: a sign-fingerprint
        # MISMATCH is a deliberate SPOOF ALARM, never a fallback path. The
        # claim names the cluster's stored identity, so a different verify
        # key there means a foreign identity (or a tampered store) — falling
        # back would reward the tamper. The only non-alarming legacy path is
        # a row without ANY stored sign offer (pre-T-252 remote): an
        # absence, not a mismatch — that one warns (PAIRING_SIGN_UNPINNED)
        # and is governed by the F7 gate when ``sign_required`` is set.
        # T-252: a foreign SIGN key under a known identity fingerprint is a
        # spoof alarm too (identical logic, second half of the identity).
        if offered_sign is not None:
            for row in rows:
                if row["fingerprint"] != fingerprint:
                    continue
                stored_offer = row.get("sign_public_key") or ""
                if not stored_offer:
                    continue  # legacy channel — no sign claim to compare
                try:
                    stored_sign = decode_public_key(stored_offer)
                except CryptoError:
                    continue  # unreadable stored material: no claim
                if signing_fingerprint(stored_sign) != sign_claim:
                    self._raise_spoof_alarm(
                        cluster_id, transport, fingerprint,
                        envelope.get("message_id"), "hello_sign_fingerprint",
                    )
                    return "spoof"

        existing = self.index.pairing_get(transport, cluster_id)
        if existing is not None:
            # Re-delivery of the same hello (same transport × partner) —
            # idempotent, whatever its state (pending/approved/attached/
            # denied stay as the operator's decision made them). The stored
            # sign offer is NOT reset by a re-delivery without one.
            return "duplicate"

        self.index.upsert_pairing(
            transport=transport,
            cluster_id=cluster_id,
            fingerprint=fingerprint,
            state=PENDING,
            route=route,
            key_offer=key_offer,
            sign_public_key=sign_offer,
            sign_fingerprint=sign_claim,
        )
        log.info(
            "PAIRING_REQUESTED cluster=%s transport=%s fingerprint=%s route=%s "
            "attach=%s sign_offer=%s — mirroring to the relay for approval "
            "(keys withheld until approval)",
            cluster_id, transport, fingerprint, route,
            bool(known_fps), bool(sign_offer),
        )
        return "pending"

    def _raise_spoof_alarm(
        self,
        cluster_id: str,
        transport: str,
        fingerprint: str,
        message_id: Any,
        fingerprint_field: str,
    ) -> None:
        """Alarm on an identity claim that does not match the stored one."""
        self.spoof_alarms += 1
        log.error(
            "PAIRING_SPOOF_ALARM cluster=%s transport=%s "
            "known_fingerprint_mismatch=%s field=%s message_id=%s "
            "— rejecting hello, no pin, never an attach",
            cluster_id, transport, fingerprint, fingerprint_field, message_id,
        )
        emit_event(
            "PAIRING_SPOOF_ALARM",
            cluster_id=cluster_id,
            transport=transport,
            hello_fingerprint=fingerprint,
            field=fingerprint_field,
        )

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
                # approved → approved, then pin (fingerprint-checked, both
                # keys — identity first, T-252 sign key second).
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
                # T-252: the sign pin is fingerprint-checked independently —
                # a stored sign key that does not hash to its claimed
                # fingerprint is NOT pinned (the pairing attaches with the
                # identity key; the resolution falls back with a warning).
                sign_offer = row.get("sign_public_key") or ""
                if sign_offer:
                    try:
                        offered_sign = decode_public_key(sign_offer)
                        sign_ok = (
                            signing_fingerprint(offered_sign)
                            == (row.get("sign_fingerprint") or "")
                        )
                    except CryptoError:
                        sign_ok = False
                    if not sign_ok:
                        log.error(
                            "PAIRING_SIGN_PIN_FAILED cluster=%s "
                            "transport=%s — stored sign key does not hash "
                            "to its claimed sign_fingerprint; sign key NOT "
                            "pinned (the identity key still pins)",
                            row["cluster_id"], row["transport"],
                        )
                if self.sign_required and not (
                    sign_offer and sign_ok
                ):
                    log.error(
                        "PAIRING_SIGN_REQUIRED cluster=%s transport=%s — "
                        "pairing approved but the stored hello carries no "
                        "verifiable sign offer; NOT attached (the row stays "
                        "approved-waiting; the remote must re-pair with a "
                        "sign-capable hello)",
                        row["cluster_id"], row["transport"],
                    )
                    continue
                self.index.update_pairing_state(
                    row["transport"], row["cluster_id"], ATTACHED
                )
                log.info(
                    "PAIRING_ATTACHED cluster=%s transport=%s "
                    "fingerprint=%s sign_pinned=%s — keys pinned after "
                    "approval",
                    row["cluster_id"], row["transport"], row["fingerprint"],
                    bool(sign_offer),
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

    def pinned_sign_key(self, cluster_id: str) -> bytes | None:
        """The pinned Ed25519 verify key for a cluster, or ``None`` (T-252).

        Only ``attached`` inbound pairings whose stored sign offer hashes to
        its claimed ``sign_fingerprint`` carry a sign pin. An ``attached``
        pairing that carries NO sign offer (a pre-T-252 remote, or the
        migration of older pairings rows) stays sign-UNPINNED: the caller
        falls back to the configured ``sign_public_key``
        (``PAIRING_SIGN_UNPINNED`` warning — the v1 dual-read keeps the
        config). Stored sign keys that no longer hash to their claimed
        fingerprint (tampered store) are refused loudly
        (``PAIRING_SIGN_PIN_FAILED``), never pinned.

        Multiple channels of the same identity share the same keys — the
        first healthy attached row wins.
        """
        attached = [
            r for r in self.index.pairings_for_cluster(cluster_id)
            if r["direction"] == "inbound" and r["state"] == ATTACHED
        ]
        if not attached:
            return None
        pinned: bytes | None = None
        legacy_without_offer = False
        tampered = False
        for row in attached:
            offer = str(row.get("sign_public_key") or "")
            if not offer:
                legacy_without_offer = True
                continue
            try:
                stored_sign = decode_public_key(offer)
            except CryptoError:
                tampered = True
                continue
            if signing_fingerprint(stored_sign) != (
                str(row.get("sign_fingerprint") or "")
            ):
                tampered = True
                continue
            if pinned is None:
                pinned = stored_sign
        if pinned is None:
            if legacy_without_offer:
                log.warning(
                    "PAIRING_SIGN_UNPINNED cluster=%s — attached pairing "
                    "without a sign-key offer (pre-T-252 row / legacy "
                    "hello): the recipient resolution falls back to the "
                    "configured sign_public_key",
                    cluster_id,
                )
            if tampered:
                log.error(
                    "PAIRING_SIGN_PIN_FAILED cluster=%s — stored sign keys "
                    "do not hash to their claimed fingerprint; NOT used as "
                    "a pin",
                    cluster_id,
                )
        return pinned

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

    T-252: the remote's verify key resolves with the SAME precedence as the
    static key — the pinned sign key of the attached pairing wins; only
    without a pin does the configured ``sign_public_key`` apply (the v1
    dual-read keeps the config; a legacy unpin warns
    ``PAIRING_SIGN_UNPINNED``).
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
        # key is known for this pairing — the HANDSHAKE's pinned sign key
        # wins (T-252), the configured one is the fallback.
        if sign_seed is not None:
            remote_sign_pk: bytes | None = None
            if pairing is not None:
                remote_sign_pk = pairing.pinned_sign_key(rid)
            if remote_sign_pk is None:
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


def make_listener_crypto_handles(
    pairing: "PairingManager | None",
    *,
    local_sk: bytes,
    sign_seed: bytes | None,
) -> dict[str, "V2Crypto"]:
    """Build the listener-side (receiver) decrypt handles per sender.

    Copilot review 2026-12-13 (F8 relocation, "production listener does not
    boot"): the daemon entry point must hand the listener app receiver
    handles built from its own identity + the pinned keys of every attached
    inbound pairing — the generic ``create_listener_app`` factory has no
    access to those and previously refused to build at all. The v2 wire
    carries ``sender_fp`` in the clear, so one handle per signing
    fingerprint is the lookup shape.

    Returns ``{sender_fingerprint: V2Crypto}`` (empty when no attached
    pairing exists).

    Copilot review 2026-12-13, round 2 (A1): the map is keyed by the
    SENDER's Ed25519 *signing* fingerprint — the v2 wire's clear
    ``sender_fp`` names the signing key, not the X25519 static identity
    (whose fingerprint is the pairing row's ``fingerprint`` column). The
    pinned ``sign_fingerprint`` is the source; a legacy row without one
    (but with a readable stored sign offer) decodes it; a row without
    ANY sign material is sign-unpinned → no v2 handle, warned (a static
    handle would never match the wire and 400 every genuine message).
    """
    from federation.crypto import V2Crypto

    handles: dict[str, V2Crypto] = {}
    if pairing is None:
        return handles
    try:
        rows = pairing.index.pairings_by_state("attached")
    except Exception:  # noqa: BLE001 — a broken store must not kill the boot
        return handles
    for row in rows:
        cid = str(row.get("cluster_id") or "")
        if not cid:
            continue
        # A1 (Copilot review round 2): key by the SENDER's SIGNING
        # fingerprint — the v2 wire's clear ``sender_fp``. The pinned
        # sign_fingerprint column is the source; a legacy row without it
        # falls back to the stored sign offer; neither means sign-unpinned.
        fp = str(row.get("sign_fingerprint") or "")
        if not fp:
            stored_offer = str(row.get("sign_public_key") or "")
            if stored_offer:
                try:
                    fp = public_key_fingerprint(decode_public_key(stored_offer))
                except (CryptoError, ValueError):
                    fp = ""
            if not fp:
                log.warning(
                    "PAIRING_SIGN_UNPINNED cluster=%s — attached pairing "
                    "without a sign fingerprint; no v2 receiver handle "
                    "(a static-keyed handle would never match the wire)",
                    cid,
                )
                continue
        static_pk = pairing.pinned_key(cid)
        sign_pk = pairing.pinned_sign_key(cid)
        if static_pk is None or sign_pk is None:
            continue
        if sign_seed is None:
            continue
        try:
            handles[fp] = V2Crypto(
                static_sk=local_sk,
                sign_seed=sign_seed,
                remote_static_pk=static_pk,
                remote_sign_pk=sign_pk,
            )
        except Exception:  # noqa: BLE001 — a bad pair must not kill the boot
            continue
    return handles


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
    """Atomically write ``node.yaml`` preserving key order.

    D3: the file carries the listener token and the node's private keys —
    it rests at mode 0600 regardless of the process umask (the shared
    private-write primitive: private temp file → chmod → ``os.replace``).
    """
    from federation.paths import secure_private_write_text

    secure_private_write_text(
        cfg_path, yaml.safe_dump(raw, sort_keys=False, default_flow_style=False)
    )


def _utcnow_iso() -> str:
    from datetime import datetime

    return datetime.now(UTC).replace(microsecond=0).isoformat()
