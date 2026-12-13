"""Capability-exchange heartbeat between FedNodes (T-114 — SPEC S-7).

Concept (roadmap step 1, second half):

    “Afterwards, and on a fixed interval, the two nodes exchange what they
    can do. This heartbeat carries the capabilities, the routes they are
    reachable under, and the grant state, and it travels **encrypted**, like
    every other message on the channel. It is the same channel as the tasks,
    not a second one.”

Envelope contract (the T-114 line of the node↔node protocol — the relay
never sees any of it; the daemon's relay heartbeat fields stay untouched)::

    {
      "message_id":  <uuid4>,            # fresh per send; replay dedupe key
      "type":        "exchange",
      "direction":   "exchange",
      "capability":  "",                 # the envelope names NO capability
      "created_at":  <RFC3339 UTC>,
      "route":       "<transport>~<recipient>",   # the send route (top-level,
                                                  # like task envelopes)
      "_origin":     {"peer": <sender cluster id>},
      "payload": {
        "cluster_id":   <sender cluster id>,      # must equal _origin.peer
        "offers":       [ <offer entry>, ... ],   # the sender's FEDERATION-VISIBLE
                                                  # offer — the ``federation.offer``
                                                  # entries with ``fed: true``,
                                                  # verbatim (T-116 expose; grant
                                                  # limits ride inside the entries)
        "subscriptions":[ <subscription entry> | "<capability>", ... ],
                                                  # the sender's open subscription
                                                  # requests toward the receiving
                                                  # cluster, verbatim (node.yaml
                                                  # ``recipients[].subscriptions``)
        "routes":       [ "<transport>~<recipient>", ... ],
                                                  # EVERY route the sender has
                                                  # configured toward the receiver
                                                  # (display metadata for the peer)
      }
    }

The envelope rides the SAME outbox/transport/decryption pipeline as task
envelopes: the daemon writes it plaintext into the registered transport's
outbox, the wrapper seals it with the route's recipient crypto on the wire
(HTTP wrapper: ``route_cryptos[route]``), the receiver's inbox drain decrypts
and processes it. The daemon refuses to send when no recipient crypto can be
resolved — there is no plaintext exchange leg (S-7: encrypted like every
other message).

Interval semantics (the T-114 “deduplicated per interval” rule):

* **Sender** — at most one exchange per recipient per interval. The cadence
  is a federation property, never a transport property: the per-recipient
  interval override ``recipients[].exchange_interval`` (seconds) wins when
  set, the daemon default (``intervals["exchange"]``) applies otherwise.
  A recipient reachable over several transports gets ONE exchange (sent on
  the first registered route) whose payload carries all its routes.
* **Receiver** — an exchange is applied when its content (the canonical
  JSON of offers + subscriptions + routes) differs from the last exchange
  processed for that sender cluster; identical content is skipped as a
  duplicate, whichever route or replay delivered it (content-based dedupe,
  durable in ``state.db``). Repeated heartbeats therefore never create
  double entries; the per-(cluster, capability) primary keys of the
  ``remote_offers``/``remote_subscriptions`` tables enforce the same at the
  storage layer.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from federation.fairuse import parse_grant
from federation.index import MetadataIndex
from federation.lifecycle import emit_event
from federation.namespace import (  # noqa: F401 — the import path's namespacing surface (T-117)
    is_namespaced,
    namespaced,
    split_namespaced,
)

log = logging.getLogger("federation.exchange")

#: Envelope type of the capability-exchange heartbeat (T-114).
EXCHANGE_TYPE = "exchange"

#: Where the receiver's dedupe state and the remote catalog live.
#: (documented names — the node-level state.db of ``federation/paths.py``)


class ExchangeManager:
    """Build, validate and dedupe capability-exchange heartbeats (T-114).

    Pure of threads and network, mirroring :class:`federation.pairing
    .PairingManager`: the daemon's exchange thread sends on the interval and
    its inbox drain processes inbound envelopes; both call in here.
    """

    def __init__(self, *, cluster_id: str, index: MetadataIndex) -> None:
        if not cluster_id:
            raise ValueError("cluster_id must be non-empty")
        self.cluster_id = cluster_id
        self.index = index

    # ------------------------------------------------------------------ #
    # Sender side — the daemon's exchange cycle builds and sends these
    # ------------------------------------------------------------------ #

    def exchange_envelope(
        self,
        *,
        route: str,
        offers: list[dict[str, Any]] | None = None,
        subscriptions: list[Any] | None = None,
        routes: list[str] | None = None,
    ) -> dict[str, Any]:
        """Build the exchange envelope this node offers on ``route``.

        ``offers`` are the sender's fed-visible offer entries (verbatim),
        ``subscriptions`` its open subscription requests toward the receiver,
        ``routes`` all its routes toward the receiver. See the module
        docstring for the field contract.
        """
        return {
            "message_id": str(uuid.uuid4()),
            "type": EXCHANGE_TYPE,
            "direction": EXCHANGE_TYPE,
            "capability": "",
            "created_at": _utcnow_iso(),
            "payload": {
                "cluster_id": self.cluster_id,
                "offers": list(offers or []),
                "subscriptions": list(subscriptions or []),
                "routes": list(routes or []),
            },
            "route": route,
            # Provenance for the receiver's inbox processor (the same field
            # task envelopes carry); the receiver verifies it against the
            # payload's cluster_id before trusting the catalog.
            "_origin": {"peer": self.cluster_id},
        }

    def content_hash(
        self,
        offers: list[Any],
        subscriptions: list[Any],
        routes: list[Any],
    ) -> str:
        """Canonical hash of an exchange's catalog content (the dedupe key).

        Only these three payload lists count as content: message_id and the
        arrival route must NOT change the dedupe verdict, or a second
        transport's identical arrival would count as new.
        """
        blob = json.dumps(
            [offers, subscriptions, routes],
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------ #
    # Receiver side — the daemon's inbox drain
    # ------------------------------------------------------------------ #

    def process_exchange(self, envelope: dict[str, Any]) -> str:
        """Process an inbound exchange envelope; return the action taken.

        Actions: ``"exchange"`` (applied — the catalog changed, replace-mode
        upserts), ``"duplicate"`` (identical content already processed —
        skipped, per-interval dedupe), ``"rejected"`` (structurally invalid
        or forged provenance; nothing is stored).
        """
        if not isinstance(envelope, dict):
            return "rejected"
        payload = envelope.get("payload")
        origin = envelope.get("_origin") or {}
        origin_peer = str((origin or {}).get("peer") or "")
        if not isinstance(payload, dict):
            log.warning(
                "EXCHANGE_REJECTED message_id=%s reason=missing-payload",
                envelope.get("message_id"),
            )
            return "rejected"
        cluster_id = str(payload.get("cluster_id") or "")
        if not cluster_id:
            log.warning(
                "EXCHANGE_REJECTED message_id=%s reason=missing-cluster-id",
                envelope.get("message_id"),
            )
            return "rejected"
        if cluster_id == self.cluster_id:
            log.warning(
                "EXCHANGE_REJECTED message_id=%s reason=self-exchange cluster=%s",
                envelope.get("message_id"), cluster_id,
            )
            return "rejected"
        if origin_peer and origin_peer != cluster_id:
            # provenance guard: the channel-attributed sender must be the
            # cluster the catalog claims to come from
            log.warning(
                "EXCHANGE_REJECTED message_id=%s reason=origin-mismatch "
                "origin=%s cluster=%s",
                envelope.get("message_id"), origin_peer, cluster_id,
            )
            return "rejected"
        # D1 (Copilot-Runde 2): catalog attribution by the VERIFIED peer
        # fingerprint. A v2-sealed exchange arrives with the sender_fp the
        # arrival layer verified (listener stamp or the daemon's transport-
        # inbox decrypt); the claimed catalog cluster must be the pairing
        # that fingerprint is bound to — otherwise any peer could write the
        # capability catalog of a cluster it is NOT. No store write, no
        # dedupe pollution, one loud event.
        #
        # R3-1 (Copilot-Runde 3): the binding view is ATTACHED-only — a
        # pending row (an unapproved hello under a new cluster name) never
        # attributes the catalog claim made on that name.
        #
        # Legacy plaintext exchanges (no verified stamp — no seal exists)
        # keep the documented sender-supplied attribution: the weaker
        # pre-D1 mode, closed for every exchange that travels sealed.
        sender_fp = str(envelope.get("_sender_fp") or "")
        if sender_fp:
            try:
                bound = {
                    str(r.get("cluster_id") or "")
                    for r in self.index.pairings_by_fingerprint(sender_fp)
                }
            except Exception:  # noqa: BLE001 — a store failure degrades to unbound
                bound = set()
            if cluster_id not in bound:
                log.warning(
                    "EXCHANGE_REJECTED message_id=%s reason=unbound-cluster-"
                    "claim cluster=%s fp=%s — the claimed catalog cluster is "
                    "not bound to the verified fingerprint; nothing applied",
                    envelope.get("message_id"), cluster_id, sender_fp,
                )
                emit_event(
                    "MESSAGE_REJECTED",
                    message_id=str(envelope.get("message_id") or ""),
                    reason="unbound-cluster-claim",
                    cluster=cluster_id,
                    fingerprint=sender_fp,
                )
                return "rejected"
        offers = payload.get("offers") or []
        subscriptions = payload.get("subscriptions") or []
        routes = payload.get("routes") or []
        if not (
            isinstance(offers, list)
            and isinstance(subscriptions, list)
            and isinstance(routes, list)
        ):
            log.warning(
                "EXCHANGE_REJECTED message_id=%s reason=bad-payload-shape",
                envelope.get("message_id"),
            )
            return "rejected"

        content = self.content_hash(offers, subscriptions, routes)
        known = self.index.exchange_state(cluster_id)
        route = str(envelope.get("route") or "")
        if known is not None and known["content_hash"] == content:
            # per-interval dedupe: this exact catalog was already applied —
            # whichever transport, replay or re-send delivered it now
            log.info(
                "EXCHANGE_DUPLICATE cluster=%s content=%s route=%s — "
                "already processed, nothing applied",
                cluster_id, content[:12], route or "-",
            )
            return "duplicate"

        self._apply_import_gate(cluster_id, offers)
        self.index.replace_remote_offers(cluster_id, offers)
        self.index.replace_remote_subscriptions(cluster_id, subscriptions)
        self.index.record_exchange(
            cluster_id,
            content,
            sender_routes=routes,
            arrival_route=route,
        )
        log.info(
            "EXCHANGE_APPLIED message_id=%s cluster=%s offers=%d "
            "subscriptions=%d routes=%d — remote catalog replaced",
            envelope.get("message_id"), cluster_id,
            len(offers), len(subscriptions), len(routes),
        )
        return "exchange"

    # T-117: the import gate — every applied exchange's offers are pinned
    # against their expected interface form. The check lives ON the import
    # path (the check that today was missing — SPEC S-6); drift invalidates
    # ONLY the imported instance (cluster + capability), never the
    # neighbouring mirrors, and the mirror itself stays verbatim.
    def _apply_import_gate(self, cluster_id: str, offers: list[Any]) -> None:
        """Pin / compare every offer's ``schema_hash`` on import."""
        for entry in offers:
            capability = MetadataIndex._offer_capability(entry)
            if not capability:
                continue
            schema_hash = (
                entry.get("schema_hash") if isinstance(entry, dict) else None
            )
            state = self.index.import_pin_check(cluster_id, capability, schema_hash)
            if state == MetadataIndex.PIN_INVALID:
                log.warning(
                    "IMPORT_PIN_DRIFT cluster=%s capability=%s — the imported "
                    "offer's schema_hash does not match the pinned form; the "
                    "instance is invalidated (federation:%s:%s unusable until "
                    "the pinned form returns)",
                    cluster_id, capability, cluster_id, capability,
                )
            # T-116: a strict grant naming another cluster is LOUDLY
            # un-granted here — the mirror stays verbatim (dashboards see
            # the offer), but the claiming side will block the usage.
            grant = parse_grant(entry, capability=capability)
            if grant is not None and grant.strict and not grant.grants_to(
                self.cluster_id
            ):
                log.warning(
                    "GRANT_MISSING cluster=%s capability=%s target=%s — the "
                    "offer is granted to %r, not to us; usage (claim/route) "
                    "stays blocked (the catalog mirror itself stays verbatim)",
                    cluster_id, capability, grant.target, grant.target,
                )


def _utcnow_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()
