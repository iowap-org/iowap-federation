"""Federation node configuration (T-118 recipient address model).

``node.yaml`` / ``federation`` schema:

* ``federation.recipients`` — the address model: a recipient is
  transport-independent (one key per person), addressable over several
  routes ``<transport>~<recipient>``. The optional ``http_token`` is
  per-route transport configuration: the bearer token the HTTP wrapper
  presents for this recipient's ``http~`` routes.
* ``federation.listener_token`` — the token THIS node's listener accepts
  (inbound side; unchanged).
* ``federation.peers`` — the retired peer model (T-097). **Dual-read:**
  legacy entries still load and are mapped into recipients internally
  with a deprecation warning:

      peer(id, endpoint, token, peer_public_key)
        → Recipient(id, age_recipient=peer_public_key or "",
                    http_token=token, routes=["http~<endpoint>"])

  The legacy peer tokens also keep working on the listener (they are
  merged into :meth:`NodeConfig.accepted_tokens`) so an old pairing keeps
  functioning until both sides migrate.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from federation import paths as _paths
from federation.routing import parse_route

log = logging.getLogger("federation.config")


@dataclass(frozen=True)
class Recipient:
    """A remote recipient the federation node can address (T-118).

    A recipient is **transport-independent**: the same person may be reachable
    over several transports (e-mail, a messaging service, HTTP), each with its
    own route. The key (``age_recipient``) belongs to the **recipient**, not
    to the transport — so ``imsg~ronny`` and ``email~ronny`` are encrypted to
    the same key.

    ``age_recipient`` MAY be empty: a legacy HTTP pairing (or a migrated old
    ``peers`` record) has no key yet — the recipient is then addressable only
    in plaintext mode, and the handshake (T-113) will pin the key later.

    ``http_token`` is the bearer token the HTTP transport wrapper presents
    for this recipient's ``http~`` routes (per-route transport config after
    T-118; the peer-level token field is gone).

    ``routes`` are ``<transport>~<recipient>`` strings (see
    :mod:`federation.routing`).

    T-114: ``subscriptions`` are this node's open subscription requests
    toward that cluster (the exchange heartbeat carries them as the
    ``subscriptions`` payload field — verbatim entries), and
    ``exchange_interval`` is the optional per-recipient cadence of that
    heartbeat in seconds (a federation property, never a transport one;
    ``None`` = the daemon default).
    """

    id: str
    age_recipient: str = ""
    routes: tuple[str, ...] = ()
    http_token: str = ""
    # T-111: the recipient's Ed25519 (verify) key, base64 — the key whose
    # fingerprint arrives as the v2 envelope's ``sender_fp`` and whose
    # detached signature over the clear meta authenticates their v2
    # envelopes. Optional: a pairing without it stays on the v1 (legacy)
    # sealed channel until the key is pinned/configured.
    sign_public_key: str = ""
    # T-114: the open subscription requests we tell this cluster about
    # (``<capability>`` strings or verbatim dicts).
    subscriptions: tuple[Any, ...] = ()
    # T-114: per-recipient exchange cadence override (seconds; None = default)
    exchange_interval: float | None = None

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("recipient id must be non-empty")
        routes = tuple(self.routes)
        if len(set(routes)) != len(routes):
            raise ValueError(
                f"recipient {self.id!r}: routes must be unique"
            )
        # Validate the route format eagerly so a typo fails at config time.
        for raw in routes:
            parse_route(raw)
        object.__setattr__(self, "routes", routes)
        object.__setattr__(self, "subscriptions", tuple(self.subscriptions))
        if self.exchange_interval is not None:
            interval = float(self.exchange_interval)
            if interval <= 0:
                raise ValueError(
                    f"recipient {self.id!r}: exchange_interval must be > 0 "
                    f"(seconds), got {self.exchange_interval!r}"
                )
            object.__setattr__(self, "exchange_interval", interval)


@dataclass
class FairUseConfig:
    """Fair-use gate configuration (T-116/T-121 — SPEC S-9/S-10).

    ``enforce`` defaults to **on** (the decision of 2026-10-22: the
    FedNode HAS a DB and the Fair-Use must be wired in). ``explicit`` is
    set by the loader when the ``federation.fairuse`` section exists —
    the daemon warns on the implicit default so an old config knows the
    enforcement behaviour changed.
    """

    enforce: bool = True
    #: The queue Frist, seconds (DEC 2026-10-22/23: "wenn … innerhalb von
    #: zeit X dran kommen kann → reject").
    queue_seconds: float = 3600.0
    #: The queue capacity per (cluster, capability) key.
    queue_capacity: int = 16
    explicit: bool = False

    def __post_init__(self) -> None:
        if self.queue_seconds <= 0:
            raise ValueError("fairuse.queue_seconds must be > 0")
        if self.queue_capacity < 1:
            raise ValueError("fairuse.queue_capacity must be >= 1")


@dataclass
class NodeConfig:
    """Resolved Federation Node configuration."""

    node_name: str = "federation"
    # Local capability offer — a list of capability dicts as advertised via
    # ``/fed/v1/discover``. Sourced from ``federation.offer`` in node.yaml.
    offer: list[dict[str, Any]] = field(default_factory=list)
    # The bearer token this node accepts on its own listener (inbound).
    # Optional: unset means "accept the legacy peer tokens" for
    # dual-read configs; an explicitly configured value is always honoured.
    listener_token: str | None = None
    # T-118: transport-independent recipients — one key per person/cluster,
    # several routes each. Sourced from ``federation.recipients`` in
    # node.yaml (or dual-read from ``federation.peers``).
    recipients: list[Recipient] = field(default_factory=list)
    # Dual-read back-compat only (T-118): bearer tokens from the legacy
    # ``federation.peers`` records. Not writable via node.yaml — populated
    # by the loader so migrated old pairings keep working on the listener.
    legacy_peer_tokens: set[str] = field(default_factory=set)
    # T-111: v2-only enforcement on RECEIVE — when set, legacy v:1
    # envelopes are rejected instead of dual-read (the transition is over).
    # Default False: the dual-read transition (accept v:1 with a warning).
    envelope_v2_only: bool = False
    # F2 (security review 2026-12-13): the freshness window an accepted
    # envelope must fit — ``created_at`` older than this is stale (409).
    # Default 48 h; ``federation.max_message_age_seconds`` in node.yaml.
    max_message_age_seconds: float = 48 * 3600.0
    # F4 (security review 2026-12-13): inbox rotation sheds only backlog
    # files older than this grace window; when everything beyond the cap is
    # still fresh, the POST is refused with 429 instead of shedding fresh
    # ACKed work. ``federation.inbox_shed_grace_seconds`` in node.yaml.
    inbox_shed_grace_seconds: float = 600.0
    # F7 (security review 2026-12-13): pairings must carry a verifiable
    # Ed25519 sign offer to attach. The loader implies True when
    # ``envelope_v2_only`` is set, unless the node.yaml explicitly
    # overrides it (``federation.pairing_sign_required``).
    pairing_sign_required: bool = False
    # F8 (security review 2026-12-13): the fail-closed crypto escape
    # hatch — build the listener even when peers are configured but no
    # crypto handles are (explicit plaintext-only opt-out, default off).
    allow_plaintext_legacy: bool = False
    # Copilot review 2026-12-13 (B2): plaintext http:// transports are
    # denied by default (the bearer token + federation payloads would ride
    # in the clear); an explicit opt-in (``federation.allow_http_transports:
    # true``) keeps the LAN-intent case working with a loud warning.
    allow_http_transports: bool = False
    # T-116/T-121: the fair-use gate (enforcement + queue bounds).
    fairuse: FairUseConfig = field(default_factory=FairUseConfig)

    def recipient(self, recipient_id: str) -> Recipient:
        for r in self.recipients:
            if r.id == recipient_id:
                return r
        raise KeyError(f"unknown recipient: {recipient_id!r}")

    def accepted_tokens(self) -> set[str]:
        """Tokens this node will accept on its listener (inbound)."""
        tokens = set(self.legacy_peer_tokens)
        if self.listener_token:
            tokens.add(self.listener_token)
        return tokens


def _node_yaml_path(override: str | Path | None = None) -> Path:
    if override is not None:
        return Path(override)
    return _paths.BASE_DIR / "node.yaml"


def _normalise_endpoint(endpoint: str) -> str:
    """Strip a trailing slash so ``http~<endpoint>`` routes stay stable."""
    if endpoint.endswith("/"):
        return endpoint.rstrip("/")
    return endpoint


def _legacy_peer_to_recipient(entry: dict[str, Any], peer_index: int) -> Recipient:
    """Map a legacy ``peers`` record into the recipient model (T-118)."""
    peer_id = str(entry["id"])
    endpoint = _normalise_endpoint(str(entry["endpoint"]))
    token = str(entry.get("token") or "")
    return Recipient(
        id=peer_id,
        age_recipient=str(entry.get("peer_public_key") or ""),
        http_token=token,
        routes=(f"http~{endpoint}",),
    )


def load_node_config(path: str | Path | None = None) -> NodeConfig:
    """Load and validate ``node.yaml`` → ``NodeConfig``.

    Missing file → empty ``NodeConfig`` (lets tests run without a file).
    Missing keys → safe defaults. Invalid recipient → ``ValueError``.
    """
    cfg_path = _node_yaml_path(path)
    if not cfg_path.exists():
        return NodeConfig()
    raw = yaml.safe_load(cfg_path.read_text()) or {}
    return load_node_config_from_dict(raw)


def load_node_config_from_dict(raw: dict[str, Any]) -> NodeConfig:
    """Build a ``NodeConfig`` from an already-parsed config dict.

    Separated so tests can avoid touching the filesystem.
    """
    fed_section = raw.get("federation", {}) or {}

    # -- legacy dual-read (T-118): peers → recipients, with a warn log ------
    peers_raw = fed_section.get("peers", []) or []
    legacy_tokens: set[str] = set()
    migrated: list[Recipient] = []
    if peers_raw:
        log.warning(
            "federation.peers is retired (T-118) — mapping %d record(s) into "
            "federation.recipients (routes=[\"http~<endpoint>\"]); migrate the "
            "config and register each transport with registry/<name>.yaml",
            len(peers_raw),
        )
    for entry in peers_raw:
        legacy_tokens.add(str(entry.get("token") or ""))
        migrated.append(_legacy_peer_to_recipient(entry, len(migrated)))

    # -- new model ----------------------------------------------------------
    offer = fed_section.get("offer", []) or []
    recipients_raw = fed_section.get("recipients", []) or []
    recipients: list[Recipient] = list(migrated)
    recipient_ids = {r.id for r in migrated}
    for entry in recipients_raw:
        rid = str(entry["id"])
        if rid in recipient_ids:
            raise ValueError(
                f"recipient {rid!r} is configured twice "
                "(federation.peers and federation.recipients)"
            )
        recipient_ids.add(rid)
        age_recipient = entry.get("age_recipient") or ""
        routes = entry.get("routes") or []
        # The optional per-route HTTP wrapper token (transport config).
        http_token = str(entry.get("http_token") or "")
        recipients.append(
            Recipient(
                id=rid,
                age_recipient=str(age_recipient),
                routes=tuple(str(r) for r in routes),
                http_token=http_token,
                # T-111: the recipient's Ed25519 verify key (v2 envelopes)
                sign_public_key=str(entry.get("sign_public_key") or ""),
                # T-114: open subscription requests + exchange cadence
                subscriptions=tuple(entry.get("subscriptions") or ()),
                exchange_interval=entry.get("exchange_interval"),
            )
        )

    # -- fair-use gate (T-116/T-121) --------------------------------------- #
    fairuse_raw = fed_section.get("fairuse", {})
    if fairuse_raw and not isinstance(fairuse_raw, dict):
        raise ValueError(
            "federation.fairuse must be a mapping "
            "(enforce / queue_seconds / queue_capacity)"
        )
    fairuse = FairUseConfig(
        enforce=bool(fairuse_raw.get("enforce", True)),
        queue_seconds=float(fairuse_raw.get("queue_seconds", 3600.0)),
        queue_capacity=int(fairuse_raw.get("queue_capacity", 16)),
        explicit=bool(fairuse_raw),
    )

    # F7 (security review 2026-12-13): the pairing sign gate — implied True
    # by envelope_v2_only unless the node.yaml explicitly overrides it (the
    # explicit False survives a v2-only cut-over, with a log when implied).
    if "pairing_sign_required" in fed_section:
        pairing_sign_required = bool(fed_section["pairing_sign_required"])
    else:
        pairing_sign_required = bool(fed_section.get("envelope_v2_only")
                                     or False)
        if pairing_sign_required:
            log.info(
                "F7: envelope_v2_only implies pairing_sign_required=True — "
                "an approved pairing without a verifiable sign offer will "
                "NOT attach (explicit override: federation."
                "pairing_sign_required)"
            )
    # F8: the fail-closed crypto escape hatch (default False — a peering
    # config without crypto handles refuses to build the listener).
    allow_plaintext_legacy = bool(fed_section.get("allow_plaintext_legacy")
                                  or False)
    # Copilot review 2026-12-13 (B2): plaintext http:// opt-in (default off).
    allow_http_transports = bool(fed_section.get("allow_http_transports")
                                 or False)

    return NodeConfig(
        node_name=raw.get("node_name", "federation"),
        offer=list(offer),
        listener_token=fed_section.get("listener_token"),
        recipients=recipients,
        legacy_peer_tokens=legacy_tokens,
        # T-111: v2-only enforcement (rejects v:1 envelopes on receive).
        envelope_v2_only=bool(fed_section.get("envelope_v2_only") or False),
        # F2: the freshness window (seconds; must be > 0).
        max_message_age_seconds=float(
            fed_section.get("max_message_age_seconds", 48 * 3600)
        ),
        # F4: the inbox shed grace (seconds; must be > 0).
        inbox_shed_grace_seconds=float(
            fed_section.get("inbox_shed_grace_seconds", 600)
        ),
        # F7: the sign-required flag computed above.
        pairing_sign_required=pairing_sign_required,
        # F8: the fail-closed crypto escape hatch (``federation.
        # allow_plaintext_legacy`` in node.yaml).
        allow_plaintext_legacy=allow_plaintext_legacy,
        # Copilot review 2026-12-13 (B2): plaintext http:// opt-in.
        allow_http_transports=allow_http_transports,
        fairuse=fairuse,
    )

