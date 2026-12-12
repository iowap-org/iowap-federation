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
    """

    id: str
    age_recipient: str = ""
    routes: tuple[str, ...] = ()
    http_token: str = ""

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
    # Transitional (T-118 dual-read window): the raw legacy peer records.
    # Consumers must only read ``recipients``; this field exists so the
    # listener's Bearer set and the manager's shadow-checks can see the
    # legacy records until the Peer class is removed.
    peers: list[Any] = field(default_factory=list)

    def recipient(self, recipient_id: str) -> Recipient:
        for r in self.recipients:
            if r.id == recipient_id:
                return r
        raise KeyError(f"unknown recipient: {recipient_id!r}")

    def accepted_tokens(self) -> set[str]:
        """Tokens this node will accept on its listener (inbound)."""
        tokens = set(self.legacy_peer_tokens)
        for p in getattr(self, "peers", ()):  # transitional: direct constructions
            token = getattr(p, "token", None)
            if token:
                tokens.add(token)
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
    peers: list[Any] = []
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
        peers.append(
            _legacy_peer_stored(
                entry["id"],
                entry["endpoint"],
                entry["token"],
                entry.get("peer_public_key"),
                entry.get("my_public_key"),
            )
        )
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
            )
        )

    return NodeConfig(
        node_name=raw.get("node_name", "federation"),
        offer=list(offer),
        listener_token=fed_section.get("listener_token"),
        recipients=recipients,
        legacy_peer_tokens=legacy_tokens,
        peers=peers,
    )


def _legacy_peer_stored(
    peer_id: str, endpoint: str, token: str,
    peer_public_key: str | None, my_public_key: str | None,
) -> Any:
    """Build the transitional legacy peer record (removed with T-118 step 3)."""
    from federation.config import Peer  # local import: module defined below

    return Peer(
        id=peer_id, endpoint=endpoint, token=token,
        peer_public_key=peer_public_key, my_public_key=my_public_key,
    )


@dataclass(frozen=True)
class Peer:
    """RETIRED peer model (T-118 dual-read window only).

    Kept solely so pre-migration configs and direct ``NodeConfig(peers=…)``
    constructions keep loading while the recipient migration lands. The
    daemon addresses recipients (``federation.recipients``) only.
    """

    id: str
    endpoint: str
    token: str
    peer_public_key: str | None = None
    my_public_key: str | None = None

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("peer id must be non-empty")
        if not self.endpoint:
            raise ValueError(f"peer {self.id!r}: endpoint must be non-empty")
        if not self.token:
            raise ValueError(f"peer {self.id!r}: token must be non-empty")
        if self.endpoint.endswith("/"):
            object.__setattr__(self, "endpoint", self.endpoint.rstrip("/"))
