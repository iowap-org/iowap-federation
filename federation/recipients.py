"""Recipient management for the Federation Node (T-118; replaces T-097 peers).

Mutates the ``federation.recipients`` list inside ``~/.relay/node.yaml`` so
operators don't have to hand-edit YAML. All writes are atomic
(tmp + ``os.replace``) and preserve any other sections present in the file.

Design notes
------------
* Reads/writes the raw YAML dict so unrelated keys (``node_name``, ``offer``,
  ``listener_token``, arbitrary user keys) survive round-trips.
* ``add()`` validates through :class:`federation.config.Recipient` so the
  same rules apply as at load time (non-empty id, unique + well-formed
  routes). The age key may be empty (legacy/plaintext recipient until the
  handshake pins it — T-113).
* An id may not shadow a legacy ``peers`` record: the dual-read loader maps
  that peer to a recipient too, so a duplicate would double-address.
* ``http_token`` is per-route transport configuration (the bearer token the
  HTTP wrapper presents for this recipient's ``http~`` routes). It is
  **never** meant for display; ``redact()`` hides it and the CLI output
  layer redacts.
"""

from __future__ import annotations

import os
from typing import Any

import yaml

from federation import paths as _paths
from federation.config import Recipient, _node_yaml_path


class RecipientError(Exception):
    """Base class for recipient-management errors."""


class RecipientExistsError(RecipientError):
    """Raised by :meth:`RecipientManager.add` when the id is already present."""

    def __init__(self, recipient_id: str) -> None:
        super().__init__(f"recipient {recipient_id!r} already exists")
        self.recipient_id = recipient_id


class RecipientNotFoundError(RecipientError):
    """Raised when a recipient id is unknown to remove/get."""

    def __init__(self, recipient_id: str) -> None:
        super().__init__(f"recipient {recipient_id!r} not found")
        self.recipient_id = recipient_id


class RecipientManager:
    """Read/modify the ``federation.recipients`` list in ``node.yaml``.

    Parameters
    ----------
    path:
        Optional override for the config file location. Defaults to
        ``~/.relay/node.yaml`` (via :func:`federation.paths.BASE_DIR`).
    """

    def __init__(self, path: str | Any | None = None) -> None:
        self.path = _node_yaml_path(path)

    # -- internals ---------------------------------------------------------

    def _load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        return yaml.safe_load(self.path.read_text()) or {}

    def _save_raw(self, raw: dict[str, Any]) -> None:
        """Atomically write the full config back, preserving key order."""
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(yaml.safe_dump(raw, sort_keys=False, default_flow_style=False))
        os.replace(tmp, self.path)

    def _fed_section(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Return the ``federation`` section, creating an empty one if absent."""
        fed = raw.get("federation")
        if fed is None:
            fed = {}
            raw["federation"] = fed
        return fed

    def _recipients_list(self, raw: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the live ``recipients`` list, creating it if missing/None."""
        fed = self._fed_section(raw)
        recipients = fed.get("recipients")
        if not isinstance(recipients, list):
            recipients = []
            fed["recipients"] = recipients
        return recipients

    def _find(self, raw: dict[str, Any], recipient_id: str) -> dict[str, Any] | None:
        for r in self._recipients_list(raw):
            if r.get("id") == recipient_id:
                return r
        return None

    def _legacy_peer_ids(self, raw: dict[str, Any]) -> set[str]:
        """Ids still parked in the legacy ``peers`` section (dual-read)."""
        fed = raw.get("federation") or {}
        peers = fed.get("peers")
        if not isinstance(peers, list):
            return set()
        return {str(p.get("id")) for p in peers if isinstance(p, dict)}

    # -- public API --------------------------------------------------------

    def add(
        self,
        id: str,
        *,
        age_recipient: str | None = None,
        routes: Any = None,
        http_token: str | None = None,
    ) -> dict[str, Any]:
        """Add a new recipient. Raises :class:`RecipientExistsError` on dup.

        Validates via :class:`federation.config.Recipient` so id/route rules
        match the loader. ``age_recipient=None`` (or ``''``) stores a key-less
        recipient (legacy/plaintext — a key arrives via the handshake).

        Returns the stored record dict.
        """
        validated = Recipient(
            id=id,
            age_recipient=age_recipient or "",
            routes=tuple(str(r) for r in (routes or ())),
            http_token=http_token or "",
        )
        raw = self._load_raw()
        if self._find(raw, id) is not None or id in self._legacy_peer_ids(raw):
            raise RecipientExistsError(id)
        record: dict[str, Any] = {
            "id": validated.id,
            "routes": [str(r) for r in validated.routes],
        }
        if validated.age_recipient:
            record["age_recipient"] = validated.age_recipient
        if validated.http_token:
            record["http_token"] = validated.http_token
        self._recipients_list(raw).append(record)
        self._save_raw(raw)
        return record

    def remove(self, id: str) -> dict[str, Any]:
        """Remove a recipient by id. Returns the removed record."""
        raw = self._load_raw()
        recipients = self._recipients_list(raw)
        for i, r in enumerate(recipients):
            if r.get("id") == id:
                removed: dict[str, Any] = recipients.pop(i)
                self._save_raw(raw)
                return removed
        raise RecipientNotFoundError(id)

    def list(self) -> list[dict[str, Any]]:
        """Return all recipient records (unredacted — internal callers only)."""
        raw = self._load_raw()
        fed = raw.get("federation", {}) or {}
        return [dict(r) for r in (fed.get("recipients") or [])]

    def get(self, id: str) -> dict[str, Any]:
        """Return one recipient record (unredacted). Raises if unknown."""
        raw = self._load_raw()
        r = self._find(raw, id)
        if r is None:
            raise RecipientNotFoundError(id)
        return dict(r)


def redact(record: dict[str, Any]) -> dict[str, Any]:
    """Return a display-safe copy of a recipient record.

    The ``http_token`` field is replaced by a short presence marker
    (``"<redacted>"``) so operators can see *that* a wrapper token is set
    without learning its value.
    """
    out = dict(record)
    if "http_token" in out:
        out["http_token"] = "<redacted>"
    return out
