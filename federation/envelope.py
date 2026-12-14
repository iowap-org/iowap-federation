"""Encrypted envelope helpers for federation messages (T-101).

Wraps the plaintext envelope schema from the master plan::

    {
      "message_id": "uuid4",        # jti — replay dedupe key
      "type": "task" | "result" | "handshake",   # handshake = T-113 hello
      "direction": "forward" | "reply" | "handshake",
      "capability": "image.gen@fed-b",
      "remote_task_id": "...",       # optional correlation id
      "schema_hash": "...",          # optional interface fingerprint
      "created_at": "RFC3339",
      "payload": { ... }
    }

The ``handshake`` hello payload (T-113, key offer block; T-252 adds the
sign keys — plaintext by design, the pairing gate is the trust root)::

    {
      "cluster_id": "...",         # the sender's cluster identity
      "fingerprint": "16 hex",     # fingerprint of key_offer (X25519)
      "key_offer": "base64",       # X25519 identity public key
      "sign_public_key": "base64", # T-252: Ed25519 verify key of the sender
      "sign_fingerprint": "16 hex" # T-252: SHA256(verify pk)[:8].hex
    }

into a *ciphertext envelope* that goes on the wire (the body of
``POST /fed/v1/inbox``)::

    {
      "message_id": "...",          # carried in clear for replay routing
      "sender_fp": "16 hex chars",  # public-key fingerprint (receiver picks key)
      "created_at": "...",          # strict timestamp, before encryption
      "nonce": "base64(24 bytes)",
      "ciphertext": "base64(...)"    # crypto_box(plaintext_envelope_json)
    }

Why expose ``message_id`` and ``sender_fp`` in the clear? The receiver needs
``message_id`` to dedupe replays *before* paying the decrypt cost, and
``sender_fp`` to select the matching local secret key. The payload itself
(stages, task data) stays inside the ciphertext. This matches the plan's
"key fingerprint of sender's pubkey (receiver picks the right key)" and
"File-size / cheap structural checks BEFORE decryption pipeline (DoS
protection)".

The plaintext envelope is JSON-encoded and then crypto_box'd. We use a
*strict* timestamp (RFC3339, UTC) so a receiver can reject stale messages
(T-102 lifecycle sets the exact window; T-101 just stamps + exposes it).

Two entry points:

* :func:`seal` — sender side: build the ciphertext envelope dict.
* :func:`open` — receiver side: validate structure, decrypt, return the
  plaintext envelope dict + the parsed header.
"""

from __future__ import annotations

import base64 as _base64
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from federation.crypto import (
    Crypto,
    CryptoError,
    DecryptError,
    SizeError,
    SizeGuard,
    V2Crypto,
    sign_detached,
    v2_open_bytes,
    v2_seal_bytes,
    verify_detached,
)

log = logging.getLogger("federation.envelope")

#: The plaintext envelope ``type`` of the async return leg (Concept step 5,
#: T-249): results travel as their OWN message over the same encrypted
#: channel — the receiving node picks them up whenever they arrive, not in
#: answer to a request it is still waiting for. The sync reply path
#: (``direction == "reply"`` completing a claimed stage via the durable
#: state.db correlation, T-110) stays untouched: the inbox processor treats
#: ``type == "result"`` the same way as ``direction == "reply"`` and only
#: the *no open stage* fallthrough persists the result for polling.
RESULT_TYPE = "result"

# ---------------------------------------------------------------------------
# Envelope versioning
# ---------------------------------------------------------------------------

ENVELOPE_VERSION = 1
#: Envelope v2 (T-111, DEC 2026-12-12): the PyNaCl secretstream hybrid.
ENVELOPE_VERSION_V2 = 2


def _utcnow_iso() -> str:
    """Strict RFC3339 UTC timestamp (seconds precision, 'Z' suffix)."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding — the signature + AD canonicalisation."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


#: Shape of the v2 clear wire envelope (the meta + container).
_V2_FIELDS = ("v", "message_id", "created_at", "sender_fp", "route", "ciphertext", "meta_sig")


# ---------------------------------------------------------------------------
# Sender side
# ---------------------------------------------------------------------------

def _new_message_id() -> str:
    return str(uuid.uuid4())


def seal(
    crypto: Crypto | V2Crypto,
    plaintext_envelope: dict[str, Any],
    *,
    message_id: str | None = None,
    created_at: str | None = None,
    route: str = "",
) -> dict[str, Any]:
    """Encrypt ``plaintext_envelope`` → ciphertext envelope ready for the wire.

    ``message_id`` defaults to a fresh uuid4. ``created_at`` defaults to now
    (UTC, RFC3339). Both are also stamped onto the *plaintext* envelope
    before encryption so the receiver can verify they match the clear
    header (tamper-evidence for the routing fields).

    ``route`` is the message's resolved route (``<transport>~<target>``).
    Since T-111 the sealing happens at the Outbox write point, so the
    sealed envelope carries the route in the CLEAR so the transport (which
    reads the file) can resolve the endpoint: v2 always carries it; v1
    carries it only when non-empty (back-compatible with the pre-T-111
    wire format, where the sealed body never carried a route).

    Returns the ciphertext envelope dict — v2:
    ``v, message_id, sender_fp, created_at, route, ciphertext, meta_sig``;
    v1: ``v, message_id, sender_fp, created_at, nonce, ciphertext (+route)``.
    """
    if not isinstance(plaintext_envelope, dict):
        raise TypeError("plaintext_envelope must be a dict")
    if isinstance(crypto, V2Crypto):
        return _seal_v2(
            crypto, plaintext_envelope,
            message_id=message_id, created_at=created_at, route=route,
        )

    mid = message_id or plaintext_envelope.get("message_id") or _new_message_id()
    ts = created_at or plaintext_envelope.get("created_at") or _utcnow_iso()

    # Stamp the routing fields onto the plaintext too, so the receiver can
    # cross-check them against the clear header (defence against a peer
    # that relays a valid ciphertext under a forged message_id/ts).
    inner = dict(plaintext_envelope)
    inner["message_id"] = mid
    inner["created_at"] = ts

    payload_bytes = json.dumps(inner, sort_keys=True, separators=(",", ":")).encode("utf-8")
    nonce, ciphertext = crypto.encrypt(payload_bytes)

    out: dict[str, Any] = {
        "v": ENVELOPE_VERSION,
        "message_id": mid,
        "sender_fp": crypto.local_fingerprint,
        "created_at": ts,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
    }
    if route:
        # T-111: sealed at the Outbox write point → the transport needs the
        # route from the sealed file (v1 kept it unsealed until the wire).
        out["route"] = route
    return out


def _seal_v2(
    crypto: V2Crypto,
    plaintext_envelope: dict[str, Any],
    *,
    message_id: str | None = None,
    created_at: str | None = None,
    route: str = "",
) -> dict[str, Any]:
    """Build a v2 ciphertext envelope (secretstream hybrid, DEC 2026-12-12).

    Meta (clear) = ``{"v": 2, "message_id", "created_at", "sender_fp",
    "route"}`` — canonicalised, signed detached (Ed25519 over the meta
    PLUS the SHA-256 digest of the sealed byte blob, so a captured
    (meta, sig) pair cannot be re-used under a substituted payload) and
    bound into the secretstream as AD (binds jti/timestamp/sender_fp/
    route to the ciphertext).
    """
    mid = message_id or plaintext_envelope.get("message_id") or _new_message_id()
    ts = created_at or plaintext_envelope.get("created_at") or _utcnow_iso()

    inner = dict(plaintext_envelope)
    inner["message_id"] = mid
    inner["created_at"] = ts
    inner_bytes = json.dumps(inner, sort_keys=True, separators=(",", ":")).encode("utf-8")

    meta = {
        "v": ENVELOPE_VERSION_V2,
        "message_id": mid,
        "created_at": ts,
        "sender_fp": crypto.local_fingerprint,
        "route": route,
    }
    ad = _canonical_json(meta)
    blob = v2_seal_bytes(inner_bytes, recipient_static_pk=crypto.remote_static_pk, ad=ad)
    signed = _canonical_json(
        {**meta, "ciphertext_sha256": hashlib.sha256(blob).hexdigest()}
    )
    meta_sig = sign_detached(signed, crypto.sign_seed)
    return {
        "v": ENVELOPE_VERSION_V2,
        "message_id": meta["message_id"],
        "created_at": meta["created_at"],
        "sender_fp": meta["sender_fp"],
        "route": meta["route"],
        "ciphertext": _b64(blob),
        "meta_sig": _b64(meta_sig),
    }


# ---------------------------------------------------------------------------
# Receiver side
# ---------------------------------------------------------------------------

def open(
    crypto: Crypto | V2Crypto,
    ciphertext_envelope: dict[str, Any],
    *,
    size_guard: SizeGuard | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate + decrypt a ciphertext envelope (v1 or v2 by pairing).

    Returns ``(plaintext_envelope, header)`` where ``header`` is the clear
    routing fields (``message_id``, ``sender_fp``, ``created_at``,
    ``version``; v2 additionally ``route``). Runs the cheap structural
    checks before decrypt.

    Raises :class:`CryptoError` (or its subclasses) on any failure. Does
    NOT do replay dedupe — that's the caller's job (see
    :class:`federation.crypto.ReplayCache`); we return the ``message_id``
    in the header so the caller can check the cache.
    """
    if not isinstance(ciphertext_envelope, dict):
        raise CryptoError("ciphertext envelope must be a JSON object")
    if isinstance(crypto, V2Crypto):
        return _open_v2(crypto, ciphertext_envelope, size_guard)
    return _open_v1(crypto, ciphertext_envelope, size_guard)


def _is_v2_envelope(raw: Any) -> bool:
    """Version sniff of a wire dict: v2 markers (``v`` field or ``meta_sig``)."""
    if not isinstance(raw, dict):
        return False
    return str(raw.get("v")) == "2" or "meta_sig" in raw


def _open_v1(
    crypto: Crypto,
    ciphertext_envelope: dict[str, Any],
    size_guard: SizeGuard | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    guard = size_guard or SizeGuard()
    guard.check_envelope(ciphertext_envelope)

    mid = ciphertext_envelope.get("message_id")
    sender_fp = ciphertext_envelope.get("sender_fp")
    ts = ciphertext_envelope.get("created_at")
    nonce_b64 = ciphertext_envelope.get("nonce")
    ct_b64 = ciphertext_envelope.get("ciphertext")

    if not sender_fp or not isinstance(sender_fp, str):
        raise CryptoError("envelope.sender_fp required")
    if not nonce_b64 or not ct_b64:
        raise CryptoError("envelope.nonce and ciphertext are required")
    if sender_fp != crypto.remote_fingerprint:
        raise CryptoError(
            f"sender_fp mismatch: got {sender_fp!r}, "
            f"expected {crypto.remote_fingerprint!r}"
        )

    try:
        nonce = _b64d(nonce_b64)
        ciphertext = _b64d(ct_b64)
    except CryptoError:
        raise
    except Exception as e:  # pragma: no cover — defensive
        raise CryptoError(f"base64 decode failed: {e}") from e

    plaintext = crypto.decrypt(ciphertext, nonce)
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DecryptError(f"decrypted payload is not valid JSON: {e}") from e
    if not isinstance(inner, dict):
        raise DecryptError("decrypted payload must be a JSON object")

    # Cross-check the routing fields the sender stamped into the plaintext
    # against the clear header (tamper-evidence for routing fields).
    if inner.get("message_id") != mid:
        raise CryptoError(
            "message_id mismatch: clear header != inner plaintext"
        )
    if inner.get("created_at") != ts:
        raise CryptoError(
            "created_at mismatch: clear header != inner plaintext"
        )

    header = {
        "v": ciphertext_envelope.get("v", ENVELOPE_VERSION),
        "message_id": mid,
        "sender_fp": sender_fp,
        "created_at": ts,
    }
    return inner, header


def _open_v2(
    crypto: V2Crypto,
    wire: dict[str, Any],
    size_guard: SizeGuard | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Open a v2 envelope: verify the meta signature FIRST, then decode.

    Order of verification (cheap first, decisive first):
    1. structural shape (types/lengths — optional per-instance cap),
    2. Ed25519 detached signature over meta + SHA-256(ciphertext blob)
       (sender authenticity — M6 — and meta↔ciphertext binding),
    3. ``sender_fp`` cross-check against the pinned signing fingerprint,
    4. the AEAD decryption itself (ephemeral key + meta as AD; the final
       tag detects truncation).
    """
    guard = size_guard or SizeGuard()
    missing = [f for f in _V2_FIELDS if f not in wire]
    if missing:
        raise CryptoError(f"envelope missing v2 field(s): {', '.join(missing)}")
    if str(wire.get("v")) != "2":
        raise CryptoError(
            f"unsupported envelope version for a v2 pairing: {wire.get('v')!r}"
        )
    # Cheap shape checks (mirror the v1 guard; before any decode).
    guard.check_envelope(
        {"message_id": wire.get("message_id"),
         "ciphertext": wire.get("ciphertext")}
    )
    mid = wire["message_id"]
    ts = wire["created_at"]
    sender_fp = wire["sender_fp"]
    route = wire.get("route") or ""
    for name, value in (("created_at", ts), ("sender_fp", sender_fp),
                        ("route", route), ("meta_sig", wire["meta_sig"])):
        if not isinstance(value, str):
            raise CryptoError(f"envelope.{name} must be a str")
    if len(ts) > 64 or len(sender_fp) > 64 or len(route) > 256:
        raise SizeError("envelope header field too long")
    if len(wire["meta_sig"]) > 172:  # 64 bytes base64 = 88 chars
        raise SizeError("meta_sig field too long")

    try:
        blob = _b64d(wire["ciphertext"])
        sig = _b64d(wire["meta_sig"])
    except CryptoError:
        raise

    meta = {
        "v": ENVELOPE_VERSION_V2,
        "message_id": mid,
        "created_at": ts,
        "sender_fp": sender_fp,
        "route": route,
    }
    signed = _canonical_json(
        {**meta, "ciphertext_sha256": hashlib.sha256(blob).hexdigest()}
    )
    # 2+3: authenticate the meta (and the ciphertext through its digest).
    verify_detached(signed, sig, crypto.remote_sign_pk)
    if sender_fp != crypto.remote_fingerprint:
        raise CryptoError(
            f"sender_fp mismatch: got {sender_fp!r}, "
            f"expected {crypto.remote_fingerprint!r}"
        )
    # 4: decrypt with the clear meta as AD (truncation-safe).
    ad = _canonical_json(meta)
    try:
        plaintext = v2_open_bytes(blob, static_sk=crypto.static_sk, ad=ad)
    except CryptoError:
        raise
    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DecryptError(f"decrypted payload is not valid JSON: {e}") from e
    if not isinstance(inner, dict):
        raise DecryptError("decrypted payload must be a JSON object")
    # Cross-check the routing fields the sender stamped into the plaintext
    # against the clear meta (belt-and-braces; the AD already binds them).
    if inner.get("message_id") != mid:
        raise CryptoError("message_id mismatch: clear meta != inner plaintext")
    if inner.get("created_at") != ts:
        raise CryptoError("created_at mismatch: clear meta != inner plaintext")

    header = {
        "v": ENVELOPE_VERSION_V2,
        "message_id": mid,
        "sender_fp": sender_fp,
        "created_at": ts,
        "route": route,
    }
    return inner, header


# ---------------------------------------------------------------------------
# Small base64 helpers (kept local so envelope.py is self-contained for the
# JSON-facing encode/decode; crypto.py owns the wire nonce||ciphertext pack).
# ---------------------------------------------------------------------------


def _b64(b: bytes) -> str:
    return _base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    try:
        return _base64.b64decode(s, validate=True)
    except Exception as e:
        raise CryptoError(f"invalid base64: {e}") from e


# ---------------------------------------------------------------------------
# Plaintext envelope builder (convenience — used by the daemon / tests)
# ---------------------------------------------------------------------------

def build_plaintext_envelope(
    *,
    type: str,
    direction: str,
    capability: str,
    payload: dict[str, Any],
    message_id: str | None = None,
    remote_task_id: str | None = None,
    schema_hash: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a plaintext envelope dict matching the master-plan schema.

    ``message_id`` and ``created_at`` default to fresh values; pass them
    through :func:`seal` to encrypt.
    """
    env: dict[str, Any] = {
        "message_id": message_id or _new_message_id(),
        "type": type,
        "direction": direction,
        "capability": capability,
        "created_at": created_at or _utcnow_iso(),
        "payload": payload,
    }
    if remote_task_id is not None:
        env["remote_task_id"] = remote_task_id
    if schema_hash is not None:
        env["schema_hash"] = schema_hash
    return env


def parse_created_at(created_at: Any) -> datetime | None:
    """Parse an RFC3339 envelope timestamp to an aware ``datetime``.

    ``None``/empty/unparseable/naive-fallback errors → ``None`` — the
    receiver decides freshness policy on top (the listener rejects a v2
    envelope whose ``created_at`` is absent or unparseable, F2). ``Z`` and
    explicit ±HH:MM offsets are both accepted (``fromisoformat`` fallback);
    a naive value is interpreted as UTC.
    """
    if not isinstance(created_at, str) or not created_at:
        return None
    s = created_at
    # Python <3.11's fromisoformat does not take a bare 'Z'; 3.11+ does —
    # normalise either way so behaviour is identical across interpreters.
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt