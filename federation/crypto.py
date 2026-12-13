"""End-to-end encryption for federation messages (T-101, T-111).

Two envelope-crypto generations coexist:

* **v1 (T-101)**: ``crypto_box`` in combined mode (``nacl.public.Box``) with
  a *static* sender key — X25519 (ECDH) + XSalsa20-Poly1305. Kept for the
  dual-read transition period (a v1 envelope is still accepted on receive,
  with a warning, until the mesh is v2-only).
* **v2 (T-111, DEC 2026-12-12)**: the PyNaCl *secretstream hybrid* — an
  ephemeral sender key per message → ``crypto_box_beforenm(eph, recipient)``
  stream key (forward secrecy, M5) → ``crypto_secretstream_xchacha20poly1305``
  chunk frames (64 KiB, AEAD with the clear meta as AD, final tag makes the
  primitive detect truncation) → an ``Ed25519`` detached signature over the
  clear meta (sender authenticity, M6).

Design decisions (v1)
---------------------
* ``Crypto(local_sk, remote_pk)`` wraps a single direction (we → remote or
  remote → us — ``Box`` is symmetric once constructed). Either side can both
  encrypt and decrypt with the same ``Box`` as long as the keypair pairing is
  the same. In practice the *sender* encrypts and the *receiver* decrypts;
  each side builds the ``Box`` from its own private key + the peer's public
  key.
* **Nonce:** a fresh 24-byte random nonce per message
  (``os.urandom(24)``). NEVER reused. The nonce is transmitted alongside the
  ciphertext (prepended on the wire: ``nonce || ciphertext``).
* **Key fingerprint:** short, stable identifier of the sender's public key
  so the receiver can pick the right private key out of several configured
  peers. Computed as ``SHA256(pk)[:8].hex()`` (16 hex chars, 64-bit collision
  resistance — enough to route a key, not a security boundary by itself).
* **Replay protection:** a TTL-pruned set of seen ``message_id``s.
* The 16 MiB ciphertext ceiling that used to live here (crypto.py:64,
  pre-T-111) is GONE (M7/N6): ceilings are transport-manifest properties
  (``manifest.max_task_bytes``), never crypto ones. :class:`SizeGuard`
  accepts an *optional* per-instance cap for operators who want one.

This module is deliberately self-contained: it depends only on PyNaCl and
the stdlib so it can be unit-tested in isolation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

import nacl.exceptions
from nacl.bindings import (
    crypto_box_beforenm,
    crypto_secretstream_xchacha20poly1305_ABYTES,
    crypto_secretstream_xchacha20poly1305_HEADERBYTES,
    crypto_secretstream_xchacha20poly1305_init_pull,
    crypto_secretstream_xchacha20poly1305_init_push,
    crypto_secretstream_xchacha20poly1305_KEYBYTES,
    crypto_secretstream_xchacha20poly1305_pull,
    crypto_secretstream_xchacha20poly1305_push,
    crypto_secretstream_xchacha20poly1305_state,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
)
from nacl.public import Box, PrivateKey, PublicKey
from nacl.signing import SigningKey, VerifyKey
from nacl.utils import EncryptedMessage

log = logging.getLogger("federation.crypto")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# crypto_box nonce size (XSalsa20 = 24 bytes). Pinned for clarity + so the
# wire-format parser does not depend on a magic number (v1 wire format).
NONCE_BYTES = 24

# --- Envelope v2 (secretstream hybrid, T-111) ------------------------------
#: Plaintext chunk size per secretstream frame (64 KiB, per DEC 2026-12-12).
#: The receiver slices the frame stream with the SAME constant; both sides
#: import it from here so the protocol has a single source of truth.
V2_CHUNK_BYTES = 64 * 1024
#: AEAD overhead per frame (tag + MAC bytes appended by the primitive).
V2_ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES  # 17
#: Stream header length (nonce seed for the first frame).
V2_HEADER_BYTES = crypto_secretstream_xchacha20poly1305_HEADERBYTES  # 24
# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class CryptoError(Exception):
    """Base class for crypto failures (decrypt failure, tamper, bad size)."""


class DecryptError(CryptoError):
    """Raised when ciphertext cannot be authenticated/decrypted."""


class SizeError(CryptoError):
    """Raised when a blob fails an *explicitly configured* size cap (DoS)."""


class ReplayError(CryptoError):
    """Raised when a message_id is presented more than once (replay)."""


class NonceReuseError(CryptoError):
    """Raised when a nonce is reused — must never happen with random nonce."""


# ---------------------------------------------------------------------------
# Keypair helpers
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh X25519 keypair.

    Returns ``(public_key, secret_key)`` as raw 32-byte ``bytes``. The public
    key is what the peer stores (``peer_public_key`` in node.yaml); the
    secret key is kept locally and never transmitted.
    """
    sk = PrivateKey.generate()
    pk = sk.public_key
    return bytes(pk), bytes(sk)


def generate_signing_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh Ed25519 signing keypair (T-111: M6, detached sigs).

    Returns ``(public_key, seed)`` — the 32-byte *seed* is the storable
    secret (``nacl.signing.SigningKey(seed)`` rebuilds it); the public key
    is what peers pin as ``sign_public_key``.
    """
    seed = os.urandom(32)
    sk = SigningKey(seed)
    return bytes(sk.verify_key), seed


def signing_fingerprint(sign_pk: bytes) -> str:
    """Fingerprint of an Ed25519 (verify) key — the v2 ``sender_fp``.

    Same derivation as :func:`public_key_fingerprint` (``SHA256[:8].hex()``,
    a routing hint — the authentication is the signature + the AEAD tag).
    """
    return public_key_fingerprint(sign_pk)


def public_key_fingerprint(public_key: bytes) -> str:
    """Stable short fingerprint of a 32-byte public key.

    ``SHA256(pk)[:8].hex()`` → 16 hex chars. Used by the receiver to route an
    incoming envelope to the right local secret key. This is *not* a
    security boundary — it's a routing hint; the actual authentication is
    the Poly1305 tag on the ciphertext (v1) or the detached Ed25519
    signature (v2).
    """
    if len(public_key) != 32:
        raise ValueError(
            f"public_key must be 32 bytes, got {len(public_key)}"
        )
    return hashlib.sha256(public_key).digest()[:8].hex()


# ---------------------------------------------------------------------------
# Wire encoding helpers (nonce || ciphertext, base64 over the wire, v1)
# ---------------------------------------------------------------------------

def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(s: str | bytes) -> bytes:
    if isinstance(s, str):
        s = s.encode("ascii")
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as e:
        raise CryptoError(f"invalid base64: {e}") from e


def encode_wire(nonce: bytes, ciphertext: bytes) -> str:
    """Pack ``nonce || ciphertext`` and base64-encode for JSON transport."""
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes, got {len(nonce)}")
    return _b64e(nonce + ciphertext)


def decode_wire(blob: str | bytes) -> tuple[bytes, bytes]:
    """Inverse of :func:`encode_wire`.

    Returns ``(nonce, ciphertext)``. No size ceiling here (M7): ceilings are
    transport-manifest properties. Raises :class:`CryptoError` on malformed
    input.
    """
    raw = _b64d(blob)
    if len(raw) < NONCE_BYTES + 16:  # nonce + min Poly1305-tagged ciphertext
        raise CryptoError("ciphertext too short")
    return raw[:NONCE_BYTES], raw[NONCE_BYTES:]


# ---------------------------------------------------------------------------
# v2 byte-level protocol: the secretstream hybrid (DEC 2026-12-12)
# ---------------------------------------------------------------------------
#
# ``v2_seal_bytes``: an ephemeral X25519 sender key per message →
# ``crypto_box_beforenm(eph, recipient_static_pk)`` → stream key (forward
# secrecy); the plaintext is sealed as chunk frames of
# ``crypto_secretstream_xchacha20poly1305`` under that key with the
# caller-supplied cleartext meta as AD; the last frame carries TAG_FINAL
# (truncation detection is the primitive's job, not ours).
# ``v2_open_bytes`` is the inverse.
#
# This is NOT home-made crypto (N4): key derivation, ordering, rekey and
# tags are made by the libsodium primitives; only the frame packaging
# (where each frame starts/ends, where the ephemeral key rides) is format
# design — explicitly allowed.

def v2_seal_bytes(plaintext: bytes, *, recipient_static_pk: bytes, ad: bytes) -> bytes:
    """Seal ``plaintext`` into the v2 hybrid byte blob.

    Returns ``ephemeral_pk (32) || stream header (24) || frames...`` where
    each frame is a ``(chunk + 17)``-byte message frame with TAG_MESSAGE,
    the final one carrying TAG_FINAL (an empty final frame is appended when
    the plaintext length is an exact chunk multiple — and for empty
    plaintext). ``ad`` (the clear meta) is authenticated with every frame.
    """
    if len(recipient_static_pk) != 32:
        raise CryptoError(
            f"recipient_static_pk must be 32 bytes, got {len(recipient_static_pk)}"
        )
    eph = PrivateKey.generate()
    eph_pk = bytes(eph.public_key)
    key = crypto_box_beforenm(
        bytes(PublicKey(recipient_static_pk)), bytes(eph)
    )
    assert len(key) == crypto_secretstream_xchacha20poly1305_KEYBYTES
    state = crypto_secretstream_xchacha20poly1305_state()
    header = crypto_secretstream_xchacha20poly1305_init_push(state, key)
    parts: list[bytes] = [eph_pk, header]
    # Chunk the plaintext; a full-chunk tail gets an empty FINAL frame so
    # the stream always ends with a final tag. Empty input → a single
    # empty final frame.
    chunks = [
        plaintext[i:i + V2_CHUNK_BYTES]
        for i in range(0, len(plaintext), V2_CHUNK_BYTES)
    ] or [b""]
    if chunks and len(chunks[-1]) == V2_CHUNK_BYTES:
        chunks.append(b"")
    for i, chunk in enumerate(chunks):
        is_last = i == len(chunks) - 1
        tag = (
            crypto_secretstream_xchacha20poly1305_TAG_FINAL
            if is_last
            else crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
        )
        parts.append(crypto_secretstream_xchacha20poly1305_push(state, chunk, ad, tag))
    return b"".join(parts)


def v2_open_bytes(blob: bytes, *, static_sk: bytes, ad: bytes) -> bytes:
    """Inverse of :func:`v2_seal_bytes`.

    Consumes every frame with the clear meta as AD and REQUIRES the final
    frame to carry TAG_FINAL — a stream whose final frame was removed
    (truncation) raises :class:`DecryptError`. Any tampered frame raises
    too (AEAD under a key derived from the ephemeral key). A wrong
    receiver key derives the wrong beforenm key → frame MAC failure.
    """
    if len(static_sk) != 32:
        raise CryptoError(f"static_sk must be 32 bytes, got {len(static_sk)}")
    header_len = 32 + V2_HEADER_BYTES
    if len(blob) < header_len + V2_ABYTES:
        raise CryptoError("v2 ciphertext blob too short")
    eph_pk = blob[:32]
    header = blob[32:header_len]
    frames = blob[header_len:]
    try:
        key = crypto_box_beforenm(
            bytes(PublicKey(eph_pk)), bytes(PrivateKey(static_sk))
        )
    except nacl.exceptions.CryptoError as e:  # pragma: no cover — bad keys
        raise CryptoError(f"beforenm failed: {e}") from e
    state = crypto_secretstream_xchacha20poly1305_state()
    crypto_secretstream_xchacha20poly1305_init_pull(state, header, key)
    out = bytearray()
    last_tag: int | None = None
    # E1 (Copilot-Runde 2): frame traversal BY OFFSET — the old loop sliced
    # the remaining ciphertext per frame (a rest-copy every frame, quadratic
    # in the frame count). A memoryview over the frames + one offset walks
    # the stream with a single per-frame materialisation (the 64-KiB frame
    # bytes the primitive requires), O(n) total.
    mv = memoryview(frames)
    total = len(mv)
    offset = 0
    while offset < total:
        take = min(V2_CHUNK_BYTES + V2_ABYTES, total - offset)
        frame = bytes(mv[offset:offset + take])
        offset += take
        try:
            chunk, tag = crypto_secretstream_xchacha20poly1305_pull(state, frame, ad)
        except (nacl.exceptions.CryptoError, Exception) as e:
            raise DecryptError(f"v2 frame decrypt failed: {e}") from e
        out += chunk
        last_tag = tag
        if tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL:
            break
    if last_tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL:
        raise DecryptError(
            "v2 stream truncated: no final frame (final frame removed?)"
        )
    return bytes(out)


# ---------------------------------------------------------------------------
# v2 Ed25519 detached signature helpers (M6)
# ---------------------------------------------------------------------------

def sign_detached(payload: bytes, sign_seed: bytes) -> bytes:
    """Ed25519-detached signature (64 bytes) over ``payload``."""
    if len(sign_seed) != 32:
        raise CryptoError(f"sign seed must be 32 bytes, got {len(sign_seed)}")
    return bytes(SigningKey(sign_seed).sign(payload).signature)


def verify_detached(payload: bytes, sig: bytes, sign_pk: bytes) -> None:
    """Verify a detached Ed25519 signature; raises DecryptError on failure."""
    if len(sign_pk) != 32:
        raise CryptoError(f"sign pk must be 32 bytes, got {len(sign_pk)}")
    try:
        VerifyKey(sign_pk).verify(payload, sig)
    except (nacl.exceptions.CryptoError, ValueError) as e:
        raise DecryptError(f"meta_sig verification failed: {e}") from e


# ---------------------------------------------------------------------------
# v2 keyring handle (one per pairing — mirrors the v1 Crypto shape)
# ---------------------------------------------------------------------------

class V2Crypto:
    """Envelope v2 crypto for one pairing (sender + receiver in one handle).

    Parameters
    ----------
    static_sk:
        Our static X25519 secret key (the node identity key). Receiver side:
        the beforenm key for an inbound envelope is
        ``beforenm(ephemeral_pk, static_sk)``.
    sign_seed:
        Our Ed25519 signing seed — we sign the v2 meta detached (M6).
    remote_static_pk:
        The peer's static X25519 public key (``age_recipient``). Sender
        side: the beforenm key is ``beforenm(remote_static_pk, eph)``.
    remote_sign_pk:
        The peer's Ed25519 verify key (pinned via config or the handshake) —
        we verify THEIR meta signature with it.

    Attributes ``local_fingerprint`` / ``remote_fingerprint`` are the
    fingerprints of the Ed25519 keys: in v2 the ``sender_fp`` meta field
    identifies the *signing* key (this is what the receiver pins/looks up).
    """

    envelope_version = 2

    def __init__(
        self,
        *,
        static_sk: bytes,
        sign_seed: bytes,
        remote_static_pk: bytes,
        remote_sign_pk: bytes,
    ) -> None:
        for name, value in (
            ("static_sk", static_sk),
            ("sign_seed", sign_seed),
            ("remote_static_pk", remote_static_pk),
            ("remote_sign_pk", remote_sign_pk),
        ):
            if len(value) != 32:
                raise ValueError(f"{name} must be 32 bytes, got {len(value)}")
        self.static_sk = bytes(static_sk)
        self.sign_seed = bytes(sign_seed)
        self.remote_static_pk = bytes(remote_static_pk)
        self.remote_sign_pk = bytes(remote_sign_pk)
        self.local_sign_pk = bytes(SigningKey(self.sign_seed).verify_key)
        # v2 sender_fp identifies the signing key.
        self.local_fingerprint = public_key_fingerprint(self.local_sign_pk)
        self.remote_fingerprint = public_key_fingerprint(self.remote_sign_pk)


# ---------------------------------------------------------------------------
# Crypto (the v1 Box wrapper — kept for dual-read)
# ---------------------------------------------------------------------------

class Crypto:
    """Message-level crypto_box encryptor/decryptor for one peer pairing.

    Construct one ``Crypto`` per peer pairing (``Box`` is symmetric: both
    sides build it from ``own_sk + peer_pk``). Use the *same* instance to
    encrypt outbound and to decrypt inbound messages for that peer.

    Parameters
    ----------
    local_sk:
        Our X25519 secret key (32 raw bytes, from :func:`generate_keypair`).
    remote_pk:
        The peer's X25519 public key (32 raw bytes).

    Notes
    -----
    * A fresh random 24-byte nonce is generated for every :meth:`encrypt`
      call. The nonce is never reused (verified by an internal set that
      guards against a broken RNG refeeding the same bytes — extraordinarily
      unlikely with ``os.urandom`` but cheap to check and the plan calls
      for "NEVER reused").
    * The public-key fingerprint of the sender is carried in the envelope
      so the receiver can pick the matching ``Crypto`` (see
      :func:`public_key_fingerprint`).
    """

    def __init__(self, local_sk: bytes, remote_pk: bytes) -> None:
        if len(local_sk) != 32:
            raise ValueError(f"local_sk must be 32 bytes, got {len(local_sk)}")
        if len(remote_pk) != 32:
            raise ValueError(f"remote_pk must be 32 bytes, got {len(remote_pk)}")
        self._local_sk = bytes(local_sk)
        self._remote_pk = bytes(remote_pk)
        self._box = Box(PrivateKey(self._local_sk), PublicKey(self._remote_pk))
        # Track nonces we've generated to assert uniqueness. Not shared with
        # decrypt — the receiver must track its own seen-nonces only if it
        # wants to detect a malicious peer reusing a captured nonce (the
        # crypto_box primitive itself is stateless). Here we guard our own
        # output integrity.
        self._seen_nonces: set[bytes] = set()
        # Peer's public-key fingerprint (so the envelope can carry it).
        self.remote_fingerprint = public_key_fingerprint(self._remote_pk)
        self.local_fingerprint = public_key_fingerprint(
            bytes(PrivateKey(self._local_sk).public_key)
        )

    # -- encrypt ---------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """Encrypt ``plaintext`` with a fresh random nonce.

        Returns ``(nonce, ciphertext)``. The caller is responsible for
        transmitting both — typically via :func:`encode_wire` or by placing
        them in the envelope dict (``nonce`` + ``ciphertext`` fields).
        """
        nonce = os.urandom(NONCE_BYTES)
        # Assert we never produce a reused nonce. In the astronomically
        # unlikely event ``os.urandom`` returns a value we've already used,
        # raise instead of silently reusing it.
        if nonce in self._seen_nonces:
            raise NonceReuseError("os.urandom returned a duplicate nonce")
        self._seen_nonces.add(nonce)
        ciphertext = self._box.encrypt(plaintext, nonce)
        # nacl's Box.encrypt returns EncryptedMessage whose .ciphertext is
        # the auth-tagged payload (without the nonce prefix). Pull only the
        # ciphertext portion so our wire format is unambiguous.
        if isinstance(ciphertext, EncryptedMessage):
            cipher = bytes(ciphertext.ciphertext)
        else:  # pragma: no cover — defensive
            cipher = bytes(ciphertext)
        return nonce, cipher

    def encrypt_to_wire(self, plaintext: bytes) -> str:
        """Convenience: encrypt and pack as ``nonce||ciphertext`` base64."""
        nonce, cipher = self.encrypt(plaintext)
        return encode_wire(nonce, cipher)

    # -- decrypt ---------------------------------------------------------

    def decrypt(self, ciphertext: bytes, nonce: bytes) -> bytes:
        """Decrypt + authenticate ``ciphertext`` given ``nonce``.

        Raises :class:`DecryptError` on tamper / wrong key / bad nonce.
        """
        if len(nonce) != NONCE_BYTES:
            raise DecryptError(
                f"nonce must be {NONCE_BYTES} bytes, got {len(nonce)}"
            )
        try:
            return self._box.decrypt(ciphertext, nonce)
        except nacl.exceptions.CryptoError as e:
            raise DecryptError(f"decrypt failed: {e}") from e

    def decrypt_from_wire(self, blob: str | bytes) -> bytes:
        """Convenience inverse of :meth:`encrypt_to_wire`."""
        nonce, cipher = decode_wire(blob)
        return self.decrypt(cipher, nonce)


# ---------------------------------------------------------------------------
# Replay cache (T-101 primitive; TTL pruning wired up in T-102 lifecycle)
# ---------------------------------------------------------------------------

@dataclass
class ReplayCache:
    """TTL-pruned set of seen message_ids.

    ``check_and_add(message_id)`` returns ``True`` the first time an id is
    seen and records it; a second call with the same id returns ``False``
    (replay). Entries older than ``ttl`` seconds are pruned on each call
    (amortised — keeps the set bounded under sustained traffic).
    """

    ttl: float = 3600.0  # 1 hour default; T-102 may tune per-message
    _seen: dict[str, float] = field(default_factory=dict)

    def check_and_add(self, message_id: str) -> bool:
        """Return ``True`` if fresh, ``False`` if a replay (already seen)."""
        self.prune()
        now = time.monotonic()
        if message_id in self._seen:
            return False
        self._seen[message_id] = now
        return True

    def release(self, message_id: str) -> bool:
        """Forget one seen id (rolls back a check_and_add). ``True`` if freed."""
        return self._seen.pop(message_id, None) is not None

    def prune(self) -> int:
        """Drop entries older than ``ttl``. Returns the number pruned."""
        if not self._seen:
            return 0
        cutoff = time.monotonic() - self.ttl
        stale = [k for k, t in self._seen.items() if t < cutoff]
        for k in stale:
            del self._seen[k]
        return len(stale)

    def __contains__(self, message_id: str) -> bool:
        self.prune()
        return message_id in self._seen

    def __len__(self) -> int:
        return len(self._seen)


# ---------------------------------------------------------------------------
# Structural / DoS pre-decryption guards
# ---------------------------------------------------------------------------

@dataclass
class SizeGuard:
    """Cheap structural checks run BEFORE decryption.

    A peer could send us a malformed blob to make us burn CPU. These checks
    run on the *raw* envelope (still ciphertext) so we reject obviously-bad
    input without touching the crypto box. Since T-111 (M7/N6) the guard
    carries **no default size ceiling** — ceilings are transport-manifest
    properties (``manifest.max_task_bytes``). An operator who wants a fixed
    inbound cap may still construct one per instance
    (``SizeGuard(max_ciphertext_bytes=...)``).
    """

    max_ciphertext_bytes: int | None = None  # M7: opt-in cap, no default

    def check_wire(self, blob: str | bytes) -> None:
        """Validate the base64 wire blob length when a cap is configured."""
        if (
            self.max_ciphertext_bytes is not None
            and isinstance(blob, str)
            and len(blob) > self.max_ciphertext_bytes
        ):
            raise SizeError(
                f"wire blob exceeds max ({len(blob)} > "
                f"{self.max_ciphertext_bytes} base64 chars)"
            )

    def check_envelope(self, envelope: dict[str, Any]) -> None:
        """Validate envelope fields present + sane BEFORE attempting decrypt.

        Requires ``message_id`` (str), optional ``nonce``/``ciphertext``
        fields (str, base64) with bounded length *when a cap is configured*,
        optional ``sender_fp`` (str). Raises :class:`SizeError` /
        :class:`CryptoError` on bad shape. Does NOT touch the crypto box.
        """
        if not isinstance(envelope, dict):
            raise CryptoError("envelope must be a JSON object")
        mid = envelope.get("message_id")
        if not isinstance(mid, str) or not mid:
            raise CryptoError("envelope.message_id required and must be str")
        # Bounded message_id (uuid4 is 36 chars; allow generous headroom).
        if len(mid) > 128:
            raise SizeError("message_id too long")
        ct = envelope.get("ciphertext")
        if ct is not None:
            if not isinstance(ct, str):
                raise CryptoError("ciphertext must be a base64 str")
            if (
                self.max_ciphertext_bytes is not None
                and len(ct) > self.max_ciphertext_bytes
            ):
                raise SizeError("ciphertext field exceeds max size")
        nonce = envelope.get("nonce")
        if nonce is not None:
            if not isinstance(nonce, str):
                raise CryptoError("nonce must be a base64 str")
            # base64 of 24 bytes = 32 chars (no padding for 24-byte input).
            if len(nonce) > 64:
                raise SizeError("nonce field too long")


# ---------------------------------------------------------------------------
# Convenience: derive a Crypto from a Recipient record (T-118)
# ---------------------------------------------------------------------------

def crypto_for_recipient(local_sk: bytes, recipient: Any) -> Crypto:
    """Build a :class:`Crypto` from a :class:`federation.config.Recipient`.

    The recipient carries ``age_recipient`` — the remote's public key (one
    key per recipient, transport-independent). A recipient without a key
    (legacy/plaintext pairing; T-118) cannot be used for crypto: raises
    :class:`CryptoError` so the caller falls back to plaintext mode.
    """
    pk_b64 = getattr(recipient, "age_recipient", None) or ""
    rid = getattr(recipient, "id", "?")
    if not pk_b64:
        raise CryptoError(f"recipient {rid!r} has no age_recipient (no key pinned yet)")
    pk = _decode_key(pk_b64)
    return Crypto(local_sk, pk)


def encode_public_key(pk: bytes) -> str:
    """Encode a 32-byte public key as base64 for storage in node.yaml."""
    return base64.b64encode(pk).decode("ascii")


def decode_public_key(s: str) -> bytes:
    """Decode a base64-encoded public key from node.yaml."""
    return _decode_key(s)


def _decode_key(s: str) -> bytes:
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as e:
        raise CryptoError(f"invalid base64 key: {e}") from e
    if len(raw) != 32:
        raise CryptoError(f"public key must decode to 32 bytes, got {len(raw)}")
    return raw