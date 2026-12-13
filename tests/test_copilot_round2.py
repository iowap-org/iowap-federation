"""Copilot review round 2 (Issue #5): Class A transport/boot + D2/D3.

Repro-first tests, one per finding; every test name carries its finding
id. Findings triaged against PR #3 code (2026-12-13):

* A1 — the listener receiver handles are keyed by the X25519 *static*
  fingerprint while the v2 wire ``sender_fp`` names the *signing*
  fingerprint: a genuine handshake-pinned v2 message must decrypt anyway.
* A2 — the daemon entry passes the node-level state.db only as
  ``result_store``; ``state["index"]`` (schema-pin gate, peer binding)
  must be wired too.
* A3 — routed-mode ``sync_inbox`` still calls ``_require_client()`` —
  every routed sync cycle raises instead of pulling results per route.
* A4 — a sealed v2 file in a shared transport inbox correlates on the
  encrypted ``_origin`` (scope resolves empty) and misses the
  ``_cryptos`` map — the drain deleted VALID work. The clear ``sender_fp``
  header picks the receiver handle instead; a handle-less file stays for
  a retry (after N missed cycles it is quarantined, never deleted).
* A5 — fail-closed at the body gate: plaintext tasks are rejected
  (``plaintext-closed``) unless NO crypto is configured AND the
  ``allow_plaintext_legacy`` hatch is set; the boot refusal is gone —
  fresh nodes boot and receive their first (plaintext) hello.
* D2 — ``PersistentReplayGuard.check_and_add`` claims in ONE atomic
  statement (two guards sharing one db agree on exactly one claim).
* D3 — ``node.yaml`` (and the recipients writer) are written 0600.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from federation.index import MetadataIndex


def _round2_keys() -> dict[str, Any]:
    """Two-sides key material: ``own`` (receiver) + ``tx`` (sender).

    Naming follows the b3 fixtures: the SENDER side (``tx``) holds the
    static X25519 pair AND the Ed25519 seed; the receiver side (``own``)
    holds the node's identity + signing material. Fingerprints carry the
    A1 semantics: ``static_fp`` is the X25519 identity fingerprint, the
    ``sign_fp`` is what the v2 wire sends in ``sender_fp``.
    """
    from federation.crypto import (
        encode_public_key,
        public_key_fingerprint,
    )
    from nacl.public import PrivateKey
    from nacl.signing import SigningKey

    tx_static = PrivateKey.generate()
    tx_sign_key = SigningKey.generate()
    own_static = PrivateKey.generate()
    own_sign_key = SigningKey.generate()
    tx_sign_pk = bytes(tx_sign_key.verify_key)
    return {
        "own_sk": bytes(own_static),
        "self_pk": bytes(own_static.public_key),
        "own_seed": bytes(own_sign_key),
        "own_sign_pk": bytes(own_sign_key.verify_key),
        "tx_sk": bytes(tx_static),
        "tx_pk": bytes(tx_static.public_key),
        "tx_seed": bytes(tx_sign_key),
        "tx_sign_pk": tx_sign_pk,
        "tx_pk_b64": encode_public_key(bytes(tx_static.public_key)),
        "tx_sign_b64": encode_public_key(tx_sign_pk),
        "sign_fp": public_key_fingerprint(tx_sign_pk),
        "static_fp": public_key_fingerprint(bytes(tx_static.public_key)),
    }


def _own_v2_crypto(keys: dict[str, Any]):
    """The receiver handle for ``tx`` messages, built the way the pinned
    pairing rows provide it (V2Crypto: own static sk + own seed + the
    sender's pinned static/sign keys)."""
    from federation.crypto import V2Crypto

    return V2Crypto(
        static_sk=keys["own_sk"],
        sign_seed=keys["own_seed"],
        remote_static_pk=keys["tx_pk"],
        remote_sign_pk=keys["tx_sign_pk"],
    )


def _tx_v2_sender(keys: dict[str, Any]):
    """The SENDER-side v2 handle (``tx`` seals to the ``own`` node)."""
    from federation.crypto import V2Crypto

    return V2Crypto(
        static_sk=keys["tx_sk"],
        sign_seed=keys["tx_seed"],
        remote_static_pk=keys["self_pk"],
        remote_sign_pk=keys["own_sign_pk"],
    )


# ---------------------------------------------------------------------------
# A1 — listener handles keyed by the SIGNING fingerprint
# ---------------------------------------------------------------------------
def test_a1_listener_handles_keyed_by_the_signing_fingerprint(tmp_path):
    """A real pairing row carries fingerprint=<static fp> AND
    sign_fingerprint=<sign fp>; the receiver handles must key by the
    SIGNING fingerprint (the v2 wire's ``sender_fp``) and decrypt a
    genuine sealed envelope."""
    from federation.envelope import build_plaintext_envelope
    from federation.envelope import open as envelope_open
    from federation.envelope import seal
    from federation.pairing import (
        PairingManager,
        make_listener_crypto_handles,
    )

    keys = _round2_keys()
    index = MetadataIndex(tmp_path / "state.db")
    pairing = PairingManager(
        cluster_id="fed-a",
        identity_sk=keys["own_sk"],
        index=index,
        sign_seed=keys["own_seed"],
    )
    # The REAL row shape a handshake leaves behind: fingerprint = the
    # X25519 static fp (the hello's identity claim), sign_fingerprint =
    # the Ed25519 verify-key fp (the T-252 offer). The OLD test upserted
    # fingerprint=sign_fp, which hid exactly this bug.
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=keys["static_fp"],
        state="attached",
        route="http~https://fed-b:8791",
        key_offer=keys["tx_pk_b64"],
        sign_public_key=keys["tx_sign_b64"],
        sign_fingerprint=keys["sign_fp"],
        direction="inbound",
    )

    handles = make_listener_crypto_handles(
        pairing, local_sk=keys["own_sk"], sign_seed=keys["own_seed"]
    )
    # A1: the map keys by the SIGNING fingerprint — for a real row the
    # static one is a DIFFERENT string, so the old keying misses.
    assert list(handles) == [keys["sign_fp"]]

    # The proof: a sealed v2 task from that sender decrypts via its handle.
    sender = _tx_v2_sender(keys)
    sent = build_plaintext_envelope(
        type="task",
        direction="forward",
        capability="cap-x",
        payload={"n": 11},
        message_id="a1-sealed-1",
    )
    sealed = seal(sender, sent, message_id="a1-sealed-1")
    handle = handles[sealed["sender_fp"]]
    inner, header = envelope_open(handle, sealed)
    assert inner["payload"] == {"n": 11}
    assert header["sender_fp"] == keys["sign_fp"]


def test_a1_sign_unpinned_pairing_builds_no_v2_handle(tmp_path, caplog):
    """A row without ANY sign material (pre-T-252 remote) is skipped: no
    sign fingerprint → no v2 handle — warned, never a wrong key."""
    import logging

    from federation.crypto import encode_public_key, public_key_fingerprint
    from federation.pairing import (
        PairingManager,
        make_listener_crypto_handles,
    )
    from nacl.public import PrivateKey

    own = PrivateKey.generate()
    index = MetadataIndex(tmp_path / "state.db")
    pairing = PairingManager(
        cluster_id="fed-a", identity_sk=bytes(own), index=index
    )
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=public_key_fingerprint(bytes(own.public_key)),
        state="attached",
        key_offer=encode_public_key(bytes(own.public_key)),
        direction="inbound",
    )
    with caplog.at_level(logging.WARNING, logger="federation.pairing"):
        handles = make_listener_crypto_handles(
            pairing, local_sk=bytes(own), sign_seed=None
        )
    assert handles == {}
    assert "v2 receiver handle" in caplog.text
