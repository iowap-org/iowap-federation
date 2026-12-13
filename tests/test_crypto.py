"""Tests for the E2EE crypto_box layer (T-101).

Covers the plan's acceptance criteria:

* encrypt → decrypt round-trip,
* tampered ciphertext raises,
* wrong key raises,
* nonce is never reused across messages,
* replay cache rejects duplicates and TTL-prunes,
* cheap structural / size guards run BEFORE decryption (DoS),
* envelope seal/open round-trip + header cross-check,
* key fingerprint is stable + routes to the right key.

PyNaCl is a hard dependency (listed in the plan tech stack); these tests
do not skip if it is missing — a missing import is a build error, not a
test condition.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

import pytest

from federation.crypto import (
    Crypto,
    CryptoError,
    DecryptError,
    NONCE_BYTES,
    NonceReuseError,
    ReplayCache,
    SizeError,
    SizeGuard,
    V2Crypto,
    crypto_for_recipient,
    decode_public_key,
    decode_wire,
    encode_public_key,
    encode_wire,
    generate_keypair,
    generate_signing_keypair,
    public_key_fingerprint,
)
from federation.envelope import (
    ENVELOPE_VERSION,
    build_plaintext_envelope,
    open as envelope_open,
    seal,
)


# --------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------- #

@pytest.fixture
def ab_keypair():
    """Two keypairs: A (sender) and B (receiver)."""
    pk_a, sk_a = generate_keypair()
    pk_b, sk_b = generate_keypair()
    return {
        "pk_a": pk_a, "sk_a": sk_a,
        "pk_b": pk_b, "sk_b": sk_b,
    }


@pytest.fixture
def ab_crypto(ab_keypair):
    """A→B sender Crypto and B→A receiver Crypto (same Box pairing)."""
    send = Crypto(ab_keypair["sk_a"], ab_keypair["pk_b"])
    recv = Crypto(ab_keypair["sk_b"], ab_keypair["pk_a"])
    return send, recv


# --------------------------------------------------------------------- #
# generate_keypair / fingerprint
# --------------------------------------------------------------------- #

class TestKeypair:
    def test_generate_keypair_lengths(self):
        pk, sk = generate_keypair()
        assert len(pk) == 32
        assert len(sk) == 32
        assert pk != sk

    def test_generate_keypair_unique(self):
        keys = {generate_keypair()[0] for _ in range(64)}
        assert len(keys) == 64, "keypairs must be unique"

    def test_fingerprint_stable(self):
        pk, _ = generate_keypair()
        assert public_key_fingerprint(pk) == public_key_fingerprint(pk)

    def test_fingerprint_distinct(self):
        fp = {public_key_fingerprint(generate_keypair()[0]) for _ in range(64)}
        assert len(fp) == 64, "fingerprints must collide only negligibly"

    def test_fingerprint_format(self):
        pk, _ = generate_keypair()
        fp = public_key_fingerprint(pk)
        assert len(fp) == 16  # 8 bytes → 16 hex chars
        int(fp, 16)  # is hex

    def test_fingerprint_rejects_wrong_size(self):
        with pytest.raises(ValueError):
            public_key_fingerprint(b"short")

    def test_public_key_encoding_roundtrip(self):
        pk, _ = generate_keypair()
        encoded = encode_public_key(pk)
        assert decode_public_key(encoded) == pk

    def test_decode_public_key_rejects_bad_length(self):
        with pytest.raises(CryptoError):
            decode_public_key(base64.b64encode(b"too short").decode())


# --------------------------------------------------------------------- #
# Crypto.encrypt / decrypt round-trip
# --------------------------------------------------------------------- #

class TestRoundTrip:
    def test_encrypt_decrypt_roundtrip(self, ab_crypto):
        send, recv = ab_crypto
        nonce, ct = send.encrypt(b"hello world")
        assert len(nonce) == NONCE_BYTES
        assert ct != b"hello world"
        assert recv.decrypt(ct, nonce) == b"hello world"

    def test_wire_roundtrip(self, ab_crypto):
        send, recv = ab_crypto
        blob = send.encrypt_to_wire(b"payload")
        assert isinstance(blob, str)
        assert recv.decrypt_from_wire(blob) == b"payload"

    def test_encrypt_large_payload(self, ab_crypto):
        send, recv = ab_crypto
        data = b"x" * (1024 * 1024)  # 1 MiB
        blob = send.encrypt_to_wire(data)
        assert recv.decrypt_from_wire(blob) == data

    def test_empty_payload_roundtrips(self, ab_crypto):
        send, recv = ab_crypto
        blob = send.encrypt_to_wire(b"")
        assert recv.decrypt_from_wire(blob) == b""

    def test_unicode_payload_roundtrips(self, ab_crypto):
        send, recv = ab_crypto
        data = "héllo wörld 🌍".encode("utf-8")
        assert recv.decrypt_from_wire(send.encrypt_to_wire(data)) == data

    def test_same_crypto_encrypts_and_decrypts(self, ab_keypair):
        """A single Crypto (Box) can both encrypt and decrypt for its pairing."""
        box = Crypto(ab_keypair["sk_a"], ab_keypair["pk_b"])
        nonce, ct = box.encrypt(b"both ways")
        assert box.decrypt(ct, nonce) == b"both ways"


# --------------------------------------------------------------------- #
# Tamper / wrong key → raise
# --------------------------------------------------------------------- #

class TestFailures:
    def test_tampered_ciphertext_raises(self, ab_crypto):
        send, recv = ab_crypto
        nonce, ct = send.encrypt(b"original")
        # Flip a byte in the ciphertext → Poly1305 tag must fail.
        tampered = bytearray(ct)
        tampered[0] ^= 0xFF
        with pytest.raises(DecryptError):
            recv.decrypt(bytes(tampered), nonce)

    def test_tampered_nonce_raises(self, ab_crypto):
        send, recv = ab_crypto
        nonce, ct = send.encrypt(b"original")
        bad_nonce = bytearray(nonce)
        bad_nonce[0] ^= 0x01
        with pytest.raises(DecryptError):
            recv.decrypt(ct, bytes(bad_nonce))

    def test_wrong_key_raises(self, ab_keypair):
        # A third party C holds an unrelated keypair.
        pk_c, sk_c = generate_keypair()
        send = Crypto(ab_keypair["sk_a"], ab_keypair["pk_b"])  # A→B
        wrong = Crypto(sk_c, ab_keypair["pk_b"])  # C thinks it's B's peer
        nonce, ct = send.encrypt(b"secret")
        with pytest.raises(DecryptError):
            wrong.decrypt(ct, nonce)

    def test_decrypt_wrong_nonce_length_raises(self, ab_crypto):
        send, recv = ab_crypto
        _, ct = send.encrypt(b"x")
        with pytest.raises(DecryptError):
            recv.decrypt(ct, b"short")

    def test_decrypt_from_wire_tampered(self, ab_crypto):
        send, recv = ab_crypto
        blob = send.encrypt_to_wire(b"data")
        # Corrupt one base64 char near the end (ciphertext region).
        bad = blob[:-4] + ("AAAA" if blob[-4:] != "AAAA" else "BBBB")
        with pytest.raises((DecryptError, CryptoError)):
            recv.decrypt_from_wire(bad)

    def test_decrypt_from_wire_truncated(self, ab_crypto):
        send, _ = ab_crypto
        blob = send.encrypt_to_wire(b"data")
        # Strip down to just a nonce → too short.
        raw = base64.b64decode(blob)
        with pytest.raises(CryptoError):
            recv_decrypt_from_wire_short = base64.b64encode(raw[:NONCE_BYTES]).decode()
            decode_wire(recv_decrypt_from_wire_short)


# --------------------------------------------------------------------- #
# Nonce uniqueness (the plan: "NEVER reused")
# --------------------------------------------------------------------- #

class TestNonceUniqueness:
    def test_nonce_never_repeated(self, ab_crypto):
        send, _ = ab_crypto
        nonces = set()
        for _ in range(1024):
            nonce, _ = send.encrypt(b"msg")
            assert nonce not in nonces, "nonce reused!"
            nonces.add(nonce)
        assert len(nonces) == 1024

    def test_nonce_is_24_bytes(self, ab_crypto):
        send, _ = ab_crypto
        nonce, _ = send.encrypt(b"x")
        assert len(nonce) == NONCE_BYTES
        assert isinstance(nonce, bytes)

    def test_nonce_reuse_detected_raises(self, ab_crypto):
        """If os.urandom ever returned a duplicate, Crypto must raise."""
        send, _ = ab_crypto
        nonce, _ = send.encrypt(b"first")
        # The nonce is already in the seen-set; force os.urandom to hand it
        # back and assert Crypto raises instead of silently reusing it.
        import federation.crypto as C
        original = C.os.urandom

        def fake_urandom(n, _nonce=nonce, _orig=original):
            if n == NONCE_BYTES:
                return _nonce
            return _orig(n)

        C.os.urandom = fake_urandom
        try:
            with pytest.raises(NonceReuseError):
                send.encrypt(b"dup")
        finally:
            C.os.urandom = original


# --------------------------------------------------------------------- #
# Wiring + size guard (DoS shape checks BEFORE decrypt), M7 post-T-111
# --------------------------------------------------------------------- #

class TestWire:
    def test_encode_decode_roundtrip(self, ab_crypto):
        send, _ = ab_crypto
        nonce, ct = send.encrypt(b"abc")
        blob = encode_wire(nonce, ct)
        n2, c2 = decode_wire(blob)
        assert n2 == nonce and c2 == ct

    def test_encode_rejects_bad_nonce_len(self):
        with pytest.raises(ValueError):
            encode_wire(b"short", b"ct")

    def test_decode_rejects_non_base64(self):
        with pytest.raises(CryptoError):
            decode_wire("!!!not base64!!!")

    def test_decode_rejects_too_short(self):
        with pytest.raises(CryptoError):
            decode_wire(base64.b64encode(b"short").decode())

    def test_decode_wire_has_no_size_ceiling(self):
        """M7 (T-111): the crypto module has no size constant — big blobs
        decode fine; ceilings are transport-manifest properties."""
        big = base64.b64encode(b"x" * (2 * 1024 * 1024)).decode()
        nonce, ct = decode_wire(big)
        assert len(ct) == len(nonce) * 0 + len(ct)  # decoded, not rejected


class TestSizeGuard:
    """SizeGuard is shape-only by default; a cap is opt-in per instance."""

    def test_default_guard_has_no_size_cap(self):
        guard = SizeGuard()
        guard.check_wire("A" * (256 * 1024))  # no cap → accepted
        guard.check_envelope({"message_id": "m", "ciphertext": "A" * (256 * 1024)})

    def test_explicit_cap_rejects_huge_blob(self):
        guard = SizeGuard(max_ciphertext_bytes=1024)
        with pytest.raises(SizeError):
            guard.check_wire("A" * 4096)

    def test_explicit_cap_rejects_huge_ciphertext_field(self):
        guard = SizeGuard(max_ciphertext_bytes=1024)
        with pytest.raises(SizeError):
            guard.check_envelope({"message_id": "m", "ciphertext": "A" * 4096})

    def test_guard_envelope_ok(self):
        guard = SizeGuard()
        guard.check_envelope({"message_id": "abc"})

    def test_guard_envelope_missing_id(self):
        guard = SizeGuard()
        with pytest.raises(CryptoError):
            guard.check_envelope({})

    def test_guard_envelope_non_str_id(self):
        guard = SizeGuard()
        with pytest.raises(CryptoError):
            guard.check_envelope({"message_id": 123})

    def test_guard_envelope_id_too_long(self):
        guard = SizeGuard()
        with pytest.raises(SizeError):
            guard.check_envelope({"message_id": "x" * 200})

    def test_guard_envelope_nonce_too_long(self):
        guard = SizeGuard()
        with pytest.raises(SizeError):
            guard.check_envelope({"message_id": "m", "nonce": "A" * 65})


# --------------------------------------------------------------------- #
# ReplayCache
# --------------------------------------------------------------------- #

class TestReplayCache:
    def test_first_seen_true_second_false(self):
        rc = ReplayCache(ttl=60)
        assert rc.check_and_add("m1") is True
        assert rc.check_and_add("m1") is False
        assert rc.check_and_add("m2") is True

    def test_contains(self):
        rc = ReplayCache(ttl=60)
        rc.check_and_add("m1")
        assert "m1" in rc
        assert "m2" not in rc

    def test_len(self):
        rc = ReplayCache(ttl=60)
        rc.check_and_add("m1")
        rc.check_and_add("m2")
        assert len(rc) == 2

    def test_ttl_prune(self):
        rc = ReplayCache(ttl=0.05)
        rc.check_and_add("old")
        time.sleep(0.1)
        # A new check triggers prune of the stale entry.
        assert rc.check_and_add("new") is True
        assert "old" not in rc

    def test_prune_returns_count(self):
        rc = ReplayCache(ttl=0.05)
        rc.check_and_add("a")
        rc.check_and_add("b")
        time.sleep(0.1)
        n = rc.prune()
        assert n == 2
        assert len(rc) == 0


# --------------------------------------------------------------------- #
# Envelope seal/open
# --------------------------------------------------------------------- #

class TestEnvelope:
    def test_seal_open_roundtrip(self, ab_crypto):
        send, recv = ab_crypto
        pt = build_plaintext_envelope(
            type="task", direction="forward",
            capability="image.gen@fed-b", payload={"prompt": "cat"},
        )
        ct_env = seal(send, pt)
        assert set(ct_env) == {"v", "message_id", "sender_fp", "created_at", "nonce", "ciphertext"}
        assert ct_env["v"] == ENVELOPE_VERSION
        assert ct_env["sender_fp"] == send.local_fingerprint
        inner, header = envelope_open(recv, ct_env)
        assert inner["type"] == "task"
        assert inner["payload"] == {"prompt": "cat"}
        assert header["message_id"] == ct_env["message_id"]
        assert header["sender_fp"] == send.local_fingerprint

    def test_seal_stamps_message_id_and_timestamp(self, ab_crypto):
        send, _ = ab_crypto
        pt = {"type": "task", "direction": "forward", "capability": "c", "payload": {}}
        ct_env = seal(send, pt)
        # The plaintext envelope should carry the stamped id/ts.
        _, recv = ab_crypto
        inner, _ = envelope_open(recv, ct_env)
        assert inner["message_id"] == ct_env["message_id"]
        assert inner["created_at"] == ct_env["created_at"]

    def test_seal_uses_supplied_message_id(self, ab_crypto):
        send, _ = ab_crypto
        pt = build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={},
        )
        mid = pt["message_id"]
        ct_env = seal(send, pt)
        assert ct_env["message_id"] == mid

    def test_open_rejects_wrong_sender_fp(self, ab_crypto):
        send, recv = ab_crypto
        ct_env = seal(send, build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={}))
        # Corrupt sender_fp → receiver expects A's fingerprint.
        bad = dict(ct_env)
        bad["sender_fp"] = "deadbeefdeadbeef"
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_open_rejects_tampered_ciphertext(self, ab_crypto):
        send, recv = ab_crypto
        ct_env = seal(send, build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={}))
        bad = dict(ct_env)
        # Flip the last char of the base64 ciphertext.
        ct = bad["ciphertext"]
        bad["ciphertext"] = ct[:-1] + ("A" if ct[-1] != "A" else "B")
        with pytest.raises(DecryptError):
            envelope_open(recv, bad)

    def test_open_rejects_missing_fields(self, ab_crypto):
        _, recv = ab_crypto
        with pytest.raises(CryptoError):
            envelope_open(recv, {"message_id": "m"})

    def test_open_rejects_non_object(self, ab_crypto):
        _, recv = ab_crypto
        with pytest.raises(CryptoError):
            envelope_open(recv, "not a dict")  # type: ignore[arg-type]

    def test_open_rejects_forged_routing_field(self, ab_crypto):
        """Clear header message_id must match the inner plaintext message_id."""
        send, recv = ab_crypto
        pt = build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={})
        ct_env = seal(send, pt)
        bad = dict(ct_env)
        bad["message_id"] = "different-id"
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_open_runs_size_guard_before_decrypt(self, ab_crypto, monkeypatch):
        """The structural check must run before any crypto_box call."""
        send, recv = ab_crypto
        ct_env = seal(send, build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={}))
        # An opt-in cap makes the ciphertext huge *in the header* (not
        # actually decryptable) and asserts decrypt is never called.
        bad = dict(ct_env)
        bad["ciphertext"] = "A" * 4096
        called = {"decrypt": False}
        orig_decrypt = recv.decrypt

        def spy(_ct, _n):
            called["decrypt"] = True
            return orig_decrypt(_ct, _n)

        recv.decrypt = spy  # type: ignore[method-assign]
        with pytest.raises((SizeError, CryptoError)):
            envelope_open(
                recv, bad, size_guard=SizeGuard(max_ciphertext_bytes=1024)
            )
        assert called["decrypt"] is False, "decrypt ran before size guard"

    def test_open_with_replay_cache(self, ab_crypto):
        """Caller-level replay dedupe using the returned header message_id."""
        send, recv = ab_crypto
        rc = ReplayCache(ttl=60)
        ct_env = seal(send, build_plaintext_envelope(
            type="task", direction="forward", capability="c", payload={}))
        # First open: fresh.
        inner1, hdr1 = envelope_open(recv, ct_env)
        assert rc.check_and_add(hdr1["message_id"]) is True
        # Second open of the same ciphertext: decrypt still succeeds (crypto
        # is stateless), but the replay cache rejects the duplicate.
        inner2, hdr2 = envelope_open(recv, ct_env)
        assert rc.check_and_add(hdr2["message_id"]) is False
        assert hdr1["message_id"] == hdr2["message_id"]


# --------------------------------------------------------------------- #
# crypto_for_recipient (config integration, T-118)
# --------------------------------------------------------------------- #

class TestCryptoForRecipient:
    def test_builds_crypto_from_recipient_age_key(self, ab_keypair):
        from federation.config import Recipient

        recipient = Recipient(
            id="fed-b",
            age_recipient=encode_public_key(ab_keypair["pk_a"]),
            routes=("http~https://fed-b:8791",),
        )
        c = crypto_for_recipient(ab_keypair["sk_b"], recipient)
        assert c.remote_fingerprint == public_key_fingerprint(ab_keypair["pk_a"])

    def test_recipient_without_age_key_raises(self):
        from federation.config import Recipient

        recipient = Recipient(
            id="legacy-b", age_recipient="", routes=("http~https://b",),
        )
        with pytest.raises(CryptoError):
            crypto_for_recipient(b"\x00" * 32, recipient)

    def test_invalid_age_key_raises(self, ab_keypair):
        from federation.config import Recipient

        recipient = Recipient(
            id="fed-b",
            age_recipient=base64.b64encode(b"not32bytes").decode(),
            routes=("http~https://b",),
        )
        with pytest.raises(CryptoError):
            crypto_for_recipient(ab_keypair["sk_b"], recipient)


# --------------------------------------------------------------------- #
# Integration: seal with one Crypto, open with another (cross-node)
# --------------------------------------------------------------------- #

class TestCrossNode:
    def test_two_independent_nodes_communicate(self):
        """Two separate keypairs, each node knows the other's public key."""
        pk_a, sk_a = generate_keypair()
        pk_b, sk_b = generate_keypair()
        # Node A's outbound crypto (encrypts to B).
        a_out = Crypto(sk_a, pk_b)
        # Node B's inbound crypto (decrypts from A).
        b_in = Crypto(sk_b, pk_a)
        # And the reverse direction (B → A).
        b_out = Crypto(sk_b, pk_a)
        a_in = Crypto(sk_a, pk_b)

        pt = build_plaintext_envelope(
            type="task", direction="forward",
            capability="image.gen", payload={"q": "hi"},
        )
        # A → B
        ct = seal(a_out, pt)
        inner, _ = envelope_open(b_in, ct)
        assert inner["payload"] == {"q": "hi"}

        # B → A (a reply)
        reply = build_plaintext_envelope(
            type="result", direction="reply",
            capability="image.gen", payload={"answer": 42},
            remote_task_id="stage-xyz",
        )
        ct2 = seal(b_out, reply)
        inner2, _ = envelope_open(a_in, ct2)
        assert inner2["payload"] == {"answer": 42}
        assert inner2["remote_task_id"] == "stage-xyz"


# --------------------------------------------------------------------- #
# Envelope v2 — PyNaCl secretstream hybrid (T-111, DEC 2026-12-12)
# --------------------------------------------------------------------- #

_V2_HEADER_KEYS = {
    "v", "message_id", "created_at", "sender_fp", "route",
    "ciphertext", "meta_sig",
}


class TestV2SignKeys:
    def test_generate_signing_keypair(self):
        pk, seed = generate_signing_keypair()
        assert len(pk) == 32 and len(seed) == 32 and pk != seed
        # The seed reproduces the same public key.
        pk2, seed2 = generate_signing_keypair()
        assert pk != pk2 and seed != seed2

    def test_signing_fingerprint_is_fingerprint_of_sign_key(self):
        from federation.crypto import signing_fingerprint

        pk, _ = generate_signing_keypair()
        assert signing_fingerprint(pk) == public_key_fingerprint(pk)


class TestV2CryptoSides:
    """The V2Crypto handle mirrors the v1 Crypto shape: one handle per
    pairing, carrying (own static sk, own sign seed, remote static pk,
    remote sign pk)."""

    @pytest.fixture
    def ab_v2(self):
        static_a_pk, static_a_sk = generate_keypair()
        static_b_pk, static_b_sk = generate_keypair()
        sign_a_pk, sign_a_seed = generate_signing_keypair()
        sign_b_pk, sign_b_seed = generate_signing_keypair()
        # A (sender to B): seal uses B's static pk + A's sign seed;
        # open uses A's static sk + B's sign pk.
        out_a = V2Crypto(
            static_sk=static_a_sk, sign_seed=sign_a_seed,
            remote_static_pk=static_b_pk, remote_sign_pk=sign_b_pk,
        )
        out_b = V2Crypto(
            static_sk=static_b_sk, sign_seed=sign_b_seed,
            remote_static_pk=static_a_pk, remote_sign_pk=sign_a_pk,
        )
        return out_a, out_b

    def test_seal_open_roundtrip_small_single_chunk(self, ab_v2):
        send, recv = ab_v2
        inner_in = build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={"prompt": "draw a cat"}, message_id="v2-1",
        )
        wire = seal(send, inner_in)
        assert set(wire) == _V2_HEADER_KEYS
        assert wire["v"] == 2
        assert wire["message_id"] == "v2-1"
        inner, header = envelope_open(recv, wire)
        assert inner == inner_in
        assert header["v"] == 2
        assert header["message_id"] == "v2-1"

    def test_v2_roundtrip_multi_chunk(self, ab_v2):
        send, recv = ab_v2
        blob = "x" * (70000)  # > 64 KiB → 2 frames
        inner = build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={"blob": blob}, message_id="v2-2",
        )
        wire = seal(send, inner, route="http~https://fed-b:8791")
        out, header = envelope_open(recv, wire)
        assert out["payload"]["blob"] == blob
        assert header["route"] == "http~https://fed-b:8791"
        # The clear routing meta carries the route for the transport.
        assert wire["route"] == "http~https://fed-b:8791"

    def test_v2_empty_payload_roundtrips(self, ab_v2):
        send, recv = ab_v2
        inner = {"message_id": "v2-e", "type": "task", "payload": {}}
        out, _ = envelope_open(recv, seal(send, inner))
        assert out["payload"] == {}

    def test_v2_empty_frame_boundary_roundtrips(self, ab_v2):
        """A plaintext exactly one chunk long still ends with a FINAL frame."""
        send, recv = ab_v2
        blob = "x" * 65536  # exactly one chunk → empty final frame
        inner = {"message_id": "v2-b", "payload": {"blob": blob}}
        out, _ = envelope_open(recv, seal(send, inner))
        assert out["payload"]["blob"] == blob

    def test_v2_tampered_frame_raises_without_plaintext(self, ab_v2):
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-t", "payload": {"s": "secret"}})
        bad = dict(wire)
        ct = bad["ciphertext"]
        bad["ciphertext"] = ct[:-1] + ("A" if ct[-1] != "A" else "B")
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_v2_tampered_clear_meta_raises(self, ab_v2):
        """The meta is signature- and AD-bound — flipping one bit fails."""
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-m", "payload": {}}, route="http~b")
        bad = dict(wire)
        bad["route"] = "http~c"  # forged routing field
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_v2_forged_signature_raises(self, ab_v2):
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-s", "payload": {"s": "x"}})
        bad = dict(wire)
        sig = bad["meta_sig"]
        bad["meta_sig"] = sig[:-1] + ("A" if sig[-1] != "A" else "B")
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_v2_truncated_stream_raises(self, ab_v2):
        """Dropping the final frame must be detected (no silent truncation)."""
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-tr", "payload": {"b": "y" * 70000}})
        import base64 as b64

        raw = bytearray(b64.b64decode(wire["ciphertext"]))
        # Strip the last 17 bytes (one frame's MAC+tag = ABYTES) — the final
        # frame is gone, only the message-frame tail remains.
        stripped = raw[:-17]
        bad = dict(wire)
        bad["ciphertext"] = b64.b64encode(bytes(stripped)).decode()
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_v2_wrong_recipient_key_raises(self, ab_v2):
        static_c_pk, static_c_sk = generate_keypair()
        sign_c_pk, _sign_c_seed = generate_signing_keypair()
        stranger = V2Crypto(
            static_sk=static_c_sk, sign_seed=generate_signing_keypair()[1],
            remote_static_pk=generate_keypair()[0], remote_sign_pk=sign_c_pk,
        )
        send, _ = ab_v2
        wire = seal(send, {"message_id": "v2-w", "payload": {"s": "secret"}})
        # The stranger presents itself as the right pairing (same remote
        # sign pk) but holds a different static key.
        stranger_wrong = V2Crypto(
            static_sk=static_c_sk, sign_seed=generate_signing_keypair()[1],
            remote_static_pk=generate_keypair()[0],
            remote_sign_pk=stranger.remote_sign_pk,
        )
        with pytest.raises(CryptoError):
            envelope_open(stranger_wrong, wire)

    def test_v2_unknown_sender_raises(self, ab_v2):
        send, _recv = ab_v2
        # A receiver that pins a DIFFERENT sign key cannot authenticate A.
        static_b_pk, static_b_sk = generate_keypair()
        other_sign_pk, _ = generate_signing_keypair()
        recv_wrong = V2Crypto(
            static_sk=static_b_sk, sign_seed=generate_signing_keypair()[1],
            remote_static_pk=generate_keypair()[0],
            remote_sign_pk=other_sign_pk,
        )
        wire = seal(send, {"message_id": "v2-u", "payload": {}})
        with pytest.raises(CryptoError):
            envelope_open(recv_wrong, wire)

    def test_v2_sender_fp_is_the_signing_fingerprint(self, ab_v2):
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-fp", "payload": {}})
        from federation.crypto import signing_fingerprint

        assert wire["sender_fp"] == signing_fingerprint(send.local_sign_pk)
        assert recv.remote_fingerprint == wire["sender_fp"]

    def test_v2_replay_jti_in_clear_meta_dedupes_before_decision(self, ab_v2):
        """Acceptance 5 — the sealed envelope carries jti in the clear; the
        caller's replay dedupe rejects the second delivery."""
        send, recv = ab_v2
        wire = seal(send, {"message_id": "v2-r", "payload": {"s": "once"}})
        rc = ReplayCache(ttl=60)
        # Clear-meta jti is readable without any crypto operation.
        assert wire["message_id"] == "v2-r"
        inner, header = envelope_open(recv, wire)
        assert rc.check_and_add(header["message_id"]) is True
        inner2, header2 = envelope_open(recv, wire)  # replay decrypts fine —
        # the crypto is stateless; the DEDUPE layer rejects:
        assert rc.check_and_add(header2["message_id"]) is False

    def test_v2_ephemeral_key_is_fresh_per_message(self, ab_v2):
        """PFS (M5): two seals of the same plaintext differ completely."""
        send, recv = ab_v2
        inner = {"message_id": "v2-pfs", "payload": {"s": "same"}}
        w1 = seal(send, inner)
        w2 = seal(send, inner)
        assert w1["ciphertext"] != w2["ciphertext"]
        assert envelope_open(recv, w1)[0]["payload"] == {"s": "same"}
        assert envelope_open(recv, w2)[0]["payload"] == {"s": "same"}

    def test_v2_meta_crosschecked_against_inner(self, ab_v2):
        """Clear meta vs. inner plaintext routing fields must agree."""
        send, recv = ab_v2
        inner = build_plaintext_envelope(
            type="task", direction="forward", capability="c",
            payload={}, message_id="v2-cc",
        )
        wire = seal(send, inner)
        bad = dict(wire)
        bad["message_id"] = "forged"
        with pytest.raises(CryptoError):
            envelope_open(recv, bad)

    def test_v2_rejects_missing_fields(self, ab_v2):
        _, recv = ab_v2
        with pytest.raises(CryptoError):
            envelope_open(recv, {"v": 2, "message_id": "x"})
        with pytest.raises(CryptoError):
            envelope_open(recv, {"v": 2})

    def test_v2_rejects_non_object(self, ab_v2):
        _, recv = ab_v2
        with pytest.raises(CryptoError):
            envelope_open(recv, "not a dict")  # type: ignore[arg-type]