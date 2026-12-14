"""Pairing gate state machine (T-113).

Unit tests for :mod:`federation.pairing` — the pairing gate that every
federation hello passes through (concept "The pairing gate", verbatim):

* a hello names a transport and a partner — every hello is its own approval
  decision (per transport × partner);
* the hello carries the cluster id and the sender's key fingerprint;
* pinning happens **only after approval**, fingerprint-checked;
* the store keeps `pending` / `approved` / `attached` / `denied` states in
  ``state.db``;
* a second channel with the same cluster id + same fingerprint is an
  **attach** request (another approval, same cluster identity, no second
  budget — i.e. the same pinned key);
* the same cluster id with a different fingerprint is a **spoof alarm**
  (reject + log, no pin, never an attach);
* the mirror reports pairing requests to the relay **without key material**
  — the server never holds or exchanges keys.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from federation.config import Recipient
from federation.crypto import (
    Crypto,
    decode_public_key,
    encode_public_key,
    generate_keypair,
    generate_signing_keypair,
    public_key_fingerprint,
    signing_fingerprint,
)
from federation.index import MetadataIndex
from federation.pairing import (
    APPROVED,
    ATTACHED,
    DENIED,
    PENDING,
    PairingManager,
    make_recipient_crypto_factory,
)

# --------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------- #


def fresh_keypair():
    """Random X25519 keypair as ``(public_key, secret_key)`` raw bytes."""
    return generate_keypair()


def hello_env(
    remote_pair,
    *,
    remote_cluster: str = "fed-b",
    route: str = "http~https://fed-b:8791",
    message_id: str = "hello-1",
) -> dict:
    """Build the hello envelope the remote ``remote_pair`` would send."""
    pk, _sk = remote_pair
    return {
        "message_id": message_id,
        "type": "handshake",
        "direction": "handshake",
        "capability": "",
        "route": route,
        "payload": {
            "cluster_id": remote_cluster,
            "fingerprint": public_key_fingerprint(pk),
            "key_offer": encode_public_key(pk),
        },
    }


def _row_for(pm: PairingManager, transport: str, cluster_id: str = "fed-b"):
    rows = pm.pairings_for(cluster_id)
    for r in rows:
        if r["transport"] == transport:
            return r
    return None


@pytest.fixture
def index(tmp_path: Path) -> MetadataIndex:
    return MetadataIndex(tmp_path / "pairing-state.db")


@pytest.fixture
def local_pair():
    return fresh_keypair()


@pytest.fixture
def identity_sk(local_pair) -> bytes:
    return local_pair[1]


@pytest.fixture
def pm(index, identity_sk) -> PairingManager:
    return PairingManager(cluster_id="fed-a", identity_sk=identity_sk, index=index)


# --------------------------------------------------------------------- #
# Hello ingest → pending + mirror
# --------------------------------------------------------------------- #


def test_hello_registered_as_pending(pm, tmp_path: Path) -> None:
    remote = fresh_keypair()
    action = pm.process_hello(hello_env(remote))
    assert action == "pending"

    row = _row_for(pm, "http")
    assert row is not None
    assert row["state"] == PENDING
    assert row["cluster_id"] == "fed-b"
    assert row["fingerprint"] == public_key_fingerprint(remote[0])
    assert row["route"] == "http~https://fed-b:8791"

    # nothing pinned before approval
    assert pm.pinned_key("fed-b") is None
    # the mirror shows the request
    mirror = pm.mirror_requests()
    assert len(mirror) == 1
    entry = mirror[0]
    assert entry["transport"] == "http"
    assert entry["cluster_id"] == "fed-b"
    assert entry["fingerprint"] == public_key_fingerprint(remote[0])
    assert entry["route"] == "http~https://fed-b:8791"
    assert entry["state"] == PENDING
    # no key material ever leaves the node in the mirror
    assert "key_offer" not in json.dumps(mirror)


def test_repeated_hello_is_idempotent(pm) -> None:
    remote = fresh_keypair()
    assert pm.process_hello(hello_env(remote)) == "pending"
    assert pm.process_hello(hello_env(remote)) == "duplicate"
    rows = pm.pairings_for("fed-b")
    assert len(rows) == 1
    assert rows[0]["state"] == PENDING


def test_hello_of_our_own_cluster_id_is_rejected(pm) -> None:
    pk, _sk = fresh_keypair()
    env = hello_env((pk, b""), remote_cluster="fed-a")
    assert pm.process_hello(env) == "rejected"
    assert pm.pairings_for("fed-a") == []


def test_hello_validation_rejects_bad_structures(pm) -> None:
    remote = fresh_keypair()
    good = hello_env(remote)

    # missing cluster_id
    bad = dict(good, payload={"fingerprint": good["payload"]["fingerprint"],
                             "key_offer": good["payload"]["key_offer"]})
    assert pm.process_hello(bad) == "rejected"

    # missing key_offer
    bad = dict(good, payload={"cluster_id": "fed-b",
                             "fingerprint": good["payload"]["fingerprint"]})
    assert pm.process_hello(bad) == "rejected"

    # fingerprint does not match the offered key (forged/mismatched hello)
    other = fresh_keypair()
    bad = dict(good, payload={"cluster_id": "fed-b",
                             "fingerprint": public_key_fingerprint(other[0]),
                             "key_offer": good["payload"]["key_offer"]})
    assert pm.process_hello(bad) == "rejected"

    # key offer is not valid base64/32-byte key
    bad = dict(good, payload={"cluster_id": "fed-b",
                             "fingerprint": good["payload"]["fingerprint"],
                             "key_offer": "not-base64-***"})
    assert pm.process_hello(bad) == "rejected"

    # route missing/unparseable → no transport, no pairing row
    bad = dict(good, route="")
    assert pm.process_hello(bad) == "rejected"

    assert pm.mirror_requests() == []


# --------------------------------------------------------------------- #
# Decisions: approved (pin) / denied
# --------------------------------------------------------------------- #


def test_approved_decision_pins_key_and_attaches(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))

    attached = pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    assert attached == ["fed-b"]

    row = _row_for(pm, "http")
    assert row["state"] == ATTACHED
    assert pm.pinned_key("fed-b") == decode_public_key(  # the offered key
        encode_public_key(remote[0])
    )
    assert pm.pinned_key("fed-b") == remote[0]
    # mirrored once decided — the dashboard's list of pending shrinks
    assert pm.mirror_requests() == []


def test_decision_with_wrong_fingerprint_is_not_applied(pm) -> None:
    """A decision naming a fingerprint we never got approved must not pin."""
    remote = fresh_keypair()
    pm.process_hello(hello_env(remote))
    other_fp = public_key_fingerprint(fresh_keypair()[0])

    attached = pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": other_fp, "decision": "approved"}]
    )
    assert attached == []
    row = _row_for(pm, "http")
    assert row["state"] == PENDING
    assert pm.pinned_key("fed-b") is None


def test_pin_failure_leaves_approved_without_pin(pm, index) -> None:
    """Fingerprint-checked pinning: a decision whose fingerprint matches the
    row but whose stored key does not hash to it never becomes a pin."""
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))
    # tamper the stored offer: a different key under the same identity
    stranger = fresh_keypair()
    index.upsert_pairing(
        transport="http",
        cluster_id="fed-b",
        fingerprint=fp,
        state=PENDING,
        route="http~https://fed-b:8791",
        key_offer=encode_public_key(stranger[0]),
    )

    attached = pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    assert attached == []
    row = _row_for(pm, "http")
    assert row["state"] == APPROVED  # decided, but NOT pinned
    assert pm.pinned_key("fed-b") is None


def test_denied_decision_drops_the_key(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))

    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "denied"}]
    )
    row = _row_for(pm, "http")
    assert row["state"] == DENIED
    assert not row["key_offer"]
    assert pm.pinned_key("fed-b") is None
    assert pm.mirror_requests() == []


def test_unknown_decision_value_is_ignored(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))
    assert pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "maybe"}]
    ) == []
    assert _row_for(pm, "http")["state"] == PENDING


def test_decisions_survive_no_matching_row(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    # no hello registered at all
    assert pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    ) == []
    assert pm.pairings_for("fed-b") == []


# --------------------------------------------------------------------- #
# Attach (second channel) vs. spoof (foreign fingerprint)
# --------------------------------------------------------------------- #


def test_second_channel_same_fingerprint_attaches_to_same_identity(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote, route="http~https://fed-b:8791"))
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved",
          "transport": "http"}]
    )
    # second channel — the attach request
    pm2_action = pm.process_hello(
        hello_env(remote, route="matrix~@fed-b:example.org",
                  message_id="hello-2")
    )
    assert pm2_action == "pending"
    rows = pm.pairings_for("fed-b")
    assert len(rows) == 2
    assert {r["state"] for r in rows} == {ATTACHED, PENDING}
    assert {r["transport"] for r in rows} == {"http", "matrix"}

    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved",
          "transport": "matrix"}]
    )
    rows = pm.pairings_for("fed-b")
    assert {r["state"] for r in rows} == {ATTACHED}
    # same identity — the SAME pinned key, never a second one (no 2nd budget)
    assert pm.pinned_key("fed-b") == remote[0]


def test_spoof_alarm_on_foreign_fingerprint_rejects_no_pin(pm) -> None:
    """Same cluster id + different fingerprint → spoof alarm, never an attach."""
    remote = fresh_keypair()
    pm.process_hello(hello_env(remote))
    impostor = fresh_keypair()
    before_rows = pm.pairings_for("fed-b")

    action = pm.process_hello(
        hello_env(impostor, message_id="hello-impostor")
    )
    assert action == "spoof"
    assert pm.spoof_alarms == 1
    # no new row, no state change, no pin
    assert pm.pairings_for("fed-b") == before_rows
    assert pm.pinned_key("fed-b") is None


def test_spoof_alarm_cannot_replace_attached_identity(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))
    pm.apply_decisions([{"cluster_id": "fed-b", "fingerprint": fp,
                         "decision": "approved"}])
    assert pm.pinned_key("fed-b") == remote[0]

    impostor = fresh_keypair()
    assert pm.process_hello(hello_env(impostor, message_id="hello-evil")) == "spoof"
    # attached identity untouched; the pinned key stays the original
    rows = pm.pairings_for("fed-b")
    assert len(rows) == 1
    assert rows[0]["state"] == ATTACHED
    assert pm.pinned_key("fed-b") == remote[0]
    assert pm.spoof_alarms == 1


# --------------------------------------------------------------------- #
# Durability + recipients integration
# --------------------------------------------------------------------- #


def test_pairings_survive_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "pairing-state.db"
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    idx = MetadataIndex(db_path)
    pm = PairingManager(cluster_id="fed-a", identity_sk=fresh_keypair()[1],
                        index=idx)
    pm.process_hello(hello_env(remote))
    pm.apply_decisions([{ "cluster_id": "fed-b", "fingerprint": fp,
                          "decision": "approved"}])
    idx.close()

    # reopen the same state.db — the pairing store migrates/mounts in place
    idx2 = MetadataIndex(db_path)
    pm2 = PairingManager(cluster_id="fed-a", identity_sk=fresh_keypair()[1],
                         index=idx2)
    rows = pm2.pairings_for("fed-b")
    assert len(rows) == 1
    assert rows[0]["state"] == ATTACHED
    assert pm2.pinned_key("fed-b") == remote[0]
    assert pm2.mirror_requests() == []
    idx2.close()


def test_pairing_counts_for_status(pm) -> None:
    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))
    counts = pm.pairing_counts()
    assert counts == {"pending": 1, "approved": 0, "attached": 0,
                      "denied": 0, "offered": 0}
    pm.apply_decisions([{"cluster_id": "fed-b", "fingerprint": fp,
                         "decision": "approved"}])
    assert pm.pairing_counts() == {
        "pending": 0, "approved": 0, "attached": 1,
        "denied": 0, "offered": 0,
    }


def test_recipient_crypto_factory_uses_pinned_key(pm, local_pair) -> None:
    """The handshake is what makes the recipient key available (concept)."""
    recipient_without_key = Recipient(
        id="fed-b", age_recipient="", routes=("http~https://fed-b:8791",)
    )
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm
    )
    # before pinning: no crypto at all (would be plaintext legacy)
    assert factory(recipient_without_key) is None

    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env(remote))
    pm.apply_decisions([{"cluster_id": "fed-b", "fingerprint": fp,
                         "decision": "approved"}])
    crypto = factory(recipient_without_key)
    assert isinstance(crypto, Crypto)
    assert crypto.remote_fingerprint == fp

    # round-trip: the pinned pair actually encrypts/decrypts
    nonce, ct = crypto.encrypt(b"ping")
    remote_box = Crypto(remote[1], local_pair[0])
    assert remote_box.decrypt(ct, nonce) == b"ping"


def test_recipient_crypto_factory_falls_back_to_manual_key(
    pm, local_pair, index
) -> None:
    manual = fresh_keypair()
    recipient_manual = Recipient(
        id="fed-c",
        age_recipient=encode_public_key(manual[0]),
        routes=("email~fed-c@example.org",),
    )
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm
    )
    crypto = factory(recipient_manual)
    assert isinstance(crypto, Crypto)
    assert crypto.remote_fingerprint == public_key_fingerprint(manual[0])

    # precedence: a pinned key for the recipient id wins over the manual one
    other = fresh_keypair()
    pm.process_hello(hello_env(other, remote_cluster="fed-c",
                              route="email~fed-c@example.org",
                              message_id="hello-c"))
    pm.apply_decisions([{"cluster_id": "fed-c",
                         "fingerprint": public_key_fingerprint(other[0]),
                         "decision": "approved"}])
    crypto2 = factory(recipient_manual)
    assert crypto2.remote_fingerprint == public_key_fingerprint(other[0])


def test_recipient_crypto_factory_prefers_v2_when_sign_keys_resolvable(
    pm, local_pair
) -> None:
    """T-111: with the node's signing seed AND the remote's verify key
    configured, the factory resolves the v2 hybrid (sealed channel)."""
    from federation.crypto import V2Crypto, generate_signing_keypair

    remote = fresh_keypair()
    recipient = Recipient(
        id="fed-b",
        age_recipient=encode_public_key(remote[0]),
        routes=("http~https://fed-b:8791",),
        sign_public_key=encode_public_key(generate_signing_keypair()[0]),
    )
    _sign_pk, sign_seed = generate_signing_keypair()
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm, sign_seed=sign_seed
    )
    crypto = factory(recipient)
    assert isinstance(crypto, V2Crypto)
    from nacl.signing import SigningKey

    assert crypto.local_sign_pk == bytes(SigningKey(sign_seed).verify_key)
    # v2 end-to-end: A seals, the REMOTE B opens with the mirrored handle.
    remote_sign = generate_signing_keypair()
    b_handle = V2Crypto(
        static_sk=remote[1], sign_seed=remote_sign[1],
        remote_static_pk=local_pair[0], remote_sign_pk=crypto.local_sign_pk,
    )
    from federation.envelope import open as envelope_open
    from federation.envelope import seal as envelope_seal

    sealed = envelope_seal(crypto, {"message_id": "fx-1", "payload": {"x": 1}})
    inner, header = envelope_open(b_handle, sealed)
    assert inner["payload"] == {"x": 1}
    assert header["sender_fp"] == crypto.local_fingerprint


def test_recipient_crypto_factory_v1_when_remote_sign_key_missing(
    pm, local_pair
) -> None:
    """Without the remote's verify key the pairing stays on the legacy v1
    sealed channel (the dual-read transition)."""
    from federation.crypto import V2Crypto, generate_signing_keypair

    remote = fresh_keypair()
    recipient = Recipient(
        id="fed-b",
        age_recipient=encode_public_key(remote[0]),
        routes=("http~https://fed-b:8791",),
    )
    _sign_pk, sign_seed = generate_signing_keypair()
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm, sign_seed=sign_seed
    )
    crypto = factory(recipient)
    assert isinstance(crypto, Crypto)
    assert not isinstance(crypto, V2Crypto)


def test_recipient_crypto_factory_none_when_unconfigured_keys(
    pm, local_pair
) -> None:
    """A bad ``sign_public_key`` (or none) + a bad ``age_recipient`` →
    the factory resolves nothing (keyless legacy)."""
    recipient = Recipient(
        id="fed-b",
        age_recipient="not-b64!!",
        routes=("http~https://fed-b:8791",),
        sign_public_key="also-bad!!",
    )
    factory = make_recipient_crypto_factory(local_sk=local_pair[1], pairing=pm)
    assert factory(recipient) is None


def test_load_or_create_signing_seed_idempotent(tmp_path: Path) -> None:
    """T-111: the node's Ed25519 seed is auto-created once in node.yaml
    (federation.crypto.signing_seed) and reloaded unchanged."""
    from federation.pairing import load_or_create_signing_seed

    cfg_path = tmp_path / "node.yaml"
    cfg_path.write_text("node_name: fed-a\nfederation:\n  offer: []\n")
    seed1 = load_or_create_signing_seed(cfg_path)
    assert len(seed1) == 32
    seed2 = load_or_create_signing_seed(cfg_path)
    assert seed2 == seed1
    # the seed landed in the yaml under federation.crypto.signing_seed
    import yaml

    raw = yaml.safe_load(cfg_path.read_text())
    stored = raw["federation"]["crypto"]["signing_seed"]
    assert decode_public_key(stored) == seed1


# --------------------------------------------------------------------- #
# T-252 (T-113-Nachtrag): sign keys in the hello + pinning BOTH keys
# --------------------------------------------------------------------- #


def _sign_pair_remote():
    """A fresh Ed25519 (verify_pk, seed) pair for the remote node."""
    pk, seed = generate_signing_keypair()
    return bytes(pk), seed


def hello_env_signed(
    remote_pair,
    remote_sign_pk: bytes,
    *,
    remote_cluster: str = "fed-b",
    route: str = "http~https://fed-b:8791",
    message_id: str = "hello-1",
) -> dict:
    """The W10 hello: identity offer + Ed25519 sign offer, both stamped."""
    env = hello_env(remote_pair, remote_cluster=remote_cluster, route=route,
                    message_id=message_id)
    env["payload"]["sign_public_key"] = encode_public_key(remote_sign_pk)
    from federation.crypto import signing_fingerprint

    env["payload"]["sign_fingerprint"] = signing_fingerprint(remote_sign_pk)
    return env


def _seed_pm(index, sign_seed: bytes | None) -> PairingManager:
    pm = PairingManager(
        cluster_id="fed-a", identity_sk=fresh_keypair()[1], index=index,
        sign_seed=sign_seed,
    )
    return pm


def test_hello_carries_sign_key_and_fingerprint(pm, index) -> None:
    """Abnahme 1: the hello offers BOTH keys — the X25519 identity AND the
    sender's Ed25519 verify key, fingerprint-stamped like ``sender_fp``."""
    local_sign_pk, local_sign_seed = _sign_pair_remote()
    pm = _seed_pm(index, local_sign_seed)
    env = pm.hello_envelope("http~https://fed-b:8791")
    payload = env["payload"]
    assert decode_public_key(payload["sign_public_key"]) == local_sign_pk
    assert payload["sign_fingerprint"] == signing_fingerprint(local_sign_pk)
    # identity (static) offer unchanged alongside
    assert decode_public_key(payload["key_offer"]) == pm.identity_pk
    assert payload["fingerprint"] == pm.identity_fingerprint

    # the mirror still carries NO key material — sign keys included
    remote = fresh_keypair()
    remote_sign_pk, _rs = _sign_pair_remote()
    pm.process_hello(hello_env_signed(remote, remote_sign_pk))
    assert "sign_public_key" not in json.dumps(pm.mirror_requests())
    assert "key_offer" not in json.dumps(pm.mirror_requests())


def test_hello_without_signing_seed_keeps_legacy_shape(pm) -> None:
    """A manager built without a signing seed offers the legacy hello (a
    pre-T-111 pairing) — no sign fields, no crash."""
    env = pm.hello_envelope("http~https://fed-b:8791")
    assert "sign_public_key" not in env["payload"]
    assert "sign_fingerprint" not in env["payload"]


def test_hello_sign_offer_validation_rejects_half_and_mismatch(pm) -> None:
    """Both sign fields ride together and must self-consistently hash."""
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    # only sign_public_key, no sign_fingerprint → structurally invalid
    bad = hello_env_signed(remote, sign_pk)
    del bad["payload"]["sign_fingerprint"]
    assert pm.process_hello(bad) == "rejected"

    # only the fingerprint, no key → invalid too
    bad = hello_env_signed(remote, sign_pk)
    del bad["payload"]["sign_public_key"]
    assert pm.process_hello(bad) == "rejected"

    # sign fingerprint does not hash to the offered sign key → rejected
    other_pk, _os2 = _sign_pair_remote()
    bad = hello_env_signed(remote, sign_pk)
    bad["payload"]["sign_fingerprint"] = signing_fingerprint(other_pk)
    assert pm.process_hello(bad) == "rejected"

    # sign key is not decodable → rejected
    bad = hello_env_signed(remote, sign_pk)
    bad["payload"]["sign_public_key"] = "not-base64-***"
    assert pm.process_hello(bad) == "rejected"

    # the self-consistent signed hello registers as pending
    good = hello_env_signed(remote, sign_pk)
    assert pm.process_hello(good) == "pending"
    row = _row_for(pm, "http")
    assert row["sign_public_key"] == good["payload"]["sign_public_key"]
    assert row["sign_fingerprint"] == signing_fingerprint(sign_pk)
    # nothing pinned before approval — either key
    assert pm.pinned_key("fed-b") is None
    assert pm.pinned_sign_key("fed-b") is None


def test_hello_without_sign_fields_is_legacy_paired_without_pin(
    pm, caplog
) -> None:
    """A pre-W10 remote's hello (no sign offer) pairs as before: no sign
    pin is created, the resolution falls back with a legacy warning."""
    import logging

    remote = fresh_keypair()
    assert pm.process_hello(hello_env(remote)) == "pending"
    fp = public_key_fingerprint(remote[0])
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    row = _row_for(pm, "http")
    assert row["state"] == ATTACHED
    assert not row["sign_public_key"]
    with caplog.at_level(logging.WARNING):
        assert pm.pinned_sign_key("fed-b") is None
    assert any(
        "PAIRING_SIGN_UNPINNED" in rec.message for rec in caplog.records
    )


def test_sign_spoof_alarm_on_foreign_sign_fingerprint(pm) -> None:
    """Same cluster + same identity fingerprint but a FOREIGN sign key is
    a spoof alarm — identical logic to the identity-key spoof."""
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    assert pm.process_hello(hello_env_signed(remote, sign_pk)) == "pending"
    impostor_sign, _is = _sign_pair_remote()
    impostor = hello_env_signed(remote, impostor_sign,
                                message_id="hello-evil")
    before_rows = pm.pairings_for("fed-b")

    assert pm.process_hello(impostor) == "spoof"
    assert pm.spoof_alarms == 1
    assert pm.pairings_for("fed-b") == before_rows  # no new row, no repin

    # the same sign key again is NOT a spoof (idempotent re-delivery)
    assert pm.process_hello(
        hello_env_signed(remote, sign_pk, message_id="hello-again")
    ) == "duplicate"


def test_apply_hello_without_sign_fields_keeps_stored_sign_offer(pm) -> None:
    """A legacy-shaped re-hello (no sign fields) of an identity that is
    already known with sign keys does NOT drop the stored sign offer."""
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    assert pm.process_hello(hello_env_signed(remote, sign_pk,
                                             message_id="h1")) == "pending"
    # a remote that temporarily lost its sign offer (rollback) re-hellos
    assert pm.process_hello(hello_env(remote, message_id="h2")) == "duplicate"
    row = _row_for(pm, "http")
    assert row["sign_public_key"] == encode_public_key(sign_pk)


def test_approval_pins_both_keys_fingerprint_checked(pm, caplog) -> None:
    """Abnahme 2: after approval BOTH keys are pinned, fingerprint-checked;
    the sign store entry decodes to the remote's verify key."""
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    pm.process_hello(hello_env_signed(remote, sign_pk))
    fp = public_key_fingerprint(remote[0])

    attached = pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    assert attached == ["fed-b"]
    row = _row_for(pm, "http")
    assert row["state"] == ATTACHED
    assert pm.pinned_key("fed-b") == remote[0]
    pinned_sign = pm.pinned_sign_key("fed-b")
    assert pinned_sign == sign_pk
    assert signing_fingerprint(pinned_sign) == row["sign_fingerprint"]
    # no legacy warning when the sign pin exists
    assert not any("PAIRING_SIGN_UNPINNED" in rec.message
                   for rec in caplog.records)


def test_sign_pin_failure_leaves_sign_unpinned_identity_attaches(
    pm, index, caplog
) -> None:
    """A locally tampered sign offer (stored keys don't hash to each other)
    is refused loudly: PAIRING_SIGN_PIN_FAILED, no sign pin — the identity
    pin follows its own (unchanged) rules."""
    import logging

    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env_signed(remote, sign_pk))
    # corrupt the stored sign offer in place (tampered store): a different
    # sign key under the fingerprint the W10 hello claimed (same pattern as
    # test_pin_failure_leaves_approved_without_pin, sign side)
    other_sign, _os = _sign_pair_remote()
    row = _row_for(pm, "http")
    index.upsert_pairing(
        transport=row["transport"],
        cluster_id=row["cluster_id"],
        fingerprint=row["fingerprint"],
        state=PENDING,
        route=row["route"],
        key_offer=row["key_offer"],
        sign_public_key=encode_public_key(other_sign),
        sign_fingerprint=row["sign_fingerprint"],  # does not hash to the key
        created_at=row["created_at"],
    )

    attached = pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    assert attached == ["fed-b"]  # the identity part pinned normally
    row = _row_for(pm, "http")
    assert row["state"] == ATTACHED
    with caplog.at_level(logging.ERROR):
        assert pm.pinned_sign_key("fed-b") is None
    assert any(
        "PAIRING_SIGN_PIN_FAILED" in rec.message for rec in caplog.records
    )
    assert pm.pinned_key("fed-b") == remote[0]  # identity pin unaffected


def test_attach_pins_both_keys_idempotently(pm) -> None:
    """Abnahme 3: the second channel's attach binds the SAME identity —
    both pinned keys stay byte-identical, no second identity."""
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env_signed(remote, sign_pk,
                                      route="http~https://fed-b:8791",
                                      message_id="hello-1"))
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved",
          "transport": "http"}]
    )
    static_before = pm.pinned_key("fed-b")
    sign_before = pm.pinned_sign_key("fed-b")

    # the attach request on the second channel
    assert pm.process_hello(
        hello_env_signed(remote, sign_pk, route="matrix~@fed-b:example.org",
                         message_id="hello-2")
    ) == "pending"
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved",
          "transport": "matrix"}]
    )
    rows = pm.pairings_for("fed-b")
    assert {r["state"] for r in rows} == {ATTACHED}
    assert pm.pinned_key("fed-b") == static_before == remote[0]
    assert pm.pinned_sign_key("fed-b") == sign_before == sign_pk


def test_pinned_sign_key_wins_over_configured_sign_key(
    pm, local_pair
) -> None:
    """Recipient resolution (T-113-style precedence, sign side): the pinned
    sign PK beats the recipient's configured ``sign_public_key`` — the
    stale manual config would fail the meta-signature check."""
    from federation.crypto import V2Crypto

    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    fp = public_key_fingerprint(remote[0])
    pm.process_hello(hello_env_signed(remote, sign_pk))
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    stale_pk, _stale_seed = generate_signing_keypair()
    recipient = Recipient(
        id="fed-b",
        age_recipient=encode_public_key(remote[0]),
        routes=("http~https://fed-b:8791",),
        sign_public_key=encode_public_key(stale_pk),  # stale manual config
    )
    _local_sign_pk, sign_seed = generate_signing_keypair()
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm, sign_seed=sign_seed
    )
    crypto = factory(recipient)
    assert isinstance(crypto, V2Crypto)
    # the PIN rides, not the config
    assert crypto.remote_sign_pk == sign_pk
    assert crypto.remote_static_pk == remote[0]
    # v2 roundtrip over the pinned sign key (A sealer ↔ B opener)
    from federation.envelope import open as envelope_open
    from federation.envelope import seal as envelope_seal

    b_handle = V2Crypto(
        static_sk=remote[1],
        sign_seed=_rs,
        remote_static_pk=local_pair[0],
        remote_sign_pk=crypto.local_sign_pk,
    )
    sealed = envelope_seal(crypto, {"message_id": "s-1", "payload": {"q": 1}})
    inner, _header = envelope_open(b_handle, sealed)
    assert inner["payload"] == {"q": 1}


def test_factory_config_sign_key_falls_back_with_legacy_warn(
    pm, local_pair, caplog
) -> None:
    """Legacy rows (attached without a sign pin) fall back to the config's
    ``sign_public_key`` so v1-config pairs keep sealing v2 — with the
    PAIRING_SIGN_UNPINNED warning."""
    import logging

    from federation.crypto import V2Crypto, generate_signing_keypair

    remote = fresh_keypair()
    fp = public_key_fingerprint(remote[0])
    # legacy pairing: hello without sign fields (pre-W10 remote)
    pm.process_hello(hello_env(remote))
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    config_sign_pk, _config_seed = generate_signing_keypair()
    recipient = Recipient(
        id="fed-b",
        age_recipient=encode_public_key(remote[0]),
        routes=("http~https://fed-b:8791",),
        sign_public_key=encode_public_key(config_sign_pk),
    )
    _local_sign_pk, sign_seed = generate_signing_keypair()
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=pm, sign_seed=sign_seed
    )
    with caplog.at_level(logging.WARNING):
        crypto = factory(recipient)
    assert isinstance(crypto, V2Crypto)
    # the config drove the resolution (no pin existed)
    assert crypto.remote_sign_pk == config_sign_pk
    assert any(
        "PAIRING_SIGN_UNPINNED" in rec.message for rec in caplog.records
    )


def test_config_only_pair_without_pairing_store_does_not_warn(
    local_pair, caplog
) -> None:
    """A plain configured pair (no pairing rows at all — pre-handshake) is
    NOT a legacy unpin: the config drives the v2 sealing, no warning."""
    import logging

    from federation.crypto import V2Crypto

    manual = fresh_keypair()
    config_sign_pk, _cs = generate_signing_keypair()
    recipient = Recipient(
        id="fed-c",
        age_recipient=encode_public_key(manual[0]),
        routes=("email~fed-c@example.org",),
        sign_public_key=encode_public_key(config_sign_pk),
    )
    _local_sign_pk, sign_seed = generate_signing_keypair()
    factory = make_recipient_crypto_factory(
        local_sk=local_pair[1], pairing=None, sign_seed=sign_seed
    )
    with caplog.at_level(logging.WARNING):
        crypto = factory(recipient)
    assert isinstance(crypto, V2Crypto)
    assert crypto.remote_sign_pk == config_sign_pk
    # no pairing store involvement → no legacy warning
    assert not any(
        "PAIRING_SIGN_UNPINNED" in rec.message for rec in caplog.records
    )


def test_sign_pin_survives_reopen(tmp_path: Path, caplog) -> None:
    """The sign pin is durable: reopen the same state.db, the pinned sign
    key returns unchanged (no legacy warning)."""
    import logging

    db_path = tmp_path / "pairing-state.db"
    remote = fresh_keypair()
    sign_pk, _rs = _sign_pair_remote()
    fp = public_key_fingerprint(remote[0])
    idx = MetadataIndex(db_path)
    pm = _seed_pm(idx, None)
    pm.process_hello(hello_env_signed(remote, sign_pk))
    pm.apply_decisions(
        [{"cluster_id": "fed-b", "fingerprint": fp, "decision": "approved"}]
    )
    idx.close()

    idx2 = MetadataIndex(db_path)
    pm2 = PairingManager(cluster_id="fed-a", identity_sk=fresh_keypair()[1],
                         index=idx2)
    with caplog.at_level(logging.WARNING):
        assert pm2.pinned_sign_key("fed-b") == sign_pk
    assert not any("PAIRING_SIGN_UNPINNED" in rec.message
                   for rec in caplog.records)
    idx2.close()


def test_pre_t252_rows_migrate_unpinned_with_warn(tmp_path: Path, caplog) -> None:
    """Migration (Abnahme 5): a pairings store written BEFORE T-252 (no
    sign columns) mounts; old rows read with empty sign fields = unpinned
    (config fallback path), and the mirror never learns key material."""
    import logging
    import sqlite3

    db_path = tmp_path / "legacy-state.db"
    conn = sqlite3.connect(db_path)
    # the pre-T-252 pairings schema exactly (T-113 release shape)
    conn.execute(
        "CREATE TABLE pairings ("
        " transport TEXT NOT NULL, cluster_id TEXT NOT NULL,"
        " direction TEXT NOT NULL DEFAULT 'inbound',"
        " fingerprint TEXT NOT NULL, state TEXT NOT NULL,"
        " route TEXT, key_offer TEXT,"
        " created_at TEXT NOT NULL, updated_at TEXT NOT NULL,"
        " PRIMARY KEY (transport, cluster_id, direction))"
    )
    conn.execute(
        "INSERT INTO pairings VALUES ('http', 'fed-b', 'inbound', ?, 'attached',"
        " 'http~https://fed-b:8791', 'aGVsbG8=', '2026-01-01T00:00:00+00:00',"
        " '2026-01-01T00:00:00+00:00')",
        ("ab" * 8,),
    )
    conn.commit()
    conn.close()

    idx = MetadataIndex(db_path)
    pm = PairingManager(cluster_id="fed-a", identity_sk=fresh_keypair()[1],
                        index=idx)
    rows = pm.pairings_for("fed-b")
    assert len(rows) == 1
    assert rows[0]["state"] == ATTACHED
    assert rows[0]["sign_public_key"] == ""
    assert rows[0]["sign_fingerprint"] == ""
    # the legacy row is unpinned → warn + config fallback at resolution
    with caplog.at_level(logging.WARNING):
        assert pm.pinned_sign_key("fed-b") is None
    assert any("PAIRING_SIGN_UNPINNED" in rec.message
               for rec in caplog.records)
    idx.close()
