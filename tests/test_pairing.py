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
    public_key_fingerprint,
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
    from federation.envelope import open as envelope_open, seal as envelope_seal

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
