"""Tests for federation/config.py — recipient + node config loading.

T-118 replaces the peer model (``federation.peers``: id/endpoint/token) with
the recipient model (``federation.recipients``: id/age_recipient/routes +
per-route transport config). Old ``peers:`` configs keep loading (dual-read)
with a deprecation warning and are mapped into recipients internally:

    peer(id, endpoint, token, peer_public_key)
        → Recipient(id, age_recipient=peer_public_key or "",
                    http_token=token, routes=["http~<endpoint>"])

The listener keeps its Bearer validation: without ``listener_token`` a
dual-read config still accepts the legacy peer tokens.
"""

from __future__ import annotations

import logging

import pytest

from federation.config import (
    NodeConfig,
    Recipient,
    load_node_config,
    load_node_config_from_dict,
)


# --------------------------------------------------------------------- #
# Recipient model (T-118)
# --------------------------------------------------------------------- #


def _recipient(**overrides):
    base = {
        "id": "fed-b",
        "age_recipient": "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
        "routes": ["http~https://fed-b:8791"],
    }
    base.update(overrides)
    return Recipient(**base)


def test_recipient_requires_id():
    with pytest.raises(ValueError, match="id"):
        Recipient(id="", age_recipient="age1x", routes=[])


def test_recipient_routes_must_be_unique():
    with pytest.raises(ValueError, match="unique"):
        Recipient(id="ronny", age_recipient="age1x", routes=["imsg~ronny", "imsg~ronny"])


def test_recipient_without_age_key_is_allowed_for_transport_only_use():
    """T-118: legacy HTTP/migrated recipients may have no key (plaintext).

    The key becomes mandatory only when the recipient is used as an
    encryption destination — enforcing that at routing/crypto time keeps
    old ``peers:`` configs loadable (they never required a public key).
    """
    r = Recipient(id="legacy-b", age_recipient="", routes=["http~https://b"])
    assert r.age_recipient == ""
    assert r.routes == ("http~https://b",)


def test_recipient_validates_route_format_eagerly():
    with pytest.raises(ValueError, match="separator"):
        Recipient(id="ronny", age_recipient="age1x", routes=["imsg-ronny"])


def test_recipient_carries_http_token_per_route():
    """The old peer's bearer token lives on the recipient as route config."""
    r = _recipient(http_token="tok-b")
    assert r.http_token == "tok-b"


def test_recipient_http_token_defaults_empty():
    assert _recipient().http_token == ""


# --------------------------------------------------------------------- #
# Loading (new model)
# --------------------------------------------------------------------- #


def test_load_from_dict_recipients():
    raw = {
        "node_name": "fed-a",
        "federation": {
            "recipients": [
                {
                    "id": "ronny",
                    "age_recipient": "age1x",
                    "routes": [
                        "imsg~ronny.pietschke@icloud.com",
                        "email~ronny@example.org",
                    ],
                    "http_token": "fed_t_secret",
                }
            ],
            "offer": [{"capability": "image.gen"}],
            "listener_token": "fed_t_shared",
        },
    }
    cfg = load_node_config_from_dict(raw)
    assert cfg.node_name == "fed-a"
    r = cfg.recipient("ronny")
    assert r.age_recipient == "age1x"
    assert r.http_token == "fed_t_secret"
    assert r.routes == (
        "imsg~ronny.pietschke@icloud.com",
        "email~ronny@example.org",
    )
    assert cfg.offer == [{"capability": "image.gen"}]
    assert cfg.listener_token == "fed_t_shared"


def test_load_from_dict_defaults():
    cfg = load_node_config_from_dict({})
    assert cfg.node_name == "federation"
    assert cfg.recipients == []
    assert cfg.offer == []
    assert cfg.listener_token is None


def test_load_from_dict_invalid_recipient_raises():
    # Duplicate route values fail recipient validation.
    with pytest.raises((KeyError, ValueError)):
        load_node_config_from_dict(
            {
                "federation": {
                    "recipients": [
                        {
                            "id": "x",
                            "age_recipient": "age1x",
                            "routes": ["imsg~x", "imsg~x"],
                        }
                    ]
                }
            }
        )


def test_node_config_recipient_lookup():
    cfg = NodeConfig(recipients=[_recipient()])
    assert cfg.recipient("fed-b").routes == ("http~https://fed-b:8791",)
    with pytest.raises(KeyError):
        cfg.recipient("nope")


def test_accepted_tokens_is_listener_token_only_for_new_configs():
    """The new model has no peer tokens; the listener token rules inbound."""
    cfg = NodeConfig(recipients=[_recipient(http_token="tok-b")], listener_token="t2")
    assert cfg.accepted_tokens() == {"t2"}


def test_accepted_tokens_empty_when_nothing_configured():
    assert NodeConfig().accepted_tokens() == set()


def test_load_node_config_missing_file_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr("federation.paths.BASE_DIR", tmp_path)
    cfg = load_node_config()
    assert cfg.recipients == []
    assert cfg.node_name == "federation"


def test_load_node_config_reads_yaml(tmp_path, monkeypatch):
    (tmp_path / "node.yaml").write_text(
        """
node_name: fed-a
federation:
  recipients:
    - id: fed-b
      age_recipient: age1x
      routes:
        - http~https://fed-b:8791
      http_token: fed_t_secret
  offer:
    - capability: image.gen
"""
    )
    monkeypatch.setattr("federation.paths.BASE_DIR", tmp_path)
    cfg = load_node_config()
    assert cfg.node_name == "fed-a"
    r = cfg.recipient("fed-b")
    assert r.http_token == "fed_t_secret"
    assert r.age_recipient == "age1x"
    assert cfg.offer == [{"capability": "image.gen"}]


def test_peer_model_is_removed():
    """T-118: the Peer class is fully removed, not deprecated."""
    import federation.config as cfg_mod

    assert not hasattr(cfg_mod, "Peer")
    cfg = NodeConfig()
    assert not hasattr(cfg, "peers")
    # the recipient model is the sole addressing surface
    assert cfg.recipients == []


def test_dual_read_does_not_need_the_peer_class(caplog):
    """Mapping legacy peers must not depend on the removed class."""
    cfg = load_node_config_from_dict(_legacy_peers_raw(peer_public_key="pk-b"))
    r = cfg.recipient("fed-b")
    assert r.age_recipient == "pk-b"
    assert r.http_token == "tok-b"


# --------------------------------------------------------------------- #
# Dual-read (T-118): legacy ``peers:`` configs keep working
# --------------------------------------------------------------------- #


def _legacy_peers_raw(**peers_overrides) -> dict:
    peer = {
        "id": "fed-b",
        "endpoint": "https://fed-b:8791",
        "token": "tok-b",
    }
    peer.update(peers_overrides)
    return {"node_name": "fed-a", "federation": {"peers": [peer]}}


def test_dual_read_maps_legacy_peers_to_recipients_with_route():
    cfg = load_node_config_from_dict(_legacy_peers_raw())
    assert len(cfg.recipients) == 1
    r = cfg.recipient("fed-b")
    assert r.routes == ("http~https://fed-b:8791",)
    assert r.http_token == "tok-b"


def test_dual_read_carries_peer_public_key_as_age_recipient():
    cfg = load_node_config_from_dict(_legacy_peers_raw(peer_public_key="pk-b"))
    assert cfg.recipient("fed-b").age_recipient == "pk-b"


def test_dual_read_peer_without_key_loads_clean_without_age_key():
    """Acceptance 3: an old ``peers:`` config (no key) loads without error."""
    cfg = load_node_config_from_dict(_legacy_peers_raw(peer_public_key=None))
    r = cfg.recipient("fed-b")
    assert r.age_recipient == ""
    assert r.routes == ("http~https://fed-b:8791",)


def test_dual_read_emits_deprecation_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="federation.config"):
        load_node_config_from_dict(_legacy_peers_raw())
    assert any("recipients" in rec.message for rec in caplog.records)
    assert all(rec.levelno == logging.WARNING for rec in caplog.records)


def test_dual_read_listener_accepts_legacy_peer_tokens():
    """Back-compat: with no listener_token, legacy peer tokens still work."""
    cfg = load_node_config_from_dict(_legacy_peers_raw())
    assert cfg.accepted_tokens() == {"tok-b"}


def test_dual_read_listener_tokens_combines_with_override():
    cfg = load_node_config_from_dict(
        {**_legacy_peers_raw(), "federation": {
            **_legacy_peers_raw()["federation"], "listener_token": "fed_t_shared",
        }}
    )
    assert cfg.accepted_tokens() == {"tok-b", "fed_t_shared"}


def test_dual_read_merges_peers_and_recipients():
    raw = {
        "node_name": "fed-a",
        "federation": {
            "peers": [{"id": "legacy-b", "endpoint": "https://b", "token": "t1"}],
            "recipients": [
                {"id": "new-c", "age_recipient": "age1x", "routes": ["email~c@x.org"]}
            ],
        },
    }
    cfg = load_node_config_from_dict(raw)
    assert sorted(r.id for r in cfg.recipients) == ["legacy-b", "new-c"]
    assert cfg.recipient("legacy-b").routes == ("http~https://b",)
    assert cfg.recipient("new-c").routes == ("email~c@x.org",)


def test_dual_read_rejects_duplicate_ids_between_peers_and_recipients():
    raw = {
        "federation": {
            "peers": [{"id": "dupe", "endpoint": "https://a", "token": "t1"}],
            "recipients": [{"id": "dupe", "age_recipient": "", "routes": []}],
        }
    }
    with pytest.raises(ValueError, match="dupe"):
        load_node_config_from_dict(raw)


def test_dual_read_legacy_peer_round_trips_to_recipient_cli_view():
    """The migrated record looks exactly like a hand-written recipient."""
    cfg = load_node_config_from_dict(_legacy_peers_raw(peer_public_key="pk-b"))
    r = cfg.recipient("fed-b")
    assert r.id == "fed-b"
    assert r.age_recipient == "pk-b"
    assert r.http_token == "tok-b"
    assert list(r.routes) == ["http~https://fed-b:8791"]


def test_recipient_sign_public_key_and_v2_only_default_off():
    """T-111: recipients may carry the remote's Ed25519 verify key; the
    v2-only enforcement defaults to False (dual-read transition)."""
    raw = {
        "node_name": "fed-a",
        "federation": {
            "recipients": [
                {
                    "id": "fed-b",
                    "age_recipient": "age1x",
                    "sign_public_key": "c2lnbmtleQ==",  # opaque b64, shape only
                    "routes": ["http~https://fed-b:8791"],
                }
            ],
        },
    }
    cfg = load_node_config_from_dict(raw)
    assert cfg.recipient("fed-b").sign_public_key == "c2lnbmtleQ=="
    assert cfg.envelope_v2_only is False


def test_config_v2_only_enforcement_loaded():
    raw = {
        "node_name": "fed-a",
        "federation": {
            "envelope_v2_only": True,
            "recipients": [{"id": "fed-b", "routes": ["http~https://b"]}],
        },
    }
    cfg = load_node_config_from_dict(raw)
    assert cfg.envelope_v2_only is True
