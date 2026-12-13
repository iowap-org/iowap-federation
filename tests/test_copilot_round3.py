from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest

from federation.index import MetadataIndex
_FP = "aabbccdd"  # the verified sender fingerprint every row shares
# --------------------------------------------------------------------- #
# R3-1 — attached-only identity binding
# --------------------------------------------------------------------- #


def _seed_states(idx: MetadataIndex, *, states: dict[str, str]) -> None:
    """One fingerprint bound to several cluster names in several states."""
    for cluster, state in states.items():
        idx.upsert_pairing(
            transport="http",
            cluster_id=cluster,
            fingerprint=_FP,
            state=state,
            route=f"http~https://{cluster}:8790",
            direction="inbound",
        )


def test_r3_1_pairings_by_fingerprint_defaults_to_attached_only(
    tmp_path: Path,
) -> None:
    """The binding view must exclude pending/denied rows by default; the
    explicit ``require_attached=False`` escape hatch still sees them."""
    _attach_index = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        _attach_index,
        states={"fed-a": "attached", "fed-new": "pending", "fed-old": "denied"},
    )
    bound = [
        r["cluster_id"]
        for r in _attach_index.pairings_by_fingerprint(_FP)
    ]
    assert bound == ["fed-a"]
    everything = [
        r["cluster_id"]
        for r in
        _attach_index.pairings_by_fingerprint(_FP, require_attached=False)
    ]
    assert sorted(everything) == ["fed-a", "fed-new", "fed-old"]


def test_r3_1_pending_row_does_not_attribute_the_exchange(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The Copilot scenario: attached peer A registered an unapproved hello
    under a NEW cluster name (the pending row with its own keys) and then
    claims that NEW cluster in a exchange — the gate rejects: no catalog
    write, and the state the row is in decides, not just the fingerprint."""
    from federation.exchange import EXCHANGE_TYPE, ExchangeManager

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        idx, states={"fed-a": "attached", "fed-clone": "pending"}
    )
    env: dict[str, Any] = {
        "message_id": "ex-1",
        "type": EXCHANGE_TYPE,
        "direction": EXCHANGE_TYPE,
        "capability": "",
        "created_at": "2026-12-14T12:00:00+00:00",
        "payload": {
            "cluster_id": "fed-clone",
            "offers": [
                {"capability": "cap-hijack", "input_schema": {}, "fed": True}
            ],
            "subscriptions": [],
            "routes": ["http~https://fed-clone:9999"],
        },
        "route": "http~https://fed-b:8790",
        "_origin": {"peer": "fed-clone"},
        # the VERIFIED sender fingerprint (the listener/decrypt stamp)
        "_sender_fp": _FP,
    }
    exchange = ExchangeManager(cluster_id="fed-b", index=idx)
    with caplog.at_level(logging.INFO):
        assert exchange.process_exchange(env) == "rejected"
    # the claimed catalog was never written — the pending row attributes nothing
    assert idx.exchange_state("fed-clone") is None
    assert idx.remote_offers("fed-clone") == []
    assert any("MESSAGE_REJECTED" in r.message for r in caplog.records)
    # control: the SAME fingerprint claiming its ATTACHED cluster applies
    env["payload"]["cluster_id"] = "fed-a"
    env["_origin"]["peer"] = "fed-a"
    assert exchange.process_exchange(env) == "exchange"


def test_r3_1_pending_row_never_completes_a_correlation_claim(
    tmp_path: Path,
) -> None:
    """The daemon's correlation binding (B1) is attached-only: a claim to a
    pending (or denied) cluster name carries no attribution."""
    from types import SimpleNamespace

    import federation.federation_node as fn

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    _seed_states(
        idx,
        states={"fed-a": "attached", "fed-new": "pending", "fed-old": "denied"},
    )
    fake = SimpleNamespace(index=idx)
    for peer, expect in (
        ("fed-a", "fed-a"),  # the attached control still attributes
        ("fed-new", ""),  # a pending row binds nothing
        ("fed-old", ""),  # a denied row binds nothing either
    ):
        env = {"_origin": {"peer": peer}, "_sender_fp": _FP}
        assert (
            fn.FederationDaemon._correlation_scope(fake, None, env) == expect
        )


