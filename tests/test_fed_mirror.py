"""Heartbeat-mirror fields of the tail heartbeat (T-251 — Fed W9).

T-244 sender side + T-243 driver: the FedNode mirrors the remote
capability catalog (``fed_external[]``, grouped per cluster and verbatim,
replace-mode like ``forward_slots``) and declares its own grant limits
(``fed_limits`` / ``fed_target_cluster`` riding the cap rows, T-243b) on
the tail heartbeat the local relay consumes (the W8 acceptance contract).
The heartbeat response's fed-limit set (the T-243d echo with its set
hash) is processed and applied to the fair-use enforcement path with
T-120 limit-drift detection. Both mirror fields ride the same
signature-adaptive ladder as the T-113 ``pairings`` mirror: a relay
client without the kwarg keeps heartbeating (the mirror is dropped, the
next cycle retries).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.crypto import generate_keypair
from federation.exchange import ExchangeManager
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.pairing import PairingManager
from tests.test_exchange import incoming_exchange
from tests.test_federation_node import FakeRelayClient

# --------------------------------------------------------------------- #
# Fixtures + helpers
# --------------------------------------------------------------------- #

B12_OFFER = {
    "name": "image.generate.flux3-HQ",
    "fed": True,
    "schema_hash": "abc123",
}


class MirrorRelayClient:
    """A relay client whose heartbeat accepts BOTH mirror kwargs (T-251).

    Records ``(caps, in_flight, pairings, fed_external)`` per call. The
    response payload is replayed verbatim — the heartbeat-response tests
    ride ``fed_limits`` through it.
    """

    def __init__(self, response: dict[str, Any] | None = None) -> None:
        self.meta = {"node_id": "fed-a-node"}
        self.base_url = "https://relay-a.local"
        self._response = dict(response or {"status": "ok"})
        self.heartbeat_calls: list[
            tuple[
                list[dict[str, Any]],
                dict[str, int],
                list[dict[str, Any]] | None,
                list[dict[str, Any]] | None,
            ]
        ] = []
        self.claim_calls: list[str] = []
        self.complete_calls: list[tuple[str, str, dict[str, Any]]] = []
        self.submit_calls: list[tuple[str, dict[str, Any], str, int, str | None]] = []

    def heartbeat(
        self,
        caps: list[dict[str, Any]],
        in_flight: dict[str, int],
        pairings: list[dict[str, Any]] | None = None,
        fed_external: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.heartbeat_calls.append((caps, in_flight, pairings, fed_external))
        return dict(self._response)

    def claim(self, capability: str) -> dict[str, Any] | None:
        self.claim_calls.append(capability)
        return None

    def complete(
        self, task_id: str, stage_id: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        self.complete_calls.append((task_id, stage_id, result))
        return {"status": "ok"}

    def submit_simple_task(
        self,
        capability: str,
        payload: dict[str, Any],
        *,
        name: str = "",
        priority: int = 0,
        owner_node_id: str | None = None,
    ) -> dict[str, Any]:
        self.submit_calls.append((capability, payload, name, priority, owner_node_id))
        return {"task_id": f"local-{len(self.submit_calls)}"}

    def get_task(self, task_id: str) -> dict[str, Any]:
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        return None

    def _current_backoff(self) -> float:
        return 0.0


class PairingsRelayClient:
    """A T-113-era client: pairings kwarg accepted, fed mirror NOT."""

    def __init__(self) -> None:
        self.meta = {"node_id": "fed-a-node"}
        self.base_url = "https://relay-a.local"
        self.heartbeat_calls: list[
            tuple[list[dict[str, Any]], dict[str, int], list[dict[str, Any]] | None]
        ] = []

    def heartbeat(
        self,
        caps: list[dict[str, Any]],
        in_flight: dict[str, int],
        pairings: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.heartbeat_calls.append((caps, in_flight, pairings))
        return {"status": "ok"}

    def claim(self, capability: str) -> dict[str, Any] | None:
        return None

    def complete(
        self, task_id: str, stage_id: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        return {"status": "ok"}

    def submit_simple_task(
        self,
        capability: str,
        payload: dict[str, Any],
        *,
        name: str = "",
        priority: int = 0,
        owner_node_id: str | None = None,
    ) -> dict[str, Any]:
        return {"task_id": "local-1"}

    def get_task(self, task_id: str) -> dict[str, Any]:
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        return None

    def _current_backoff(self) -> float:
        return 0.0


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


def _identity_pairing(cluster_id: str = "fed-a") -> PairingManager:
    local = generate_keypair()
    return PairingManager(
        cluster_id=cluster_id, identity_sk=local[1], index=MetadataIndex(":memory:")
    )


def make_daemon(
    isolated_fs: Path,
    client: Any,
    *,
    offer: list[dict[str, Any]] | None = None,
    forward_caps: list[str] | None = None,
    with_pairing: bool = False,
    with_exchange: bool = False,
    index: MetadataIndex | None = None,
) -> FederationDaemon:
    """A fed-a daemon for the heartbeat-mirror tests.

    ``index`` (when given) backs both the exchange catalog mirror and the
    metadata index — the node-level state.db of production.
    """
    store = index or (MetadataIndex(":memory:") if with_exchange else None)
    exchange = ExchangeManager(cluster_id="fed-a", index=store) if with_exchange else None
    pm = _identity_pairing() if with_pairing else None
    cfg = NodeConfig(
        node_name="fed-a",
        offer=list(offer or []),
        recipients=[Recipient(id="fed-b", routes=("http~https://fed-b:8791",))],
    )
    d = FederationDaemon(
        client,
        {"heartbeat_interval": 30},
        fed_config=cfg,
        forward_caps=list(forward_caps or []),
        base_dir=isolated_fs,
        index=store,
        pairing=pm,
        exchange=exchange,
    )
    return d


def pending_pairing(pm: PairingManager, *, cluster: str = "fed-b") -> None:
    pm.index.upsert_pairing(
        transport="http",
        cluster_id=cluster,
        direction="inbound",
        fingerprint="ab" * 8,
        state="pending",
        route="http~https://fed-b:8791",
        key_offer="",
    )


# --------------------------------------------------------------------- #
# fed_external[] — the remote-catalog mirror (T-244 sender side)
# --------------------------------------------------------------------- #


def test_mirror_reflects_ingested_catalog_grouped_and_verbatim(isolated_fs) -> None:
    """remote_offers/remote_subscriptions (verbatim) → grouped entries."""
    client = MirrorRelayClient()
    index = MetadataIndex(":memory:")
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True, index=index
    )
    mgr = d.exchange
    mgr.process_exchange(
        incoming_exchange(
            mgr,
            cluster_id="fed-b",
            offers=[dict(B12_OFFER)],
            subscriptions=["image.gen"],
            routes=["http~https://fed-b:8791"],
        )
    )
    mirror = d._fed_external_mirror()
    assert mirror == [
        {
            "cluster_id": "fed-b",
            "label": "fed-b",
            # deterministic order: sorted by (capability, kind)
            "capabilities": [
                {
                    "cluster_id": "fed-b",
                    "capability": "image.gen",
                    "subscription": "image.gen",
                    "updated_at": mirror[0]["capabilities"][0]["updated_at"],
                },
                {
                    "cluster_id": "fed-b",
                    "capability": "image.generate.flux3-HQ",
                    "offer": dict(B12_OFFER),
                    "updated_at": mirror[0]["capabilities"][1]["updated_at"],
                },
            ],
        }
    ]


def test_mirror_replace_mode_follows_a_catalog_change(isolated_fs) -> None:
    """A fresh exchange ingested → the NEXT mirror carries exactly it."""
    client = MirrorRelayClient()
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    mgr = d.exchange
    mgr.process_exchange(
        incoming_exchange(mgr, cluster_id="fed-b", offers=[dict(B12_OFFER)])
    )
    first = d._fed_external_mirror()
    assert [item["capability"] for item in first[0]["capabilities"]] == [
        B12_OFFER["name"]
    ]
    # the catalog drifts: a replacement exchange (replace-mode at the store)
    offers2 = [{"name": "agent.ai", "fed": True}]
    assert (
        mgr.process_exchange(
            incoming_exchange(mgr, cluster_id="fed-b", offers=offers2)
        )
        == "exchange"
    )
    second = d._fed_external_mirror()
    assert [item["capability"] for item in second[0]["capabilities"]] == ["agent.ai"]
    assert second[0]["capabilities"][0]["offer"] == offers2[0]  # verbatim


def test_mirror_rides_the_heartbeat_and_counts(isolated_fs) -> None:
    """The mirror kwarg rides the heartbeat, counters book it (status)."""
    client = MirrorRelayClient()
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    d._heartbeat_once()
    _caps, _inflight, _pairings, fed_external = client.heartbeat_calls[0]
    assert fed_external == []  # wired → the full (empty) mirror = explicit clear
    assert d.fed_external_mirrored == 1
    d._write_status()
    status = json.loads((isolated_fs / "federation_status.json").read_text())
    assert status["fed_external"] == {"sent": 1}


def test_mirror_omitted_without_an_exchange(isolated_fs) -> None:
    """No capability exchange wired → no mirror field (absent = no change)."""
    client = MirrorRelayClient()
    d = make_daemon(isolated_fs, client)
    d._heartbeat_once()
    _caps, _inflight, _pairings, fed_external = client.heartbeat_calls[0]
    assert fed_external is None


def test_mirror_carries_pairing_without_key_material(isolated_fs) -> None:
    """The nested pairing mirror rides the entry — all states, no keys."""
    client = MirrorRelayClient()
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    pending_pairing(d.pairing)
    mirror = d._fed_external_mirror()
    assert mirror[0]["pairing"] == {
        "transport": "http",
        "cluster_id": "fed-b",
        "fingerprint": "ab" * 8,
        "route": "http~https://fed-b:8791",
        "state": "pending",
        "requested_at": mirror[0]["pairing"]["requested_at"],
    }
    # the server contract's shape — no key material anywhere in the entry
    assert "key_offer" not in json.dumps(mirror)


# --------------------------------------------------------------------- #
# The T-243 declaration: fed_limits / fed_target_cluster on the cap rows
# --------------------------------------------------------------------- #

GRANT_OFFER = {
    "name": "image.gen",
    "fed": True,
    "target_cluster": "fed-b",
    "max_daily": 5,
    "max_rate_per_min": 0,  # W6: 0 = unlimited → never declared
    "max_parallel": 2,
}


def test_grant_fields_ride_the_reported_caps(isolated_fs) -> None:
    """T-243b: the fed fields ride the flat cap dicts of the heartbeat."""
    client = MirrorRelayClient()
    d = make_daemon(
        isolated_fs, client,
        offer=[GRANT_OFFER, {"name": "plain.cap", "fed": True}],
        forward_caps=["image.gen", "plain.cap"],
    )
    d._heartbeat_once()
    caps = client.heartbeat_calls[0][0]
    tagged = {c["name"]: c for c in caps}
    assert tagged["image.gen"]["fed_limits"] == {
        "max_daily": 5,
        "max_parallel": 2,
    }
    assert tagged["image.gen"]["fed_target_cluster"] == "fed-b"
    # a fed offer without grant fields contributes nothing
    assert "fed_limits" not in tagged["plain.cap"]
    assert "fed_target_cluster" not in tagged["plain.cap"]


def test_grant_without_target_is_not_declared(isolated_fs) -> None:
    """Limits without a target cluster cannot become an exposure (loud)."""
    client = MirrorRelayClient()
    d = make_daemon(
        isolated_fs, client,
        offer=[{"name": "image.gen", "fed": True, "max_daily": 5}],
        forward_caps=["image.gen"],
    )
    d._heartbeat_once()
    caps = client.heartbeat_calls[0][0]
    entry = next(c for c in caps if c["name"] == "image.gen")
    assert "fed_limits" not in entry
    assert "fed_target_cluster" not in entry


# --------------------------------------------------------------------- #
# The response: fed_limits (T-243d echo) → enforcement path (T-120)
# --------------------------------------------------------------------- #

LIMIT_SET = {
    "set_hash": "sha256:" + "1a" * 32,
    "exposures": [
        {
            "capability": "image.gen",
            "fed_target_cluster": "fed-b",
            "limits": {"max_daily": 5},
        }
    ],
}


def test_response_limits_land_in_the_enforcement_path(isolated_fs) -> None:
    """The echo's exposures are applied to the fair-use registry."""
    response = {"status": "ok", "fed_limits": dict(LIMIT_SET)}
    client = MirrorRelayClient(response=response)
    d = make_daemon(
        isolated_fs, client, offer=[GRANT_OFFER], forward_caps=["image.gen"],
    )
    d._heartbeat_once()
    policy = d.fairuse.for_cap("fed-b", "image.gen")
    assert policy is not None
    assert policy.max_daily == 5  # the echoed set, not the module default


def test_response_limit_drift_is_detected_and_rebuilt(isolated_fs) -> None:
    """A changed set_hash = T-120 drift → the policy is rebuilt."""
    response = {"status": "ok", "fed_limits": dict(LIMIT_SET)}
    client = MirrorRelayClient(response=response)
    d = make_daemon(
        isolated_fs, client, offer=[GRANT_OFFER], forward_caps=["image.gen"],
    )
    d._heartbeat_once()
    drifted = {
        "set_hash": "sha256:" + "2b" * 32,
        "exposures": [
            {
                "capability": "image.gen",
                "fed_target_cluster": "fed-b",
                "limits": {"max_daily": 9},
            }
        ],
    }
    client._response = {"status": "ok", "fed_limits": drifted}
    d._heartbeat_once()
    assert d.fairuse.for_cap("fed-b", "image.gen").max_daily == 9
    assert d.fed_limits_drifts == 1
    d._write_status()
    status = json.loads((isolated_fs / "federation_status.json").read_text())
    assert status["fed_limits"]["drifts"] == 1
    assert status["fed_limits"]["applied_hash"] == "sha256:" + "2b" * 32


def test_response_without_a_limit_set_is_a_noop(isolated_fs) -> None:
    """Plain-worker responses (no fed_limits) change nothing."""
    client = MirrorRelayClient(response={"status": "ok"})
    d = make_daemon(isolated_fs, client)
    d._heartbeat_once()  # must not crash, nothing applied
    assert d.fed_limits_applied == 0
    assert d._fed_limits_hash is None


# --------------------------------------------------------------------- #
# Signature-adaptive rides (pre-heartbeat-client compatibility)
# --------------------------------------------------------------------- #


def test_legacy_two_arg_client_keeps_heartbeating(isolated_fs) -> None:
    """A client without the mirror kwargs still heartbeats (mirror droppd)."""
    client = FakeRelayClient()
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    pending_pairing(d.pairing)
    d._heartbeat_once()
    assert len(client.heartbeat_calls) == 1  # no crash, mirror dropped


def test_t113_client_loses_only_the_fed_mirror(isolated_fs) -> None:
    """A pairings-capable client keeps the T-113 mirror, drops the T-251."""
    client = PairingsRelayClient()
    d = make_daemon(
        isolated_fs, client, with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    pending_pairing(d.pairing)
    d._heartbeat_once()
    _caps, _inflight, pairings = client.heartbeat_calls[0]
    assert pairings is not None and len(pairings) == 1  # T-113 mirror intact
    assert d.fed_external_mirrored == 0  # the fed mirror was dropped


# --------------------------------------------------------------------- #
# Milestone (Abnahme, verbatim)
# --------------------------------------------------------------------- #


def test_milestone_fed_external_mirror_and_limit_roundtrip(isolated_fs) -> None:
    """Abnahme: ingested catalog → mirrored (replace on change); the
    fed_limits declaration + response echo travel, the echo's limits land
    in the enforcement path."""
    response = {"status": "ok", "fed_limits": dict(LIMIT_SET)}
    client = MirrorRelayClient(response=response)
    d = make_daemon(
        isolated_fs, client,
        offer=[dict(GRANT_OFFER)],
        forward_caps=["image.gen"],
        with_pairing=True, with_exchange=True,
        index=MetadataIndex(":memory:"),
    )
    mgr = d.exchange
    # 1. the exchange ingests fed-b's catalog (offers + open subscription)
    assert mgr.process_exchange(
        incoming_exchange(
            mgr, cluster_id="fed-b",
            offers=[dict(B12_OFFER), {"name": "agent.ai", "fed": True}],
            subscriptions=["image.gen"],
        )
    ) == "exchange"
    # 2. the tail heartbeat mirrors the catalog grouped per cluster
    d._heartbeat_once()
    caps, _inflight, _pairings, fed_external = client.heartbeat_calls[0]
    assert fed_external is not None and len(fed_external) == 1
    entry = fed_external[0]
    assert entry["cluster_id"] == "fed-b" and entry["label"] == "fed-b"
    offer_items = [item for item in entry["capabilities"] if "offer" in item]
    sub_items = [item for item in entry["capabilities"] if "subscription" in item]
    assert {item["offer"]["name"] for item in offer_items} == {
        B12_OFFER["name"], "agent.ai",
    }
    assert [item["subscription"] for item in sub_items] == ["image.gen"]
    verbatim = next(
        item for item in offer_items if item["offer"]["name"] == B12_OFFER["name"]
    )
    assert verbatim["offer"] == B12_OFFER  # verbatim (the W3 field contract)
    # ...and the caps rows carry the T-243 grant declaration
    tagged = {c["name"]: c for c in caps}["image.gen"]
    assert tagged["fed_target_cluster"] == "fed-b"
    assert tagged["fed_limits"] == {"max_daily": 5, "max_parallel": 2}
    # 3. the response echo's limits land in enforcement (drift-safe key)
    assert d.fairuse.for_cap("fed-b", "image.gen").max_daily == 5
    # 4. a catalog change (replace) → the next mirror carries exactly it
    assert mgr.process_exchange(
        incoming_exchange(
            mgr, cluster_id="fed-b", offers=[{"name": "agent.ai", "fed": True}]
        )
    ) == "exchange"
    d._heartbeat_once()
    mirror2 = client.heartbeat_calls[1][3]
    assert [item["capability"] for item in mirror2[0]["capabilities"]] == ["agent.ai"]
