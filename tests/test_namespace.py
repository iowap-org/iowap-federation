"""T-117 — capability namespacing + schema-hash pinning (SPEC S-6).

DEC 2026-12-12 (Namespacing, NodeA/B/C/NodeD scenario) and the concept
roadmap step 3 ("The form is fixed") freeze the contract:

* Imported federation capabilities are named ``federation:<cluster_id>:<capability>``
  — verbatim, case-sensitively. No transport and no address in the name.
* Read rule: without prefix = locally, with prefix = exactly one cluster.
  A local ``image.mflux`` and ``federation:nodea:image.mflux`` are two
  capabilities — no shadowing, the local name stays unprefixed.
* ``schema_hash`` travels with the capability (already in the envelope) and
  is PINNED against at import; drift invalidates only that instance
  (cluster + capability), never the neighbouring mirrors.
* The imported instances are reported to the node's own relay as claimable
  capabilities, under their namespaced names.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.exchange import (
    ExchangeManager,
    is_namespaced,
    namespaced,
    split_namespaced,
)
from federation.federation_node import FederationDaemon
from federation.index import MetadataIndex
from federation.listener import create_listener_app
from tests.test_federation_node import register
from tests.test_pairing_gate import GatedRelayClient, write_inbox_file


@pytest.fixture
def isolated_fs(tmp_path, monkeypatch) -> Path:
    """The federation root (registry + transport trees) under tmp_path."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


# --------------------------------------------------------------------- #
# Namespacing helpers — the form is fixed
# --------------------------------------------------------------------- #


class TestNameForm:
    def test_namespaced_is_verbatim(self) -> None:
        assert namespaced("nodeb", "image.generate.flux3-hq") == (
            "federation:nodeb:image.generate.flux3-hq"
        )
        # case-sensitivity is verbatim — the DEC example flux3-HQ
        assert namespaced("noded", "image.flux3-HQ") == (
            "federation:noded:image.flux3-HQ"
        )

    def test_split_roundtrip(self) -> None:
        assert split_namespaced("federation:nodec:agent.ai") == ("nodec", "agent.ai")
        # a capability may itself carry colons — split(":", 2) keeps it verbatim
        assert split_namespaced("federation:noded:image.flux3-HQ") == (
            "noded",
            "image.flux3-HQ",
        )
        assert split_namespaced(namespaced("nodea", "image.mflux")) == (
            "nodea",
            "image.mflux",
        )

    def test_non_namespaced_names(self) -> None:
        # unprefixed = local — local names are never confused with imports
        assert split_namespaced("image.mflux") is None
        assert split_namespaced("federation") is None            # synthetic cap
        assert split_namespaced("federation:nodea") is None      # two segments
        assert split_namespaced("federation:nodea:") is None     # empty capability
        assert split_namespaced(":nodea:cap") is None
        # case-sensitive prefix: an uppercase first segment is NOT the prefix
        assert is_namespaced("Federation:nodea:cap") is False
        assert is_namespaced("federation:nodea:cap") is True
        assert is_namespaced("image.mflux") is False


# --------------------------------------------------------------------- #
# The pin store (index.py)
# --------------------------------------------------------------------- #


class TestPinStore:
    def test_first_import_pins_form(self) -> None:
        idx = MetadataIndex(":memory:")
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-1") == "pinned"
        # identical form → idempotently pinned
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-1") == "pinned"

    def test_drift_invalidates_instance(self) -> None:
        idx = MetadataIndex(":memory:")
        # the real import mirrors the offer and pins in the same exchange
        idx.replace_remote_offers(
            "fed-a", [{"name": "image.mflux", "fed": True}]
        )
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-1") == "pinned"
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-2") == "invalid"
        # the pinned hash is unchanged — the expectation is guarded, not moved
        rows = idx.imported_caps()
        assert rows[0]["schema_hash"] == "hash-1"
        assert rows[0]["state"] == "invalid"
        # once the pinned form returns the instance revives (no drift any more)
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-1") == "pinned"
        assert idx.imported_caps()[0]["state"] == "pinned"

    def test_empty_pin_adopts_first_form_seen(self) -> None:
        idx = MetadataIndex(":memory:")
        idx.replace_remote_offers(
            "fed-a", [{"name": "image.mflux", "fed": True}]
        )
        # import without a fingerprint pins the unknown form
        assert idx.import_pin_check("fed-a", "image.mflux", "") == "pinned"
        # the first concrete form is adopted — there was no expectation yet
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-1") == "pinned"
        assert idx.imported_caps()[0]["schema_hash"] == "hash-1"
        # but the guard is armed from then on
        assert idx.import_pin_check("fed-a", "image.mflux", "hash-2") == "invalid"

    def test_pin_scoped_to_instance(self) -> None:
        idx = MetadataIndex(":memory:")
        idx.import_pin_check("fed-a", "image.mflux", "hash-1")
        idx.import_pin_check("fed-c", "image.mflux", "other-hash")
        # a drift on fed-a's instance never touches fed-c's
        assert idx.import_pin_check("fed-a", "image.mflux", "drift") == "invalid"
        assert idx.import_pin_check("fed-c", "image.mflux", "other-hash") == "pinned"
        # and a second capability of the same cluster is unaffected too
        idx.import_pin_check("fed-a", "text.summarize", "hash-a2")
        assert idx.import_pin_check("fed-a", "text.summarize", "hash-a2") == "pinned"

    def test_imported_caps_view_namespaced(self) -> None:
        idx = MetadataIndex(":memory:")
        idx.replace_remote_offers(
            "fed-a", [{"name": "image.mflux", "fed": True, "schema_hash": "hash-1"}]
        )
        idx.import_pin_check("fed-a", "image.mflux", "hash-1")
        rows = idx.imported_caps()
        assert rows == [
            {
                "cluster_id": "fed-a",
                "capability": "image.mflux",
                "name": "federation:fed-a:image.mflux",
                "schema_hash": "hash-1",
                "offer": {"name": "image.mflux", "fed": True,
                          "schema_hash": "hash-1"},
                "state": "pinned",
            }
        ]

    def test_imported_caps_view_includes_never_pinned_legacy_rows(self) -> None:
        # a state.db mirrored by pre-T-117 code has offers without pins —
        # the view must still show them (form unknown, claimable as before)
        idx = MetadataIndex(":memory:")
        idx.replace_remote_offers("fed-a", [{"name": "image.mflux", "fed": True}])
        rows = idx.imported_caps()
        assert rows[0]["name"] == "federation:fed-a:image.mflux"
        assert rows[0]["schema_hash"] == ""
        assert rows[0]["state"] == "pinned"


class TestTaskPinCheck:
    def test_mismatch_only_when_hash_differs(self) -> None:
        idx = MetadataIndex(":memory:")
        # nothing pinned → no form gate at all (legacy legs stay readable)
        assert idx.task_pin_check("fed-a", "image.mflux", "hash-1") is None
        idx.replace_remote_offers(
            "fed-a", [{"name": "image.mflux", "fed": True}]
        )
        idx.import_pin_check("fed-a", "image.mflux", "hash-1")
        assert idx.task_pin_check("fed-a", "image.mflux", "hash-1") is None
        assert idx.task_pin_check("fed-a", "image.mflux", "hash-2") == "mismatch"
        # read-only: the compare never writes the pin
        assert idx.imported_caps()[0]["schema_hash"] == "hash-1"

    def test_no_hash_in_envelope_compares_nothing(self) -> None:
        idx = MetadataIndex(":memory:")
        idx.import_pin_check("fed-a", "image.mflux", "hash-1")
        assert idx.task_pin_check("fed-a", "image.mflux", "") is None
        assert idx.task_pin_check("fed-a", "image.mflux", None) is None

    def test_invalidated_instance_rejects_tasks(self) -> None:
        idx = MetadataIndex(":memory:")
        idx.import_pin_check("fed-a", "image.mflux", "hash-1")
        idx.import_pin_check("fed-a", "image.mflux", "drift")  # invalidated
        # even a task that carries the pinned hash is refused: the instance
        # is dead until the exchange re-imports the pinned form
        assert idx.task_pin_check("fed-a", "image.mflux", "hash-1") == "mismatch"


# --------------------------------------------------------------------- #
# The exchange import gate (the check that was missing)
# --------------------------------------------------------------------- #


class TestExchangeImportGate:
    @staticmethod
    def _exchange(
        cluster_id: str, offers: list[Any], message_id: str = "ex-1"
    ) -> dict[str, Any]:
        mgr = ExchangeManager(cluster_id=cluster_id, index=MetadataIndex(":memory:"))
        env = mgr.exchange_envelope(
            route=f"http~https://{cluster_id}:8791",
            offers=list(offers),
        )
        env["payload"]["cluster_id"] = cluster_id
        env["_origin"] = {"peer": cluster_id}
        env["message_id"] = message_id
        return env

    def test_offer_form_is_pinned_on_first_import(self) -> None:
        idx = MetadataIndex(":memory:")
        receiver = ExchangeManager(cluster_id="fed-b", index=idx)
        env = self._exchange(
            "fed-a",
            [{"name": "image.mflux", "fed": True, "schema_hash": "hash-1"}],
        )
        assert receiver.process_exchange(env) == "exchange"
        assert [
            (r["name"], r["state"]) for r in idx.imported_caps()
        ] == [("federation:fed-a:image.mflux", "pinned")]

    def test_stale_offer_hash_invalidates_only_that_instance(self) -> None:
        # DEC scenario: a drift on fed-a's side must not touch fed-c's mirror
        idx = MetadataIndex(":memory:")
        receiver = ExchangeManager(cluster_id="fed-b", index=idx)
        for cluster in ("fed-a", "fed-c"):
            assert receiver.process_exchange(
                self._exchange(cluster, [{"name": "image.mflux", "fed": True,
                                          "schema_hash": f"hash-{cluster}"}])
            ) == "exchange"
        # node C's exchange carries the (unchanged) pinned form — node A's
        # drifted instance is invalidated, node C's stays usable
        assert receiver.process_exchange(
            self._exchange(
                "fed-a",
                [{"name": "image.mflux", "fed": True, "schema_hash": "drift"}],
                message_id="ex-drift",
            )
        ) == "exchange"
        states = {
            r["cluster_id"]: r["state"]
            for r in idx.imported_caps()
            if r["capability"] == "image.mflux"
        }
        assert states == {"fed-a": "invalid", "fed-c": "pinned"}

    def test_duplicate_exchange_never_touches_the_pin(self) -> None:
        idx = MetadataIndex(":memory:")
        receiver = ExchangeManager(cluster_id="fed-b", index=idx)
        env = self._exchange(
            "fed-a", [{"name": "image.mflux", "fed": True, "schema_hash": "hash-1"}]
        )
        assert receiver.process_exchange(env) == "exchange"
        assert receiver.process_exchange(env) == "duplicate"
        # the dedupe runs before the gate — no drift verdict, no state change
        assert idx.imported_caps()[0]["state"] == "pinned"


# --------------------------------------------------------------------- #
# The claimable-capability report (heartbeat) + claim sources
# --------------------------------------------------------------------- #


class _NsNode:
    """A fed node fixture with several recipient clusters (DEC topology)."""

    def __init__(
        self,
        tmp_path: Path,
        name: str,
        peers: list[tuple[str, tuple[str, ...], str]],
        *,
        offer: list[dict[str, Any]] | None = None,
        forward_caps: list[str] | None = None,
    ) -> None:
        self.name = name
        state_db = tmp_path / "federation" / "state.db"
        self.index = MetadataIndex(state_db)
        self.exchange = ExchangeManager(cluster_id=name, index=self.index)
        self.client = GatedRelayClient()
        self.config = NodeConfig(
            node_name=name,
            offer=offer if offer is not None else [],
            recipients=[
                Recipient(id=cid, age_recipient="", routes=routes,
                          subscriptions=(sub,) if sub else ())
                for cid, routes, sub in peers
            ],
        )
        self.daemon = FederationDaemon(
            self.client,
            {"heartbeat_interval": 30},
            fed_config=self.config,
            forward_caps=forward_caps if forward_caps is not None else [],
            base_dir=tmp_path,
            exchange=self.exchange,
            index=self.index,
        )
        self.daemon.registry.reconcile()


class TestClaimableReport:
    def test_imported_caps_reported_namespaced_and_validated(
        self, isolated_fs: Path
    ) -> None:
        register(isolated_fs, "http")
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-a", ("http~https://fed-a:8791",), "image.mflux")],
                       forward_caps=["image.generate.flux3-hq"])
        mgr = ExchangeManager(
            cluster_id="fed-a", index=MetadataIndex(":memory:")
        )
        env = mgr.exchange_envelope(
            route="http~https://fed-a:8791",
            offers=[{"name": "image.mflux", "fed": True, "schema_hash": "h1"}],
            subscriptions=[],
            routes=["http~https://fed-b:8791"],
        )
        env["payload"]["cluster_id"] = "fed-a"
        env["_origin"] = {"peer": "fed-a"}
        path = write_inbox_file(isolated_fs, "ns-ex-1", env)
        assert node.daemon._process_inbox_file(None, path) == "exchange"

        # the heartbeat reports the imported instance, claimable, namespaced
        node.daemon._heartbeat_once()
        caps, _, _ = node.client.heartbeat_calls[-1]
        names = [c["name"] for c in caps]
        assert "federation:fed-a:image.mflux" in names
        assert all(c["claimable"] for c in caps if c["name"].startswith("federation:"))
        # the local caps stay unprefixed — both coexist (acceptance 1)
        assert "image.generate.flux3-hq" in names
        assert "federation" in names  # the synthetic forward cap
        assert names.count("image.mflux") == 0

    def test_invalidated_instance_not_reported(self, isolated_fs: Path) -> None:
        register(isolated_fs, "http")
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-a", ("http~https://fed-a:8791",), "image.mflux")],
                       forward_caps=[])
        node.index.import_pin_check("fed-a", "image.mflux", "h1")
        node.index.import_pin_check("fed-a", "image.mflux", "drift")
        entries = node.daemon._imported_claim_caps()
        assert entries == []

    def test_claim_sources_include_imported_instances(self, isolated_fs: Path) -> None:
        register(isolated_fs, "http")
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-a", ("http~https://fed-a:8791",), "")],
                       forward_caps=["image.generate.flux3-hq"])
        mgr = ExchangeManager(cluster_id="fed-a", index=MetadataIndex(":memory:"))
        env = mgr.exchange_envelope(
            route="http~https://fed-b:8791",
            offers=[
                {"name": "image.mflux", "fed": True, "schema_hash": "h1"},
                {"name": "image.generate.flux3-hq", "fed": True,
                 "schema_hash": "h2"},
            ],
        )
        env["payload"]["cluster_id"] = "fed-a"
        env["_origin"] = {"peer": "fed-a"}
        path = write_inbox_file(isolated_fs, "ns-ex-2", env)
        node.daemon._process_inbox_file(None, path)
        sources = node.daemon._claim_sources()
        # forward caps keep their order; imported instances (index order:
        # cluster_id, capability) join the claim sources — the same-named
        # local cap is untouched
        assert sources == [
            "image.generate.flux3-hq",
            "federation:fed-a:image.generate.flux3-hq",
            "federation:fed-a:image.mflux",
        ]


# --------------------------------------------------------------------- #
# Claim routing: a namespaced claim forwards to the cluster, not locally
# --------------------------------------------------------------------- #


class StagedRelayClient(GatedRelayClient):
    """Relay double that hands out queued stages on claim."""

    def __init__(self) -> None:
        super().__init__()
        self._stages: list[dict[str, Any]] = []

    def queue(self, stage: dict[str, Any]) -> None:
        self._stages.append(stage)

    def claim(self, capability: str):
        for i, stage in enumerate(self._stages):
            if stage.get("capability") == capability:
                return self._stages.pop(i)
        return None


class TestNamespacedClaimRouting:
    def _node_with_two_clusters(self, isolated_fs: Path) -> _NsNode:
        # the DEC shape: one offerer per transport, the import view is local
        register(isolated_fs, "matrix")
        register(isolated_fs, "http")
        node = _NsNode(
            isolated_fs,
            "fed-b",
            [
                ("fed-c", ("matrix~@fed-c",), "agent.ai"),
                ("fed-d", ("http~https://fed-d.local:8791",), "image.flux3-HQ"),
            ],
            forward_caps=["image.mflux"],
        )
        node.client = StagedRelayClient()
        node.daemon.client = node.client
        return node

    def test_namespaced_claim_routes_to_cluster_route(
        self, isolated_fs: Path
    ) -> None:
        node = self._node_with_two_clusters(isolated_fs)
        node.client.queue({
            "stage_id": "s-1",
            "task_id": "t-1",
            "capability": "federation:fed-c:agent.ai",
            "payload": {"prompt": "hi"},
        })
        # acceptance 3: the claim resolves the CLUSTER's route (matrix~@fed-c),
        # not the other recipient and never a local fallback
        recipient, route = node.daemon._route_for_stage({
            "capability": "federation:fed-c:agent.ai",
            "payload": {},
        })
        assert recipient.id == "fed-c"
        assert route == "matrix~@fed-c"

        # full path: claimed → forwarded, and the envelope names the REMOTE's
        # verbatim capability (the namespace is the importer's view only)
        node.daemon._claim_and_forward("federation:fed-c:agent.ai")
        files = sorted((isolated_fs / "federation" / "outbox" / "matrix").rglob("*.json"))
        assert len(files) == 1
        env = json.loads(files[0].read_text())
        assert env["capability"] == "agent.ai"
        assert env["route"] == "matrix~@fed-c"
        assert env["payload"] == {"prompt": "hi"}

    def test_namespaced_claim_unroutable_without_recipient(
        self, isolated_fs: Path
    ) -> None:
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-c", ("matrix~@fed-c",), "")], forward_caps=[])
        assert node.daemon._route_for_stage({
            "capability": "federation:fed-z:tool",
            "payload": {},
        }) is None

    def test_local_claim_routing_unchanged(self, isolated_fs: Path) -> None:
        # a single configured recipient keeps the pre-T-117 fallback
        register(isolated_fs, "http")
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-a", ("http~https://fed-a:8791",), "")],
                       forward_caps=["image.mflux"])
        recipient, route = node.daemon._route_for_stage({
            "capability": "image.mflux",
            "payload": {},
        })
        assert recipient.id == "fed-a"
        assert route == "http~https://fed-a:8791"
        # an unprefixed capability is NEVER routed into a namespace rule
        assert is_namespaced("image.mflux") is False

    def test_forward_envelope_of_local_cap_keeps_name(
        self, isolated_fs: Path
    ) -> None:
        register(isolated_fs, "http")
        node = _NsNode(isolated_fs, "fed-b",
                       [("fed-a", ("http~https://fed-a:8791",), "")],
                       forward_caps=["image.mflux"])
        stage = {"stage_id": "s-2", "task_id": "t-2",
                 "capability": "image.mflux", "payload": {}}
        recipient, route = node.daemon._route_for_stage(stage)
        env = node.daemon._build_forward_envelope(
            stage, capability_override="image.mflux"
        )
        assert env["capability"] == "image.mflux"


# --------------------------------------------------------------------- #
# The listener's schema-pin gate (import check on the task leg)
# --------------------------------------------------------------------- #


class TestListenerSchemaPinGate:
    @staticmethod
    def _task_envelope(message_id: str, schema_hash: str | None) -> dict[str, Any]:
        from datetime import UTC, datetime

        task: dict[str, Any] = {
            "message_id": message_id,
            "type": "task",
            "direction": "forward",
            "capability": "image.mflux",
            "created_at": datetime.now(UTC).isoformat(),
            "payload": {"prompt": "hi"},
            "_origin": {"peer": "fed-a"},
        }
        if schema_hash is not None:
            task["schema_hash"] = schema_hash
        return task

    def _listener(
        self, isolated_fs: Path, pinned_hash: str | None
    ) -> TestClient:
        idx = MetadataIndex(isolated_fs / "federation" / "state.db")
        if pinned_hash is not None:
            idx.import_pin_check("fed-a", "image.mflux", pinned_hash)
        # A5 (Copilot-Runde 2): the schema-pin gate tests post plaintext
        # task bodies to a crypto-less listener — the legacy plaintext leg
        # is explicit now, so the fixture opts in on its own behalf.
        config = NodeConfig(
            node_name="fed-b", listener_token="tok-b", allow_plaintext_legacy=True
        )
        return TestClient(create_listener_app(
            config,
            inbox_dir=isolated_fs / "federation" / "_self" / "inbox",
            index=idx,
        ))

    def test_drifted_task_hash_rejected_not_misused(
        self, isolated_fs: Path
    ) -> None:
        listener = self._listener(isolated_fs, pinned_hash="hash-1")
        res = listener.post(
            "/fed/v1/inbox",
            json=self._task_envelope("tsk-drift", "hash-2"),
            headers={"Authorization": "Bearer tok-b"},
        )
        assert res.status_code == 409
        assert res.json()["reason"] == "schema-pin"
        inbox = isolated_fs / "federation" / "_self" / "inbox"
        assert not any(inbox.rglob("*.json"))

    def test_pinned_task_hash_accepted(self, isolated_fs: Path) -> None:
        listener = self._listener(isolated_fs, pinned_hash="hash-1")
        res = listener.post(
            "/fed/v1/inbox",
            json=self._task_envelope("tsk-ok", "hash-1"),
            headers={"Authorization": "Bearer tok-b"},
        )
        assert res.status_code == 202
        inbox = isolated_fs / "federation" / "_self" / "inbox"
        assert any(inbox.rglob("*.json"))

    def test_task_without_pin_accepted(self, isolated_fs: Path) -> None:
        listener = self._listener(isolated_fs, pinned_hash=None)
        res = listener.post(
            "/fed/v1/inbox",
            json=self._task_envelope("tsk-nopin", "anything"),
            headers={"Authorization": "Bearer tok-b"},
        )
        assert res.status_code == 202

    def test_task_without_hash_accepted(self, isolated_fs: Path) -> None:
        listener = self._listener(isolated_fs, pinned_hash="hash-1")
        res = listener.post(
            "/fed/v1/inbox",
            json=self._task_envelope("tsk-nohash", None),
            headers={"Authorization": "Bearer tok-b"},
        )
        assert res.status_code == 202


# --------------------------------------------------------------------- #
# MILESTONE — concept roadmap step 3, the DEC 7-cap NodeA/B/C/D scenario
# --------------------------------------------------------------------- #


def test_milestone_namespacing_and_pinning_and_routing(
    isolated_fs: Path,
) -> None:
    """Concept step 3, verbatim: importing a capability never shadows a
    local one, and a remote capability whose shape changed is rejected
    rather than silently misused. Scenario per DEC 2026-12-12 — the node
    under test (fed-b) pairs with node-c over matrix and node-d over http;
    the fixture carries the DEC's 7 capabilities:

    * local ``image.generate.flux3-hq`` + local ``image.mflux`` (fed-b's)
    * ``federation:fed-a:image.generate.flux3-hq`` (same name, other cluster)
    * ``federation:fed-a:image.mflux`` (the acceptance-1 coexistence pair)
    * ``federation:fed-c:agent.ai`` (the DEC routing example)
    * ``federation:fed-d:image.flux3-HQ`` (verbatim case-sensitivity)
    * ``federation:fed-c:text.summarize``
    """
    register(isolated_fs, "matrix")
    register(isolated_fs, "http")

    node = _NsNode(
        isolated_fs,
        "fed-b",
        [
            ("fed-a", ("matrix~@fed-a",), "image.generate.flux3-hq"),
            ("fed-c", ("matrix~@fed-c",), "agent.ai"),
            ("fed-d", ("http~https://fed-d.example:8791",), "image.flux3-HQ"),
        ],
        offer=[{"name": "image.generate.flux3-hq", "fed": True},
               {"name": "image.mflux", "fed": True}],
        forward_caps=["image.generate.flux3-hq", "image.mflux"],
    )

    OFFERS = {
        "fed-a": [
            {"name": "image.generate.flux3-hq", "fed": True, "schema_hash": "hA-flux3"},
            {"name": "image.mflux", "fed": True, "schema_hash": "hA-mflux"},
        ],
        "fed-c": [
            {"name": "agent.ai", "fed": True, "schema_hash": "hC-agent"},
            {"name": "text.summarize", "fed": True, "schema_hash": "hC-text"},
        ],
        "fed-d": [
            {"name": "image.flux3-HQ", "fed": True, "schema_hash": "hD-hq"},
        ],
    }

    def import_from(cluster: str, offers: list[Any], message_id: str) -> str:
        mgr = ExchangeManager(cluster_id=cluster, index=MetadataIndex(":memory:"))
        env = mgr.exchange_envelope(
            route=f"matrix~@{cluster}",
            offers=list(offers),
            subscriptions=[],
            routes=[f"matrix~@{cluster}"],
        )
        env["payload"]["cluster_id"] = cluster
        env["_origin"] = {"peer": cluster}
        env["message_id"] = message_id
        path = write_inbox_file(isolated_fs, message_id, env)
        return node.daemon._process_inbox_file(None, path)

    # 1 — every import lands, namespaced and pinned
    for cluster in ("fed-a", "fed-c", "fed-d"):
        assert import_from(cluster, OFFERS[cluster], f"ns-ex-{cluster}") == "exchange"
    view = {r["name"]: r["state"] for r in node.index.imported_caps()}
    assert view == {
        "federation:fed-a:image.generate.flux3-hq": "pinned",
        "federation:fed-a:image.mflux": "pinned",
        "federation:fed-c:agent.ai": "pinned",
        "federation:fed-c:text.summarize": "pinned",
        "federation:fed-d:image.flux3-HQ": "pinned",
    }

    # acceptance 1 — local and imported coexist, local stays unprefixed
    node.daemon._heartbeat_once()
    caps, _, _ = node.client.heartbeat_calls[-1]
    reported = [c["name"] for c in caps]
    assert reported.count("image.mflux") == 1
    assert reported.count("image.generate.flux3-hq") == 1
    assert reported.count("federation:fed-a:image.mflux") == 1
    assert reported.count("federation:fed-a:image.generate.flux3-hq") == 1
    assert reported.count("federation:fed-c:agent.ai") == 1
    assert reported.count("federation:fed-d:image.flux3-HQ") == 1

    # acceptance 3 — a claimed federation:fed-c:agent.ai routes to fed-c
    staged = StagedRelayClient()
    staged.queue({
        "stage_id": "s-agent",
        "task_id": "t-agent",
        "capability": "federation:fed-c:agent.ai",
        "payload": {"prompt": "draw"},
    })
    node.daemon.client = staged
    node.daemon._claim_and_forward("federation:fed-c:agent.ai")
    files = sorted((isolated_fs / "federation" / "outbox" / "matrix").rglob("*.json"))
    assert len(files) == 1
    env = json.loads(files[0].read_text())
    assert env["capability"] == "agent.ai"
    assert env["route"] == "matrix~@fed-c"

    # 2 — a drift on fed-a's side invalidates ONLY fed-a's two instances
    drifted = [dict(o) for o in OFFERS["fed-a"]]
    for o in drifted:
        o["schema_hash"] = "drifted"
    assert import_from("fed-a", drifted, "ns-drift") == "exchange"
    view = {r["name"]: r["state"] for r in node.index.imported_caps()}
    assert view["federation:fed-a:image.generate.flux3-hq"] == "invalid"
    assert view["federation:fed-a:image.mflux"] == "invalid"
    # fed-c / fed-d untouched
    assert view["federation:fed-c:agent.ai"] == "pinned"
    assert view["federation:fed-c:text.summarize"] == "pinned"
    assert view["federation:fed-d:image.flux3-HQ"] == "pinned"

    # the invalidated instances stop being claimable; the healthy ones stay
    node.daemon._heartbeat_once()
    caps, _, _ = staged.heartbeat_calls[-1]
    reported = [c["name"] for c in caps]
    assert "federation:fed-a:image.mflux" not in reported
    assert "federation:fed-c:agent.ai" in reported
    assert "federation:fed-d:image.flux3-HQ" in reported
    # ... and the locals keep being reported unprefixed
    assert reported.count("image.mflux") == 1
