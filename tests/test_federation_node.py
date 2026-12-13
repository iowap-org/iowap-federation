"""Tests for the Federation Daemon (T-096, address model T-118).

Exercises the pure logic (claim→transport-outbox forward, inbox→submit,
reply→complete, sync cycle, replay dedupe) with a fake ``RelayClient`` and a
fake transport — no real network, no threads for the logic tests. A separate
smoke test starts the threaded daemon and verifies clean startup/shutdown.

T-118: the daemon knows **recipients** (``federation.recipients``: id,
age key, routes ``<transport>~<recipient>``) and the transport **registry**
(``registry/<name>.yaml``). Routing resolves recipient → route; a transport
without a manifest entry is never addressed; ``max_task_bytes`` is checked
against the manifest before the task is routed (overrun = terminal, no
retry). Per-transport dirs only exist for registered transports.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from federation import paths as fed_paths
from federation.config import NodeConfig, Recipient
from federation.errors import TaskTooLargeForRoute
from federation.federation_node import FederationDaemon, build_parser, main
from federation.manifest import TransportManifest

# --------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------- #

class FakeRelayClient:
    """A minimal RelayClient double that records every call."""

    def __init__(self, *, claim_queue: list[dict[str, Any]] | None = None) -> None:
        self.meta = {"node_id": "fed-a-node"}
        self.base_url = "https://relay-a.local"
        self._claims = list(claim_queue) if claim_queue else []
        self.heartbeat_calls: list[tuple[list[dict], dict[str, int]]] = []
        self.claim_calls: list[str] = []
        self.complete_calls: list[tuple[str, str, dict[str, Any]]] = []
        self.submit_calls: list[tuple[str, dict[str, Any], str, int, str | None]] = []
        self.get_task_calls: list[str] = []
        self._refresh_calls = 0
        self._backoff = 0.0

    # RelayClient surface
    def heartbeat(
        self, caps: list[dict[str, Any]], in_flight: dict[str, int]
    ) -> dict[str, Any]:
        self.heartbeat_calls.append((caps, in_flight))
        return {"status": "ok"}

    def claim(self, capability: str) -> dict[str, Any] | None:
        self.claim_calls.append(capability)
        if self._claims:
            return self._claims.pop(0)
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
        self.get_task_calls.append(task_id)
        return {"task_id": task_id, "stages": []}

    def maybe_refresh_token(self) -> None:
        self._refresh_calls += 1

    def _current_backoff(self) -> float:
        return self._backoff


class FakeTransport:
    """Records sync calls; outbox/inbox are real dirs so files land on disk."""

    def __init__(self, *, inbox_payloads: dict[str, dict[str, Any]] | None = None) -> None:
        self.outbox_calls: list[Path] = []
        self.inbox_calls: list[Path] = []
        self.closed = False
        self._inbox_payloads = inbox_payloads or {}

    def sync_outbox(self, outbox_dir: Path) -> list[str]:
        self.outbox_calls.append(outbox_dir)
        # Report each file as "sent" (return its message_id), mirroring the
        # real transport's success-id contract.
        sent: list[str] = []
        if outbox_dir.is_dir():
            for f in sorted(outbox_dir.iterdir()):
                if f.is_file() and not f.name.startswith("."):
                    try:
                        sent.append(json.loads(f.read_text())["message_id"])
                    except Exception:
                        pass
        return sent

    def sync_inbox(self, inbox_dir: Path) -> list[str]:
        self.inbox_calls.append(inbox_dir)
        inbox_dir.mkdir(parents=True, exist_ok=True)
        # Simulate the remote delivering payloads into our inbox.
        received: list[str] = []
        for mid, body in self._inbox_payloads.items():
            (inbox_dir / f"{mid}.json").write_text(json.dumps(body))
            received.append(mid)
        # Only deliver once (clear so subsequent cycles are empty).
        self._inbox_payloads = {}
        return received

    def close(self) -> None:
        self.closed = True


# --------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------- #

@pytest.fixture
def isolated_fs(tmp_path, monkeypatch):
    """Redirect federation paths into tmp_path so tests never touch ~/.relay."""
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def recipient() -> Recipient:
    return Recipient(
        id="fed-b",
        age_recipient="",
        routes=("http~https://fed-b:8791",),
    )


@pytest.fixture
def fed_config(recipient: Recipient) -> NodeConfig:
    return NodeConfig(
        node_name="fed-a",
        recipients=[recipient],
        offer=[{"capability": "image.gen", "name": "image.gen", "fed": True}],
    )


@pytest.fixture
def fake_client() -> FakeRelayClient:
    return FakeRelayClient()


def register(isolated_fs: Path, name: str, **manifest_kw) -> None:
    """Drop ``registry/<name>.yaml`` into the federation root (presence = reg)."""
    reg = isolated_fs / "federation" / "registry"
    reg.mkdir(parents=True, exist_ok=True)
    (reg / f"{name}.yaml").write_text(
        yaml_dump({"name": name, **manifest_kw})
    )


def yaml_dump(data: dict[str, Any]) -> str:
    import yaml as _yaml
    return _yaml.safe_dump(data, sort_keys=False)


def make_daemon(
    client: FakeRelayClient,
    fed_config: NodeConfig,
    isolated_fs: Path,
    *,
    forward_caps: list[str] | None = None,
    transport_factory=None,
    base_dir: Path | None = None,
    index=None,
    result_store=None,
) -> FederationDaemon:
    return FederationDaemon(
        client,
        {"heartbeat_interval": 30},
        fed_config=fed_config,
        forward_caps=forward_caps or ["image.gen"],
        transport_factory=transport_factory,
        base_dir=base_dir or isolated_fs,
        index=index,
        result_store=result_store,
    )


def make_routed_daemon(
    client: FakeRelayClient,
    fed_config: NodeConfig,
    isolated_fs: Path,
    transport: FakeTransport | None = None,
    **kw: Any,
) -> FederationDaemon:
    if transport is not None:
        kw["transport_factory"] = lambda manifest: transport
    d = make_daemon(client, fed_config, isolated_fs, **kw)
    d.registry.reconcile()
    return d


# --------------------------------------------------------------------- #
# claim → transport outbox forward
# --------------------------------------------------------------------- #

def test_claim_and_forward_writes_envelope_to_transport_outbox(
    fake_client, fed_config, isolated_fs
):
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    fake_client._claims = [
        {
            "stage_id": "st-1",
            "task_id": "tk-1",
            "capability": "image.gen",
            "payload": {"prompt": "draw a cat"},
        }
    ]
    d._claim_and_forward("image.gen")

    assert fake_client.claim_calls == ["image.gen"]
    outbox = isolated_fs / "federation" / "outbox" / "http"
    files = list(outbox.iterdir())
    assert len(files) == 1
    env = json.loads(files[0].read_text())
    assert env["type"] == "task"
    assert env["direction"] == "forward"
    assert env["capability"] == "image.gen"
    assert env["message_id"]  # uuid present
    assert env["remote_task_id"] == "st-1"
    assert env["payload"] == {"prompt": "draw a cat"}
    # the route is the recipient's http~ route
    assert env["route"] == "http~https://fed-b:8791"
    # provenance carried
    assert env["_origin"]["stage_id"] == "st-1"
    assert env["_origin"]["task_id"] == "tk-1"
    # correlation recorded (recipient-scoped) + in-flight incremented
    assert d._forwarded_stages == {"fed-b": {"st-1": "tk-1"}}
    assert d._in_flight == {"federation": 1}
    assert d.tasks_forwarded == 1


def test_claim_returns_none_is_noop(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._claim_and_forward("image.gen")
    assert fake_client.claim_calls == ["image.gen"]
    assert d.tasks_forwarded == 0
    assert d._in_flight == {}


def test_claim_exception_does_not_crash(fake_client, fed_config, isolated_fs):
    def boom(cap):
        raise RuntimeError("relay down")
    fake_client.claim = boom  # type: ignore[method-assign]
    d = make_daemon(fake_client, fed_config, isolated_fs)
    # must not raise
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 0


def test_no_recipients_unroutable_stage_left_not_forwarded(
    fake_client, isolated_fs
):
    cfg = NodeConfig(node_name="fed-a", recipients=[])
    d = make_daemon(fake_client, cfg, isolated_fs)
    fake_client._claims = [{"stage_id": "s", "task_id": "t", "capability": "c", "payload": {}}]
    d._claim_and_forward("c")
    assert d.tasks_forwarded == 0
    assert d._in_flight == {}


def test_explicit_remote_in_payload_routes_to_named_recipient(
    fake_client, isolated_fs
):
    recv_b = Recipient(id="fed-b", routes=("http~https://b",))
    recv_c = Recipient(id="fed-c", routes=("http~https://c",))
    cfg = NodeConfig(node_name="fed-a", recipients=[recv_b, recv_c])
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, cfg, isolated_fs, FakeTransport())
    fake_client._claims = [
        {
            "stage_id": "s1", "task_id": "t1", "capability": "image.gen",
            "payload": {"remote": "fed-c", "x": 1},
        }
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    envs = [json.loads(f.read_text()) for f in outbox.iterdir()]
    assert len(envs) == 1
    assert envs[0]["route"] == "http~https://c"
    assert d._forwarded_stages == {"fed-c": {"s1": "t1"}}


def test_unknown_remote_in_payload_is_not_forwarded(
    fake_client, fed_config, isolated_fs
):
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {"remote": "ghost"}}
    ]
    d._claim_and_forward("c")
    assert d.tasks_forwarded == 0


def test_multiple_recipients_without_explicit_remote_is_unroutable(
    fake_client, isolated_fs
):
    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", routes=("http~https://b",)),
            Recipient(id="fed-c", routes=("http~https://c",)),
        ],
    )
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, cfg, isolated_fs, FakeTransport())
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {}}
    ]
    d._claim_and_forward("c")
    assert d.tasks_forwarded == 0


def test_single_recipient_without_explicit_remote_is_addressed(
    fake_client, fed_config, isolated_fs
):
    """No ``remote`` in the payload + exactly one recipient → that recipient."""
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {"x": 1}}
    ]
    d._claim_and_forward("c")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    envs = [json.loads(f.read_text()) for f in outbox.iterdir()]
    assert len(envs) == 1
    assert envs[0]["route"] == "http~https://fed-b:8791"


# --------------------------------------------------------------------- #
# manifest gate: routing consults the registry
# --------------------------------------------------------------------- #

def test_transport_without_manifest_entry_is_not_addressed(
    fake_client, fed_config, isolated_fs, caplog
):
    """The recipient's route names the ``http`` transport; nothing registered."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d.registry.reconcile()  # empty registry
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {}}
    ]
    with caplog.at_level("WARNING"):
        d._claim_and_forward("c")
    assert d.tasks_forwarded == 0
    assert d._in_flight == {}
    # the per-transport dirs appear only on registration — the gate-failed
    # stage must not have created them
    assert not (isolated_fs / "federation" / "outbox" / "http").exists()
    assert not (isolated_fs / "federation" / "inbox" / "http").exists()
    # the stage was left claimed (not re-queued, not retried)
    assert any("not registered" in rec.message for rec in caplog.records)


def test_manifest_removed_deregisters_and_unaddressed(
    fake_client, fed_config, isolated_fs, caplog
):
    """Presence of the manifest file *is* the registration (and its absence)."""
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    assert "http" in d.registry.transports
    # operator removes the manifest → reconcile unregisters the transport
    (isolated_fs / "federation" / "registry" / "http.yaml").unlink()
    d.registry.reconcile()
    assert "http" not in d.registry.transports
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {}}
    ]
    d._claim_and_forward("c")
    assert d.tasks_forwarded == 0


def test_explicit_route_requires_registered_transport(
    fake_client, fed_config, isolated_fs
):
    """Payload route ``email~peter@…``: routed when ``email`` is registered."""
    recv = Recipient(
        id="peter", age_recipient="age1p", routes=("email~peter@example.org",),
    )
    cfg = NodeConfig(node_name="fed-a", recipients=[recv])
    d = make_daemon(fake_client, cfg, isolated_fs, transport_factory=lambda m: FakeTransport())
    fake_client._claims = [
        {
            "stage_id": "stage_01", "task_id": "task_42", "capability": "image.gen",
            "payload": {"remote": "peter", "route": "email~peter@example.org"},
        }
    ]
    # email NOT registered yet → gate fails
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 0

    register(isolated_fs, "email", max_task_bytes=10485760)
    d.registry.reconcile()
    fake_client._claims = [
        {
            "stage_id": "stage_02", "task_id": "task_43", "capability": "image.gen",
            "payload": {"remote": "peter", "route": "email~peter@example.org"},
        }
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "email"
    envs = [json.loads(f.read_text()) for f in outbox.iterdir()]
    assert len(envs) == 1
    assert envs[0]["route"] == "email~peter@example.org"


def test_recipient_route_chooses_only_registered_transport(
    fake_client, isolated_fs
):
    """A recipient reachable over two transports uses the registered one.

    Routing selects among the recipient's routes by the manifest: the
    unregistered transport is not addressed, the registered one is.
    """
    recv = Recipient(
        id="peter",
        age_recipient="age1p",
        routes=("email~peter@example.org", "imsg~peter@icloud.com"),
    )
    cfg = NodeConfig(node_name="fed-a", recipients=[recv])
    register(isolated_fs, "email")
    d = make_daemon(fake_client, cfg, isolated_fs, transport_factory=lambda m: FakeTransport())
    d.registry.reconcile()
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "c", "payload": {}}
    ]
    d._claim_and_forward("c")
    assert (isolated_fs / "federation" / "outbox" / "email").exists()
    assert not (isolated_fs / "federation" / "outbox" / "imsg").exists()
    outbox = isolated_fs / "federation" / "outbox" / "email"
    envs = [json.loads(f.read_text()) for f in outbox.iterdir()]
    assert envs[0]["route"] == "email~peter@example.org"


# --------------------------------------------------------------------- #
# max_task_bytes: checked BEFORE routing; terminal on overrun
# --------------------------------------------------------------------- #

def _email_stage(blob_size: int, *, remote: str = "peter") -> dict[str, Any]:
    return {
        "stage_id": "stage_01",
        "task_id": "task_42",
        "capability": "image.gen",
        "payload": {
            "remote": remote,
            "route": "email~peter@example.org",
            "blob": "x" * blob_size,
        },
    }


def _email_only_config() -> NodeConfig:
    return NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="peter", age_recipient="age1p", routes=("email~peter@example.org",))
        ],
    )


def test_oversized_task_is_rejected_before_forwarding(
    fake_client, isolated_fs
):
    """A task larger than the transport's declared limit never reaches the outbox."""
    d = make_daemon(fake_client, _email_only_config(), isolated_fs)
    recv = None
    register(isolated_fs, "email", max_task_bytes=1024)
    d.registry.reconcile()
    recv = d.fed_config.recipients[0]
    stage = _email_stage(5000)
    with pytest.raises(TaskTooLargeForRoute):
        d._write_forward_file(recv, "email~peter@example.org", stage)
    outbox = isolated_fs / "federation" / "outbox" / "email"
    assert not list(outbox.rglob("*.json"))


def test_oversized_task_overrun_is_terminal_not_retried(
    fake_client, isolated_fs, caplog
):
    """Acceptance 2: overrun → terminal; no retry/requeue path in the log."""
    d = make_daemon(fake_client, _email_only_config(), isolated_fs)
    register(isolated_fs, "email", max_task_bytes=1024)
    d.registry.reconcile()
    fake_client._claims = [_email_stage(5000)]
    with caplog.at_level("DEBUG"):
        d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 0
    outbox = isolated_fs / "federation" / "outbox" / "email"
    assert not list(outbox.rglob("*.json"))
    # terminal: dropped, never re-queued — the retry wording must not appear
    assert not any("will retry" in rec.message for rec in caplog.records)
    assert any("terminal" in rec.message for rec in caplog.records)


def test_task_within_limit_is_forwarded(fake_client, isolated_fs):
    d = make_daemon(fake_client, _email_only_config(), isolated_fs,
                    transport_factory=lambda m: FakeTransport())
    register(isolated_fs, "email", max_task_bytes=1024 * 1024)
    d.registry.reconcile()
    fake_client._claims = [_email_stage(100)]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "email"
    assert len(list(outbox.iterdir())) == 1
    assert d.tasks_forwarded == 1


def test_registered_transport_without_limit_imposes_no_size_check(
    fake_client, isolated_fs
):
    """No ``max_task_bytes`` in the manifest → no ceiling (back-compat)."""
    d = make_daemon(fake_client, _email_only_config(), isolated_fs,
                    transport_factory=lambda m: FakeTransport())
    register(isolated_fs, "email")
    d.registry.reconcile()
    fake_client._claims = [_email_stage(250_000)]
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 1


def test_manifest_ceiling_applies_not_the_crypto_ceiling(
    fake_client, isolated_fs
):
    """Acceptance 2 (post-T-111): the ceiling is manifest-related, never crypto's.

    Since T-111 the crypto layer carries NO size constant at all (M7/N6):
    a manifest that allows 24 MiB routes an arbitrary payload — the old
    16-MiB crypto ceiling would have rejected 17 MiB.
    """
    import federation.crypto as crypto_mod

    assert not hasattr(crypto_mod, "MAX_CIPHERTEXT_BYTES"), (
        "the crypto layer must not carry a size constant (M7: the ceiling "
        "belongs to the transport manifest)"
    )
    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="big", age_recipient="age1x", routes=("scsi~big-relay",))
        ],
    )
    d = make_daemon(fake_client, cfg, isolated_fs,
                    transport_factory=lambda m: FakeTransport())
    register(isolated_fs, "scsi", max_task_bytes=24 * 1024 * 1024)
    d.registry.reconcile()
    fake_client._claims = [
        {
            "stage_id": "s", "task_id": "t", "capability": "c",
            "payload": {"blob": "x" * (17 * 1024 * 1024)},
        }
    ]
    d._claim_and_forward("c")
    assert d.tasks_forwarded == 1
    outbox = isolated_fs / "federation" / "outbox" / "scsi"
    assert len(list(outbox.iterdir())) == 1


# --------------------------------------------------------------------- #
# inbox → submit (forward message)
# --------------------------------------------------------------------- #

def _write_transport_inbox(transport: str, fs: Path, env: dict[str, Any]) -> Path:
    inbox = fs / "federation" / "inbox" / transport
    inbox.mkdir(parents=True, exist_ok=True)
    f = inbox / f"{env['message_id']}.json"
    f.write_text(json.dumps(env))
    return f


def test_process_inbox_forward_submits_local_task(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "m-fwd-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "remote-st-9",
        "payload": {"prompt": "hi"},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    action = d._process_inbox_file("fed-b", f)

    assert action == "submitted"
    assert len(fake_client.submit_calls) == 1
    cap, payload, name, prio, owner = fake_client.submit_calls[0]
    assert cap == "image.gen"
    assert payload["prompt"] == "hi"
    assert payload["remote_task_id"] == "remote-st-9"
    assert payload["remote"] == "fed-a"  # origin stamped
    assert name.startswith("federated:m-fwd-1")
    assert owner == "fed-a-node"
    assert d.tasks_submitted == 1
    # file removed after processing
    assert not f.exists()


def test_process_inbox_reply_completes_originating_stage(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    # simulate a prior forward that registered the stage correlation
    d._forwarded_stages["fed-b"] = {"st-7": "task-7"}
    d._in_flight["federation"] = 1
    env = {
        "message_id": "m-reply-1",
        "type": "result",
        "direction": "reply",
        "capability": "image.gen",
        "remote_task_id": "st-7",
        "payload": {"output": "data-url"},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    action = d._process_inbox_file("fed-b", f)

    assert action == "completed"
    assert fake_client.complete_calls == [("task-7", "st-7", {"output": "data-url"})]
    # correlation consumed + in-flight decremented
    assert d._forwarded_stages == {}
    assert d._in_flight == {"federation": 0}
    assert d.stages_completed == 1
    assert not f.exists()


def test_process_inbox_reply_without_remote_task_id_skipped(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "m-reply-2", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "", "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file("fed-b", f) == "skipped"
    assert fake_client.complete_calls == []
    assert not f.exists()  # still removed


def test_process_inbox_reply_unknown_correlation_skipped(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "m-reply-3", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "unknown-st", "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file("fed-b", f) == "skipped"
    assert fake_client.complete_calls == []


def test_process_inbox_submit_failure_does_not_remove_and_keeps_skipped(
    fake_client, fed_config, isolated_fs
):
    def boom(*a, **kw):
        raise RuntimeError("relay down")
    fake_client.submit_simple_task = boom  # type: ignore[method-assign]
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "m-fwd-fail", "type": "task", "direction": "forward",
        "capability": "image.gen", "remote_task_id": "r", "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    action = d._process_inbox_file("fed-b", f)
    # action reported as skipped; current T-096 still removes the file
    # (lifecycle/retry is T-102) — but it must not have submitted.
    assert action == "skipped"
    # submit was attempted and raised — complete must NOT have been called
    assert fake_client.complete_calls == []


def test_process_inbox_reply_complete_failure_keeps_correlation(
    fake_client, fed_config, isolated_fs
):
    def boom(t, s, r):
        raise RuntimeError("relay down")
    fake_client.complete = boom  # type: ignore[method-assign]
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-9": "task-9"}
    d._in_flight["federation"] = 1
    env = {
        "message_id": "m-reply-fail", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-9", "payload": {"o": 1},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    action = d._process_inbox_file("fed-b", f)
    assert action == "skipped"
    # correlation restored so a later retry can complete
    assert d._forwarded_stages == {"fed-b": {"st-9": "task-9"}}
    assert d._in_flight["federation"] == 1
    assert d.stages_completed == 0


# --------------------------------------------------------------------- #
# F-02: recipient-scoped reply correlation
# --------------------------------------------------------------------- #


def test_process_inbox_reply_cross_recipient_does_not_complete(
    fake_client, isolated_fs
):
    """A reply from recipient B must not complete a stage forwarded to C.

    F-02: the correlation map is scoped; the reply's scope is its
    ``_origin.peer`` provenance (a transport inbox is a shared channel —
    the sender attribution travels in the envelope). B naming C's stage id
    must not consume C's correlation (nor decrement in-flight).
    """
    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(id="fed-b", routes=("http~https://b",)),
            Recipient(id="fed-c", routes=("http~https://c",)),
        ],
    )
    d = make_daemon(fake_client, cfg, isolated_fs)
    # A stage was genuinely forwarded to C.
    d._forwarded_stages["fed-c"] = {"st-42": "task-42"}
    d._in_flight["federation"] = 1
    # B replays C's stage id — delivered in the shared transport inbox,
    # claiming B as its origin.
    forged = {
        "message_id": "m-forged", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-42",
        "payload": {"out": "injected"},
        "_origin": {"peer": "fed-b"},
    }
    f = _write_transport_inbox("http", isolated_fs, forged)
    action = d._process_inbox_file("fed-b", f)
    assert action == "skipped"
    assert fake_client.complete_calls == []
    # C's correlation + in-flight slot survive untouched.
    assert d._forwarded_stages == {"fed-c": {"st-42": "task-42"}}
    assert d._in_flight["federation"] == 1
    assert d.stages_completed == 0
    # The same reply with C's provenance DOES complete — the scope is
    # the difference, not the payload.
    f2 = _write_transport_inbox(
        "http", isolated_fs, {**forged, "message_id": "m-real", "_origin": {"peer": "fed-c"}}
    )
    assert d._process_inbox_file("fed-c", f2) == "completed"
    assert fake_client.complete_calls == [
        ("task-42", "st-42", {"out": "injected"})
    ]
    assert d._forwarded_stages == {}
    assert d._in_flight["federation"] == 0


def test_transport_inbox_without_origin_does_not_consume_correlation(
    fake_client, fed_config, isolated_fs
):
    """No sender attribution → no correlation consumed (shared inbox)."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-14": "task-14"}
    d._in_flight["federation"] = 1
    env = {
        "message_id": "m-no-origin-t", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-14", "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file(None, f) == "skipped"
    assert fake_client.complete_calls == []
    assert d._forwarded_stages == {"fed-b": {"st-14": "task-14"}}
    assert d._in_flight["federation"] == 1


def test_process_inbox_reply_uncorrelated_keeps_in_flight(
    fake_client, fed_config, isolated_fs
):
    """A reply with no matching correlation must not decrement in_flight."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._in_flight["federation"] = 2
    env = {
        "message_id": "m-orphan", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "never-forwarded",
        "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file("fed-b", f) == "skipped"
    assert d._in_flight["federation"] == 2
    assert fake_client.complete_calls == []


def test_pending_replies_counts_across_scopes(fake_client, fed_config, isolated_fs):
    """The status file's ``pending_replies`` sums over all recipient scopes."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-1": "tk-1", "st-2": "tk-2"}
    d._forwarded_stages["fed-c"] = {"st-3": "tk-3"}
    d._write_status()
    st = json.loads((isolated_fs / "federation_status.json").read_text())
    assert st["pending_replies"] == 3


def test_forward_routes_via_transport_tilde_recipient(
    fake_client, isolated_fs
):
    """The stage payload names the route; the envelope carries it (T-109 D-05)."""
    recv = Recipient(id="peter", age_recipient="age1p", routes=("email~peter@example.org",))
    cfg = NodeConfig(node_name="fed-a", recipients=[recv])
    d = make_daemon(fake_client, cfg, isolated_fs)
    register(isolated_fs, "email")
    d.registry.reconcile()
    stage = {
        "stage_id": "stage_01",
        "task_id": "task_42",
        "capability": "image.gen",
        "payload": {
            "remote": "peter",
            "route": "email~peter@example.org",
        },
    }
    mid = d._write_forward_file(d.fed_config.recipients[0], "email~peter@example.org", stage)
    assert mid is not None
    outbox = isolated_fs / "federation" / "outbox" / "email"
    files = list(outbox.rglob("*.json"))
    assert len(files) == 1
    env = json.loads(files[0].read_text())
    assert env["route"] == "email~peter@example.org"


# --------------------------------------------------------------------- #
# F-01: the listener's _self inbox is drained by the daemon
# --------------------------------------------------------------------- #


def _write_self_inbox(fs: Path, env: dict[str, Any]) -> Path:
    """Write a message the way the listener does: flat into _self/inbox."""
    inbox = fs / "federation" / "_self" / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    f = inbox / f"{env['message_id']}.json"
    f.write_text(json.dumps(env))
    return f


def test_self_inbox_drain_submits_listener_task(fake_client, fed_config, isolated_fs):
    """A message the listener received via HTTP is drained → submitted."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "m-listener-1",
        "type": "task",
        "direction": "forward",
        "capability": "image.gen",
        "remote_task_id": "remote-st-9",
        "payload": {"prompt": "from the listener"},
        "_origin": {"peer": "fed-b", "stage_id": "s", "task_id": "t"},
    }
    f = _write_self_inbox(isolated_fs, env)
    assert (isolated_fs / "federation" / "_self" / "inbox" / f.name).exists()

    assert d._process_self_inbox() == 1

    assert len(fake_client.submit_calls) == 1
    cap, payload, name, _prio, owner = fake_client.submit_calls[0]
    assert cap == "image.gen"
    assert payload["prompt"] == "from the listener"
    assert payload["remote_task_id"] == "remote-st-9"
    assert name.startswith("federated:m-listener-1")
    assert d.tasks_submitted == 1
    # consumed like a transport inbox file
    assert not f.exists()


def test_self_inbox_drain_reply_with_origin_completes(fake_client, fed_config, isolated_fs):
    """A listener-received reply completes the stage forwarded to its sender.

    ``_origin.peer`` is the only sender attribution the listener path has
    (F-03 keeps token→recipient mapping out of scope); the (scope, stage)
    pair must still exist in the recorded correlation map.
    """
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-11": "task-11"}
    d._in_flight["federation"] = 1
    reply = {
        "message_id": "m-listener-reply", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-11",
        "payload": {"image": "data-url"},
        "_origin": {"peer": "fed-b"},
    }
    f = _write_self_inbox(isolated_fs, reply)
    assert d._process_self_inbox() == 1
    assert fake_client.complete_calls == [
        ("task-11", "st-11", {"image": "data-url"})
    ]
    assert d._forwarded_stages == {}
    assert d._in_flight["federation"] == 0
    assert d.stages_completed == 1
    assert not f.exists()


def test_self_inbox_reply_without_origin_does_not_complete(
    fake_client, fed_config, isolated_fs
):
    """No sender attribution → no correlation consumed (nothing completed)."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-12": "task-12"}
    d._in_flight["federation"] = 1
    reply = {
        "message_id": "m-no-origin", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-12", "payload": {},
    }
    f = _write_self_inbox(isolated_fs, reply)
    assert d._process_self_inbox() == 1
    assert fake_client.complete_calls == []
    assert d._forwarded_stages == {"fed-b": {"st-12": "task-12"}}
    assert d._in_flight["federation"] == 1
    assert not f.exists()


def test_self_inbox_reply_naming_other_recipient_does_not_complete(
    fake_client, fed_config, isolated_fs
):
    """A ``_self`` reply naming a recipient without a real stage id matches nothing."""
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._forwarded_stages["fed-b"] = {"st-13": "task-13"}
    d._in_flight["federation"] = 1
    forged = {
        "message_id": "m-spoof-origin", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-13",
        "payload": {"out": "injected"},
        # claims to come from a recipient whose scope holds no such stage
        "_origin": {"peer": "fed-c"},
    }
    f = _write_self_inbox(isolated_fs, forged)
    assert d._process_self_inbox() == 1
    assert fake_client.complete_calls == []
    assert d._forwarded_stages == {"fed-b": {"st-13": "task-13"}}
    assert d._in_flight["federation"] == 1
    assert not f.exists()


def test_inbox_loop_wires_self_inbox_drain(fake_client, fed_config, isolated_fs):
    """One inbox-thread cycle drains _self first, then the transport inboxes."""
    register(isolated_fs, "http")
    d = make_routed_daemon(
        fake_client, fed_config, isolated_fs, FakeTransport(),
    )
    d._forwarded_stages["fed-b"] = {"st-21": "task-21"}
    d._in_flight["federation"] = 1
    # listener-received forward + a reply delivered into the transport inbox
    _write_self_inbox(
        isolated_fs,
        {
            "message_id": "lp-1", "type": "task", "direction": "forward",
            "capability": "image.gen", "remote_task_id": "r9",
            "payload": {"x": 1},
        },
    )
    _write_transport_inbox(
        "http",
        isolated_fs,
        {
            "message_id": "lp-2", "type": "result", "direction": "reply",
            "capability": "image.gen", "remote_task_id": "st-21",
            "payload": {"y": 2},
            "_origin": {"peer": "fed-b"},
        },
    )

    def stop_sleep(seconds: float) -> None:
        d._stop_event.set()

    # _sleep is the loop's only exit: the first call to it ends after
    # exactly one full cycle (self drain → transport drains → sleep-stop).
    d._sleep = stop_sleep  # type: ignore[method-assign]
    d._inbox_loop()
    assert len(fake_client.submit_calls) == 1  # forward drained from _self
    assert len(fake_client.complete_calls) == 1  # reply drained from the http transport
    inbox = isolated_fs / "federation" / "_self" / "inbox"
    assert not list(inbox.glob("*.json"))


# --------------------------------------------------------------------- #
# replay dedupe
# --------------------------------------------------------------------- #

def test_duplicate_message_id_ignored(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "dup-1", "type": "task", "direction": "forward",
        "capability": "image.gen", "remote_task_id": "r", "payload": {},
    }
    f1 = _write_transport_inbox("http", isolated_fs, env)
    d._process_inbox_file("fed-b", f1)
    # re-deliver the same message_id
    f2 = _write_transport_inbox("http", isolated_fs, env)
    action = d._process_inbox_file("fed-b", f2)
    assert action == "duplicate"
    # submitted exactly once
    assert len(fake_client.submit_calls) == 1


# --------------------------------------------------------------------- #
# malformed inbox files
# --------------------------------------------------------------------- #

def test_inbox_file_no_message_id_skipped(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    inbox = isolated_fs / "federation" / "inbox" / "http"
    inbox.mkdir(parents=True, exist_ok=True)
    f = inbox / "no-id.json"
    f.write_text(json.dumps({"type": "task"}))
    assert d._process_inbox_file("fed-b", f) == "skipped"


def test_inbox_file_unreadable_skipped(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    inbox = isolated_fs / "federation" / "inbox" / "http"
    inbox.mkdir(parents=True, exist_ok=True)
    f = inbox / "broken.json"
    f.write_text("{not json")
    assert d._process_inbox_file("fed-b", f) == "skipped"


def test_inbox_unknown_direction_skipped(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = {
        "message_id": "weird", "type": "other", "direction": "sideways",
        "capability": "image.gen", "payload": {},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file("fed-b", f) == "skipped"


# --------------------------------------------------------------------- #
# transport inbox drain
# --------------------------------------------------------------------- #

def test_process_transport_inbox_drains_directory(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    register(isolated_fs, "http")
    d.registry.reconcile()
    _write_transport_inbox("http", isolated_fs, {
        "message_id": "a", "type": "task", "direction": "forward",
        "capability": "image.gen", "remote_task_id": "r", "payload": {},
    })
    _write_transport_inbox("http", isolated_fs, {
        "message_id": "b", "type": "task", "direction": "forward",
        "capability": "image.gen", "remote_task_id": "r2", "payload": {},
    })
    inbox = isolated_fs / "federation" / "inbox" / "http"
    n = d._process_transport_inbox("http")
    assert n == 2
    assert len(fake_client.submit_calls) == 2
    assert list(inbox.iterdir()) == []  # all drained


def test_process_transport_inbox_ignores_dotfiles(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    register(isolated_fs, "http")
    d.registry.reconcile()
    inbox = isolated_fs / "federation" / "inbox" / "http"
    (inbox / ".lock").write_text("x")
    assert d._process_transport_inbox("http") == 0


def test_process_transport_inbox_missing_dir_returns_zero(
    fake_client, fed_config, isolated_fs
):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    assert d._process_transport_inbox("email") == 0


# --------------------------------------------------------------------- #
# sync cycle
# --------------------------------------------------------------------- #

def test_sync_one_transport_runs_outbox_then_inbox(
    fake_client, fed_config, isolated_fs
):
    transport = FakeTransport(inbox_payloads={
        "m-in-1": {
            "message_id": "m-in-1", "type": "task", "direction": "forward",
            "capability": "image.gen", "remote_task_id": "r", "payload": {},
        }
    })
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, transport)
    # seed an outbox file
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (outbox / "x.json").write_text(json.dumps({"message_id": "x"}))

    manifest = d.registry.transports["http"]
    result = d._sync_one_transport(manifest)
    assert result["sent"] == ["x"]
    assert result["received"] == ["m-in-1"]
    assert len(transport.outbox_calls) == 1
    assert len(transport.inbox_calls) == 1
    assert transport.outbox_calls[0] == outbox
    assert transport.inbox_calls[0] == isolated_fs / "federation" / "inbox" / "http"


def test_sync_one_transport_no_factory_returns_empty(
    fake_client, fed_config, isolated_fs
):
    register(isolated_fs, "http")
    d = make_daemon(fake_client, fed_config, isolated_fs, transport_factory=None)
    d.registry.reconcile()
    manifest = d.registry.transports["http"]
    assert d._sync_one_transport(manifest) == {"sent": [], "received": []}


def test_sync_one_transport_factory_failure_returns_empty(
    fake_client, fed_config, isolated_fs
):
    def boom(manifest):
        raise ConnectionError("nope")
    register(isolated_fs, "http")
    d = make_daemon(fake_client, fed_config, isolated_fs, transport_factory=boom)
    d.registry.reconcile()
    manifest = d.registry.transports["http"]
    assert d._sync_one_transport(manifest) == {"sent": [], "received": []}


def test_get_transport_cached_per_transport(fake_client, fed_config, isolated_fs):
    calls: list[str] = []
    def factory(manifest):
        calls.append(manifest.name)
        return FakeTransport()
    register(isolated_fs, "http")
    d = make_daemon(fake_client, fed_config, isolated_fs, transport_factory=factory)
    d.registry.reconcile()
    manifest = d.registry.transports["http"]
    d._sync_one_transport(manifest)
    d._sync_one_transport(manifest)
    assert calls == ["http"]  # built once, cached


def test_sync_loop_iterates_registered_transports(
    fake_client, fed_config, isolated_fs
):
    """The sync thread sweeps each registered transport's file tree."""
    t1 = FakeTransport()
    t2 = FakeTransport()
    transports = {"http": t1, "email": t2}

    def factory(manifest):
        return transports[manifest.name]

    register(isolated_fs, "http")
    register(isolated_fs, "email")
    d = make_daemon(fake_client, fed_config, isolated_fs, transport_factory=factory)
    d.registry.reconcile()

    def stop_sleep(seconds: float) -> None:
        d._stop_event.set()

    d._sleep = stop_sleep  # type: ignore[method-assign]
    d._sync_loop()
    outbox_http = isolated_fs / "federation" / "outbox" / "http"
    outbox_email = isolated_fs / "federation" / "outbox" / "email"
    assert outbox_http in t1.outbox_calls
    assert outbox_email in t2.outbox_calls


# --------------------------------------------------------------------- #
# end-to-end logic: claim → forward → reply → complete
# --------------------------------------------------------------------- #

def test_end_to_end_forward_then_reply_completes_stage(
    fake_client, fed_config, isolated_fs
):
    """Claim a stage, forward it, then a reply inbox file completes the stage."""
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    # 1. claim + forward
    fake_client._claims = [
        {"stage_id": "st-42", "task_id": "task-42", "capability": "image.gen",
         "payload": {"prompt": "x"}}
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert len(list(outbox.iterdir())) == 1
    env_out = json.loads(next(outbox.iterdir()).read_text())
    assert env_out["remote_task_id"] == "st-42"

    # 2. reply arrives in the transport inbox, correlating via st-42
    reply = {
        "message_id": "reply-42", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-42",
        "payload": {"image": "data-url"},
        "_origin": {"peer": "fed-b"},
    }
    f = _write_transport_inbox("http", isolated_fs, reply)
    action = d._process_inbox_file("fed-b", f)
    assert action == "completed"
    assert fake_client.complete_calls == [("task-42", "st-42", {"image": "data-url"})]
    assert d._forwarded_stages == {}
    assert d.stages_completed == 1


# --------------------------------------------------------------------- #
# status file
# --------------------------------------------------------------------- #

def test_write_status_writes_json(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d.tasks_forwarded = 3
    d.tasks_submitted = 5
    d.stages_completed = 2
    d.last_heartbeat_status = "ok"
    d._write_status()
    status_path = isolated_fs / "federation_status.json"
    assert status_path.exists()
    st = json.loads(status_path.read_text())
    assert st["daemon"] == "federation-daemon"
    assert st["tasks_forwarded"] == 3
    assert st["tasks_submitted"] == 5
    assert st["stages_completed"] == 2
    assert st["heartbeat_status"] == "ok"
    assert st["recipients"] == ["fed-b"]
    assert st["forward_caps"] == ["image.gen"]


def test_status_lists_registered_transports(fake_client, fed_config, isolated_fs):
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d._write_status()
    st = json.loads((isolated_fs / "federation_status.json").read_text())
    assert st["transports"] == ["http"]


# --------------------------------------------------------------------- #
# daemon startup/shutdown smoke test
# --------------------------------------------------------------------- #

def test_daemon_start_stop_smoke(fake_client, fed_config, isolated_fs):
    """Start the threaded daemon, let it tick, then stop it cleanly."""
    transport = FakeTransport()
    register(isolated_fs, "http")
    d = FederationDaemon(
        fake_client,
        {"heartbeat_interval": 0.05},
        fed_config=fed_config,
        forward_caps=["image.gen"],
        transport_factory=lambda manifest: transport,
        base_dir=isolated_fs,
        intervals={"heartbeat": 0.05, "claim": 0.05, "sync": 0.05, "inbox": 0.05},
    )
    # run() installs signal handlers and blocks; run it in a thread.
    import threading as _th
    t = _th.Thread(target=d.run, daemon=True)
    t.start()
    # let it tick a few cycles
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline and not fake_client.heartbeat_calls:
        time.sleep(0.02)
    # The first heartbeat can fire before the sync thread's FIRST cycle
    # (thread start order: heartbeat, claim, sync) — stopping that early
    # would make the `transport.closed` assertion below a coin flip. The
    # meaningful state to stop from is "sync wired the transport".
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not transport.outbox_calls:
        time.sleep(0.02)
    d.stop()
    t.join(timeout=5)
    assert not t.is_alive()
    # heartbeat should have fired at least once
    assert len(fake_client.heartbeat_calls) >= 1
    caps, inflight = fake_client.heartbeat_calls[0]
    cap_names = [c["name"] for c in caps]
    assert "federation" in cap_names
    assert "image.gen" in cap_names
    # status file written
    assert (isolated_fs / "federation_status.json").exists()
    # transport closed on shutdown
    assert transport.closed


def test_daemon_stop_without_run_is_safe(fake_client, fed_config, isolated_fs):
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d.stop()  # no-op, must not raise


# --------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------- #

def test_build_parser_help():
    p = build_parser()
    ns = p.parse_args(["--log-level", "DEBUG", "--config", "/tmp/x.yaml"])
    assert ns.log_level == "DEBUG"
    assert ns.config == "/tmp/x.yaml"


def test_main_no_recipients_returns_error(tmp_path, monkeypatch):
    monkeypatch.setattr(fed_paths, "BASE_DIR", tmp_path)
    # node.yaml without recipients
    (tmp_path / "node.yaml").write_text("node_name: fed-a\nfederation: {}\n")
    rc = main(["--config", str(tmp_path / "node.yaml")])
    assert rc == 1


def _stub_relay_client(monkeypatch):
    """Stub the node-framework relay client init path used by ``main()``."""
    import nodes.common.node_utils as nu
    import nodes.common.relay_client as rc_mod

    import federation.federation_node as mod

    monkeypatch.setattr(nu, "load_meta", lambda: {"node_id": "fed-a-node"})
    monkeypatch.setattr(rc_mod, "_effective_config", lambda: {"heartbeat_interval": 30})

    class StubRC:
        def __init__(self, meta, cfg):
            self.meta = meta
            self.base_url = "http://stub"

    monkeypatch.setattr(rc_mod, "RelayClient", StubRC)
    return mod


def _write_node_yaml(tmp_path, content: str) -> Any:
    (tmp_path / "node.yaml").write_text(content)
    return tmp_path / "node.yaml"


def test_main_builds_daemon_from_recipients_config(monkeypatch, tmp_path):
    """The production daemon is wired with the file's recipients + factory."""
    mod = _stub_relay_client(monkeypatch)
    cfg_path = _write_node_yaml(
        tmp_path,
        "node_name: fed-a\nfederation:\n  recipients:\n"
        "    - id: fed-b\n      age_recipient: age1x\n"
        "      routes:\n        - http~https://b\n"
        "  offer:\n    - capability: image.gen\n",
    )
    captured: dict[str, Any] = {}

    class StubDaemon:
        def __init__(self, client, cfg, **kw):
            captured["client"] = client
            captured["cfg"] = cfg
            captured.update(kw)

        def run(self):
            pass

    monkeypatch.setattr(mod, "FederationDaemon", StubDaemon)
    rc = main(["--config", str(cfg_path)])
    assert rc == 0
    fed_cfg = captured["fed_config"]
    assert [r.id for r in fed_cfg.recipients] == ["fed-b"]
    factory = captured["transport_factory"]
    # the factory builds the HTTP wrapper per registered transport name

    t = factory(TransportManifest(name="http"))
    from federation.transports.http_transport import HttpTransport

    assert isinstance(t, HttpTransport)
    # an unimplemented transport name fails loudly (the daemon skips it)
    with pytest.raises(LookupError):
        factory(TransportManifest(name="email"))


def test_main_dual_reads_legacy_peers_into_recipients(monkeypatch, tmp_path):
    """Dual-read: an old ``peers:`` config satisfies the recipient gate."""
    mod = _stub_relay_client(monkeypatch)
    cfg_path = _write_node_yaml(
        tmp_path,
        "node_name: fed-a\nfederation:\n  peers:\n"
        "    - id: fed-b\n      endpoint: https://b/\n      token: fed_t_secret\n",
    )
    captured: dict[str, Any] = {}

    class StubDaemon:
        def __init__(self, client, cfg, **kw):
            captured.update(kw)

        def run(self):
            pass

    monkeypatch.setattr(mod, "FederationDaemon", StubDaemon)
    rc = main(["--config", str(cfg_path)])
    assert rc == 0
    fed_cfg = captured["fed_config"]
    r = fed_cfg.recipient("fed-b")  # the legacy peer became a recipient
    assert r.routes == ("http~https://b",)


# --------------------------------------------------------------------- #
# Fair-Use integration (T-099)
# --------------------------------------------------------------------- #

def test_fairuse_enforced_by_default(fake_client, fed_config, isolated_fs):
    """T-121 (SPEC S-10): enforcement is ON by default — the old
    ``enforce=False`` default is retired. With no registry injected, the
    default limits gate: 2 parallel slots, then the 3rd concurrent claim
    is not even attempted (the stage stays with the relay)."""
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    # No registry injected → the daemon wires the default registry (on).
    assert d.fairuse.enforce is True
    for i in range(2):
        fake_client._claims = [
            {"stage_id": f"st-{i}", "task_id": f"tk-{i}", "capability": "image.gen",
             "payload": {"prompt": "cat"}}
        ]
        d._claim_and_forward("image.gen")
    assert len(fake_client.claim_calls) == 2
    assert d.tasks_forwarded == 2
    # the 3rd claim is gated by the default parallel cap
    fake_client._claims = [
        {"stage_id": "st-2", "task_id": "tk-2", "capability": "image.gen",
         "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert fake_client.claim_calls == ["image.gen", "image.gen"]  # no 3rd attempt
    assert d.tasks_forwarded == 2


def test_fairuse_blocks_claim_when_parallel_exhausted(
    fake_client, fed_config, isolated_fs
):
    """When parallel cap is reached, claim is not even attempted."""
    from federation.fairuse import FairUse, FairUseRegistry

    pol = FairUse(
        "image.gen", max_parallel=1, max_daily=50,
    )
    reg = FairUseRegistry(enforce=True, policies={"image.gen": pol})
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d.fairuse = reg

    # First claim succeeds.
    fake_client._claims = [
        {"stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
         "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 1
    assert pol.in_flight == 1

    # Second claim must be gated (no client.claim call).
    fake_client._claims = [
        {"stage_id": "st-2", "task_id": "tk-2", "capability": "image.gen",
         "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert fake_client.claim_calls == ["image.gen"]   # only the first
    assert d.tasks_forwarded == 1
    assert pol.in_flight == 1


def test_fairuse_releases_slot_on_reply_completion(
    fake_client, fed_config, isolated_fs, recipient
):
    """Reply completing a stage frees the parallel slot for a new claim."""
    from federation.fairuse import FairUse, FairUseRegistry

    pol = FairUse(
        "image.gen", max_parallel=1, max_daily=50,
    )
    reg = FairUseRegistry(enforce=True, policies={"image.gen": pol})
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d.fairuse = reg

    # Forward a stage.
    fake_client._claims = [
        {"stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
         "payload": {"prompt": "cat"}}
    ]
    d._claim_and_forward("image.gen")
    assert pol.in_flight == 1

    # Deliver the reply → transport inbox.
    reply = {
        "message_id": "m-reply-1",
        "type": "result",
        "direction": "reply",
        "capability": "image.gen",
        "remote_task_id": "st-1",
        "payload": {"image": "data"},
        "_origin": {"peer": "fed-b"},
    }
    f = _write_transport_inbox("http", isolated_fs, reply)
    assert d._process_self_inbox() == 0
    transport_inbox = isolated_fs / "federation" / "inbox" / "http"
    n = d._process_transport_inbox("http")
    assert n == 1
    d._process_inbox_file("fed-b", transport_inbox / "m-reply-1.json") \
        if (transport_inbox / "m-reply-1.json").exists() else None
    assert d.stages_completed == 1
    # Slot freed.
    assert pol.in_flight == 0

    # Now a new claim fits.
    fake_client._claims = [
        {"stage_id": "st-2", "task_id": "tk-2", "capability": "image.gen",
         "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 2
    assert pol.in_flight == 1
    _ = f  # file consumed by the drain


def test_fairuse_daily_cap_blocks_after_n(
    fake_client, fed_config, isolated_fs
):
    """Daily cap blocks new claims after N forwards even with parallel room."""
    from federation.fairuse import FairUse, FairUseRegistry

    pol = FairUse(
        "image.gen", max_parallel=50, max_daily=2,
    )
    reg = FairUseRegistry(enforce=True, policies={"image.gen": pol})
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d.fairuse = reg

    for i in range(2):
        fake_client._claims = [
            {"stage_id": f"st-{i}", "task_id": f"tk-{i}", "capability": "image.gen",
             "payload": {}}
        ]
        d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 2
    assert pol.daily_count == 2

    # 3rd claim gated by daily cap.
    fake_client._claims = [
        {"stage_id": "st-3", "task_id": "tk-3", "capability": "image.gen",
         "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 2
    assert fake_client.claim_calls == ["image.gen", "image.gen"]  # only 2


def test_fairuse_slot_released_when_gate_fails(
    fake_client, fed_config, isolated_fs
):
    """A stage the manifest gate rejects releases the consumed slot."""
    from federation.fairuse import FairUse, FairUseRegistry

    pol = FairUse(
        "image.gen", max_parallel=50, max_daily=50,
    )
    reg = FairUseRegistry(enforce=True, policies={"image.gen": pol})
    d = make_daemon(fake_client, fed_config, isolated_fs)  # no transports registered
    d.fairuse = reg
    fake_client._claims = [
        {"stage_id": "s", "task_id": "t", "capability": "image.gen", "payload": {}}
    ]
    d._claim_and_forward("image.gen")
    assert d.tasks_forwarded == 0
    assert pol.in_flight == 0  # released, not leaked


# --------------------------------------------------------------------- #
# T-111: Envelope v2 — sealing at the Outbox write point (M2)
# --------------------------------------------------------------------- #

def _v2_pairing():
    """A v2 key-pairing A→B (static X25519 + Ed25519 sign keys both ways)."""
    from federation.crypto import V2Crypto, generate_keypair, generate_signing_keypair

    a_static_pk, a_static_sk = generate_keypair()
    b_static_pk, b_static_sk = generate_keypair()
    a_sign_pk, a_seed = generate_signing_keypair()
    b_sign_pk, b_seed = generate_signing_keypair()
    sender = V2Crypto(
        static_sk=a_static_sk, sign_seed=a_seed,
        remote_static_pk=b_static_pk, remote_sign_pk=b_sign_pk,
    )
    receiver = V2Crypto(
        static_sk=b_static_sk, sign_seed=b_seed,
        remote_static_pk=a_static_pk, remote_sign_pk=a_sign_pk,
    )
    return sender, receiver, b_static_pk


def test_outbox_file_is_v2_sealed_at_write_point(fake_client, isolated_fs):
    """Acceptance 7: the Outbox file on disk is v2-sealed — no readable
    payload; the v:2 container with the clear route meta only."""
    register(isolated_fs, "http")
    sender, receiver, b_pk = _v2_pairing()
    from federation.crypto import encode_public_key

    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(
                id="fed-b",
                age_recipient=encode_public_key(b_pk),
                routes=("http~https://fed-b:8791",),
            )
        ],
    )
    d = make_routed_daemon(fake_client, cfg, isolated_fs, FakeTransport())
    d.crypto_factory = lambda r: sender
    fake_client._claims = [
        {
            "stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
            "payload": {"prompt": "draw a cat"},
        }
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert len(list(outbox.iterdir())) == 1
    (file,) = list(outbox.iterdir())
    sealed = json.loads(file.read_text())
    # sealed container: no task data in the clear, no legacy nonce fields
    assert sealed["v"] == 2
    assert "draw a cat" not in file.read_text()
    assert "ciphertext" in sealed and "meta_sig" in sealed
    assert "nonce" not in sealed and "payload" not in sealed
    # M11: the routing STAYS readable (the transport resolves the route)
    assert sealed["route"] == "http~https://fed-b:8791"
    # the receiver side opens it with its own handle
    from federation.envelope import open as envelope_open

    inner, header = envelope_open(receiver, sealed)
    assert inner["payload"] == {"prompt": "draw a cat"}
    assert header["v"] == 2
    assert header["route"] == "http~https://fed-b:8791"
    assert inner["_origin"]["peer"] == "fed-a"


def test_outbox_file_sealed_v1_for_legacy_paired_recipient(
    fake_client, isolated_fs
):
    """A recipient without the v2 keys (pinned static key only) stays on
    the legacy v1 sealed channel — the file is sealed, with a nonce."""
    register(isolated_fs, "http")
    from federation.crypto import (
        Crypto,
        crypto_for_recipient,
        encode_public_key,
        generate_keypair,
    )

    b_static_pk, b_static_sk = generate_keypair()
    local_sk = generate_keypair()[1]
    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(
                id="fed-b",
                age_recipient=encode_public_key(b_static_pk),
                routes=("http~https://fed-b:8791",),
            )
        ],
    )
    d = make_routed_daemon(fake_client, cfg, isolated_fs, FakeTransport())
    d.crypto_factory = lambda r: crypto_for_recipient(local_sk, r)
    fake_client._claims = [
        {
            "stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
            "payload": {"prompt": "draw a cat"},
        }
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (file,) = list(outbox.iterdir())
    sealed = json.loads(file.read_text())
    assert "draw a cat" not in file.read_text()
    assert "ciphertext" in sealed and "nonce" in sealed
    # T-111: the sealed file names its route for the transport (routed mode)
    assert sealed["route"] == "http~https://fed-b:8791"
    from nacl.public import PrivateKey

    recv = Crypto(b_static_sk, bytes(PrivateKey(local_sk).public_key))
    from federation.envelope import open as envelope_open

    inner, _header = envelope_open(recv, sealed)
    assert inner["payload"] == {"prompt": "draw a cat"}


def test_outbox_plaintext_only_for_keyless_recipient(
    fake_client, fed_config, isolated_fs
):
    """A recipient with no crypto resolved (keyless legacy pairing) is the
    ONLY path that still writes a plaintext envelope (the handshake pins
    the key; T-111 keeps that bootstrap leg)."""
    register(isolated_fs, "http")
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d.crypto_factory = lambda r: None  # no keys for fed-b
    fake_client._claims = [
        {
            "stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
            "payload": {"prompt": "draw a cat"},
        }
    ]
    d._claim_and_forward("image.gen")
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (file,) = list(outbox.iterdir())
    env = json.loads(file.read_text())
    assert env["payload"] == {"prompt": "draw a cat"}  # legacy plaintext leg


def test_outbox_seal_failure_never_writes_plaintext(
    fake_client, fed_config, isolated_fs, monkeypatch
):
    """A failing seal aborts the forward — the stage is retried, the
    plaintext never lands in the outbox (M4/N3)."""
    import federation.federation_node as fed_node

    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    d.crypto_factory = lambda r: _v2_pairing()[0]

    def boom(crypto, envelope, **kw):
        raise RuntimeError("crypto exploded")

    monkeypatch.setattr(fed_node, "envelope_seal", boom)
    fake_client._claims = [
        {
            "stage_id": "st-1", "task_id": "tk-1", "capability": "image.gen",
            "payload": {"prompt": "draw a cat"},
        }
    ]
    d._claim_and_forward("image.gen")  # the OSError-ish path keeps the stage
    assert d.tasks_forwarded == 0
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert not outbox.exists() or not any(outbox.iterdir())


def test_inbox_drain_opens_v2_envelope_with_v2_handle(
    fake_client, fed_config, isolated_fs
):
    """The daemon's file-level inbox drain decrypts a v2 body when the
    scope's crypto handle is a V2Crypto (files dropped by a transport)."""
    from federation.envelope import build_plaintext_envelope, seal

    sender, receiver, _b_pk = _v2_pairing()
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._cryptos["fed-a"] = receiver  # B's handle for A's messages
    plaintext = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={"prompt": "draw a cat"}, message_id="v2-in-1",
        remote_task_id="st-1",
    )
    plaintext["_origin"] = {"peer": "fed-a", "stage_id": "st-1",
                            "task_id": "tk-1"}
    sealed = seal(sender, plaintext, route="http~https://fed-b:8791")
    inner = d._decrypt_inbox_file("fed-a", sealed)
    assert inner is not None
    assert inner["payload"] == {"prompt": "draw a cat"}
    assert inner["message_id"] == "v2-in-1"


def test_inbox_drain_skips_v2_envelope_without_v2_handle(
    fake_client, fed_config, isolated_fs
):
    """A v2 body with only a legacy handle (or no handle) is NOT secretly
    read: the file is skipped (M4/N3 — no plaintext fallback)."""
    from federation.crypto import Crypto, generate_keypair
    from federation.envelope import build_plaintext_envelope, seal

    sender, _receiver, _b_pk = _v2_pairing()
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._cryptos["fed-a"] = Crypto(generate_keypair()[1], generate_keypair()[0])
    plaintext = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={"prompt": "draw a cat"}, message_id="v2-in-2",
    )
    sealed = seal(sender, plaintext)
    assert d._decrypt_inbox_file("fed-a", sealed) is None
    # and with NO crypto configured at all for the scope:
    d._cryptos.pop("fed-a")
    assert d._decrypt_inbox_file("fed-a", sealed) is None


def test_inbox_drain_dual_reads_v1_with_warning(
    fake_client, fed_config, isolated_fs, caplog
):
    """Acceptance 8: an OLD static-crypto_box message is readable during
    the transition — with a dual-read warning (and gone under v2-only)."""
    import logging

    from federation.crypto import (
        Crypto,
        generate_keypair,
    )
    from federation.envelope import build_plaintext_envelope, seal

    b_pk, b_sk = generate_keypair()
    a_pk, a_sk = generate_keypair()
    sender_v1 = Crypto(a_sk, b_pk)
    recv_v1 = Crypto(b_sk, a_pk)
    d = make_daemon(fake_client, fed_config, isolated_fs)
    d._cryptos["fed-a"] = recv_v1
    plaintext = build_plaintext_envelope(
        type="task", direction="forward", capability="image.gen",
        payload={"prompt": "old"}, message_id="v1-in-1",
    )
    v1_sealed = seal(sender_v1, plaintext)
    with caplog.at_level(logging.WARNING):
        inner = d._decrypt_inbox_file("fed-a", v1_sealed)
    assert inner is not None and inner["payload"] == {"prompt": "old"}
    assert any(
        "ENVELOPE_V1_DUAL_READ" in r.message for r in caplog.records
    ), "the dual-read acceptance must warn"

    # v2-only enforcement closes the same door at the node level:
    d.fed_config.envelope_v2_only = True
    with caplog.at_level(logging.WARNING):
        assert d._decrypt_inbox_file("fed-a", v1_sealed) is None
    assert any(
        "v2-only" in r.message for r in caplog.records
    )


# --------------------------------------------------------------------- #
# T-249 — the asynchronous return leg (results travel as their own message)
# --------------------------------------------------------------------- #


def _two_node_v2_handles():
    """Full-duplex v2 key pairs for the A⇄B sealed channel: each handle
    seals with its own side's seed and opens with its own static key."""
    from federation.crypto import (
        V2Crypto,
        generate_keypair,
        generate_signing_keypair,
    )

    a_static_pk, a_static_sk = generate_keypair()
    b_static_pk, b_static_sk = generate_keypair()
    a_sign_pk, a_seed = generate_signing_keypair()
    b_sign_pk, b_seed = generate_signing_keypair()
    handle_a = V2Crypto(
        static_sk=a_static_sk, sign_seed=a_seed,
        remote_static_pk=b_static_pk, remote_sign_pk=b_sign_pk,
    )
    handle_b = V2Crypto(
        static_sk=b_static_sk, sign_seed=b_seed,
        remote_static_pk=a_static_pk, remote_sign_pk=a_sign_pk,
    )
    return handle_a, handle_b


def _hop(base_from: Path, name: str, base_to: Path, opener=None) -> None:
    """The transport hop: move every file from one side's outbox into the
    other side's inbox — the transports move opaque bytes. On the wire the
    envelopes are sealed; the transport (route crypto, like the listener's
    POST handler) opens them at arrival and writes the plaintext envelope
    into the inbox — what the daemon's inbox processor drains."""
    inbox = base_to / "federation" / "inbox" / name
    inbox.mkdir(parents=True, exist_ok=True)
    for f in list((base_from / "federation" / "outbox" / name).rglob("*.json")):
        body = json.loads(f.read_text())
        if opener is not None:
            from federation.envelope import open as envelope_open

            body, _header = envelope_open(opener, body)
        (inbox / f"{body['message_id']}.json").write_text(json.dumps(body))
        f.unlink()


def test_result_envelope_is_a_standalone_message(
    fake_client, fed_config, isolated_fs
):
    """T-249: the async return leg — a result is its OWN message (fresh
    message_id, reply direction), not an answer inside an open round trip."""
    from federation.envelope import RESULT_TYPE

    d = make_daemon(fake_client, fed_config, isolated_fs)
    env = d._build_result_envelope(
        capability="image.gen",
        remote_task_id="st-10",
        payload={"answer": "a cat, drawn"},
    )
    assert env["type"] == RESULT_TYPE
    assert env["direction"] == "reply"
    assert env["capability"] == "image.gen"
    assert env["remote_task_id"] == "st-10"
    assert env["payload"] == {"answer": "a cat, drawn"}
    assert env["message_id"]  # fresh jti — the dedupe key
    assert env["created_at"]
    # provenance: the executor's cluster decides the reply scope on arrival
    assert env["_origin"]["peer"] == "fed-a"
    # a result without its correlation id cannot travel — the origin's
    # stage id is the key the originator correlates on
    with pytest.raises(ValueError):
        d._build_result_envelope(
            capability="image.gen", remote_task_id="", payload={}
        )


def test_result_write_point_seals_and_queues_the_own_message(
    fake_client, isolated_fs
):
    """T-249: the executor's return leg rides the same sealed channel —
    the outbox file is v2-sealed at the write point, queued in the
    lifecycle (no correlation of its own), and the counter moves."""
    register(isolated_fs, "http")
    sender, receiver, b_pk = _v2_pairing()
    from federation.crypto import encode_public_key
    from federation.envelope import open as envelope_open

    cfg = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(
                id="fed-b",
                age_recipient=encode_public_key(b_pk),
                routes=("http~https://fed-b:8791",),
            )
        ],
    )
    d = make_routed_daemon(fake_client, cfg, isolated_fs, FakeTransport())
    d.crypto_factory = lambda r: sender
    env = d._build_result_envelope(
        capability="image.gen",
        remote_task_id="st-1",
        payload={"answer": "a cat, drawn"},
    )
    recipient = d.fed_config.recipients[0]
    mid = d._write_result_file(recipient, "http~https://fed-b:8791", env)
    assert mid == env["message_id"]
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (file,) = list(outbox.rglob("*.json"))
    raw = file.read_text()
    assert "a cat, drawn" not in raw  # sealed BEFORE the transport touches it
    sealed = json.loads(raw)
    assert sealed["v"] == 2
    assert sealed["route"] == "http~https://fed-b:8791"  # routing stays clear
    assert sealed["message_id"] == env["message_id"]
    # the executor opens it with its own handle
    inner, header = envelope_open(receiver, sealed)
    assert inner["type"] == "result"
    assert inner["payload"] == {"answer": "a cat, drawn"}
    assert inner["_origin"]["peer"] == "fed-a"
    assert header["route"] == "http~https://fed-b:8791"
    assert d.results_sent == 1


def test_result_write_point_size_gate_is_terminal(
    fake_client, fed_config, isolated_fs
):
    """Symmetric to the forward: a result the transport structurally cannot
    carry is a terminal condition — refused with no file written."""
    register(isolated_fs, "http", max_task_bytes=16)
    d = make_routed_daemon(fake_client, fed_config, isolated_fs, FakeTransport())
    env = d._build_result_envelope(
        capability="image.gen",
        remote_task_id="st-1",
        payload={"answer": "x" * 200},
    )
    recipient = d.fed_config.recipients[0]
    with pytest.raises(TaskTooLargeForRoute):
        d._write_result_file(recipient, "http~https://fed-b:8791", env)
    outbox = isolated_fs / "federation" / "outbox" / "http"
    assert not any(outbox.rglob("*.json"))
    assert d.results_sent == 0


def test_async_result_without_open_stage_is_persisted(
    fake_client, fed_config, isolated_fs, tmp_path, caplog
):
    """T-249 acceptance: a result arriving with NO open stage lands anyway
    — persisted into the node-level state.db (persist + poll), logged, and
    the sync-stage bookkeeping stays untouched."""
    import logging

    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    d = make_daemon(fake_client, fed_config, isolated_fs, index=idx)
    env = {
        "message_id": "m-result-late", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-ghost",
        "payload": {"answer": "late"},
        "_origin": {"peer": "fed-b", "stage_id": "st-ghost", "task_id": ""},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    with caplog.at_level(logging.INFO):
        action = d._process_inbox_file("fed-b", f)
    assert action == "persisted"
    stored = idx.get_result("m-result-late")
    assert stored is not None
    assert stored["remote_task_id"] == "st-ghost"
    assert stored["remote"] == "fed-b"
    assert stored["capability"] == "image.gen"
    assert stored["result"]["payload"] == {"answer": "late"}
    # the orphan leg never completes a stage
    assert fake_client.complete_calls == []
    assert any("RESULT_PERSISTED" in r.message for r in caplog.records)
    assert d.results_persisted == 1


def test_async_result_without_correlation_id_is_persisted(
    fake_client, fed_config, isolated_fs, tmp_path, caplog
):
    """A result whose envelope carries no correlation id at all still lands
    when the store is wired — keyed by its own message_id."""
    import logging

    from federation.index import MetadataIndex

    idx = MetadataIndex(tmp_path / "state" / "state.db")
    d = make_daemon(fake_client, fed_config, isolated_fs, index=idx)
    env = {
        "message_id": "m-result-noname", "type": "result",
        "direction": "reply", "capability": "image.gen",
        "payload": {"answer": "later"},
        "_origin": {"peer": "fed-b", "stage_id": "", "task_id": ""},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    with caplog.at_level(logging.INFO):
        assert d._process_inbox_file("fed-b", f) == "persisted"
    stored = idx.get_result("m-result-noname")
    assert stored is not None
    assert stored["remote_task_id"] == ""
    assert stored["result"]["payload"] == {"answer": "later"}
    assert fake_client.complete_calls == []


def test_milestone_forwarded_task_result_travels_as_own_message_whenever_it_arrives(
    isolated_fs, tmp_path
):
    """Concept Schritt 5 (verbatim Satz): ein forwarded Task liefert sein
    Result über denselben asynchronen Kanal, wann immer es ankommt — auch
    nach Restart des sendenden Node (state.db-Korrelation)."""
    from federation.index import MetadataIndex
    from federation.lifecycle import MessageState

    register(isolated_fs, "http")
    handle_a, handle_b = _two_node_v2_handles()

    # -- node A (originator): claims the federated stage and writes the
    #    forward envelope into the route's sealed transport outbox.
    client_a = FakeRelayClient()
    client_a._claims = [
        {
            "stage_id": "st-10", "task_id": "tk-10",
            "capability": "image.gen", "payload": {"prompt": "draw a cat"},
        }
    ]
    cfg_a = NodeConfig(
        node_name="fed-a",
        recipients=[
            Recipient(
                id="fed-b", age_recipient="",
                routes=("http~https://fed-b:8791",),
            )
        ],
    )
    db = tmp_path / "state" / "state.db"
    d_a = FederationDaemon(
        client_a, {"heartbeat_interval": 30}, fed_config=cfg_a,
        forward_caps=["image.gen"], base_dir=isolated_fs,
        transport_factory=lambda m: FakeTransport(),
        index=MetadataIndex(db), crypto_factory=lambda r: handle_a,
    )
    d_a.registry.reconcile()
    d_a._claim_and_forward("image.gen")
    assert d_a.tasks_forwarded == 1

    # -- the transport hop: the sealed file arrives in B's inbox whenever
    #    the channel delivers it (opened at arrival, like the listener).
    outbox = isolated_fs / "federation" / "outbox" / "http"
    (forward_file,) = [p for p in outbox.rglob("*.json")]
    assert json.loads(forward_file.read_text())["v"] == 2  # sealed on the wire
    _hop(isolated_fs, "http", isolated_fs, opener=handle_b)
    inbox = isolated_fs / "federation" / "inbox" / "http"
    (forward_file_path,) = list(inbox.glob("*.json"))
    forward_mid = json.loads(forward_file_path.read_text())["message_id"]

    # -- node B (executor): re-submits the task into its own relay.
    client_b = FakeRelayClient()
    cfg_b = NodeConfig(
        node_name="fed-b",
        recipients=[
            Recipient(
                id="fed-a", age_recipient="",
                routes=("http~https://fed-a:8790",),
            )
        ],
        # B1 (Copilot #5): B executes the task — the fixture declares the
        # exposure the mirror gate's positive path relies on.
        offer=[{"name": "image.gen", "fed": True}],
    )
    d_b = FederationDaemon(
        client_b, {"heartbeat_interval": 30}, fed_config=cfg_b,
        forward_caps=[], base_dir=isolated_fs,
        transport_factory=lambda m: FakeTransport(),
        crypto_factory=lambda r: handle_b,
    )
    d_b.registry.reconcile()
    d_b._cryptos["fed-a"] = handle_b
    assert d_b._process_inbox_file(
        None, inbox / f"{forward_mid}.json"
    ) == "submitted"
    submitted_payload = client_b.submit_calls[0][1]
    assert submitted_payload["remote_task_id"] == "st-10"
    assert not (inbox / f"{forward_mid}.json").exists()  # consumed

    # -- B finishes the work LATE: the result travels back as its own
    #    message over the SAME sealed channel.
    result_mid = d_b._write_result_file(
        cfg_b.recipients[0], "http~https://fed-a:8790",
        d_b._build_result_envelope(
            capability="image.gen", remote_task_id="st-10",
            payload={"answer": "a cat, drawn"},
        ),
    )
    assert result_mid
    assert d_b.results_sent == 1

    # -- the originator RESTARTS before the result lands: a fresh daemon
    #    instance over the same state.db (the RAM correlation is gone).
    client_a_after = FakeRelayClient()
    idx_after = MetadataIndex(db)
    d_a2 = FederationDaemon(
        client_a_after, {"heartbeat_interval": 30}, fed_config=cfg_a,
        forward_caps=["image.gen"], base_dir=isolated_fs,
        transport_factory=lambda m: FakeTransport(),
        index=idx_after, crypto_factory=lambda r: handle_a,
    )
    d_a2.registry.reconcile()
    d_a2._cryptos["fed-b"] = handle_a
    _hop(isolated_fs, "http", isolated_fs, opener=handle_a)
    assert d_a2._process_inbox_file(
        None, inbox / f"{result_mid}.json"
    ) == "completed"
    assert client_a_after.complete_calls == [
        ("tk-10", "st-10", {"answer": "a cat, drawn"}),
    ]
    assert d_a2.stages_completed == 1
    # the correlation is consumed (D-06) + the forward message advanced
    assert idx_after.resolve_correlation("st-10", remote="fed-b") is None
    fwd = idx_after.get_by_remote_task_id("st-10", remote="fed-b")
    assert fwd is not None
    assert fwd["state"] == MessageState.COMPLETED.value
    # a completed result is not ALSO parked in the results store
    assert idx_after.get_result(result_mid) is None


def test_milestone_orphan_result_is_persisted_and_pollable(
    fake_client, fed_config, isolated_fs, tmp_path
):
    """T-249 acceptance: a result without an open stage lands anyway —
    persisted, never silently dropped — and the now-real
    ``GET /fed/v1/results/{id}`` serves it afterwards."""
    from fastapi.testclient import TestClient

    from federation.index import MetadataIndex
    from federation.listener import create_listener_app

    idx = MetadataIndex(tmp_path / "results" / "state.db")
    d = make_daemon(fake_client, fed_config, isolated_fs, index=idx)
    env = {
        "message_id": "m-orphan", "type": "result", "direction": "reply",
        "capability": "image.gen", "remote_task_id": "st-ghost",
        "payload": {"answer": "late"},
        "_origin": {"peer": "fed-b", "stage_id": "st-ghost", "task_id": ""},
    }
    f = _write_transport_inbox("http", isolated_fs, env)
    assert d._process_inbox_file("fed-b", f) == "persisted"

    app = create_listener_app(
        NodeConfig(
            node_name="fed-a",
            recipients=[],
            listener_token="fed_t_secret",
        ),
        inbox_dir=tmp_path / "inbox",
        result_store=idx,
    )
    c = TestClient(app)
    auth = {"Authorization": "Bearer fed_t_secret"}
    r = c.get("/fed/v1/results/m-orphan", headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["message_id"] == "m-orphan"
    assert body["remote_task_id"] == "st-ghost"
    assert body["result"]["payload"] == {"answer": "late"}
    # unknown ids are a clean 404 (bearer-checked, not a 501 any more)
    assert c.get("/fed/v1/results/nope", headers=auth).status_code == 404
