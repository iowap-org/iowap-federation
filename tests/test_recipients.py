"""Tests for federation/recipients.py — RecipientManager + CLI surface (T-118).

Replaces T-097's PeerManager/mutations with recipient-shaped ones:

* add/list/remove round-trip on a temp ``node.yaml``
* error on duplicate/unknown id
* ``http_token`` is never printed in ``list`` (CLI redaction)
* round-trip through :class:`federation.config.load_node_config` so the
  daemon sees the mutation
* an id may not shadow a legacy ``peers`` record (dual-read coexistence)
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from federation.cli import main as cli_main
from federation.config import load_node_config
from federation.recipients import (
    RecipientError,
    RecipientExistsError,
    RecipientManager,
    RecipientNotFoundError,
    redact,
)


@pytest.fixture
def cfg_path(tmp_path: Path) -> Path:
    return tmp_path / "node.yaml"


@pytest.fixture
def mgr(cfg_path: Path) -> RecipientManager:
    return RecipientManager(path=cfg_path)


# -- manager core ------------------------------------------------------------


def test_add_creates_file_and_recipients_section(mgr: RecipientManager, cfg_path: Path) -> None:
    rec = mgr.add("fed-b", age_recipient="age1x", routes=["http~https://fed-b:8791"])
    assert rec["id"] == "fed-b"
    assert rec["age_recipient"] == "age1x"
    assert rec["routes"] == ["http~https://fed-b:8791"]
    assert cfg_path.exists()
    raw = yaml.safe_load(cfg_path.read_text())
    assert raw["federation"]["recipients"][0]["id"] == "fed-b"


def test_add_with_http_token_persists_token(mgr: RecipientManager, cfg_path: Path) -> None:
    mgr.add("b", age_recipient="age1x", routes=["http~https://x"], http_token="tok-b")
    raw = yaml.safe_load(cfg_path.read_text())
    assert raw["federation"]["recipients"][0]["http_token"] == "tok-b"


def test_add_none_age_recipient_leaves_key_unset(mgr: RecipientManager, cfg_path: Path) -> None:
    mgr.add("legacy-b", age_recipient=None, routes=["http~https://b"])
    raw = yaml.safe_load(cfg_path.read_text())
    rec = raw["federation"]["recipients"][0]
    assert "age_recipient" not in rec
    assert rec["routes"] == ["http~https://b"]


def test_add_duplicate_raises(mgr: RecipientManager) -> None:
    mgr.add("b", age_recipient="age1x", routes=["email~b@x.org"])
    with pytest.raises(RecipientExistsError) as e:
        mgr.add("b", age_recipient="age1y", routes=["email~b@x.org"])
    assert e.value.recipient_id == "b"


def test_add_invalid_input_raises(mgr: RecipientManager) -> None:
    with pytest.raises(ValueError):
        mgr.add("", age_recipient="age1x", routes=["email~x"])
    with pytest.raises(ValueError):  # malformed route (missing ~)
        mgr.add("b", age_recipient="age1x", routes=["emailx"])
    with pytest.raises(ValueError):  # duplicate routes
        mgr.add("b", age_recipient="age1x", routes=["email~x", "email~x"])


def test_add_rejects_id_shadowing_legacy_peer(mgr: RecipientManager, cfg_path: Path) -> None:
    """A legacy ``peers`` record with the same id blocks the add."""
    cfg_path.write_text(
        "federation:\n"
        "  peers:\n"
        "    - id: fed-b\n"
        "      endpoint: https://fed-b:8791\n"
        "      token: fed_t_secret\n"
    )
    with pytest.raises(RecipientExistsError):
        mgr.add("fed-b", age_recipient="age1x", routes=["email~b"])


def test_remove_removes_and_returns_record(mgr: RecipientManager) -> None:
    mgr.add("a", age_recipient="age1x", routes=["email~a@x.org"])
    mgr.add("b", age_recipient="age1y", routes=["email~b@x.org"])
    removed = mgr.remove("a")
    assert removed["id"] == "a"
    ids = [r["id"] for r in mgr.list()]
    assert ids == ["b"]


def test_remove_unknown_raises(mgr: RecipientManager) -> None:
    with pytest.raises(RecipientNotFoundError) as e:
        mgr.remove("nope")
    assert e.value.recipient_id == "nope"


def test_get_returns_record(mgr: RecipientManager) -> None:
    mgr.add("b", age_recipient="age1x", routes=["email~b@x.org"], http_token="tok")
    assert mgr.get("b")["age_recipient"] == "age1x"


def test_get_unknown_raises(mgr: RecipientManager) -> None:
    with pytest.raises(RecipientNotFoundError):
        mgr.get("nope")


def test_list_empty(mgr: RecipientManager) -> None:
    assert mgr.list() == []


def test_list_returns_all(mgr: RecipientManager) -> None:
    mgr.add("a", age_recipient="age1x", routes=["email~a@x.org"])
    mgr.add("b", age_recipient="age1y", routes=["email~b@x.org"])
    ids = sorted(r["id"] for r in mgr.list())
    assert ids == ["a", "b"]


def test_redact_hides_http_token() -> None:
    out = redact({"id": "b", "routes": ["email~b"], "http_token": "tok"})
    assert out["http_token"] == "<redacted>"


def test_redact_preserves_other_keys() -> None:
    out = redact({"id": "b", "age_recipient": "age1x", "routes": ["email~b"]})
    assert out["age_recipient"] == "age1x"
    assert out["routes"] == ["email~b"]
    assert "http_token" not in out  # wasn't present


# -- round-trip through the loader (the daemon sees the mutation) ------------


def test_add_visible_to_load_node_config(mgr: RecipientManager, cfg_path: Path) -> None:
    mgr.add(
        "fed-b",
        age_recipient="age1x",
        routes=["http~https://fed-b:8791"],
        http_token="fed_t_secret",
    )
    cfg = load_node_config(cfg_path)
    r = cfg.recipient("fed-b")
    assert r.age_recipient == "age1x"
    assert r.http_token == "fed_t_secret"
    assert list(r.routes) == ["http~https://fed-b:8791"]


def test_add_preserves_unrelated_keys(cfg_path: Path) -> None:
    cfg_path.write_text(
        "node_name: fed-a\n"
        "federation:\n"
        "  offer:\n"
        "    - capability: image.gen\n"
        "  listener_token: fed_t_shared\n"
        "extra_top: 1\n"
    )
    mgr = RecipientManager(path=cfg_path)
    mgr.add("b", age_recipient="age1x", routes=["email~b@x.org"])
    raw = yaml.safe_load(cfg_path.read_text())
    assert raw["node_name"] == "fed-a"
    assert raw["extra_top"] == 1
    assert raw["federation"]["offer"] == [{"capability": "image.gen"}]
    assert raw["federation"]["listener_token"] == "fed_t_shared"
    assert raw["federation"]["recipients"][0]["id"] == "b"


# -- atomicity ---------------------------------------------------------------


def test_save_is_atomic_no_tmp_left(mgr: RecipientManager, cfg_path: Path) -> None:
    mgr.add("b", age_recipient="age1x", routes=["email~b@x.org"])
    assert not (cfg_path.with_name(cfg_path.name + ".tmp")).exists()


def test_manager_error_hierarchy() -> None:
    assert issubclass(RecipientExistsError, RecipientError)
    assert issubclass(RecipientNotFoundError, RecipientError)


# -- CLI integration ---------------------------------------------------------


def _run_cli(argv: list[str], cfg_path: Path, capsys: pytest.CaptureFixture[str]) -> int:
    return cli_main(["--config", str(cfg_path), *argv])


def test_cli_add_then_list(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    rc = _run_cli(
        [
            "federation", "recipient", "add", "fed-b", "age1x",
            "--route", "http~https://fed-b:8791",
            "--http-token", "fed_t_secret",
        ],
        cfg_path, capsys,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "fed-b" in out
    assert "http~https://fed-b:8791" in out

    rc = _run_cli(["federation", "recipient", "list"], cfg_path, capsys)
    assert rc == 0
    out = capsys.readouterr().out
    assert "fed-b" in out
    # accept criterion: the http token is never printed
    assert "fed_t_secret" not in out
    assert "<redacted>" in out


def test_cli_add_without_key(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    rc = _run_cli(
        ["federation", "recipient", "add", "legacy-b", "-", "--route", "http~https://b"],
        cfg_path, capsys,
    )
    assert rc == 0
    cfg = load_node_config(cfg_path)
    r = cfg.recipient("legacy-b")
    assert r.age_recipient == ""
    assert r.routes == ("http~https://b",)


def test_cli_list_shows_routes(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    _run_cli(
        ["federation", "recipient", "add", "b", "age1x", "--route", "email~b@x.org"],
        cfg_path, capsys,
    )
    capsys.readouterr()
    rc = _run_cli(["federation", "recipient", "list"], cfg_path, capsys)
    assert rc == 0
    out = capsys.readouterr().out
    assert "email~b@x.org" in out


def test_cli_list_empty(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    rc = _run_cli(["federation", "recipient", "list"], cfg_path, capsys)
    assert rc == 0
    assert "no recipients" in capsys.readouterr().out


def test_cli_remove(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    _run_cli(["federation", "recipient", "add", "b", "age1x", "--route", "email~b@x.org"], cfg_path, capsys)
    capsys.readouterr()
    rc = _run_cli(["federation", "recipient", "remove", "b"], cfg_path, capsys)
    assert rc == 0
    assert "removed" in capsys.readouterr().out
    _run_cli(["federation", "recipient", "list"], cfg_path, capsys)
    assert "no recipients" in capsys.readouterr().out


def test_cli_remove_unknown_exits_1(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    rc = _run_cli(["federation", "recipient", "remove", "nope"], cfg_path, capsys)
    assert rc == 1
    assert "not found" in capsys.readouterr().err


def test_cli_add_duplicate_exits_1(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    _run_cli(["federation", "recipient", "add", "b", "age1x", "--route", "email~b@x.org"], cfg_path, capsys)
    capsys.readouterr()
    rc = _run_cli(
        ["federation", "recipient", "add", "b", "age1y", "--route", "email~b@x.org"],
        cfg_path, capsys,
    )
    assert rc == 1
    assert "already exists" in capsys.readouterr().err


def test_cli_add_duplicate_route_exits_1(capsys: pytest.CaptureFixture[str], cfg_path: Path) -> None:
    rc = _run_cli(
        [
            "federation", "recipient", "add", "b", "age1x",
            "--route", "email~b@x.org", "--route", "email~b@x.org",
        ],
        cfg_path, capsys,
    )
    assert rc == 1
    assert "error" in capsys.readouterr().err


def test_cli_peer_subcommand_is_removed(capsys: pytest.CaptureFixture[str]) -> None:
    """T-118: the retired ``peer`` subcommands are gone (usage error → 2)."""
    with pytest.raises(SystemExit) as e:
        cli_main(["--config", "/nonexistent/x", "federation", "peer", "list"])
    assert e.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_cli_help_runs() -> None:
    with pytest.raises(SystemExit) as e:
        cli_main(["--help"])
    assert e.value.code == 0
