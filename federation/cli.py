"""``fed-cli`` — argparse-based CLI for the Federation Node (T-097/T-118).

Subcommands
-----------
``fed-cli federation recipient add <id> <age-recipient> --route R [--route …] [--http-token T]``
    Add a recipient to ``node.yaml``. The route is
    ``<transport>~<recipient>`` (e.g. ``email~peter@example.org``);
    repeat ``--route`` for several transports. ``<age-recipient>`` is the
    recipient's public key — use ``-`` to add a key-less (plaintext) recipient
    until the handshake pins a key (T-113).

``fed-cli federation recipient remove <id>``
    Remove a recipient.

``fed-cli federation recipient list``
    List configured recipients (their routes). **Wrapper tokens are never
    printed** — ``http_token`` shows as ``<redacted>``.

The default config path is ``~/.relay/node.yaml`` (overridable via
``--config``). Exit codes: 0 success, 1 recoverable error
(duplicate/unknown recipient, bad input), 2 argparse usage error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Sequence

from federation.recipients import (
    RecipientError,
    RecipientExistsError,
    RecipientManager,
    RecipientNotFoundError,
    redact,
)


def _format_record(rec: dict[str, Any]) -> str:
    """Format a single recipient record for human display (token redacted)."""
    r = redact(rec)
    parts = [f"id={r.get('id', '?')}"]
    routes = r.get("routes") or []
    if routes:
        parts.append("routes=" + ",".join(str(x) for x in routes))
    age = r.get("age_recipient")
    if age:
        parts.append(f"key={str(age)[:8]}…")
    else:
        parts.append("key=-")
    if "http_token" in r:
        parts.append(f"http_token={r['http_token']}")
    return "  " + "  ".join(parts)


def _cmd_recipient_add(args: argparse.Namespace, mgr: RecipientManager) -> int:
    age_recipient = args.age_recipient
    if age_recipient == "-":
        age_recipient = None
    try:
        rec = mgr.add(
            id=args.id,
            age_recipient=age_recipient,
            routes=args.route or [],
            http_token=args.http_token,
        )
    except (RecipientExistsError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"added recipient {rec['id']!r} routes={rec.get('routes', [])}")
    return 0


def _cmd_recipient_remove(args: argparse.Namespace, mgr: RecipientManager) -> int:
    try:
        rec = mgr.remove(args.id)
    except RecipientNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"removed recipient {rec['id']!r}")
    return 0


def _cmd_recipient_list(args: argparse.Namespace, mgr: RecipientManager) -> int:
    recipients = mgr.list()
    if not recipients:
        print("no recipients configured")
        return 0
    print(f"{len(recipients)} recipient(s):")
    for rec in recipients:
        print(_format_record(rec))
    return 0


# -- transitional peer handlers (T-118 dual-read window) --------------------


def _cmd_peer_add(args: argparse.Namespace, mgr: Any) -> int:
    from federation.peers import PeerExistsError

    pubkey = args.pubkey
    if pubkey == "-":
        pubkey = None
    try:
        rec = mgr.add(id=args.id, endpoint=args.endpoint, token=args.token, pubkey=pubkey)
    except (PeerExistsError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"added peer {rec['id']!r} -> {rec['endpoint']}")
    return 0


def _cmd_peer_remove(args: argparse.Namespace, mgr: Any) -> int:
    from federation.peers import PeerNotFoundError

    try:
        rec = mgr.remove(args.id)
    except PeerNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"removed peer {rec['id']!r}")
    return 0


def _cmd_peer_list(args: argparse.Namespace, mgr: Any) -> int:
    from federation.peers import redact as peer_redact

    peers = mgr.list()
    if not peers:
        print("no peers configured")
        return 0
    print(f"{len(peers)} peer(s):")
    for r in peers:
        rec = peer_redact(r)
        parts = [f"id={rec.get('id', '?')}", f"endpoint={rec.get('endpoint', '?')}"]
        if rec.get("peer_public_key"):
            pk = str(rec["peer_public_key"])
            parts.append(f"pubkey={pk[:8]}…" if len(pk) > 8 else f"pubkey={pk}")
        parts.append(f"active={rec.get('active', False)}")
        print("  " + "  ".join(parts))
    return 0


def _cmd_peer_connect(args: argparse.Namespace, mgr: Any) -> int:
    from federation.peers import PeerNotFoundError

    try:
        rec = mgr.connect(args.id)
    except PeerNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"connected peer {rec['id']!r}")
    print("  " + f"id={rec['id']} endpoint={rec['endpoint']} active={rec.get('active', False)}")
    return 0


def _cmd_peer_disconnect(args: argparse.Namespace, mgr: Any) -> int:
    from federation.peers import PeerNotFoundError

    try:
        rec = mgr.disconnect(args.id)
    except PeerNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"disconnected peer {rec['id']!r}")
    print("  " + f"id={rec['id']} endpoint={rec['endpoint']} active={rec.get('active', False)}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fed-cli",
        description="Federation Node CLI — manage recipients and the daemon.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="path to node.yaml (default: ~/.relay/node.yaml)",
    )

    sub = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    fed = sub.add_parser("federation", help="federation-related subcommands")
    fed_sub = fed.add_subparsers(dest="fed_command", required=True, metavar="<fed-command>")

    recipient = fed_sub.add_parser("recipient", help="manage federation recipients")
    recipient_sub = recipient.add_subparsers(
        dest="recipient_command", required=True, metavar="<recipient-command>"
    )

    rc_add = recipient_sub.add_parser("add", help="add a recipient")
    rc_add.add_argument("id", help="recipient id (e.g. fed-b, ronny)")
    rc_add.add_argument(
        "age_recipient",
        help="recipient's public key (use '-' to leave unset until the handshake)",
    )
    rc_add.add_argument(
        "--route",
        action="append",
        default=[],
        help="route as '<transport>~<recipient>' (repeatable)",
    )
    rc_add.add_argument(
        "--http-token",
        dest="http_token",
        default=None,
        help="bearer token the HTTP wrapper presents for this recipient's http~ routes",
    )
    rc_add.set_defaults(handler=_cmd_recipient_add)

    rc_rm = recipient_sub.add_parser("remove", help="remove a recipient")
    rc_rm.add_argument("id", help="recipient id to remove")
    rc_rm.set_defaults(handler=_cmd_recipient_remove)

    rc_ls = recipient_sub.add_parser("list", help="list configured recipients")
    rc_ls.set_defaults(handler=_cmd_recipient_list)

    # -- transitional (T-118 dual-read window): peer management dies with
    #    the peer model; kept only while pre-migration tests run. ------------
    peer = fed_sub.add_parser("peer", help="RETIRED: manage federation peers (T-097)")
    peer_sub = peer.add_subparsers(dest="peer_command", required=True, metavar="<peer-command>")

    p_add = peer_sub.add_parser("add", help="add a peer")
    p_add.add_argument("id", help="peer id (e.g. fed-b)")
    p_add.add_argument("endpoint", help="peer listener URL (e.g. https://fed-b:8791)")
    p_add.add_argument("token", help="bearer token the peer uses to reach us")
    p_add.add_argument(
        "pubkey",
        help="peer's X25519 public key (use '-' to leave unset until E2EE)",
    )
    p_add.set_defaults(handler=_cmd_peer_add)

    p_rm = peer_sub.add_parser("remove", help="remove a peer")
    p_rm.add_argument("id", help="peer id to remove")
    p_rm.set_defaults(handler=_cmd_peer_remove)

    p_ls = peer_sub.add_parser("list", help="list configured peers (tokens redacted)")
    p_ls.set_defaults(handler=_cmd_peer_list)

    p_conn = peer_sub.add_parser("connect", help="mark a peer as active")
    p_conn.add_argument("id", help="peer id to activate")
    p_conn.set_defaults(handler=_cmd_peer_connect)

    p_disc = peer_sub.add_parser("disconnect", help="mark a peer as inactive")
    p_disc.add_argument("id", help="peer id to deactivate")
    p_disc.set_defaults(handler=_cmd_peer_disconnect)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.fed_command == "peer":  # transitional; removed with the peer model
        from federation.peers import (
            PeerError,
            PeerManager,
        )

        mgr = PeerManager(path=args.config)
        try:
            return args.handler(args, mgr)
        except PeerError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
    mgr = RecipientManager(path=args.config)
    handler = args.handler
    try:
        return handler(args, mgr)
    except RecipientError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
