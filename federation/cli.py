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
from collections.abc import Sequence
from pathlib import Path
from typing import Any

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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    mgr = RecipientManager(path=args.config)
    handler = args.handler
    try:
        return handler(args, mgr)
    except RecipientError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
