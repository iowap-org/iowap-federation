# iowap-federation

**IOWAP Federation Node — bridge capabilities between relays**

A specialized IOWAP node that lets one relay use another relay's capabilities
without the relays ever knowing each other exist. Built on the Inbox/Outbox
message pattern with message-layer end-to-end encryption.

> **Status:** V1 implemented — forward path, pairing-gated handshake, envelope v2 (secretstream hybrid), sync and async result returns, grants and bilateral fair-use (canonical
> string — keep verbatim across repos). The whole V1 set is wired
> end-to-end on this branch; Pending: rollout decision (envelope_v2_only cut-over) and key management (rotation/compromise handling). Dashboard-driven subscription
> management lives on the server board (implemented there).
> See [docs/federation.md](docs/federation.md) → "Implementation status".

## What it does

A Federation Node heartbeats `federation` as its only capability. Tasks for
forwarded capabilities are claimed by the node, written as encrypted
envelopes to a per-peer `outbox/`, delivered over HTTPS to the remote
Federation Node's listener (`POST /fed/v1/inbox`), and re-submitted there as
ordinary tasks into the remote relay. Results come back the same way — a
`reply` envelope in the local `inbox/` completes the originally claimed stage.

```
┌── Relay A ────────────┐     ═══ Federation channel ═══     ┌── Relay B ────────────┐
│                       │         (nodes only,               │                       │
│  Worker Nodes         │          relays never meet)        │  Worker Nodes         │
│  ┌─────────────────┐  │                                    │  ┌─────────────────┐  │
│  │ Relay A ↔ Fed A │  │        Fed A ◄══════► Fed B        │  │ Relay B ↔ Fed B │  │
│  └─────────────────┘  │       (only nodes talk)            │  └─────────────────┘  │
└───────────────────────┘                                    └───────────────────────┘
```

## Key properties

- **No relay code changes** — Federation is pure node code
- **Federation is a capability** — the node heartbeats `federation`, nothing else
- **Transport-agnostic node** — the node only reads/writes inbox/outbox files.
  A transport registers itself with `registry/<name>.yaml` and declares its task
  size limit (`max_task_bytes`); messages are addressed as
  `<transport>~<recipient>` (e.g. `imsg~ronny.pietschke@icloud.com`).
- **Swappable transport** — HTTP (V1), E-Mail, P2P via factory
- **E2EE v2 on the message layer** — PyNaCl secretstream hybrid (decision recorded 2026-12-12): every envelope is sealed at the Outbox write point
  (the file on disk is sealed BEFORE the transport touches it); per-message
  ephemeral keys → `crypto_box_beforenm` stream key, 64-KiB
  `crypto_secretstream` frames with the clear meta as AD + `TAG_FINAL`
  truncation detection, Ed25519-detached signature over the meta. The
  per-message ephemeral seal + secretstream frame is **not a ratchet** — the
  PFS limit: a static-key compromise still opens previously recorded traffic,
  which is what the pending key-rotation items cover.
  Legacy v1 envelopes (`crypto_box`, static keys) are dual-read with a
  warning until `federation.envelope_v2_only`. The plaintext fallback is
  **closed** on listeners with a seal handle configured (only the handshake
  hello rides plaintext); `http://` routes are denied without
  explicit opt-in.
- **At-least-once delivery** — idempotent processing (dedupe on `message_id`),
  exponential backoff with full jitter
- **Fair use + grants** — a credit budget per (cluster, capability, window)
  in `state.db` (`max_parallel` / `max_daily` / `max_rate_per_min`);
  grants ride as fields of the capability description (`target_cluster` +
  the limit axes), enforced on BOTH fed nodes — over the
  minute rate the demand queues with a Frist, the daily budget rejects;
  relay-confirmed (`fed_limits`) grants beat node.yaml and
  `max_parallel` is enforced inbound with an in-flight reservation
- **SQLite metadata index** — `state.db` + hash-partitioned payload files
- **One hop** — the node forwards directly to the target, no chain

## Install & run

```bash
python -m venv .venv && .venv/bin/pip install -e .
# the daemon talks to a local relay; the framework is imported from iowap-node
.venv/bin/pip install -e ../iowap-node
```

Configure recipients in `~/.relay/node.yaml` (or manage them with the CLI):

```bash
fed-cli federation recipient add fed-b <age-recipient> --route http~https://fed-b:8791 --http-token fed_t_...
fed-cli federation recipient list
```

```yaml
# ~/.relay/node.yaml (Fed A) — minimal federation section
federation:
  recipients:
    - id: "fed-b"
      age_recipient: "..."        # Fed B's X25519 public key (pinned by the handshake)
      routes:
        - "http~https://fed-b:8791"  # <transport>~<recipient>: an http route target is the endpoint
      http_token: "fed_t_..."     # bearer token A presents on this recipient's http~ routes
  listener_token: "fed_t_..."     # what peers must present to our listener
  offer:                          # capabilities we expose to peers
    - name: image.gen
      claimable: true
```

Legacy `peers:` entries keep loading (dual-read) and are migrated into
recipients with a warning; new configs use `recipients:`.

Run the two processes:

```bash
federation-daemon                # claim/forward/complete loop + sync cycle
uvicorn federation.listener:create_app_from_config_file --factory --port 8791
```

Both ends are symmetric: each site runs a relay server, a federation daemon,
and the same P2P listener.

## Package structure

```
federation/
├── federation_node.py    # daemon: heartbeat, claim → forward, inbox → complete
├── transport.py          # Transport protocol + create_transport() factory
├── transports/http_transport.py  # HTTP backend
├── listener.py           # FastAPI P2P listener: /fed/v1/{inbox,discover,ack,results}
├── envelope.py           # v2 seal ⇄ plaintext meta: Outbox-seal, secretstream frames
├── crypto.py             # PyNaCl secretstream hybrid + fingerprints + size guards
├── lifecycle.py          # MessageState machine, ReplayGuard, RetryPolicy
├── ack.py                # SenderAck / ReceiverAck ledgers
├── index.py              # MetadataIndex (state.db) + archive/prune
├── fairuse.py            # FairUse: credit budget per (cluster, cap, window) + grants + Frist queue
├── recipients.py         # recipients + routes in node.yaml
├── routing.py            # routes: `<transport>~<recipient>`
├── manifest.py           # transport manifest: presence = registered, max_task_bytes
├── registry.py           # transport registry: self-registration + dir tree
├── cli.py                # fed-cli (recipient management)
└── paths.py              # ~/.relay/federation/<remote>/{inbox,outbox,...}
```

The node is transport-agnostic — it only reads/writes JSON files in
`inbox/`/`outbox/`. The `Transport` wrapper is the only network component.

## Design

The full design document lives in **[docs/federation.md](docs/federation.md)**.

## Security posture

Three external review rounds are fully addressed on `main` — each wave as TDD
commits with a gate verdict bound to the reviewed head:

| Round | Scope | Findings | Gate |
|-------|-------|----------|------|
| Issue #4 | the ten-finding hardening wave (traversal, envelope freshness + durable replay guard, peer binding, rotation grace, body cap + rollback, pairing sign gate, fail-closed crypto, relocation of receiver handles/http-opt-in/dedup, plaintext warning, constant-time tokens) | 10 (3 high) | Gate 3: PASS |
| Issue #5 | Copilot round 2 — A1–A5 (routed pulls, index schema gate, sender_fp wiring, shared-drain v2, plaintext-gate-by-config), B1–B5 (expose∩grant admission, max_parallel reservation, policy rebuild, relay-confirmed grants, queue sweep), C1 (+fix: self-resolution), D1–D3 (catalog attribution, atomic replay guard, 0600 files), E1 (offset traversal — O(n) unseal), E2 (receiver-handle recheck) | 21 | Gate 4: PASS (12/12) |
| Issue #6 | Round 3 — the remaining findings (attached-only identity binding, shed-marker sparing, real-write-only result returns, PFS-limit wording) | 7 remaining + docs claim | Gate 5: PASS (8/8) |

Pending (owner decision, not code): `envelope_v2_only` cut-over and key
rotation/compromise handling.

## Status

| Phase | Scope | Tasks | Status |
|-------|-------|-------|--------|
| 22 | Federation V1 (HTTP, pairwise) | core + sync return; the full roadmap wave set | **implemented — wired end-to-end on `main`** (forward path, E2EE envelope v2: PyNaCl secretstream hybrid, sealed at the Outbox write point, legacy v1 dual-read, plaintext fallback closed; sync return, durable correlation, recipient address model, pairing handshake, capability exchange, namespacing + schema-hash pinning, grants + bilateral fair-use, async return leg, tail-heartbeat mirror fields, handshake sign keys; security rounds issues #4/#5/#6 all addressed, Gates 3/4/5 PASS). Pending: `envelope_v2_only` cut-over + key rotation — owner decision |
| 23 | P2P discovery | — | later |
| 24 | Channel model / gateway | — | later |

## License

MIT — see [LICENSE](LICENSE).
