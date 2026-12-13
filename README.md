# iowap-federation

**IOWAP Federation Node — bridge capabilities between relays**

A specialized IOWAP node that lets one relay use another relay's capabilities
without the relays ever knowing each other exist. Built on the Inbox/Outbox
message pattern with message-layer end-to-end encryption.

> **Status:** V1 forward path implemented; sync return implemented; async
> return leg open (canonical string — keep verbatim across repos; detail:
> "Implementation status" below and in the umbrella board). Not yet wired
> end-to-end: enforcement of E2EE across all peers; dashboard-driven
> subscription management lives on the server board (successor of T-098).
> The **asynchronous result return leg** (results traveling as their own
> message over the same sealed channel; the real `GET /fed/v1/results/{id}`
> polling endpoint) is implemented since T-249. See
> [docs/federation.md](docs/federation.md) → "Implementation status".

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
- **E2EE on the message layer** — `crypto_box` (X25519 + XSalsa20-Poly1305),
  with replay cache, size guards, and ACK-based lifecycle. Enforced when peer
  keys are configured; a listener without crypto config still accepts
  plaintext envelopes — status see [docs/federation.md](docs/federation.md)
- **At-least-once delivery** — idempotent processing (dedupe on `message_id`),
  exponential backoff with full jitter
- **Fair use + grants** — a credit budget per (cluster, capability, window)
  in `state.db` (`max_parallel` / `max_daily` / `max_rate_per_min`, T-121);
  grants ride as fields of the capability description (`target_cluster` +
  the limit axes, T-116/T-120), enforced on BOTH fed nodes — over the
  minute rate the demand queues with a Frist, the daily budget rejects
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
      age_recipient: "..."        # Fed B's X25519 public key (pinned by the handshake, T-113)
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
├── federation_node.py    # daemon: heartbeat, claim → forward, inbox → complete (T-096)
├── transport.py          # Transport protocol + create_transport() factory (T-094)
├── transports/http_transport.py  # HTTP backend (T-095)
├── listener.py           # FastAPI P2P listener: /fed/v1/{inbox,discover,ack,results} (T-095)
├── envelope.py           # plaintext envelope ⇄ sealed ciphertext envelope (T-101)
├── crypto.py             # Crypto (crypto_box wrapper), SizeGuard, fingerprints (T-101)
├── lifecycle.py          # MessageState machine, ReplayGuard, RetryPolicy (T-102)
├── ack.py                # SenderAck / ReceiverAck ledgers (T-102)
├── index.py              # MetadataIndex (state.db) + archive/prune (T-103)
├── fairuse.py            # FairUse: credit budget per (cluster, cap, window) + grants + Frist queue (T-099/T-116/T-119/T-121)
├── recipients.py         # recipients + routes in node.yaml (T-118)
├── routing.py            # routes: `<transport>~<recipient>` (T-109)
├── manifest.py           # transport manifest: presence = registered, max_task_bytes (T-109)
├── registry.py           # transport registry: self-registration + dir tree (T-109)
├── cli.py                # fed-cli (recipient management) (T-097/T-118)
└── paths.py              # ~/.relay/federation/<remote>/{inbox,outbox,...} (T-094)
```

The node is transport-agnostic — it only reads/writes JSON files in
`inbox/`/`outbox/`. The `Transport` wrapper is the only network component.

## Design

The full design document lives in **[docs/federation.md](docs/federation.md)**.

## Status

| Phase | Scope | Tasks | Status |
|-------|-------|-------|--------|
| 22 | Federation V1 (HTTP, pairwise) | T-094–T-105 (core + sync return done); roadmap rows T-108–T-121, T-245–T-252 | 🚧 in progress — forward path, E2EE envelope v2 (T-111: PyNaCl secretstream hybrid, sealed at the Outbox write point, dual-read of legacy v1, plaintext fallback closed), sync return, durable correlation, recipient address model, pairing handshake (T-113), capability exchange (T-114: encrypted interval heartbeat on the fed channel, deduped), namespacing + schema-hash pinning (T-117), grants + bilateral fair-use (T-116/T-119/T-120/T-121: budget in state.db per (cluster, capability, window), transport-change-proof, queue with Frist on drift), async return leg (T-249: results as their own message, orphan results persisted in state.db, `GET /fed/v1/results/{id}` real), tail-heartbeat mirror fields (T-251: `fed_external[]` remote-catalog mirror replace-mode + the T-243 `fed_limits`/`fed_target_cluster` declaration and the response echo applied to the enforcement with T-120 drift detection), handshake sign keys (T-252: the hello carries `sign_public_key`/`sign_fingerprint`, both keys pinned fingerprint-checked, pinned sign key beats the config — a v2-only mesh ascends from the handshake without a manual key copy) done |
| 23 | P2P discovery | T-106 | later |
| 24 | Channel model / gateway | T-107 | later |

## License

MIT — see [LICENSE](LICENSE).
