# Federation — Implementation Notes

> **Concept source of truth:** [iowap-docs → federation/concept.md](https://github.com/iowap-org/iowap-docs/blob/main/federation/concept.md)
> (readable live at any relay: `/relay/v2/docs/federation-concept`).
>
> **Implementation status (canonical: "V1 implemented — forward path, pairing-gated handshake, envelope v2 (secretstream hybrid), sync and async result returns, grants and bilateral fair-use"):** the V1 set is
> implemented in this repo (`federation/` package, test suite in
> `tests/`); the section-by-section status table lives further below.
> Pending: rollout decision (envelope_v2_only cut-over) and key management (rotation/compromise handling).
> Framework-internal APIs for developing against the node framework:
> [framework-ref.md](framework-ref.md).

## Implementation status

| Area | State |
|---|---|
| Transport wrapper (Inbox/Outbox, transport-agnostic) | implemented |
| Task forward/export path | implemented |
| Return path — sync (reply envelope in inbox completes the claimed stage) | implemented (T-110) |
| Return path — async result leg (`GET /fed/v1/results/{id}` polling) | **implemented (T-249)** — results travel as **their own message** over the same sealed channel (envelope `type: "result"`, fresh `message_id` = the dedupe key); the receiving node picks them up **whenever they arrive**: a resolvable correlation completes the stage (the sync path, T-110 — unchanged), a result arriving with **no open stage** is **persisted** into the node-level `state.db` (`results` table, never a silent drop, `RESULT_PERSISTED` logged) and becomes pollable via the real `GET /fed/v1/results/{id}` (200 with the correlation fields + the full plaintext envelope — by the result's own `message_id` or, fallback, the originator's stage id; 404 unknown; 501 only when no store is wired). The executor side writes the return leg at `_write_result_file` (same manifest gate, same D-09 size terminal, same v2 seal-at-write-point, no correlation of its own) |
| End-to-end encryption on the fed channel | **v2 implemented (T-111, PyNaCl secretstream hybrid per DEC 2026-12-12)** — every envelope is sealed at the Outbox write point (the file on disk is sealed BEFORE the transport touches it): ephemeral sender key per message → `crypto_box_beforenm` stream key (per-message ephemeral keys + the secretstream frame, NOT a ratchet — the PFS limit: a static-key compromise still opens previously recorded traffic, which is what the pending key-rotation items cover, S1/S2), 64-KiB `crypto_secretstream` chunk frames with the clear meta as AD + a `TAG_FINAL` final frame (truncation detection), and an Ed25519-detached signature over the meta (+ ciphertext digest). The clear meta carries `v:2`, `message_id`, `created_at`, `sender_fp` (the sender's Ed25519 fingerprint) and `route` (the transport resolves it). Legacy v1 envelopes (`crypto_box`, static keys) are dual-read with a warning until the mesh is v2-only (`federation.envelope_v2_only`); the plaintext fallback is CLOSED on listeners with a seal handle configured (only the handshake hello rides plaintext, W2) |
| Route addressing (`<transport>~<recipient>`) + recipients model | implemented (T-109/T-118; legacy `peers:` dual-read with warning) |
| Transport self-registration + manifest `max_task_bytes` gate | implemented (T-109; gate before routing, oversize terminal — T-118) |
| Durable reply correlation (survives restart) | implemented (T-110) |
| Pairing handshake (hello → dashboard approve → key pinning) | **implemented (T-113)** — hello per transport × partner (cluster id + fingerprint), approve in the relay dashboard via the heartbeat (`pairings` request field → `pairing_decisions` response field), keys pinned fingerprint-checked **only after approval**; second channel with the same fingerprint = attach (same identity, no second budget), foreign fingerprint = spoof alarm (reject + log, no pin). Store: `pairings` table in the node-level `~/.relay/federation/state.db`. **Sign-key nachtrag (T-252)** — the hello's key offer block also carries the sender's Ed25519 verify key (`sign_public_key` base64) with its fingerprint (`sign_fingerprint` = `SHA256(verify pk)[:8].hex`, the `sender_fp` form); BOTH keys are pinned fingerprint-checked on approval (a stored sign key that does not hash is refused: `PAIRING_SIGN_PIN_FAILED`), a foreign sign key under a known identity is a spoof alarm (same logic as the identity key), and an `envelope_v2_only` mesh can now ascend entirely from the handshake: the pinned sign key wins over the configured `sign_public_key` (no pin = config fallback, `PAIRING_SIGN_UNPINNED` warning; pre-T-252 pairings rows migrate unpinned) — no manual key copy left |
| Capability-exchange heartbeat (fed channel, encrypted, per interval) | **implemented (T-114)** — envelope type `exchange` on the same outbox/listener/inbox pipeline as the tasks, sealed by the route's recipient crypto (no crypto → the send is skipped, there is no plaintext exchange leg); sender: one exchange per recipient per interval (per-recipient `exchange_interval` override, default 60 s) carrying `payload.cluster_id` / `payload.offers` (the `federation.offer` entries with `fed: true`, verbatim) / `payload.subscriptions` (open subscription requests) / `payload.routes` (every route toward the receiver); a multi-transport recipient is ONE exchange with all its routes. Receiver: content-hash dedupe in the node-level `state.db` (`exchanges` table) + per-(cluster, capability) `remote_offers` / `remote_subscriptions` replace-mode rows — identical content is applied exactly once, whichever transport or replay delivers it |
| Capability namespacing | **implemented (T-117)** — imported caps are addressed `federation:<cluster-id>:<capability>` verbatim, case-sensitively (`federation/namespace.py`; helpers re-exported from `federation.exchange`); read rule: without prefix = locally, with prefix = exactly one cluster — no shadowing; `schema_hash` is **pinned against at import** (`capability_pins` table in the node-level `state.db`, via `ExchangeManager.process_exchange`'s import gate) — drift invalidates ONLY the instance (cluster + capability) until the pinned form returns, and a task envelope whose `schema_hash` disagrees with the pin is rejected by the listener (409, read-only compare); the heartbeat reports every non-drifted instance to the relay as claimable under its namespaced name, and a claimed `federation:<cluster>:<cap>` routes to that cluster's registered route — the forward envelope names the remote's verbatim capability (the namespace is the importer's local view) |
| Enforcement of E2EE across all peers | **implemented (T-111)** — a listener with a seal handle configured rejects plaintext task messages (400; only the `handshake` hello rides plaintext, W2); legacy v1 envelopes are dual-read with `ENVELOPE_V1_DUAL_READ` warnings and rejected under `federation.envelope_v2_only: true` (the cut-over switch) |
| Grants + bilateral fair-use | **implemented (T-116/T-119/T-120/T-121)** — the grant rides as **fields of the capability description** (`offer[]` entries: `target_cluster` plus the limit axes `max_rate_per_min` / `max_daily` / `max_parallel`, verbatim through the exchange mirror — no separate grant model, T-243 reads the same names); **Grant-Key = (cluster, capability)** — a transport change never opens a second budget; the budget is a **credit budget per (cluster, capability, window)** persisted in the node-level `state.db` (`fairuse_counters`: `day:<date>` = the hard daily budget → reject, `rate:<minute>` = the pacing limit → the demand waits in the bounded queue with a Frist — capacity overflow or Frist expiry is a structured reject, never a silent drop; the loose per-day JSON files are gone); a **strict grant that does not name this cluster** leaves the instance un-claimable (usage blocked with `GRANT_MISSING`, the catalog mirror itself stays verbatim); entries without grant fields stay legacy-compat (default limits, warned); **enforcement is ON by default** (`federation.fairuse` config: `enforce` / `queue_seconds` / `queue_capacity`; the old default-off is retired with a `FAIRUSE_DEFAULT_ON` warning); **both nodes enforce** — the consuming node gates the outbound claim from the mirrored grant (`_claim_grant_view`), the offering node re-enforces its declared grant on inbound tasks (`_inbound_fairuse_gate`, the limit-drift mirror: hold + re-try per sweep) |
| Tail-heartbeat mirror fields (fed series round-trip) | **implemented (T-251, Fed W9)** — the tail heartbeat (thread 1) carries the **`fed_external[]` mirror** (the remote capability catalog the exchange ingested, grouped per cluster as `{cluster_id, label, capabilities[] verbatim (offer/subscription + updated_at), pairing?}` — replace-mode like `forward_slots`: the FULL list rides, an empty catalog rides as explicit clear, and without a wired exchange the field is omitted) **plus the T-243 grant declaration** (`fed_limits` / `fed_target_cluster` riding our own grant-bearing `fed: true` offer rows as flat dict fields — axes declared at ≥ 1, a `0` axis is unlimited per W6 and never declared; a limit-only entry without a target is warned, not declared, T-243 needs both fields together). The **response's `fed_limits` echo** (T-243d: `{"set_hash": "sha256:<hex>", "exposures": [...]}`) is processed every beat: each exposure is applied at its grant key on the fair-use registry (enforcement path, budget continuity on rebuild) and a changed `set_hash` is the **T-120 limit-drift** signal (`FED_LIMITS_APPLIED` / `FED_LIMITS_DRIFT` / `FED_LIMITS_CLEAR` logged, drifts + echoed hash mirrored into the status file next to the `fed_external` send counter). Both mirror fields ride the signature-adaptive ladder (`fed_external` dropped before `pairings` — a pre-T-244 relay client keeps a working heartbeat) |

The status table above mirrors the project board —
`~/.hermes/projects/iowap-federation/TASKS.md` (Hermes project board, not
part of this repo); update both together.

## Heartbeat-reported configuration (inventory)

A configuration change needs reporting to the server only when it changes
something the relay must know. This section is the current state of that
boundary — the node tail is what the relay sees, the worker part stays
local. It is the boundary a federation node extends.

**Reported today (node tail)** — built in
`iowap-node/nodes/common/relay_client.py` (`_build_heartbeat_payload`),
accepted by `POST /relay/v2/discovery/worker-heartbeat`
(`iowap-server/api/v2/discovery.py` `discovery_worker_heartbeat`) in **replace mode**
(`replace_capabilities=True`):

| Field | Source | Server-side effect |
|---|---|---|
| `status` | active profile (`node_config.py` `load_active_status`) | `busy`/`idle`/`online`; drives the auto-busy logic |
| `available`, `load`, `load_source`, `load_cap` | measured / config | `load_source` names the rung of the load chain (cgroup2/cgroup/loadavg) so the dashboard can tell measurements apart |
| `queue_depth` | in-flight map | sum over advertised capabilities |
| `capabilities[]` | active profile | `name`, `version`, `available` (derived from `max_parallel` inside `_build_heartbeat_payload`), plus `type`, `description`, `input_schema`, `upload_modes`, `result_path_hints` |
| `node_name`, `description` | meta file | surfaced via `node list` / `node info` |
| `forward_slots` | node.yaml (`node_config.py` `load_forward_slots`) | node-declared slots; server replaces its declaration rows (`iowap-server/core/forward.py` `replace_forward_slots`) |

The per-capability metadata is forwarded so the server can populate
the `node_capabilities` table (schema in `iowap-server/core/db.py`) and resolve
`capability_details` on claim/task-view without an extra discovery
round-trip.

**Declared locally and deliberately not reported (worker part)** — the
profile schema allows these keys (`node_config.py` `validate_with_schema`), the heartbeat
builder does not send them:

| Field | Why it stays local |
|---|---|
| `handler` | the executable path is meaningless to the server — it never runs the handler |
| `timeout` | execution detail of the worker part |
| `max_parallel` | the server learns the *result* via `available`; the local ceiling stays local |
| `auto_publish` | a local publishing decision, applied before the heartbeat (`_build_heartbeat_payload` skips the capability entirely) |
| `claimable` | a local routing hint |
| `config` | arbitrary worker-part configuration; may contain local paths and secrets |

**What a federation node adds on top** (T-113 shipped the pairing side,
2026-12-13; T-114 added the node↔node capability exchange, which travels
**inside** the fed channel's envelopes and never crosses this boundary — the
relay stays clueless by construction; the fed-side grants are implemented
(T-116: `offer[]` grant fields + the budget/queue machinery), the
relay-side `fed_grants[]` bookkeeping stays planned — T-240):

| Field | Source | Purpose |
|---|---|---|
| `recipients[]` / routes | `federation.recipients` in node.yaml (T-118 migration) | which recipients the node can address, over which transport |
| exposed capabilities | `offer[].fed: true` | which of the node's own capabilities may leave via federation |
| open subscription requests | received over the fed channel | which remote capabilities the node wants to import |
| **`pairings[]` (request)** | the pairing gate (T-113): `federation.pairing` mirror | pending pairing requests — one per Hello (Transport × Partner) — as `{transport, cluster_id, fingerprint, route, state, requested_at}`; **never key material** (the relay does not hold or exchange keys) |
| **`pairing_decisions[]` (response)** | the relay operator's decision (server rows T-242/T-244) | `{cluster_id, fingerprint, decision: approved\|denied, transport?}` echoed per pending mirror entry; on `approved` the node pins the offered key (fingerprint-checked) and completes the handshake |
| **`fed_external[]` (request, T-251/T-244)** | the capability exchange's mirror of the remote catalog (`remote_offers`/`remote_subscriptions`, verbatim) + the pairing's lifecycle state | grouped per cluster: `{cluster_id, label, capabilities[] = {cluster_id, capability, offer\|subscription (verbatim), updated_at}, pairing? = {transport, cluster_id, fingerprint, route, state, requested_at}}` — replace-mode into the relay's `fed_external_clusters` (the FULL list, an empty catalog is an explicit clear, omitted without a wired exchange); the decided pairing state re-mirrors (the decision echo stops by itself) |
| **`fed_limits` + `fed_target_cluster` (request, T-251/T-243b)** | the node's own grant-bearing `fed: true` offer rows (W6 fields) | flat dict fields riding the same-named capabilities row: `fed_limits` = the axes at ≥ 1 (a `0` axis is unlimited per W6, never declared), `fed_target_cluster` = the consuming cluster; the relay derives its `fed_exposures` (T-243, `forward_slots`-precedent replace mode) |
| **`fed_limits` (response, T-251/T-243d)** | the relay operator's confirmed limit set | `{"set_hash": "sha256:<hex>", "exposures": [{capability, fed_target_cluster, limits}]}` — the set this node must enforce; applied at the grant keys on the fair-use registry (budget continuity), a changed `set_hash` is the T-120 limit-drift signal (omitted by pre-W8 relays = no-op) |

The pairing mirror rides the heartbeat as an optional `pairings` kwarg;
a relay client with the pre-T-113 `heartbeat(caps, in_flight)` signature
still works (the mirror is dropped and retried next cycle — pending
requests stay pending until a `pairing_decisions` response arrives).

**Prerequisite (satisfied):** namespacing of imported capabilities
(`federation:<cluster-id>:<capability>`) is **implemented (T-117)** —
imported instances are distinct names from local caps of the same suffix,
pinned against their `schema_hash` at import, and reported as claimable
only while the pinned form holds.


## Security posture (2026-12-13)

All findings of the external review (GitHub issue [#4](https://github.com/iowap-org/iowap-federation/issues/4)) are fixed with reproduction-first tests (`tests/test_listener_security.py`, 47 tests); three-gate verified, full stack 624 passing.

| Topic | Behavior |
|---|---|
| message IDs | charset-restricted (`[A-Za-z0-9_][A-Za-z0-9._-]{0,127}`) + `resolve()` containment on every endpoint |
| Replay | freshness window (48 h default, `max_message_age_seconds`) + durable `replay_seen` table (30 d TTL) in the node-level state.db |
| Peer authorization | token→peer binding, results/ack scoped per peer; the envelope's claimed peer is cross-checked against the **verified** sender fingerprint (`PAIRING_IDENTITY_MISMATCH`) |
| In-box capacity | rotation only sheds files older than the grace window (600 s); otherwise `429 Retry-After` |
| Request size | hard body cap (64 MiB default) with Content-Length precheck |
| Write failures | replay slot released + `503` — retry stays possible |
| Pairing | in v2-only meshes a hello without a verifiable sign offer does not attach (`PAIRING_SIGN_REQUIRED`); migration fallback opt-in |
| Startup | fail-closed without crypto handles when peering is configured (escape hatch: `allow_plaintext_legacy`) |
| Transport | plaintext `http://` warns loudly; token comparison constant-time |

Operational remainders (tracked, non-blocking): per-IP rate limiting, key management S1/S2.
