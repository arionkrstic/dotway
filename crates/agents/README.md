# Dot Way local adapters

Rust adapter library. See ../cloud/README.md for the production host and stdio CLI. No listener, account access, shell, credential store or
automatic forwarding. The parent supplies trusted bindings, approvals, transport
and a durable ledger. Never construct an approval from wire parameters.

## Subprocess ACP v1 client

- Build a [Binding] with owner ID, approved agent ID and exact absolute UTF-8
  workspace path. Use a distinct agent ID for each profile. Supply [Approved]
  with a trusted absolute executable (Windows: .exe), fixed arguments, exact
  loadable session IDs and [Permissions] (all false by default). Resolve paths
  and verify executable identity at approval. This is not an OS sandbox.
- [Client::spawn] takes the approval, a borrowed Sync [Ledger] and per-call timeout
  (positive, at most one day). It requires `launch`, clears the environment,
  restores selected OS, home, temporary and XDG paths, discards stderr and
  negotiates ACP v1. Use on a blocking worker. Drop kills
  and waits for the direct child. Drop on revocation or shutdown.
- `Client::list` and `catalog(false)` require `list` and an object at
  `agentCapabilities.sessionCapabilities.list`. Both follow cursors (at most
  32 pages and 4,096 exact-`cwd` matches). `list` returns IDs; `catalog` also
  returns `title` and `updatedAt`. Neither expands the load allowlist.
  Reserve `catalog(true)` for trusted workspace-history policy: with `load`
  and `history` it adds **all** matching IDs after pagination completes.
- [Client::load] requires load, history, allowlist membership and `loadSession: true`;
  returns ordered text chunks (user and agent, without role attribution).
  [Client::new_session] requires create. Only a successful load or new on this
  connection admits a session for prompting. New sessions also join the
  connection's loadable set; load and history are still mandatory for replay.
  [Client::spawn_owned] accepts an Arc ledger and atomic shutdown flag for
  long-lived host connections.
- [Client::prompt] takes session, stable request ID and text (up to 64 KiB).
  It requires send and reserves a key before queueing, **not** on acknowledgement.
  [Client::prompt_with_files] checks negotiated image or embedded-context support. Never resolve resource links or substitute a file path.
  One turn at a time. [Client::finish] returns agent text chunks, inline files and stop reason.
  ACP v1 session/cancel is a core notification, not an optional capability:
  [Client::cancel] additionally requires explicit cancel permission and an
  active turn. Finish after cancel or use [Client::finish_cancellable] with
  an atomic flag. Only the agent's final stop reason confirms cancellation.
  Timeouts and receive failures close the connection. Permission requests
  always get cancelled; filesystem, terminal and other RPCs are unavailable.

### Cloud host policy

Tool discovery is not authorization. The host checks `agents:act`, Dot access
and profile policy at dispatch. By default `agent_list`, `agent_session` (exact ID) and `agent_find` filter
workspace results to configured or profile-created sessions. With explicit
workspace history plus `list`, `load` and `history`, `agent_read` and
`agent_search` can also load other IDs after verifying workspace membership.
This exception does not authorize `agent_send`. For an approved send, the host
calls `ensure_loaded` before prompting; restoring a session requires the same
checks as `load` and discards replay chunks rather than returning them as a reply.

## Local servers

Use [Server::stdio] on a dedicated process's stdin/stdout, or [Server::serve]
with injected buffered input and output. Pass a [Dot] and [Ledger] implementation.
One server per connection. Newline-delimited JSON-RPC 2.0, 1 MiB for regular frames, up to 36 MiB for attachment frames (25 MiB decoded per message);
malformed JSON or oversized frames terminate the stream. Keep stdout protocol-only.

- [Server::remote_mcp] is the stateless, one-request variant for HTTP
  backends: it is ready without a prior handshake, keeps only the `send` and
  `history` permissions, and never advertises file transfer. The parent still
  binds the fixed [Scope] and implements [Dot] and [Ledger].
- [Server::mcp] binds one trusted [Scope]. After initialize and
  notifications/initialized, tools/list exposes only allowed tools. tools/call
  accepts `message_dot {requestId, text, files?}` (send) or `bridge_history {limit}`
  (history, 1–100) or `bridge_receipt {requestId}` (history). Callers cannot
  override owner, agent, workspace or session. Decode `bridge_history` from
  `content[0].text` as a JSON array of strings. These are bridge records,
  never native Dot history. `bridge_history` and `bridge_receipt` also expose
  `structuredContent.records` and `structuredContent.record`, respectively.
  With history permission, `bridge_search {query, limit?}` filters the last
  100 scoped records case-insensitively. Read `structuredContent.records`
  as for history. A limit of 1–100 keeps the newest matches. With send and
  history permissions, local MCP clients can use `bridge_reopen {requestId}`
  to mark a completed request open without dispatching it again. Pass the
  original client key, not Dot’s `request_id`.
- [Server::acp] binds one workspace. initialize, session/new (create, exact cwd,
  empty mcpServers), session/prompt (send, current session, text plus optional inline images, audio and embedded resources when enabled).
  [Dot::open] supplies a fresh local routing ID, not a new cloud context.
  The final reply is text followed by any file updates, then end_turn. Reuse
  `_meta["dotbridge/requestId"]` on retries; otherwise the JSON-RPC ID encoded
  as JSON is the key. Changing both IDs is a new request. For persistent
  adapters, `dot.list` enables ACP `session/list` (100 per cursor, exact
  optional `cwd`). `dot.load` and `dot.history` enable `session/load` (exact
  `cwd`, empty `mcpServers`), which replays completed user/reply pairs from
  this binding's local ledger before the response, never native Dot history.
  `_dotbridge/resume` requires `load`, `history`,
  exact `cwd` and `sessionId`. `_dotbridge/receipt` and `_dotbridge/history`
  require `history` and the current `sessionId`; supply `requestId` or `limit`
  (1–100), respectively. `Dot::resume` and `Dot::receipt` default to unsupported.
  The facade is synchronous: it cannot interrupt an in-flight
  [Dot::message]. Set transport deadlines; cancellation of dispatched Dot writes
  is not supported.

## Integration contract

[Ledger::claim] must atomically and durably reserve [Key] (binding, session,
direction and request) across restarts or return an error. Keep uncertain
claims; never automatically replay them. Only messages/prompts are claimed,
not reads or session creation. MCP and ACP share the ToDot namespace. The
adapter does not persist results. The parent records admission, progress and
final delivery separately. [Dot] must validate authorization and session
freshness on every operation and return only scoped data or the corresponding
final reply. Never route pushes back into prompts.

### Failure and retry

- Local JSON-RPC `-32001` means already claimed, **not** delivered. After a
  lost reply or transport failure (`-32603`), keep the original request ID.
  For a Dot write, check the scoped receipt if available. A missing receipt
  does not prove the write failed. Never mint a new ID to bypass a claim.
- For `-32002` (session unavailable), verify the binding and resume only an
  authorized session. For `-32003` (not permitted), check grants and protocol
  readiness. `-32601` means unavailable method; `-32602` means invalid parameters.
- Unlike the adapter, the cloud host separately claims `agent_new` by profile
  and `request` before creation. Reusing a claimed pair returns a conflict,
  not a cached session ID.

Run `cargo test --manifest-path crates/agents/Cargo.toml` from the repository
root. The harness-free integration executable re-enters as isolated ACP peers
and tests server streams with synthetic data. Restart checks retain a fake ledger
across adapter instances; they do not verify the parent's disk persistence.
