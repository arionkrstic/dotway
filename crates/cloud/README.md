# dotway-cloud

Single-owner library. Protocol references checked: [dots-bridge](https://github.com/uezo/dots-bridge/tree/main/src/dots_bridge) (bridge.py, mcp.py, auth.py), OpenAI [MCP Events](https://developers.openai.com/plugins/build/mcp-events) and [authentication](https://developers.openai.com/plugins/build/auth). Uses stateless initialize-based Streamable HTTP JSON responses, not MCP 2.0, SSE, replay, DCR, cancellation or upstream's local management API.

## Local checks

From the workspace root with dependencies cached, use `cargo test --offline -p dotway-cloud --test loopback` for the in-process Dot stand-in and synthetic ACP peer, or `cargo test --offline -p dotway-cloud` for the regular suite. Leave `isolated_hermes` ignored: it requires a separate seeded fixture gateway, never a live profile. Use temporary ledgers, synthetic credentials and `tests/common`'s fake transport. No tunnel, registration, real callback or account is needed.

## Integration contract

- Construct `Endpoint::new(https_origin, exact_chatgpt_callback)`. Register `resource()` as the MCP URL. Use a predefined client, URL-safe client ID and random URL-safe secret (at least 32 characters). The host supplies those credentials and a separate persistent random 32-byte ledger key from OS credential storage. Use a private local SQLite path per owner/registration. Changing the registration or key requires a new ledger; no migration yet.
- `Cloud::open(path, Config, Arc<dyn Transport>)`. The blocking approval callback **must** require explicit, time-bounded local owner approval for each pairing attempt; never auto-approve. Keep approval disabled outside pairing. No credentials, webhook objects or message contents in logs. Inject a fixture transport for tests. Only explicitly select `Arc::new(Https)` for consented production use; it makes real network requests (public IPv4 only, TLS, no redirects or proxies).
- `cloud.bind(0).await` binds 127.0.0.1 and returns the address and owned server task. Stop accepting via task abort; already started blocking operations may finish. The parent owns exposure, rate limits, pause and lifecycle. Never expose a management router. OAuth discovery, authorize, token and POST /mcp are the only routes. Check `authorized()` separately from `subscriptions()`; `disconnect()` clears grants and subscriptions. **Omitting `scope` requests all three scopes**, including `agents:act` (`src/http.rs`). For messaging only, explicitly request `events:read messages:reply`. Review `Approval.scopes` and reject unwanted authority.
- Run synchronous calls on blocking workers. Validate owner, agent permissions and a fresh session generation in the host before calling `dispatch(&session, stable_request_key, channel, text)`. One active subscription must match. Retry the same logical request only with the same key. A 2xx means admission, not a reply. Inspect `receipt(&session, key)` after failure. No automatic retries, including transient errors: the local no-uncertain-replay contract takes precedence. A 410 removes the subscription. Resolve uncertain outcomes manually, never by changing the key.
- `receive(&session)` claims progress/final messages only for that origin. Call `close_session` when a binding becomes stale. Independently poll `receive_push(channel)` for owner inbox data, never instructions or automatic dispatch. Claims are durable and at most once: a crash after claim can lose presentation, not replay an action. No native chat history.
- The encrypted snapshot is read in full and rewritten on change. Intended for small pilot ledgers only; no compaction or automatic deletion. Keep the database and key together across restarts; do not roll back to an old snapshot. No live account or external callback testing.

## Remote agent-facing MCP (opt in)

Remote agent access is separate from Dot OAuth and is disabled by default. The
endpoint is `POST /agent/mcp`; `GET /agent/mcp` returns 405. It accepts one
`Authorization: Bearer <43 base64url characters>` value. On the shared relay,
the device prefix is removed before the request reaches this endpoint, so the
cloud sees only the raw 43-character credential.

- `Cloud::set_agent_access(bool)` / `Cloud::agent_access_enabled()` and the
  equivalent `Host` methods (alias `set_remote_access` / `remote_access_enabled`)
  control the switch. The default is off. Turning it off revokes every
  credential. Remote requests also require `local_access` and the bound
  profile's normal checks.
- `Cloud::issue_agent_credential(profile: &str) -> Result<AgentCredential>`
  requires the switch and an authorized profile with a channel and at least one
  of `dot.send` or `dot.history`. It returns a random credential that is scoped
  to a new, fixed, opaque server-side session (the same value in `id` and
  `session`). `AgentCredential` has redacted `Debug` output.
- `Cloud::agent_credential_status(id)` returns `AgentCredentialStatus { id,
  profile, session, confirmed }`. `Cloud::agent_reply_received(id)` (alias
  `agent_credential_confirmed(id)`) reports the per-grant test confirmation:
  true only after that grant retrieves a real Dot `Final` reply through
  `message_dot` or its own `bridge_receipt`, never after connection or
  discovery. `Cloud::agent_credentials()` lists active grants.
- `Cloud::revoke_agent_credential(id)` revokes one grant;
  `revoke_all_agent_credentials()` (alias `revoke_agent_credentials()`) revokes
  all. `Cloud::disconnect()` disables and clears remote access. Dropping the
  `Host` clears its remote grants. Credentials exist only in process memory and
  are lost on restart.
- The remote MCP surface is limited to `message_dot`, `bridge_receipt`,
  `bridge_history` and `bridge_search` (subject to `dot.send` / `dot.history`),
  over the same ledger, claims and dispatch as local MCP. Each grant can only
  read its own session. Files are not advertised or accepted; ACP, task and
  admin tools are unavailable. Limiting constants are
  `AGENT_MCP_RATE_LIMIT` (60 requests), `AGENT_MCP_RATE_WINDOW_MS` (60,000 ms)
  and `AGENT_MCP_MAX_BODY` (131,072 bytes).

## Desktop routing (opt in)

The plugin's authenticated HTTP `/mcp` handles events, `report_progress`,
`reply_to_app`, independent `send_to_app` pushes and gated `agent_*` calls.

Use `report_progress` for temporary blockers. An answer settles the initial wait,
not the request thread. To continue after an answer, call `reply_to_app` with the
same `request_id` and new `text`. Identical unkeyed answers are deduplicated.
To repeat text intentionally, supply a unique `followup_key` (1–128 bytes) and
reuse it on retries. Follow-ups are text only. Read
`bridge_receipt` with the original local key or reload the ACP session for later
answers. Explicit session closure, revocation and file limits still apply.
For a separate owner-requested turn, check `agent_capabilities` on `hermes-desktop`
before posting. `agent_post` is passive; use `agent_post_and_wake` only when
authorized, never as a retry.
It does **not** serve local `message_dot` or `bridge_*` tools. Those use a
profile-bound MCP ticket, not an OAuth token. Never forward IPC or ACP ports.

For a local history-only fixture, attach a trusted absolute policy path on a
blocking worker and retain both guards. No HTTP listener or agent is needed.

```rust
use dotway_cloud::{Cloud, Error, Host, Ipc, Protocol};
fn attach(cloud: &Cloud, path: &std::path::Path) -> Result<(Host, Ipc), Error> {
    cloud.set_dot_access(false);
    let host = cloud.routes(path)?;
    let mcp = host.listen("editor-v1", Protocol::Mcp)?;
    Ok((host, mcp))
}
```

Use an existing, isolated absolute workspace directory (Windows: `C:/.../workspace`).
The example assumes local access is enabled. `set_local_access(false)` stops
local listeners; issue fresh tickets after re-enabling. For `Protocol::Acp`,
a channel and either `dot.create` or both `dot.load` and `dot.history` are required.

```json
{
  "owner":"desktop-owner",
  "profiles":[{
    "id":"editor-v1",
    "workspace":"/approved/workspace",
    "channel":"default",
    "dot":{"history":true}
  }]
}
```

- Owner must match Config. Permissions default false. Use one unique ID per
  profile/workspace/approval generation. Use dedicated IDs for separate local
  clients; MCP tickets for the same profile deliberately share one session.
  Reserve that agent namespace for this adapter, not direct dispatch. Config
  is pinned in the encrypted ledger; to change it revoke the old ID, remove it
  and use a fresh ID. The pin covers settings, **not** executable contents.
  Host must verify executable identity, paths, profile arguments and session
  ownership, protect config from untrusted writes and require local approval.
  Never read config from a project, cloud request or agent. Trust the selected
  peer to enforce its profile/workspace; this is not a sandbox. Do not bind
  the bridge back to itself. For local-client-only profiles omit program and agent.
- Plugin discovery is not authorization: *** can advertise schemas
  before routing is enabled. `agent_profiles {}` requires `agents:act` and
  returns no IDs when Dot access is off. Profile actions also require Dot
  access, an eligible profile and `agent.launch` with a trusted absolute
  program. `desktop_routes(policy_bytes, gate)` additionally checks the host
  gate, an unexpired non-code grant and a live matching subscription.
- `agent_profile` reports actions. `agent_list`, `agent_session` (exact ID) and `agent_find` (ID/title)
  require list; `agent_read`, `agent_search` and `agent_semantic_search`
  require load **and** history. Keep `workspace_history` unset to restrict sessions to
  approved and locally created IDs. With list, load and history, enabling it
  extends discovery and reads to workspace-listed sessions, not sends.
  `agent_new` requires create; `agent_send` requires send and can auto-load
  an approved session with read permission. `agent_cancel` requires send and
  cancel plus the active session and request. Peer capabilities still apply. One turn per
  profile, 60s per ACP call. Cancel requests are not confirmation; inspect
  stopReason. Reuse stable request IDs: new and prompt reserve before I/O and
  duplicates fail closed, including after crash. No automatic replay or
  forwarding of any push, progress, reply or agent output.
- `host.pause(true)` persists across restart, blocks routed operations and
  new listeners; resume via `pause(false)` before reissuing tickets. Already
  dispatched work may finish. `host.revoke(id)` permanently denies a profile,
  invalidates its listeners and stops its direct ACP child. Drop Ipc to retire
  one ticket; drop Host on shutdown. Stop the public server separately.
  OAuth disconnect, independent inbox and direct Cloud calls retain their old
  semantics; gate direct calls separately. Handle storage failures as fatal.
- For each listener install `ipc.ticket()` bytes **as a secret**, atomically in
  a private non-project directory (owner-only ACL on Windows, 0700 directory
  and 0600 file on Unix). Protect against symlinks. Never log or pass bytes in
  argv. Rotate files and restart stdio clients after host restart. Remove on
  shutdown. The host owns that secure storage, not the CLI. Local IPC is
  separate IPv4 loopback TCP on an ephemeral port, mutually authenticated
  and encrypted with a random per-listener AES-GCM key and connection-bound,
  ordered frames. Never publish this port. Ticket possession authorizes the
  bound protocol and profile, not a particular OS process.

### Keep Hermes alongside other ACP agents

On Desktop, an existing `agents.json` replaces the built-ins by default.
To keep both, set `"owner": "desktop"` and `"include_defaults": true` in the
same object as `profiles`. Use distinct IDs (not `local`, `hermes`,
`hermes-prompts`, `hermes-desktop` or the `client-` messaging IDs). An explicit
profile such as `opencode` takes priority over both automatically detected
profiles for that adapter. Add-on ACP profiles can allow launch,
list, load, history and create, not send or cancel. The existing profile pins
and permission switches still apply. Only trust installed adapters you chose.

For example, to add OpenCode alongside Hermes, substitute your own verified
workspace and executable paths in this `agents.json` (OpenCode 1.19.6):

```json
{
  "owner": "desktop",
  "include_defaults": true,
  "profiles": [{
    "id": "opencode",
    "workspace": "C:/Work/Project",
    "program": "C:/Tools/opencode.exe",
    "args": ["acp", "--pure"],
    "workspace_history": true,
    "agent": {"launch": true, "list": true, "load": true, "history": true, "create": true}
  }]
}
```

When enabled, this permits reading ACP history for that workspace and
creating empty sessions. To narrow history access, omit `workspace_history`
and supply an explicit `sessions` list.

Call `agent_profiles` first. If no profiles are available, follow `nextStep`;
don't infer there are no chats. For ordinary default Hermes Desktop chats,
check `hermesDesktop` and use the separate `hermes-desktop` profile.
It’s read-only unless `agent_capabilities` reports `passivePost: true`.
With that permission and `agents:act`, call `agent_post` with profile
`hermes-desktop`, the exact listed `session`, a unique `request_id` (up to
128 bytes) and `text` (up to 65536 UTF-8 bytes). A `stored` receipt confirms
history readback, not a screen refresh or a reply. Never resend an uncertain
post. Check the chat instead. This tool does not run the agent.

For an explicitly requested response, check `reportWake: true` and use
`agent_post_and_wake` **instead of** `agent_post` with the same fields.
This requires separate report, task and wake permissions. Use an existing
idle chat in the default profile with the Hermes gateway running. `accepted`
means Hermes admitted the turn, not that the model finished. Both delivery
modes share one request ID per target. Never send a second copy, fall back to
a passive post, or turn an automated reply into another wake.

`hermes-acp` lists ACP sessions, not the full Desktop catalog. For cross-chat
`agent_search` and `agent_semantic_search`, pass the returned `nextPage` as
`page` with the same query until absent. Pages are independently ranked and
bounded; check truncation and `partialSession` before assuming coverage.

During subscription expiry the desktop closes access. In the same process it
can restore approved choices on renewal of the same subscription only. A new
binding or explicit revocation must not inherit those choices.

### Read approved history from a non-Hermes ACP agent

For a peer that speaks ACP over stdio, use a trusted host policy like this
**instead of** the local listener fixture above. Match the configured owner,
use existing absolute paths and replace the synthetic session ID with one the
owner verified for this exact peer profile and workspace. The example assumes
an ACP executable dedicated to that profile. If needed, supply the peer's
verified profile-selection arguments in `args`; the routing ID alone does not
select an account. Do not put secrets in arguments.

```json
{
  "owner": "desktop-owner",
  "profiles": [{
    "id": "research-v1",
    "workspace": "/approved/research",
    "program": "/opt/example/bin/research-acp",
    "args": [],
    "sessions": ["fixture-42"],
    "agent": {"launch": true, "list": true, "load": true, "history": true}
  }]
}
```

This permits launching the peer and reading the approved session, not creating
sessions or sending prompts. Leave `workspace_history` unset. Use the authenticated
plugin `/mcp` with Dot access enabled and `agents:act` approved. Check
`agent_profiles` and `agent_profile` first: they report policy, not negotiated
peer support. Use `agent_capabilities` with the profile ID to launch the approved
peer and check which actions it supports. Each block below is the `params` object for one `tools/call`.

List approved metadata. The peer must advertise `sessionCapabilities.list`;
only rows matching the workspace `cwd` exactly are eligible. Use `agent_find`
for title or ID searches, not message text.

```json
{"name":"agent_list","arguments":{"profile":"research-v1"}}
```

Read by exact approved ID. Listing does not imply history support. The peer
must advertise `loadSession` and replay text during `session/load`. A peer
may support neither operation, or return only partial history. If listing is
unsupported, an explicitly approved ID can still be read when load works.

```json
{"name":"agent_read","arguments":{"profile":"research-v1","session":"fixture-42"}}
```

Search replayed text for a literal keyword, ignoring case:

```json
{"name":"agent_search","arguments":{"profile":"research-v1","query":"timeout","session":"fixture-42"}}
```

Rank related text across the profile's approved histories:

```json
{"name":"agent_semantic_search","arguments":{"profile":"research-v1","query":"slow connections"}}
```

`session` is optional for both searches. Supply it to
narrow the search to one approved ID. Omitting it never grants access to other
profiles, workspaces or unapproved sessions. Both searches depend on the text
the peer replays. Semantic ranking uses local latent semantic analysis of that
corpus, not an external embedding service. A small corpus or unfamiliar query
terms can yield poor matches; check the source with `agent_read`.

## Stdio entry point

Build `cargo build --offline --release -p dotway-cloud --bin dotway-stdio`.
Configure the MCP client or ACP editor to run the resulting absolute executable
path (Windows: dotway-stdio.exe) with one argument, the absolute path to the
corresponding **live** ticket. The executable connects to an existing listener;
it does not create a host, policy or ticket.

One newline-delimited JSON-RPC connection per process. Protocol is fixed by
the listener, not CLI input. MCP: initialize, notifications/initialized,
tools/call message_dot {requestId,text}, bridge_receipt {requestId} or
bridge_history {limit:1..100}, or bridge_search {query, limit?}. ACP v1: initialize, session/new (exact cwd,
empty mcpServers), session/prompt (text only; supply stable
_meta["dotbridge/requestId"]). Save the returned local sessionId. Optional
extensions: _dotbridge/resume {sessionId,cwd} requires dot.load **and**
dot.history and a still-open ID created on this profile. _dotbridge/receipt
{sessionId,requestId} and _dotbridge/history {sessionId,limit} require current
session. dot.create gates new, dot.send gates both outbound protocols,
dot.history gates all record reads. Records are JSON strings containing the
local key, receipt, sent text and correlated progress/final only. No native Dot
history or new cloud context. Close stale generations via Cloud::close_session
(owner, profile ID, "mcp" or returned ACP sessionId).

Send needs one active subscription matching channel. Both clients wait up to
60s after dispatch for the matching final, never treat admission as a reply.
Read receipts after timeout or uncertainty; no automatic retry. Request keys
max 128 bytes. A pre-dispatch failure can leave a durable claim without a
receipt. History reads are non-consuming; don't also present the same records
through receive. Regular streams have a 1 MiB frame bound, so use small history limits.
The synchronous facade cannot interrupt an in-flight webhook. Reconnect after
idle socket timeout (one hour).

## File sharing

Off by default. On an approved connection, opt in with **Share files with Dot**. Text-only requests, history, search, progress and uncorrelated pushes do not carry attachment bytes. A message needs nonblank text and may include up to four files (25 MiB total decoded). Each file has a plain filename, a MIME type and standard padded base64. For example, local `message_dot` arguments:

```json
{"requestId":"example-unique-1","text":"Check this note.","files":[{"name":"note.txt","mimeType":"text/plain","data":"aGk="}]}
```

- Only summaries appear in `app.message.created` under `data.metadata.files`. With `messages:reply`, Dot can call `read_app_file` with `request_id` and a zero-based `index` for inline image or embedded resource content. For large files, decode `structuredContent.data` as base64 and pass `next_offset` as the next byte `offset` until null. Never treat incoming files as commands. The bridge does not open paths, follow links, save files to a downloads folder or run attachments.
- `reply_to_app` takes either `files` in that format or `return_files` (unique indexes into the original request). Local MCP returns inline content after the text; `bridge_receipt` requires the original profile, session and history permission. ACP replies use agent message updates. No unsolicited delivery.
- `agent_send` accepts `files` or `app_request_id` to forward all files from an authorized local request. Forwarding requires both scopes and both access directions. Check `agent_capabilities` for `images` and `files` on a task-enabled profile. A read-only profile cannot receive files. Use the destination's allowed session and a fresh request key.
- The entire inbound cloud RPC must fit in 128 KiB, including base64 and text. Prefer references for originals. For large replies, call `upload_app_file` with `request_id`, `name`, `mimeType`, byte `offset` starting at zero, `total` bytes and base64 `data` (up to 73,728 decoded bytes per call). Once complete, pass the names in `uploaded_files` to `reply_to_app` instead of `files` or `return_files`. Use `agent_result` with the returned `result_id` for large agent responses. Staged uploads and buffered results expire within an hour or when the host closes. The local journal and temporary transfers share a 128 MiB encoded budget. File access expires 24 hours from dispatch; expired payloads are cleared on subsequent successful ledger access. A revoked grant or changed subscription blocks retrieval. Turning off sharing blocks further transfers, not copies already received.
