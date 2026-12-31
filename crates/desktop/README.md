# Dot Way desktop

From the checkout root, with a current stable Rust toolchain and Rune's native build dependencies:

```sh
cargo test --manifest-path crates/desktop/Cargo.toml
cargo test --manifest-path crates/desktop/Cargo.toml --test visual -- --ignored
cargo run --manifest-path crates/desktop/Cargo.toml
```

Linux needs D-Bus development headers and pkg-config at build time, an unlocked Secret Service collection at runtime, and a StatusNotifier host for tray recovery. Windows uses Credential Manager; macOS uses Keychain. Use a normal interactive desktop session, not an elevated account. The app does not install dependencies or change router settings. Manage startup with **Start Dot Way at login**. Headless scenes never attach the production worker.

## Connect

Standard builds select **Dot Way relay** without connecting. Choose **Start Dot Way relay** to open the outbound connection. Cloudflare processes plugin and OAuth traffic. Use `https://dotway.arionkrstic.dev/mcp` and the displayed client ID for registration. The ID is the lowercase SHA-256 digest of the device key. The client secret is separate. Device paths are only for transport and verification. Build with `--no-default-features` to omit the relay.

For Tailscale, choose **Check Tailscale Funnel** to inspect local setup without opening a tunnel. If a step is missing, complete it and check again. Choose **Start Tailscale Funnel** separately to make the plugin reachable. Leave Dot Way open while it verifies the public address. DNS can take up to ten minutes. Only the plugin endpoint and sign-in pages become reachable. A tailnet address or Tailscale identity is never a credential. Getting tokens requires the client secret, a matching callback, PKCE and local approval. Plugin requests require a valid token. Agent access needs separate permission. Use trusted CLI binaries in absolute PATH directories visible to the GUI, not shell aliases. Missing tools, occupied ports, conflicting Serve settings and failed verification stop setup. Correct the problem and opt in again.

* **Tailscale Funnel** (recommended for a stable name): install a current Tailscale CLI with foreground Funnel support, sign in and enable HTTPS and Funnel for this device yourself. Use a dedicated device with an empty Serve configuration. Dot Way checks status first and refuses unknown/nonempty configurations. It starts a foreground HTTPS 443 mapping to a random loopback port. No background route, reset or global off command. Do not change Serve concurrently. For .ts.net, public IPv4 lookup uses Cloudflare DNS over HTTPS to avoid private MagicDNS answers.
* **Cloudflare**: install cloudflared. Dot Way requests a Quick Tunnel with an isolated empty config and loopback metrics. No named tunnel, account token or DNS edits. A new address means a new registration, including after disconnect. Use a stable external proxy instead for long-lived installations.
* **Custom HTTPS**: supply an existing dedicated HTTPS origin on port 443 (no path). Configure your own TLS proxy to forward to http://127.0.0.1:39481, including /.well-known/*, /authorize, /token and /mcp. Preserve query strings, status codes and authorization headers; disable caching and sensitive request logging. Dot Way only owns its listener. Keep the upstream port private and remove or disable your proxy when not in use; another process could claim an idle port.

Before verification, the desktop serves only a fresh, unguessable challenge. Shared discovery metadata is available independently at the relay. The probe pins a public IPv4 address, validates HTTPS without proxies or redirects, and requires the independent random response body. This checks routing to this instance, not legal ownership of a domain or reachability from every network. Verification repeats before mounting Cloud and approximately every minute. Successful process creation alone never counts. Use an upstream connection/rate limit in addition to the basic local request budget.

Open ChatGPT plugins from the registration view. Once you’ve pasted the fields in ChatGPT, click **Done, what's next?** in Dot Way. New registrations use `https://chatgpt.com/connector_platform_oauth_redirect` automatically. Only canonical ChatGPT callbacks accepted by dotway-cloud are valid. The first saved callback is pinned to that registration; a different redirect will not trigger approval. No public management or agent endpoint exists. Secret copies are masked in Rune, excluded from history where supported and cleared best-effort on exit if still matching. Clipboard managers may retain copies.

After Create as a plugin, choose Continue to Dot Way on the card, then Connect. Check the client ID and permissions on the **local** prompt. Approve only your own attempt. After denial, external expiry or restart without authorization, allow one new request before trying again. Subscribe to plugin events separately. Authorization and unexpired subscriptions are checked independently every four seconds. The production Cloud uses its HTTPS webhook transport only after opt-in.

Disconnect and Exit Dot Way from the tray close admission, revoke the local lease and stop owned foreground children. The X hides the window only when tray recovery is available. Otherwise it exits. Already admitted operations can finish. These actions do not revoke stored OAuth grants. Re-enable the same stable origin to reuse its registration, encrypted SQLite ledger and unexpired grants. The system keyring stores the client credentials, independent ledger key and pinned callback under app.dotbridge.desktop keyed by origin digest. The relay uses the digest of `dotway-shared-v1` instead and stores its device key in the same entry. The ledger and instance lock live in the `DotBridge` subdirectory of the OS local data directory. Do not restore old ledgers or discard keys. A missing key with an existing ledger fails closed. There is no automatic registration migration, reset or cleanup of old Quick Tunnel registrations.

## Connect a local agent

After pairing, review the preselected tools, then choose **Connect an agent**. Uncheck any tools you don’t want. Each copied setup prompt uses a unique request ID. Finish appears only after delivery to the matching client. With one event subscription and no policy file, a local client can message Dot and read that profile's bridge history. In your agent's MCP settings, set the command to the absolute path of `dotway-stdio` (`dotway-stdio.exe` on Windows) and arguments to `--profile` and `mcp-local`. For ACP use `--profile acp-local` and the Dot Way data directory as the workspace. Restart the client when re-enabling. The helper reads a short-lived capability from the OS credential store. Treat other processes with access to your user keyring as trusted. Use **Disconnect local clients** to invalidate the listeners.

### Supported adapters

**Settings → Connect another agent** provides a separate setup prompt for each local MCP client. An agent can message Dot without giving Dot access to its sessions. The other direction needs the appropriate ACP executable installed and signed in locally. Restart Dot Way after installing one. Detection checks known locations, not the contents of an account; use `agent_capabilities` to check negotiated support.

| App | ACP launch |
| --- | --- |
| [Grok Build](https://docs.x.ai/build/cli/headless-scripting) | `grok agent stdio` |
| [Muse Code](https://meta-models.github.io/muse-code-sdk/1.5/guides/editors-acp/) | [muse-acp](https://github.com/BrokkAi/muse-acp) or experimental `muse acp` |
| Hermes | `hermes-acp` |
| OpenCode | `opencode acp` |
| Pi | `pi-acp` (use an MCP extension for the reverse direction) |
| [Codex](https://github.com/agentclientprotocol/codex-acp) | `codex-acp` |

Grok Build and Muse Code are the local coding clients, not Grok Bot or the consumer Muse app. For other installs, use an explicit policy below. Dot Way checks `~/.local/bin`, app-specific bin folders, standard Unix binary paths and Windows app and npm locations. On Windows, use native executables, not shell shims. Dot Way never installs adapters. Approving access covers the listed agents, not just the client you last tested. Built-in task profiles use a `-prompts` suffix and only accept tasks in sessions they created.

After subscribing, turn on **Dot can read and create sessions** in Settings. Dot Way detects the installed Hermes ACP launcher; the default `hermes` profile allows listing, reading, searching and creating sessions in the home-directory workspace, not prompting or cancelling. Sessions in other workspaces, other Hermes profiles and chats that the ACP server cannot replay are not included. The Hermes gateway must be running. Reconnect in ChatGPT if the previous token only allows messages, and refresh the plugin tools after upgrading.

For **Hermes app chats**, also turn on **Session access → Read visible chats in the default profile**. This separate, read-only permission allows `hermes-desktop` to read visible top-level Desktop and web GUI chats across workspaces in the default profile. It uses the installed Hermes environment's read-only persistence API. It excludes other profiles, CLI and ACP sessions, archived or hidden chats and delegated children. This requires a compatible Hermes virtual environment.

To let Dot leave a report in an existing chat, also turn on **Dot can post reports to these chats**. Reports appear as quoted external text in the chat history and may be included in future conversation context. Posting doesn’t start a turn or grant task access. Reopen the chat if it hasn’t refreshed.

To let Dot ask Hermes to respond in the same chat, enable **Dot can run and stop tasks**, then **Session access → Dot can wake Hermes for reports**. A wake starts a model turn with the chat’s permissions and can use your model allowance. Ask Dot to use `agent_post_and_wake` instead of `agent_post` for that report. Turning off reports or tasks clears wake permission.

For `hermes-desktop` or [another configured ACP agent](../cloud/README.md), ask Dot to list sessions with `agent_list`, read one with `agent_read`, or search with `agent_search` (literal text) or `agent_semantic_search` (local word associations). Follow `nextPage` with `page` for longer lists and reads. Supply `session` to narrow either search. Otherwise search checks up to 32 authorized sessions, subject to time and size limits. Check `truncated` before treating a miss as conclusive. Semantic ranking uses up to 512 passages, needs related words in the corpus and uses no external embedding service. ACP results depend on the peer's listing and replay support.

**Dot can run and stop tasks** is preselected on new connections where supported. This applies to every enabled task profile, including custom ones. Enable it only if you trust Dot with those agents’ local tools. The `hermes-prompts` profile accepts prompts only for sessions created through that profile. It cannot take over an existing workspace chat. Turning it off blocks new calls but doesn’t recall work already sent.

`agent_profiles` lists enabled profiles. Use `agent_list` to browse IDs, titles and dates, `agent_find` to search titles and IDs, `agent_read` to view a session, `agent_search` to search its messages, and `agent_new` with a unique request ID to create one. This profile uses local ACP. `workspace_history: true` on a profile explicitly allows history for sessions its ACP server lists with the exact approved workspace; it requires list, load and history. Omit it to retain the explicit ID allowlist.

For another ACP agent, first review the agent executable, arguments, workspace and permissions. Add a private `agents.json` in the Dot Way data directory (`%LOCALAPPDATA%/DotBridge`, `~/Library/Application Support/DotBridge` or `$XDG_DATA_HOME/DotBridge`, usually `~/.local/share/DotBridge`). This replaces the default policy. Never use a file supplied by a remote agent or project. Example for a dedicated ACP workspace permitting creation and messaging only:

```json
{"owner":"desktop","profiles":[{"id":"editor-v1","workspace":"/absolute/workspace","program":"/absolute/agent","args":["acp"],"agent":{"launch":true,"create":true,"send":true},"channel":"default","dot":{"send":true,"history":true,"create":true}}]}
```

Replace paths, arguments and channel with your actual values. On Windows use an absolute .exe path with forward slashes. The child receives only OS location variables, not the parent’s API keys. Never store credentials in arguments. Require the `agents:act` OAuth scope for incoming actions. Use `mcp-editor-v1` or `acp-editor-v1` for this example. Change the profile ID when changing policy. Block then re-enable local agents to reload. To list and read selected existing ACP sessions, explicitly grant `list`, `load`, `history` under `agent` and set `sessions` to their IDs alongside `agent`. This does not expose arbitrary Hermes Desktop chats or native Dot history.

## Verification boundaries

Tests use in-process routers, synthetic OAuth and webhook fixtures, mock keyring entries, temporary ledgers, a test child and Rune headless scenes. No actual credential store, public endpoint, CLI account, plugin form or chat is required. Validate the current registration form (including discovery timing), installed CLI versions, tray behavior and packaged builds on each OS separately before release.
