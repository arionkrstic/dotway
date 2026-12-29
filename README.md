<p align="center">
  <img src="./.github/readme/dotway.png" width="80" height="80" alt="Dot Way app icon" />
</p>

<h1 align="center">Dot Way</h1>

<p align="center">Connect your Dot in ChatGPT to local AI agents so they can delegate work to each other.</p>

<p align="center">
  <a href="#get-started"><strong>Get started</strong></a> &nbsp;
  <a href="#try-both-directions">Examples</a> &nbsp;
  <a href="#manage-access">Permissions</a> &nbsp;
  <a href="#build-and-test">Build</a>
</p>

<p align="center">
  <a href="./.github/readme/composition.png">
    <img src="./.github/readme/composition.png" width="100%" alt="Staged example: Hermes and Dot delegate PCB reviews and fabrication checks to each other before asking for approval to request a quote." />
  </a>
</p>

## Get started

**First launch is offline.** Once you finish pairing with the default relay, Dot Way reconnects when you open the app. Turn off **Bridge connection** in Settings to stay offline until you turn it back on. Pairing makes a plugin endpoint publicly reachable. It does not give Dot control of your agents. The default relay uses an outbound connection, so you don't need port forwarding or a Tailscale account. Cloudflare processes plugin traffic, including credentials and messages, over TLS. If you prefer another route, see [Other connections](#other-connections) before pairing.

On non-Debian Linux, use the `DotWay-Linux-<architecture>.tar.gz` binary archive, not GitHub’s source archive. Extract it and run `./"Dot Way/Dot Way"`. You need compatible glibc and desktop libraries. To build the archive locally, run `python3 tools/package.py` without `--installer`.

You'll need access to ChatGPT Plugins and a Dot. For the round-trip test, use a local client that can launch a Model Context Protocol (MCP) server over standard input and output.

Upgrading from DotBridge? Point your MCP client at the new `dotway-stdio` executable. Pair again in ChatGPT with `https://dotway.arionkrstic.dev/mcp` and the new credentials shown in Dot Way. The old relay registration stays separate. If you enabled launch at login, turn it off in the old app before switching builds and enable it in Dot Way.

1. Install the app or extract the portable archive. Keep `dotway-stdio` beside Dot Way (`dotway-stdio.exe` on Windows). Open Dot Way and choose **Start pairing**. Wait for **Register the plugin**.
2. Choose **Open ChatGPT plugins**. In [ChatGPT Plugins](https://chatgpt.com/plugins), choose **Add** → **Add Custom MCP Server**.
3. Copy **Name** and **Connection** from Dot Way in that order. Choose **OAuth** for authentication. Open **Advanced OAuth settings** and copy **Client ID**, then **Client secret** into their respective fields. The masked secret copies its real value. Never paste it into a chat or share it in a screenshot. Clipboard managers may retain it.
4. In Dot Way, choose **Done, what's next?** The app uses `https://chatgpt.com/connector_platform_oauth_redirect` for new registrations and keeps the saved callback on subsequent attempts.
5. In ChatGPT, choose **Create as a plugin** → **Continue to Dot Way** → **Connect**. Return to Dot Way. Check the client ID and requested permissions. Choose **Allow access** only for a connection you just initiated; otherwise choose **Deny access**.
6. At **Subscribe to events**, choose **Copy prompt** and paste it into your chat **with Dot**. Sign-in alone doesn't subscribe Dot to messages. Wait for **Dot is ready!**
7. To let your local client message Dot and read its own bridge history, choose **Connect an agent**. Configure the helper below, then use **Copy setup prompt** in a chat **with your local agent**.

### Connect the local client

For the default setup (one event subscription and no custom policy), add a server in your client's MCP settings:

| Setting | Value |
| --- | --- |
| Command | Absolute path to the extracted `dotway-stdio` executable |
| First argument | `--profile` |
| Second argument | `mcp-local` |

Restart the client after enabling or re-enabling access. The helper uses the operating system's credential store. Don't put the plugin secret in the client configuration. Treat other processes that can read your user keyring as trusted.

The test tracks **Local request received** → **Forwarded to Dot** → **Dot responded** → **Delivered to agent**. Choose **Finish** when it appears. Delivery means the helper wrote the final reply to the client stream, not that the model read it.

For an Agent Client Protocol (ACP) client, use `--profile acp-local` instead and set the workspace to the [Dot Way data directory](#custom-agent-policies).

## Try both directions

### Local agent → Dot

In your local client, try:

> Use `message_dot` to ask Dot for two short titles for a workshop on urban gardening. Use a fresh UUID for the request and show me the final reply.

Dot can report progress before sending one final reply to the original request. An independent message is not a reply. If the answer takes a while, check `bridge_receipt` with the same UUID instead of sending the question again. Bridge history covers messages exchanged through the approved profile, not your full ChatGPT history.

Use `bridge_search` to find text in the last 100 bridge records for this session. `bridge_history` and `bridge_receipt` also return structured results.

### Connect another agent

In Settings, choose **+ Connect another agent**, pick the app, then **Copy setup prompt** and paste it into that agent. Approve the server there. Keep the chat open until it receives Dot’s reply. Repeat in another app without disconnecting the first. A previous successful test doesn’t mean the app is still online. Each app type uses its own messaging profile; two instances of the same type share that profile. `mcp-local` still works.

To let Dot use sessions in the other direction, review **Session access**. The switches apply to all approved agents within their allowed workspaces. History, replay and task support depend on the adapter. See [supported adapters](crates/desktop/README.md#supported-adapters).

### Share files and images

Open **Settings → Tools** and turn on **Share files with Dot**. This is off by default. Reconnect ACP clients after turning it on so they can detect file support. In a connected local agent, try:

> Send Dot the attached PNG with `message_dot`. Ask Dot to describe the image and send the same file back with its reply. Use only this attachment.

Dot can call `read_app_file` on the original request, then `reply_to_app` with `return_files: [0]` or new inline files. For a task in another approved ACP agent, check `agent_capabilities` first. Sharing does not grant task access. The recipient must support the content type. A client that only displays text may not show attachments.

Up to four files per message, 25 MiB combined. Dot can transfer large files in chunks or forward originals by reference. Connected agents may have lower limits. [File formats and limits](crates/cloud/README.md#file-sharing).

### Dot → Hermes

This direction is optional. The previous example doesn't require it. With the Hermes gateway running and the Hermes ACP launcher installed, open **Settings** after subscribing. Turn on **Dot can read and create sessions** only if you're comfortable sharing the sessions described below. Agent actions also require the `agents:act` OAuth permission.

For **Hermes app chats**, also turn on **Session access → Read visible chats in the default profile**. This separate, read-only permission allows `hermes-desktop` to read visible top-level Desktop and web GUI chats across workspaces in the default profile. It uses the installed Hermes environment's read-only persistence API. It excludes other profiles, CLI and ACP sessions, archived or hidden chats and delegated children. This requires a compatible Hermes virtual environment.

To let Dot leave a report in an existing chat, also turn on **Dot can post reports to these chats**. It’s off by default. Reports appear as quoted external text in the chat history and may be included in future conversation context. Posting doesn’t start a turn or grant task access. Reopen the chat if it hasn’t refreshed.

To let Dot ask Hermes to respond in the same chat, enable **Dot can run and stop tasks**, then **Session access → Dot can wake Hermes for reports**. This is off by default. A wake starts a model turn with the chat’s permissions and can use your model allowance. Ask Dot to use `agent_post_and_wake` instead of `agent_post` for that report. Turning off reports or tasks clears wake permission.

For `hermes-desktop` or [another configured ACP agent](crates/cloud/README.md), ask Dot to list sessions with `agent_list`, read one with `agent_read`, or search with `agent_search` (literal text) or `agent_semantic_search` (local word associations). Follow `nextPage` with `page` for longer lists and reads. Supply `session` to narrow either search. Otherwise search checks up to 32 authorized sessions, subject to time and size limits. Check `truncated` before treating a miss as conclusive. Semantic ranking uses up to 512 passages, needs related words in the corpus and uses no external embedding service. ACP results depend on the peer's listing and replay support.

In your chat with Dot, try:

> Use `agent_profiles` to check whether `hermes` is available. If it is, use `agent_find` to look for “garden” in session titles and IDs. Show me the matches without opening a session.

Then, if you want to share a particular conversation:

> Use `agent_read` on the `hermes` session with ID `<session-id>` and summarize the open questions.

Replace `<session-id>` with an ID from the results. The default Hermes profile allows listing, reading, searching and creating sessions in the home-directory workspace. It doesn't allow sending prompts or cancelling work. Other workspaces and profiles are outside that grant. Reading depends on what the ACP server can replay; this ACP profile does not include regular Hermes app chats.

Use `agent_session` with an exact ID to check a title without loading messages.

### Run a task in Hermes

**Dot can run and stop tasks** is a separate switch, off by default. This applies to every enabled task profile, including custom ones. Enable it only if you trust Dot with those agents’ local tools. The `hermes-prompts` profile accepts prompts only for sessions created through that profile. It cannot take over an existing workspace chat. Turning it off blocks new calls but doesn’t recall work already sent.

Try this in Dot after enabling both switches:

> Use `agent_new` on `hermes-prompts`, then `agent_send` in the returned session to draft a three-item packing list. Show me the reply and keep the request ID.

To stop a pending turn, use `agent_cancel` with the same profile, session and send request ID. Cancellation is a request, not a guarantee.

## Manage access

- **Settings → Connection details → Disconnect local clients** stops local messaging without resetting pairing. To resume, choose **Connect an agent**. If the connection drops after sending, reconnect the client and check `bridge_receipt` with the original request ID before doing anything else.
- **Dot can read and create sessions** controls the opposite direction. A tool appearing in ChatGPT is not proof of permission. The profile, action, workspace and session must be allowed.
- **Disconnect** or **Exit Dot Way** from the tray stops new work. Already accepted work can finish. Closing the window normally hides it when a tray is available. Disconnecting does not revoke stored OAuth grants.
- When you reconnect after a restart, Dot Way restores your choices only for the same identity, subscription and agent configuration. Disconnecting or resetting clears them. **Settings → Connection details → Reset connection** starts a new identity and ledger. It doesn't securely erase old encrypted files or remove the plugin in ChatGPT.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| Connect returns HTTP 400 | The shared relay Client ID is 64 lowercase hexadecimal characters. An older 43-character ID requires a new plugin. Quit the old app first and copy all fields from this build. If you pasted the secret as the ID, use **Replace client secret** on the relay registration review screen and update both fields in ChatGPT. |
| Sign-in was denied, interrupted or expired | Choose **Restart sign-in**, then **Connect** for Dot Way in ChatGPT Plugins. Approve the new request locally. |
| Waiting for Dot to subscribe | Paste the subscription prompt into Dot, not your local client. Check that the plugin is connected in that chat. |
| No local request arrives | Check the helper path, separate arguments and local access switch. Restart the client. The setup prompt assumes `mcp-local`; adapt it if you use a custom profile. |
| Dot responded but delivery isn't confirmed | Keep the originating client session open. Check the request receipt before retrying. A pending or uncertain request isn't proof of failure. |
| Hermes is missing or access is denied | Check the gateway, launcher, workspace and inbound switch. If the original grant covered messages only, reconnect in ChatGPT and approve agent access. Refresh the plugin tools after upgrading. |
| Bridge offline | Check the network and public address, then choose **Retry connection**. A running tunnel process alone doesn't verify the address. |

For delayed replies in Hermes, you can run `dotway-stdio --profile mcp-local --wait UUID` as a background terminal task with completion notification in the originating chat. Use the installed executable and original UUID. The watcher sends no message and prints no reply text. On success, fetch `bridge_receipt`. A stopped watcher doesn't confirm delivery.

## Other connections

Choose **Advanced** before pairing. Use the connection and credentials shown after verification, not values from a previous route.

- **Tailscale Funnel:** Install the Tailscale CLI, sign in and enable HTTPS and Funnel for the device. **Check Tailscale Funnel** inspects setup without opening a tunnel. **Start Tailscale Funnel** publishes the plugin on HTTPS port 443. Use a device with an empty Serve configuration. Leave existing routes alone. Public DNS can take up to ten minutes.
- **Cloudflare Tunnel:** Install `cloudflared`, quit and reopen Dot Way, then choose **Start Cloudflare Tunnel**. Each Quick Tunnel gets a new public address. Register the new connection and credentials after a restart.
- **Custom HTTPS:** Use a dedicated HTTPS origin on port 443 without a path. Forward all paths to `http://127.0.0.1:39481`, preserving query strings, authorization headers and status codes. Disable caching and sensitive request logging. Keep the upstream port private. Disable your proxy when Dot Way stops so it can't forward to another process using that port.

## Custom agent policies

Only configure an agent whose executable, arguments and workspace you trust. A private `agents.json` in the Dot Way data directory **replaces the default policy**. Don't use a policy supplied by a project or remote agent.

| Platform | Data directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%/DotBridge` |
| macOS | `~/Library/Application Support/DotBridge` |
| Linux | `$XDG_DATA_HOME/DotBridge` (usually `~/.local/share/DotBridge`) |

This example lets Dot launch an ACP agent, create sessions and send prompts in a dedicated workspace. It also lets the local profile message Dot and read its bridge history. Don't enable sending if you only want to share history.

```json
{
  "owner": "desktop",
  "profiles": [{
    "id": "editor-v1",
    "workspace": "/absolute/workspace",
    "program": "/absolute/agent",
    "args": ["acp"],
    "agent": {"launch": true, "create": true, "send": true},
    "channel": "default",
    "dot": {"send": true, "history": true, "create": true}
  }]
}
```

Replace the paths, arguments and channel. On Windows use an absolute `.exe` path with forward slashes. Never put credentials in arguments. Use `mcp-editor-v1` or `acp-editor-v1` for the local helper. Change the profile ID when changing policy, then block and re-enable local agents to reload.

For selected existing sessions, grant `list`, `load` and `history` under `agent` and put their IDs in `sessions` alongside `agent`. Leave `workspace_history` unset to keep that list restrictive. Setting it to `true` extends history access to sessions the ACP server lists for the exact approved workspace. Use `agent_profile` to review allowed actions without launching the agent.

## Build and test

Use a Rust toolchain supporting edition 2024 and your platform's native build tools. From the repository root:

```sh
cargo build --workspace --release
cargo test --workspace
```

The workspace builds the desktop app and `dotway-stdio` together. The desktop enables the relay feature by default. Use **Settings → Check for updates** to look for a newer stable installer. Prereleases are not offered. If Windows still starts an older copy, turn on **Start Dot Way at login** in the installed copy. On Windows, choose **Update and restart**. Dot Way verifies the signed download, closes, updates in the background and reopens. If you’re upgrading from v0.2.1 or earlier, finish the setup wizard once to get this feature. On macOS or Debian, choose **Open installer**, then replace the app in Applications or install the Debian package. Quit Dot Way from the tray if prompted. On portable Linux, choose **Open archive** and extract the contents into a new folder.

### Publishing native updates

The default feed is `arionkrstic/dotway` on GitHub. It needs a publicly readable stable release, not a token in the app. Build with `python tools/package.py --installer` on each target. Finish OS signing and notarization before signing the final files. With Python 3.11+ and `cryptography`, run for each file:

```sh
python tools/sign_update.py sign --key "$KEY_PATH" --repo arionkrstic/dotway --version 1.0.0 --file "$FILE" --out "$FILE.sig"
```

Keep the original signing key backed up privately outside the checkout. Never upload it. Publish the installers, Linux `.tar.gz` archives and adjacent `.sig` files together on the matching `v1.0.0` release; bump the desktop Cargo version for subsequent releases. A new key requires distributing a build with its public key pinned in `crates/desktop/src/update/installer.rs` first. Velopack configuration is only for separately managed builds.

Run `python tools/package.py --installer` with Python 3.11+ on the target OS. The installer and portable archive go in `dist/`.

- Windows x64: use Inno Setup 6.3+ (set `ISCC` to the compiler path if needed). Run the setup EXE to install for your account. The Start menu and desktop shortcuts point to `%LOCALAPPDATA%\Programs\Dot Way`. Move the shortcut, not the installed files. Remove Dot Way through Installed apps.
- Debian or Ubuntu: build with `dpkg-dev`. Install the `.deb` with your package manager and launch Dot Way from Applications.
- macOS: open the `.dmg` and drag Dot Way into Applications. Local images use ad hoc signing, not Developer ID or notarization.

Tests use fixtures and headless desktop scenes. They don't verify live ChatGPT registration, public routing, the system credential store or packaged tray behavior. See the [desktop](crates/desktop/README.md), [cloud](crates/cloud/README.md) and [agent](crates/agents/README.md) notes for implementation details.
## License

Created by [Arion Krstic](https://arionkrstic.dev). Released under the [MIT License](LICENSE). Keep the copyright and license notice with copies or substantial portions.
