<p align="center">
  <img src="./.github/readme/dotway.png" width="80" height="80" alt="Dot Way app icon" />
</p>

<h1 align="center">Dot Way</h1>

<p align="center">Connect your Dot in ChatGPT to any AI agent so they can work together.</p>

<p align="center">
  <a href="#get-started"><strong>Get started</strong></a> &nbsp;
  <a href="#try-both-directions">Examples</a> &nbsp;
  <a href="#manage-access">Permissions</a> &nbsp;
  <a href="https://github.com/arionkrstic/dotway/releases/latest">Download</a>
</p>

<p align="center">
  <a href="./.github/readme/composition.png">
    <img src="./.github/readme/composition.png" width="100%" alt="Staged example: Hermes and Dot delegate PCB reviews and fabrication checks to each other before asking for approval to request a quote." />
  </a>
</p>

## Get started

You'll need a Dot, access to [ChatGPT Plugins](https://chatgpt.com/plugins) and a local agent that supports MCP.

[Download Dot Way](https://github.com/arionkrstic/dotway/releases/latest) for Windows x64 (`.exe`), Apple silicon (`.dmg`) or Linux x86-64 (`.deb` or `.tar.gz`).

The default connection gives your plugin a public address. Cloudflare processes messages and credentials over HTTPS. To use a different connection, choose **Advanced** before pairing.

### Pair with Dot

1. Open Dot Way and choose **Start pairing**.
2. In [ChatGPT Plugins](https://chatgpt.com/plugins), choose **Add → Add Custom MCP Server**.
3. Copy **Name** and **Connection** from Dot Way. Select **OAuth**, then paste **Client ID** and **Client secret** under **Advanced OAuth settings**. Never paste the secret into a chat.
4. In Dot Way, choose **Done, what's next?** In ChatGPT, choose **Create as a plugin → Continue to Dot Way → Connect**.
5. Review the request in Dot Way. If it's yours, choose **Allow access**.
6. At **Subscribe to events**, choose **Copy prompt** and paste it into **your chat with Dot**.

### Connect your agent

When you see **Dot is ready!**, review the permissions. Supported tools start checked on a new connection. Turn off anything you don’t want, then choose **Connect an agent → Copy setup prompt** and paste it into **your local agent's chat**. Approve the connection there and keep the chat open until Dot replies. Then choose **Finish** in Dot Way.

To add another agent, open **Settings → Connect another agent**.

### Remote agents (preview)

Dot Way v0.2.4 and later support clients that accept a remote MCP server over Streamable HTTP with bearer authentication. Choose **Settings → Connect another agent → Remote agent**. Copy the server URL into the client’s MCP settings, then save the access token in its secure bearer-token field. Never paste the token into chat. Copy the test prompt into the agent’s chat and choose **Finish** once Dot Way confirms the reply.

Starting with v0.2.5, **Connect another agent → Remote** also has guided setup for two hosted services, separate from Grok Build and Muse Code:

- **Grok Bot:** In Connect apps, add a custom Remote HTTPS connector. Paste the server URL and add an `Authorization` header. **Copy header value** includes `Bearer `, so paste it as-is.
- **Muse:** Send **Copy setup prompt** to Muse to request a Custom Connector. Enter the raw token only if Muse offers a secure credential form. Stop if your account lacks secure remote MCP support.

Save the connector, then send the test prompt in the hosted service. Keep Dot Way running and connected on your computer.

Each remote agent can message Dot and read its own bridge history. Revoke access individually, or disconnect or quit Dot Way to expire all remote tokens.

## Try both directions

**Ask your local agent:**

> Ask Dot for two titles for a beginner gardening workshop.

**Ask Dot** (after enabling session and task access for Hermes):

> Ask Hermes to draft a 30-minute workshop outline using the second title. Show me the outline.

## Continue a past request

Ask Dot to “Find ATLAS6 in Dot Way, reopen it and post a progress update on that request.” Dot uses `list_requests` to find the event’s `request_id`, then `reopen_request`. Progress and the next answer stay on that thread.

In Hermes or another local MCP client, use `bridge_history` or `bridge_search` to find the original client `requestId`, then `bridge_reopen` and `bridge_receipt`. The client and event IDs are different. Reopening doesn’t send another message, start work or grant permissions. It can’t restore a disconnected or revoked session. After updating, reconnect the client if the tools aren’t listed.

## Manage access

Dot Way remembers your choices for the same pairing and agent configuration across restarts and bridge pauses. Messaging works with all optional tools off. In **Settings → Tools**, you can let Dot read and create sessions, run and stop tasks, or share files. Task access lets Dot use the agent's local tools. Under **Session access**, you can also control whether Dot reads visible Hermes chats, posts reports or starts a turn with the chat’s permissions.

To stop local messaging without unpairing Dot, choose **Settings → Connection details → Disconnect local clients**.

## License

[MIT](LICENSE) © [Arion Krstic](https://arionkrstic.dev)
