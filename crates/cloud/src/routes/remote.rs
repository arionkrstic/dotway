//! Remote, agent-facing MCP over the cloud router.
//!
//! Each credential is an independent, session-memory-only capability for one
//! fixed opaque server-side session. It only reaches the existing bridge
//! ledger and dispatch path through `dotway_agents::Server`; it cannot select
//! another session, use files, or reach ACP, task or Dot OAuth operations.
use super::*;
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const AGENT_MCP_RATE_LIMIT: usize = 60;
pub const AGENT_MCP_RATE_WINDOW_MS: i64 = 60_000;
pub const AGENT_MCP_MAX_BODY: usize = 131_072;

#[derive(PartialEq, Eq)]
pub struct AgentCredential {
    pub id: String,
    pub profile: String,
    pub session: String,
    pub token: String,
}

impl AgentCredential {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for AgentCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentCredential")
            .field("id", &self.id)
            .field("profile", &self.profile)
            .field("session", &self.session)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCredentialStatus {
    pub id: String,
    pub profile: String,
    pub session: String,
    pub confirmed: bool,
}

impl AgentCredentialStatus {
    pub fn reply_received(&self) -> bool {
        self.confirmed
    }
}

fn valid_agent_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct Remote {
    cloud: Cloud,
    profile: Arc<Profile>,
    active: Arc<AtomicBool>,
    confirmed: Arc<AtomicBool>,
}

impl Remote {
    fn session(&self, scope: &a::Scope) -> Session {
        Session {
            owner: self.profile.binding.owner.clone(),
            agent: self.profile.binding.agent.clone(),
            session: scope.session.clone(),
        }
    }

    fn check(&self, ledger: &Ledger, scope: &a::Scope) -> Result<()> {
        if !self.active.load(Ordering::SeqCst)
            || !self.cloud.0.agent_access.load(Ordering::SeqCst)
            || !self.cloud.0.local_access.load(Ordering::SeqCst)
            || scope.binding != self.profile.binding
        {
            return Err(Error::Denied);
        }
        self.profile.check(ledger)?;
        self.cloud.check(ledger, &self.session(scope))
    }

    fn records(&self, scope: &a::Scope, key: Option<&str>, limit: usize) -> a::Result<Vec<String>> {
        if !self.profile.policy.dot.history || scope.binding != self.profile.binding {
            return Err(a::Error::Denied);
        }
        self.cloud
            .read(|ledger| {
                self.check(ledger, scope)?;
                let session = self.session(scope);
                let entries = ledger
                    .entries
                    .iter()
                    .rev()
                    .filter(|e| e.session == session && key.is_none_or(|k| e.key == k));
                let mut rows = Vec::new();
                for entry in entries.take(limit) {
                    let messages: Vec<_> = ledger
                        .inbox
                        .iter()
                        .filter(|i| {
                            i.message.request_id.as_ref() == Some(&entry.receipt.request_id)
                        })
                        .map(|i| &i.message)
                        .collect();
                    let record = json!({
                        "requestId": entry.key,
                        "receipt": entry.receipt,
                        "text": entry.text,
                        "messages": messages,
                    });
                    // Only a retrieved Dot answer confirms the grant's test.
                    if key.is_some()
                        && entry.receipt.status == Status::Complete
                        && messages.iter().any(|m| m.kind == Kind::Final)
                    {
                        self.confirmed.store(true, Ordering::SeqCst);
                    }
                    rows.push(record.to_string());
                }
                rows.reverse();
                Ok(rows)
            })
            .map_err(|_| a::Error::Denied)
    }
}

impl a::Dot for Remote {
    fn open(&self, _: &a::Binding) -> a::Result<String> {
        Err(a::Error::Denied)
    }

    fn message(&self, scope: &a::Scope, key: &str, text: &str) -> a::Result<String> {
        if !self.profile.policy.dot.send {
            return Err(a::Error::Denied);
        }
        let channel = self
            .profile
            .policy
            .channel
            .as_deref()
            .ok_or(a::Error::Denied)?;
        let receipt = match self.cloud.dispatch_checked(
            &self.session(scope),
            key,
            channel,
            text,
            None,
            |ledger| self.check(ledger, scope),
        ) {
            Ok(receipt) => receipt,
            Err(Error::Denied) => return Err(a::Error::Denied),
            Err(_) => return Err(a::Error::Remote),
        };
        // Leave room for the receipt response before the relay’s 55-second cutoff.
        let end = Instant::now() + Duration::from_secs(40);
        loop {
            let reply = self
                .cloud
                .read(|ledger| {
                    self.check(ledger, scope)?;
                    Ok(ledger
                        .inbox
                        .iter()
                        .find(|i| {
                            i.message.kind == Kind::Final
                                && i.message.request_id.as_ref() == Some(&receipt.request_id)
                        })
                        .map(|i| i.message.text.clone()))
                })
                .map_err(|_| a::Error::Denied)?;
            if let Some(reply) = reply {
                self.confirmed.store(true, Ordering::SeqCst);
                return Ok(reply);
            }
            if Instant::now() >= end {
                return Err(a::Error::Timeout);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn receipt(&self, scope: &a::Scope, key: &str) -> a::Result<String> {
        self.records(scope, Some(key), 1)?
            .pop()
            .ok_or(a::Error::Stale)
    }

    fn history(&self, scope: &a::Scope, limit: usize) -> a::Result<Vec<String>> {
        self.records(scope, None, limit)
    }
}

struct RemoteLedger {
    cloud: Cloud,
    profile: Arc<Profile>,
    active: Arc<AtomicBool>,
}

impl a::Ledger for RemoteLedger {
    fn claim(&self, key: a::Key) -> a::Result<()> {
        if !self.active.load(Ordering::SeqCst)
            || !self.cloud.0.agent_access.load(Ordering::SeqCst)
            || !self.cloud.0.local_access.load(Ordering::SeqCst)
        {
            return Err(a::Error::Denied);
        }
        if key.direction == a::Direction::ToDot && key.request.len() > 128 {
            return Err(a::Error::Invalid);
        }
        if key.scope.binding != self.profile.binding {
            return Err(a::Error::Denied);
        }
        let claim = hash(
            &json!([
                self.profile.policy.id,
                key.scope.session,
                key.direction == a::Direction::ToDot,
                key.request
            ])
            .to_string(),
        );
        self.cloud
            .update(|ledger| {
                if !self.active.load(Ordering::SeqCst)
                    || !self.cloud.0.agent_access.load(Ordering::SeqCst)
                    || !self.cloud.0.local_access.load(Ordering::SeqCst)
                {
                    return Err(Error::Denied);
                }
                self.profile.check(ledger)?;
                let session = Session {
                    owner: self.profile.binding.owner.clone(),
                    agent: self.profile.binding.agent.clone(),
                    session: key.scope.session.clone(),
                };
                self.cloud.check(ledger, &session)?;
                if !ledger.routing.claims.insert(claim) {
                    return Err(Error::Conflict);
                }
                Ok(())
            })
            .map_err(|error| {
                if error == Error::Conflict {
                    a::Error::Duplicate
                } else {
                    a::Error::Denied
                }
            })
    }
}

impl Cloud {
    pub fn set_agent_access(&self, on: bool) {
        self.0.agent_access.store(on, Ordering::SeqCst);
        if !on {
            let _ = self.revoke_all_agent_credentials();
        }
    }

    pub fn agent_access_enabled(&self) -> bool {
        self.0.agent_access.load(Ordering::SeqCst)
    }

    pub fn set_remote_access(&self, on: bool) {
        self.set_agent_access(on);
    }

    pub fn remote_access_enabled(&self) -> bool {
        self.agent_access_enabled()
    }

    /// Issue one random bearer credential bound to a new fixed opaque session.
    /// Requires explicit remote access enabled and an authorized local profile.
    pub fn issue_agent_credential(&self, profile: &str) -> Result<AgentCredential> {
        if !self.agent_access_enabled()
            || !self.local_access_enabled()
            || profile.is_empty()
            || profile.len() > 4096
            || profile.chars().any(char::is_control)
        {
            return Err(Error::Denied);
        }
        let routes = self
            .0
            .routes
            .lock()
            .map_err(|_| Error::Storage)?
            .upgrade()
            .ok_or(Error::ProfileUnavailable)?;
        let profile_ref = routes.profiles.get(profile).ok_or(Error::Denied)?;
        if profile_ref.policy.channel.is_none()
            || !(profile_ref.policy.dot.send || profile_ref.policy.dot.history)
        {
            return Err(Error::Denied);
        }
        self.read(|ledger| {
            profile_ref.check(ledger)?;
            Ok(())
        })?;
        let token = random();
        let id = random();
        let digest = hash(&token);
        let mut state = self.0.agents.lock().map_err(|_| Error::Storage)?;
        if !self.agent_access_enabled() {
            return Err(Error::Denied);
        }
        if state.clients.contains_key(&digest)
            || state.clients.values().any(|client| client.session == id)
        {
            return Err(Error::Storage);
        }
        state.clients.insert(
            digest,
            AgentClient {
                profile: profile.to_owned(),
                session: id.clone(),
                active: Arc::new(AtomicBool::new(true)),
                confirmed: Arc::new(AtomicBool::new(false)),
                window_start: 0,
                requests: 0,
            },
        );
        Ok(AgentCredential {
            id: id.clone(),
            profile: profile.to_owned(),
            session: id,
            token,
        })
    }

    pub fn agent_credential_status(&self, id: &str) -> Result<AgentCredentialStatus> {
        if id.is_empty() || id.len() > 4096 || id.chars().any(char::is_control) {
            return Err(Error::Denied);
        }
        let state = self.0.agents.lock().map_err(|_| Error::Storage)?;
        let client = state
            .clients
            .values()
            .find(|client| client.session == id)
            .ok_or(Error::Denied)?;
        Ok(AgentCredentialStatus {
            id: id.to_owned(),
            profile: client.profile.clone(),
            session: client.session.clone(),
            confirmed: client.confirmed.load(Ordering::SeqCst),
        })
    }

    /// Whether this grant has retrieved a real Dot reply (not just connected).
    pub fn agent_reply_received(&self, id: &str) -> Result<bool> {
        self.agent_credential_status(id)
            .map(|status| status.confirmed)
    }

    pub fn agent_credential_confirmed(&self, id: &str) -> Result<bool> {
        self.agent_reply_received(id)
    }

    pub fn remote_agent_confirmed(&self, id: &str) -> Result<bool> {
        self.agent_reply_received(id)
    }

    pub fn agent_credentials(&self) -> Result<Vec<AgentCredentialStatus>> {
        let state = self.0.agents.lock().map_err(|_| Error::Storage)?;
        Ok(state
            .clients
            .values()
            .map(|client| AgentCredentialStatus {
                id: client.session.clone(),
                profile: client.profile.clone(),
                session: client.session.clone(),
                confirmed: client.confirmed.load(Ordering::SeqCst),
            })
            .collect())
    }

    pub fn revoke_agent_credential(&self, id: &str) -> Result<()> {
        let mut state = self.0.agents.lock().map_err(|_| Error::Storage)?;
        let key = state
            .clients
            .iter()
            .find_map(|(key, client)| (client.session == id).then(|| key.clone()))
            .ok_or(Error::Denied)?;
        if let Some(client) = state.clients.remove(&key) {
            client.active.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    pub fn revoke_all_agent_credentials(&self) -> Result<()> {
        let mut state = self.0.agents.lock().map_err(|_| Error::Storage)?;
        for (_, client) in std::mem::take(&mut state.clients) {
            client.active.store(false, Ordering::SeqCst);
        }
        Ok(())
    }

    pub fn revoke_agent_credentials(&self) -> Result<()> {
        self.revoke_all_agent_credentials()
    }

    pub(crate) fn agent_mcp(
        &self,
        token: &str,
        body: &[u8],
    ) -> std::result::Result<Option<Value>, AgentMcpError> {
        if body.len() > AGENT_MCP_MAX_BODY {
            return Err(AgentMcpError::TooLarge);
        }
        if !valid_agent_token(token) || !self.0.agent_access.load(Ordering::SeqCst) {
            return Err(AgentMcpError::Unauthorized);
        }
        let digest = hash(token);
        let (profile_id, session_id, active, confirmed) = {
            let mut state = self
                .0
                .agents
                .lock()
                .map_err(|_| AgentMcpError::Unavailable)?;
            let client = state
                .clients
                .get_mut(&digest)
                .ok_or(AgentMcpError::Unauthorized)?;
            if !client.active.load(Ordering::SeqCst) {
                return Err(AgentMcpError::Unauthorized);
            }
            let time = now();
            if client.window_start == 0
                || time < client.window_start
                || time - client.window_start >= AGENT_MCP_RATE_WINDOW_MS
            {
                client.window_start = time;
                client.requests = 0;
            }
            if client.requests >= AGENT_MCP_RATE_LIMIT as u32 {
                return Err(AgentMcpError::RateLimited);
            }
            client.requests += 1;
            (
                client.profile.clone(),
                client.session.clone(),
                client.active.clone(),
                client.confirmed.clone(),
            )
        };
        let routes = self
            .0
            .routes
            .lock()
            .map_err(|_| AgentMcpError::Unavailable)?
            .upgrade()
            .ok_or(AgentMcpError::Unauthorized)?;
        let profile = routes
            .profiles
            .get(&profile_id)
            .cloned()
            .ok_or(AgentMcpError::Unauthorized)?;
        let permissions = a::Permissions {
            send: profile.policy.dot.send,
            history: profile.policy.dot.history,
            ..a::Permissions::default()
        };
        if !permissions.send && !permissions.history {
            return Err(AgentMcpError::Unauthorized);
        }
        let scope = a::Scope {
            binding: profile.binding.clone(),
            session: session_id,
        };
        let remote = Remote {
            cloud: self.clone(),
            profile: profile.clone(),
            active: active.clone(),
            confirmed,
        };
        self.read(|ledger| remote.check(ledger, &scope))
            .map_err(|_| AgentMcpError::Unauthorized)?;
        let request: Value = serde_json::from_slice(body).map_err(|_| AgentMcpError::BadRequest)?;
        let mut input = serde_json::to_vec(&request).map_err(|_| AgentMcpError::BadRequest)?;
        input.push(b'\n');
        let ledger = RemoteLedger {
            cloud: self.clone(),
            profile,
            active,
        };
        let mut server = a::Server::remote_mcp(scope, permissions);
        let mut output = Vec::new();
        server
            .serve_frames(&remote, &ledger, input.as_slice(), &mut output)
            .map_err(|_| AgentMcpError::BadRequest)?;
        if output.is_empty() {
            return Ok(None);
        }
        let line = output
            .strip_suffix(b"\n")
            .ok_or(AgentMcpError::Unavailable)?;
        if line.contains(&b'\n') {
            return Err(AgentMcpError::Unavailable);
        }
        serde_json::from_slice(line)
            .map(Some)
            .map_err(|_| AgentMcpError::Unavailable)
    }
}

impl Host {
    pub fn set_agent_access(&self, on: bool) {
        self.cloud.set_agent_access(on);
    }

    pub fn agent_access_enabled(&self) -> bool {
        self.cloud.agent_access_enabled()
    }

    pub fn set_remote_access(&self, on: bool) {
        self.cloud.set_remote_access(on);
    }

    pub fn remote_access_enabled(&self) -> bool {
        self.cloud.remote_access_enabled()
    }

    pub fn issue_agent_credential(&self, profile: &str) -> Result<AgentCredential> {
        self.cloud.issue_agent_credential(profile)
    }

    pub fn agent_credential_status(&self, id: &str) -> Result<AgentCredentialStatus> {
        self.cloud.agent_credential_status(id)
    }

    pub fn agent_reply_received(&self, id: &str) -> Result<bool> {
        self.cloud.agent_reply_received(id)
    }

    pub fn agent_credential_confirmed(&self, id: &str) -> Result<bool> {
        self.cloud.agent_credential_confirmed(id)
    }

    pub fn remote_agent_confirmed(&self, id: &str) -> Result<bool> {
        self.cloud.remote_agent_confirmed(id)
    }

    pub fn agent_credentials(&self) -> Result<Vec<AgentCredentialStatus>> {
        self.cloud.agent_credentials()
    }

    pub fn revoke_agent_credential(&self, id: &str) -> Result<()> {
        self.cloud.revoke_agent_credential(id)
    }

    pub fn revoke_all_agent_credentials(&self) -> Result<()> {
        self.cloud.revoke_all_agent_credentials()
    }

    pub fn revoke_agent_credentials(&self) -> Result<()> {
        self.cloud.revoke_agent_credentials()
    }
}
