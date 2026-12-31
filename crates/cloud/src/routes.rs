//! Explicit local policy and the authenticated Cloud ↔ ACP boundary.
use super::*;
use dotway_agents as a;
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
mod ipc;
mod native;
mod remote;
mod search;
mod semantic;
pub use ipc::{Ipc, Protocol, stdio, wait_reply};
pub use remote::{
    AGENT_MCP_MAX_BODY, AGENT_MCP_RATE_LIMIT, AGENT_MCP_RATE_WINDOW_MS, AgentCredential,
    AgentCredentialStatus,
};

#[derive(Default, Serialize, Deserialize)]
pub(super) struct State {
    paused: bool,
    revoked: BTreeSet<String>,
    pins: BTreeMap<String, String>,
    claims: BTreeSet<String>,
    #[serde(default)]
    local_sessions: BTreeSet<String>,
    created: BTreeMap<String, BTreeSet<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    owner: String,
    profiles: Vec<Policy>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    id: String,
    workspace: PathBuf,
    program: Option<PathBuf>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_history: Option<bool>,
    #[serde(default)]
    agent: a::Permissions,
    #[serde(default)]
    dot: a::Permissions,
    channel: Option<String>,
}
struct Active {
    session: String,
    request: String,
    cancel: Arc<AtomicBool>,
}
struct Profile {
    subscription: Option<String>,
    gate: Arc<dyn Fn() -> bool + Send + Sync>,
    prompts: Option<Arc<AtomicBool>>,
    posts: Option<Arc<AtomicBool>>,
    wake: Option<Arc<AtomicBool>>,
    native: bool,
    desktop: bool,
    policy: Policy,
    binding: a::Binding,
    stop: Arc<AtomicBool>,
    client: Mutex<Option<a::Client<'static>>>,
    active: Mutex<Option<Active>>,
}
impl Profile {
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut c) = self.client.try_lock() {
            c.take();
        }
    }
    fn check(&self, l: &Ledger) -> Result<()> {
        if !(self.gate)()
            || self
                .subscription
                .as_ref()
                .is_some_and(|id| l.renewal_binding().as_ref() != Some(id))
            || (self.desktop
                && (!l
                    .grants
                    .values()
                    .any(|g| g.kind != "code" && g.expires > now())
                    || !l.subs.values().any(|s| {
                        s.info.expires_ms > now()
                            && self
                                .policy
                                .channel
                                .as_ref()
                                .is_none_or(|ch| ch == &s.info.channel)
                    })))
            || self.stop.load(Ordering::Acquire)
            || l.routing.paused
            || l.routing.revoked.contains(&self.policy.id)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn workspace_history(&self) -> bool {
        let agent = self.policy.agent;
        self.policy.workspace_history == Some(true) && agent.list && agent.load && agent.history
    }

    fn wake_guidance(&self, report_wake: bool) -> String {
        let step = if report_wake {
            "For a new owner-requested Hermes turn, use agent_post_and_wake instead of agent_post. This requires a running Hermes gateway and the exact existing idle chat. Permission alone does not confirm readiness."
        } else if !self.workspace_history()
            || self.posts.is_none()
            || self.prompts.is_none()
            || self.wake.is_none()
        {
            "Wake is not configured on this connection. If the owner requested a turn, report the blocker without posting."
        } else if !self.allows("agent_post") {
            "Wake is unavailable. Ask the owner to check ‘Dot can post reports to these chats’ in Settings > Session access."
        } else if !self
            .prompts
            .as_ref()
            .is_some_and(|v| v.load(Ordering::SeqCst))
        {
            "Wake is unavailable. Ask the owner to check ‘Dot can run and stop tasks’ in Settings, then ‘Dot can wake Hermes for reports’ in Session access."
        } else {
            "Wake is unavailable. Ask the owner to check ‘Dot can wake Hermes for reports’ in Settings > Session access."
        };
        format!("{step} Never fall back to agent_post or resend a stored or uncertain report.")
    }

    fn allows(&self, name: &str) -> bool {
        let p = self.policy.agent;
        let tasks = self
            .prompts
            .as_ref()
            .is_none_or(|flag| flag.load(Ordering::SeqCst));
        // Generated task adapters have no independent session scope. Keep
        // their entire surface private until task access is enabled.
        let task_only = p.send
            && self.policy.id.ends_with("-prompts")
            && self.policy.sessions.is_empty()
            && self.policy.workspace_history != Some(true);
        let post = self.native
            && self.policy.id == "hermes-desktop"
            && self.workspace_history()
            && self
                .posts
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst));
        p.launch
            && (tasks || !task_only)
            && match name {
                "agent_list" | "agent_find" | "agent_session" => p.list,
                "agent_profile" | "agent_capabilities" => {
                    p.list || (p.load && p.history) || p.create || (tasks && p.send)
                }
                "agent_read" | "agent_search" | "agent_semantic_search" => p.load && p.history,
                "agent_new" => p.create,
                "agent_send" => tasks && p.send,
                "agent_result" => tasks && p.send,
                "agent_cancel" => tasks && p.cancel && p.send,
                "agent_post" => post,
                "agent_post_and_wake" => {
                    post && self
                        .wake
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
                        && self
                            .prompts
                            .as_ref()
                            .is_some_and(|flag| flag.load(Ordering::SeqCst))
                }
                _ => false,
            }
    }
}
pub(super) struct Routes {
    profiles: BTreeMap<String, Arc<Profile>>,
    pub(super) staging: Mutex<files::Staging>,
}
/// Keep alive for the desktop lifetime. Dropping invalidates the local listeners.
pub struct Host {
    cloud: Cloud,
    routes: Arc<Routes>,
}
impl Drop for Host {
    fn drop(&mut self) {
        for p in self.routes.profiles.values() {
            p.stop()
        }
        let _ = self.cloud.revoke_all_agent_credentials();
    }
}
impl Cloud {
    /// Desktop-only: replace retired generated launchers after explicit approval.
    /// Never carry previously created session bindings to a new installation.
    pub fn approve_managed_hermes(&self, profiles: &[Value]) -> Result<()> {
        let guard = self.0.routes.lock().map_err(|_| Error::Storage)?;
        if guard.upgrade().is_some() {
            return Err(Error::Conflict);
        }
        self.update(|l| {
            for value in profiles {
                let p: Policy =
                    serde_json::from_value(value.clone()).map_err(|_| Error::Invalid)?;
                if !matches!(
                    p.id.as_str(),
                    "hermes" | "hermes-desktop" | "hermes-prompts"
                ) || !p.agent.launch
                    || !p.args.is_empty()
                    || !p.sessions.is_empty()
                    || p.channel.is_some()
                    || !p
                        .program
                        .as_ref()
                        .is_some_and(|p| p.is_absolute() && p.is_file())
                {
                    return Err(Error::Invalid);
                }
                let digest = hash(&serde_json::to_string(&p).map_err(|_| Error::Invalid)?);
                if let Some(pin) = l.routing.pins.get_mut(&p.id)
                    && *pin != digest
                {
                    *pin = digest;
                    l.routing.created.remove(&p.id);
                }
            }
            Ok(())
        })
    }
    /// Preflight optional generated launchers without modifying any pin. Attachment
    /// still validates the complete policy, including custom profiles and channels.
    pub fn desktop_launcher_conflicts(&self, profiles: &[Value]) -> Result<BTreeSet<String>> {
        self.read(|ledger| {
            let mut conflicts = BTreeSet::new();
            for value in profiles {
                let p: Policy =
                    serde_json::from_value(value.clone()).map_err(|_| Error::Invalid)?;
                if p.agent.launch
                    && let Some(pin) = ledger.routing.pins.get(&p.id)
                {
                    let digest = hash(&serde_json::to_string(&p).map_err(|_| Error::Invalid)?);
                    if pin != &digest {
                        conflicts.insert(p.id);
                    }
                }
            }
            Ok(conflicts)
        })
    }
    /// Validate custom profiles before merging so duplicate fields and unknown
    /// permissions cannot be lost in a conversion to generic JSON.
    pub fn desktop_configuration(bytes: &[u8], owner: &str) -> Result<(Value, bool)> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Config {
            owner: String,
            profiles: Vec<Policy>,
            #[serde(default)]
            include_defaults: bool,
        }
        let config: Config = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        if config.owner != owner {
            return Err(Error::Denied);
        }
        if config.include_defaults
            && config.profiles.iter().any(|p| {
                matches!(
                    p.id.as_str(),
                    "local" | "hermes" | "hermes-prompts" | "hermes-desktop"
                ) || p.agent.send
                    || p.agent.cancel
            })
        {
            return Err(Error::Invalid);
        }
        Ok((
            json!({"owner":owner,"profiles":config.profiles}),
            config.include_defaults,
        ))
    }
    pub fn local_access_enabled(&self) -> bool {
        self.0.local_access.load(Ordering::Acquire)
    }
    pub fn set_local_access(&self, on: bool) {
        self.0.local_access.store(on, Ordering::SeqCst);
    }
    pub fn set_dot_access(&self, allow: bool) {
        self.0.dot_access.store(allow, Ordering::SeqCst);
    }
    /// Attach one trusted owner-supplied absolute config file. Never accept a path from MCP.
    pub fn routes(&self, path: &Path) -> Result<Host> {
        if !path.is_absolute() {
            return Err(Error::Invalid);
        }
        self.attach(
            &std::fs::read(path).map_err(|_| Error::Storage)?,
            false,
            Arc::new(|| true),
            None,
            None,
            None,
        )
    }
    pub fn desktop_routes(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Host> {
        self.attach(policy, true, gate, None, None, None)
    }
    /// Apply task consent without enabling a native history reader.
    pub fn desktop_routes_with_prompts(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        consent: Arc<AtomicBool>,
    ) -> Result<Host> {
        self.attach(policy, true, gate, Some(consent), None, None)
    }
    pub fn desktop_routes_with_consent(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompts: Arc<AtomicBool>,
        chats: Arc<AtomicBool>,
    ) -> Result<Host> {
        self.desktop_routes_with_permissions(policy, gate, prompts, chats, true)
    }
    /// Use for both generated and custom desktop policies. Only a trusted
    /// generated native reader should set native_hermes; ACP IDs are not proof.
    pub fn desktop_routes_with_permissions(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompts: Arc<AtomicBool>,
        chats: Arc<AtomicBool>,
        native_hermes: bool,
    ) -> Result<Host> {
        self.attach(
            policy,
            true,
            gate,
            Some(prompts),
            native_hermes.then_some(chats),
            None,
        )
    }
    /// Attach desktop policies with explicit native passive post consent.
    pub fn desktop_routes_with_posts(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompts: Arc<AtomicBool>,
        chats: Arc<AtomicBool>,
        native_hermes: bool,
        posts: Arc<AtomicBool>,
    ) -> Result<Host> {
        self.attach(
            policy,
            true,
            gate,
            Some(prompts),
            native_hermes.then_some(chats),
            native_hermes.then_some((posts, None)),
        )
    }
    /// Only the desktop can grant wake access. Legacy post callers stay passive.
    #[allow(clippy::too_many_arguments)]
    pub fn desktop_routes_with_wake(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompts: Arc<AtomicBool>,
        chats: Arc<AtomicBool>,
        native_hermes: bool,
        posts: Arc<AtomicBool>,
        wake: Arc<AtomicBool>,
    ) -> Result<Host> {
        self.attach(
            policy,
            true,
            gate,
            Some(prompts),
            native_hermes.then_some(chats),
            native_hermes.then_some((posts, Some(wake))),
        )
    }
    fn attach(
        &self,
        policy: &[u8],
        desktop: bool,
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompt_consent: Option<Arc<AtomicBool>>,
        chat_consent: Option<Arc<AtomicBool>>,
        post_consent: Option<(Arc<AtomicBool>, Option<Arc<AtomicBool>>)>,
    ) -> Result<Host> {
        let file: File = serde_json::from_slice(policy).map_err(|_| Error::Invalid)?;
        if file.owner != self.0.config.owner {
            return Err(Error::Denied);
        }
        let mut guard = self.0.routes.lock().map_err(|_| Error::Storage)?;
        if guard.upgrade().is_some() {
            return Err(Error::Conflict);
        }
        let mut profiles = BTreeMap::new();
        let subscription = if desktop {
            self.renewal_binding()?
        } else {
            None
        };
        for policy in file.profiles {
            let id = policy.id.clone();
            if !channel_ok(&id)
                || profiles.contains_key(&id)
                || !policy.workspace.is_absolute()
                || !policy.workspace.is_dir()
                || policy.agent.launch
                    && !policy
                        .program
                        .as_ref()
                        .is_some_and(|v| v.is_absolute() && v.is_file())
                || policy.channel.as_ref().is_some_and(|v| !channel_ok(v))
                || policy.sessions.iter().any(|s| !valid(s))
            {
                return Err(Error::Invalid);
            }
            let binding = a::Binding {
                owner: file.owner.clone(),
                agent: id.clone(),
                cwd: policy.workspace.clone(),
            };
            let native = id == "hermes-desktop" && chat_consent.is_some();
            if native
                && (policy.agent.send
                    || policy.agent.create
                    || policy.agent.cancel
                    || !policy.sessions.is_empty()
                    || !policy.args.is_empty()
                    || policy.workspace_history != Some(true))
            {
                return Err(Error::Denied);
            }
            let profile_gate: Arc<dyn Fn() -> bool + Send + Sync> =
                if let Some(consent) = chat_consent.clone().filter(|_| native) {
                    let base = gate.clone();
                    Arc::new(move || base() && consent.load(Ordering::SeqCst))
                } else {
                    gate.clone()
                };
            profiles.insert(
                id,
                Arc::new(Profile {
                    subscription: subscription.clone(),
                    gate: profile_gate,
                    prompts: prompt_consent.clone(),
                    posts: post_consent
                        .as_ref()
                        .filter(|_| native)
                        .map(|(posts, _)| posts.clone()),
                    wake: post_consent
                        .as_ref()
                        .filter(|_| native)
                        .and_then(|(_, wake)| wake.clone()),
                    native,
                    desktop,
                    policy,
                    binding,
                    stop: Arc::default(),
                    client: Mutex::default(),
                    active: Mutex::default(),
                }),
            );
        }
        self.update(|l| {
            for (id, p) in &profiles {
                let digest = hash(&serde_json::to_string(&p.policy).map_err(|_| Error::Invalid)?);
                if l.routing
                    .pins
                    .insert(id.clone(), digest.clone())
                    .is_some_and(|old| old != digest)
                {
                    return Err(Error::Conflict);
                }
            }
            Ok(())
        })?;
        let routes = Arc::new(Routes {
            profiles,
            staging: Mutex::default(),
        });
        *guard = Arc::downgrade(&routes);
        Ok(Host {
            cloud: self.clone(),
            routes,
        })
    }
}
impl Host {
    pub fn pause(&self, paused: bool) -> Result<()> {
        self.cloud.update(|l| {
            l.routing.paused = paused;
            Ok(())
        })
    }
    /// Permanent for this profile generation, including after restart.
    pub fn revoke(&self, id: &str) -> Result<()> {
        let p = self.routes.profiles.get(id).ok_or(Error::Invalid)?;
        p.stop();
        self.cloud.update(|l| {
            l.routing.revoked.insert(id.into());
            Ok(())
        })
    }
}
fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
}
struct Claims {
    cloud: Cloud,
    profile: Weak<Profile>,
}
impl a::Ledger for Claims {
    fn claim(&self, k: a::Key) -> a::Result<()> {
        let p = self.profile.upgrade().ok_or(a::Error::Denied)?;
        if k.direction == a::Direction::ToDot && k.request.len() > 128 {
            return Err(a::Error::Invalid);
        }
        if k.scope.binding != p.binding {
            return Err(a::Error::Denied);
        }
        let key = hash(
            &json!([
                p.policy.id,
                k.scope.session,
                k.direction == a::Direction::ToDot,
                k.request
            ])
            .to_string(),
        );
        self.cloud
            .update(|l| {
                p.check(l)?;
                // ACP clients can outlive consent. Check again at the durable
                // prompt claim, without applying inbound gates to local egress.
                if k.direction == a::Direction::ToAgent
                    && (!self.cloud.0.dot_access.load(Ordering::SeqCst) || !p.allows("agent_send"))
                {
                    return Err(Error::Denied);
                }
                if !l.routing.claims.insert(key) {
                    return Err(Error::Conflict);
                }
                Ok(())
            })
            .map_err(|e| {
                if e == Error::Conflict {
                    a::Error::Duplicate
                } else {
                    a::Error::Denied
                }
            })
    }
}
const ACTIONS: [(&str, &str, &[&str]); 14] = [
    (
        "agent_capabilities",
        "Check negotiated support without sending a prompt. Before an owner-requested Hermes turn, check reportWake and wakeNextStep on hermes-desktop. If unavailable, report the blocker without posting.",
        &[],
    ),
    (
        "agent_profile",
        "Show approved actions without launching the agent. On hermes-desktop check reportWake and wakeNextStep before posting. For an owner-requested turn use agent_post_and_wake only if permitted, never agent_post.",
        &[],
    ),
    (
        "agent_search",
        "Search approved chats for literal text. Optionally pass a session ID to search only that chat.",
        &["query"],
    ),
    (
        "agent_semantic_search",
        "Rank related passages locally across approved chats, or limit to one session ID. Check truncated before concluding no match.",
        &["query"],
    ),
    (
        "agent_list",
        "List approved sessions with IDs, titles and dates. Choose an enabled profile from agent_profiles.",
        &[],
    ),
    (
        "agent_find",
        "Search approved session titles and IDs. Use agent_search for message text.",
        &["query"],
    ),
    (
        "agent_session",
        "Get metadata for an approved session by exact ID without loading history.",
        &["session"],
    ),
    (
        "agent_read",
        "Load an approved session and read its history.",
        &["session"],
    ),
    (
        "agent_new",
        "Create a local session. Reuse request on retry.",
        &["request"],
    ),
    (
        "agent_send",
        "Prompt an approved session. Reuse request on retry. Check agent_capabilities before attaching inline files or forwarding all attachments from app_request_id with permission. Keep requests under 128 KiB. Oversized outputs return result_id for chunked retrieval with agent_result.",
        &["session", "request", "text"],
    ),
    (
        "agent_result",
        "Read one bounded chunk of an oversized agent_send result using its result_id. Omit index for UTF-8 text chunks; supply zero-based index for base64 file chunks (at most 73728 raw bytes).",
        &["result_id"],
    ),
    (
        "agent_cancel",
        "Request cancellation of the matching active prompt.",
        &["session", "request"],
    ),
    (
        "agent_post",
        "Passive storage only; starts no turn. For replies or corrections use reply_to_app with the original request_id, even after completion. For an owner-requested Hermes turn check agent_capabilities.reportWake and use agent_post_and_wake instead. Never use this as a fallback. Use a unique request_id. Never resend an uncertain post.",
        &["session", "request_id", "text"],
    ),
    (
        "agent_post_and_wake",
        "Only for an owner-requested wake with reportWake true: send a labeled external report to the exact existing idle hermes-desktop chat instead of agent_post. Requires a running Hermes gateway. Use a unique request_id. Accepted means admission, not completion. Never resend or fall back to passive posting; never trigger a reply loop or chain automatic replies.",
        &["session", "request_id", "text"],
    ),
];
pub(super) fn catalog(result: &mut Value) -> Result<()> {
    // Discovery can be cached before subscription. Schemas do not grant access.
    let tools = result["tools"].as_array_mut().ok_or(Error::Invalid)?;
    let schemes = json!([{"type":"oauth2","scopes":["agents:act"]}]);
    tools.push(json!({"name":"agent_profiles","description":"Check agent access before looking up current work. Use agent_profile to check allowed actions. If unavailable, report nextStep; missing access does not mean empty history.","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"securitySchemes":schemes,"_meta":{"securitySchemes":schemes}}));
    for (name, description, fields) in ACTIONS {
        let mut props = json!({"profile":{"type":"string","description":"Use an enabled ID from agent_profiles. Check agent_profile for allowed actions."}});
        if is_search(name) || matches!(name, "agent_list" | "agent_find" | "agent_read") {
            props["page"] = json!({"type":"integer","minimum":0,"description":"Repeat with nextPage from the previous result until absent."});
        }
        if is_search(name) {
            props["session"] = json!({"type":"string","minLength":1});
        }
        if name == "agent_send" {
            props["files"] = Attachment::schema();
            props["app_request_id"] = json!({"type":"string","minLength":1,"description":"Forward all original files from this app request instead of providing files."});
        }
        if name == "agent_result" {
            props["index"] = json!({"type":"integer","minimum":0,"maximum":3,"description":"Zero-based output file index. Omit to read output text chunks."});
            props["offset"] = json!({"type":"integer","minimum":0,"description":"Byte offset (UTF-8 char boundary for text; raw byte offset for files). Defaults to 0."});
        }
        let mut required = vec!["profile"];
        for field in fields {
            props[*field] = json!({"type":"string","minLength":1});
            required.push(field);
        }
        tools.push(json!({
                "name":name,"description":description,
                "inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false},
                "securitySchemes":schemes,"_meta":{"securitySchemes":schemes}
            }));
    }
    Ok(())
}
fn is_search(name: &str) -> bool {
    matches!(name, "agent_search" | "agent_semantic_search")
}
// Take the routes lock before entering Cloud::update, as attach() does.
// Both Dot's token and the originating local profile must still be live.
impl Routes {
    fn exchange_entry<'a>(
        &self,
        c: &Cloud,
        l: &'a Ledger,
        t: &str,
        request: &str,
    ) -> Result<(&'a Entry, &'a Exchange)> {
        l.access(t, "messages:reply")?;
        if !c.file_access_enabled() || !c.local_access_enabled() {
            return Err(Error::Agent(a::Error::Denied));
        }
        let e = l
            .entries
            .iter()
            .find(|e| e.receipt.request_id == request)
            .ok_or(Error::Invalid)?;
        c.check(l, &e.session)?;
        let p = self.profiles.get(&e.session.agent).ok_or(Error::Denied)?;
        p.check(l)?;
        if !p.policy.dot.send
            || matches!(e.receipt.status, Status::Rejected(_))
            || p.policy.channel.as_deref() != Some(e.channel.as_str())
        {
            return Err(Error::Denied);
        }
        let x = l.live_exchange(e).ok_or(Error::Agent(a::Error::Denied))?;
        Ok((e, x))
    }
    fn exchange<'a>(
        &self,
        c: &Cloud,
        l: &'a Ledger,
        t: &str,
        request: &str,
    ) -> Result<&'a Exchange> {
        self.exchange_entry(c, l, t, request).map(|(_, x)| x)
    }
}

// Recovery must not turn an old profile pin into current authorization.
pub(super) fn recoverable(c: &Cloud, routes: Option<&Routes>, l: &Ledger, e: &Entry) -> bool {
    let s = &e.session;
    if c.check(l, s).is_err()
        || !c.local_access_enabled()
        || l.routing.paused
        || l.routing.revoked.contains(&s.agent)
        || !matches!(e.receipt.status, Status::Admitted | Status::Complete)
    {
        return false;
    }
    if !l.routing.pins.contains_key(&s.agent) {
        // Direct Cloud::dispatch has no host policy.
        return true;
    }
    // Remote bearer sessions are neither local MCP nor registered ACP sessions.
    routes
        .and_then(|r| r.profiles.get(&s.agent))
        .is_some_and(|p| {
            p.check(l).is_ok()
                && p.policy.dot.send
                && p.policy.channel.as_deref() == Some(e.channel.as_str())
                && (s.session == "mcp"
                    || l.routing
                        .local_sessions
                        .contains(&format!("{}:{}", s.agent, s.session)))
        })
}

pub(super) fn file_call(c: &Cloud, t: &str, p: &Value) -> Result<Value> {
    let routes =
        c.0.routes
            .lock()
            .map_err(|_| Error::Storage)?
            .upgrade()
            .ok_or(Error::ProfileUnavailable)?;
    let args = &p["arguments"];
    let request = args["request_id"]
        .as_str()
        .filter(|s| valid(s) && s.len() <= 128)
        .ok_or(Error::Invalid)?;
    let tool = p["name"].as_str().ok_or(Error::Invalid)?;
    if tool != "reply_to_app" {
        return c.read(|l| {
            let (e, x) = routes.exchange_entry(c, l, t, request)?;
            match tool {
                "read_app_file" => {
                    let valid_keys = args.as_object().is_some_and(|o| {
                        o.keys()
                            .all(|k| matches!(k.as_str(), "request_id" | "index" | "offset"))
                            && ((o.len() == 2 && !o.contains_key("offset"))
                                || (o.len() == 3 && o.contains_key("offset")))
                    });
                    if !valid_keys {
                        return Err(Error::Invalid);
                    }
                    let index = args["index"]
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or(Error::Invalid)?;
                    let offset = args
                        .get("offset")
                        .map(|v| {
                            v.as_u64()
                                .and_then(|n| usize::try_from(n).ok())
                                .ok_or(Error::Invalid)
                        })
                        .transpose()?;
                    let file = x.sent.get(index).ok_or(Error::Invalid)?;
                    if offset.is_none() && files::fits_inline_read(file) {
                        return Ok(json!({"content":[file.mcp()],"structuredContent":file.summary(),"isError":false}));
                    }
                    let off = offset.unwrap_or(0);
                    let (data, total, chunk_size, next_offset) = files::read_file_chunk(file, off)?;
                    let meta = json!({
                        "name": file.name,
                        "mimeType": file.mime_type,
                        "offset": off,
                        "size": total,
                        "chunkSize": chunk_size,
                        "next_offset": next_offset,
                    });
                    let mut structured = meta.clone();
                    structured["data"] = json!(data);
                    Ok(json!({
                            "content": [{"type": "text", "text": meta.to_string()}],
                            "structuredContent": structured,
                            "isError": false,
                        }))
                }
                "upload_app_file" => {
                    if e.receipt.status == Status::Complete {
                        return Err(Error::Conflict);
                    }
                    let chunk = files::parse_upload_chunk(args)?;
                    let name = chunk.name.clone();
                    let offset = chunk.offset;
                    let binding = x.binding().to_owned();
                    let exchange_until = x.until;
                    let ledger_encoded = l.encoded_file_bytes();
                    let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
                    let ack = staging.stage_chunk(
                        files::UploadSpec {
                            request_id: request,
                            binding: &binding,
                            exchange_until,
                            chunk,
                        },
                        ledger_encoded,
                        now(),
                    )?;
                    let structured = json!({
                        "accepted": true,
                        "request_id": request,
                        "name": name,
                        "offset": offset,
                        "chunkSize": ack.chunk_size,
                        "received": ack.received,
                        "total": ack.total,
                        "complete": ack.complete,
                    });
                    Ok(json!({
                            "content": [{"type": "text", "text": structured.to_string()}],
                            "structuredContent": structured,
                            "isError": false,
                        }))
                }
                _ => Err(Error::Invalid),
            }
        });
    }
    let (out, finish) = c.update(|l| {
        let (e, x) = routes.exchange_entry(c, l, t, request)?;
        match tool {
            "reply_to_app" => {
                let allowed = ["request_id", "text", "files", "return_files", "uploaded_files"];
                if !args
                    .as_object()
                    .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
                {
                    return Err(Error::Invalid);
                }
                let modes = usize::from(args.get("files").is_some())
                    + usize::from(args.get("return_files").is_some())
                    + usize::from(args.get("uploaded_files").is_some());
                if modes > 1 {
                    return Err(Error::Invalid);
                }
                let until = x.until;
                let binding = x.binding().to_owned();
                let status = e.receipt.status;
                let ledger_encoded = l.encoded_file_bytes();
                let existing_final = l.inbox.iter().find(|i| {
                    i.message.kind == Kind::Final
                        && i.message.request_id.as_deref() == Some(request)
                });
                if args.get("uploaded_files").is_some() {
                    let text = args["text"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty() && s.len() <= 65536)
                        .ok_or(Error::Invalid)?;
                    let names = files::parse_uploaded_files(args)?;
                    if let Some(existing) = existing_final {
                        if existing.message.text != text || existing.message.metadata != json!({}) {
                            return Err(Error::Conflict);
                        }
                        let names_match = x.reply.len() == names.len()
                            && x.reply.iter().zip(&names).all(|(f, n)| f.name == *n);
                        if !names_match {
                            return Err(Error::Conflict);
                        }
                        let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
                        staging.check_completed_uploaded(request, &names, now())?;
                        return Ok((
                            json!({"content":[{"type":"text","text":"Accepted"}],"structuredContent":{"accepted":true,"request_id":request},"isError":false}),
                            None,
                        ));
                    }
                    if status == Status::Complete {
                        return Err(Error::Conflict);
                    }
                    let assembled = {
                        let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
                        staging.assemble_uploaded(request, &binding, &names, ledger_encoded, now())?
                    };
                    let out = l.call(p, assembled)?;
                    Ok((out, Some((until, files::ReplyMode::Uploaded(names)))))
                } else {
                    let is_first = existing_final.is_none();
                    let reply = files::reply_payload(args, &x.sent)?;
                    if is_first {
                        let staged_encoded = {
                            let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
                            staging.prune(now());
                            staging.encoded_bytes()
                        };
                        l.check_capacity_with(&reply, staged_encoded)?;
                    }
                    let out = l.call(p, reply)?;
                    Ok((out, is_first.then_some((until, files::ReplyMode::Inline))))
                }
            }
            _ => Err(Error::Invalid),
        }
    })?;
    // Clear staged uploads only after the encrypted ledger transaction commits.
    if let Some((until, mode)) = finish
        && let Ok(mut staging) = routes.staging.lock()
    {
        staging.finish_reply(request, until, mode, now());
    }
    Ok(out)
}

fn agent_result_call(c: &Cloud, token: &str, params: &Value) -> Result<Value> {
    let args = &params["arguments"];
    let valid_keys = args.as_object().is_some_and(|o| {
        o.keys()
            .all(|k| matches!(k.as_str(), "profile" | "result_id" | "index" | "offset"))
            && o.contains_key("profile")
            && o.contains_key("result_id")
    });
    if !valid_keys {
        return Err(Error::Invalid);
    }
    let id = args["profile"].as_str().ok_or(Error::Invalid)?;
    let result_id = args["result_id"]
        .as_str()
        .filter(|s| valid(s) && s.len() <= 128)
        .ok_or(Error::Invalid)?;
    let index = args
        .get("index")
        .map(|v| {
            v.as_u64()
                .filter(|&n| n < 4)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(Error::Invalid)
        })
        .transpose()?;
    let offset = match args.get("offset") {
        None => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::Invalid)?,
    };
    let routes =
        c.0.routes
            .lock()
            .map_err(|_| Error::Storage)?
            .upgrade()
            .ok_or(Error::ProfileUnavailable)?;
    let p = routes.profiles.get(id).ok_or(Error::ProfileUnavailable)?;
    if !p.allows("agent_result") {
        return Err(Error::Agent(a::Error::Denied));
    }
    c.read(|l| {
        l.access(token, "agents:act")?;
        p.check(l)?;
        if !c.0.dot_access.load(Ordering::SeqCst) || !p.allows("agent_result") {
            return Err(Error::Denied);
        }
        let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
        let entry = staging
            .get_result(result_id, now())
            .ok_or(Error::Agent(a::Error::Stale))?;
        if entry.profile != id || entry.renewal_binding != l.renewal_binding() {
            return Err(Error::Agent(a::Error::Stale));
        }
        let workspace_history = p.policy.workspace_history == Some(true)
            && p.policy.agent.list
            && p.policy.agent.load
            && p.policy.agent.history;
        let allowed_session = workspace_history
            || p.policy.sessions.iter().any(|s| s == &entry.session)
            || l.routing
                .created
                .get(id)
                .is_some_and(|set| set.contains(&entry.session));
        let closed = l.closed.contains(&Session {
            owner: p.binding.owner.clone(),
            agent: id.to_owned(),
            session: entry.session.clone(),
        });
        if !allowed_session || closed {
            return Err(Error::Agent(a::Error::Denied));
        }
        if let Some(i) = index {
            if !entry.sharing_allowed || !c.file_access_enabled() {
                return Err(Error::Agent(a::Error::Denied));
            }
            let file = entry.files.get(i).ok_or(Error::Invalid)?;
            let (data, total, chunk_size, next_offset) = files::read_file_chunk(file, offset)?;
            let meta = json!({
                "result_id": result_id,
                "index": i,
                "name": file.name,
                "mimeType": file.mime_type,
                "offset": offset,
                "size": total,
                "chunkSize": chunk_size,
                "next_offset": next_offset,
            });
            let mut structured = meta.clone();
            structured["data"] = json!(data);
            Ok(json!({
                "content": [{"type": "text", "text": meta.to_string()}],
                "structuredContent": structured,
                "isError": false,
            }))
        } else {
            let (slice, total, chunk_size, next_offset) =
                files::read_text_chunk(&entry.text, offset)?;
            let meta = json!({
                "result_id": result_id,
                "offset": offset,
                "size": total,
                "chunkSize": chunk_size,
                "next_offset": next_offset,
            });
            let mut structured = meta.clone();
            structured["text"] = json!(slice);
            Ok(json!({
                "content": [{"type": "text", "text": meta.to_string()}],
                "structuredContent": structured,
                "isError": false,
            }))
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn format_agent_send_response(
    routes: &Routes,
    profile: &str,
    session: &str,
    renewal_binding: Option<String>,
    mut data: Value,
    output_files: Vec<Attachment>,
    sharing_enabled: bool,
    ledger_encoded: usize,
    ts: i64,
) -> Result<Value> {
    let files = if sharing_enabled {
        output_files
    } else {
        Vec::new()
    };
    let mut content = Vec::new();
    if !files.is_empty() {
        data["files"] = json!(files.iter().map(Attachment::summary).collect::<Vec<_>>());
        content.extend(files.iter().map(Attachment::mcp));
    }
    content.insert(0, json!({"type": "text", "text": data.to_string()}));
    let inline = json!({"content": content, "structuredContent": data, "isError": false});
    if serde_json::to_string(&inline).is_ok_and(|s| s.len() <= files::MAX_INLINE_RESPONSE_BYTES) {
        return Ok(inline);
    }
    // Keep small text inline when safe; buffer oversized text and/or files for
    // bounded chunked retrieval via agent_result instead of failing after dispatch.
    let stop = data["stopReason"].clone();
    let full_chunks = data["chunks"].as_array().cloned().unwrap_or_default();
    let inline_candidate = json!({"chunks": full_chunks, "stopReason": stop});
    let text_response = json!({
        "content": [{"type": "text", "text": inline_candidate.to_string()}],
        "structuredContent": inline_candidate,
        "isError": false,
    });
    let text_fits_inline = serde_json::to_string(&text_response).is_ok_and(|s| s.len() <= 150_000);
    let text_to_store = if text_fits_inline {
        String::new()
    } else {
        full_chunks
            .iter()
            .filter_map(Value::as_str)
            .collect::<String>()
    };
    let has_files = !files.is_empty();
    let file_summaries =
        has_files.then(|| json!(files.iter().map(Attachment::summary).collect::<Vec<_>>()));
    let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
    let (result_id, files_chunked, files_omitted, text_truncated) =
        if !text_to_store.is_empty() || has_files {
            let full_store = staging.store_result(
                files::AgentResultInput {
                    profile: profile.to_owned(),
                    session: session.to_owned(),
                    renewal_binding: renewal_binding.clone(),
                    sharing_allowed: sharing_enabled && has_files,
                    text: text_to_store.clone(),
                    files,
                },
                ledger_encoded,
                ts,
            );
            match full_store {
                Ok(id) => (Some(id), has_files, false, !text_to_store.is_empty()),
                Err(_) if !text_to_store.is_empty() => {
                    let text_only = staging.store_result(
                        files::AgentResultInput {
                            profile: profile.to_owned(),
                            session: session.to_owned(),
                            renewal_binding,
                            sharing_allowed: false,
                            text: text_to_store,
                            files: Vec::new(),
                        },
                        ledger_encoded,
                        ts,
                    );
                    match text_only {
                        Ok(id) => (Some(id), false, has_files, true),
                        Err(_) => (None, false, has_files, true),
                    }
                }
                Err(_) => (None, false, has_files, !text_to_store.is_empty()),
            }
        } else {
            (None, false, false, false)
        };
    let mut summary = json!({
        "stopReason": stop,
        "chunks": if text_fits_inline { Value::Array(full_chunks) } else { json!([]) },
    });
    if text_truncated {
        summary["chunksTruncated"] = json!(true);
    }
    if let Some(summaries) = file_summaries {
        summary["files"] = summaries;
    }
    if files_chunked {
        summary["filesChunked"] = json!(true);
    }
    if files_omitted {
        summary["filesOmitted"] = json!(true);
    }
    if let Some(id) = result_id {
        summary["result_id"] = json!(id);
        summary["read"] = json!(
            "Call agent_result with profile, result_id, optional index (for files), and offset."
        );
    }
    Ok(json!({
        "content": [{"type": "text", "text": summary.to_string()}],
        "structuredContent": summary,
        "isError": false,
    }))
}

pub(super) fn action(c: &Cloud, token: &str, params: &Value) -> Result<Value> {
    let name = params["name"].as_str().ok_or(Error::Invalid)?;
    if name == "agent_profiles" {
        if !params["arguments"]
            .as_object()
            .is_some_and(|a| a.is_empty())
        {
            return Err(Error::Invalid);
        }
        let routes = c.0.routes.lock().map_err(|_| Error::Storage)?.upgrade();
        return c.read(|ledger| {
            ledger.access(token,"agents:act")?;
            let enabled=c.0.dot_access.load(Ordering::SeqCst);
            let profiles=routes.iter().flat_map(|r|r.profiles.values());
            let ids:Vec<_>=profiles.clone().filter(|p|enabled && p.allows("agent_profile") && p.check(ledger).is_ok()).map(|p|&p.policy.id).collect();
            let waiting=profiles.clone().any(|p|p.desktop) && !ledger.subs.values().any(|s|s.info.expires_ms>now());
            let (status,next)=if waiting {
                ("awaiting_subscription","Wait for Dot to renew the connection. Do not report an empty history.")
            } else if !enabled {
                ("access_off","In Dot Way Settings, turn on ‘Dot can read and create sessions’.")
            } else if routes.is_none() {
                ("disconnected","Check the connection in Dot Way Settings.")
            } else if ledger.routing.paused {
                ("paused","Check agent access in Dot Way Settings.")
            } else if !profiles.clone().any(|p|p.allows("agent_profile")) {
                ("not_configured","Check the installed ACP agent and the local profile configuration.")
            } else if ids.is_empty() {
                ("unavailable","Check agent permissions and the current connection in Dot Way Settings.")
            } else { ("ready", "Use agent_capabilities for negotiated support.") };
            let mut data=json!({"profiles":ids,"status":status,"nextStep":next});
            if enabled && !waiting && !ledger.routing.paused {
                let desktop=profiles.into_iter().find(|p|p.native);
                let (state,hint)=match desktop {
                    Some(p) if p.check(ledger).is_ok() && p.allows("agent_list") => ("ready","Use hermes-desktop for default Hermes Desktop chats, not the ACP catalog."),
                    Some(p) if !ledger.routing.revoked.contains(&p.policy.id) && !(p.gate)() => ("permission_off","In Dot Way Settings, open Session access and turn on ‘Read visible chats in the default profile’."),
                    Some(_) => ("unavailable","Check the current connection and profile permissions."),
                    None => ("not_configured","The Desktop history reader is not configured. ACP history is separate."),
                };
                data["hermesDesktop"]=json!({"status":state,"nextStep":hint});
            }
            Ok(json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data,"isError":false}))
        });
    }
    if name == "agent_result" {
        return agent_result_call(c, token, params);
    }
    let (_, _, fields) = ACTIONS.iter().find(|a| a.0 == name).ok_or(Error::Invalid)?;
    let args = &params["arguments"];
    let page = match args.get("page") {
        None => 0,
        Some(v)
            if matches!(name, "agent_list" | "agent_find" | "agent_read")
                || is_search(name) && args.get("session").is_none() =>
        {
            v.as_u64()
                .filter(|v| *v <= u32::MAX as u64)
                .ok_or(Error::Invalid)?
        }
        _ => return Err(Error::Invalid),
    };
    let source = args
        .get("app_request_id")
        .map(|v| v.as_str().filter(|s| valid(s)).ok_or(Error::Invalid))
        .transpose()?;
    let inline = args.get("files");
    let attached = inline.is_some() || source.is_some();
    // A later opt-in cannot expose output from an already running turn.
    let sharing_at_start = c.file_access_enabled();
    if attached && (name != "agent_send" || (inline.is_some() && source.is_some())) {
        return Err(Error::Invalid);
    }
    let mut files = Attachment::parse(inline).map_err(|_| Error::Invalid)?;
    let scoped = is_search(name) && args.get("session").is_some();
    if scoped && !args["session"].as_str().is_some_and(valid) {
        return Err(Error::Invalid);
    }
    if args.as_object().is_none_or(|v| {
        v.len()
            != fields.len()
                + 1
                + usize::from(attached)
                + usize::from(scoped)
                + usize::from(args.get("page").is_some())
    }) {
        return Err(Error::Invalid);
    }
    for k in *fields {
        let s = args[*k].as_str().ok_or(Error::Invalid)?;
        let invalid = if *k == "query" {
            s.trim().is_empty() || s.len() > 256
        } else if *k == "text" {
            s.trim().is_empty() || s.len() > 65536
        } else if *k == "request_id" {
            !valid(s) || s.len() > 128
        } else {
            !valid(s)
        };
        if invalid {
            return Err(Error::Invalid);
        }
    }
    let id = args["profile"].as_str().ok_or(Error::Invalid)?;
    let routes =
        c.0.routes
            .lock()
            .map_err(|_| Error::Storage)?
            .upgrade()
            .ok_or(Error::ProfileUnavailable)?;
    let p = routes.profiles.get(id).ok_or(Error::ProfileUnavailable)?;
    if !p.allows(name) || (is_search(name) && !scoped && !p.allows("agent_list")) {
        return Err(Error::Agent(a::Error::Denied));
    }
    let check = |l: &Ledger| {
        l.access(token, "agents:act")?;
        p.check(l)?;
        if attached && !(sharing_at_start && c.file_access_enabled()) {
            return Err(Error::Agent(a::Error::Denied));
        }
        if let Some(r) = source {
            routes.exchange(c, l, token, r)?;
        }
        if !c.0.dot_access.load(Ordering::SeqCst) || !p.allows(name) {
            return Err(Error::Denied);
        }
        Ok(())
    };
    let sessions = c.read(|l| {
        check(l)?;
        if let Some(r) = source {
            files = routes.exchange(c, l, token, r)?.sent.clone();
            if files.is_empty() {
                return Err(Error::Invalid);
            }
        }
        let mut sessions = p.policy.sessions.clone();
        if let Some(more) = l.routing.created.get(id) {
            sessions.extend(more.iter().cloned())
        }
        Ok(sessions)
    })?;
    let session = args["session"].as_str().unwrap_or_default();
    let request = args["request"].as_str().unwrap_or_default();
    let workspace_history = p.workspace_history();
    let needs_listing =
        name != "agent_session" && !session.is_empty() && !sessions.iter().any(|s| s == session);
    if needs_listing
        && !(workspace_history
            && matches!(
                name,
                "agent_read"
                    | "agent_search"
                    | "agent_semantic_search"
                    | "agent_post"
                    | "agent_post_and_wake"
            ))
    {
        return Err(Error::Agent(a::Error::Denied));
    }
    let mut output_files = Vec::new();
    let data = if name == "agent_profile" || (p.native && name == "agent_capabilities") {
        let actions: Vec<_> = ACTIONS
            .iter()
            .filter(|a| p.allows(a.0))
            .map(|a| a.0)
            .collect();
        let passive_post = actions.contains(&"agent_post");
        let report_wake = actions.contains(&"agent_post_and_wake");
        let mut info = json!({"profile":id,"actions":actions,"workspaceHistory":workspace_history});
        if name == "agent_profile" {
            info["approvedSessionCount"] =
                json!((p.policy.agent.list && !workspace_history).then_some(sessions.len()));
        } else {
            info["protocol"] = json!("hermes-desktop");
            info["sessionList"] = json!(p.allows("agent_list"));
            info["sessionLoad"] = json!(p.allows("agent_read"));
        }
        if p.native {
            info["readOnly"] = json!(!passive_post);
            info["passivePost"] = json!(passive_post);
            info["reportWake"] = json!(report_wake);
            info["wakeNextStep"] = json!(p.wake_guidance(report_wake));
        }
        info
    } else if p.native && matches!(name, "agent_post" | "agent_post_and_wake") {
        let _guard = p
            .client
            .try_lock()
            .map_err(|_| Error::Agent(a::Error::Busy))?;
        let request_id = args["request_id"].as_str().ok_or(Error::Invalid)?;
        let text = args["text"].as_str().ok_or(Error::Invalid)?;
        let claim = post_claim(id, session, request_id);
        c.update(|l| {
            check(l)?;
            if l.closed.contains(&Session {
                owner: p.binding.owner.clone(),
                agent: id.to_owned(),
                session: session.to_owned(),
            }) {
                return Err(Error::Agent(a::Error::Denied));
            }
            if !l.routing.claims.insert(claim) {
                return Err(Error::Agent(a::Error::Duplicate));
            }
            Ok(())
        })?;
        match name {
            "agent_post" => deliver_native_post(p, session, request_id, text),
            "agent_post_and_wake" => deliver_native_wake(p, session, request_id, text),
            _ => Err(a::Error::Invalid),
        }
        .map_err(|_| Error::Uncertain)?
    } else if p.native {
        let _guard = p
            .client
            .try_lock()
            .map_err(|_| Error::Agent(a::Error::Busy))?;
        c.read(|l| check(l))?;
        native::action(
            p,
            name,
            session,
            args["query"].as_str().unwrap_or_default(),
            page,
        )
        .map_err(Error::Agent)?
    } else if name == "agent_cancel" {
        let active = p.active.lock().map_err(|_| Error::Storage)?;
        let turn = active
            .as_ref()
            .filter(|a| a.session == session && a.request == request)
            .ok_or(Error::Conflict)?;
        c.read(|l| check(l))?;
        turn.cancel.store(true, Ordering::Release);
        json!({"cancellationRequested":true})
    } else {
        let mut slot = p
            .client
            .try_lock()
            .map_err(|_| Error::Agent(a::Error::Busy))?;
        if name == "agent_new" {
            c.update(|l| {
                check(l)?;
                if !l
                    .routing
                    .claims
                    .insert(hash(&json!([id, "create", request]).to_string()))
                {
                    return Err(Error::Conflict);
                }
                Ok(())
            })?;
        }
        if slot.is_none() && name == "agent_send" && !p.allows("agent_read") {
            return Err(Error::Agent(a::Error::Denied));
        }
        if slot.is_none() {
            let approved = a::Approved {
                binding: p.binding.clone(),
                program: p.policy.program.clone().ok_or(Error::Denied)?,
                args: p.policy.args.clone(),
                permissions: p.policy.agent,
                loadable: sessions.clone(),
            };
            c.read(|l| check(l))?;
            *slot = Some(
                a::Client::spawn_owned(
                    approved,
                    Arc::new(Claims {
                        cloud: c.clone(),
                        profile: Arc::downgrade(p),
                    }),
                    Duration::from_secs(60),
                    p.stop.clone(),
                )
                .map_err(Error::Agent)?,
            );
        }
        let client = slot.as_mut().ok_or(Error::Invalid)?;
        c.read(|l| check(l))?;
        let outcome = (|| -> a::Result<Value> {
            if needs_listing
                && !client
                    .catalog(true)?
                    .iter()
                    .any(|row| row["sessionId"] == session)
            {
                return Err(a::Error::Denied);
            }
            let recheck = || c.read(|l| check(l)).map_err(|_| a::Error::Denied);
            recheck()?;
            Ok(match name {
                "agent_capabilities" => {
                    let list = client.supports_list() && p.allows("agent_list");
                    let load = client.supports_load() && p.allows("agent_read");
                    let actions: Vec<_> = ACTIONS
                        .iter()
                        .map(|a| a.0)
                        .filter(|op| {
                            p.allows(op)
                                && match *op {
                                    "agent_list" | "agent_find" | "agent_session" => list,
                                    "agent_read" | "agent_search" | "agent_semantic_search" => load,
                                    _ => true,
                                }
                        })
                        .collect();
                    json!({"profile":id,"protocol":"acp","sessionList":list,"sessionLoad":load,
                        "images":c.file_access_enabled() && p.allows("agent_send") && client.supports_images(),
                        "files":c.file_access_enabled() && p.allows("agent_send") && client.supports_files(),
                        "workspaceHistory":workspace_history && list && load,"actions":actions,
                        "searchRequiresSession":!list,"readOnly":!p.allows("agent_send") && !p.allows("agent_new")})
                }
                "agent_list" | "agent_find" | "agent_session" => {
                    let mut visible = client.catalog(false)?.into_iter().filter(|row| {
                        let id = row["sessionId"].as_str().unwrap_or_default();
                        workspace_history || sessions.iter().any(|s| s == id)
                    });
                    if name == "agent_session" {
                        let row = visible
                            .find(|row| row["sessionId"] == session)
                            .ok_or(a::Error::Denied)?;
                        return Ok(json!({"sessionId":session,"title":row["title"]}));
                    }
                    let query = args["query"].as_str().unwrap_or_default().to_lowercase();
                    let rows: Vec<_> = visible
                        .filter(|row| {
                            let id = row["sessionId"].as_str().unwrap_or_default();
                            id.to_lowercase().contains(&query)
                                || row["title"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_lowercase()
                                    .contains(&query)
                        })
                        .collect();
                    search::list_page(rows, page)?
                }
                "agent_semantic_search" | "agent_search"
                    if !scoped || name == "agent_semantic_search" =>
                {
                    let start = std::time::Instant::now();
                    let ids = if scoped {
                        vec![session.to_owned()]
                    } else {
                        client
                            .catalog(workspace_history)?
                            .into_iter()
                            .filter_map(|row| {
                                let id = row["sessionId"].as_str()?;
                                (workspace_history || sessions.iter().any(|v| v == id))
                                    .then(|| id.to_owned())
                            })
                            .collect()
                    };
                    let total = ids.len();
                    let mut histories = Vec::new();
                    let mut bytes = 0;
                    for id in ids.into_iter().skip(page as usize).take(32) {
                        if start.elapsed() >= Duration::from_secs(12) || bytes >= 4 * 1024 * 1024 {
                            break;
                        }
                        recheck()?;
                        let chunks = client.load(&id)?;
                        bytes += chunks.iter().map(String::len).sum::<usize>();
                        histories.push((id, chunks));
                    }
                    let next = page as usize + histories.len();
                    let partial = next < total;
                    let mut v = search::search(
                        args["query"].as_str().ok_or(a::Error::Invalid)?,
                        name == "agent_semantic_search",
                        histories,
                    );
                    if partial {
                        v["truncated"] = json!(true);
                        if next > page as usize {
                            v["nextPage"] = json!(next);
                        }
                    }
                    v
                }
                "agent_search" => search::keyword(
                    session,
                    args["query"].as_str().ok_or(a::Error::Invalid)?,
                    &client.load(session)?,
                ),
                "agent_read" => search::read_page(&client.load(session)?, page)?,
                "agent_new" => {
                    let s = client.new_session()?;
                    c.update(|l| {
                        check(l)?;
                        l.routing
                            .created
                            .entry(id.into())
                            .or_default()
                            .insert(s.clone());
                        Ok(())
                    })
                    .map_err(|_| a::Error::Denied)?;
                    json!({"session":s})
                }
                "agent_send" => {
                    client.ensure_loaded(session)?;
                    // Loading can block. Recheck the grant before claiming or sending the prompt.
                    c.read(|l| check(l)).map_err(|_| a::Error::Denied)?;
                    let mut active = p.active.lock().map_err(|_| a::Error::Denied)?;
                    client.prompt_with_files(
                        session,
                        request,
                        args["text"].as_str().ok_or(a::Error::Invalid)?,
                        &files,
                    )?;
                    let cancel = Arc::new(AtomicBool::new(false));
                    *active = Some(Active {
                        session: session.into(),
                        request: request.into(),
                        cancel: cancel.clone(),
                    });
                    drop(active);
                    let result = if p.policy.agent.cancel {
                        client.finish_cancellable(&cancel)
                    } else {
                        client.finish()
                    };
                    p.active.lock().map_err(|_| a::Error::Denied)?.take();
                    let turn = result?;
                    if sharing_at_start && c.file_access_enabled() {
                        output_files = turn.files;
                    }
                    json!({"chunks":turn.chunks,"stopReason":turn.stop})
                }
                _ => return Err(a::Error::Invalid),
            })
        })();
        if matches!(
            outcome,
            Err(a::Error::Disconnected | a::Error::Timeout | a::Error::Remote | a::Error::Invalid)
        ) || p.stop.load(Ordering::Acquire)
        {
            slot.take();
        }
        outcome.map_err(Error::Agent)?
    };
    if name == "agent_send" {
        return c.update(|l| {
            check(l)?;
            format_agent_send_response(
                &routes,
                id,
                session,
                l.renewal_binding(),
                data,
                output_files,
                sharing_at_start && c.file_access_enabled(),
                l.encoded_file_bytes(),
                now(),
            )
        });
    }
    c.read(|l| check(l))?;
    let mut data = data;
    let mut content = vec![];
    if !output_files.is_empty() && c.file_access_enabled() {
        data["files"] = json!(
            output_files
                .iter()
                .map(Attachment::summary)
                .collect::<Vec<_>>()
        );
        content.extend(output_files.iter().map(Attachment::mcp));
    }
    if name == "agent_post" {
        let hint = format!(
            "Stored only. No Hermes turn started. Do not repost or wake this report. To answer an existing app request, use reply_to_app with the original request_id, even after completion. {}",
            p.wake_guidance(p.allows("agent_post_and_wake"))
        );
        content.push(json!({"type":"text","text":hint}));
    }
    content.insert(0, json!({"type":"text","text":data.to_string()}));
    Ok(json!({"content":content,"structuredContent":data,"isError":false}))
}

#[cfg(test)]
type PostHook = Box<dyn FnMut(&Profile, &str, &str, &str) -> a::Result<Value>>;

#[cfg(test)]
type WakeHook = Box<dyn FnMut(&Profile, &str, &str, &str) -> a::Result<Value>>;

#[cfg(test)]
thread_local! {
    static TEST_POST: std::cell::RefCell<Option<PostHook>> = const { std::cell::RefCell::new(None) };
    static TEST_WAKE: std::cell::RefCell<Option<WakeHook>> = const { std::cell::RefCell::new(None) };
}

fn post_claim(profile: &str, session: &str, request_id: &str) -> String {
    hash(&json!([profile, "post", session, request_id]).to_string())
}

fn deliver_native_post(
    p: &Profile,
    session: &str,
    request_id: &str,
    text: &str,
) -> a::Result<Value> {
    #[cfg(test)]
    if let Some(res) = TEST_POST.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .map(|f| f(p, session, request_id, text))
    }) {
        return res;
    }
    native::post(p, session, request_id, text)
}

fn deliver_native_wake(
    p: &Profile,
    session: &str,
    request_id: &str,
    text: &str,
) -> a::Result<Value> {
    #[cfg(test)]
    if let Some(res) = TEST_WAKE.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .map(|f| f(p, session, request_id, text))
    }) {
        return res;
    }
    native::wake(p, session, request_id, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OkTransport;
    impl Transport for OkTransport {
        fn post(&self, _: Webhook) -> Result<crate::Response> {
            Ok(crate::Response {
                status: 200,
                body: json!({}),
            })
        }
    }

    fn test_cloud(channel: &str) -> Cloud {
        let config = Config {
            endpoint: Endpoint::new(
                "https://bridge.example",
                "https://chatgpt.com/connector_platform_oauth_redirect",
            )
            .unwrap(),
            owner: "owner".into(),
            client_id: "fixture".into(),
            client_secret: "x".repeat(32),
            key: [9; 32],
            approve: Arc::new(|_| false),
        };
        let cloud = Cloud::open(Path::new(":memory:"), config, Arc::new(OkTransport)).unwrap();
        cloud
            .update(|l| {
                l.grant(
                    "access",
                    "access",
                    "events:read messages:reply agents:act",
                    600_000,
                    String::new(),
                );
                l.subs.insert(
                    "sub_1".into(),
                    Destination {
                        generation: "gen1".into(),
                        info: Subscription {
                            id: "sub_1".into(),
                            channel: channel.into(),
                            expires_ms: now() + 600_000,
                        },
                        url: "https://receiver.example/hook".into(),
                        key: vec![7; 32],
                        verified: now(),
                        previous: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        cloud
    }

    fn attach_host(cloud: &Cloud, workspace: &Path, program: &Path) -> Host {
        let policy = json!({
            "owner": "owner",
            "profiles": [
                {
                    "id": "client-one",
                    "channel": "default",
                    "workspace": workspace,
                    "dot": {"send": true, "history": true}
                },
                {
                    "id": "dev",
                    "channel": "default",
                    "workspace": workspace,
                    "program": program,
                    "sessions": ["s1"],
                    "agent": {"launch": true, "list": true, "load": true, "history": true, "send": true},
                    "dot": {"send": true, "history": true}
                }
            ]
        });
        cloud
            .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
            .unwrap()
    }

    #[test]
    fn chunked_read_upload_reply_and_gates_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let cloud = test_cloud("default");
        let _host = attach_host(&cloud, dir.path(), &exe);
        cloud.set_local_access(true);
        cloud.set_file_access(true);

        let session = Session {
            owner: "owner".into(),
            agent: "client-one".into(),
            session: "mcp".into(),
        };
        let payload: Vec<u8> = (0..(files::CHUNK_RAW_BYTES * 2 + 123))
            .map(|i| (i * 29 % 253) as u8)
            .collect();
        let orig = Attachment {
            name: "orig.bin".into(),
            mime_type: "application/octet-stream".into(),
            data: STANDARD.encode(&payload),
        };
        let req1 = cloud
            .dispatch_checked(
                &session,
                "k1",
                "default",
                "inspect",
                Some(std::slice::from_ref(&orig)),
                |_| Ok(()),
            )
            .unwrap()
            .request_id;

        // Omitting offset preserves small inline attachment behavior.
        let inline = file_call(
            &cloud,
            "access",
            &json!({"name":"read_app_file","arguments":{"request_id":req1,"index":0}}),
        )
        .unwrap();
        assert_eq!(inline["content"][0]["resource"]["blob"], orig.data);
        assert!(inline["structuredContent"].get("next_offset").is_none());

        // Passing explicit offset chunks at most 73728 raw bytes per call.
        let mut downloaded = Vec::new();
        let mut offset = 0usize;
        let mut chunks = 0usize;
        loop {
            let res = file_call(
                &cloud,
                "access",
                &json!({"name":"read_app_file","arguments":{"request_id":req1,"index":0,"offset":offset}}),
            )
            .unwrap();
            let raw = STANDARD
                .decode(res["structuredContent"]["data"].as_str().unwrap())
                .unwrap();
            assert!(raw.len() <= files::CHUNK_RAW_BYTES);
            downloaded.extend_from_slice(&raw);
            chunks += 1;
            match res["structuredContent"]["next_offset"].as_u64() {
                Some(n) => offset = n as usize,
                None => break,
            }
        }
        assert_eq!(chunks, 3);
        assert_eq!(downloaded, payload);

        // Upload chunks out-of-order with duplicate retry and conflict detection.
        let reply_bytes: Vec<u8> = (0..(files::CHUNK_RAW_BYTES * 2 + 55))
            .map(|i| (i * 41 % 251) as u8)
            .collect();
        let total = reply_bytes.len();
        let upload = |req: &str, off: usize, slice: &[u8], mime: &str| {
            file_call(
                &cloud,
                "access",
                &json!({
                    "name": "upload_app_file",
                    "arguments": {
                        "request_id": req,
                        "name": "reply.bin",
                        "mimeType": mime,
                        "offset": off,
                        "total": total,
                        "data": STANDARD.encode(slice),
                    }
                }),
            )
        };
        let c0 = &reply_bytes[..files::CHUNK_RAW_BYTES];
        let c1 = &reply_bytes[files::CHUNK_RAW_BYTES..files::CHUNK_RAW_BYTES * 2];
        let c2 = &reply_bytes[files::CHUNK_RAW_BYTES * 2..];
        let ack = upload(
            &req1,
            files::CHUNK_RAW_BYTES * 2,
            c2,
            "application/octet-stream",
        )
        .unwrap();
        assert_eq!(ack["structuredContent"]["complete"], false);
        assert!(upload(&req1, 0, c0, "application/octet-stream").is_ok());
        assert!(upload(&req1, 0, c0, "application/octet-stream").is_ok());
        let mut flipped = c0.to_vec();
        flipped[0] ^= 1;
        assert_eq!(
            upload(&req1, 0, &flipped, "application/octet-stream"),
            Err(Error::Conflict)
        );
        assert_eq!(upload(&req1, 0, c0, "text/plain"), Err(Error::Conflict));

        // Partial upload cannot finalize reply_to_app.
        let final_call = |req: &str, text: &str, names: Value| {
            file_call(
                &cloud,
                "access",
                &json!({"name":"reply_to_app","arguments":{"request_id":req,"text":text,"uploaded_files":names}}),
            )
        };
        assert_eq!(
            final_call(&req1, "done", json!(["reply.bin"])),
            Err(Error::Invalid)
        );

        let done = upload(
            &req1,
            files::CHUNK_RAW_BYTES,
            c1,
            "application/octet-stream",
        )
        .unwrap();
        assert_eq!(done["structuredContent"]["complete"], true);

        // File-sharing gate blocks read, upload, and uploaded_files reply.
        cloud.set_file_access(false);
        assert_eq!(
            file_call(
                &cloud,
                "access",
                &json!({"name":"read_app_file","arguments":{"request_id":req1,"index":0}}),
            ),
            Err(Error::Agent(a::Error::Denied))
        );
        assert_eq!(
            upload(&req1, 0, c0, "application/octet-stream"),
            Err(Error::Agent(a::Error::Denied))
        );
        assert_eq!(
            final_call(&req1, "done", json!(["reply.bin"])),
            Err(Error::Agent(a::Error::Denied))
        );
        cloud.set_file_access(true);

        // Mutual exclusivity enforced in file_call too.
        assert_eq!(
            file_call(
                &cloud,
                "access",
                &json!({"name":"reply_to_app","arguments":{"request_id":req1,"text":"done","return_files":[0],"uploaded_files":["reply.bin"]}}),
            ),
            Err(Error::Invalid)
        );

        // Finalize with uploaded_files; retries dedup and conflicts reject.
        assert!(final_call(&req1, "done", json!(["reply.bin"])).is_ok());
        assert!(final_call(&req1, "done", json!(["reply.bin"])).is_ok());
        assert_eq!(
            final_call(&req1, "changed", json!(["reply.bin"])),
            Err(Error::Conflict)
        );
        assert_eq!(
            final_call(&req1, "done", json!(["other.bin"])),
            Err(Error::Conflict)
        );
        assert_eq!(
            upload(&req1, 0, c0, "application/octet-stream"),
            Err(Error::Conflict)
        );
        let stored_reply = cloud
            .update(|l| {
                let e = l
                    .entries
                    .iter()
                    .find(|e| e.receipt.request_id == req1)
                    .unwrap();
                Ok(e.exchange.as_ref().unwrap().reply.clone())
            })
            .unwrap();
        assert_eq!(stored_reply.len(), 1);
        assert_eq!(stored_reply[0].name, "reply.bin");
        assert_eq!(STANDARD.decode(&stored_reply[0].data).unwrap(), reply_bytes);

        // Second request preserves unchanged-original return_files and blocks cross-request staging.
        let req2 = cloud
            .dispatch_checked(
                &session,
                "k2",
                "default",
                "second",
                Some(std::slice::from_ref(&orig)),
                |_| Ok(()),
            )
            .unwrap()
            .request_id;
        assert!(upload(&req1, 0, c0, "application/octet-stream").is_err());
        assert_eq!(
            final_call(&req2, "steal", json!(["reply.bin"])),
            Err(Error::Invalid)
        );
        assert!(
            file_call(
                &cloud,
                "access",
                &json!({"name":"reply_to_app","arguments":{"request_id":req2,"text":"echo","return_files":[0]}}),
            )
            .is_ok()
        );

        // Request admitted with file sharing off cannot accept uploads after later opt-in.
        cloud.set_file_access(false);
        let req3 = cloud
            .dispatch_checked(&session, "k3", "default", "text-only", None, |_| Ok(()))
            .unwrap()
            .request_id;
        cloud.set_file_access(true);
        assert_eq!(
            upload(&req3, 0, c0, "application/octet-stream"),
            Err(Error::Agent(a::Error::Denied))
        );
    }

    #[test]
    fn oversized_agent_send_result_chunks_text_and_files_with_gates() {
        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let cloud = test_cloud("default");
        let _host = attach_host(&cloud, dir.path(), &exe);
        cloud.set_file_access(true);
        cloud.set_dot_access(true);
        let routes = cloud.0.routes.lock().unwrap().upgrade().unwrap();
        let binding = cloud.renewal_binding().unwrap();

        // Small result stays inline with no result_id.
        let small = format_agent_send_response(
            &routes,
            "dev",
            "s1",
            binding.clone(),
            json!({"chunks": ["ok"], "stopReason": "end_turn"}),
            vec![],
            true,
            0,
            now(),
        )
        .unwrap();
        assert_eq!(small["structuredContent"]["chunks"], json!(["ok"]));
        assert!(small["structuredContent"].get("result_id").is_none());

        // Oversized text + file stays under relay limit and retrieves cleanly in chunks.
        let big_text = "é🦀x".repeat(45_000);
        let file_bytes: Vec<u8> = (0..(files::CHUNK_RAW_BYTES + 77))
            .map(|i| (i * 17 % 251) as u8)
            .collect();
        let out_file = Attachment {
            name: "result.bin".into(),
            mime_type: "application/octet-stream".into(),
            data: STANDARD.encode(&file_bytes),
        };
        let summary = format_agent_send_response(
            &routes,
            "dev",
            "s1",
            binding,
            json!({"chunks": [big_text], "stopReason": "end_turn"}),
            vec![out_file],
            true,
            0,
            now(),
        )
        .unwrap();
        assert!(summary.to_string().len() < 10_000);
        assert_eq!(summary["structuredContent"]["chunksTruncated"], true);
        assert_eq!(summary["structuredContent"]["filesChunked"], true);
        let rid = summary["structuredContent"]["result_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Reassemble text chunks.
        let mut got_text = String::new();
        let mut offset = 0usize;
        loop {
            let res = agent_result_call(
                &cloud,
                "access",
                &json!({"name":"agent_result","arguments":{"profile":"dev","result_id":rid,"offset":offset}}),
            )
            .unwrap();
            got_text.push_str(res["structuredContent"]["text"].as_str().unwrap());
            match res["structuredContent"]["next_offset"].as_u64() {
                Some(n) => offset = n as usize,
                None => break,
            }
        }
        assert_eq!(got_text, big_text);

        // Reassemble file chunks.
        let mut got_file = Vec::new();
        let mut offset = 0usize;
        loop {
            let res = agent_result_call(
                &cloud,
                "access",
                &json!({"name":"agent_result","arguments":{"profile":"dev","result_id":rid,"index":0,"offset":offset}}),
            )
            .unwrap();
            got_file.extend_from_slice(
                &STANDARD
                    .decode(res["structuredContent"]["data"].as_str().unwrap())
                    .unwrap(),
            );
            match res["structuredContent"]["next_offset"].as_u64() {
                Some(n) => offset = n as usize,
                None => break,
            }
        }
        assert_eq!(got_file, file_bytes);

        // Sharing off blocks file chunks immediately; dot_access off blocks all chunks.
        cloud.set_file_access(false);
        assert_eq!(
            agent_result_call(
                &cloud,
                "access",
                &json!({"name":"agent_result","arguments":{"profile":"dev","result_id":rid,"index":0}}),
            ),
            Err(Error::Agent(a::Error::Denied))
        );
        cloud.set_file_access(true);
        cloud.set_dot_access(false);
        assert_eq!(
            agent_result_call(
                &cloud,
                "access",
                &json!({"name":"agent_result","arguments":{"profile":"dev","result_id":rid}}),
            ),
            Err(Error::Denied)
        );
        cloud.set_dot_access(true);

        // Unknown result_id fails stale.
        assert_eq!(
            agent_result_call(
                &cloud,
                "access",
                &json!({"name":"agent_result","arguments":{"profile":"dev","result_id":"res_missing"}}),
            ),
            Err(Error::Agent(a::Error::Stale))
        );
    }

    #[test]
    fn agent_post_enforces_gates_dedup_before_delivery_and_no_retry_uncertain_writes() {
        struct ResetHook;
        impl Drop for ResetHook {
            fn drop(&mut self) {
                TEST_POST.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _reset = ResetHook;

        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let db = dir.path().join("ledger");
        let cloud = Cloud::open(
            &db,
            Config {
                endpoint: Endpoint::new(
                    "https://bridge.example",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id: "fixture".into(),
                client_secret: "x".repeat(32),
                key: [9; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(OkTransport),
        )
        .unwrap();
        cloud
            .update(|l| {
                l.grant(
                    "access",
                    "access",
                    "events:read messages:reply agents:act",
                    600_000,
                    String::new(),
                );
                l.subs.insert(
                    "sub_1".into(),
                    Destination {
                        generation: "gen1".into(),
                        info: Subscription {
                            id: "sub_1".into(),
                            channel: "default".into(),
                            expires_ms: now() + 600_000,
                        },
                        url: "https://receiver.example/hook".into(),
                        key: vec![7; 32],
                        verified: now(),
                        previous: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        let policy = json!({
            "owner": "owner",
            "profiles": [
                {
                    "id": "hermes-desktop",
                    "channel": "default",
                    "workspace": dir.path(),
                    "program": exe,
                    "workspace_history": true,
                    "agent": {"launch": true, "list": true, "load": true, "history": true}
                },
                {
                    "id": "hermes",
                    "channel": "default",
                    "workspace": dir.path(),
                    "program": exe,
                    "workspace_history": true,
                    "agent": {"launch": true, "list": true, "load": true, "history": true}
                }
            ]
        });
        let prompts = Arc::new(AtomicBool::new(false));
        let chats = Arc::new(AtomicBool::new(true));
        let posts = Arc::new(AtomicBool::new(true));
        let host = cloud
            .desktop_routes_with_posts(
                policy.to_string().as_bytes(),
                Arc::new(|| true),
                prompts.clone(),
                chats.clone(),
                true,
                posts.clone(),
            )
            .unwrap();

        let calls = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
        let fail_next = Arc::new(AtomicBool::new(false));
        {
            let calls = calls.clone();
            let fail_next = fail_next.clone();
            TEST_POST.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |p, session, req, text| {
                    assert_eq!(p.policy.id, "hermes-desktop");
                    calls.lock().unwrap().push((
                        session.to_owned(),
                        req.to_owned(),
                        text.to_owned(),
                    ));
                    if fail_next.swap(false, Ordering::SeqCst) {
                        Err(a::Error::Timeout)
                    } else {
                        Ok(json!({
                            "sessionId": session,
                            "status": "stored",
                            "turnStarted": false
                        }))
                    }
                }));
            });
        }

        let post = |cloud: &Cloud, profile: &str, session: &str, req: &str, text: &str| {
            action(
                cloud,
                "access",
                &json!({
                    "name": "agent_post",
                    "arguments": {
                        "profile": profile,
                        "session": session,
                        "request_id": req,
                        "text": text
                    }
                }),
            )
        };

        // Denied gates and non-hermes-desktop profiles never reach native::post or claim.
        assert_eq!(
            post(&cloud, "hermes", "s1", "r1", "hi"),
            Err(Error::Agent(a::Error::Denied))
        );
        posts.store(false, Ordering::SeqCst);
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r1", "hi"),
            Err(Error::Agent(a::Error::Denied))
        );
        posts.store(true, Ordering::SeqCst);
        chats.store(false, Ordering::SeqCst);
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r1", "hi"),
            Err(Error::Denied)
        );
        chats.store(true, Ordering::SeqCst);
        assert!(calls.lock().unwrap().is_empty());

        // Successful delivery returns passive receipt even when prompts=false.
        assert!(!prompts.load(Ordering::SeqCst));
        let ok = post(&cloud, "hermes-desktop", "s1", "r1", "hello").unwrap();
        assert_eq!(
            ok["structuredContent"],
            json!({"sessionId": "s1", "status": "stored", "turnStarted": false})
        );
        assert_eq!(calls.lock().unwrap().len(), 1);

        // Retry with same or mutated text is deduplicated before delivery.
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r1", "hello"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r1", "changed"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(calls.lock().unwrap().len(), 1);

        // Uncertain write claims before delivery and refuses retry.
        fail_next.store(true, Ordering::SeqCst);
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r-uncertain", "first"),
            Err(Error::Uncertain)
        );
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_eq!(
            post(&cloud, "hermes-desktop", "s1", "r-uncertain", "first"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(calls.lock().unwrap().len(), 2);

        // Reopening the ledger must not allow a second dispatch.
        drop(host);
        drop(cloud);
        let reopened = Cloud::open(
            &db,
            Config {
                endpoint: Endpoint::new(
                    "https://bridge.example",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id: "fixture".into(),
                client_secret: "x".repeat(32),
                key: [9; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(OkTransport),
        )
        .unwrap();
        let _host2 = reopened
            .desktop_routes_with_posts(
                policy.to_string().as_bytes(),
                Arc::new(|| true),
                prompts,
                chats,
                true,
                posts,
            )
            .unwrap();
        for req in ["r1", "r-uncertain"] {
            assert_eq!(
                post(&reopened, "hermes-desktop", "s1", req, "again"),
                Err(Error::Agent(a::Error::Duplicate))
            );
        }
        _host2.revoke("hermes-desktop").unwrap();
        assert_eq!(
            post(&reopened, "hermes-desktop", "s1", "r-new", "blocked"),
            Err(Error::Denied)
        );
        assert_eq!(calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn agent_post_and_wake_requires_posts_and_prompts_and_reports_capability() {
        struct ResetHooks;
        impl Drop for ResetHooks {
            fn drop(&mut self) {
                TEST_POST.with(|cell| {
                    *cell.borrow_mut() = None;
                });
                TEST_WAKE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _reset = ResetHooks;

        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let cloud = test_cloud("default");
        let policy = json!({
            "owner": "owner",
            "profiles": [
                {
                    "id": "hermes-desktop",
                    "channel": "default",
                    "workspace": dir.path(),
                    "program": exe,
                    "workspace_history": true,
                    "agent": {"launch": true, "list": true, "load": true, "history": true}
                },
                {
                    "id": "hermes",
                    "channel": "default",
                    "workspace": dir.path(),
                    "program": exe,
                    "workspace_history": true,
                    "agent": {"launch": true, "list": true, "load": true, "history": true}
                }
            ]
        });
        let prompts = Arc::new(AtomicBool::new(false));
        let chats = Arc::new(AtomicBool::new(true));
        let posts = Arc::new(AtomicBool::new(true));
        let wake = Arc::new(AtomicBool::new(true));
        let host = cloud
            .desktop_routes_with_wake(
                policy.to_string().as_bytes(),
                Arc::new(|| true),
                prompts.clone(),
                chats.clone(),
                true,
                posts.clone(),
                wake.clone(),
            )
            .unwrap();

        let post_calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let wake_calls = Arc::new(Mutex::new(Vec::<String>::new()));
        {
            let calls = post_calls.clone();
            TEST_POST.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |p, session, req, _text| {
                    assert_eq!(p.policy.id, "hermes-desktop");
                    calls.lock().unwrap().push(req.to_owned());
                    Ok(json!({
                        "sessionId": session,
                        "status": "stored",
                        "turnStarted": false
                    }))
                }));
            });
        }
        {
            let calls = wake_calls.clone();
            TEST_WAKE.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |p, session, req, _text| {
                    assert_eq!(p.policy.id, "hermes-desktop");
                    calls.lock().unwrap().push(req.to_owned());
                    Ok(json!({
                        "sessionId": session,
                        "status": "accepted"
                    }))
                }));
            });
        }

        let call = |name: &str, profile: &str, req: &str, text: &str| {
            action(
                &cloud,
                "access",
                &json!({
                    "name": name,
                    "arguments": {
                        "profile": profile,
                        "session": "s1",
                        "request_id": req,
                        "text": text
                    }
                }),
            )
        };
        let discover = |name: &str, profile: &str| {
            action(
                &cloud,
                "access",
                &json!({"name": name, "arguments": {"profile": profile}}),
            )
        };
        let check_discovery = |post: bool, can_wake: bool, hint: &str| {
            let profile = discover("agent_profile", "hermes-desktop").unwrap();
            let caps = discover("agent_capabilities", "hermes-desktop").unwrap();
            assert_eq!(
                profile["structuredContent"]["wakeNextStep"],
                caps["structuredContent"]["wakeNextStep"]
            );
            for result in [profile, caps] {
                let data = &result["structuredContent"];
                assert_eq!(data["passivePost"], post);
                assert_eq!(data["reportWake"], can_wake);
                let actions = data["actions"].as_array().unwrap();
                assert_eq!(actions.contains(&json!("agent_post")), post);
                assert_eq!(actions.contains(&json!("agent_post_and_wake")), can_wake);
                let step = data["wakeNextStep"].as_str().unwrap();
                assert!(step.contains(hint), "{step}");
                assert!(step.contains("Never fall back to agent_post"));
                assert!(result["content"][0]["text"].as_str().unwrap().contains(hint));
            }
        };
        let acp = discover("agent_profile", "hermes").unwrap();
        assert!(acp["structuredContent"].get("reportWake").is_none());
        assert!(acp["structuredContent"].get("wakeNextStep").is_none());

        // Passive post stays available with posts only; wake is denied by default.
        check_discovery(true, false, "run and stop tasks");
        assert_eq!(
            call(
                "agent_post_and_wake",
                "hermes-desktop",
                "r-wake-denied",
                "hi"
            ),
            Err(Error::Agent(a::Error::Denied))
        );
        assert!(wake_calls.lock().unwrap().is_empty());
        assert!(post_calls.lock().unwrap().is_empty());
        let passive = call("agent_post", "hermes-desktop", "r-passive", "hi").unwrap();
        let hint = passive["content"][1]["text"].as_str().unwrap();
        assert!(hint.contains("run and stop tasks"));
        assert!(hint.contains("No Hermes turn started"));
        assert!(hint.contains("Do not repost"));
        assert!(hint.contains("reply_to_app"));
        assert!(hint.contains("original request_id"));
        assert!(!hint.contains("followup_key"));
        assert_eq!(
            passive["structuredContent"],
            json!({"sessionId": "s1", "status": "stored", "turnStarted": false})
        );
        assert_eq!(post_calls.lock().unwrap().len(), 1);

        // Exact hermes-desktop only.
        prompts.store(true, Ordering::SeqCst);
        assert_eq!(
            call("agent_post_and_wake", "hermes", "r-other", "hi"),
            Err(Error::Agent(a::Error::Denied))
        );
        assert!(wake_calls.lock().unwrap().is_empty());

        wake.store(false, Ordering::SeqCst);
        check_discovery(true, false, "Dot can wake Hermes for reports");
        assert_eq!(
            call("agent_post_and_wake", "hermes-desktop", "r-disabled", "hi"),
            Err(Error::Agent(a::Error::Denied))
        );
        wake.store(true, Ordering::SeqCst);
        chats.store(false, Ordering::SeqCst);
        for name in ["agent_profile", "agent_capabilities"] {
            assert_eq!(discover(name, "hermes-desktop"), Err(Error::Denied));
        }
        chats.store(true, Ordering::SeqCst);

        // Wake confirms admission, not completion.
        check_discovery(true, true, "agent_post_and_wake instead of agent_post");
        assert!(wake_calls.lock().unwrap().is_empty());
        assert_eq!(post_calls.lock().unwrap().len(), 1);
        let woke = call("agent_post_and_wake", "hermes-desktop", "r-wake", "hi").unwrap();
        assert_eq!(
            woke["structuredContent"],
            json!({"sessionId": "s1", "status": "accepted"})
        );
        assert_eq!(wake_calls.lock().unwrap().len(), 1);
        assert_eq!(wake_calls.lock().unwrap()[0], "r-wake");

        // Turning off posts or prompts, or revoking, denies without delivery.
        posts.store(false, Ordering::SeqCst);
        check_discovery(false, false, "Dot can post reports to these chats");
        assert_eq!(
            call("agent_post_and_wake", "hermes-desktop", "r-posts-off", "hi"),
            Err(Error::Agent(a::Error::Denied))
        );
        posts.store(true, Ordering::SeqCst);
        prompts.store(false, Ordering::SeqCst);
        assert_eq!(
            call(
                "agent_post_and_wake",
                "hermes-desktop",
                "r-prompts-off",
                "hi"
            ),
            Err(Error::Agent(a::Error::Denied))
        );
        prompts.store(true, Ordering::SeqCst);
        host.revoke("hermes-desktop").unwrap();
        assert_eq!(
            call(
                "agent_post_and_wake",
                "hermes-desktop",
                "r-revoked-wake",
                "hi"
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            call("agent_post", "hermes-desktop", "r-revoked-post", "hi"),
            Err(Error::Denied)
        );
        assert_eq!(post_calls.lock().unwrap().len(), 1);
        assert_eq!(wake_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn agent_post_and_wake_requires_some_true_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let cloud = test_cloud("default");
        let policy = json!({
            "owner": "owner",
            "profiles": [{
                "id": "hermes-desktop",
                "channel": "default",
                "workspace": dir.path(),
                "program": exe,
                "workspace_history": true,
                "agent": {"launch": true, "list": true, "load": true, "history": true}
            }]
        });
        let flag = |v| Some(Arc::new(AtomicBool::new(v)));
        let allowed = |prompts: Option<Arc<AtomicBool>>, wake: Option<Arc<AtomicBool>>| {
            let missing = prompts.is_none() || wake.is_none();
            let host = cloud
                .attach(
                    policy.to_string().as_bytes(),
                    true,
                    Arc::new(|| true),
                    prompts,
                    flag(true),
                    Some((Arc::new(AtomicBool::new(true)), wake)),
                )
                .unwrap();
            let p = &host.routes.profiles["hermes-desktop"];
            assert!(p.allows("agent_post"));
            if missing {
                let result = action(
                    &cloud,
                    "access",
                    &json!({"name":"agent_profile","arguments":{"profile":"hermes-desktop"}}),
                )
                .unwrap();
                let data = &result["structuredContent"];
                assert_eq!(data["reportWake"], false);
                let hint = data["wakeNextStep"].as_str().unwrap();
                assert!(hint.contains("not configured"));
                assert!(!hint.contains("Settings"));
            }
            p.allows("agent_post_and_wake")
        };
        assert!(!allowed(flag(true), None));
        assert!(!allowed(flag(true), flag(false)));
        assert!(!allowed(None, flag(true)));
        assert!(!allowed(flag(false), flag(true)));
        assert!(allowed(flag(true), flag(true)));
    }

    #[test]
    fn agent_post_and_wake_shares_claim_namespace_and_never_replays_uncertain() {
        struct ResetHooks;
        impl Drop for ResetHooks {
            fn drop(&mut self) {
                TEST_POST.with(|cell| {
                    *cell.borrow_mut() = None;
                });
                TEST_WAKE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
            }
        }
        let _reset = ResetHooks;

        let dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let db = dir.path().join("ledger");
        let cloud = Cloud::open(
            &db,
            Config {
                endpoint: Endpoint::new(
                    "https://bridge.example",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id: "fixture".into(),
                client_secret: "x".repeat(32),
                key: [9; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(OkTransport),
        )
        .unwrap();
        cloud
            .update(|l| {
                l.grant(
                    "access",
                    "access",
                    "events:read messages:reply agents:act",
                    600_000,
                    String::new(),
                );
                l.subs.insert(
                    "sub_1".into(),
                    Destination {
                        generation: "gen1".into(),
                        info: Subscription {
                            id: "sub_1".into(),
                            channel: "default".into(),
                            expires_ms: now() + 600_000,
                        },
                        url: "https://receiver.example/hook".into(),
                        key: vec![7; 32],
                        verified: now(),
                        previous: None,
                    },
                );
                Ok(())
            })
            .unwrap();

        let policy = json!({
            "owner": "owner",
            "profiles": [{
                "id": "hermes-desktop",
                "channel": "default",
                "workspace": dir.path(),
                "program": exe,
                "workspace_history": true,
                "agent": {"launch": true, "list": true, "load": true, "history": true}
            }]
        });
        let prompts = Arc::new(AtomicBool::new(true));
        let chats = Arc::new(AtomicBool::new(true));
        let posts = Arc::new(AtomicBool::new(true));
        let host = cloud
            .desktop_routes_with_wake(
                policy.to_string().as_bytes(),
                Arc::new(|| true),
                prompts.clone(),
                chats.clone(),
                true,
                posts.clone(),
                Arc::new(AtomicBool::new(true)),
            )
            .unwrap();

        let post_calls = Arc::new(Mutex::new(0usize));
        let wake_calls = Arc::new(Mutex::new(0usize));
        let fail_post = Arc::new(AtomicBool::new(false));
        let fail_wake = Arc::new(AtomicBool::new(false));
        {
            let calls = post_calls.clone();
            let fail = fail_post.clone();
            TEST_POST.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |_p, session, _req, _text| {
                    *calls.lock().unwrap() += 1;
                    if fail.swap(false, Ordering::SeqCst) {
                        Err(a::Error::Timeout)
                    } else {
                        Ok(json!({
                            "sessionId": session,
                            "status": "stored",
                            "turnStarted": false
                        }))
                    }
                }));
            });
        }
        {
            let calls = wake_calls.clone();
            let fail = fail_wake.clone();
            TEST_WAKE.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move |_p, session, _req, _text| {
                    *calls.lock().unwrap() += 1;
                    if fail.swap(false, Ordering::SeqCst) {
                        Err(a::Error::Timeout)
                    } else {
                        Ok(json!({
                            "sessionId": session,
                            "status": "accepted"
                        }))
                    }
                }));
            });
        }

        let call = |cloud: &Cloud, name: &str, req: &str| {
            action(
                cloud,
                "access",
                &json!({
                    "name": name,
                    "arguments": {
                        "profile": "hermes-desktop",
                        "session": "s1",
                        "request_id": req,
                        "text": "hi"
                    }
                }),
            )
        };

        // A passive post claim blocks wake, and a wake claim blocks passive post.
        let stored = call(&cloud, "agent_post", "shared-post").unwrap();
        let hint = stored["content"][1]["text"].as_str().unwrap();
        assert!(hint.contains("Do not repost"));
        assert!(hint.contains("new owner-requested"));
        assert!(hint.contains("agent_post_and_wake instead of agent_post"));
        assert_eq!(
            call(&cloud, "agent_post_and_wake", "shared-post"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert!(call(&cloud, "agent_post_and_wake", "shared-wake").is_ok());
        assert_eq!(
            call(&cloud, "agent_post", "shared-wake"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(*post_calls.lock().unwrap(), 1);
        assert_eq!(*wake_calls.lock().unwrap(), 1);

        // Uncertain writes retain the claim across both modes and are never replayed.
        fail_wake.store(true, Ordering::SeqCst);
        assert_eq!(
            call(&cloud, "agent_post_and_wake", "uncertain-wake"),
            Err(Error::Uncertain)
        );
        assert_eq!(
            call(&cloud, "agent_post_and_wake", "uncertain-wake"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(
            call(&cloud, "agent_post", "uncertain-wake"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        fail_post.store(true, Ordering::SeqCst);
        assert_eq!(
            call(&cloud, "agent_post", "uncertain-post"),
            Err(Error::Uncertain)
        );
        assert_eq!(
            call(&cloud, "agent_post_and_wake", "uncertain-post"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(
            call(&cloud, "agent_post", "uncertain-post"),
            Err(Error::Agent(a::Error::Duplicate))
        );
        assert_eq!(*post_calls.lock().unwrap(), 2);
        assert_eq!(*wake_calls.lock().unwrap(), 2);

        // Reopening the ledger preserves the shared claims for every mode.
        drop(host);
        drop(cloud);
        let reopened = Cloud::open(
            &db,
            Config {
                endpoint: Endpoint::new(
                    "https://bridge.example",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id: "fixture".into(),
                client_secret: "x".repeat(32),
                key: [9; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(OkTransport),
        )
        .unwrap();
        let _host2 = reopened
            .desktop_routes_with_wake(
                policy.to_string().as_bytes(),
                Arc::new(|| true),
                prompts,
                chats,
                true,
                posts,
                Arc::new(AtomicBool::new(true)),
            )
            .unwrap();
        for (name, req) in [
            ("agent_post", "shared-post"),
            ("agent_post_and_wake", "shared-post"),
            ("agent_post", "shared-wake"),
            ("agent_post_and_wake", "shared-wake"),
            ("agent_post", "uncertain-wake"),
            ("agent_post_and_wake", "uncertain-wake"),
            ("agent_post", "uncertain-post"),
            ("agent_post_and_wake", "uncertain-post"),
        ] {
            assert_eq!(
                call(&reopened, name, req),
                Err(Error::Agent(a::Error::Duplicate))
            );
        }
        assert_eq!(*post_calls.lock().unwrap(), 2);
        assert_eq!(*wake_calls.lock().unwrap(), 2);
    }
}
