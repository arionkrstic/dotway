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
mod search;
mod semantic;
pub use ipc::{Ipc, Protocol, stdio, wait_reply};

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
                "agent_cancel" => tasks && p.cancel && p.send,
                _ => false,
            }
    }
}
pub(super) struct Routes {
    profiles: BTreeMap<String, Arc<Profile>>,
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
    }
}
impl Cloud {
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
        )
    }
    pub fn desktop_routes(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Host> {
        self.attach(policy, true, gate, None, None)
    }
    /// Apply task consent without enabling a native history reader.
    pub fn desktop_routes_with_prompts(
        &self,
        policy: &[u8],
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        consent: Arc<AtomicBool>,
    ) -> Result<Host> {
        self.attach(policy, true, gate, Some(consent), None)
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
        )
    }
    fn attach(
        &self,
        policy: &[u8],
        desktop: bool,
        gate: Arc<dyn Fn() -> bool + Send + Sync>,
        prompt_consent: Option<Arc<AtomicBool>>,
        chat_consent: Option<Arc<AtomicBool>>,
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
        let routes = Arc::new(Routes { profiles });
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
const ACTIONS: [(&str, &str, &[&str]); 11] = [
    (
        "agent_capabilities",
        "Check negotiated actions for an approved ACP adapter or native reader. Does not create a session or send a prompt.",
        &[],
    ),
    (
        "agent_profile",
        "Show approved profile capabilities without launching the agent.",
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
        "Prompt an approved session. Reuse request on retry. Check agent_capabilities before attaching inline files or forwarding all attachments from app_request_id with permission. Keep requests under 128 KiB.",
        &["session", "request", "text"],
    ),
    (
        "agent_cancel",
        "Request cancellation of the matching active prompt.",
        &["session", "request"],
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
    fn exchange<'a>(
        &self,
        c: &Cloud,
        l: &'a Ledger,
        t: &str,
        request: &str,
    ) -> Result<&'a Exchange> {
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
        l.live_exchange(e).ok_or(Error::Agent(a::Error::Denied))
    }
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
        .filter(|s| valid(s))
        .ok_or(Error::Invalid)?;
    c.update(|l| {
        let x = routes.exchange(c, l, t, request)?;
        if p["name"] == "read_app_file" {
            if args.as_object().is_none_or(|o| o.len() != 2) {
                return Err(Error::Invalid);
            }
            let index = args["index"]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(Error::Invalid)?;
            let file = x.sent.get(index).ok_or(Error::Invalid)?;
            return Ok(
                json!({"content":[file.mcp()],"structuredContent":file.summary(),"isError":false}),
            );
        }
        let reply = files::reply_payload(args, &x.sent)?;
        l.call(p, reply)
    })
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
        return c.update(|ledger| {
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
    let sessions = c.update(|l| {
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
    let workspace_history = p.policy.workspace_history == Some(true)
        && p.policy.agent.list
        && p.policy.agent.load
        && p.policy.agent.history;
    let needs_listing =
        name != "agent_session" && !session.is_empty() && !sessions.iter().any(|s| s == session);
    if needs_listing
        && !(workspace_history
            && matches!(
                name,
                "agent_read" | "agent_search" | "agent_semantic_search"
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
        if name == "agent_capabilities" {
            json!({"profile":id,"protocol":"hermes-desktop","actions":actions,"readOnly":true,
                "sessionList":p.allows("agent_list"),"sessionLoad":p.allows("agent_read"),"workspaceHistory":workspace_history})
        } else {
            json!({"profile":id,"actions":actions,"workspaceHistory":workspace_history,"approvedSessionCount":(p.policy.agent.list && !workspace_history).then_some(sessions.len())})
        }
    } else if p.native {
        let _guard = p
            .client
            .try_lock()
            .map_err(|_| Error::Agent(a::Error::Busy))?;
        c.update(|l| check(l))?;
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
        c.update(|l| check(l))?;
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
            c.update(|l| check(l))?;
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
        c.update(|l| check(l))?;
        let outcome = (|| -> a::Result<Value> {
            if needs_listing
                && !client
                    .catalog(true)?
                    .iter()
                    .any(|row| row["sessionId"] == session)
            {
                return Err(a::Error::Denied);
            }
            let recheck = || c.update(|l| check(l)).map_err(|_| a::Error::Denied);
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
                    c.update(|l| check(l)).map_err(|_| a::Error::Denied)?;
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
    c.update(|l| check(l))?;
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
    content.insert(0, json!({"type":"text","text":data.to_string()}));
    Ok(json!({"content":content,"structuredContent":data,"isError":false}))
}
