use super::*;
use dotway_cloud::{Approval, Cloud, Endpoint};
use rune::AppHandle;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
mod live;
mod local;
mod preferences;
use preferences::{Preferences, Scope};
mod route;
use live::Live;
pub(crate) use route::Prep;
#[cfg(test)]
use route::{quick_url, unused};
#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;

type Fault = &'static str;
const OFFLINE: Fault = "Could not verify the public address. Check the route and try again.";
const STORAGE: Fault =
    "Unlock your system keyring and check access to the Dot Way data folder. Then try again.";
const STOPPED: Fault = "Connection stopped.";
const REMOTE_UNAVAILABLE: Fault = "Remote agents need an active relay connection.";
const OWNER: &str = "desktop";

struct Registration {
    origin: String,
    id: String,
    callback: Option<String>,
}
trait Backend {
    // Keep choices for review, but never restore an invalidated grant.
    fn invalidate_access(&mut self) -> Result<(), Fault> {
        if let Some(mut saved) = self.preferences().cloned()
            && saved.scope.policy.take().is_some()
        {
            self.save_preferences(Some(saved))?;
        }
        Ok(())
    }
    fn needs_approval(&self) -> bool {
        false
    }
    fn approve_launchers(&mut self, _key: &str) -> Result<(), Fault> {
        Ok(())
    }
    fn renewal_binding(&self) -> Result<Option<String>, Fault> {
        Ok(None)
    }
    fn consent_key(&self) -> Option<String> {
        None
    }
    fn preferences(&self) -> Option<&Preferences> {
        None
    }
    fn save_preferences(&mut self, _value: Option<Preferences>) -> Result<(), Fault> {
        Ok(())
    }
    fn suspend(&mut self) -> Result<(), Fault> {
        self.permission(false)
    }
    fn sessions_available(&self) -> bool {
        true
    }
    fn chats_available(&self) -> Result<bool, Fault> {
        self.prompts_available()
    }
    fn prompts_available(&self) -> Result<bool, Fault> {
        Ok(false)
    }
    fn set_chats(&mut self, _on: bool) {}
    fn set_posts(&mut self, _on: bool) {}
    fn set_wake(&mut self, _on: bool) {}
    fn set_prompts(&mut self, _on: bool) {}
    fn set_files(&mut self, _on: bool) {}
    fn enable(&mut self, route: Route, origin: Option<String>) -> Result<Registration, Fault>;
    fn replace_secret(&mut self) -> Result<(), Fault>;
    fn start(&mut self, callback: &str) -> Result<(), Fault>;
    fn status(&mut self) -> Result<(bool, bool), Fault>;
    fn permission(&mut self, on: bool) -> Result<(), Fault>;
    fn access(&mut self, local: bool, dot: bool, _scope: &Scope) -> Result<(), Fault> {
        self.permission(local || dot)
    }
    fn finish(&mut self, _request: &str) -> Result<(), Fault> {
        Err(STOPPED)
    }
    fn reset(&mut self) -> Result<(), Fault> {
        Err(STOPPED)
    }
    fn stop(&mut self);
    fn available(&self) -> bool {
        true
    }
    fn review(&mut self, _on: bool) {}
    fn arm(&mut self) {}
    fn pairing(&self) -> bool {
        false
    }
    fn health(&mut self) -> Result<(), Fault> {
        Ok(())
    }
    fn remote_available(&self) -> bool {
        false
    }
    fn issue_remote_grant(&mut self) -> Result<(String, Zeroizing<String>), Fault> {
        Err(REMOTE_UNAVAILABLE)
    }
    fn remote_grants(&self) -> Result<Vec<dotway_cloud::AgentCredentialStatus>, Fault> {
        Ok(Vec::new())
    }
    fn revoke_remote_grant(&mut self, _id: &str) -> Result<(), Fault> {
        Err(REMOTE_UNAVAILABLE)
    }
    fn revoke_all_remote_grants(&mut self) -> Result<(), Fault> {
        Err(REMOTE_UNAVAILABLE)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Choices {
    local: bool,
    dot: bool,
    chats: bool,
    #[serde(default)]
    posts: bool,
    #[serde(default)]
    wake: bool,
    prompts: bool,
    #[serde(default)]
    files: bool,
}

struct Host<B> {
    scope: Option<Scope>,
    suspended: Option<Choices>,
    io: B,
    registration: Option<Registration>,
    allowed: bool,
    dot: bool,
    chats: bool,
    posts: bool,
    wake: bool,
    prompts: bool,
    files: bool,
    restart: bool,
    reviewing: bool,
    authorized: bool,
}
impl<B: Backend> Host<B> {
    fn new(io: B) -> Self {
        Self {
            io,
            registration: None,
            scope: None,
            suspended: None,
            allowed: false,
            dot: false,
            chats: false,
            posts: false,
            wake: false,
            prompts: false,
            files: false,
            restart: false,
            reviewing: false,
            authorized: false,
        }
    }
    fn stop(&mut self) {
        self.io.stop();
        self.scope = None;
        self.suspended = None;
        self.registration = None;
        self.allowed = false;
        self.dot = false;
        self.chats = false;
        self.posts = false;
        self.wake = false;
        self.prompts = false;
        self.files = false;
        self.reviewing = false;
        self.authorized = false;
    }
    fn remote_available(&self) -> bool {
        self.authorized && self.allowed && self.io.remote_available()
    }
    fn issue_remote_grant(&mut self) -> Result<(String, Zeroizing<String>), Fault> {
        if !self.remote_available() {
            return Err(REMOTE_UNAVAILABLE);
        }
        self.io.issue_remote_grant()
    }
    fn remote_grants(&self) -> Result<Vec<dotway_cloud::AgentCredentialStatus>, Fault> {
        self.io.remote_grants()
    }
    fn revoke_remote_grant(&mut self, id: &str) -> Result<(), Fault> {
        self.io.revoke_remote_grant(id)
    }
    fn revoke_all_remote_grants(&mut self) -> Result<(), Fault> {
        self.io.revoke_all_remote_grants()
    }
    fn step(&mut self, a: Action) -> ViewState {
        self.try_step(a).unwrap_or_else(|error| {
            self.stop();
            ViewState::Problem(error)
        })
    }
    fn try_step(&mut self, a: Action) -> Result<ViewState, Fault> {
        use ViewState::*;
        match a.clone() {
            Action::Reset => {
                self.forget()?;
                self.io.reset()?;
                self.stop();
                return Ok(Setup);
            }
            Action::Quit | Action::Pause | Action::Retry | Action::StartOver => {
                if matches!(a, Action::Retry) {
                    self.io.invalidate_access()?;
                } else if matches!(a, Action::StartOver) {
                    self.forget()?;
                }
                self.restart = a == Action::StartOver;
                self.stop();
                return Ok(Setup);
            }
            Action::Enable { route, origin } if self.registration.is_none() => {
                let reg = self.io.enable(route, origin)?;
                if let Some(cb) = &reg.callback {
                    self.io.start(cb)?;
                    if self.restart && !self.io.status()?.0 {
                        self.io.review(true);
                        self.reviewing = true;
                    }
                }
                self.restart = false;
                self.registration = Some(reg);
            }
            Action::Back
                if !self.authorized
                    && self
                        .registration
                        .as_ref()
                        .is_some_and(|r| r.callback.is_some()) =>
            {
                if !self.io.status()?.0 {
                    self.io.review(true);
                    self.reviewing = true;
                }
            }
            Action::ReplaceSecret if !self.authorized => {
                if let Some(reg) = self.registration.as_mut()
                    && reg.callback.is_some()
                    && !self.io.status()?.0
                {
                    self.io.replace_secret()?;
                    self.reviewing = false;
                    reg.callback = None;
                }
            }
            Action::RegisterCallback(input) => {
                let reg = self.registration.as_mut().ok_or(STOPPED)?;
                if self.reviewing && reg.callback.as_ref() == Some(&input) {
                    self.io.review(false);
                    self.reviewing = false;
                    if !self.io.status()?.0 {
                        self.io.arm();
                    }
                } else if reg.callback.is_none()
                    && input == crate::CHATGPT_REDIRECT
                    && Endpoint::new(&reg.origin, &input).is_ok()
                {
                    self.io.start(&input)?;
                    reg.callback = Some(input);
                    self.io.arm();
                }
            }
            _ => {}
        }
        self.persist_revocation(&a)?;
        self.io.health()?;
        let Some(reg) = &self.registration else {
            return Ok(Setup);
        };
        if self.reviewing && self.io.status()?.0 {
            self.io.review(false);
            self.reviewing = false;
        }
        if reg.callback.is_none() || self.reviewing {
            return Ok(Register {
                plugin: Plugin::new(&reg.origin, &reg.id).ok_or(OFFLINE)?,
                expected_callback: reg.callback.clone().unwrap_or_default(),
            });
        }
        let (authorized, sub) = self.io.status()?;
        self.apply_access(&a, authorized, sub)?;
        let allowed = self.allowed;
        if !authorized {
            if matches!(a, Action::Reconnect) {
                self.io.arm();
            }
            return Ok(if self.io.pairing() {
                Pairing
            } else if self.authorized {
                Expired
            } else {
                AwaitOAuth
            });
        }
        if allowed && let Action::Finish { request } = &a {
            self.io.finish(request)?;
        }
        self.authorized = true;
        Ok(if !sub {
            AwaitSubscription
        } else if allowed {
            AgentsActive
        } else if self.io.available() {
            Subscribed
        } else {
            CloudOnly
        })
    }
}

/// Parent integration. Start only pre-approved local bindings; stop must join and
/// invalidate every session. Called serially on the host worker, never on Rune.
pub trait Agents: Send + 'static {
    fn needs_approval(&self) -> bool {
        false
    }
    fn approve_launchers(&mut self, _cloud: &Cloud, _key: &str) -> Result<(), Fault> {
        Ok(())
    }
    fn reconcile(&mut self, _cloud: &Cloud) -> Result<(), Fault> {
        Ok(())
    }
    fn desktop_agents(&self) -> Option<u16> {
        None
    }
    fn custom_profiles(&self) -> bool {
        false
    }
    fn task_support(&self) -> bool {
        self.hermes_default()
    }
    /// Stable, non-secret fingerprint of the effective agent policy and bindings.
    /// Return None when unavailable: explicit grants remain session-only.
    fn consent_key(&self) -> Option<String> {
        None
    }
    fn has_reader(&self) -> bool {
        false
    }
    fn hermes_default(&self) -> bool {
        false
    }
    fn inbound(&self) -> bool {
        false
    }
    fn start(
        &mut self,
        cloud: Cloud,
        owner: &'static str,
        lease: Lease,
    ) -> Result<(), &'static str>;
    fn stop(&mut self);
}
#[derive(Clone)]
pub struct Lease {
    chats: Arc<AtomicBool>,
    posts: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    prompts: Arc<AtomicBool>,
    session: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
}
impl Lease {
    pub fn active(&self) -> bool {
        self.session.load(SeqCst) && !self.cancel.load(SeqCst)
    }
}

pub(crate) struct Prompt {
    pub id: u64,
    pub request: Approval,
    pub answer: mpsc::Sender<bool>,
}
type Ui = AppHandle<Desktop>;
struct Gate {
    armed: AtomicBool,
    cancel: Arc<AtomicBool>,
}
impl Gate {
    fn arm(&self) {
        self.armed.store(true, SeqCst);
    }
    fn ask(&self, request: Approval, show: impl FnOnce(Prompt)) -> bool {
        if self.cancel.load(SeqCst) || !self.armed.swap(false, SeqCst) {
            return false;
        }
        let (answer, rx) = mpsc::channel();

        show(Prompt {
            id: rand::random(),
            request,
            answer,
        });
        while !self.cancel.load(SeqCst) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(value) => {
                    return value && !self.cancel.load(SeqCst);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                _ => {}
            }
        }
        false
    }
    fn approve(&self, request: Approval, ui: &Ui) -> bool {
        let mut shown = None;
        let ok = self.ask(request, |prompt| {
            shown = Some(prompt.id);
            ui.update(move |s, _| {
                if s.prompt.is_none()
                    && matches!(
                        s.state(),
                        ViewState::Pairing
                            | ViewState::AwaitOAuth
                            | ViewState::Checking
                            | ViewState::Expired
                    )
                {
                    s.prompt = Some(prompt)
                }
            });
            ui.open();
        });
        if let Some(id) = shown {
            ui.update(move |s, _| {
                if s.prompt.as_ref().is_some_and(|p| p.id == id) {
                    s.prompt = None
                }
            });
        }
        ok
    }
}

type Secret = Arc<Mutex<Option<Zeroizing<String>>>>;
type RemoteTokens = Arc<Mutex<std::collections::BTreeMap<String, Zeroizing<String>>>>;
#[derive(Default)]
pub struct Service {
    agents: Option<Box<dyn Agents>>,
    tx: Option<mpsc::Sender<(Action, Arc<AtomicBool>)>>,
    worker: Option<thread::JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
    secret: Secret,
    remote_tokens: RemoteTokens,
    remote_min_attempt: Arc<std::sync::atomic::AtomicU64>,
}
impl Service {
    pub fn connected() -> Self {
        Self::with_agents(
            local::Local::new(
                dirs::data_local_dir()
                    .map(|p| p.join("DotBridge"))
                    .unwrap_or_default(),
                |name| {
                    keyring::Entry::new("app.dotbridge.ipc", name)
                        .map(Arc::new)
                        .map_err(|_| STORAGE)
                },
            )
            .discover(),
        )
    }
    pub fn with_agents(agents: impl Agents) -> Self {
        let mut service = Self::default();
        service.agents = Some(Box::new(agents));
        service
    }
    fn shutdown(&mut self) {
        self.cancel.store(true, SeqCst);
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.shutdown()
    }
}
impl Bridge for Service {
    fn attach(&mut self, ui: Ui) {
        let (tx, rx) = mpsc::channel();
        self.tx = Some(tx);
        let agents = self.agents.take();
        let secret = self.secret.clone();
        let remote_tokens = self.remote_tokens.clone();
        let remote_min_attempt = self.remote_min_attempt.clone();
        self.worker = Some(thread::spawn(move || {
            let mut h = Host::new(Live::new(ui.clone(), agents, secret));
            let mut probe = None;
            let mut last = None;
            #[cfg(feature = "relay")]
            if !rune::is_headless()
                && dirs::data_local_dir()
                    .is_some_and(|dir| live::legacy_only(&dir.join("DotBridge")))
            {
                ui.update(|s, _| s.legacy_relay = true);
            }
            #[cfg(feature = "relay")]
            if !rune::is_headless() && live::completed_relay() {
                let enabled = crate::settings::relay_enabled(None) == Some(true);
                ui.update(move |s, _| s.restore_relay(enabled));
            }
            let cloud = route::cloud_installed();
            ui.update(move |s, _| s.cloud_installed = cloud);

            loop {
                let (action, cancel, poll) = match rx.recv_timeout(Duration::from_secs(4)) {
                    Ok((a, c)) => (a, c, false),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(_) if h.registration.is_none() => continue,
                    Err(_) => (Action::CheckSubscription, h.io.cancel.clone(), true),
                };
                // A queued disconnect/reset must still revoke durable consent even
                // if a second teardown has already cancelled its token.
                if cancel.load(SeqCst)
                    && !matches!(
                        action,
                        Action::Pause | Action::Retry | Action::StartOver | Action::Reset
                    )
                {
                    continue;
                }
                if let Action::WatchSetup { profile, request } = action {
                    probe = Some((profile, request));
                    continue;
                }
                if action == Action::CheckFunnel {
                    if h.registration.is_none() {
                        let result = route::prepare(&cancel);
                        ui.update(move |s, _| {
                            if !cancel.load(SeqCst) && s.prep == Prep::Checking {
                                s.prep = result;
                            }
                        });
                    }
                    continue;
                }
                if matches!(action, Action::CancelRemoteAgent { .. }) {
                    continue;
                }
                if let Action::IssueRemoteAgent { attempt } = action {
                    if cancel.load(SeqCst) || attempt < remote_min_attempt.load(SeqCst) {
                        continue;
                    }
                    let issued = h.issue_remote_grant();
                    if cancel.load(SeqCst) || attempt < remote_min_attempt.load(SeqCst) {
                        if let Ok((id, _)) = issued {
                            let _ = h.revoke_remote_grant(&id);
                        }
                        continue;
                    }
                    let outcome = match issued {
                        Ok((id, token)) => {
                            if let Ok(mut map) = remote_tokens.lock() {
                                map.insert(id.clone(), token);
                                Ok(id)
                            } else {
                                let _ = h.revoke_remote_grant(&id);
                                Err(REMOTE_UNAVAILABLE)
                            }
                        }
                        Err(msg) => Err(msg),
                    };
                    let remote_available = h.remote_available();
                    let remote_grants = h.remote_grants().unwrap_or_default();
                    ui.update(move |s, _| {
                        if !cancel.load(SeqCst) {
                            s.sync_remote(remote_available, remote_grants);
                            s.on_remote_issued(attempt, outcome);
                        }
                    });
                    continue;
                }
                if let Action::RevokeRemoteAgent { id } = action {
                    if let Ok(mut map) = remote_tokens.lock() {
                        map.remove(&id);
                    }
                    let revoked = h.revoke_remote_grant(&id);
                    let remote_available = h.remote_available();
                    let remote_grants = h.remote_grants().unwrap_or_default();
                    ui.update(move |s, _| {
                        if !cancel.load(SeqCst) {
                            s.sync_remote(remote_available, remote_grants);
                            if let Err(msg) = revoked {
                                s.notice = msg;
                            }
                        }
                    });
                    continue;
                }
                if action == Action::RevokeAllRemoteAgents {
                    if let Ok(mut map) = remote_tokens.lock() {
                        map.clear();
                    }
                    let revoked = h.revoke_all_remote_grants();
                    let remote_available = h.remote_available();
                    let remote_grants = h.remote_grants().unwrap_or_default();
                    ui.update(move |s, _| {
                        if !cancel.load(SeqCst) {
                            s.sync_remote(remote_available, remote_grants);
                            if let Err(msg) = revoked {
                                s.notice = msg;
                            }
                        }
                    });
                    continue;
                }
                h.io.cancel = cancel.clone();
                let reset = action == Action::Reset;
                let disconnected = matches!(action, Action::Retry | Action::Pause);
                let finishing = matches!(&action, Action::Finish { request }
                    if probe.as_ref().is_some_and(|(profile, key)| *profile == "local" && key == request));
                // A stale click must still acknowledge the UI and refresh progress.
                let action = if matches!(action, Action::Finish { .. }) && !finishing {
                    Action::CheckSubscription
                } else {
                    action
                };
                let was_authorized = h.authorized;
                let mut state = h.step(action);
                if !h.allowed {
                    probe = None;
                    if let Ok(mut map) = remote_tokens.lock() {
                        map.clear();
                    }
                }
                let remote_available = h.remote_available();
                let remote_grants = h.remote_grants().unwrap_or_default();
                if let Ok(mut map) = remote_tokens.lock() {
                    map.retain(|id, _| {
                        remote_grants
                            .iter()
                            .any(|g| g.id == *id && !g.confirmed)
                    });
                }
                let (metrics, finished, tested, delivered) =
                    h.io.report(
                        probe
                            .as_ref()
                            .map(|(profile, key)| (*profile, key.as_str())),
                    )
                    .unwrap_or_else(|e| {
                        h.stop();
                        state = ViewState::Problem(e);
                        Default::default()
                    });
                let gateway = h.registration.as_ref().map(|r| r.origin.clone());
                let health = crate::native::Health {
                    tested,
                    confirmed: None,
                    adapters: h.io.adapters(),
                    custom: h.io.custom_profiles(),
                    tasks_available: h.io.prompts_available().unwrap_or(false),
                    online: gateway.is_some(),
                    reconnecting: h.io.reconnecting(),
                    authorized: matches!(
                        state,
                        ViewState::AwaitSubscription
                            | ViewState::Subscribed
                            | ViewState::AgentsActive
                            | ViewState::CloudOnly
                    ),
                    subscribed: matches!(
                        state,
                        ViewState::Subscribed | ViewState::AgentsActive | ViewState::CloudOnly
                    ),
                    local: h.allowed,
                    saved_access: h.io.preferences().is_some_and(|p| p.scope.policy.is_some()),
                    review_access: h
                        .io
                        .preferences()
                        .filter(|p| p.scope.policy.is_none())
                        .map(|p| p.choices.selection()),
                    launcher_changed: h.io.needs_approval(),
                    dot: h.dot,
                    chats: h.chats,
                    posts: h.posts,
                    wake: h.wake,
                    prompts: h.prompts,
                    files: h.files,
                    inbound: h.io.agents_inbound(),
                    has_reader: h.io.chats_available().unwrap_or(false),
                    agent_grant: h.io.agent_grant(),
                    total: metrics.total,
                    completed: metrics.completed,
                    failures: metrics.failures,
                    stage: if probe.is_some() { metrics.stage } else { 0 },
                    failed: probe.is_some() && metrics.failed,
                };
                let probe = probe.clone();
                let receipt = probe.as_ref().filter(|_| delivered).cloned();
                if !was_authorized && health.authorized && !cancel.load(SeqCst) {
                    ui.open();
                }
                let tag = std::mem::discriminant(&state);
                let changed = !poll || last != Some(tag);
                {
                    ui.update(move |s, _| {
                        if !cancel.load(SeqCst) {
                            if matches!(
                                state,
                                ViewState::Problem(_)
                                    | ViewState::Setup
                                    | ViewState::Register { .. }
                            ) {
                                s.prompt = None;
                            }
                            if let Some(gateway) = gateway {
                                s.gateway = gateway;
                            }
                            if disconnected {
                                s.health.online = false;
                                s.health.local = false;
                                s.health.dot = false;
                                s.health.chats = false;
                                s.health.posts = false;
                                s.health.wake = false;
                                s.health.prompts = false;
                                s.health.files = false;
                                s.health.authorized = false;
                                s.health.subscribed = false;
                                s.sync_remote(false, Vec::new());
                            } else {
                                if s.health.review_access != health.review_access
                                    || (!s.health.subscribed && health.subscribed)
                                {
                                    s.selection = health.review_access.unwrap_or_default();
                                }
                                s.health = health;
                                s.sync_first_test(
                                    probe.as_ref().map(|(p, k)| (*p, k.as_str())),
                                    delivered,
                                );
                                s.health.confirmed = s.setup_test.filter(|test| {
                                    receipt
                                        .as_ref()
                                        .is_some_and(|(profile, key)| test.matches(profile, key))
                                });
                                s.sync_remote(remote_available, remote_grants);
                            }
                            if !s.health.local {
                                s.setup_test = None;
                            }
                            if reset {
                                s.gateway.clear();
                                s.finished = false;
                                s.settings = false;
                                s.confirm_reset = false;
                            }
                            s.restore_settings(finished, finishing);
                            if changed
                                && matches!(
                                    state,
                                    ViewState::Problem(_)
                                        | ViewState::Expired
                                        | ViewState::Register { .. }
                                        | ViewState::AwaitOAuth
                                        | ViewState::Pairing
                                        | ViewState::AwaitSubscription
                                )
                            {
                                s.finished = false;
                                s.settings = false;
                            }
                            // A new start can be queued before the previous teardown completes.
                            if changed && !(disconnected && s.starting) {
                                s.starting = false;
                                s.apply(state)
                            }
                        }
                    });
                }
                last = Some(tag);
            }
            h.stop();
            if let Ok(mut map) = remote_tokens.lock() {
                map.clear();
            }
        }));
    }
    fn dispatch(&mut self, a: Action) {
        if a == Action::Quit {
            self.shutdown();
            if let Ok(mut map) = self.remote_tokens.lock() {
                map.clear();
            }
            return;
        }
        if let Action::CancelRemoteAgent { attempt } = a {
            self.remote_min_attempt
                .fetch_max(attempt.saturating_add(1), SeqCst);
            return;
        }
        if matches!(
            a,
            Action::Pause | Action::Retry | Action::StartOver | Action::Reset
        ) {
            self.cancel.store(true, SeqCst);
            self.cancel = Arc::default();
            if let Ok(mut map) = self.remote_tokens.lock() {
                map.clear();
            }
        }
        if let Some(tx) = &self.tx {
            let _ = tx.send((a, self.cancel.clone()));
        }
    }
    fn client_secret(&mut self) -> Option<Zeroizing<String>> {
        self.secret.lock().ok()?.clone()
    }
    fn remote_token(&mut self, id: &str) -> Option<Zeroizing<String>> {
        self.remote_tokens.lock().ok()?.get(id).cloned()
    }
}
