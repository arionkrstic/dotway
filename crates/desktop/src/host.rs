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
const OWNER: &str = "desktop";

struct Registration {
    origin: String,
    id: String,
    callback: Option<String>,
}
trait Backend {
    fn renewal_binding(&self) -> Option<String> {
        None
    }
    fn suspend(&mut self) -> Result<(), Fault> {
        self.access(false, false)
    }
    fn chats_available(&self) -> bool {
        self.prompts_available()
    }
    fn prompts_available(&self) -> bool {
        false
    }
    fn set_chats(&mut self, _on: bool) {}
    fn set_prompts(&mut self, _on: bool) {}
    fn enable(&mut self, route: Route, origin: Option<String>) -> Result<Registration, Fault>;
    fn replace_secret(&mut self) -> Result<(), Fault>;
    fn start(&mut self, callback: &str) -> Result<(), Fault>;
    fn status(&mut self) -> Result<(bool, bool), Fault>;
    fn permission(&mut self, on: bool) -> Result<(), Fault>;
    fn access(&mut self, local: bool, dot: bool) -> Result<(), Fault> {
        self.permission(local || dot)
    }
    fn finish(&mut self) -> Result<(), Fault> {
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
}

#[derive(Clone, Copy, Default)]
struct Choices {
    local: bool,
    dot: bool,
    chats: bool,
    prompts: bool,
}

struct Host<B> {
    binding: Option<String>,
    suspended: Option<Choices>,
    io: B,
    registration: Option<Registration>,
    allowed: bool,
    dot: bool,
    chats: bool,
    prompts: bool,
    restart: bool,
    reviewing: bool,
    authorized: bool,
}
impl<B: Backend> Host<B> {
    fn new(io: B) -> Self {
        Self {
            io,
            registration: None,
            binding: None,
            suspended: None,
            allowed: false,
            dot: false,
            chats: false,
            prompts: false,
            restart: false,
            reviewing: false,
            authorized: false,
        }
    }
    fn stop(&mut self) {
        self.io.stop();
        self.binding = None;
        self.suspended = None;
        self.registration = None;
        self.allowed = false;
        self.dot = false;
        self.chats = false;
        self.prompts = false;
        self.reviewing = false;
        self.authorized = false;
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
                self.io.reset()?;
                self.stop();
                return Ok(Setup);
            }
            Action::Quit | Action::Retry | Action::StartOver => {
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
        // A short renewal gap is not an opt-out. Never transfer a grant to
        // another subscription, through sign-out, or across an explicit change.
        let active = self.allowed || self.dot;
        let binding = if active
            || self.suspended.is_some()
            || matches!(a, Action::Permission(true) | Action::Dot(true))
        {
            self.io.renewal_binding()
        } else {
            None
        };
        let same =
            authorized && binding.is_some() && self.binding == binding && self.io.available();
        let passive = matches!(a, Action::CheckSubscription);
        let mut wanted = Choices {
            local: self.allowed,
            dot: self.dot,
            chats: self.chats,
            prompts: self.prompts,
        };
        if self.suspended.is_some() && (!same || !passive) {
            self.suspended = None;
            self.binding = None;
            self.io.access(false, false)?;
        }
        if same && passive && !sub && active {
            self.suspended = Some(wanted);
        }
        if same
            && passive
            && sub
            && let Some(saved) = self.suspended.take()
        {
            wanted = saved;
        }
        if active && self.binding.is_some() && !same {
            wanted = Choices::default();
        }
        let allowed = authorized
            && sub
            && self.io.available()
            && match a {
                Action::Permission(on) => on,
                _ => wanted.local,
            };
        let dot = authorized
            && sub
            && self.io.available()
            && match a {
                Action::Dot(on) => on,
                _ => wanted.dot,
            };
        let chats = dot
            && self.io.chats_available()
            && match a {
                Action::HermesChats(on) => on,
                _ => wanted.chats,
            };
        if chats != self.chats {
            self.io.set_chats(chats);
            self.chats = chats;
        }
        let prompts = dot
            && self.io.prompts_available()
            && match a {
                Action::HermesPrompts(on) => on,
                _ => wanted.prompts,
            };
        if prompts != self.prompts {
            self.io.set_prompts(prompts);
            self.prompts = prompts;
        }
        if allowed != self.allowed || dot != self.dot {
            if self.suspended.is_some() {
                self.io.suspend()?;
            } else {
                self.io.access(allowed, dot)?;
                self.binding = if allowed || dot { binding } else { None };
            }
            self.dot = dot;
            self.allowed = allowed;
        }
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
        if allowed && a == Action::Finish {
            self.io.finish()?;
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
#[derive(Default)]
pub struct Service {
    agents: Option<Box<dyn Agents>>,
    tx: Option<mpsc::Sender<(Action, Arc<AtomicBool>)>>,
    worker: Option<thread::JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
    secret: Secret,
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
        self.worker = Some(thread::spawn(move || {
            let mut h = Host::new(Live::new(ui.clone(), agents, secret));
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
                ui.update(|s, _| {
                    if matches!(s.state, ViewState::Setup) && s.model.route == Route::Relay {
                        s.gateway = dotway_cloud::RELAY_ORIGIN.into();
                        s.finished = true;
                        s.open_settings();
                    }
                });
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
                if cancel.load(SeqCst) {
                    h.stop();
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
                h.io.cancel = cancel.clone();
                let reset = action == Action::Reset;
                let disconnected = action == Action::Retry;
                let was_authorized = h.authorized;
                let mut state = h.step(action);
                let (metrics, finished) = h.io.report().unwrap_or_else(|e| {
                    h.stop();
                    state = ViewState::Problem(e);
                    Default::default()
                });
                let gateway = h.registration.as_ref().map(|r| r.origin.clone());
                let health = crate::native::Health {
                    online: gateway.is_some(),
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
                    dot: h.dot,
                    chats: h.chats,
                    prompts: h.prompts,
                    inbound: h.io.agents_inbound(),
                    hermes: h.io.hermes_default(),
                    has_reader: h.io.chats_available(),
                    agent_grant: h.io.agent_grant(),
                    total: metrics.total,
                    completed: metrics.completed,
                    failures: metrics.failures,
                    stage: metrics.stage,
                    failed: metrics.failed,
                };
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
                                s.health.prompts = false;
                                s.health.authorized = false;
                                s.health.subscribed = false;
                            } else {
                                s.health = health;
                            }
                            if reset {
                                s.gateway.clear();
                                s.finished = false;
                                s.settings = false;
                                s.confirm_reset = false;
                            }
                            if finished && health.subscribed && !s.finished {
                                s.finished = true;
                                s.open_settings();
                            }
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
                                s.apply(state)
                            }
                        }
                    });
                }
                last = Some(tag);
            }
            h.stop();
        }));
    }
    fn dispatch(&mut self, a: Action) {
        if a == Action::Quit {
            self.shutdown();
            return;
        }
        if matches!(a, Action::Retry | Action::StartOver | Action::Reset) {
            self.cancel.store(true, SeqCst);
            self.cancel = Arc::default();
        }
        if let Some(tx) = &self.tx {
            let _ = tx.send((a, self.cancel.clone()));
        }
    }
    fn client_secret(&mut self) -> Option<Zeroizing<String>> {
        self.secret.lock().ok()?.clone()
    }
}
