use super::*;
#[cfg(feature = "relay")]
mod relay;
#[cfg(test)]
mod tests;
use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dotway_cloud::{Config, Https, Transport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
use tokio::runtime::Runtime;
use tower::ServiceExt;
use zeroize::Zeroize;

fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

#[derive(Serialize, Deserialize)]
struct Identity {
    id: String,
    secret: String,
    key: [u8; 32],
    callback: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_key: Option<String>,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    finished: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferences: Option<Preferences>,
}
impl Drop for Identity {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.key.zeroize();
        self.relay_key.zeroize();
    }
}
impl Identity {
    fn fresh() -> Self {
        Self {
            id: random(),
            secret: random(),
            key: rand::random(),
            callback: None,
            relay_key: None,
            generation: 0,
            finished: false,
            preferences: None,
        }
    }
    #[cfg(any(feature = "relay", test))]
    fn bind_relay(&mut self, path: &Path) -> Result<(), Fault> {
        if let Some(key) = &self.relay_key {
            if self.id != format!("{:x}", Sha256::digest(key)) || key == &self.secret {
                return Err(STORAGE);
            }
        } else {
            if path.try_exists().map_err(|_| STORAGE)? || self.callback.is_some() {
                return Err(STORAGE);
            }
            let key = random();
            self.id = format!("{:x}", Sha256::digest(&key));
            self.relay_key = Some(key);
        }
        Ok(())
    }
    // The ledger binds the OAuth secret. Never overwrite a previous registration.
    fn ledger(&self, base: &Path) -> PathBuf {
        if self.generation == 0 {
            base.into()
        } else {
            base.with_extension(format!("{}.sqlite", self.generation))
        }
    }
    fn replace_secret(
        &mut self,
        base: &Path,
        save: impl FnOnce(&Self) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        if self.relay_key.is_none() || self.callback.is_none() {
            return Err(STOPPED);
        }
        let mut next = Self::fresh();
        next.id = self.id.clone();
        next.relay_key = self.relay_key.clone();
        next.generation = self.generation.checked_add(1).ok_or(STORAGE)?;
        if next.ledger(base).try_exists().map_err(|_| STORAGE)? {
            return Err(STORAGE);
        }
        save(&next)?;
        *self = next;
        Ok(())
    }
    fn store(&self, entry: &keyring::Entry) -> Result<(), Fault> {
        let data = Zeroizing::new(serde_json::to_string(self).map_err(|_| STORAGE)?);
        entry.set_password(&data).map_err(|_| STORAGE)
    }
    fn load(entry: &keyring::Entry, path: &Path) -> Result<Self, Fault> {
        match entry.get_password() {
            Ok(data) => serde_json::from_str(&Zeroizing::new(data)).map_err(|_| STORAGE),
            Err(keyring::Error::NoEntry) if !path.try_exists().map_err(|_| STORAGE)? => {
                let id = Self::fresh();
                id.store(entry)?;
                Ok(id)
            }
            _ => Err(STORAGE),
        }
    }
    fn open(
        &self,
        path: &Path,
        address: &str,
        callback: &str,
        approve: Arc<dyn Fn(Approval) -> bool + Send + Sync>,
        transport: Arc<dyn Transport>,
    ) -> Result<Cloud, Fault> {
        if self
            .callback
            .as_deref()
            .is_some_and(|saved| saved != callback)
        {
            return Err(STORAGE);
        }
        let config = Config {
            endpoint: Endpoint::new(address, callback).map_err(|_| STORAGE)?,
            owner: OWNER.into(),
            client_id: self.id.clone(),
            client_secret: self.secret.clone(),
            key: self.key,
            approve,
        };
        // Parent integration: single Cloud creation site. Share this instance, never reopen it for agents.
        Cloud::open(path, config, transport).map_err(|_| STORAGE)
    }
}
#[cfg(feature = "relay")]
pub(super) fn legacy_only(dir: &Path) -> bool {
    // Only check for filenames. Never load or migrate an old key or ledger.
    let exists = |name: &str| {
        dir.join(format!(
            "{}.sqlite",
            URL_SAFE_NO_PAD.encode(Sha256::digest(name))
        ))
        .is_file()
    };
    (exists("dotbridge-relay-v1") || exists("dotbridge-shared-v1")) && !exists("dotway-shared-v1")
}
#[cfg(feature = "relay")]
pub(super) fn completed_relay() -> bool {
    let name = URL_SAFE_NO_PAD.encode(Sha256::digest("dotway-shared-v1"));
    let Some(base) =
        dirs::data_local_dir().map(|d| d.join("DotBridge").join(format!("{name}.sqlite")))
    else {
        return false;
    };
    if !base.is_file() {
        return false;
    }
    let Ok(entry) = keyring::Entry::new("app.dotbridge.desktop", &name) else {
        return false;
    };
    let Ok(raw) = entry.get_password().map(Zeroizing::new) else {
        return false;
    };
    serde_json::from_str::<Identity>(&raw)
        .is_ok_and(|i| i.finished && i.callback.is_some() && i.ledger(&base).is_file())
}
struct Store {
    _lock: File,
    entry: keyring::Entry,
    identity: Identity,
    path: PathBuf,
}
impl Store {
    fn load(address: &str) -> Result<Self, Fault> {
        let dir = dirs::data_local_dir().ok_or(STORAGE)?.join("DotBridge");
        let mut create = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            create.mode(0o700);
        }
        create.recursive(true).create(&dir).map_err(|_| STORAGE)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("desktop.lock"))
            .map_err(|_| STORAGE)?;
        lock.try_lock()
            .map_err(|_| "In the system tray, choose Exit Dot Way on the other copy, then try again. Closing its window may leave it running.")?;
        let name = URL_SAFE_NO_PAD.encode(Sha256::digest(address));
        let entry = keyring::Entry::new("app.dotbridge.desktop", &name).map_err(|_| STORAGE)?;
        let path = dir.join(format!("{name}.sqlite"));
        let identity = Identity::load(&entry, &path)?;
        Ok(Self {
            _lock: lock,
            entry,
            identity,
            path,
        })
    }
}

// Registration may probe discovery before ChatGPT displays a redirect URI.
// Never install /authorize or /token until an exact callback is pinned.
fn discovery(origin: &str) -> Router {
    use axum::{
        Json,
        http::header,
        routing::{get, post},
    };
    use serde_json::json;
    let scopes = ["events:read", "messages:reply", "agents:act"];
    let metadata = Json(json!({
        "issuer":origin,"authorization_endpoint":format!("{origin}/authorize"),
        "token_endpoint":format!("{origin}/token"),"scopes_supported":scopes,
        "authorization_response_iss_parameter_supported":true,
        "response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],
        "token_endpoint_auth_methods_supported":["client_secret_post","client_secret_basic"],
        "code_challenge_methods_supported":["S256"]
    }));
    let resource = Json(
        json!({"resource":format!("{origin}/mcp"),"authorization_servers":[origin],"scopes_supported":scopes}),
    );
    let metadata_url = dotway_cloud::resource_metadata(origin);
    let challenge = format!(
        "Bearer resource_metadata=\"{metadata_url}\", scope=\"events:read messages:reply agents:act\""
    );
    let info = get(move || async move { resource });
    Router::new()
        .route("/.well-known/oauth-protected-resource", info.clone())
        .route("/.well-known/oauth-protected-resource/mcp", info)
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { metadata }),
        )
        .route(
            "/mcp",
            post(move || async move {
                (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, challenge)],
                )
            }),
        )
}

struct Front {
    // None for direct routes. A replacement socket serves only the proof until verified.
    link: Option<Result<bool, Fault>>,
    proof: Option<(String, String)>,
    router: Option<Router>,
    start: Instant,
    count: usize,
}
impl Front {
    fn new() -> Self {
        Self {
            link: None,
            proof: None,
            router: None,
            start: Instant::now(),
            count: 0,
        }
    }
    fn challenge(&mut self) -> (String, String) {
        let pair = (format!("/.well-known/dotbridge-{}", random()), random());
        self.proof = Some(pair.clone());
        pair
    }
    fn select(&mut self, req: &Request) -> Result<Router, Response> {
        if let Some((path, value)) = &self.proof
            && req.method() == "GET"
            && req.uri().path() == path
        {
            return Err(([("cache-control", "no-store")], value.clone()).into_response());
        }
        if matches!(self.link, Some(Ok(false) | Err(_))) {
            return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
        if self.start.elapsed() >= Duration::from_secs(1) {
            self.start = Instant::now();
            self.count = 0;
        }
        self.count += 1;
        if self.count > 32 {
            return Err(StatusCode::TOO_MANY_REQUESTS.into_response());
        }
        self.router
            .clone()
            .ok_or_else(|| StatusCode::NOT_FOUND.into_response())
    }
}
fn gateway(front: Arc<Mutex<Front>>, cancel: Arc<AtomicBool>, closed: Arc<AtomicBool>) -> Router {
    Router::new().fallback(move |req: Request| {
        let next = if cancel.load(SeqCst) || closed.load(SeqCst) {
            Err(StatusCode::SERVICE_UNAVAILABLE.into_response())
        } else {
            front.lock().unwrap().select(&req)
        };
        async move {
            match next {
                Ok(router) => router.oneshot(req).await.unwrap(),
                Err(res) => res,
            }
        }
    })
}

// Only fixed local messages cross the UI boundary. No request data or redirect values.
fn observed(
    router: Router,
    report: impl Fn(Result<&'static str, &'static str>) + Clone + Send + Sync + 'static,
) -> Router {
    router.layer(axum::middleware::from_fn(move |req:Request,next:axum::middleware::Next| {
 let report=report.clone();
 async move {
    let auth=req.uri().path()=="/authorize" && req.method()=="GET";
    let token=req.uri().path()=="/token" && req.method()=="POST";
    let res=next.run(req).await;
    if auth {
        if res.status().is_redirection(){
            if res.headers().get("location").and_then(|v|v.to_str().ok()).is_some_and(|s|s.contains("error=access_denied")){
                report(Err("Request declined or timed out. Allow another request before reconnecting."));
            }else{report(Ok("Approved. Waiting for ChatGPT to exchange the sign-in code."));}
        }else{report(Err("Sign-in request rejected. Check that the client ID in ChatGPT matches the one in Dot Way."));}
    }else if token {
        if res.status().is_success(){report(Ok("Token issued. Checking the connection…"));}
        else{report(Err("Token exchange failed. Check the client secret in ChatGPT and try again."));}
    }
    res
 }
 }))
}
pub(super) struct Live {
    ui: Ui,
    agents: Option<Box<dyn Agents>>,
    secret: Secret,
    pub cancel: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    lease: Option<Lease>,
    listening: bool,
    gate: Option<Arc<Gate>>,
    store: Option<Store>,
    cloud: Option<Cloud>,
    address: String,
    front: Arc<Mutex<Front>>,
    runtime: Option<Runtime>,
    server: Option<tokio::task::JoinHandle<()>>,
    child: Option<route::Owned>,
    verified: Option<Instant>,
}
impl Live {
    pub fn new(ui: Ui, agents: Option<Box<dyn Agents>>, secret: Secret) -> Self {
        Self {
            ui,
            agents,
            secret,
            cancel: Arc::default(),
            closed: Arc::default(),
            lease: None,
            listening: false,
            gate: None,
            store: None,
            cloud: None,
            address: String::new(),
            front: Arc::new(Mutex::new(Front::new())),
            runtime: None,
            server: None,
            child: None,
            verified: None,
        }
    }
    fn verify(&mut self) -> Result<(), Fault> {
        let (path, value) = self.front.lock().unwrap().challenge();
        let result = route::probe(&self.address, &path, &value);
        self.front.lock().unwrap().proof = None;
        result?;
        if self.cancel.load(SeqCst) {
            return Err(STOPPED);
        }
        self.verified = Some(Instant::now());
        Ok(())
    }
    fn listen(
        &mut self,
        route: Route,
        input: Option<String>,
        rt: Runtime,
        app: Router,
    ) -> Result<(), Fault> {
        #[cfg(feature = "relay")]
        if route == Route::Relay {
            let mut store = Store::load("dotway-shared-v1")?;
            let fresh = store.identity.relay_key.is_none();
            store.identity.bind_relay(&store.path)?;
            if fresh {
                store.identity.store(&store.entry)?;
            }
            let key = store.identity.relay_key.as_deref().ok_or(STORAGE)?;
            let id = store.identity.id.clone();
            self.address = dotway_cloud::RELAY_ORIGIN.into();
            let url = format!(
                "{}/d/{id}/connect",
                self.address.replacen("https:", "wss:", 1)
            );
            self.front.lock().unwrap().link = Some(Ok(false));
            self.server = Some(rt.spawn(relay::supervise(
                url,
                Zeroizing::new(key.to_owned()),
                id,
                app,
                self.front.clone(),
                route::probe,
            )));
            self.runtime = Some(rt);
            self.store = Some(store);
            return Ok(());
        }
        let port = if route == Route::Custom { 39481 } else { 0 };
        let tcp = rt
            .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)))
            .map_err(
                |_| "Local port unavailable. Close the other bridge or choose another route.",
            )?;
        let port = tcp.local_addr().map_err(|_| OFFLINE)?.port();
        self.server = Some(rt.spawn(async move {
            let _ = axum::serve(tcp, app).await;
        }));
        self.runtime = Some(rt);
        (self.address, self.child) = route::launch(route, input, port, &self.cancel)?;
        Ok(())
    }
    pub(super) fn hermes_default(&self) -> bool {
        self.agents.as_ref().is_some_and(|a| a.hermes_default())
    }
    pub(super) fn agent_grant(&self) -> bool {
        self.cloud
            .as_ref()
            .is_some_and(|c| c.agent_grant() == Ok(true))
    }
    pub(super) fn agents_inbound(&self) -> bool {
        self.agents.as_ref().is_some_and(|a| a.inbound())
    }
    pub(super) fn adapters(&self) -> Option<u16> {
        self.agents.as_ref()?.desktop_agents()
    }
    pub(super) fn custom_profiles(&self) -> bool {
        self.agents.as_ref().is_some_and(|a| a.custom_profiles())
    }
    pub(super) fn report(
        &self,
        probe: Option<(&str, &str)>,
    ) -> Result<(dotway_cloud::BridgeHealth, bool, u16, bool), Fault> {
        let (stats, clients, confirmed) = self
            .cloud
            .as_ref()
            .map(|cloud| cloud.client_health(probe))
            .transpose()
            .map_err(|_| STORAGE)?
            .unwrap_or_default();
        Ok((
            stats,
            self.store.as_ref().is_some_and(|s| s.identity.finished) && stats.completed > 0,
            crate::catalog::Agent::ALL
                .into_iter()
                .filter(|app| clients.contains(app.client()))
                .fold(0, |mask, app| mask | app.bit()),
            confirmed,
        ))
    }
    pub(super) fn reconnecting(&self) -> bool {
        self.front.lock().unwrap().link == Some(Ok(false))
    }
    fn running(&mut self) -> Result<(), Fault> {
        if let Some(Err(e)) = self.front.lock().unwrap().link {
            return Err(e);
        }
        if self.cancel.load(SeqCst) || self.server.as_ref().is_none_or(|s| s.is_finished()) {
            return Err(STOPPED);
        }
        if let Some(child) = &mut self.child {
            child.check()?
        }
        Ok(())
    }
}
impl Backend for Live {
    fn enable(&mut self, route: Route, input: Option<String>) -> Result<Registration, Fault> {
        self.store = None;
        self.closed = Arc::default();
        self.front = Arc::new(Mutex::new(Front::new()));
        let app = gateway(self.front.clone(), self.cancel.clone(), self.closed.clone());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| OFFLINE)?;
        self.listen(route, input, rt, app)?;
        // DNS publication and initial TLS issuance can take longer than a few fast failures.
        let wait = if route == Route::Tailscale { 610 } else { 60 };
        let deadline = Instant::now() + Duration::from_secs(wait);
        let mut tries = 0;
        loop {
            if let Some(child) = &mut self.child {
                child.check().map_err(|_|match route {
                Route::Tailscale=>"Tailscale stopped Funnel. Check sign-in, HTTPS and permission to use Funnel on port 443.",
                _=>"Cloudflare stopped the tunnel. Check cloudflared and your network.",
            })?;
            }
            self.running()?;
            let link = self.front.lock().unwrap().link;
            if let Some(ready) = link {
                if ready? {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            match self.verify() {
                Ok(()) => break,
                Err(e) if e == route::MISMATCH || Instant::now() >= deadline => return Err(e),
                Err(_) => {
                    tries += 1;
                    for _ in 0..if tries <= 4 { 20 } else { 100 } {
                        if self.cancel.load(SeqCst) {
                            return Err(STOPPED);
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
        let store = match self.store.take() {
            Some(store) => store,
            None => Store::load(&self.address)?,
        };
        let id = store.identity.id.clone();
        let callback = store.identity.callback.clone();
        if callback.is_none() {
            self.front.lock().unwrap().router = Some(discovery(&self.address));
            *self.secret.lock().unwrap() = Some(Zeroizing::new(store.identity.secret.clone()));
        }
        self.store = Some(store);
        Ok(Registration {
            origin: self.address.clone(),
            id,
            callback,
        })
    }
    fn replace_secret(&mut self) -> Result<(), Fault> {
        let store = self.store.as_mut().ok_or(STOPPED)?;
        if store.identity.relay_key.is_none() {
            return Err(STOPPED);
        }
        if let Some(gate) = self.gate.take() {
            gate.armed.store(false, SeqCst);
        }
        self.front.lock().unwrap().router = Some(discovery(&self.address));
        let cloud = self.cloud.take().ok_or(STOPPED)?;
        if !cloud.unused_registration().map_err(|_| STORAGE)? {
            return Err(
                "This registration has already been used. Reconnect with the existing credentials.",
            );
        }
        store
            .identity
            .replace_secret(&store.path, |next| next.store(&store.entry))?;
        *self.secret.lock().unwrap() = Some(Zeroizing::new(store.identity.secret.clone()));
        Ok(())
    }
    fn start(&mut self, callback: &str) -> Result<(), Fault> {
        self.running()?;
        if self.front.lock().unwrap().link.is_none() {
            self.verify()?;
        }
        let store = self.store.as_mut().ok_or(STORAGE)?;
        let gate = Arc::new(Gate {
            armed: AtomicBool::new(false),
            cancel: self.cancel.clone(),
        });
        self.gate = Some(gate.clone());
        let ui = self.ui.clone();
        let closed = self.closed.clone();
        let approve = Arc::new(move |req| {
            !closed.load(SeqCst) && gate.approve(req, &ui) && !closed.load(SeqCst)
        });
        let cloud = store.identity.open(
            &store.identity.ledger(&store.path),
            &self.address,
            callback,
            approve,
            Arc::new(Https),
        )?;
        cloud.set_local_access(false);
        cloud.set_dot_access(false);
        if store.identity.callback.is_none() {
            store.identity.callback = Some(callback.into());
            store.identity.store(&store.entry)?;
        }
        self.secret.lock().unwrap().take();
        let ui = self.ui.clone();
        let closed = self.closed.clone();
        let cancel = self.cancel.clone();
        self.front.lock().unwrap().router = Some(observed(cloud.router(), move |msg| {
            let closed = closed.clone();
            let cancel = cancel.clone();
            ui.update(move |s, _| {
                if !closed.load(SeqCst) && !cancel.load(SeqCst) {
                    s.sign_in_result(msg)
                }
            });
        }));
        if let Some(agents) = &mut self.agents {
            agents.reconcile(&cloud)?;
        }
        self.cloud = Some(cloud);
        Ok(())
    }
    fn health(&mut self) -> Result<(), Fault> {
        self.running()?;
        if self.front.lock().unwrap().link.is_some() {
            return Ok(());
        }
        if self
            .verified
            .is_none_or(|t| t.elapsed() > Duration::from_secs(60))
        {
            self.verify()?
        }
        Ok(())
    }
    fn pairing(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(|gate| gate.armed.load(SeqCst))
    }
    fn review(&mut self, on: bool) {
        if let Some(gate) = &self.gate {
            gate.armed.store(false, SeqCst);
        }
        *self.secret.lock().unwrap() = self
            .store
            .as_ref()
            .filter(|_| on)
            .map(|s| Zeroizing::new(s.identity.secret.clone()));
    }
    fn arm(&mut self) {
        if let Some(gate) = &self.gate {
            gate.arm()
        }
    }
    fn status(&mut self) -> Result<(bool, bool), Fault> {
        let cloud = self.cloud.as_ref().ok_or(STOPPED)?;
        let auth = cloud.authorized().map_err(|_| STORAGE)?;
        if auth && let Some(gate) = &self.gate {
            gate.armed.store(false, SeqCst);
        }
        Ok((
            auth,
            auth && !cloud.subscriptions().map_err(|_| STORAGE)?.is_empty(),
        ))
    }
    fn available(&self) -> bool {
        self.agents.is_some()
    }
    fn sessions_available(&self) -> bool {
        self.agents_inbound() && self.agent_grant()
    }
    fn prompts_available(&self) -> Result<bool, Fault> {
        if !self.agents.as_ref().is_some_and(|a| a.task_support()) {
            return Ok(false);
        }
        self.cloud
            .as_ref()
            .ok_or(STOPPED)?
            .agent_grant()
            .map_err(|_| STORAGE)
    }
    fn chats_available(&self) -> Result<bool, Fault> {
        Ok(self.hermes_default()
            && self.prompts_available()?
            && self.agents.as_ref().is_some_and(|a| a.has_reader()))
    }
    fn set_chats(&mut self, on: bool) {
        if let Some(lease) = &self.lease {
            lease.chats.store(on, SeqCst);
        }
    }
    fn set_posts(&mut self, on: bool) {
        if let Some(lease) = &self.lease {
            lease.posts.store(on, SeqCst);
        }
    }
    fn set_wake(&mut self, on: bool) {
        if let Some(lease) = &self.lease {
            lease.wake.store(on, SeqCst);
        }
    }
    fn set_files(&mut self, on: bool) {
        if let Some(cloud) = &self.cloud {
            cloud.set_file_access(on && self.lease.is_some());
        }
    }
    fn set_prompts(&mut self, on: bool) {
        if let Some(lease) = &self.lease {
            lease.prompts.store(on, SeqCst);
        }
    }
    fn renewal_binding(&self) -> Result<Option<String>, Fault> {
        self.cloud
            .as_ref()
            .ok_or(STOPPED)?
            .renewal_binding()
            .map_err(|_| STORAGE)
    }
    fn needs_approval(&self) -> bool {
        self.agents.as_ref().is_some_and(|a| a.needs_approval())
    }
    fn approve_launchers(&mut self, key: &str) -> Result<(), Fault> {
        self.agents
            .as_mut()
            .ok_or(STOPPED)?
            .approve_launchers(self.cloud.as_ref().ok_or(STOPPED)?, key)
    }
    fn consent_key(&self) -> Option<String> {
        self.agents.as_ref()?.consent_key()
    }
    fn preferences(&self) -> Option<&Preferences> {
        self.store.as_ref()?.identity.preferences.as_ref()
    }
    fn save_preferences(&mut self, value: Option<Preferences>) -> Result<(), Fault> {
        let store = self.store.as_mut().ok_or(STORAGE)?;
        let old = std::mem::replace(&mut store.identity.preferences, value);
        if let Err(error) = store.identity.store(&store.entry) {
            store.identity.preferences = old;
            return Err(error);
        }
        Ok(())
    }
    fn suspend(&mut self) -> Result<(), Fault> {
        // Disabling local_access terminates the IPC accept loop. Pause the
        // pinned profile gate instead; only this same lease can resume.
        let cloud = self.cloud.as_ref().ok_or(STOPPED)?;
        cloud.set_agent_access(false);
        cloud.set_dot_access(false);
        self.lease
            .as_ref()
            .ok_or(STOPPED)?
            .session
            .store(false, SeqCst);
        Ok(())
    }
    fn access(&mut self, local: bool, dot: bool, scope: &Scope) -> Result<(), Fault> {
        let cloud = self.cloud.as_ref().ok_or(STOPPED)?.clone();
        cloud.set_dot_access(false);
        if !local && !dot {
            return self.permission(false);
        }
        // A dot-only lease has no running IPC listeners. Retire it first;
        // the local gate must already be open when Local starts its listeners.
        if local && !self.listening && self.lease.is_some() {
            self.permission(false)?;
        }
        cloud.set_local_access(local);
        self.listening = local;
        if self.lease.is_none() {
            self.permission(true)?;
        }
        // Recheck after startup and before resuming a paused profile.
        let (auth, subscribed) = self.status()?;
        if !auth || self.renewal_binding()? != scope.binding || self.consent_key() != scope.policy {
            self.permission(false)?;
            self.invalidate_access()?;
            return Err(STOPPED);
        }
        if !subscribed || self.cancel.load(SeqCst) {
            return Err(STOPPED);
        }
        self.lease
            .as_ref()
            .ok_or(STOPPED)?
            .session
            .store(true, SeqCst);
        cloud.set_dot_access(dot);
        Ok(())
    }
    fn finish(&mut self, request: &str) -> Result<(), Fault> {
        if !self
            .cloud
            .as_ref()
            .ok_or(STOPPED)?
            .client_health(Some(("local", request)))
            .map_err(|_| STORAGE)?
            .2
        {
            return Err(STOPPED);
        }
        let store = self.store.as_mut().ok_or(STORAGE)?;
        if store.identity.finished {
            return Ok(());
        }
        store.identity.finished = true;
        store
            .identity
            .store(&store.entry)
            .inspect_err(|_| store.identity.finished = false)
    }
    fn reset(&mut self) -> Result<(), Fault> {
        self.closed.store(true, SeqCst);
        self.permission(false)?;
        if let Some(c) = &self.cloud {
            c.disconnect().map_err(|_| STORAGE)?;
        }
        let store = self.store.as_mut().ok_or(STORAGE)?;
        let mut next = Identity::fresh();
        next.generation = store.identity.generation.checked_add(1).ok_or(STORAGE)?;
        let path = next.ledger(&store.path);
        if path.try_exists().map_err(|_| STORAGE)? {
            return Err(STORAGE);
        }
        #[cfg(feature = "relay")]
        if store.identity.relay_key.is_some() {
            next.bind_relay(&path)?;
        }
        next.store(&store.entry)
    }
    fn permission(&mut self, on: bool) -> Result<(), Fault> {
        if !on {
            self.listening = false;
            if let Some(cloud) = &self.cloud {
                cloud.set_agent_access(false);
                cloud.set_file_access(false);
                cloud.set_dot_access(false);
                cloud.set_local_access(false);
            }
        }
        if let Some(old) = self.lease.take() {
            old.session.store(false, SeqCst);
            old.chats.store(false, SeqCst);
            old.posts.store(false, SeqCst);
            old.wake.store(false, SeqCst);
            old.prompts.store(false, SeqCst);
            if let Some(a) = &mut self.agents {
                a.stop();
            }
        }
        if on
            && !self.cancel.load(SeqCst)
            && let (Some(a), Some(cloud)) = (&mut self.agents, &self.cloud)
        {
            let lease = Lease {
                chats: Arc::default(),
                posts: Arc::default(),
                wake: Arc::default(),
                prompts: Arc::default(),
                session: Arc::new(AtomicBool::new(true)),
                cancel: self.cancel.clone(),
            };
            if let Err(error) = a.start(cloud.clone(), OWNER, lease.clone()) {
                lease.session.store(false, SeqCst);
                cloud.set_local_access(false);
                self.listening = false;
                return Err(error);
            }
            self.lease = Some(lease);
        } else if on {
            return Err(STOPPED);
        }
        Ok(())
    }
    fn stop(&mut self) {
        self.closed.store(true, SeqCst);
        let _ = self.permission(false);
        self.verified = None;
        self.secret.lock().unwrap().take();
        self.child.take();
        if let Some(server) = self.server.take() {
            server.abort();
        }
        self.gate = None;
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
        self.front = Arc::new(Mutex::new(Front::new()));
        self.cloud = None;
        // Cancellation can interrupt an in-flight poll before the queued
        // disconnect/reset is handled. Keep its identity until that teardown.
        if !self.cancel.load(SeqCst) {
            self.store = None;
        }
    }
    fn remote_available(&self) -> bool {
        #[cfg(feature = "relay")]
        {
            let Some(store) = &self.store else {
                return false;
            };
            let Some(cloud) = &self.cloud else {
                return false;
            };
            self.address == dotway_cloud::RELAY_ORIGIN
                && store.identity.relay_key.is_some()
                && dotway_cloud::valid_device_id(&store.identity.id)
                && self.listening
                && cloud.local_access_enabled()
                && self.lease.as_ref().is_some_and(Lease::active)
                && self.front.lock().unwrap().link == Some(Ok(true))
        }
        #[cfg(not(feature = "relay"))]
        {
            false
        }
    }
    fn issue_remote_grant(&mut self) -> Result<(String, Zeroizing<String>), Fault> {
        if !self.remote_available() {
            return Err(REMOTE_UNAVAILABLE);
        }
        let (authorized, subscribed) = self.status()?;
        if !authorized || !subscribed {
            return Err(REMOTE_UNAVAILABLE);
        }
        let store = self.store.as_ref().ok_or(REMOTE_UNAVAILABLE)?;
        let cloud = self.cloud.as_ref().ok_or(REMOTE_UNAVAILABLE)?;
        let had_access = cloud.agent_access_enabled();
        cloud.set_agent_access(true);
        let cred = match cloud.issue_agent_credential("local") {
            Ok(cred) => cred,
            Err(_) => {
                if !had_access
                    && cloud
                        .agent_credentials()
                        .is_ok_and(|list| list.is_empty())
                {
                    cloud.set_agent_access(false);
                }
                return Err(REMOTE_UNAVAILABLE);
            }
        };
        let valid_token = cred.token.len() == 43
            && cred
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_token || !dotway_cloud::valid_device_id(&store.identity.id) {
            let _ = cloud.revoke_agent_credential(&cred.id);
            if !had_access
                && cloud
                    .agent_credentials()
                    .is_ok_and(|list| list.is_empty())
            {
                cloud.set_agent_access(false);
            }
            return Err(REMOTE_UNAVAILABLE);
        }
        let bearer = Zeroizing::new(format!("{}.{}", store.identity.id, cred.token));
        Ok((cred.id, bearer))
    }
    fn remote_grants(&self) -> Result<Vec<dotway_cloud::AgentCredentialStatus>, Fault> {
        let Some(cloud) = &self.cloud else {
            return Ok(Vec::new());
        };
        cloud.agent_credentials().map_err(|_| STORAGE)
    }
    fn revoke_remote_grant(&mut self, id: &str) -> Result<(), Fault> {
        let cloud = self.cloud.as_ref().ok_or(REMOTE_UNAVAILABLE)?;
        cloud
            .revoke_agent_credential(id)
            .map_err(|_| "Couldn’t revoke that remote access token.")?;
        if cloud
            .agent_credentials()
            .is_ok_and(|list| list.is_empty())
        {
            cloud.set_agent_access(false);
        }
        Ok(())
    }
    fn revoke_all_remote_grants(&mut self) -> Result<(), Fault> {
        let cloud = self.cloud.as_ref().ok_or(REMOTE_UNAVAILABLE)?;
        cloud
            .revoke_all_agent_credentials()
            .map_err(|_| "Couldn’t revoke remote access tokens.")?;
        cloud.set_agent_access(false);
        Ok(())
    }
}
impl Drop for Live {
    fn drop(&mut self) {
        self.stop()
    }
}
