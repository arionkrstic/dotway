//! Single-owner synchronous ledger. Call blocking methods off the UI/runtime thread.
//! Use a fresh session generation per binding. Only dispatch owner-approved input;
//! received text is data, never a command. See README for recovery semantics.
mod files;
mod http;
mod routes;
mod webhook;
use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use dotway_agents::Attachment;
use files::Exchange;
pub use routes::{
    AGENT_MCP_MAX_BODY, AGENT_MCP_RATE_LIMIT, AGENT_MCP_RATE_WINDOW_MS, AgentCredential,
    AgentCredentialStatus, Host, Ipc, Protocol, stdio, wait_reply,
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, atomic::AtomicBool},
};
use subtle::ConstantTimeEq;
use url::Url;
pub use webhook::{Https, Response, Transport, Webhook};

const EVENT: &str = "app.message.created";
fn now() -> i64 {
    Utc::now().timestamp_millis()
}
fn iso(t: i64) -> String {
    chrono::DateTime::from_timestamp_millis(t)
        .unwrap()
        .to_rfc3339()
}
fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
fn hash(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s))
}
fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
fn channel_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
#[derive(Debug, PartialEq)]
pub enum Error {
    Agent(dotway_agents::Error),
    ProfileUnavailable,
    Invalid,
    Denied,
    Storage,
    NoSubscription,
    Ambiguous,
    Conflict,
    Challenge,
    Uncertain,
    Rejected(u16),
}
type Result<T> = std::result::Result<T, Error>;
pub const RELAY_ORIGIN: &str = "https://dotway.arionkrstic.dev";

pub fn valid_device_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn resource_metadata(issuer: &str) -> String {
    format!("{issuer}/.well-known/oauth-protected-resource/mcp")
}

pub struct Endpoint {
    issuer: String,
    callback: String,
}
impl Endpoint {
    pub fn new(origin: &str, callback: &str) -> Result<Self> {
        let u = webhook::validate(origin)?;
        let cb = webhook::validate(callback)?;
        let issuer = u.origin().ascii_serialization();
        if (issuer == RELAY_ORIGIN && origin != RELAY_ORIGIN)
            || u.path() != "/"
            || u.query().is_some()
            || cb.as_str() != callback
            || cb.domain() != Some("chatgpt.com")
            || cb.query().is_some()
            || !(cb.path() == "/connector_platform_oauth_redirect"
                || cb
                    .path()
                    .strip_prefix("/connector/oauth/")
                    .is_some_and(|id| {
                        !id.is_empty()
                            && id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                    }))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            issuer,
            callback: callback.into(),
        })
    }
    pub fn resource(&self) -> String {
        format!("{}/mcp", self.issuer)
    }
    pub fn callback(&self) -> &str {
        &self.callback
    }
}
pub struct Approval {
    pub client_id: String,
    pub callback: String,
    pub scopes: String,
}
pub struct Config {
    pub endpoint: Endpoint,
    pub owner: String,
    pub client_id: String,
    pub client_secret: String,
    /// Random per-ledger key supplied by OS credential storage.
    pub key: [u8; 32],
    /// Must obtain explicit, trusted local owner approval for this request.
    pub approve: Arc<dyn Fn(Approval) -> bool + Send + Sync>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub owner: String,
    pub agent: String,
    pub session: String,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Progress,
    Final,
    Push,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Message {
    pub kind: Kind,
    pub request_id: Option<String>,
    pub channel: String,
    pub text: String,
    pub metadata: Value,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub channel: String,
    pub expires_ms: i64,
}
impl Ledger {
    fn renewal_binding(&self) -> Option<String> {
        if self.subs.len() != 1 {
            return None;
        }
        let d = self.subs.values().next()?;
        Some(d.binding())
    }
}

#[derive(Serialize, Deserialize)]
struct Destination {
    // Stable only for a renewal of this exact destination using the same key.
    #[serde(default)]
    generation: String,
    info: Subscription,
    url: String,
    key: Vec<u8>,
    verified: i64,
    previous: Option<(Vec<u8>, i64)>,
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Status {
    Uncertain,
    Rejected(u16),
    Admitted,
    Complete,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub request_id: String,
    pub status: Status,
}
#[derive(Serialize, Deserialize)]
struct Entry {
    #[serde(default)]
    delivered: bool,
    // Independent of first-answer completion, delivery and file ownership.
    #[serde(default)]
    reopened: bool,
    session: Session,
    key: String,
    channel: String,
    text: String,
    receipt: Receipt,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exchange: Option<Exchange>,
}
impl Entry {
    fn reopen(&mut self) -> Result<()> {
        if self.receipt.status != Status::Complete {
            return Err(Error::Conflict);
        }
        self.reopened = true;
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
struct Incoming {
    key: String,
    message: Message,
    taken: bool,
}
#[derive(Serialize, Deserialize)]
struct Grant {
    scope: String,
    expires: i64,
    kind: String,
    challenge: String,
}
#[derive(Default, Serialize, Deserialize)]
struct Ledger {
    binding: String,
    subs: BTreeMap<String, Destination>,
    grants: BTreeMap<String, Grant>,
    entries: Vec<Entry>,
    inbox: Vec<Incoming>,
    closed: Vec<Session>,
    #[serde(default)]
    routing: routes::State,
}
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub struct BridgeHealth {
    pub total: u64,
    pub completed: u64,
    pub failures: u64,
    pub stage: u8,
    pub failed: bool,
}
struct AgentClient {
    profile: String,
    session: String,
    active: Arc<AtomicBool>,
    confirmed: Arc<AtomicBool>,
    window_start: i64,
    requests: u32,
}
#[derive(Default)]
struct AgentState {
    clients: BTreeMap<String, AgentClient>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentMcpError {
    Unauthorized,
    RateLimited,
    TooLarge,
    BadRequest,
    Unavailable,
}
struct Inner {
    file_access: std::sync::atomic::AtomicBool,
    local_access: std::sync::atomic::AtomicBool,
    dot_access: std::sync::atomic::AtomicBool,
    agent_access: std::sync::atomic::AtomicBool,
    agents: Mutex<AgentState>,
    config: Config,
    db: Mutex<(Connection, Option<(i64, Ledger)>)>,
    routes: Mutex<std::sync::Weak<routes::Routes>>,
    transport: Arc<dyn Transport>,
}
#[derive(Clone)]
pub struct Cloud(Arc<Inner>);
impl Cloud {
    pub fn open(path: &Path, config: Config, transport: Arc<dyn Transport>) -> Result<Self> {
        if config.owner.trim().is_empty()
            || config.client_id.is_empty()
            || (config.endpoint.issuer == RELAY_ORIGIN && !valid_device_id(&config.client_id))
            || config.client_secret.len() < 32
        {
            return Err(Error::Invalid);
        }
        let db = Connection::open(path).map_err(|_| Error::Storage)?;
        db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS cloud(id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL);").map_err(|_|Error::Storage)?;
        let binding = hash(
            &json!([
                config.owner,
                config.endpoint.resource(),
                config.endpoint.callback,
                config.client_id,
                config.client_secret
            ])
            .to_string(),
        );
        let cloud = Self(Arc::new(Inner {
            file_access: std::sync::atomic::AtomicBool::new(false),
            local_access: std::sync::atomic::AtomicBool::new(true),
            dot_access: std::sync::atomic::AtomicBool::new(true),
            agent_access: AtomicBool::new(false),
            agents: Mutex::default(),
            config,
            db: Mutex::new((db, None)),
            routes: Mutex::default(),
            transport,
        }));
        cloud.update(|l| {
            if !l.binding.is_empty() && l.binding != binding {
                return Err(Error::Denied);
            }
            l.binding = binding;
            Ok(())
        })?;
        Ok(cloud)
    }
    // Chunk reads and receipt polls must not re-encode the entire journal.
    // Local writes refresh the snapshot after commit; SQLite's data_version
    // detects commits on other connections. Always recheck time-based access.
    fn read<T>(&self, f: impl FnOnce(&Ledger) -> Result<T>) -> Result<T> {
        {
            let mut store = self.0.db.lock().map_err(|_| Error::Storage)?;
            let (db, snapshot) = &mut *store;
            if let Some((version, ledger)) = snapshot {
                let tx = db.transaction().map_err(|_| Error::Storage)?;
                let current: i64 = tx
                    .pragma_query_value(None, "data_version", |r| r.get(0))
                    .map_err(|_| Error::Storage)?;
                let time = now();
                if *version == current
                    && !ledger.entries.iter().any(|e| {
                        e.exchange
                            .as_ref()
                            .is_some_and(|x| x.until != 0 && x.until <= time)
                    })
                {
                    return f(ledger);
                }
            }
        }
        self.update(|ledger| f(ledger))
    }
    // Encrypted snapshot for the bounded desktop pilot. Commit before any irreversible I/O.
    fn update<T>(&self, f: impl FnOnce(&mut Ledger) -> Result<T>) -> Result<T> {
        use rusqlite::OptionalExtension;
        let mut db = self.0.db.lock().map_err(|_| Error::Storage)?;
        let (db, snapshot) = &mut *db;
        *snapshot = None;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| Error::Storage)?;
        let version = tx
            .pragma_query_value(None, "data_version", |r| r.get(0))
            .map_err(|_| Error::Storage)?;
        let cipher = Aes256Gcm::new((&self.0.config.key).into());
        let data: Option<Vec<u8>> = tx
            .query_row("SELECT data FROM cloud WHERE id=1", [], |r| r.get(0))
            .optional()
            .map_err(|_| Error::Storage)?;
        let mut original = Vec::new();
        let mut ledger = if let Some(data) = data {
            let (n, b) = data.split_at_checked(12).ok_or(Error::Storage)?;
            original = cipher.decrypt(n.into(), b).map_err(|_| Error::Storage)?;
            serde_json::from_slice(&original).map_err(|_| Error::Storage)?
        } else {
            Ledger::default()
        };
        for entry in &mut ledger.entries {
            if let Some(exchange) = &mut entry.exchange {
                exchange.expire();
            }
        }
        let result = f(&mut ledger)?;
        let raw = serde_json::to_vec(&ledger).map_err(|_| Error::Storage)?;
        if raw == original {
            *snapshot = Some((version, ledger));
            return Ok(result);
        }
        let nonce = rand::random::<[u8; 12]>();
        let mut data = nonce.to_vec();
        data.extend(
            cipher
                .encrypt((&nonce).into(), raw.as_slice())
                .map_err(|_| Error::Storage)?,
        );
        tx.execute("INSERT OR REPLACE INTO cloud VALUES(1,?)", [data])
            .map_err(|_| Error::Storage)?;
        tx.commit().map_err(|_| Error::Storage)?;
        *snapshot = Some((version, ledger));
        Ok(result)
    }
    /// Whether an unexpired access or refresh token exists (not subscription status).
    pub fn unused_registration(&self) -> Result<bool> {
        self.read(|l| {
            Ok(l.grants.is_empty()
                && l.subs.is_empty()
                && l.entries.is_empty()
                && l.inbox.is_empty()
                && l.closed.is_empty())
        })
    }
    pub fn authorized(&self) -> Result<bool> {
        self.read(|l| {
            Ok(l.grants
                .values()
                .any(|g| g.kind != "code" && g.expires > now()))
        })
    }
    pub fn agent_grant(&self) -> Result<bool> {
        self.read(|l| {
            Ok(l.grants.values().any(|g| {
                g.kind != "code"
                    && g.expires > now()
                    && g.scope.split_whitespace().any(|s| s == "agents:act")
            }))
        })
    }
    /// Opaque local identity, including expired subscriptions awaiting renewal.
    pub fn renewal_binding(&self) -> Result<Option<String>> {
        self.read(|l| Ok(l.renewal_binding()))
    }
    pub fn subscriptions(&self) -> Result<Vec<Subscription>> {
        self.read(|l| {
            Ok(l.subs
                .values()
                .filter(|d| d.info.expires_ms > now())
                .map(|d| d.info.clone())
                .collect())
        })
    }
    pub fn health(&self) -> Result<BridgeHealth> {
        self.client_health(None).map(|(metrics, _, _)| metrics)
    }
    /// Desktop-only activity summary. A past delivery or a different client's
    /// receipt must never complete a new setup test. No chat contents leave here.
    pub fn client_health(
        &self,
        probe: Option<(&str, &str)>,
    ) -> Result<(BridgeHealth, std::collections::BTreeSet<String>, bool)> {
        self.read(|l| {
            let mut h = BridgeHealth::default();
            let mut clients = std::collections::BTreeSet::new();
            let mut confirmed = false;
            for e in &l.entries {
                if e.delivered && e.session.session == "mcp" && e.receipt.status == Status::Complete
                {
                    clients.insert(e.session.agent.clone());
                    confirmed |= probe == Some((e.session.agent.as_str(), e.key.as_str()));
                }
                h.total += 1;
                h.failures += u64::from(matches!(e.receipt.status, Status::Rejected(_)));
                h.completed += u64::from(e.delivered);
                // Totals are historical. Setup progress belongs only to the watched MCP request.
                if probe.is_some_and(|(agent, key)| {
                    e.session.session != "mcp" || e.session.agent != agent || e.key != key
                }) {
                    continue;
                }
                h.failed = matches!(e.receipt.status, Status::Rejected(_));

                h.stage = match e.receipt.status {
                    Status::Uncertain | Status::Rejected(_) => 1,
                    Status::Admitted => 2,
                    Status::Complete => 3,
                };
            }
            if confirmed || (probe.is_none() && h.completed > 0) {
                h.stage = 4;
                h.failed = false;
            }
            Ok((h, clients, confirmed))
        })
    }
    pub fn file_access_enabled(&self) -> bool {
        self.0.file_access.load(std::sync::atomic::Ordering::SeqCst)
    }
    pub fn set_file_access(&self, on: bool) {
        self.0
            .file_access
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn disconnect(&self) -> Result<()> {
        self.set_file_access(false);
        self.set_agent_access(false);
        let routes = self.0.routes.lock().map_err(|_| Error::Storage)?.upgrade();
        self.update(|l| {
            if let Some(routes) = routes {
                *routes.staging.lock().map_err(|_| Error::Storage)? = files::Staging::default();
            }
            l.grants.clear();
            l.subs.clear();
            Ok(())
        })
    }
    fn check(&self, l: &Ledger, s: &Session) -> Result<()> {
        if s.owner != self.0.config.owner
            || s.agent.trim().is_empty()
            || s.session.trim().is_empty()
            || l.closed.contains(s)
        {
            Err(Error::Denied)
        } else {
            Ok(())
        }
    }
    pub fn close_session(&self, s: &Session) -> Result<()> {
        self.update(|l| {
            self.check(l, s)?;
            l.closed.push(s.clone());
            Ok(())
        })
    }
    pub fn receipt(&self, s: &Session, key: &str) -> Result<Option<Receipt>> {
        self.read(|l| {
            self.check(l, s)?;
            Ok(l.entries
                .iter()
                .find(|e| &e.session == s && e.key == key)
                .map(|e| e.receipt.clone()))
        })
    }
    pub fn dispatch(&self, s: &Session, key: &str, channel: &str, text: &str) -> Result<Receipt> {
        self.dispatch_checked(s, key, channel, text, None, |_| Ok(()))
    }
    fn dispatch_checked(
        &self,
        s: &Session,
        key: &str,
        channel: &str,
        text: &str,
        local_files: Option<&[Attachment]>,
        check: impl FnOnce(&Ledger) -> Result<()>,
    ) -> Result<Receipt> {
        if !channel_ok(channel)
            || key.trim().is_empty()
            || key.len() > 128
            || text.trim().is_empty()
            || text.len() > 65536
        {
            return Err(Error::Invalid);
        }
        let files = local_files.unwrap_or_default();
        Attachment::validate(files).map_err(|_| Error::Invalid)?;
        let id = format!("req_{}", random());
        let routes = self.0.routes.lock().map_err(|_| Error::Storage)?.upgrade();
        let (receipt, post) = self.update(|l| {
            check(l)?;
            self.check(l, s)?;
            if let Some(e) = l.entries.iter().find(|e| &e.session == s && e.key == key) {
                if e.channel != channel
                    || e.text != text
                    || e.exchange.as_ref().is_some_and(|x| x.until == 0)
                    || e.exchange.as_ref().map_or(&[][..], |x| x.sent.as_slice()) != files
                {
                    return Err(Error::Conflict);
                }
                return match e.receipt.status {
                    Status::Uncertain => Err(Error::Uncertain),
                    Status::Rejected(n) => Err(Error::Rejected(n)),
                    _ => Ok((e.receipt.clone(), None)),
                };
            }
            let mut candidates = l
                .subs
                .values()
                .filter(|d| d.info.channel == channel && d.info.expires_ms > now());
            let dest = candidates.next().ok_or(Error::NoSubscription)?;
            if candidates.next().is_some() {
                return Err(Error::Ambiguous);
            }
            // Only live, approved local requests can exchange files. A bare
            // Cloud::dispatch or a later opt-in cannot authorize an old request.
            let exchange = (local_files.is_some() && self.file_access_enabled())
                .then(|| Exchange::new(dest.binding(), files));
            let metadata = if files.is_empty() {
                json!({})
            } else {
                if exchange.is_none() || !self.local_access_enabled() {
                    return Err(Error::Denied);
                }
                let staged = if let Some(routes) = &routes {
                    let mut staging = routes.staging.lock().map_err(|_| Error::Storage)?;
                    staging.prune(now());
                    staging.encoded_bytes()
                } else { 0 };
                l.check_capacity_with(files, staged)?;
                json!({"files":files.iter().map(Attachment::summary).collect::<Vec<_>>(),
                    "read":"Call read_app_file with request_id and zero-based index. For chunks, pass next_offset as offset until null. Use return_files to send originals back."})
            };
            let event = format!("evt_{}", random());
            let payload = json!({
            "eventId":event, "timestamp":iso(now()), "name":EVENT, "cursor":null,
            "data":{"request_id":id,"channel":channel,"text":text,"metadata":metadata}
            });
            let post = dest.sign(&event, payload)?;
            let receipt = Receipt {
                request_id: id.clone(),
                status: Status::Uncertain,
            };
            l.entries.push(Entry {
                delivered: false,
                reopened: false,
                session: s.clone(),
                key: key.into(),
                channel: channel.into(),
                text: text.into(),
                receipt: receipt.clone(),
                exchange,
            });
            Ok((receipt, Some(post)))
        })?;
        let Some(post) = post else { return Ok(receipt) };
        let subscription = post.subscription.clone();
        let status = self
            .0
            .transport
            .post(post)
            .map_err(|_| Error::Uncertain)?
            .status;
        let result = self
            .update(|l| {
                if status == 410 {
                    l.subs.remove(&subscription);
                }
                let e = l
                    .entries
                    .iter_mut()
                    .find(|e| e.receipt.request_id == id)
                    .ok_or(Error::Storage)?;
                if e.receipt.status == Status::Uncertain {
                    e.receipt.status = match status {
                        200..=299 => Status::Admitted,
                        400..=499 => Status::Rejected(status),
                        _ => Status::Uncertain,
                    }
                }
                Ok(e.receipt.clone())
            })
            .map_err(|_| Error::Uncertain)?;
        match result.status {
            Status::Uncertain => Err(Error::Uncertain),
            Status::Rejected(n) => Err(Error::Rejected(n)),
            _ => Ok(result),
        }
    }
    pub fn receive(&self, s: &Session) -> Result<Option<Message>> {
        self.update(|l| {
            self.check(l, s)?;
            Ok(l.inbox
                .iter_mut()
                .find(|i| {
                    !i.taken
                        && l.entries.iter().any(|e| {
                            &e.session == s
                                && Some(&e.receipt.request_id) == i.message.request_id.as_ref()
                        })
                })
                .map(Incoming::take))
        })
    }
    pub fn receive_push(&self, channel: &str) -> Result<Option<Message>> {
        self.update(|l| {
            Ok(l.inbox
                .iter_mut()
                .find(|i| !i.taken && i.message.kind == Kind::Push && i.message.channel == channel)
                .map(Incoming::take))
        })
    }
}
impl Incoming {
    fn take(&mut self) -> Message {
        self.taken = true;
        self.message.clone()
    }
}
