use super::*;
use a::Dot as _;
use aes_gcm::aead::Payload;
use std::{
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::Instant,
};

const MAX_FRAME: usize = 1024 * 1024;
const MAX_NORMAL_PIPE: usize = 2 * 1024 * 1024;
const MAX_ATTACHMENT_FRAME: usize = 36 * 1024 * 1024;
const _: () =
    assert!(a::MAX_ATTACHMENT_BYTES.div_ceil(3) * 4 + 2 * 1024 * 1024 <= MAX_ATTACHMENT_FRAME);

fn is_valid_id(id: &Value) -> bool {
    id.is_i64() || id.is_u64() || id.is_string()
}

fn is_attachment_block(block: &Value) -> bool {
    match block["type"].as_str() {
        Some("image" | "audio") => block["data"].is_string(),
        Some("resource") => {
            let r = &block["resource"];
            r["blob"].is_string() || r["text"].is_string()
        }
        _ => false,
    }
}

fn eligible_request_bytes(line: &[u8]) -> bool {
    if line.len() > MAX_ATTACHMENT_FRAME || line.last() != Some(&b'\n') {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    if v["jsonrpc"] != "2.0" || !is_valid_id(&v["id"]) {
        return false;
    }
    match v["method"].as_str() {
        Some("tools/call") => {
            v["params"]["name"] == "message_dot"
                && v["params"]["arguments"]["files"]
                    .as_array()
                    .is_some_and(|a| {
                        (1..=4).contains(&a.len())
                            && a.iter()
                                .all(|item| item.is_object() && item["data"].is_string())
                    })
        }
        Some("session/prompt") => v["params"]["prompt"]
            .as_array()
            .is_some_and(|blocks| blocks.iter().any(is_attachment_block)),
        _ => false,
    }
}

fn is_eligible_mcp_response(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && is_valid_id(&v["id"])
        && v.get("error").is_none()
        && v["result"]["content"]
            .as_array()
            .is_some_and(|blocks| blocks.iter().any(is_attachment_block))
}

fn is_eligible_acp_update(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && v.get("id").is_none()
        && v["method"] == "session/update"
        && v["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
        && match &v["params"]["update"]["content"] {
            Value::Array(items) => items.iter().any(is_attachment_block),
            block => is_attachment_block(block),
        }
}

fn valid_reply_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.len() > MAX_ATTACHMENT_FRAME || bytes.last() != Some(&b'\n') {
        return false;
    }
    if bytes.len() <= MAX_FRAME {
        return true;
    }
    let mut saw_attachment = false;
    let need_marker = bytes.len() > MAX_NORMAL_PIPE;
    for line in bytes[..bytes.len() - 1].split(|&b| b == b'\n') {
        let large = line.len() + 1 > MAX_FRAME;
        if !large && (!need_marker || saw_attachment) {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            return false;
        };
        let eligible = is_eligible_mcp_response(&v) || is_eligible_acp_update(&v);
        if large && !eligible {
            return false;
        }
        saw_attachment |= eligible;
    }
    !need_marker || saw_attachment
}

#[derive(Clone, Copy)]
pub enum Protocol {
    Mcp,
    Acp,
}
// A receipt lookup can set delivery before the server finishes constructing the
// tool result. Flushing an error instead must not acknowledge the pending reply.
fn successful_delivery(mode: Protocol, output: &[u8]) -> bool {
    let Some(frame) = output.strip_suffix(b"\n") else {
        return false;
    };
    let frame = match mode {
        Protocol::Mcp => frame,
        // ACP may precede its result with session/update notifications.
        Protocol::Acp => frame.rsplit(|&b| b == b'\n').next().unwrap_or_default(),
    };
    let Ok(reply) = serde_json::from_slice::<Value>(frame) else {
        return false;
    };
    let result = &reply["result"];
    reply["jsonrpc"] == "2.0"
        && is_valid_id(&reply["id"])
        && reply.get("error").is_none()
        && result.is_object()
        && match mode {
            Protocol::Mcp => {
                matches!(result.get("isError"), None | Some(Value::Bool(false)))
                    && result["content"].as_array().is_some_and(|v| !v.is_empty())
            }
            Protocol::Acp => true,
        }
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    port: u16,
    key: [u8; 32],
}
/// One capability per listener. Store ticket bytes only in private client storage.
pub struct Ipc {
    ticket: Vec<u8>,
    closed: Arc<AtomicBool>,
}
impl Ipc {
    pub fn ticket(&self) -> &[u8] {
        &self.ticket
    }
}
impl Drop for Ipc {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release)
    }
}
struct Local {
    delivery: Mutex<Option<String>>,
    cloud: Cloud,
    p: Arc<Profile>,
    closed: Arc<AtomicBool>,
    mode: Protocol,
}
impl Host {
    pub fn listen(&self, id: &str, mode: Protocol) -> Result<Ipc> {
        let p = self.routes.profiles.get(id).ok_or(Error::Denied)?.clone();
        let d = p.policy.dot;
        if p.policy.channel.is_none()
            || match mode {
                Protocol::Mcp => !d.send && !d.history,
                Protocol::Acp => !(d.list || d.create || d.load && d.history),
            }
        {
            return Err(Error::Denied);
        }
        self.cloud.read(|l| p.check(l))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| Error::Storage)?;
        listener.set_nonblocking(true).map_err(|_| Error::Storage)?;
        let port = listener.local_addr().map_err(|_| Error::Storage)?.port();
        let key = rand::random();
        let ticket = serde_json::to_vec(&Ticket { port, key }).map_err(|_| Error::Storage)?;
        let closed = Arc::default();
        let local = Arc::new(Local {
            delivery: Mutex::default(),
            cloud: self.cloud.clone(),
            p,
            closed: Arc::clone(&closed),
            mode,
        });
        thread::Builder::new()
            .spawn(move || {
                let mut streams: Vec<Weak<TcpStream>> = Vec::new();
                while !local.stopped() {
                    match listener.accept() {
                        Ok((stream, _)) if Arc::strong_count(&local) <= 16 => {
                            let Ok(control) = stream.try_clone() else {
                                continue;
                            };
                            let control = Arc::new(control);
                            streams.retain(|s| s.strong_count() > 0);
                            streams.push(Arc::downgrade(&control));
                            let local = local.clone();
                            let _ = thread::Builder::new().spawn(move || {
                                let _ = local.serve(stream, key);
                                drop(control);
                            });
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25))
                        }
                        Err(_) => break,
                    }
                }
                for stream in streams.into_iter().filter_map(|s| s.upgrade()) {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            })
            .map_err(|_| Error::Storage)?;
        Ok(Ipc { ticket, closed })
    }
}
impl Local {
    fn stopped(&self) -> bool {
        !self.cloud.0.local_access.load(Ordering::Acquire)
            || self.closed.load(Ordering::Acquire)
            || self.p.stop.load(Ordering::Acquire)
    }
    fn session(&self, s: &a::Scope) -> Session {
        Session {
            owner: s.binding.owner.clone(),
            agent: s.binding.agent.clone(),
            session: s.session.clone(),
        }
    }
    fn check(&self, l: &Ledger, s: &a::Scope) -> Result<()> {
        if self.stopped() || s.binding != self.p.binding {
            return Err(Error::Denied);
        }
        self.p.check(l)?;
        self.cloud.check(l, &self.session(s))
    }
    fn serve(&self, stream: TcpStream, key: [u8; 32]) -> io::Result<()> {
        // Per-stream receipt: concurrent clients cannot acknowledge one another.
        let client = Local {
            cloud: self.cloud.clone(),
            p: self.p.clone(),
            closed: self.closed.clone(),
            mode: self.mode,
            delivery: Mutex::default(),
        };
        let mut pipe = Pipe::connect(stream, key, true)?;
        let permissions = self.p.policy.dot;
        let binding = self.p.binding.clone();
        let mut server = match self.mode {
            Protocol::Mcp => a::Server::mcp(
                a::Scope {
                    binding,
                    session: "mcp".into(),
                },
                permissions,
            ),
            Protocol::Acp => a::Server::acp(binding, permissions),
        };
        let ledger = Claims {
            cloud: self.cloud.clone(),
            profile: Arc::downgrade(&self.p),
        };
        while !self.stopped() {
            // Permission can change while the client is idle. Sample it when
            // the length arrives, before allocating the encrypted frame.
            let input = pipe.receive_request(|| {
                if permissions.send && client.files_enabled() {
                    MAX_ATTACHMENT_FRAME
                } else {
                    MAX_NORMAL_PIPE
                }
            })?;
            let allow_in = permissions.send && client.files_enabled();
            // Status-only side channel. Never count a wake-up as delivery of a reply.
            if let Some(raw) = input.strip_prefix(b"\0wait:") {
                if input.len() > 256 {
                    return Err(invalid());
                }
                let key = std::str::from_utf8(raw).map_err(|_| invalid())?;
                if !matches!(self.mode, Protocol::Mcp) || !permissions.history || !watch_key(key) {
                    return Err(invalid());
                }
                let scope = a::Scope {
                    binding: self.p.binding.clone(),
                    session: "mcp".into(),
                };
                let status = self
                    .cloud
                    .read(|l| {
                        self.check(l, &scope)?;
                        let session = self.session(&scope);
                        let Some(e) = l
                            .entries
                            .iter()
                            .find(|e| e.session == session && e.key == key)
                        else {
                            return Ok(2);
                        };
                        if matches!(e.receipt.status, Status::Rejected(_)) {
                            return Ok(3);
                        }
                        Ok(u8::from(
                            e.receipt.status == Status::Complete
                                && l.inbox.iter().any(|i| {
                                    i.message.kind == Kind::Final
                                        && i.message.request_id.as_ref()
                                            == Some(&e.receipt.request_id)
                                }),
                        ))
                    })
                    .map_err(|_| invalid())?;
                pipe.send_limit(&[status], 1)?;
                continue;
            }
            if self.stopped()
                || input.last() != Some(&b'\n')
                || input[..input.len() - 1].contains(&b'\n')
                || (input.len() > MAX_FRAME && !(allow_in && eligible_request_bytes(&input)))
            {
                return Err(invalid());
            }
            let mut output = Vec::new();
            server
                .serve_frames(&client, &ledger, input.as_slice(), &mut output)
                .map_err(|_| invalid())?;
            if self.stopped() {
                break;
            }
            let allow_out = (permissions.send || permissions.history) && client.files_enabled();
            if output.len() > MAX_NORMAL_PIPE && !(allow_out && valid_reply_bytes(&output)) {
                return Err(invalid());
            }
            pipe.send_limit(
                &output,
                if allow_out {
                    MAX_ATTACHMENT_FRAME
                } else {
                    MAX_NORMAL_PIPE
                },
            )?;
            if pipe.receive_limit(7)? != b"flushed" {
                return Err(invalid());
            }
            if let Some(id) = client.delivery.lock().map_err(|_| invalid())?.take()
                && successful_delivery(self.mode, &output)
            {
                self.cloud
                    .update(|l| {
                        let row = l
                            .entries
                            .iter_mut()
                            .find(|e| {
                                e.receipt.request_id == id && e.receipt.status == Status::Complete
                            })
                            .ok_or(Error::Invalid)?;
                        row.delivered = true;
                        Ok(())
                    })
                    .map_err(|_| invalid())?;
            }
        }
        Ok(())
    }
    fn records(&self, s: &a::Scope, key: Option<&str>, limit: usize) -> a::Result<Vec<String>> {
        if !self.p.policy.dot.history {
            return Err(a::Error::Denied);
        }
        self.cloud
            .read(|l| {
                self.check(l, s)?;
                let session = self.session(s);
                let entries = l
                    .entries
                    .iter()
                    .rev()
                    .filter(|e| e.session == session && key.is_none_or(|k| e.key == k));
                let mut rows = Vec::new();
                for e in entries.take(limit) {
                    let messages: Vec<_> = l
                        .inbox
                        .iter()
                        .filter(|i| i.message.request_id.as_ref() == Some(&e.receipt.request_id))
                        .map(|i| &i.message)
                        .collect();
                    let record = json!({
                        "requestId":e.key,"receipt":e.receipt,
                        "text":e.text,"messages":messages,"reopened":e.reopened
                    });
                    if key.is_some()
                        && e.receipt.status == Status::Complete
                        && messages.iter().any(|m| m.kind == Kind::Final)
                    {
                        *self.delivery.lock().map_err(|_| Error::Storage)? =
                            Some(e.receipt.request_id.clone());
                    }
                    rows.push(record.to_string());
                }
                rows.reverse();
                Ok(rows)
            })
            .map_err(|_| a::Error::Denied)
    }
}
impl a::Dot for Local {
    fn supports_sessions(&self) -> bool {
        matches!(self.mode, Protocol::Acp)
    }
    fn sessions(&self, b: &a::Binding, after: Option<&str>) -> a::Result<Vec<String>> {
        if !self.supports_sessions()
            || !self.p.policy.dot.list
            || self.stopped()
            || b != &self.p.binding
        {
            return Err(a::Error::Denied);
        }
        self.cloud
            .read(|l| {
                self.p.check(l)?;
                let prefix = format!("{}:", b.agent);
                Ok(l.routing
                    .local_sessions
                    .iter()
                    .filter_map(|k| k.strip_prefix(&prefix))
                    .filter(|id| id.starts_with("acp-") && after.is_none_or(|cursor| *id > cursor))
                    .filter(|id| {
                        self.cloud
                            .check(
                                l,
                                &Session {
                                    owner: b.owner.clone(),
                                    agent: b.agent.clone(),
                                    session: (*id).to_owned(),
                                },
                            )
                            .is_ok()
                    })
                    .take(101)
                    .map(str::to_owned)
                    .collect())
            })
            .map_err(|_| a::Error::Denied)
    }
    fn replay(&self, s: &a::Scope) -> a::Result<Vec<(String, String)>> {
        if !self.supports_sessions() {
            return Err(a::Error::Denied);
        }
        self.resume(s)?;
        self.cloud
            .read(|l| {
                self.check(l, s)?;
                let session = self.session(s);
                let mut turns = Vec::new();
                let mut remaining = 1024 * 1024usize;
                for e in l
                    .entries
                    .iter()
                    .filter(|e| e.session == session && e.receipt.status == Status::Complete)
                {
                    // Only completed pairs, never progress events, pushes or other sessions.
                    remaining = remaining.checked_sub(e.text.len()).ok_or(Error::Invalid)?;
                    let mut answer = String::new();
                    for i in l.inbox.iter().filter(|i| {
                        i.message.kind == Kind::Final
                            && i.message.request_id.as_ref() == Some(&e.receipt.request_id)
                    }) {
                        let separator = if answer.is_empty() { "" } else { "\n\n" };
                        remaining = remaining
                            .checked_sub(separator.len() + i.message.text.len())
                            .ok_or(Error::Invalid)?;
                        answer.push_str(separator);
                        answer.push_str(&i.message.text);
                    }
                    if answer.is_empty() {
                        return Err(Error::Invalid);
                    }
                    turns.push((e.text.clone(), answer));
                }
                Ok(turns)
            })
            .map_err(|_| a::Error::Stale)
    }
    fn open(&self, b: &a::Binding) -> a::Result<String> {
        if b != &self.p.binding || !self.p.policy.dot.create || self.stopped() {
            return Err(a::Error::Denied);
        }
        let session = format!("acp-{}", random());
        self.cloud
            .update(|l| {
                self.p.check(l)?;
                l.routing
                    .local_sessions
                    .insert(format!("{}:{session}", b.agent));
                Ok(session)
            })
            .map_err(|_| a::Error::Denied)
    }
    fn resume(&self, s: &a::Scope) -> a::Result<()> {
        let d = self.p.policy.dot;
        if !d.load || !d.history {
            return Err(a::Error::Denied);
        }
        self.cloud
            .read(|l| {
                self.check(l, s)?;
                let key = format!("{}:{}", s.binding.agent, s.session);
                if !l.routing.local_sessions.contains(&key) {
                    return Err(Error::Denied);
                }
                Ok(())
            })
            .map_err(|_| a::Error::Stale)
    }
    fn message(&self, s: &a::Scope, key: &str, text: &str) -> a::Result<String> {
        self.message_with_files(s, key, text, &[])
            .map(|(text, _)| text)
    }
    fn files_enabled(&self) -> bool {
        !self.stopped() && self.cloud.file_access_enabled()
    }
    fn reply_files(&self, s: &a::Scope, key: &str) -> a::Result<Vec<Attachment>> {
        if !self.p.policy.dot.history {
            return Err(a::Error::Denied);
        }
        self.cloud
            .read(|l| {
                self.check(l, s)?;
                if !self.files_enabled() {
                    return Err(Error::Denied);
                }
                let session = self.session(s);
                let e = l
                    .entries
                    .iter()
                    .find(|e| e.session == session && e.key == key)
                    .ok_or(Error::Denied)?;
                Ok(l.live_exchange(e)
                    .map(|x| x.reply.clone())
                    .unwrap_or_default())
            })
            .map_err(|_| a::Error::Denied)
    }
    fn message_with_files(
        &self,
        s: &a::Scope,
        key: &str,
        text: &str,
        files: &[Attachment],
    ) -> a::Result<(String, Vec<Attachment>)> {
        if !self.p.policy.dot.send || (!files.is_empty() && !self.files_enabled()) {
            return Err(a::Error::Denied);
        }
        let channel = self.p.policy.channel.as_deref().ok_or(a::Error::Denied)?;
        let receipt = self
            .cloud
            .dispatch_checked(&self.session(s), key, channel, text, Some(files), |l| {
                self.check(l, s)
            })
            .map_err(|_| a::Error::Remote)?;
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let reply = self
                .cloud
                .read(|l| {
                    self.check(l, s)?;
                    Ok(l.inbox
                        .iter()
                        .find(|i| {
                            i.message.kind == Kind::Final
                                && i.message.request_id.as_ref() == Some(&receipt.request_id)
                        })
                        .map(|i| {
                            let files = if self.files_enabled() {
                                l.entries
                                    .iter()
                                    .find(|e| {
                                        e.receipt.request_id == receipt.request_id
                                            && e.session == self.session(s)
                                    })
                                    .and_then(|e| l.live_exchange(e))
                                    .map(|x| x.reply.clone())
                                    .unwrap_or_default()
                            } else {
                                vec![]
                            };
                            (i.message.text.clone(), files)
                        }))
                })
                .map_err(|_| a::Error::Denied)?;
            if let Some(reply) = reply {
                *self.delivery.lock().map_err(|_| a::Error::Denied)? =
                    Some(receipt.request_id.clone());
                return Ok(reply);
            }
            if Instant::now() >= end {
                return Err(a::Error::Timeout);
            }
            thread::sleep(Duration::from_millis(150));
        }
    }
    fn reopen(&self, s: &a::Scope, key: &str) -> a::Result<Value> {
        let policy = &self.p.policy;
        if !matches!(self.mode, Protocol::Mcp) || !policy.dot.send || !policy.dot.history {
            return Err(a::Error::Denied);
        }
        self.cloud
            .update(|l| {
                self.check(l, s)?;
                let session = self.session(s);
                let entry = l
                    .entries
                    .iter_mut()
                    .find(|e| {
                        e.session == session
                            && e.key == key
                            && policy.channel.as_deref() == Some(e.channel.as_str())
                    })
                    .ok_or(Error::Denied)?;
                entry.reopen()?;
                Ok(json!({"requestId":key,"receipt":entry.receipt,"reopened":entry.reopened}))
            })
            .map_err(|_| a::Error::Denied)
    }
    fn history(&self, s: &a::Scope, limit: usize) -> a::Result<Vec<String>> {
        self.records(s, None, limit)
    }
    fn receipt(&self, s: &a::Scope, key: &str) -> a::Result<String> {
        self.records(s, Some(key), 1)?.pop().ok_or(a::Error::Stale)
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
// Both peers contribute freshness. Bind each encrypted frame to the handshake,
// direction and sequence. No capability bytes are sent on the socket.
struct Pipe {
    stream: TcpStream,
    read_timeout: Duration,
    cipher: Aes256Gcm,
    context: Vec<u8>,
    server: bool,
    seq: u64,
}
impl Pipe {
    fn connect(mut stream: TcpStream, key: [u8; 32], server: bool) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mine = rand::random::<[u8; 32]>();
        stream.write_all(&mine)?;
        let mut theirs = [0; 32];
        stream.read_exact(&mut theirs)?;
        let context = if server {
            [mine, theirs]
        } else {
            [theirs, mine]
        }
        .concat();
        let mut pipe = Self {
            stream,
            read_timeout: Duration::from_secs(10),
            cipher: Aes256Gcm::new((&key).into()),
            context,
            server,
            seq: 0,
        };
        if server {
            pipe.receive_limit(0)?;
            pipe.send_limit(&[], 0)?;
        } else {
            pipe.send_limit(&[], 0)?;
            pipe.receive_limit(0)?;
        }
        pipe.read_timeout = Duration::from_secs(120);
        Ok(pipe)
    }
    // Between requests no reply is valid. Detect a stale ticket without consuming
    // any bytes or trying to reconnect and replay a potentially dispatched call.
    fn check_idle(&self) -> io::Result<()> {
        self.stream.set_nonblocking(true)?;
        let probe = self.stream.peek(&mut [0]);
        self.stream.set_nonblocking(false)?;
        match probe {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => Err(invalid()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
            Err(e) => Err(e),
        }
    }
    fn aad(&mut self, sending: bool) -> Vec<u8> {
        let mut data = self.context.clone();
        data.push(u8::from(self.server == sending));
        data.extend(self.seq.to_be_bytes());
        self.seq += 1;
        data
    }
    #[cfg(test)]
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
        self.send_limit(msg, MAX_NORMAL_PIPE)
    }
    fn send_limit(&mut self, msg: &[u8], max: usize) -> io::Result<()> {
        if msg.len() > max {
            return Err(invalid());
        }
        let nonce = rand::random::<[u8; 12]>();
        let aad = self.aad(true);
        let bytes = self
            .cipher
            .encrypt((&nonce).into(), Payload { msg, aad: &aad })
            .map_err(|_| invalid())?;
        self.stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
        self.stream.write_all(&nonce)?;
        self.stream.write_all(&bytes)
    }
    #[cfg(test)]
    fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.receive_limit(MAX_NORMAL_PIPE)
    }
    fn receive_limit(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + self.read_timeout;
        let mut len = [0; 4];
        self.read_before(&mut len, deadline)?;
        self.receive_body(len, max, deadline)
    }
    fn receive_request(&mut self, limit: impl FnOnce() -> usize) -> io::Result<Vec<u8>> {
        // Only an authenticated server waiting for a new request may idle.
        // The listener's control socket interrupts this read on shutdown.
        let mut len = [0; 4];
        self.stream.set_read_timeout(None)?;
        self.stream.read_exact(&mut len[..1])?;
        let deadline = Instant::now() + self.read_timeout;
        self.read_before(&mut len[1..], deadline)?;
        self.receive_body(len, limit(), deadline)
    }
    fn read_before(&mut self, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
        // A peer trickling bytes must not renew the budget for a partial frame.
        while !buf.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.set_read_timeout(Some(remaining))?;
            match self.stream.read(buf) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn receive_body(&mut self, len: [u8; 4], max: usize, deadline: Instant) -> io::Result<Vec<u8>> {
        let len = u32::from_be_bytes(len) as usize;
        if len > max.saturating_add(16) {
            return Err(invalid());
        }
        let mut nonce = [0; 12];
        self.read_before(&mut nonce, deadline)?;
        let mut msg = vec![0; len];
        self.read_before(&mut msg, deadline)?;
        let aad = self.aad(false);
        self.cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .map_err(|_| invalid())
    }
}
fn watch_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
/// Wait for a correlated final without forwarding arbitrary text to a host notification.
pub fn wait_reply(ticket: &[u8], key: &str) -> io::Result<()> {
    if !watch_key(key) {
        return Err(invalid());
    }
    let t: Ticket = serde_json::from_slice(ticket).map_err(|_| invalid())?;
    let mut pipe = Pipe::connect(
        TcpStream::connect((Ipv4Addr::LOCALHOST, t.port))?,
        t.key,
        false,
    )?;
    let frame = format!("\0wait:{key}");
    let mut delay = Duration::from_millis(250);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(86400) {
        pipe.send_limit(frame.as_bytes(), 256)?;
        match pipe.receive_limit(1)?.as_slice() {
            [1] => return Ok(()),
            [2] => return Err(io::ErrorKind::NotFound.into()),
            [3] => return Err(io::ErrorKind::PermissionDenied.into()),
            [0] => thread::sleep(delay),
            _ => return Err(invalid()),
        }
        delay = (delay * 2).min(Duration::from_secs(5));
    }
    Err(io::ErrorKind::TimedOut.into())
}
/// Protocol-only stdio relay. The ticket pins both protocol and approved profile.
pub fn stdio(ticket: &[u8]) -> io::Result<()> {
    let t: Ticket = serde_json::from_slice(ticket).map_err(|_| invalid())?;
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, t.port))?;
    let mut pipe = Pipe::connect(stream, t.key, false)?;
    // A desktop restart invalidates the ticket. Signal EOF to the client while idle,
    // rather than consuming its next tool call on a dead socket. Never replay a call.
    // Only the dedicated stdio process owns stdin; read one frame at a time.
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    let (request, demand) = sync_channel::<()>(1);
    let (send, frames) = sync_channel(0);
    thread::Builder::new().spawn(move || {
        let mut input = io::stdin().lock();
        while demand.recv().is_ok() {
            let mut line = vec![];
            let frame = input
                .by_ref()
                .take(MAX_ATTACHMENT_FRAME as u64 + 1)
                .read_until(b'\n', &mut line)
                .map(|_| line);
            if send.send(frame).is_err() {
                break;
            }
        }
    })?;
    let mut output = io::stdout().lock();
    loop {
        request.send(()).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let line = loop {
            match frames.recv_timeout(Duration::from_secs(1)) {
                Ok(frame) => break frame?,
                Err(RecvTimeoutError::Disconnected) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(RecvTimeoutError::Timeout) => pipe.check_idle()?,
            }
        };
        if line.is_empty() {
            return Ok(());
        }
        if line.len() > MAX_ATTACHMENT_FRAME || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        let large = line.len() > MAX_FRAME;
        if large && !eligible_request_bytes(&line) {
            return Err(invalid());
        }
        // Stdin can win the race with the next idle probe after a restart.
        pipe.check_idle()?;
        pipe.send_limit(
            &line,
            if large {
                MAX_ATTACHMENT_FRAME
            } else {
                MAX_FRAME
            },
        )?;
        let reply = pipe.receive_limit(MAX_ATTACHMENT_FRAME)?;
        if !valid_reply_bytes(&reply) {
            return Err(invalid());
        }
        output.write_all(&reply)?;
        output.flush()?;
        pipe.send_limit(b"flushed", 7)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OkTransport;
    impl Transport for OkTransport {
        fn post(&self, w: Webhook) -> Result<crate::Response> {
            let v: Value = serde_json::from_slice(&w.body).map_err(|_| Error::Invalid)?;
            Ok(crate::Response {
                status: 200,
                body: json!({"challenge": v["challenge"]}),
            })
        }
    }

    fn connected_pipes() -> (Pipe, Pipe) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            Pipe::connect(listener.accept().unwrap().0, [7; 32], true).unwrap()
        });
        let client = Pipe::connect(TcpStream::connect(addr).unwrap(), [7; 32], false).unwrap();
        (server.join().unwrap(), client)
    }

    #[test]
    fn idle_client_can_send_late_request_but_partial_header_expires() {
        let (mut server, mut client) = connected_pipes();
        let timeout = Duration::from_millis(150);
        server.read_timeout = timeout;
        server.stream.set_read_timeout(Some(timeout)).unwrap();
        let peer = thread::spawn(move || {
            thread::sleep(timeout * 3);
            client.check_idle().unwrap();
            client.send(b"late").unwrap();
            client.read_timeout = Duration::from_secs(3);
            assert_eq!(client.receive().unwrap(), b"ok");
            client.stream.write_all(&[0]).unwrap();
            // Keep the socket open until the server times out or this guard expires.
            assert!(client.receive().is_err());
        });
        assert_eq!(server.receive_request(|| 4).unwrap(), b"late");
        server.send(b"ok").unwrap();
        let error = server.receive_request(|| 4).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        drop(server);
        peer.join().unwrap();
    }

    #[test]
    fn listener_shutdown_interrupts_idle_read_and_invalidates_relay() {
        let (mut server, client) = connected_pipes();
        let control = server.stream.try_clone().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            tx.send(server.receive_request(|| 4)).unwrap();
        });
        client.check_idle().unwrap();
        control.shutdown(std::net::Shutdown::Both).unwrap();
        assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap().is_err());
        worker.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while client.check_idle().is_ok() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn flush_only_confirms_successful_delivery() {
        let ok = json!({
            "jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"answer"}]}
        });
        let mut tool_error = ok.clone();
        tool_error["result"]["isError"] = json!(true);
        let rpc_error = json!({
            "jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid parameters"}
        });
        let delivered = |v: &Value| successful_delivery(Protocol::Mcp, format!("{v}\n").as_bytes());
        assert!(delivered(&ok));
        assert!(!delivered(&rpc_error));
        assert!(!delivered(&tool_error));
        assert!(!delivered(&json!({"jsonrpc":"2.0","id":1,"result":{}})));
        assert!(!successful_delivery(Protocol::Mcp, b""));
        let update = json!({"jsonrpc":"2.0","method":"session/update"});
        let end = json!({"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn"}});
        assert!(successful_delivery(
            Protocol::Acp,
            format!("{update}\n{end}\n").as_bytes()
        ));
        assert!(!successful_delivery(
            Protocol::Acp,
            format!("{update}\n{rpc_error}\n").as_bytes()
        ));
    }

    #[test]
    fn frame_eligibility_and_old_bounds() {
        let large = "A".repeat(MAX_FRAME + 16);
        let mcp_req = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"r","text":"hi",
                    "files":[{"name":"f.bin","mimeType":"application/octet-stream","data":large}]
                }}
            })
        );
        assert!(eligible_request_bytes(mcp_req.as_bytes()));

        let acp_req = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":1,"method":"session/prompt",
                "params":{"sessionId":"s","prompt":[
                    {"type":"text","text":"hi"},
                    {"type":"resource","resource":{"uri":"dotway://attachment/f.bin","blob":large}}
                ]}
            })
        );
        assert!(eligible_request_bytes(acp_req.as_bytes()));

        for bad in [
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":large}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bridge_history","arguments":{"limit":1,"x":large}}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r","text":large}}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r","text":large,"files":[]}}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":large}]}})
            ),
        ] {
            assert!(!eligible_request_bytes(bad.as_bytes()));
        }

        let mcp_resp = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":1,
                "result":{"content":[{"type":"text","text":"ok"},{"type":"image","mimeType":"image/png","data":large}]}
            })
        );
        assert!(valid_reply_bytes(mcp_resp.as_bytes()));

        // Four 400 KiB decoded files (< 1 MiB per line, > 2 MiB combined).
        let medium = STANDARD.encode(vec![5u8; 400 * 1024]);
        let mut combined = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}}}})
        );
        for _ in 0..4 {
            combined.push_str(&format!(
                "{}\n",
                json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"resource","resource":{"uri":"dotway://attachment/a.bin","blob":medium}}}}})
            ));
        }
        combined.push_str(&format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":1,"result":{"stopReason":"end_turn"}})
        ));
        assert!(combined.len() > MAX_NORMAL_PIPE);
        assert!(valid_reply_bytes(combined.as_bytes()));

        // > 2 MiB text-only multi-line response is rejected.
        let mut text_only = String::new();
        for _ in 0..4 {
            text_only.push_str(&format!(
                "{}\n",
                json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"x".repeat(600 * 1024)}}}})
            ));
        }
        assert!(text_only.len() > MAX_NORMAL_PIPE);
        assert!(!valid_reply_bytes(text_only.as_bytes()));

        // Single > 1 MiB non-attachment line is rejected.
        let big_ping = format!("{}\n", json!({"jsonrpc":"2.0","id":1,"result":{"x":large}}));
        assert!(!valid_reply_bytes(big_ping.as_bytes()));
    }

    #[test]
    fn pipe_transfers_25_mib_attachment_and_keeps_normal_bound() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = [9u8; 32];
        let payload = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"r","text":"big",
                    "files":[{"name":"big.bin","mimeType":"application/octet-stream","data":STANDARD.encode(vec![3u8; a::MAX_ATTACHMENT_BYTES])}]
                }}
            })
        );
        assert!(payload.len() > MAX_NORMAL_PIPE);
        assert!(payload.len() <= MAX_ATTACHMENT_FRAME);

        let expected = payload.clone();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut pipe = Pipe::connect(stream, key, true).unwrap();
            let got = pipe.receive_limit(MAX_ATTACHMENT_FRAME).unwrap();
            assert_eq!(got, expected.as_bytes());
            assert!(pipe.send_limit(&got, MAX_ATTACHMENT_FRAME).is_ok());
            assert!(pipe.send(&vec![0u8; MAX_NORMAL_PIPE + 1]).is_err());
            assert!(
                pipe.send_limit(&vec![0u8; MAX_ATTACHMENT_FRAME + 1], MAX_ATTACHMENT_FRAME)
                    .is_err()
            );
        });

        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let mut client = Pipe::connect(stream, key, false).unwrap();
        assert!(
            client
                .send_limit(payload.as_bytes(), MAX_ATTACHMENT_FRAME)
                .is_ok()
        );
        let echoed = client.receive_limit(MAX_ATTACHMENT_FRAME).unwrap();
        assert_eq!(echoed, payload.as_bytes());
        assert!(client.send(&vec![0u8; MAX_NORMAL_PIPE + 1]).is_err());
        assert!(client.receive().is_err());
        server.join().unwrap();
    }

    #[test]
    fn local_serve_enforces_file_access_and_transfers_large_attachment() {
        let cloud = Cloud::open(
            Path::new(":memory:"),
            Config {
                endpoint: Endpoint::new(
                    "https://bridge.example",
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id: "fixture".into(),
                client_secret: "x".repeat(32),
                key: [4u8; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(OkTransport),
        )
        .unwrap();
        cloud
            .update(|l| {
                l.subs.insert(
                    "sub1".into(),
                    Destination {
                        generation: "g1".into(),
                        info: Subscription {
                            id: "sub1".into(),
                            channel: "default".into(),
                            expires_ms: now() + 60_000,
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
            "owner":"owner",
            "profiles":[{"id":"client-big","channel":"default","workspace":std::env::temp_dir(),"dot":{"send":true,"history":true}}]
        });
        let host = cloud
            .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
            .unwrap();
        cloud
            .update(|l| {
                l.grants.insert(
                    hash("fixture"),
                    Grant {
                        kind: "access".into(),
                        scope: "events:read messages:reply".into(),
                        expires: now() + 60_000,
                        challenge: String::new(),
                    },
                );
                Ok(())
            })
            .unwrap();
        cloud.set_local_access(true);
        let ipc = host.listen("client-big", Protocol::Mcp).unwrap();
        let ticket: Ticket = serde_json::from_slice(ipc.ticket()).unwrap();

        let connect = || {
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, ticket.port)).unwrap();
            let mut pipe = Pipe::connect(stream, ticket.key, false).unwrap();
            let init = format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
            );
            pipe.send_limit(init.as_bytes(), MAX_FRAME).unwrap();
            let _ = pipe.receive_limit(MAX_FRAME).unwrap();
            pipe.send_limit(b"flushed", 7).unwrap();
            let ready = format!(
                "{}\n",
                json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            );
            pipe.send_limit(ready.as_bytes(), MAX_FRAME).unwrap();
            assert!(pipe.receive_limit(MAX_FRAME).unwrap().is_empty());
            pipe.send_limit(b"flushed", 7).unwrap();
            pipe
        };

        // 2 MiB decoded (~2.67 MiB base64 > MAX_NORMAL_PIPE).
        let raw = vec![11u8; 2 * 1024 * 1024];
        let encoded = STANDARD.encode(&raw);
        let msg = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"big-req","text":"check",
                    "files":[{"name":"blob.bin","mimeType":"application/octet-stream","data":encoded}]
                }}
            })
        );

        // Sharing off rejects > 1 MiB attachment request.
        cloud.set_file_access(false);
        let mut denied_pipe = connect();
        assert!(
            denied_pipe
                .send_limit(msg.as_bytes(), MAX_ATTACHMENT_FRAME)
                .is_err()
                || denied_pipe.receive_limit(MAX_ATTACHMENT_FRAME).is_err()
        );

        // Sharing on still rejects > 1 MiB ping.
        cloud.set_file_access(true);
        let big_ping = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":3,"method":"ping","params":{"p":"x".repeat(MAX_FRAME + 16)}})
        );
        let mut ping_pipe = connect();
        assert!(
            ping_pipe
                .send_limit(big_ping.as_bytes(), MAX_ATTACHMENT_FRAME)
                .is_err()
                || ping_pipe.receive_limit(MAX_ATTACHMENT_FRAME).is_err()
        );

        // Sharing on accepts > MAX_NORMAL_PIPE attachment request and reply.
        let mut ok_pipe = connect();
        let reply_cloud = cloud.clone();
        let responder = thread::spawn(move || {
            for _ in 0..200 {
                let done =
                    reply_cloud
                        .update(|l| {
                            let Some(e) = l.entries.iter_mut().find(|e| {
                                e.key == "big-req" && e.receipt.status == Status::Admitted
                            }) else {
                                return Ok(false);
                            };
                            let id = e.receipt.request_id.clone();
                            let sent = e.exchange.as_ref().unwrap().sent.clone();
                            e.exchange.as_mut().unwrap().reply = sent;
                            e.receipt.status = Status::Complete;
                            l.inbox.push(Incoming {
                                key: String::new(),
                                taken: false,
                                message: Message {
                                    kind: Kind::Final,
                                    request_id: Some(id),
                                    channel: "default".into(),
                                    text: "echoed".into(),
                                    metadata: json!({}),
                                },
                            });
                            Ok(true)
                        })
                        .unwrap();
                if done {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("request was not admitted");
        });
        ok_pipe
            .send_limit(msg.as_bytes(), MAX_ATTACHMENT_FRAME)
            .unwrap();
        let reply = ok_pipe.receive_limit(MAX_ATTACHMENT_FRAME).unwrap();
        assert!(reply.len() > MAX_NORMAL_PIPE);
        assert!(valid_reply_bytes(&reply));
        let v: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(v["result"]["content"][1]["resource"]["blob"], encoded);
        ok_pipe.send_limit(b"flushed", 7).unwrap();
        responder.join().unwrap();
        drop(ok_pipe);
        for _ in 0..100 {
            let delivered = cloud
                .update(|l| Ok(l.entries.iter().any(|e| e.key == "big-req" && e.delivered)))
                .unwrap();
            if delivered {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("delivery flag not recorded");
    }
}
