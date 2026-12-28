use super::*;
use aes_gcm::aead::Payload;
use std::{
    io::{self, BufRead, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::Instant,
};

#[derive(Clone, Copy)]
pub enum Protocol {
    Mcp,
    Acp,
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
        self.cloud.update(|l| p.check(l))?;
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
            let input = pipe.receive()?;
            // Status-only side channel. Never count a wake-up as delivery of a reply.
            if let Some(raw) = input.strip_prefix(b"\0wait:") {
                let key = std::str::from_utf8(raw).map_err(|_| invalid())?;
                if !matches!(self.mode, Protocol::Mcp) || !permissions.history || !watch_key(key) {
                    return Err(invalid());
                }
                let scope = a::Scope {
                    binding: self.p.binding.clone(),
                    session: "mcp".into(),
                };
                let ready = self
                    .cloud
                    .update(|l| {
                        self.check(l, &scope)?;
                        let session = self.session(&scope);
                        let e = l
                            .entries
                            .iter()
                            .find(|e| e.session == session && e.key == key)
                            .ok_or(Error::Invalid)?;
                        if matches!(e.receipt.status, Status::Rejected(_)) {
                            return Err(Error::Invalid);
                        }
                        Ok(e.receipt.status == Status::Complete
                            && l.inbox.iter().any(|i| {
                                i.message.kind == Kind::Final
                                    && i.message.request_id.as_ref() == Some(&e.receipt.request_id)
                            }))
                    })
                    .map_err(|_| invalid())?;
                pipe.send(&[u8::from(ready)])?;
                continue;
            }
            if self.stopped()
                || input.last() != Some(&b'\n')
                || input[..input.len() - 1].contains(&b'\n')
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
            pipe.send(&output)?;
            if pipe.receive()? != b"flushed" {
                return Err(invalid());
            }
            if let Some(id) = client.delivery.lock().map_err(|_| invalid())?.take()
                && !output.is_empty()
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
            .update(|l| {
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
                        "text":e.text,"messages":messages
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
            .update(|l| {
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
            .update(|l| {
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
                    let answer = l
                        .inbox
                        .iter()
                        .find(|i| {
                            i.message.kind == Kind::Final
                                && i.message.request_id.as_ref() == Some(&e.receipt.request_id)
                        })
                        .ok_or(Error::Invalid)?;
                    remaining = remaining
                        .checked_sub(e.text.len() + answer.message.text.len())
                        .ok_or(Error::Invalid)?;
                    turns.push((e.text.clone(), answer.message.text.clone()));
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
            .update(|l| {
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
            .update(|l| {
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
                .update(|l| {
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
            cipher: Aes256Gcm::new((&key).into()),
            context,
            server,
            seq: 0,
        };
        if server {
            pipe.receive()?;
            pipe.send(&[])?;
        } else {
            pipe.send(&[])?;
            pipe.receive()?;
        }
        pipe.stream
            .set_read_timeout(Some(Duration::from_secs(if server { 3600 } else { 120 })))?;
        Ok(pipe)
    }
    fn aad(&mut self, sending: bool) -> Vec<u8> {
        let mut data = self.context.clone();
        data.push(u8::from(self.server == sending));
        data.extend(self.seq.to_be_bytes());
        self.seq += 1;
        data
    }
    fn send(&mut self, msg: &[u8]) -> io::Result<()> {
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
    fn receive(&mut self) -> io::Result<Vec<u8>> {
        let mut len = [0; 4];
        self.stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > 2 * 1024 * 1024 + 16 {
            return Err(invalid());
        }
        let mut nonce = [0; 12];
        self.stream.read_exact(&mut nonce)?;
        let mut msg = vec![0; len];
        self.stream.read_exact(&mut msg)?;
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
        pipe.send(frame.as_bytes())?;
        match pipe.receive()?.as_slice() {
            [1] => return Ok(()),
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
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = vec![];
        if input.by_ref().take(1048577).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() > 1048576 || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        pipe.send(&line)?;
        output.write_all(&pipe.receive()?)?;
        output.flush()?;
        pipe.send(b"flushed")?;
    }
}
