use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{
    collections::HashSet,
    io::BufReader,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};

/// Supplied only by trusted approval code, never deserialized from an RPC.
pub struct Approved {
    pub binding: Binding,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub permissions: Permissions,
    /// Exact session IDs authorized for history replay. Listing grants no access.
    pub loadable: Vec<String>,
}
pub struct Turn {
    pub chunks: Vec<String>,
    pub files: Vec<Attachment>,
    pub stop: String,
}
enum Claims<'a> {
    Borrowed(&'a (dyn Ledger + Sync)),
    Owned(std::sync::Arc<dyn Ledger + Send + Sync>),
}
pub struct Client<'a> {
    child: Child,
    tx: SyncSender<Value>,
    rx: Receiver<Result<Value>>,
    active_prompt: std::sync::Arc<AtomicU64>,
    ledger: Claims<'a>,
    shutdown: Option<std::sync::Arc<AtomicBool>>,
    binding: Binding,
    policy: Permissions,
    timeout: Duration,
    list: bool,
    load: bool,
    prompts: PromptCapabilities,
    seq: u64,
    sessions: HashSet<String>,
    loadable: HashSet<String>,
    discovered: HashSet<String>,
    cancelling: bool,
    pending: Option<(String, Instant)>,
    closed: bool,
}

// Compare native components, never a string prefix or a filesystem lookup of peer input.
fn same_workspace(approved: &str, reported: &str) -> bool {
    use std::path::Path;
    if approved == reported {
        return true;
    }
    // POSIX permits a distinct namespace under exactly two leading slashes.
    #[cfg(unix)]
    {
        let double_root = |s: &str| s.starts_with("//") && !s.starts_with("///");
        if double_root(approved) != double_root(reported) {
            return false;
        }
    }
    let a = Path::new(approved);
    let b = Path::new(reported);
    if a == b {
        return true;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut left = a.components();
        let mut right = b.components();
        if let (Some(Component::Prefix(x)), Some(Component::Prefix(y))) =
            (left.next(), right.next())
        {
            // Drive letters are case insensitive. Directory names need not be.
            let roots_match = match (x.kind(), y.kind()) {
                (Prefix::Disk(i), Prefix::VerbatimDisk(j))
                | (Prefix::VerbatimDisk(i), Prefix::Disk(j)) => i == j,
                (Prefix::UNC(h, s), Prefix::VerbatimUNC(k, t))
                | (Prefix::VerbatimUNC(h, s), Prefix::UNC(k, t)) => h == k && s == t,
                _ => false,
            };
            if roots_match && a.is_absolute() && b.is_absolute() {
                // Win32 trims trailing dots/spaces; verbatim paths do not.
                return !approved
                    .split(['/', '\\'])
                    .chain(reported.split(['/', '\\']))
                    .any(|part| part.ends_with(['.', ' ']))
                    && left.eq(right);
            }
        }
    }
    false
}

#[derive(Default)]
struct PromptCapabilities {
    images: bool,
    files: bool,
}

impl PromptCapabilities {
    fn parse(agent: &Value) -> Self {
        let caps = &agent["promptCapabilities"];
        Self {
            images: caps["image"] == true,
            files: caps["embeddedContext"] == true,
        }
    }

    fn blocks(&self, text: &str, files: &[Attachment]) -> Result<Vec<Value>> {
        Attachment::validate(files)?;
        let mut blocks = vec![json!({"type":"text","text":text})];
        for file in files {
            let block = file.acp();
            match block["type"].as_str() {
                Some("image") if self.images => {}
                Some("resource") if self.files => {}
                _ => return Err(Error::Unsupported),
            }
            blocks.push(block);
        }
        Ok(blocks)
    }
}

#[derive(Default)]
struct Output {
    chunks: Vec<String>,
    bytes: usize,
    files: Vec<Attachment>,
    file_bytes: usize,
}

impl Output {
    fn collect(&mut self, params: &Value, session: &str, replay: bool) -> Result<()> {
        if params["sessionId"].as_str() != Some(session) {
            return Ok(());
        }
        let update = &params["update"];
        match update["sessionUpdate"].as_str() {
            Some("agent_message_chunk") => {}
            Some("user_message_chunk") if replay => {}
            _ => return Ok(()),
        }
        let blocks = match &update["content"] {
            Value::Array(items) => items.as_slice(),
            block => std::slice::from_ref(block),
        };
        for block in blocks {
            match block["type"].as_str() {
                Some("text") => {
                    let text = block["text"].as_str().ok_or(Error::Invalid)?;
                    self.bytes = self.bytes.checked_add(text.len()).ok_or(Error::Invalid)?;
                    if self.bytes > MAX as usize || self.chunks.len() >= 8192 {
                        return Err(Error::Invalid);
                    }
                    self.chunks.push(text.to_owned());
                }
                Some("image" | "audio" | "resource") if !replay => {
                    let remaining = MAX_ATTACHMENT_BYTES
                        .checked_sub(self.file_bytes)
                        .ok_or(Error::Invalid)?;
                    let (file, size) = Attachment::from_acp_budget(
                        block,
                        self.files.len(),
                        &self.files,
                        remaining,
                    )?;
                    self.file_bytes += size;
                    self.files.push(file);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.close()
    }
}
impl<'a> Client<'a> {
    pub fn supports_images(&self) -> bool {
        self.prompts.images
    }
    pub fn supports_files(&self) -> bool {
        self.prompts.files
    }
    pub fn supports_list(&self) -> bool {
        self.list
    }
    pub fn supports_load(&self) -> bool {
        self.load
    }
    pub fn spawn(a: Approved, ledger: &'a (dyn Ledger + Sync), timeout: Duration) -> Result<Self> {
        Self::start_peer(a, Claims::Borrowed(ledger), timeout, None)
    }
    pub fn spawn_owned(
        a: Approved,
        ledger: std::sync::Arc<dyn Ledger + Send + Sync>,
        timeout: Duration,
        shutdown: std::sync::Arc<AtomicBool>,
    ) -> Result<Self> {
        Self::start_peer(a, Claims::Owned(ledger), timeout, Some(shutdown))
    }
    fn start_peer(
        a: Approved,
        ledger: Claims<'a>,
        timeout: Duration,
        shutdown: Option<std::sync::Arc<AtomicBool>>,
    ) -> Result<Self> {
        require(a.permissions.launch && a.program.is_absolute())?;
        a.binding.check()?;
        if timeout.is_zero() || timeout > Duration::from_secs(86400) {
            return Err(Error::Invalid);
        }
        #[cfg(windows)]
        if a.program
            .extension()
            .and_then(|v| v.to_str())
            .is_none_or(|v| !v.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::Denied);
        }
        require(!shutdown.as_ref().is_some_and(|v| v.load(Ordering::Acquire)))?;
        let mut command = Command::new(a.program);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        command.env_clear();
        // ACP launchers need OS paths for local gateway discovery, not parent credentials.
        for key in [
            "SystemRoot",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "HOME",
            "TMP",
            "TEMP",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command
            .args(a.args)
            .current_dir(&a.binding.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let (tx, requests) = mpsc::sync_channel(16);
        let (replies, rx) = mpsc::sync_channel(32);
        let active_prompt = std::sync::Arc::new(AtomicU64::new(0));
        let reader_prompt = active_prompt.clone();
        let mut c = Self {
            child,
            tx,
            rx,
            active_prompt,
            ledger,
            shutdown,
            binding: a.binding,
            policy: a.permissions,
            timeout,
            list: false,
            load: false,
            prompts: PromptCapabilities::default(),
            seq: 0,
            sessions: HashSet::new(),
            discovered: HashSet::new(),
            loadable: a.loadable.into_iter().collect(),
            cancelling: false,
            pending: None,
            closed: false,
        };
        thread::Builder::new().spawn(move || {
            while let Ok(v) = requests.recv() {
                let max = if is_eligible_acp_prompt(&v) {
                    MAX_ATTACHMENT_FRAME
                } else {
                    MAX
                };
                if write_frame_limit(&mut input, &v, max).is_err() {
                    break;
                }
            }
        })?;
        thread::Builder::new().spawn(move || {
            let mut last_seq = 0u64;
            let mut attachment_bytes = 0u64;
            loop {
                let seq = reader_prompt.load(Ordering::Acquire);
                if seq != last_seq {
                    last_seq = seq;
                    attachment_bytes = 0;
                }
                let allow = seq != 0;
                match read_frame_len(&mut output, allow, is_eligible_acp_update) {
                    Ok(None) => break,
                    Ok(Some((v, len))) => {
                        if allow && is_eligible_acp_update(&v) {
                            attachment_bytes = attachment_bytes.saturating_add(len);
                            if attachment_bytes > MAX_ATTACHMENT_FRAME {
                                let _ = replies.send(Err(Error::Invalid));
                                break;
                            }
                        }
                        if allow && v.get("method").is_none() && v["id"].as_u64() == Some(seq) {
                            let _ = reader_prompt.compare_exchange(
                                seq,
                                0,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            );
                        }
                        if replies.send(Ok(v)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = replies.send(Err(err));
                        break;
                    }
                }
            }
        })?;
        let (r, _) = c.call(
            "initialize",
            json!({"protocolVersion":1,"clientCapabilities":{}}),
            None,
        )?;
        if r["protocolVersion"] != 1 {
            return Err(Error::Unsupported);
        }
        let caps = &r["agentCapabilities"];
        c.list = caps["sessionCapabilities"]["list"].is_object();
        c.load = caps["loadSession"] == true;
        c.prompts = PromptCapabilities::parse(caps);
        Ok(c)
    }
    fn close(&mut self) {
        self.active_prompt.store(0, Ordering::Release);
        if !self.closed {
            self.closed = true;
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    fn idle(&self) -> Result<()> {
        if self.closed {
            Err(Error::Disconnected)
        } else if self.pending.is_some() {
            Err(Error::Busy)
        } else {
            Ok(())
        }
    }
    fn send(&mut self, q: Value) -> Result<()> {
        require(
            !self
                .shutdown
                .as_ref()
                .is_some_and(|s| s.load(Ordering::Acquire)),
        )?;
        if self.tx.try_send(q).is_err() {
            self.close();
            return Err(Error::Disconnected);
        }
        Ok(())
    }
    fn start(&mut self, method: &str, params: Value) -> Result<Instant> {
        self.idle()?;
        self.seq += 1;
        self.send(json!({"jsonrpc":"2.0","id":self.seq,"method":method,"params":params}))?;
        Ok(Instant::now() + self.timeout)
    }
    fn call(&mut self, m: &str, p: Value, s: Option<&str>) -> Result<(Value, Vec<String>)> {
        let end = self.start(m, p)?;
        self.receive(end, s, None).map(|(r, out)| (r, out.chunks))
    }
    fn receive(
        &mut self,
        end: Instant,
        s: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(Value, Output)> {
        let result = self.read_reply(end, s, cancel);
        if result.is_err() {
            self.close()
        }
        result
    }
    fn read_reply(
        &mut self,
        end: Instant,
        s: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(Value, Output)> {
        let mut output = Output::default();
        loop {
            let wait = end
                .checked_duration_since(Instant::now())
                .ok_or(Error::Timeout)?;
            let poll = cancel.is_some() && !self.cancelling;
            if poll && cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                self.cancel()?;
            }
            if self
                .shutdown
                .as_ref()
                .is_some_and(|v| v.load(Ordering::Acquire))
            {
                return Err(Error::Denied);
            }
            let slice = if poll || self.shutdown.is_some() {
                wait.min(Duration::from_millis(25))
            } else {
                wait
            };
            let v = match self.rx.recv_timeout(slice) {
                Ok(Ok(v)) => v,
                Ok(Err(err)) => return Err(err),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return Err(Error::Disconnected),
            };
            if v["jsonrpc"] != "2.0" {
                return Err(Error::Invalid);
            }
            if let Some(m) = v["method"].as_str() {
                if let Some(id) = v.get("id") {
                    let reply = if m == "session/request_permission" {
                        response(id, json!({"outcome":{"outcome":"cancelled"}}))
                    } else {
                        failure(id, -32601, "Unavailable")
                    };
                    self.send(reply)?;
                } else if m == "session/update" {
                    if let Some(session) = s {
                        output.collect(&v["params"], session, self.pending.is_none())?;
                    }
                }
                continue;
            }
            if v["id"] != self.seq {
                return Err(Error::Invalid);
            }
            if !v["error"].is_null() {
                return Err(Error::Remote);
            }
            // Some peers acknowledge session/load with explicit null after replay.
            if s.is_some() && self.pending.is_none() && v.get("result") == Some(&Value::Null) {
                return Ok((json!({}), output));
            }
            if !v["result"].is_object() {
                return Err(Error::Invalid);
            }
            return Ok((v["result"].clone(), output));
        }
    }
    /// Follow bounded pagination, restricted to the approved workspace.
    pub fn list(&mut self) -> Result<Vec<String>> {
        Ok(self
            .catalog(false)?
            .into_iter()
            .map(|v| v["sessionId"].as_str().unwrap().to_owned())
            .collect())
    }
    /// Only trusted workspace policies can opt into loading listed sessions.
    pub fn catalog(&mut self, workspace_history: bool) -> Result<Vec<Value>> {
        self.discovered.clear();
        require(self.policy.list)?;
        if !self.list {
            return Err(Error::Unsupported);
        }
        let ids = Self::list_pages(json!(self.binding.cwd), |params| {
            self.call("session/list", params, None).map(|(r, _)| r)
        })?;
        if workspace_history && self.policy.history && self.policy.load {
            self.discovered.extend(
                ids.iter()
                    .filter_map(|v| v["sessionId"].as_str().map(String::from)),
            );
        }
        Ok(ids)
    }
    fn list_pages(cwd: Value, mut fetch: impl FnMut(Value) -> Result<Value>) -> Result<Vec<Value>> {
        let cwd = cwd.as_str().ok_or(Error::Invalid)?;
        let mut params = json!({"cwd":cwd});
        let mut ids = Vec::new();
        let mut seen = HashSet::new();
        let mut rows = 0;
        let mut cursors = HashSet::new();
        for _ in 0..32 {
            let r = fetch(params.clone())?;
            for row in r["sessions"]
                .as_array()
                .ok_or(Error::Invalid)?
                .iter()
                .filter(|v| {
                    v["cwd"]
                        .as_str()
                        .is_some_and(|path| same_workspace(cwd, path))
                })
            {
                rows += 1;
                if rows > 4096 {
                    return Err(Error::Invalid);
                }
                let id = field(row, "sessionId")?;
                if !seen.insert(id.to_owned()) {
                    continue;
                }
                ids.push(json!({"sessionId":id,"title":row["title"].as_str().unwrap_or_default().chars().take(256).collect::<String>(),"updatedAt":row["updatedAt"].as_str().unwrap_or_default().chars().take(64).collect::<String>()}));
            }
            if r["nextCursor"].is_null() {
                return Ok(ids);
            }
            // Cursors are opaque, not session identifiers. Bound retained tokens.
            let cursor = r["nextCursor"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64 * 1024)
                .ok_or(Error::Invalid)?;
            if !cursors.insert(cursor.to_owned()) {
                return Err(Error::Invalid);
            }
            params["cursor"] = json!(cursor);
        }
        Err(Error::Invalid)
    }
    /// Caller supplies an authorized session, not an arbitrary remote identifier.
    pub fn load(&mut self, s: &str) -> Result<Vec<String>> {
        require(
            self.policy.load
                && self.policy.history
                && (self.loadable.contains(s) || self.discovered.contains(s)),
        )?;
        if !self.load {
            return Err(Error::Unsupported);
        }
        valid(s)?;
        let (_, chunks) = self.call(
            "session/load",
            json!({"sessionId":s,"cwd":self.binding.cwd,"mcpServers":[]}),
            Some(s),
        )?;
        self.sessions.insert(s.into());
        Ok(chunks)
    }
    pub fn new_session(&mut self) -> Result<String> {
        require(self.policy.create)?;
        let (r, _) = self.call(
            "session/new",
            json!({"cwd":self.binding.cwd,"mcpServers":[]}),
            None,
        )?;
        let s = field(&r, "sessionId")?.to_owned();
        // Only sessions explicitly created on this approved connection join the allowlist.
        // load() still requires both load and history.
        self.loadable.insert(s.clone());
        self.sessions.insert(s.clone());
        Ok(s)
    }
    /// Restore only an approved session. Never return replayed history as a prompt reply.
    pub fn ensure_loaded(&mut self, s: &str) -> Result<()> {
        if !self.sessions.contains(s) {
            self.load(s)?;
        }
        Ok(())
    }
    /// Begins one turn. Call finish even after cancellation.
    pub fn prompt(&mut self, s: &str, request: &str, text: &str) -> Result<()> {
        self.prompt_with_files(s, request, text, &[])
    }
    pub fn prompt_with_files(
        &mut self,
        s: &str,
        request: &str,
        text: &str,
        files: &[Attachment],
    ) -> Result<()> {
        require(self.policy.send)?;
        self.idle()?;
        if !self.sessions.contains(s) {
            return Err(Error::Stale);
        }
        valid(request)?;
        body(text)?;
        let prompt = self.prompts.blocks(text, files)?;
        let ledger: &dyn Ledger = match &self.ledger {
            Claims::Borrowed(l) => *l,
            Claims::Owned(l) => l.as_ref(),
        };
        ledger.claim(Key {
            scope: Scope {
                binding: self.binding.clone(),
                session: s.into(),
            },
            direction: Direction::ToAgent,
            request: request.into(),
        })?;
        self.active_prompt.store(self.seq + 1, Ordering::Release);
        let end = match self.start(
            "session/prompt",
            json!({
                "sessionId": s,
                "prompt": prompt,
                "_meta": {"dotbridge/requestId":request}
            }),
        ) {
            Ok(end) => end,
            Err(err) => {
                self.active_prompt.store(0, Ordering::Release);
                return Err(err);
            }
        };
        self.cancelling = false;
        self.pending = Some((s.into(), end));
        Ok(())
    }
    /// ACP v1 core notification; delivery is not an acknowledgement.
    pub fn cancel(&mut self) -> Result<()> {
        require(self.policy.cancel)?;
        let (s, _) = self.pending.as_ref().ok_or(Error::Stale)?;
        if !self.cancelling {
            self.send(json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":s}}))?;
            self.cancelling = true;
        }
        Ok(())
    }
    pub fn finish(&mut self) -> Result<Turn> {
        self.finish_inner(None)
    }
    /// Poll a caller-owned cancellation flag while waiting for the final result.
    pub fn finish_cancellable(&mut self, flag: &AtomicBool) -> Result<Turn> {
        require(self.policy.cancel)?;
        self.finish_inner(Some(flag))
    }
    fn finish_inner(&mut self, cancel: Option<&AtomicBool>) -> Result<Turn> {
        let (s, end) = self.pending.clone().ok_or(Error::Stale)?;
        let result = self.receive(end, Some(&s), cancel);
        self.pending = None;
        self.active_prompt.store(0, Ordering::Release);
        let (r, output) = result?;
        Ok(Turn {
            chunks: output.chunks,
            files: output.files,
            stop: field(&r, "stopReason")?.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attachment(name: &str, mime: &str, data: &str) -> Attachment {
        Attachment {
            name: name.into(),
            mime_type: mime.into(),
            data: data.into(),
        }
    }

    #[test]
    fn prompt_requires_each_advertised_block_type() {
        let image = attachment(
            "pixel.gif",
            "image/gif",
            "R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==",
        );
        let note = attachment("note.txt", "text/plain", "aGk=");
        let files = [image, note];
        let none = PromptCapabilities::parse(&json!({}));
        let text = json!({"type":"text","text":"hi"});
        assert_eq!(none.blocks("hi", &[]).unwrap(), [text.clone()]);
        assert_eq!(none.blocks("hi", &files), Err(Error::Unsupported));
        let images = PromptCapabilities::parse(&json!({"promptCapabilities":{"image":true}}));
        assert!(images.blocks("hi", &files[..1]).is_ok());
        let resources = PromptCapabilities::parse(&json!({
            "promptCapabilities":{"embeddedContext":true}
        }));
        assert!(resources.blocks("hi", &files[1..]).is_ok());
        for advertised in [
            json!({"image":true}),
            json!({"embeddedContext":true}),
            json!({"image":"true","embeddedContext":true}),
        ] {
            let caps = PromptCapabilities::parse(&json!({"promptCapabilities":advertised}));
            assert_eq!(caps.blocks("hi", &files), Err(Error::Unsupported));
        }
        let caps = PromptCapabilities::parse(&json!({
            "promptCapabilities":{"image":true,"embeddedContext":true}
        }));
        let blocks = caps.blocks("hi", &files).unwrap();
        assert_eq!(blocks, [text, files[0].acp(), files[1].acp()]);
        assert_eq!(blocks[1]["type"], "image");
        assert_eq!(blocks[2]["type"], "resource");
        assert!(caps.blocks("hi", &vec![files[1].clone(); 5]).is_err());
    }

    #[test]
    fn only_live_matching_agent_messages_supply_files() {
        let mut output = Output::default();
        let block = attachment("note.txt", "text/plain", "aGk=").acp();
        let mut params = json!({"sessionId":"s","update":{
            "sessionUpdate":"agent_message_chunk","content":block
        }});
        output.collect(&params, "other", false).unwrap();
        output.collect(&params, "s", true).unwrap();
        for kind in [
            "user_message_chunk",
            "agent_thought_chunk",
            "tool_call",
            "tool_call_update",
        ] {
            params["update"]["sessionUpdate"] = json!(kind);
            output.collect(&params, "s", false).unwrap();
        }
        assert!(output.files.is_empty());
        params["update"]["sessionUpdate"] = json!("agent_message_chunk");
        params["update"]["content"] = json!([
            {"type":"text","text":"before"}, block, {"type":"text","text":"after"}
        ]);
        output.collect(&params, "s", false).unwrap();
        assert_eq!(output.chunks, ["before", "after"]);
        assert_eq!(output.files.len(), 1);
        assert_eq!(output.files[0].data, "aGk=");
        params["update"]["content"] = json!({
            "type":"image","mimeType":"image/gif",
            "data":"R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="
        });
        output.collect(&params, "s", false).unwrap();
        assert_eq!(output.files[1].mime_type, "image/gif");
        params["update"]["content"] = block;
        assert!(output.collect(&params, "s", false).is_err()); // duplicate filename
        assert_eq!(output.files.len(), 2);
        for i in 2..4 {
            params["update"]["content"] =
                attachment(&format!("note-{i}.txt"), "text/plain", "aGk=").acp();
            output.collect(&params, "s", false).unwrap();
        }
        params["update"]["content"] = attachment("extra.txt", "text/plain", "aGk=").acp();
        assert!(output.collect(&params, "s", false).is_err());
    }

    #[test]
    fn listing_requires_workspace_even_after_an_empty_page() {
        let cursor = format!(" {}+/= ", "x".repeat(4096));
        let mut page = 0;
        let rows = Client::list_pages(json!("/work"), |params| {
            page += 1;
            assert_eq!(params["cwd"], "/work");
            if page == 1 {
                assert!(params.get("cursor").is_none());
                return Ok(json!({"sessions":[],"nextCursor":cursor}));
            }
            assert_eq!(params["cursor"], cursor);
            Ok(json!({"sessions":[
                {"sessionId":"missing"},
                {"cwd":null,"sessionId":"unknown"},
                {"cwd":"/work2","sessionId":"neighbor"},
                {"cwd":"/work/sub/..","sessionId":"parent"},
                {"cwd":"/work/","sessionId":"ok","title":null}
            ],"nextCursor":null}))
        })
        .unwrap();
        assert_eq!(
            rows,
            vec![json!({"sessionId":"ok","title":"","updatedAt":""})]
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_workspace_spellings_preserve_roots_and_components() {
        assert!(same_workspace(r"\\?\C:\Work", "c:/Work/"));
        assert!(same_workspace(
            r"\\?\UNC\host\share\Work",
            r"\\host\share\Work"
        ));
        for other in [
            r"D:\Work",
            r"C:Work",
            r"\\.\C:\Work",
            r"C:\Work\child",
            r"C:\Work\..",
        ] {
            assert!(!same_workspace(r"C:\Work", other));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_does_not_fold_case_or_windows_separators() {
        assert!(!same_workspace("/Work", "/work"));
        assert!(!same_workspace("/work", "//work"));
        assert!(!same_workspace(r"/a\b", "/a/b"));
    }

    #[test]
    fn replay_only_collects_visible_text_in_order() {
        let mut output = Output::default();
        for kind in [
            "user_message_chunk",
            "agent_thought_chunk",
            "agent_message_chunk",
        ] {
            let update = json!({"sessionUpdate":kind,"content":[
                {"type":"text","text":kind},
                {"type":"image","text":"hidden"},
                {"type":"text","text":"!"}
            ]});
            let params = json!({"sessionId":"s","update":update});
            output.collect(&params, "s", true).unwrap();
        }
        let user =
            json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"echo"}});
        let params = json!({"sessionId":"s","update":user});
        output.collect(&params, "s", false).unwrap();
        assert_eq!(
            output.chunks,
            ["user_message_chunk", "!", "agent_message_chunk", "!"]
        );
        output.bytes = MAX as usize;
        assert_eq!(output.collect(&params, "s", true), Err(Error::Invalid));
    }

    #[test]
    fn listing_keeps_first_workspace_row_across_pages() {
        let mut pages = [
            json!({"sessions":[
                {"cwd":"other","sessionId":"a","title":"private"},
                {"cwd":"here","sessionId":"a","title":"first"},
                {"cwd":"here","sessionId":"a"}
            ],"nextCursor":"more"}),
            json!({"sessions":[
                {"cwd":"here","sessionId":"a","title":"later"},
                {"cwd":"here","sessionId":"b"}
            ]}),
        ]
        .into_iter();
        let rows = Client::list_pages(json!("here"), |_| Ok(pages.next().unwrap())).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["sessionId"], "a");
        assert_eq!(rows[0]["title"], "first");
        assert_eq!(rows[1]["sessionId"], "b");
    }

    #[test]
    fn cursor_cycle_fails_before_another_request() {
        let mut cursors = ["a", "b", "a"].into_iter();
        let result = Client::list_pages(json!("here"), |_| {
            Ok(json!({"sessions":[],"nextCursor":cursors.next().unwrap()}))
        });
        assert_eq!(result, Err(Error::Invalid));
        assert_eq!(cursors.len(), 0);
    }

    #[test]
    fn duplicates_still_count_toward_row_bound() {
        let rows = vec![json!({"cwd":"here","sessionId":"a"}); 4097];
        let result = Client::list_pages(json!("here"), |_| Ok(json!({"sessions":rows})));
        assert_eq!(result, Err(Error::Invalid));
    }

    #[test]
    fn output_accepts_25_mib_aggregate_attachments_and_keeps_text_bound() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let quarter = MAX_ATTACHMENT_BYTES / 4;
        let part = STANDARD.encode(vec![7u8; quarter]);
        let mut output = Output::default();
        for i in 0..4 {
            let block = attachment(&format!("f{i}.bin"), "application/octet-stream", &part).acp();
            let params = json!({"sessionId":"s","update":{
                "sessionUpdate":"agent_message_chunk","content":block
            }});
            output.collect(&params, "s", false).unwrap();
        }
        assert_eq!(output.files.len(), 4);
        assert_eq!(output.file_bytes, MAX_ATTACHMENT_BYTES);

        let extra = attachment("f4.bin", "application/octet-stream", "aGk=").acp();
        let params = json!({"sessionId":"s","update":{
            "sessionUpdate":"agent_message_chunk","content":extra
        }});
        assert_eq!(output.collect(&params, "s", false), Err(Error::Invalid));
        assert_eq!(output.files.len(), 4);

        let mut over = Output::default();
        let big = attachment(
            "a.bin",
            "application/octet-stream",
            &STANDARD.encode(vec![1u8; quarter * 2]),
        )
        .acp();
        let big_params =
            json!({"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":big}});
        over.collect(&big_params, "s", false).unwrap();
        let over_one = attachment(
            "b.bin",
            "application/octet-stream",
            &STANDARD.encode(vec![2u8; quarter * 2 + 1]),
        )
        .acp();
        let over_params = json!({"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":over_one}});
        assert_eq!(over.collect(&over_params, "s", false), Err(Error::Invalid));
        assert_eq!(over.files.len(), 1);

        let caps =
            PromptCapabilities::parse(&json!({"promptCapabilities":{"embeddedContext":true}}));
        let ok_files: Vec<_> = (0..4)
            .map(|i| attachment(&format!("p{i}.bin"), "application/octet-stream", &part))
            .collect();
        assert_eq!(caps.blocks("hi", &ok_files).unwrap().len(), 5);
        let mut bad_files = ok_files;
        bad_files[3].data = STANDARD.encode(vec![7u8; quarter + 1]);
        assert_eq!(caps.blocks("hi", &bad_files), Err(Error::Invalid));

        let text_update = json!({"sessionId":"s","update":{
            "sessionUpdate":"agent_message_chunk",
            "content":{"type":"text","text":"x".repeat(MAX as usize + 1)}
        }});
        assert_eq!(
            output.collect(&text_update, "s", false),
            Err(Error::Invalid)
        );

        assert!(is_eligible_acp_prompt(&json!({
            "jsonrpc":"2.0","id":1,"method":"session/prompt",
            "params":{"sessionId":"s","prompt":[attachment("x.bin","application/octet-stream","aGk=").acp()]}
        })));
        assert!(!is_eligible_acp_prompt(&json!({
            "jsonrpc":"2.0","id":1,"method":"session/prompt",
            "params":{"sessionId":"s","prompt":[{"type":"text","text":"hi"}]}
        })));
        assert!(is_eligible_acp_update(&json!({
            "jsonrpc":"2.0","method":"session/update",
            "params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":attachment("x.bin","application/octet-stream","aGk=").acp()}}
        })));
        assert!(!is_eligible_acp_update(&json!({
            "jsonrpc":"2.0","id":1,"method":"session/update",
            "params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":attachment("x.bin","application/octet-stream","aGk=").acp()}}
        })));
        assert!(!is_eligible_acp_update(&json!({
            "jsonrpc":"2.0","method":"session/update",
            "params":{"sessionId":"s","update":{"sessionUpdate":"tool_call","content":attachment("x.bin","application/octet-stream","aGk=").acp()}}
        })));
    }
}
