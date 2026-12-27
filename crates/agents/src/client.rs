use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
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
    pub stop: String,
}
enum Claims<'a> {
    Borrowed(&'a (dyn Ledger + Sync)),
    Owned(std::sync::Arc<dyn Ledger + Send + Sync>),
}
pub struct Client<'a> {
    child: Child,
    tx: SyncSender<Value>,
    rx: Receiver<Value>,
    ledger: Claims<'a>,
    shutdown: Option<std::sync::Arc<AtomicBool>>,
    binding: Binding,
    policy: Permissions,
    timeout: Duration,
    list: bool,
    load: bool,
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

fn collect_text(
    update: &Value,
    replay: bool,
    chunks: &mut Vec<String>,
    bytes: &mut usize,
) -> Result<()> {
    match update["sessionUpdate"].as_str() {
        Some("agent_message_chunk") => {}
        Some("user_message_chunk") if replay => {}
        _ => return Ok(()),
    }
    let content = &update["content"];
    let blocks = match content {
        Value::Array(items) => items.as_slice(),
        block => std::slice::from_ref(block),
    };
    for block in blocks {
        if block["type"] != "text" {
            continue;
        }
        let text = block["text"].as_str().ok_or(Error::Invalid)?;
        *bytes += text.len();
        if *bytes > MAX as usize || chunks.len() >= 8192 {
            return Err(Error::Invalid);
        }
        chunks.push(text.to_owned());
    }
    Ok(())
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.close()
    }
}
impl<'a> Client<'a> {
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
        let mut c = Self {
            child,
            tx,
            rx,
            ledger,
            shutdown,
            binding: a.binding,
            policy: a.permissions,
            timeout,
            list: false,
            load: false,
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
                if write_frame(&mut input, &v).is_err() {
                    break;
                }
            }
        })?;
        thread::Builder::new().spawn(move || {
            while let Ok(Some(v)) = frame(&mut output) {
                if replies.send(v).is_err() {
                    break;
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
        Ok(c)
    }
    fn close(&mut self) {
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
        self.receive(end, s, None)
    }
    fn receive(
        &mut self,
        end: Instant,
        s: Option<&str>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(Value, Vec<String>)> {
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
    ) -> Result<(Value, Vec<String>)> {
        let mut chunks = vec![];
        let mut bytes = 0;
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
                Ok(v) => v,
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
                } else if m == "session/update"
                    && s.is_some()
                    && v["params"]["sessionId"].as_str() == s
                {
                    collect_text(
                        &v["params"]["update"],
                        self.pending.is_none(),
                        &mut chunks,
                        &mut bytes,
                    )?;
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
                return Ok((json!({}), chunks));
            }
            if !v["result"].is_object() {
                return Err(Error::Invalid);
            }
            return Ok((v["result"].clone(), chunks));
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
        require(self.policy.send)?;
        self.idle()?;
        if !self.sessions.contains(s) {
            return Err(Error::Stale);
        }
        valid(request)?;
        body(text)?;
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
        let end = self.start(
            "session/prompt",
            json!({
                "sessionId": s,
                "prompt": [{"type":"text","text":text}],
                "_meta": {"dotbridge/requestId":request}
            }),
        )?;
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
        let (r, chunks) = result?;
        Ok(Turn {
            chunks,
            stop: field(&r, "stopReason")?.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut chunks = Vec::new();
        let mut bytes = 0;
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
            collect_text(&update, true, &mut chunks, &mut bytes).unwrap();
        }
        let user =
            json!({"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"echo"}});
        collect_text(&user, false, &mut chunks, &mut bytes).unwrap();
        assert_eq!(
            chunks,
            ["user_message_chunk", "!", "agent_message_chunk", "!"]
        );
        bytes = MAX as usize;
        assert_eq!(
            collect_text(&user, true, &mut chunks, &mut bytes),
            Err(Error::Invalid)
        );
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
}
