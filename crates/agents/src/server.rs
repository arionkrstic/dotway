use super::*;
enum Mode {
    Mcp(Scope),
    Acp(Binding, Option<String>),
}
pub struct Server {
    mode: Mode,
    policy: Permissions,
    initialized: bool,
    ready: bool,
}
// Buffer a complete replay before changing the active session or writing any frames.
fn chunk(out: &mut Vec<u8>, session: &str, kind: &str, text: &str) -> Result<()> {
    content_chunk(out, session, kind, json!({"type":"text","text":text}))
}

fn content_chunk(out: &mut Vec<u8>, session: &str, kind: &str, content: Value) -> Result<()> {
    let max = if is_attachment_block(&content) {
        MAX_ATTACHMENT_FRAME
    } else {
        MAX
    };
    write_frame_limit(
        out,
        &json!({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":session,"update":{"sessionUpdate":kind,"content":content}
        }}),
        max,
    )?;
    if out.len() as u64 > max {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn mcp_reply(text: &str, files: &[Attachment]) -> Result<Value> {
    Attachment::validate(files)?;
    if !files.is_empty()
        && serde_json::to_vec(&json!({"content":[{"type":"text","text":text}]}))
            .map_err(|_| Error::Invalid)?
            .len() as u64
            >= MAX
    {
        return Err(Error::Invalid);
    }
    let mut content = vec![json!({"type":"text","text":text})];
    content.extend(files.iter().map(Attachment::mcp));
    Ok(json!({"content":content}))
}

impl Server {
    pub fn mcp(scope: Scope, policy: Permissions) -> Self {
        Self {
            mode: Mode::Mcp(scope),
            policy,
            initialized: false,
            ready: false,
        }
    }
    pub fn acp(binding: Binding, policy: Permissions) -> Self {
        Self {
            mode: Mode::Acp(binding, None),
            policy,
            initialized: false,
            ready: false,
        }
    }
    pub fn stdio(self, dot: &dyn Dot, ledger: &dyn Ledger) -> Result<()> {
        self.serve(dot, ledger, io::stdin().lock(), io::stdout().lock())
    }
    pub fn serve(
        mut self,
        dot: &dyn Dot,
        ledger: &dyn Ledger,
        input: impl BufRead,
        output: impl Write,
    ) -> Result<()> {
        self.serve_frames(dot, ledger, input, output)
    }
    /// Process another batch on this same authenticated connection.
    pub fn serve_frames(
        &mut self,
        dot: &dyn Dot,
        ledger: &dyn Ledger,
        mut input: impl BufRead,
        mut output: impl Write,
    ) -> Result<()> {
        match &self.mode {
            Mode::Mcp(s) => {
                s.binding.check()?;
                valid(&s.session)?;
            }
            Mode::Acp(b, _) => b.check()?,
        }
        let mode_mcp = matches!(self.mode, Mode::Mcp(_));
        loop {
            let allow_attachments = self.ready && self.policy.send && dot.files_enabled();
            let Some((q, _)) = read_frame_len(&mut input, allow_attachments, |v| {
                if mode_mcp {
                    is_eligible_mcp_request(v)
                } else {
                    is_eligible_acp_prompt(v)
                }
            })?
            else {
                break;
            };
            let id = &q["id"];
            let Some(m) = q["method"].as_str().filter(|_| q["jsonrpc"] == "2.0") else {
                write_frame(
                    &mut output,
                    &failure(&Value::Null, -32600, "Invalid request"),
                )?;
                continue;
            };
            if q.get("id").is_none() {
                if matches!(self.mode, Mode::Mcp(_))
                    && self.initialized
                    && m == "notifications/initialized"
                {
                    self.ready = true
                }
                continue;
            }
            if !(id.is_i64() || id.is_u64() || id.is_string()) {
                write_frame(&mut output, &failure(&Value::Null, -32600, "Invalid id"))?;
                continue;
            }
            let mut update = Vec::new();
            let reply = match self.handle(&q, dot, ledger, &mut update) {
                Ok(r) => response(id, r),
                Err(Error::Unsupported) => failure(id, -32601, "Unavailable method"),
                Err(Error::Invalid) => failure(id, -32602, "Invalid parameters"),
                Err(Error::Duplicate) => failure(id, -32001, "Request already claimed"),
                Err(Error::Stale) => failure(id, -32002, "Session unavailable"),
                Err(Error::Denied) => failure(id, -32003, "Not permitted"),
                Err(_) => failure(id, -32603, "Transport failed"),
            };
            let eligible_reply = mode_mcp
                && dot.files_enabled()
                && q["method"] == "tools/call"
                && matches!(
                    q["params"]["name"].as_str(),
                    Some("message_dot" | "bridge_receipt")
                )
                && is_eligible_mcp_response(&reply);
            let reply_max = if eligible_reply {
                MAX_ATTACHMENT_FRAME
            } else {
                MAX
            };
            let reply_bytes = serde_json::to_vec(&reply).map_err(|_| Error::Invalid)?;
            if reply_bytes.len() as u64 >= reply_max {
                return Err(Error::Invalid);
            }
            if reply.get("error").is_none() {
                if !update.is_empty()
                    && update.len() as u64 + reply_bytes.len() as u64 + 1 > MAX_ATTACHMENT_FRAME
                {
                    return Err(Error::Invalid);
                }
                output.write_all(&update)?;
            }
            output.write_all(&reply_bytes)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        Ok(())
    }
    fn handle(
        &mut self,
        q: &Value,
        dot: &dyn Dot,
        ledger: &dyn Ledger,
        update: &mut Vec<u8>,
    ) -> Result<Value> {
        let m = field(q, "method")?;
        let p = &q["params"];
        if m == "initialize" {
            require(!self.initialized)?;
            let info = json!({"name":"dotway-agents","version":env!("CARGO_PKG_VERSION")});
            let r = match self.mode {
                Mode::Mcp(_) => {
                    let version = match field(p, "protocolVersion")? {
                        v @ ("2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25") => v,
                        _ => "2025-06-18",
                    };
                    json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":info})
                }
                Mode::Acp(..) => {
                    if p["protocolVersion"] != 1 {
                        return Err(Error::Invalid);
                    }
                    self.ready = true;
                    let persistent = dot.supports_sessions();
                    let mut caps = json!({"loadSession":persistent && self.policy.load && self.policy.history});
                    if self.policy.send && dot.files_enabled() {
                        caps["promptCapabilities"] =
                            json!({"image":true,"audio":true,"embeddedContext":true});
                    }
                    if persistent && self.policy.list {
                        caps["sessionCapabilities"] = json!({"list":{}});
                    }
                    json!({"protocolVersion":1,"agentCapabilities":caps,"agentInfo":info})
                }
            };
            self.initialized = true;
            return Ok(r);
        }
        require(self.ready)?;
        let policy = self.policy;
        match &mut self.mode {
            Mode::Mcp(scope) => match m {
                "ping" => Ok(json!({})),
                "tools/list" => {
                    let mut tools = vec![];
                    if policy.send {
                        // The client can cache this schema. Check consent on each call instead.
                        tools.push(json!({
                            "name": "message_dot",
                            "description": "Send one message to the bound Dot session. Reuse requestId on retries. Only include files explicitly selected for sharing, with Share files with Dot enabled.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "requestId": {"type":"string","minLength":1},
                                    "text": {"type":"string","minLength":1},
                                    "files": Attachment::schema()
                                },
                                "required": ["requestId","text"],
                                "additionalProperties": false
                            }
                        }));
                    }
                    if policy.history {
                        tools.push(json!({"name":"bridge_receipt","description":"Read one scoped bridge record by requestId.","inputSchema":{"type":"object","properties":{"requestId":{"type":"string"}},"required":["requestId"],"additionalProperties":false}}));
                        tools.push(json!({
                            "name": "bridge_history",
                            "description": "Read only the bound bridge ledger, not native Dot history",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"limit":{"type":"integer","minimum":1,"maximum":100}},
                                "required": ["limit"],
                                "additionalProperties": false
                            }
                        }));
                        tools.push(json!({
                            "name": "bridge_search",
                            "description": "Search the bound bridge ledger's 100 most recent records for a case-insensitive substring. Limit applies to matches.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "query": {"type":"string","minLength":1,"pattern":"\\S"},
                                    "limit": {"type":"integer","minimum":1,"maximum":100,"default":100}
                                },
                                "required": ["query"],
                                "additionalProperties": false
                            }
                        }));
                    }
                    Ok(json!({"tools":tools}))
                }
                "tools/call" => {
                    let a = &p["arguments"];
                    let n = a.as_object().ok_or(Error::Invalid)?.len();
                    match field(p, "name")? {
                        "message_dot" => {
                            require(policy.send)?;
                            let raw = a.get("files");
                            if n != 2 + usize::from(raw.is_some()) {
                                return Err(Error::Invalid);
                            }
                            require(raw.is_none() || dot.files_enabled())?;
                            let files = Attachment::parse(raw)?;
                            let (text, replies) = dispatch(
                                dot,
                                ledger,
                                scope,
                                field(a, "requestId")?,
                                a["text"].as_str().ok_or(Error::Invalid)?,
                                &files,
                            )?;
                            mcp_reply(&text, &replies)
                        }
                        "bridge_receipt" => {
                            require(policy.history && n == 1)?;
                            let request = field(a, "requestId")?;
                            let text = dot.receipt(scope, request)?;
                            let files = if dot.files_enabled() {
                                dot.reply_files(scope, request)?
                            } else {
                                Vec::new()
                            };
                            let record = serde_json::from_str::<Value>(&text)
                                .unwrap_or_else(|_| Value::String(text.clone()));
                            let mut result = mcp_reply(&text, &files)?;
                            result["structuredContent"] = json!({"record":record});
                            if !files.is_empty() {
                                let base = json!({
                                    "content":[{"type":"text","text":text}],
                                    "structuredContent":{"record":record}
                                });
                                if serde_json::to_vec(&base).map_err(|_| Error::Invalid)?.len()
                                    as u64
                                    >= MAX
                                {
                                    return Err(Error::Invalid);
                                }
                            }
                            Ok(result)
                        }
                        "bridge_search" => {
                            require(policy.history)?;
                            let query = field(a, "query")?.trim().to_lowercase();
                            let limit = match a.get("limit") {
                                None if n == 1 => 100,
                                Some(v) if n == 2 => v
                                    .as_u64()
                                    .filter(|x| (1..=100).contains(x))
                                    .ok_or(Error::Invalid)?
                                    as usize,
                                _ => return Err(Error::Invalid),
                            };
                            let entries = dot.history(scope, 100)?;
                            if entries.len() > 100 {
                                return Err(Error::Remote);
                            }
                            let records: Vec<_> = entries
                                .into_iter()
                                .filter(|entry| entry.to_lowercase().contains(&query))
                                .take(limit)
                                .collect();
                            let result = json!({"records":records});
                            Ok(json!({
                                "content":[{"type":"text","text":result.to_string()}],
                                "structuredContent":result
                            }))
                        }
                        "bridge_history" => {
                            require(policy.history)?;
                            if n != 1 {
                                return Err(Error::Invalid);
                            }
                            let limit = a["limit"]
                                .as_u64()
                                .filter(|x| (1..=100).contains(x))
                                .ok_or(Error::Invalid)?
                                as usize;
                            let entries = dot.history(scope, limit)?;
                            if entries.len() > limit {
                                return Err(Error::Remote);
                            }
                            let records: Vec<Value> = entries
                                .iter()
                                .map(|s| {
                                    serde_json::from_str(s)
                                        .unwrap_or_else(|_| Value::String(s.clone()))
                                })
                                .collect();
                            Ok(
                                json!({"content":[{"type":"text","text":json!(entries).to_string()}],"structuredContent":{"records":records}}),
                            )
                        }
                        _ => Err(Error::Invalid),
                    }
                }
                _ => Err(Error::Unsupported),
            },
            Mode::Acp(binding, current) => match m {
                "session/new" => {
                    require(
                        policy.create
                            && p["cwd"] == json!(binding.cwd)
                            && p["mcpServers"] == json!([]),
                    )?;
                    let session = dot.open(binding)?;
                    valid(&session)?;
                    *current = Some(session.clone());
                    Ok(json!({"sessionId":session}))
                }
                "session/list" => {
                    require(policy.list && dot.supports_sessions())?;
                    require(p["cwd"].is_null() || p["cwd"] == json!(binding.cwd))?;
                    let cursor = match &p["cursor"] {
                        Value::Null => None,
                        Value::String(s) => Some(valid(s)?),
                        _ => return Err(Error::Invalid),
                    };
                    let ids = dot.sessions(binding, cursor)?;
                    let mut rows = Vec::new();
                    for id in ids.iter().take(100) {
                        rows.push(json!({"sessionId":valid(id)?,"cwd":binding.cwd}));
                    }
                    let mut result = json!({"sessions":rows});
                    if ids.len() > 100 {
                        result["nextCursor"] = json!(ids[99]);
                    }
                    Ok(result)
                }
                "session/load" => {
                    require(
                        policy.load
                            && policy.history
                            && dot.supports_sessions()
                            && p["cwd"] == json!(binding.cwd)
                            && p["mcpServers"] == json!([]),
                    )?;
                    let session = field(p, "sessionId")?;
                    let scope = Scope {
                        binding: binding.clone(),
                        session: session.into(),
                    };
                    for (user, agent) in dot.replay(&scope)? {
                        for (kind, text) in
                            [("user_message_chunk", user), ("agent_message_chunk", agent)]
                        {
                            chunk(update, session, kind, &text)?;
                        }
                    }
                    *current = Some(session.into());
                    Ok(json!({}))
                }
                "_dotbridge/resume" => {
                    require(policy.load && policy.history && p["cwd"] == json!(binding.cwd))?;
                    let session = field(p, "sessionId")?.to_owned();
                    dot.resume(&Scope {
                        binding: binding.clone(),
                        session: session.clone(),
                    })?;
                    *current = Some(session.clone());
                    Ok(json!({"sessionId":session}))
                }
                "_dotbridge/receipt" | "_dotbridge/history" => {
                    require(policy.history)?;
                    let session = field(p, "sessionId")?;
                    if current.as_deref() != Some(session) {
                        return Err(Error::Stale);
                    }
                    let scope = Scope {
                        binding: binding.clone(),
                        session: session.into(),
                    };
                    if m == "_dotbridge/receipt" {
                        Ok(json!({"record":dot.receipt(&scope,field(p,"requestId")?)?}))
                    } else {
                        let limit = p["limit"]
                            .as_u64()
                            .filter(|x| (1..=100).contains(x))
                            .ok_or(Error::Invalid)?;
                        Ok(json!({"records":dot.history(&scope,limit as usize)?}))
                    }
                }
                "session/prompt" => {
                    require(policy.send)?;
                    let s = field(p, "sessionId")?;
                    if current.as_deref() != Some(s) {
                        return Err(Error::Stale);
                    }
                    let scope = Scope {
                        binding: binding.clone(),
                        session: s.into(),
                    };
                    let blocks = p["prompt"].as_array().ok_or(Error::Invalid)?;
                    let mut text = String::new();
                    let mut files = Vec::new();
                    let mut file_bytes = 0usize;
                    for (index, block) in blocks.iter().enumerate() {
                        match block["type"].as_str() {
                            Some("text") => {
                                let part = block["text"].as_str().ok_or(Error::Invalid)?;
                                if text.len().saturating_add(part.len()) > 65536 {
                                    return Err(Error::Invalid);
                                }
                                text.push_str(part);
                            }
                            Some("image" | "audio" | "resource") => {
                                require(dot.files_enabled())?;
                                let remaining = MAX_ATTACHMENT_BYTES
                                    .checked_sub(file_bytes)
                                    .ok_or(Error::Invalid)?;
                                let (file, size) =
                                    Attachment::from_acp_budget(block, index, &files, remaining)?;
                                file_bytes += size;
                                files.push(file);
                            }
                            _ => return Err(Error::Invalid),
                        }
                    }
                    if !files.is_empty() && text.trim().is_empty() && text.len() <= 65536 {
                        text = "Attached files.".into();
                    }
                    let fallback = q["id"].to_string();
                    let request = match p["_meta"].get("dotbridge/requestId") {
                        Some(v) => v.as_str().ok_or(Error::Invalid)?,
                        None => &fallback,
                    };
                    let (reply, replies) = dispatch(dot, ledger, &scope, request, &text, &files)?;
                    Attachment::validate(&replies)?;
                    chunk(update, s, "agent_message_chunk", &reply)?;
                    for file in replies {
                        content_chunk(update, s, "agent_message_chunk", file.acp())?;
                    }
                    Ok(json!({"stopReason":"end_turn"}))
                }
                _ => Err(Error::Unsupported),
            },
        }
    }
}
fn dispatch(
    dot: &dyn Dot,
    ledger: &dyn Ledger,
    scope: &Scope,
    request: &str,
    text: &str,
    files: &[Attachment],
) -> Result<(String, Vec<Attachment>)> {
    valid(request)?;
    body(text)?;
    Attachment::validate(files)?;
    let enabled = dot.files_enabled();
    require(enabled || files.is_empty())?;
    ledger.claim(Key {
        scope: scope.clone(),
        direction: Direction::ToDot,
        request: request.into(),
    })?;
    if enabled {
        dot.message_with_files(scope, request, text, files)
    } else {
        Ok((dot.message(scope, request, text)?, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn image() -> Attachment {
        Attachment {
            name: "pixel.png".into(),
            mime_type: "image/png".into(),
            data: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=".into(),
        }
    }

    #[derive(Default)]
    struct Fake {
        enabled: bool,
        claims: Cell<usize>,
        reads: Cell<usize>,
    }

    impl Ledger for Fake {
        fn claim(&self, key: Key) -> Result<()> {
            assert_eq!(key.scope.session, "s");
            self.claims.set(self.claims.get() + 1);
            Ok(())
        }
    }

    impl Dot for Fake {
        fn files_enabled(&self) -> bool {
            self.enabled
        }

        fn open(&self, _: &Binding) -> Result<String> {
            unreachable!()
        }

        fn history(&self, _: &Scope, _: usize) -> Result<Vec<String>> {
            Ok(vec!["record".into()])
        }

        fn receipt(&self, scope: &Scope, request: &str) -> Result<String> {
            require(scope.session == "s" && request == "r")?;
            Ok("record".into())
        }

        fn reply_files(&self, scope: &Scope, request: &str) -> Result<Vec<Attachment>> {
            assert!(self.enabled);
            assert_eq!((scope.session.as_str(), request), ("s", "r"));
            self.reads.set(self.reads.get() + 1);
            Ok(vec![image()])
        }

        fn message(&self, _: &Scope, _: &str, _: &str) -> Result<String> {
            unreachable!()
        }

        fn message_with_files(
            &self,
            _: &Scope,
            _: &str,
            text: &str,
            files: &[Attachment],
        ) -> Result<(String, Vec<Attachment>)> {
            assert!(!text.trim().is_empty());
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].data, image().data);
            Ok(("reply".into(), vec![image()]))
        }
    }

    fn server(acp: bool) -> Server {
        let binding = Binding {
            owner: "owner".into(),
            agent: "agent".into(),
            cwd: PathBuf::new(),
        };
        let policy = Permissions {
            send: true,
            history: true,
            ..Permissions::default()
        };
        if acp {
            Server::acp(binding, policy)
        } else {
            Server::mcp(
                Scope {
                    binding,
                    session: "s".into(),
                },
                policy,
            )
        }
    }

    #[test]
    fn mcp_files_are_scoped_and_validated_before_claim() {
        let mut server = server(false);
        server.ready = true;
        let call = |name: &str, args: Value| json!({"method":"tools/call","params":{"name":name,"arguments":args}});
        let send = |files: Value, text: &str| {
            call(
                "message_dot",
                json!({"requestId":"r","text":text,"files":files}),
            )
        };
        let mut db = Fake::default();
        let msg = send(json!([image()]), "hello");
        let receipt = call("bridge_receipt", json!({"requestId":"r"}));
        let mut out = vec![];
        assert!(server.handle(&msg, &db, &db, &mut out).is_err());
        server.handle(&receipt, &db, &db, &mut out).unwrap();
        // Many clients cache tools/list on startup, before sharing is enabled.
        let list = json!({"method":"tools/list"});
        let tools = server.handle(&list, &db, &db, &mut out).unwrap();
        assert_eq!(
            tools["tools"][0]["inputSchema"]["properties"]["files"],
            Attachment::schema()
        );
        db.enabled = true;
        server.policy.send = false;
        assert!(server.handle(&msg, &db, &db, &mut out).is_err());
        server.policy.send = true;
        for bad in [
            send(json!([]), "hello"),
            send(json!([image()]), " "),
            send(json!([{"uri":"file:///secret"}]), "hello"),
            call("bridge_receipt", json!({"requestId":"other"})),
        ] {
            assert!(server.handle(&bad, &db, &db, &mut out).is_err());
        }
        assert_eq!(db.claims.get(), 0);
        assert_eq!(db.reads.get(), 0);
        for (q, text) in [(msg, "reply"), (receipt, "record")] {
            let result = server.handle(&q, &db, &db, &mut out).unwrap();
            assert_eq!(
                result["content"],
                json!([{"type":"text","text":text},image().mcp()])
            );
        }
        for q in [
            call("bridge_history", json!({"limit":1})),
            call("bridge_search", json!({"query":"record"})),
        ] {
            let result = server.handle(&q, &db, &db, &mut out).unwrap();
            assert!(!result.to_string().contains(&image().data));
        }
        assert_eq!(db.claims.get(), 1);
        assert_eq!(db.reads.get(), 1);
    }

    #[test]
    fn acp_files_require_capability_and_follow_text() {
        for enabled in [false, true] {
            let db = Fake {
                enabled,
                ..Fake::default()
            };
            let mut server = server(true);
            let mut out = vec![];
            let init = json!({"method":"initialize","params":{"protocolVersion":1}});
            let result = server.handle(&init, &db, &db, &mut out).unwrap();
            for kind in ["image", "audio", "embeddedContext"] {
                assert_eq!(
                    result["agentCapabilities"]["promptCapabilities"][kind] == true,
                    enabled
                );
            }
            if let Mode::Acp(_, current) = &mut server.mode {
                *current = Some("s".into());
            }
            let prompt = |block: Value| json!({"method":"session/prompt","id":1,"params":{"sessionId":"s","prompt":[block]}});
            let link = prompt(json!({"type":"resource_link","uri":"file:///secret"}));
            assert!(server.handle(&link, &db, &db, &mut out).is_err());
            let result = server.handle(&prompt(image().acp()), &db, &db, &mut out);
            assert_eq!(result.is_ok(), enabled);
            assert_eq!(db.claims.get(), usize::from(enabled));
            let mut input = out.as_slice();
            if enabled {
                let first = frame(&mut input).unwrap().unwrap();
                let second = frame(&mut input).unwrap().unwrap();
                assert_eq!(first["params"]["update"]["content"]["text"], "reply");
                assert_eq!(second["params"]["update"]["content"], image().acp());
            }
            assert!(input.is_empty());
            if enabled {
                let mut mixed = prompt(image().acp());
                mixed["id"] = json!(2);
                mixed["params"]["prompt"] = json!([{"type":"text","text":"look"},image().acp()]);
                server.handle(&mixed, &db, &db, &mut out).unwrap();
                assert_eq!(db.claims.get(), 2);
            }
        }
    }

    #[test]
    fn mcp_and_acp_support_25_mib_aggregate_attachments_and_keep_old_bounds() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::cell::RefCell;

        struct BigFake {
            enabled: bool,
            claims: Cell<usize>,
            stored: RefCell<Vec<Attachment>>,
            receipt_text: RefCell<String>,
        }
        impl Ledger for BigFake {
            fn claim(&self, _: Key) -> Result<()> {
                self.claims.set(self.claims.get() + 1);
                Ok(())
            }
        }
        impl Dot for BigFake {
            fn files_enabled(&self) -> bool {
                self.enabled
            }
            fn open(&self, _: &Binding) -> Result<String> {
                Ok("s".into())
            }
            fn message(&self, _: &Scope, _: &str, _: &str) -> Result<String> {
                Ok("ok".into())
            }
            fn message_with_files(
                &self,
                _: &Scope,
                _: &str,
                _: &str,
                files: &[Attachment],
            ) -> Result<(String, Vec<Attachment>)> {
                *self.stored.borrow_mut() = files.to_vec();
                Ok(("echo".into(), files.to_vec()))
            }
            fn reply_files(&self, _: &Scope, _: &str) -> Result<Vec<Attachment>> {
                Ok(self.stored.borrow().clone())
            }
            fn receipt(&self, _: &Scope, _: &str) -> Result<String> {
                Ok(self.receipt_text.borrow().clone())
            }
            fn history(&self, _: &Scope, _: usize) -> Result<Vec<String>> {
                Ok(vec!["x".repeat(MAX as usize)])
            }
        }

        let quarter = MAX_ATTACHMENT_BYTES / 4;
        let files: Vec<Attachment> = (0..4)
            .map(|i| Attachment {
                name: format!("part-{i}.bin"),
                mime_type: "application/octet-stream".into(),
                data: STANDARD.encode(vec![i as u8; quarter]),
            })
            .collect();
        let db = BigFake {
            enabled: true,
            claims: Cell::new(0),
            stored: RefCell::new(Vec::new()),
            receipt_text: RefCell::new(r#"{"status":"Complete"}"#.into()),
        };

        let init_mcp = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
        let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let list = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}});
        let send_big = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r1","text":"big","files":files}}});
        let receipt_req = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bridge_receipt","arguments":{"requestId":"r1"}}});

        let cwd = std::env::temp_dir();
        let make_mcp = |policy: Permissions| {
            Server::mcp(
                Scope {
                    binding: Binding {
                        owner: "owner".into(),
                        agent: "agent".into(),
                        cwd: cwd.clone(),
                    },
                    session: "s".into(),
                },
                policy,
            )
        };
        let mut mcp = make_mcp(Permissions {
            send: true,
            history: true,
            ..Permissions::default()
        });
        let input = format!("{init_mcp}\n{ready}\n{list}\n{send_big}\n{receipt_req}\n");
        let mut out = Vec::new();
        mcp.serve_frames(&db, &db, input.as_bytes(), &mut out)
            .unwrap();
        let mut reader = out.as_slice();
        assert!(frame(&mut reader).unwrap().unwrap()["result"].is_object());
        let tools = frame(&mut reader).unwrap().unwrap();
        assert_eq!(
            tools["result"]["tools"][0]["inputSchema"]["properties"]["files"],
            Attachment::schema()
        );
        let (sent_reply, _) = read_frame_len(&mut reader, true, is_eligible_mcp_response)
            .unwrap()
            .unwrap();
        assert_eq!(sent_reply["id"], 3);
        assert_eq!(sent_reply["result"]["content"].as_array().unwrap().len(), 5);
        let (rcpt_reply, _) = read_frame_len(&mut reader, true, is_eligible_mcp_response)
            .unwrap()
            .unwrap();
        assert_eq!(rcpt_reply["id"], 4);
        assert_eq!(rcpt_reply["result"]["content"].as_array().unwrap().len(), 5);
        assert!(reader.is_empty());
        assert_eq!(db.claims.get(), 1);

        // History-only MCP server can still return a 25 MiB bridge_receipt reply.
        let mut ro_mcp = make_mcp(Permissions {
            history: true,
            ..Permissions::default()
        });
        let mut ro_out = Vec::new();
        let ro_in = format!("{init_mcp}\n{ready}\n{receipt_req}\n");
        ro_mcp
            .serve_frames(&db, &db, ro_in.as_bytes(), &mut ro_out)
            .unwrap();
        let mut ro_reader = ro_out.as_slice();
        assert!(frame(&mut ro_reader).unwrap().unwrap()["result"].is_object());
        let (ro_rcpt, _) = read_frame_len(&mut ro_reader, true, is_eligible_mcp_response)
            .unwrap()
            .unwrap();
        assert_eq!(ro_rcpt["result"]["content"].as_array().unwrap().len(), 5);

        // Oversized non-attachment receipt text is still rejected even with files present.
        *db.receipt_text.borrow_mut() =
            format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX as usize / 2 + 1024));
        let mut bad_rcpt_out = Vec::new();
        ro_mcp
            .serve_frames(
                &db,
                &db,
                format!("{receipt_req}\n").as_bytes(),
                &mut bad_rcpt_out,
            )
            .unwrap();
        let bad_rcpt = frame(&mut bad_rcpt_out.as_slice()).unwrap().unwrap();
        assert_eq!(bad_rcpt["error"]["code"], -32602);
        *db.receipt_text.borrow_mut() = r#"{"status":"Complete"}"#.into();

        // 25 MiB + 1 byte fails before claim.
        let mut too_big = files.clone();
        too_big[3].data = STANDARD.encode(vec![3u8; quarter + 1]);
        let bad_send = json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r2","text":"big","files":too_big}}});
        let mut bad_out = Vec::new();
        mcp.serve_frames(&db, &db, format!("{bad_send}\n").as_bytes(), &mut bad_out)
            .unwrap();
        assert_eq!(
            frame(&mut bad_out.as_slice()).unwrap().unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(db.claims.get(), 1);

        // Non-attachment > 1 MiB frames and text-only messages stay rejected.
        let big_text = "x".repeat(MAX as usize + 1);
        for line in [
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":6,"method":"ping","params":{"p":big_text}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"bridge_history","arguments":{"limit":1,"p":big_text}}})
            ),
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r3","text":big_text}}})
            ),
        ] {
            assert_eq!(
                mcp.serve_frames(&db, &db, line.as_bytes(), &mut Vec::new()),
                Err(Error::Invalid)
            );
        }
        // > 1 MiB text combined with a small file still fails.
        let mixed_big = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"message_dot","arguments":{"requestId":"r4","text":big_text,"files":[image()]}}})
        );
        let mut mixed_out = Vec::new();
        mcp.serve_frames(&db, &db, mixed_big.as_bytes(), &mut mixed_out)
            .unwrap();
        assert_eq!(
            frame(&mut mixed_out.as_slice()).unwrap().unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(db.claims.get(), 1);

        // Sharing off rejects > 1 MiB attachment frame at frame reader.
        let off_db = BigFake {
            enabled: false,
            claims: Cell::new(0),
            stored: RefCell::new(Vec::new()),
            receipt_text: RefCell::new("{}".into()),
        };
        assert_eq!(
            mcp.serve_frames(
                &off_db,
                &off_db,
                format!("{send_big}\n").as_bytes(),
                &mut Vec::new()
            ),
            Err(Error::Invalid)
        );
        assert_eq!(off_db.claims.get(), 0);

        // ACP 25 MiB aggregate prompt & reply updates.
        let mut acp = Server::acp(
            Binding {
                owner: "owner".into(),
                agent: "agent".into(),
                cwd: cwd.clone(),
            },
            Permissions {
                send: true,
                history: true,
                ..Permissions::default()
            },
        );
        let init_acp =
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}});
        let mut acp_out = Vec::new();
        acp.serve_frames(&db, &db, format!("{init_acp}\n").as_bytes(), &mut acp_out)
            .unwrap();
        if let Mode::Acp(_, current) = &mut acp.mode {
            *current = Some("s".into());
        }
        let mut blocks = vec![json!({"type":"text","text":"acp-big"})];
        blocks.extend(files.iter().map(Attachment::acp));
        let acp_prompt = json!({"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"sessionId":"s","prompt":blocks}});
        acp_out.clear();
        acp.serve_frames(&db, &db, format!("{acp_prompt}\n").as_bytes(), &mut acp_out)
            .unwrap();
        assert!(acp_out.len() as u64 <= MAX_ATTACHMENT_FRAME);
        let mut acp_reader = acp_out.as_slice();
        let text_frame = frame(&mut acp_reader).unwrap().unwrap();
        assert_eq!(text_frame["params"]["update"]["content"]["text"], "echo");
        for i in 0..4 {
            let (file_frame, _) = read_frame_len(&mut acp_reader, true, is_eligible_acp_update)
                .unwrap()
                .unwrap();
            assert_eq!(file_frame["params"]["update"]["content"], files[i].acp());
        }
        let end_frame = frame(&mut acp_reader).unwrap().unwrap();
        assert_eq!(end_frame["result"]["stopReason"], "end_turn");
        assert!(acp_reader.is_empty());
        assert_eq!(db.claims.get(), 2);

        // ACP rejects 25 MiB + 1 byte without claiming, and > 64 KiB text with file.
        let mut bad_blocks = vec![json!({"type":"text","text":"acp-big"})];
        bad_blocks.extend(too_big.iter().map(Attachment::acp));
        let bad_acp = json!({"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"s","prompt":bad_blocks}});
        acp_out.clear();
        acp.serve_frames(&db, &db, format!("{bad_acp}\n").as_bytes(), &mut acp_out)
            .unwrap();
        assert_eq!(
            frame(&mut acp_out.as_slice()).unwrap().unwrap()["error"]["code"],
            -32602
        );
        let big_text_acp = json!({"jsonrpc":"2.0","id":4,"method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":"a".repeat(65537)},image().acp()]}});
        acp_out.clear();
        acp.serve_frames(
            &db,
            &db,
            format!("{big_text_acp}\n").as_bytes(),
            &mut acp_out,
        )
        .unwrap();
        assert_eq!(
            frame(&mut acp_out.as_slice()).unwrap().unwrap()["error"]["code"],
            -32602
        );
        assert_eq!(db.claims.get(), 2);

        // ACP rejects > 1 MiB text-only prompt and > 1 MiB prompt when sharing is off.
        let text_only_acp = format!(
            "{}\n",
            json!({"jsonrpc":"2.0","id":5,"method":"session/prompt","params":{"sessionId":"s","prompt":[{"type":"text","text":big_text}]}})
        );
        assert_eq!(
            acp.serve_frames(&db, &db, text_only_acp.as_bytes(), &mut Vec::new()),
            Err(Error::Invalid)
        );
        assert_eq!(
            acp.serve_frames(
                &off_db,
                &off_db,
                format!("{acp_prompt}\n").as_bytes(),
                &mut Vec::new()
            ),
            Err(Error::Invalid)
        );
    }
}
