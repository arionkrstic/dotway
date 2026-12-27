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
    write_frame(
        out,
        &json!({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":session,"update":{"sessionUpdate":kind,"content":{"type":"text","text":text}}
        }}),
    )?;
    if out.len() as u64 > MAX {
        return Err(Error::Invalid);
    }
    Ok(())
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
        while let Some(q) = frame(&mut input)? {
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
            if reply.get("error").is_none() {
                output.write_all(&update)?;
            }
            write_frame(&mut output, &reply)?;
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
                        tools.push(json!({
                            "name": "message_dot",
                            "description": "Send one message to the bound Dot session. Reuse requestId on retries.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "requestId": {"type":"string","minLength":1},
                                    "text": {"type":"string","minLength":1}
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
                    let text = match field(p, "name")? {
                        "message_dot" => {
                            require(policy.send)?;
                            if n != 2 {
                                return Err(Error::Invalid);
                            }
                            dispatch(
                                dot,
                                ledger,
                                scope,
                                field(a, "requestId")?,
                                a["text"].as_str().ok_or(Error::Invalid)?,
                            )?
                        }
                        "bridge_receipt" => {
                            require(policy.history && n == 1)?;
                            let text = dot.receipt(scope, field(a, "requestId")?)?;
                            let record = serde_json::from_str::<Value>(&text)
                                .unwrap_or_else(|_| Value::String(text.clone()));
                            return Ok(
                                json!({"content":[{"type":"text","text":text}],"structuredContent":{"record":record}}),
                            );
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
                            return Ok(json!({
                                "content":[{"type":"text","text":result.to_string()}],
                                "structuredContent":result
                            }));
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
                            return Ok(
                                json!({"content":[{"type":"text","text":json!(entries).to_string()}],"structuredContent":{"records":records}}),
                            );
                        }
                        _ => return Err(Error::Invalid),
                    };
                    Ok(json!({"content":[{"type":"text","text":text}]}))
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
                    for block in blocks {
                        if block["type"] != "text" {
                            return Err(Error::Invalid);
                        }
                        text.push_str(block["text"].as_str().ok_or(Error::Invalid)?);
                    }
                    let fallback = q["id"].to_string();
                    let request = match p["_meta"].get("dotbridge/requestId") {
                        Some(v) => v.as_str().ok_or(Error::Invalid)?,
                        None => &fallback,
                    };
                    let reply = dispatch(dot, ledger, &scope, request, &text)?;
                    chunk(update, s, "agent_message_chunk", &reply)?;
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
) -> Result<String> {
    valid(request)?;
    body(text)?;
    ledger.claim(Key {
        scope: scope.clone(),
        direction: Direction::ToDot,
        request: request.into(),
    })?;
    dot.message(scope, request, text)
}
