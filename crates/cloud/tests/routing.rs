mod common;
use common::*;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    time::Duration,
};
const PEER_STATE: &str = "peer-state.json";
fn init_peer_state(cwd: &str) -> Value {
    json!({
        "cwd": cwd,
        "nextCreated": 1,
        "sessions": [
            {
                "sessionId": "hidden",
                "cwd": cwd,
                "title": "Hidden secret",
                "updatedAt": "2026-12-25T10:00:00Z",
                "created": false,
                "messages": [
                    {"role": "user", "text": "hidden prompt"},
                    {"role": "agent", "text": "past hidden"}
                ]
            },
            {
                "sessionId": "foreign",
                "cwd": format!("{cwd}-foreign"),
                "title": "Foreign project",
                "updatedAt": "2026-12-25T11:00:00Z",
                "created": false,
                "messages": [
                    {"role": "agent", "text": "past foreign"}
                ]
            },
            {
                "sessionId": "known",
                "cwd": cwd,
                "title": "Test project",
                "updatedAt": "2026-12-25T12:00:00Z",
                "created": false,
                "messages": [
                    {"role": "user", "text": "user past note"},
                    {"role": "agent", "text": "past alpha"}
                ]
            }
        ],
        "audit": []
    })
}
fn save_peer_state(state: &Value) {
    let tmp = Path::new("peer-state.json.tmp");
    std::fs::write(tmp, state.to_string()).unwrap();
    for attempt in 0..10 {
        match std::fs::rename(tmp, PEER_STATE) {
            Ok(()) => return,
            Err(_) if attempt < 9 => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("failed to persist peer state: {e}"),
        }
    }
}
fn load_peer_state(path: &Path) -> Value {
    for attempt in 0..10 {
        match std::fs::read_to_string(path).and_then(|s| {
            serde_json::from_str::<Value>(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(v) => return v,
            Err(_) if attempt < 9 => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("failed to read peer state {}: {e}", path.display()),
        }
    }
    unreachable!()
}
fn audit_count(state: &Value, method: &str, session: Option<&str>, request: Option<&str>) -> usize {
    state["audit"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["method"] == method
                && session.is_none_or(|s| e["sessionId"] == s)
                && request.is_none_or(|r| e["requestId"] == r)
        })
        .count()
}
fn session_ids(resp: &Value) -> Vec<String> {
    resp["result"]["structuredContent"]["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn chunk_texts(resp: &Value) -> Vec<String> {
    resp["result"]["structuredContent"]["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn peer() {
    assert!(Path::new(".dotway-test-workspace").is_file());
    let state_path = Path::new(PEER_STATE);
    let mut state = if state_path.exists() {
        load_peer_state(state_path)
    } else {
        Value::Null
    };
    let ensure_state = |state: &mut Value, cwd: &str| {
        if state.is_null() {
            *state = init_peer_state(cwd);
        }
    };
    let mut pending: Option<(Value, String)> = None;
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let mut id = q["id"].clone();
        let p = &q["params"];
        let method = q["method"].as_str().unwrap();
        let update = |session_id: &str, kind: &str, text: &str| {
            println!(
                "{}",
                json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":session_id,"update":{"sessionUpdate":kind,"content":{"type":"text","text":text}}}})
            )
        };
        let r = match method {
            "initialize" => {
                json!({"protocolVersion":1,"agentCapabilities":{"promptCapabilities":{"image":true,"embeddedContext":true},"loadSession":true,"sessionCapabilities":{"list":{}}}})
            }
            "session/list" => {
                let cwd = p["cwd"].as_str().unwrap();
                ensure_state(&mut state, cwd);
                let cursor = p["cursor"].as_str();
                state["audit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"method":method,"cursor":cursor,"cwd":cwd}));
                save_peer_state(&state);
                let sessions = state["sessions"].as_array().unwrap();
                let summary = |s: &Value| {
                    json!({
                        "cwd": s["cwd"],
                        "sessionId": s["sessionId"],
                        "title": s["title"],
                        "updatedAt": s["updatedAt"]
                    })
                };
                match cursor {
                    None => {
                        let page: Vec<_> = sessions
                            .iter()
                            .filter(|s| s["sessionId"] == "hidden" || s["sessionId"] == "foreign")
                            .map(summary)
                            .collect();
                        json!({"nextCursor":"next","sessions":page})
                    }
                    Some("next") => {
                        let page: Vec<_> = sessions
                            .iter()
                            .filter(|s| s["sessionId"] == "known")
                            .map(summary)
                            .collect();
                        let has_created = sessions.iter().any(|s| s["created"] == true);
                        if has_created {
                            json!({"nextCursor":"created","sessions":page})
                        } else {
                            json!({"sessions":page})
                        }
                    }
                    Some("created") => {
                        let page: Vec<_> = sessions
                            .iter()
                            .filter(|s| s["created"] == true)
                            .map(summary)
                            .collect();
                        json!({"sessions":page})
                    }
                    Some(_) => {
                        println!(
                            "{}",
                            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"Invalid cursor"}})
                        );
                        continue;
                    }
                }
            }
            "session/load" => {
                let cwd = p["cwd"].as_str().unwrap();
                let sid = p["sessionId"].as_str().unwrap();
                ensure_state(&mut state, cwd);
                state["audit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"method":method,"sessionId":sid,"cwd":cwd}));
                save_peer_state(&state);
                let found = state["sessions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["sessionId"] == sid && s["cwd"] == cwd);
                let Some(session) = found else {
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"Session not found"}})
                    );
                    continue;
                };
                for m in session["messages"].as_array().unwrap() {
                    let kind = if m["role"] == "user" {
                        "user_message_chunk"
                    } else {
                        "agent_message_chunk"
                    };
                    update(sid, kind, m["text"].as_str().unwrap());
                }
                json!({})
            }
            "session/new" => {
                let cwd = p["cwd"].as_str().unwrap();
                ensure_state(&mut state, cwd);
                let n = state["nextCreated"].as_u64().unwrap();
                state["nextCreated"] = json!(n + 1);
                let sid = if n == 1 {
                    "fresh".to_string()
                } else {
                    format!("fresh-{n}")
                };
                state["sessions"].as_array_mut().unwrap().push(json!({
                    "sessionId": sid,
                    "cwd": cwd,
                    "title": format!("Fresh session {n}"),
                    "updatedAt": format!("2026-12-25T13:{n:02}:00Z"),
                    "created": true,
                    "messages": []
                }));
                state["audit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"method":method,"sessionId":sid,"cwd":cwd}));
                save_peer_state(&state);
                json!({"sessionId":sid})
            }
            "session/prompt" => {
                let sid = p["sessionId"].as_str().unwrap();
                let text = p["prompt"][0]["text"].as_str().unwrap();
                let req_id = p["_meta"]["dotbridge/requestId"].as_str().unwrap_or("");
                let cwd = state["cwd"].clone();
                if state.is_null() {
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"Session not found"}})
                    );
                    continue;
                }
                state["audit"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"method":method,"sessionId":sid,"requestId":req_id,"text":text}));
                let session = state["sessions"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|s| s["sessionId"] == sid && s["cwd"] == cwd);
                let Some(session) = session else {
                    save_peer_state(&state);
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"Session not found"}})
                    );
                    continue;
                };
                session["messages"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"role":"user","text":text}));
                if text == "wait" {
                    pending = Some((id, sid.to_owned()));
                    save_peer_state(&state);
                    continue;
                }
                let reply = format!("from peer: {text} [{req_id}]");
                session["messages"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"role":"agent","text":reply}));
                save_peer_state(&state);
                update(sid, "agent_message_chunk", &reply);
                for block in p["prompt"].as_array().unwrap().iter().skip(1) {
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"agent_message_chunk","content":block}}})
                    );
                }
                json!({"stopReason":"end_turn"})
            }
            "session/cancel" => {
                let sid = p["sessionId"].as_str().unwrap_or("");
                let matched = pending.as_ref().is_some_and(|(_, psid)| psid == sid);
                if !state.is_null() {
                    state["audit"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"method":method,"sessionId":sid,"matched":matched}));
                    save_peer_state(&state);
                }
                if matched {
                    id = pending.take().unwrap().0;
                    json!({"stopReason":"cancelled"})
                } else {
                    continue;
                }
            }
            _ => panic!("unexpected method {method}"),
        };
        println!("{}", json!({"jsonrpc":"2.0","id":id,"result":r}));
    }
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("peer") {
        return peer();
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(run());
}
fn tool(name: &str, a: Value) -> Value {
    json!({"name":name,"arguments":a})
}
fn assert_thread(record: &Value, late: &Value) {
    assert_eq!(record["requestId"], "k");
    assert_eq!(record["receipt"]["request_id"], late["request_id"]);
    assert_eq!(record["receipt"]["status"], "Complete");
    let messages = record["messages"].as_array().unwrap();
    let expected = [
        ("Progress", "working"),
        ("Final", "from Dot"),
        ("Final", late["text"].as_str().unwrap()),
        ("Final", "follow-up"),
    ];
    assert_eq!(messages.len(), expected.len(), "{record}");
    for (message, (kind, text)) in messages.iter().zip(expected) {
        assert_eq!(message["request_id"], late["request_id"]);
        assert_eq!(message["kind"], kind);
        assert_eq!(message["text"], text);
    }
}
async fn desktop_permissions() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path();
    std::fs::write(cwd.join(".dotway-test-workspace"), []).unwrap();
    let state = cwd.join(PEER_STATE);
    let task_dir = cwd.join("tasks");
    std::fs::create_dir(&task_dir).unwrap();
    std::fs::write(task_dir.join(".dotway-test-workspace"), []).unwrap();
    let c = open(&cwd.join("ledger"), Arc::new(Fake::default()));
    let token = login_with(&c, "%20agents:act").await;
    let call = |name: &str, args: Value| rpc(&c, &token, "tools/call", tool(name, args));
    let prompts = Arc::new(AtomicBool::new(false));
    // An ordinary ACP profile with this ID must not select the native reader.
    let custom = json!({
        "id":"hermes-desktop","workspace":cwd,"program":std::env::current_exe().unwrap(),
        "args":["peer"],"sessions":["known"],
        "agent":{"launch":true,"list":true,"load":true,"history":true,
                 "create":true,"send":true,"cancel":true}
    });
    let mut tasks = custom.clone();
    tasks["id"] = json!("studio-prompts");
    tasks["sessions"] = json!([]);
    let mut studio = tasks.clone();
    studio["id"] = json!("studio");
    studio["workspace_history"] = json!(true);
    studio["agent"]["send"] = json!(false);
    studio["agent"]["cancel"] = json!(false);
    tasks["workspace"] = json!(task_dir);
    let policy = json!({"owner":"owner","profiles":[custom,studio,tasks,
        {"id":"client-studio","workspace":cwd,"channel":"default","dot":{"send":true,"history":true}}
    ]});
    // Simulate revocation as soon as the peer has audited the first load.
    let revoke_after_load = Arc::new(AtomicBool::new(false));
    let gate = {
        let armed = revoke_after_load.clone();
        let consent = prompts.clone();
        let audit = state.clone();
        Arc::new(move || {
            if audit.exists() && armed.swap(false, SeqCst) {
                consent.store(false, SeqCst);
            }
            true
        })
    };
    let host = c
        .desktop_routes_with_permissions(
            policy.to_string().as_bytes(),
            gate,
            prompts.clone(),
            Arc::new(AtomicBool::new(false)),
            false,
        )
        .unwrap();
    assert!(rpc(&c, &token, "events/subscribe", sub()).await["result"].is_object());
    let custom = json!({"profile":"hermes-desktop"});
    let send = json!({"profile":"hermes-desktop","session":"known","request":"once","text":"ok"});
    let cancel = json!({"profile":"hermes-desktop","session":"known","request":"once"});
    let task = json!({"profile":"studio-prompts","request":"create"});
    c.set_dot_access(false);
    assert_eq!(
        call("agent_profiles", json!({})).await["result"]["structuredContent"]["profiles"],
        json!([])
    );
    assert_eq!(call("agent_list", custom.clone()).await, 401);
    assert!(host.listen("client-studio", Protocol::Mcp).is_ok());
    c.set_dot_access(true);
    assert_eq!(
        call("agent_profiles", json!({})).await["result"]["structuredContent"]["profiles"],
        json!(["hermes-desktop", "studio"])
    );
    assert!(call("agent_new", task.clone()).await["result"].is_null());
    assert!(call("agent_send", send.clone()).await["result"].is_null());
    assert_eq!(
        call("agent_cancel", cancel.clone()).await["error"]["code"],
        -32010
    );
    assert!(!state.exists());
    for name in ["agent_profile", "agent_capabilities"] {
        let info = call(name, custom.clone()).await;
        let actions = info["result"]["structuredContent"]["actions"]
            .as_array()
            .unwrap();
        assert!(actions.contains(&json!("agent_read")));
        assert!(!actions.contains(&json!("agent_send")));
        assert!(!actions.contains(&json!("agent_cancel")));
    }
    prompts.store(true, SeqCst);
    revoke_after_load.store(true, SeqCst);
    assert!(call("agent_send", send.clone()).await["result"].is_null());
    assert!(!prompts.load(SeqCst));
    assert_eq!(
        audit_count(&load_peer_state(&state), "session/prompt", None, None),
        0
    );
    let read = json!({"profile":"hermes-desktop","session":"known"});
    assert!(call("agent_read", read.clone()).await["result"].is_object());
    prompts.store(true, SeqCst);
    assert!(
        call("agent_profile", custom.clone())
            .await
            .to_string()
            .contains("agent_send")
    );
    assert!(call("agent_send", send.clone()).await["result"].is_object());
    let foreign =
        json!({"profile":"studio-prompts","session":"known","request":"foreign","text":"no"});
    assert!(call("agent_send", foreign).await["result"].is_null());
    let created = call("agent_new", task).await;
    assert_eq!(created["result"]["structuredContent"]["session"], "fresh");
    let owned = json!({"profile":"studio-prompts","session":"fresh","request":"owned","text":"ok"});
    assert!(call("agent_send", owned).await["result"].is_object());
    prompts.store(false, SeqCst);
    let mut retry = send.clone();
    retry["request"] = json!("blocked");
    assert!(call("agent_send", retry).await["result"].is_null());
    assert_eq!(call("agent_cancel", cancel).await["error"]["code"], -32010);
    for path in [state.clone(), task_dir.join(PEER_STATE)] {
        assert_eq!(
            audit_count(&load_peer_state(&path), "session/prompt", None, None),
            1
        );
    }
    assert!(call("agent_read", read.clone()).await["result"].is_object());
    prompts.store(true, SeqCst);
    // Exercise the full Dot RPC -> stdio ACP -> MCP content path. Denial must
    // not claim the request, and a duplicate must not prompt the peer twice.
    let mut share = send.clone();
    share["request"] = json!("send-files");
    share["files"] = json!([
        {"name":"chart.png","mimeType":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="},
        {"name":"raw.bin","mimeType":"application/octet-stream","data":"AAH/Ag=="}
    ]);
    assert!(call("agent_send", share.clone()).await["result"].is_null());
    c.set_file_access(true);
    let caps = call("agent_capabilities", custom.clone()).await;
    assert_eq!(caps["result"]["structuredContent"]["files"], true);
    assert_eq!(caps["result"]["structuredContent"]["images"], true);
    let answer = call("agent_send", share.clone()).await;
    let blocks = &answer["result"]["content"];
    assert_eq!(blocks[1]["type"], "image", "{answer}");
    assert_eq!(blocks[1]["data"], share["files"][0]["data"]);
    assert_eq!(blocks[2]["resource"]["blob"], share["files"][1]["data"]);
    assert!(
        !answer["result"]["structuredContent"]
            .to_string()
            .contains("AAH/Ag==")
    );
    assert!(call("agent_send", share.clone()).await["result"].is_null());
    c.set_file_access(false);
    assert_eq!(
        audit_count(
            &load_peer_state(&state),
            "session/prompt",
            None,
            Some("send-files")
        ),
        1
    );
    host.revoke("hermes-desktop").unwrap();
    assert_eq!(call("agent_read", read).await, 401);
}

async fn run() {
    desktop_permissions().await;
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path();
    std::fs::write(cwd.join(".dotway-test-workspace"), []).unwrap();
    let db = cwd.join("ledger");
    let cfg = cwd.join("routes.json");
    let state_path = cwd.join(PEER_STATE);
    let f = Arc::new(Fake::default());
    let c = open(&db, f.clone());
    let t = login_with(&c, "%20agents:act").await;
    let catalog = rpc(&c, &t, "tools/list", json!({})).await.to_string();
    for name in [
        "agent_send",
        "agent_cancel",
        "agent_new",
        "agent_list",
        "agent_session",
        "agent_read",
        "agent_search",
        "agent_semantic_search",
        "agent_find",
    ] {
        assert!(catalog.contains(name), "missing {name} before connecting");
    }
    let mut file = json!({"owner":"owner","profiles":[{
        "id":"dev","workspace":cwd,"program":std::env::current_exe().unwrap(),
        "args":["peer"],"sessions":["known","removed"],
        "agent":{"launch":true,"list":true,"load":true,"history":true,
                 "create":true,"send":true,"cancel":true},
        "dot":{"list":true,"send":true,"history":true,"create":true,"load":true},
        "channel":"default"
    }]});
    let mut limited = file["profiles"][0].clone();
    limited["id"] = json!("limited");
    limited["agent"]["history"] = json!(false);
    limited["dot"] = json!({});
    file["profiles"].as_array_mut().unwrap().push(limited);
    std::fs::write(&cfg, file.to_string()).unwrap();
    let host = c.routes(&cfg).unwrap();
    assert!(host.listen("limited", Protocol::Mcp).is_err());
    assert!(
        rpc(&c, &t, "tools/list", json!({}))
            .await
            .to_string()
            .contains("agent_send")
    );
    let call = |name: &str, a: Value| rpc(&c, &t, "tools/call", tool(name, a));
    let denied_limited = call("agent_read", json!({"profile":"limited","session":"known"})).await;
    assert_eq!(denied_limited["error"]["code"], -32010, "{denied_limited}");
    assert_eq!(
        denied_limited["error"]["message"],
        "Access to this agent operation or session is not allowed."
    );
    for name in ["agent_search", "agent_semantic_search"] {
        let denied = call(name, json!({"profile":"limited","query":"past"})).await;
        assert_eq!(denied["error"]["code"], -32010, "{name}: {denied}");
        assert!(denied.get("result").is_none(), "{name}: {denied}");
    }
    let denied_send = call(
        "agent_send",
        json!({"profile":"limited","session":"known","request":"deny-send","text":"not sent"}),
    )
    .await;
    assert_eq!(denied_send["error"]["code"], -32010);
    assert!(!state_path.exists(), "limited profile must not spawn peer");
    assert_eq!(
        call("agent_list", json!({"profile":"dev","program":"ignored"})).await["error"]["code"],
        -32602
    );
    let list = tool("agent_list", json!({"profile":"dev"}));
    assert_eq!(
        rpc(&c, &login(&c).await, "tools/call", list.clone()).await,
        401
    );
    c.set_dot_access(false);
    assert_eq!(
        catalog,
        rpc(&c, &t, "tools/list", json!({})).await.to_string()
    );
    assert_eq!(
        call(
            "agent_send",
            json!({"profile":"dev","session":"known","request":"disabled","text":"no"})
        )
        .await,
        401
    );
    assert!(!state_path.exists());
    assert_eq!(rpc(&c, &t, "tools/call", list.clone()).await, 401);
    c.set_dot_access(true);
    // The limited profile can list but cannot read history. Known is on page two.
    let metadata = call(
        "agent_session",
        json!({"profile":"limited","session":"known"}),
    )
    .await;
    let row = &metadata["result"]["structuredContent"];
    assert_eq!(row["sessionId"], "known", "{metadata}");
    assert_eq!(row["title"], "Test project", "{metadata}");
    assert!(!metadata.to_string().contains("past alpha"), "{metadata}");
    // Removed is approved but absent from the peer's listing.
    for bad in ["missing", "hidden", "foreign", "removed"] {
        let denied = call("agent_session", json!({"profile":"limited","session":bad})).await;
        assert_eq!(denied["error"]["code"], -32010, "metadata {bad}: {denied}");
        assert!(denied.get("result").is_none(), "metadata {bad}: {denied}");
    }
    let state = load_peer_state(&state_path);
    let listed = audit_count(&state, "session/list", None, None);
    assert!(listed >= 2);
    assert_eq!(listed, state["audit"].as_array().unwrap().len());
    let r = rpc(&c, &t, "tools/call", list.clone()).await;
    assert_eq!(session_ids(&r), vec!["known"], "{r}");
    assert!(
        !r.to_string().contains("hidden") && !r.to_string().contains("foreign"),
        "{r}"
    );
    for bad in ["hidden", "foreign", "missing"] {
        let r = call("agent_read", json!({"profile":"dev","session":bad})).await;
        assert_eq!(r["error"]["code"], -32010, "read {bad}: {r}");
        for name in ["agent_search", "agent_semantic_search"] {
            let args = json!({"profile":"dev","session":bad,"query":"past"});
            let s = call(name, args).await;
            assert_eq!(s["error"]["code"], -32010, "{name} {bad}: {s}");
            assert!(s.get("result").is_none(), "{name} {bad}: {s}");
        }
        let p = call(
            "agent_send",
            json!({"profile":"dev","session":bad,"request":"deny-send","text":"nope"}),
        )
        .await;
        assert_eq!(p["error"]["code"], -32010, "send {bad}: {p}");
        let k = call(
            "agent_cancel",
            json!({"profile":"dev","session":bad,"request":"deny-send"}),
        )
        .await;
        assert_eq!(k["error"]["code"], -32010, "cancel {bad}: {k}");
    }
    let known_read = call("agent_read", json!({"profile":"dev","session":"known"})).await;
    assert_eq!(
        chunk_texts(&known_read),
        vec!["user past note", "past alpha"],
        "{known_read}"
    );
    let found = call("agent_find", json!({"profile":"dev","query":"PROJECT"})).await;
    assert_eq!(session_ids(&found), vec!["known"], "{found}");
    assert!(
        found.to_string().contains("Test project")
            && !found.to_string().contains("hidden")
            && !found.to_string().contains("foreign"),
        "{found}"
    );
    for q in ["hidden", "foreign"] {
        let empty = call("agent_find", json!({"profile":"dev","query":q})).await;
        assert!(session_ids(&empty).is_empty(), "find {q}: {empty}");
    }
    assert_eq!(
        call("agent_find", json!({"profile":"dev","query":"   "})).await["error"]["code"],
        -32602
    );
    let info = call("agent_profile", json!({"profile":"dev"}))
        .await
        .to_string();
    assert!(
        info.contains("agent_search")
            && info.contains("agent_semantic_search")
            && !info.contains("program"),
        "{info}"
    );
    for (session, q, expected) in [
        ("known", "PAst", vec![0, 1]),
        ("known", "ALPHA", vec![1]),
        ("known", "USER PAST", vec![0]),
        ("known", "nonexistent", vec![]),
    ] {
        let r = call(
            "agent_search",
            json!({"profile":"dev","session":session,"query":q}),
        )
        .await;
        let indices: Vec<u64> = r["result"]["structuredContent"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["index"].as_u64().unwrap())
            .collect();
        assert_eq!(indices, expected, "search {session}/{q}: {r}");
        assert_eq!(r["result"]["structuredContent"]["more"], false, "{r}");
    }
    assert_eq!(
        call(
            "agent_search",
            json!({"profile":"dev","session":"known","query":"  "}),
        )
        .await["error"]["code"],
        -32602
    );
    let create = json!({"profile":"dev","request":"new"});
    let created = call("agent_new", create.clone()).await;
    assert_eq!(
        created["result"]["structuredContent"]["session"], "fresh",
        "{created}"
    );
    let after_new = rpc(&c, &t, "tools/call", list.clone()).await;
    assert_eq!(
        session_ids(&after_new),
        vec!["known", "fresh"],
        "{after_new}"
    );
    assert!(
        !after_new.to_string().contains("hidden") && !after_new.to_string().contains("foreign"),
        "{after_new}"
    );
    let found_fresh = call("agent_find", json!({"profile":"dev","query":"FRESH"})).await;
    assert_eq!(session_ids(&found_fresh), vec!["fresh"], "{found_fresh}");
    assert!(
        found_fresh.to_string().contains("Fresh session 1"),
        "{found_fresh}"
    );
    let dup_new = call("agent_new", create.clone()).await;
    assert_eq!(dup_new["error"]["code"], -32000, "dup new: {dup_new}");
    assert_eq!(
        session_ids(&rpc(&c, &t, "tools/call", list.clone()).await),
        vec!["known", "fresh"]
    );
    assert!(
        chunk_texts(&call("agent_read", json!({"profile":"dev","session":"fresh"})).await)
            .is_empty()
    );
    let send = json!({"profile":"dev","session":"known","request":"once","text":"hello"});
    let sent = call("agent_send", send.clone()).await;
    assert_eq!(
        sent["result"]["structuredContent"]["stopReason"], "end_turn",
        "{sent}"
    );
    assert_eq!(
        chunk_texts(&sent),
        vec!["from peer: hello [once]"],
        "{sent}"
    );
    let dup_send = call("agent_send", send.clone()).await;
    assert_eq!(dup_send["error"]["code"], -32000, "dup send: {dup_send}");
    let dup_send_mut = call(
        "agent_send",
        json!({"profile":"dev","session":"known","request":"once","text":"mutated"}),
    )
    .await;
    assert_eq!(
        dup_send_mut["error"]["code"], -32000,
        "dup mutated send: {dup_send_mut}"
    );
    assert!(
        !call("agent_read", json!({"profile":"dev","session":"known"}))
            .await
            .to_string()
            .contains("mutated")
    );
    let fresh_send =
        json!({"profile":"dev","session":"fresh","request":"fresh-once","text":"hello fresh"});
    let fresh_sent = call("agent_send", fresh_send.clone()).await;
    assert_eq!(
        chunk_texts(&fresh_sent),
        vec!["from peer: hello fresh [fresh-once]"],
        "{fresh_sent}"
    );
    let fresh_read = call("agent_read", json!({"profile":"dev","session":"fresh"})).await;
    assert_eq!(
        chunk_texts(&fresh_read),
        vec!["hello fresh", "from peer: hello fresh [fresh-once]"],
        "{fresh_read}"
    );
    let fresh_search = call(
        "agent_search",
        json!({"profile":"dev","session":"fresh","query":"HELLO FRESH"}),
    )
    .await;
    assert_eq!(
        fresh_search["result"]["structuredContent"]["hits"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "{fresh_search}"
    );
    assert_eq!(
        call("agent_send", fresh_send.clone()).await["error"]["code"],
        -32000
    );
    // Both the configured and newly created sessions contain "hello".
    // Omitting session must search both, without loading unapproved or stale IDs.
    for name in ["agent_search", "agent_semantic_search"] {
        let r = call(name, json!({"profile":"dev","query":"hello"})).await;
        let matches = r["result"]["structuredContent"]["matches"]
            .as_array()
            .unwrap_or_else(|| panic!("{name}: {r}"));
        for (id, text) in [("known", "hello"), ("fresh", "hello fresh")] {
            assert!(
                matches
                    .iter()
                    .any(|m| m["sessionId"] == id && m["text"] == text),
                "{name} missing {id}: {r}"
            );
        }
        assert!(
            matches.iter().all(|m| {
                (m["sessionId"] == "known" || m["sessionId"] == "fresh") && m["text"].is_string()
            }),
            "{name}: {r}"
        );
        if name == "agent_search" {
            assert_eq!(matches.len(), 4, "{r}");
        }
    }
    let scoped = call(
        "agent_semantic_search",
        json!({"profile":"dev","session":"fresh","query":"hello"}),
    )
    .await;
    let matches = scoped["result"]["structuredContent"]["matches"]
        .as_array()
        .unwrap_or_else(|| panic!("{scoped}"));
    assert!(
        matches.iter().any(|m| m["text"] == "hello fresh"),
        "{scoped}"
    );
    assert!(
        matches.iter().all(|m| m["sessionId"] == "fresh"),
        "{scoped}"
    );
    let cross_session = call(
        "agent_send",
        json!({"profile":"dev","session":"fresh","request":"once","text":"scoped per session"}),
    )
    .await;
    assert_eq!(
        chunk_texts(&cross_session),
        vec!["from peer: scoped per session [once]"],
        "{cross_session}"
    );
    let created2 = call("agent_new", json!({"profile":"dev","request":"new-2"})).await;
    assert_eq!(
        created2["result"]["structuredContent"]["session"], "fresh-2",
        "{created2}"
    );
    assert_eq!(
        session_ids(&rpc(&c, &t, "tools/call", list.clone()).await),
        vec!["known", "fresh", "fresh-2"]
    );
    let (r, (wrong_req, wrong_sess, k)) = tokio::join!(
        call(
            "agent_send",
            json!({"profile":"dev","session":"known","request":"slow","text":"wait"})
        ),
        async {
            let mut arrived = false;
            for _ in 0..200 {
                if state_path.exists()
                    && audit_count(
                        &load_peer_state(&state_path),
                        "session/prompt",
                        Some("known"),
                        Some("slow"),
                    ) == 1
                {
                    arrived = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(arrived, "slow prompt never reached peer");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let wrong_req = call(
                "agent_cancel",
                json!({"profile":"dev","session":"known","request":"wrong"}),
            )
            .await;
            let wrong_sess = call(
                "agent_cancel",
                json!({"profile":"dev","session":"fresh","request":"slow"}),
            )
            .await;
            let k = call(
                "agent_cancel",
                json!({"profile":"dev","session":"known","request":"slow"}),
            )
            .await;
            (wrong_req, wrong_sess, k)
        }
    );
    assert_eq!(wrong_req["error"]["code"], -32000, "{wrong_req}");
    assert_eq!(wrong_sess["error"]["code"], -32000, "{wrong_sess}");
    assert_eq!(
        k["result"]["structuredContent"]["cancellationRequested"], true,
        "{k}"
    );
    assert_eq!(
        r["result"]["structuredContent"]["stopReason"], "cancelled",
        "{r}"
    );
    assert!(chunk_texts(&r).is_empty(), "{r}");
    assert_eq!(
        call(
            "agent_cancel",
            json!({"profile":"dev","session":"known","request":"slow"}),
        )
        .await["error"]["code"],
        -32000
    );
    assert_eq!(
        call(
            "agent_send",
            json!({"profile":"dev","session":"known","request":"slow","text":"wait"}),
        )
        .await["error"]["code"],
        -32000
    );
    let recovered = call(
        "agent_send",
        json!({"profile":"dev","session":"known","request":"after-cancel","text":"recovered"}),
    )
    .await;
    assert_eq!(
        recovered["result"]["structuredContent"]["stopReason"], "end_turn",
        "{recovered}"
    );
    assert_eq!(
        chunk_texts(&recovered),
        vec!["from peer: recovered [after-cancel]"],
        "{recovered}"
    );
    let known_after = call("agent_read", json!({"profile":"dev","session":"known"})).await;
    let known_chunks = chunk_texts(&known_after);
    assert!(
        known_chunks.iter().any(|s| s == "wait")
            && known_chunks
                .iter()
                .any(|s| s == "from peer: recovered [after-cancel]")
            && !known_chunks.iter().any(|s| s.contains("from peer: wait")),
        "{known_after}"
    );
    rpc(&c, &t, "events/subscribe", sub()).await;
    let mut acp_id = Value::Null;
    let mut late_replies = Vec::new();
    for mode in [Protocol::Mcp, Protocol::Acp] {
        c.set_file_access(matches!(mode, Protocol::Acp));
        let ipc = host.listen("dev", mode).unwrap();
        let file = cwd.join("ticket");
        let mut wrong: Value = serde_json::from_slice(ipc.ticket()).unwrap();
        wrong["key"] = json!(vec![0; 32]);
        assert!(stdio(wrong.to_string().as_bytes()).is_err());
        std::fs::write(&file, ipc.ticket()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_dotway-stdio"))
            .arg(&file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut write = |id: i32, m: &str, p: Value| {
            let mut v = json!({"jsonrpc":"2.0","id":id,"method":m,"params":p});
            if id == 0 {
                v.as_object_mut().unwrap().remove("id");
            }
            writeln!(input, "{v}").unwrap()
        };
        let mut read = || serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap();
        let mcp = matches!(mode, Protocol::Mcp);
        write(
            1,
            "initialize",
            if mcp {
                json!({"protocolVersion":"2025-06-18"})
            } else {
                json!({"protocolVersion":1})
            },
        );
        assert!(read()["result"].is_object());
        let before = f.0.lock().unwrap().len();
        let msg = tool("message_dot", json!({"requestId":"k","text":"hi"}));
        if mcp {
            write(0, "notifications/initialized", json!({}));
            write(3, "tools/call", msg.clone());
        } else {
            write(2, "session/new", json!({"cwd":cwd,"mcpServers":[]}));
            let s = read()["result"]["sessionId"].clone();
            acp_id = s.clone();
            write(
                8,
                "session/prompt",
                json!({"sessionId":"stale","prompt":[{"type":"text","text":"not sent"}]}),
            );
            assert!(read()["error"].is_object());
            write(
                3,
                "session/prompt",
                // Reuse the MCP request key in a different session of the same profile.
                json!({"sessionId":s,"_meta":{"dotbridge/requestId":"k"},"prompt":[
                    {"type":"text","text":"hi"},
                    {"type":"resource","resource":{"uri":"dotway://share/report.bin","mimeType":"application/octet-stream","blob":"AAH/Ag=="}}
                ]}),
            );
        }
        let mut id = Value::Null;
        for _ in 0..100 {
            if let Some(v) = f.0.lock().unwrap().get(before) {
                id = v["data"]["request_id"].clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await
        }
        assert!(id.is_string());
        let health = c.health().unwrap();
        assert_eq!(health.total, if mcp { 1 } else { 2 });
        assert_eq!(health.completed, if mcp { 0 } else { 1 });
        call(
            "send_to_app",
            json!({"text":"unrelated","idempotency_key":"p"}),
        )
        .await;
        call(
            "report_progress",
            json!({"request_id":id,"text":"working","idempotency_key":"p"}),
        )
        .await;
        if mcp {
            let missing = Command::new(env!("CARGO_BIN_EXE_dotway-stdio"))
                .arg(&file)
                .args(["--wait", "missing-test"])
                .output()
                .unwrap();
            assert!(!missing.status.success());
            assert!(missing.stdout.is_empty());
            assert!(String::from_utf8_lossy(&missing.stderr).contains("No matching request"));
            assert_eq!(f.0.lock().unwrap().len(), before + 1);
        }
        let mut watcher = if mcp {
            Some(
                Command::new(env!("CARGO_BIN_EXE_dotway-stdio"))
                    .arg(&file)
                    .args(["--wait", "k"])
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            )
        } else {
            None
        };
        if let Some(w) = watcher.as_mut() {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(w.try_wait().unwrap().is_none());
        }
        let mut final_args = json!({"request_id":id,"text":"from Dot"});
        if !mcp {
            let forward = json!({"profile":"dev","session":"known","request":"forward-once","text":"review","app_request_id":id});
            c.set_file_access(false);
            assert!(call("agent_send", forward.clone()).await["result"].is_null());
            c.set_file_access(true);
            let forwarded = call("agent_send", forward).await;
            assert_eq!(
                forwarded["result"]["content"][1]["resource"]["blob"], "AAH/Ag==",
                "{forwarded}"
            );
            final_args["return_files"] = json!([0]);
        }
        let accepted = call("reply_to_app", final_args).await;
        assert!(accepted["result"].is_object(), "{accepted}");
        if let Some(w) = watcher {
            let out = w.wait_with_output().unwrap();
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8(out.stdout).unwrap().trim(),
                "Dot replied. Read bridge_receipt for requestId k."
            );
        }
        let r = read();
        assert!(r.to_string().contains("from Dot"), "{r}");
        if !mcp {
            let attachment = read();
            assert_eq!(
                attachment["params"]["update"]["content"]["resource"]["blob"], "AAH/Ag==",
                "{attachment}"
            );
            assert_eq!(read()["result"]["stopReason"], "end_turn");
        }
        for _ in 0..100 {
            if c.health().unwrap().completed == if mcp { 1 } else { 2 } {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(c.health().unwrap().stage, 4);
        assert_eq!(c.health().unwrap().completed, if mcp { 1 } else { 2 });
        // An old client knows only the original request ID, even after the turn ended.
        let text = if mcp { "MCP result" } else { "ACP result" };
        let late = json!({"request_id":id,"text":text});
        let keyed = json!({"request_id":id,"text":"follow-up","followup_key":"extra"});
        for args in [&late, &late, &keyed, &keyed] {
            let result = call("reply_to_app", args.clone()).await;
            assert_eq!(
                result["result"]["structuredContent"]["accepted"], true,
                "{result}"
            );
        }
        if mcp {
            let reopen = tool("bridge_reopen", json!({"requestId":"k"}));
            write(
                9,
                "tools/call",
                tool("bridge_reopen", json!({"requestId":id})),
            );
            assert!(read()["error"].is_object());
            for n in [10, 11] {
                write(n, "tools/call", reopen.clone());
                let result = read();
                let data = &result["result"]["structuredContent"];
                assert_eq!(data["requestId"], "k", "{result}");
                assert_eq!(data["receipt"]["request_id"], id);
                assert_eq!(data["reopened"], true);
            }
            let list = call("list_requests", json!({"query":"HI","limit":1})).await;
            let row = &list["result"]["structuredContent"]["requests"][0];
            assert_eq!(row["request_id"], id, "{list}");
            assert_eq!(row["preview"], "hi");
            assert_eq!(row["reopened"], true);
            write(
                12,
                "tools/call",
                tool("bridge_search", json!({"query":"MCP result"})),
            );
            let search = read();
            let found = &search["result"]["structuredContent"]["records"][0];
            assert_eq!(found["reopened"], true, "{search}");
            assert_thread(found, &late);
            write(
                7,
                "tools/call",
                tool("bridge_receipt", json!({"requestId":"k"})),
            );
            assert_thread(&read()["result"]["structuredContent"]["record"], &late);
            write(4, "tools/call", msg);
            assert!(read()["error"].is_object());
            write(5, "tools/call", tool("bridge_history", json!({"limit":10})));
            let history = read();
            assert_thread(&history["result"]["structuredContent"]["records"][0], &late);
            host.pause(true).unwrap();
            write(13, "tools/call", reopen);
            assert!(read()["error"].is_object());
            write(
                6,
                "tools/call",
                tool("message_dot", json!({"requestId":"blocked","text":"hi"})),
            );
            assert!(read()["error"].is_object());
            host.pause(false).unwrap();
        } else {
            write(
                4,
                "_dotbridge/receipt",
                json!({"sessionId":acp_id,"requestId":"k"}),
            );
            let receipt = read();
            let record =
                serde_json::from_str(receipt["result"]["record"].as_str().unwrap()).unwrap();
            assert_thread(&record, &late);
        }
        late_replies.push(late);
        assert_eq!(f.0.lock().unwrap().len(), before + 1);
        if mcp {
            // The client keeps stdin open between calls. Don't leave it advertising stale tools.
            drop(ipc);
            for _ in 0..60 {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let stopped = child.try_wait().unwrap();
            drop(input);
            child.wait().unwrap();
            assert!(
                stopped.is_some_and(|status| !status.success()),
                "idle helper stayed connected after listener shutdown"
            );
        } else {
            drop(input);
            assert!(child.wait().unwrap().success());
        }
    }
    host.pause(true).unwrap();
    drop(host);
    let restarted = open(&db, f.clone());
    assert_eq!(restarted.health().unwrap().completed, 2);
    let h = restarted.routes(&cfg).unwrap();
    assert!(h.listen("dev", Protocol::Mcp).is_err());
    h.pause(false).unwrap();
    let before = f.0.lock().unwrap().len();
    // Retry the earlier unkeyed answers after an intervening reply and restart.
    for late in &late_replies {
        let result = rpc(
            &restarted,
            &t,
            "tools/call",
            tool("reply_to_app", late.clone()),
        )
        .await;
        assert_eq!(
            result["result"]["structuredContent"]["accepted"], true,
            "{result}"
        );
    }
    let retry = |mode, requests: Vec<Value>| {
        let ipc = h.listen("dev", mode).unwrap();
        let file = cwd.join("retry-ticket");
        std::fs::write(&file, ipc.ticket()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_dotway-stdio"))
            .arg(&file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        for mut request in requests {
            request["jsonrpc"] = json!("2.0");
            writeln!(input, "{request}").unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let r = retry(
        Protocol::Mcp,
        vec![
            json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
            json!({"method":"notifications/initialized"}),
            json!({"id":2,"method":"tools/call","params":tool("bridge_receipt",json!({"requestId":"k"}))}),
            json!({"id":3,"method":"tools/call","params":tool("message_dot",json!({"requestId":"k","text":"hi"}))}),
        ],
    );
    assert!(
        r.contains("Complete")
            && r.contains("working")
            && !r.contains("unrelated")
            && !r.contains("ACP result")
            && r.contains("already claimed"),
        "{r}"
    );
    let receipt = r
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == 2)
        .unwrap();
    assert_thread(
        &receipt["result"]["structuredContent"]["record"],
        &late_replies[0],
    );
    assert_eq!(
        receipt["result"]["structuredContent"]["record"]["reopened"],
        true
    );
    let text = receipt["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        receipt["result"]["structuredContent"]["record"],
        serde_json::from_str::<Value>(text).unwrap()
    );
    let resume = vec![
        json!({"id":1,"method":"initialize","params":{"protocolVersion":1}}),
        json!({"id":2,"method":"_dotbridge/resume","params":{"sessionId":acp_id,"cwd":cwd}}),
        json!({"id":3,"method":"_dotbridge/history","params":{"sessionId":acp_id,"limit":5}}),
    ];
    let standard = vec![
        resume[0].clone(),
        json!({"id":11,"method":"session/list","params":{"cwd":cwd}}),
        json!({"id":12,"method":"session/load","params":{"sessionId":acp_id,"cwd":cwd,"mcpServers":[]}}),
    ];
    let replay = || {
        retry(Protocol::Acp, standard.clone())
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect::<Vec<_>>()
    };
    for invalid in [
        json!({"id":11,"method":"session/list","params":{"cwd":cwd.join("other")}}),
        json!({"id":12,"method":"session/load","params":{"sessionId":acp_id,"cwd":cwd,"mcpServers":[{}]}}),
        json!({"id":13,"method":"session/load","params":{"sessionId":acp_id,"cwd":cwd.join("other"),"mcpServers":[]}}),
    ] {
        let result = retry(Protocol::Acp, vec![standard[0].clone(), invalid]);
        assert!(
            result.contains("\"error\"") && !result.contains("session/update"),
            "{result}"
        );
    }
    let frames = replay();
    assert_eq!(
        frames[0]["result"]["agentCapabilities"]["loadSession"],
        true
    );
    assert!(frames[0]["result"]["agentCapabilities"]["sessionCapabilities"]["list"].is_object());
    assert_eq!(
        frames[1]["result"]["sessions"],
        json!([{"sessionId":acp_id,"cwd":cwd}])
    );
    for (i, role, text) in [
        (2, "user_message_chunk", "hi"),
        (
            3,
            "agent_message_chunk",
            "from Dot\n\nACP result\n\nfollow-up",
        ),
    ] {
        assert_eq!(frames[i]["method"], "session/update");
        assert_eq!(frames[i]["params"]["sessionId"], acp_id);
        assert_eq!(frames[i]["params"]["update"]["sessionUpdate"], role);
        assert_eq!(frames[i]["params"]["update"]["content"]["text"], text);
    }
    assert_eq!(frames.len(), 5);
    assert_eq!(frames[4]["id"], 12);
    assert_eq!(frames[4]["result"], json!({}));
    let r = retry(Protocol::Acp, resume.clone());
    assert!(
        r.contains("Complete")
            && r.contains("ACP result")
            && !r.contains("MCP result")
            && !r.contains("unrelated"),
        "{r}"
    );
    restarted
        .close_session(&Session {
            owner: "owner".into(),
            agent: "dev".into(),
            session: acp_id.as_str().unwrap().into(),
        })
        .unwrap();
    let closed = replay();
    assert_eq!(closed[1]["result"]["sessions"], json!([]));
    assert!(closed[2]["error"].is_object());
    assert!(!retry(Protocol::Acp, resume).contains("Complete"));
    assert_eq!(f.0.lock().unwrap().len(), before);
    let cold_send = rpc(
        &restarted,
        &t,
        "tools/call",
        tool(
            "agent_send",
            json!({"profile":"dev","session":"known","request":"cold","text":"resume"}),
        ),
    )
    .await;
    assert_eq!(
        cold_send["result"]["structuredContent"]["chunks"],
        json!(["from peer: resume [cold]"]),
        "{cold_send}"
    );
    let restarted_list = rpc(&restarted, &t, "tools/call", list.clone()).await;
    assert_eq!(
        session_ids(&restarted_list),
        vec!["known", "fresh", "fresh-2"],
        "{restarted_list}"
    );
    assert!(
        !restarted_list.to_string().contains("hidden")
            && !restarted_list.to_string().contains("foreign"),
        "{restarted_list}"
    );
    let before_load = rpc(
        &restarted,
        &t,
        "tools/call",
        tool(
            "agent_send",
            json!({"profile":"dev","session":"fresh","request":"before-load","text":"resume"}),
        ),
    )
    .await;
    assert_eq!(
        before_load["result"]["structuredContent"]["chunks"],
        json!(["from peer: resume [before-load]"]),
        "{before_load}"
    );
    let restarted_known = rpc(
        &restarted,
        &t,
        "tools/call",
        tool("agent_read", json!({"profile":"dev","session":"known"})),
    )
    .await;
    assert!(restarted_known["result"].is_object(), "{restarted_known}");
    let restarted_fresh = rpc(
        &restarted,
        &t,
        "tools/call",
        tool("agent_read", json!({"profile":"dev","session":"fresh"})),
    )
    .await;
    assert_eq!(
        chunk_texts(&restarted_fresh),
        vec![
            "hello fresh",
            "from peer: hello fresh [fresh-once]",
            "scoped per session",
            "from peer: scoped per session [once]",
            "resume",
            "from peer: resume [before-load]",
        ],
        "{restarted_fresh}"
    );
    for (n, a) in [
        ("agent_new", create),
        ("agent_send", send),
        ("agent_send", fresh_send),
    ] {
        let dup = rpc(&restarted, &t, "tools/call", tool(n, a)).await;
        assert_eq!(dup["error"]["code"], -32000, "post-restart {n}: {dup}");
    }
    let failed_resume=rpc(&restarted,&t,"tools/call",tool("agent_send",json!({"profile":"dev","session":"removed","request":"no-replay","text":"must not send"}))).await;
    assert_eq!(failed_resume["error"]["code"], -32017, "{failed_resume}");
    assert!(!failed_resume.to_string().contains("Session not found"));
    let final_audit = load_peer_state(&state_path);
    assert_eq!(
        audit_count(&final_audit, "session/load", Some("removed"), None),
        1
    );
    for bad in ["hidden", "foreign", "missing"] {
        assert_eq!(
            audit_count(&final_audit, "session/load", Some(bad), None),
            0,
            "unexpected load for {bad}: {final_audit}"
        );
        assert_eq!(
            audit_count(&final_audit, "session/prompt", Some(bad), None),
            0,
            "unexpected prompt for {bad}: {final_audit}"
        );
    }
    for blocked_req in ["deny-send", "no-replay"] {
        assert_eq!(
            audit_count(&final_audit, "session/prompt", None, Some(blocked_req)),
            0,
            "unexpected prompt for {blocked_req}: {final_audit}"
        );
    }
    assert_eq!(
        audit_count(&final_audit, "session/new", None, None),
        2,
        "{final_audit}"
    );
    for (sid, req) in [
        ("known", "cold"),
        ("fresh", "before-load"),
        ("known", "once"),
        ("known", "slow"),
        ("known", "after-cancel"),
        ("fresh", "fresh-once"),
        ("fresh", "once"),
    ] {
        assert_eq!(
            audit_count(&final_audit, "session/prompt", Some(sid), Some(req)),
            1,
            "expected exactly one prompt for {sid}/{req}: {final_audit}"
        );
    }
    let matched_cancels = final_audit["audit"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["method"] == "session/cancel" && e["sessionId"] == "known" && e["matched"] == true
        })
        .count();
    assert_eq!(matched_cancels, 1, "{final_audit}");
    h.revoke("dev").unwrap();
    let revoked = rpc(
        &restarted,
        &t,
        "tools/call",
        tool(
            "reopen_request",
            json!({"request_id":late_replies[0]["request_id"]}),
        ),
    )
    .await;
    assert!(revoked["error"].is_object(), "{revoked}");
    let hidden = rpc(
        &restarted,
        &t,
        "tools/call",
        tool("list_requests", json!({})),
    )
    .await;
    assert_eq!(hidden["result"]["structuredContent"]["requests"], json!([]));
    drop(h);
    assert_eq!(restarted.health().unwrap().completed, 2);
    let h = restarted.routes(&cfg).unwrap();
    assert!(h.listen("dev", Protocol::Mcp).is_err());
    assert_eq!(rpc(&restarted, &t, "tools/call", list.clone()).await, 401);
    drop(h);
    file["profiles"][0]["channel"] = json!("different");
    std::fs::write(&cfg, file.to_string()).unwrap();
    assert!(matches!(restarted.routes(&cfg), Err(Error::Conflict)));
    assert_eq!(
        rpc(&restarted, &t, "tools/call", list).await["error"]["code"],
        -32019
    );
}
