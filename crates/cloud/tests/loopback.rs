//! Test-only Dot stand-in. No socket, OS credentials, remote endpoint or real history.
#[allow(dead_code)]
mod common;
use common::*;
use std::io::BufRead;

fn peer() {
    let boundary_fixture = std::env::args().nth(2).as_deref() == Some("boundary");
    let mut rows = vec![(
        "atlas".to_string(),
        "Atlas notes",
        format!("orchid {}", rand::random::<u32>()),
    )];
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let p = &q["params"];
        let result = match q["method"].as_str().unwrap() {
            "initialize" => {
                json!({"protocolVersion":1,"agentCapabilities":{"loadSession":true,"sessionCapabilities":{"list":{}}}})
            }
            "session/list" => {
                let mut list: Vec<_> = rows
                    .iter()
                    .map(|(id, title, _)| json!({"sessionId":id,"title":title,"cwd":p["cwd"]}))
                    .collect();
                list.push(json!({"sessionId":"outside","cwd":std::env::current_dir().unwrap().join("other")}));
                json!({"sessions":list})
            }
            "session/new" => {
                let id = format!("new-{}", rand::random::<u64>());
                rows.push((id.clone(), "Untitled", String::new()));
                json!({"sessionId":id})
            }
            "session/load" => {
                let row = rows.iter().find(|r| p["sessionId"] == r.0).unwrap();
                let mut chunks = Vec::new();
                if !row.2.is_empty() {
                    chunks.push(row.2.clone());
                    if boundary_fixture {
                        chunks.extend((1..=20).map(|i| format!("orchid batch {i}")));
                    }
                }
                for chunk in chunks {
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":row.0,"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":chunk}}}})
                    );
                }
                json!({})
            }
            "session/prompt" => {
                assert!(p["sessionId"].as_str().unwrap().starts_with("new-"));
                json!({"stopReason":"end_turn"})
            }
            _ => panic!("unexpected ACP operation"),
        };
        println!("{}", json!({"jsonrpc":"2.0","id":q["id"],"result":result}));
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() {
    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("peer") {
        return peer();
    }
    let tmp = tempfile::tempdir().unwrap();
    let c = open(&tmp.path().join("ledger"), Arc::new(Fake::default()));
    let token = login_with(&c, "%20agents:act").await;
    let mut args = vec!["peer"];
    if mode.as_deref() != Some("stdio") {
        args.push("boundary");
    }
    let mut cfg = json!({"owner":"owner","profiles":[{"id":"sandbox","program":std::env::current_exe().unwrap(),"args":args,"workspace":tmp.path(),"workspace_history":true,"agent":{"launch":true,"list":true,"create":true,"history":true,"load":true}}]});
    if mode.as_deref() != Some("stdio") {
        let mut prompts = cfg["profiles"][0].clone();
        prompts["id"] = json!("hermes-prompts");
        prompts["workspace_history"] = json!(false);
        prompts["agent"]["send"] = json!(true);
        prompts["agent"]["cancel"] = json!(true);
        cfg["profiles"].as_array_mut().unwrap().push(prompts);
    }
    let chats = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let native = mode.as_deref() == Some("fixture-hermes");
    if native {
        let python = std::env::var("DOTWAY_FIXTURE_PYTHON").unwrap();
        let root = std::path::PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
        assert!(root.join(".dotway-isolated-test").is_file());
        for key in ["LOCALAPPDATA", "APPDATA", "HOME"] {
            assert!(std::path::PathBuf::from(std::env::var_os(key).unwrap()).starts_with(&root));
        }
        cfg["profiles"].as_array_mut().unwrap().push(json!({"id":"hermes-desktop","workspace":tmp.path(),"program":python,"workspace_history":true,"agent":{"launch":true,"list":true,"load":true,"history":true}}));
    }
    let consent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let posts = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _host = c
        .desktop_routes_with_posts(
            cfg.to_string().as_bytes(),
            Arc::new(|| true),
            consent.clone(),
            chats.clone(),
            native,
            posts.clone(),
        )
        .unwrap();
    let call = |name: &str, args: Value| {
        rpc(
            &c,
            &token,
            "tools/call",
            json!({"name":name,"arguments":args}),
        )
    };
    let profile = json!({"profile":"sandbox"});
    let init = rpc(
        &c,
        &token,
        "initialize",
        json!({"protocolVersion":"2025-06-18"}),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(call("agent_list", profile.clone()).await["result"].is_null());
    assert!(rpc(&c, &token, "events/subscribe", sub()).await["result"].is_object());
    c.set_dot_access(false);
    let off = call("agent_profiles", json!({})).await;
    let status = &off["result"]["structuredContent"];
    assert_eq!(status["profiles"], json!([]));
    assert_eq!(status["status"], "access_off");
    assert!(status["nextStep"].is_string());
    c.set_dot_access(true);
    let caps = call("agent_capabilities", profile.clone()).await;
    let facts = &caps["result"]["structuredContent"];
    assert_eq!(facts["protocol"], "acp");
    assert_eq!(facts["sessionList"], true);
    assert_eq!(facts["sessionLoad"], true);
    assert!(
        call("agent_capabilities", json!({"profile":"hermes-prompts"})).await["result"].is_null()
    );
    if native {
        use std::sync::atomic::Ordering::SeqCst;
        let p = json!({"profile":"hermes-desktop"});
        assert!(call("agent_list", p.clone()).await["result"].is_null());
        assert_eq!(
            call("agent_profiles", json!({})).await["result"]["structuredContent"]["hermesDesktop"]
                ["status"],
            "permission_off"
        );
        chats.store(true, SeqCst);
        assert_eq!(
            call("agent_profiles", json!({})).await["result"]["structuredContent"]["hermesDesktop"]
                ["status"],
            "ready"
        );
        let features = call("agent_capabilities", p.clone()).await;
        assert_eq!(features["result"]["structuredContent"]["readOnly"], true);
        let list = call("agent_list", p.clone()).await;
        let ids = list["result"]["structuredContent"]["sessions"]
            .as_array()
            .expect("native list");
        assert!(ids.len() == 35 && ids.contains(&json!("desktop")) && ids.contains(&json!("gui")));
        let read = call(
            "agent_read",
            json!({"profile":"hermes-desktop","session":"desktop"}),
        )
        .await;
        assert_eq!(
            read["result"]["structuredContent"]["chunks"],
            json!(["orchid desktop", "visible"])
        );
        assert!(
            call(
                "agent_read",
                json!({"profile":"hermes-desktop","session":"cli"})
            )
            .await["result"]
                .is_null()
        );
        for op in ["agent_search", "agent_semantic_search"] {
            let batch = call(op, json!({"profile":"hermes-desktop","query":"filler"})).await;
            let next = &batch["result"]["structuredContent"]["nextPage"];
            assert_eq!(next, 32);
            let older = call(
                op,
                json!({"profile":"hermes-desktop","query":"filler","page":next}),
            )
            .await;
            let result = &older["result"]["structuredContent"];
            assert_eq!(result["matches"].as_array().unwrap().len(), 3);
            assert!(result.get("nextPage").is_none());
            let v = call(op, json!({"profile":"hermes-desktop","query":"orchid"})).await;
            assert_eq!(
                v["result"]["structuredContent"]["matches"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
        }
        let report = json!({"profile":"hermes-desktop","session":"desktop","request_id":"report-1","text":"report Ω"});
        assert!(call("agent_post", report.clone()).await["error"].is_object());
        posts.store(true, SeqCst);
        consent.store(true, SeqCst);
        let caps = call("agent_capabilities", json!({"profile":"hermes-desktop"})).await;
        assert_eq!(caps["result"]["structuredContent"]["reportWake"], false);
        assert!(call("agent_post_and_wake", report.clone()).await["error"].is_object());
        consent.store(false, SeqCst);
        let receipt = call("agent_post", report.clone()).await;
        assert_eq!(
            receipt["result"]["structuredContent"],
            json!({"sessionId":"desktop","status":"stored","turnStarted":false}),
            "{receipt}"
        );
        assert_eq!(call("agent_post", report).await["error"]["code"], -32000);
        let history = call(
            "agent_read",
            json!({"profile":"hermes-desktop","session":"desktop"}),
        )
        .await;
        assert!(
            history["result"]["structuredContent"]["chunks"][2]
                .as_str()
                .unwrap()
                .ends_with("> report Ω")
        );
        chats.store(false, SeqCst);
        assert!(call("agent_list", p).await["result"].is_null());
        println!("Hermes native MCP fixture passed");
        return;
    }
    if mode.as_deref() == Some("stdio") {
        // Forward the client's original JSON-RPC ids and notifications through /mcp.
        for line in std::io::stdin().lock().lines() {
            let body = line.unwrap();
            let q: Value = serde_json::from_str(&body).unwrap();
            let (status, _, v) = request(
                c.router(),
                Request::post("/mcp")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await;
            if q.get("id").is_some() {
                if status == 200 {
                    println!("{v}")
                } else {
                    println!(
                        "{}",
                        json!({"jsonrpc":"2.0","id":q["id"],"error":{"code":-32000,"message":format!("HTTP {status}")}})
                    )
                }
            }
        }
        return;
    }
    let list = call("agent_list", profile.clone()).await;
    assert_eq!(
        list["result"]["structuredContent"]["sessions"],
        json!(["atlas"]),
        "{list}"
    );
    let found = call("agent_find", json!({"profile":"sandbox","query":"NOTES"})).await;
    assert_eq!(
        found["result"]["structuredContent"],
        list["result"]["structuredContent"]
    );
    let read = call("agent_read", json!({"profile":"sandbox","session":"atlas"})).await;
    let text = read["result"]["structuredContent"]["chunks"][0]
        .as_str()
        .unwrap();
    assert!(text.starts_with("orchid "));
    let hit = call(
        "agent_search",
        json!({"profile":"sandbox","session":"atlas","query":text}),
    )
    .await;
    assert_eq!(hit["result"]["structuredContent"]["hits"][0]["text"], text);
    let search = |session: &str, query: &str| {
        call(
            "agent_search",
            json!({"profile":"sandbox","session":session,"query":query}),
        )
    };
    for query in ["", " \t "] {
        let denied = search("atlas", query).await;
        assert!(
            denied["error"].is_object() && denied["result"].is_null(),
            "{denied}"
        );
    }
    let chunks = read["result"]["structuredContent"]["chunks"]
        .as_array()
        .unwrap();
    assert_eq!(chunks.len(), 21);
    for (query, start, more) in [("batch", 1, false), (" ORCHID ", 0, true)] {
        let response = search("atlas", query).await;
        let hits: Vec<_> = (start..start + 20)
            .map(|i| json!({"index":i,"text":chunks[i]}))
            .collect();
        assert_eq!(
            response["result"]["structuredContent"],
            json!({"session":"atlas","hits":hits,"more":more}),
            "{response}"
        );
    }
    let task = json!({"profile":"hermes-prompts","request":"task"});
    assert!(
        call("agent_new", task.clone()).await["result"].is_null(),
        "prompt profile must require separate consent"
    );
    consent.store(true, std::sync::atomic::Ordering::SeqCst);
    let created = call("agent_new", task).await;
    let sid = created["result"]["structuredContent"]["session"]
        .as_str()
        .unwrap();
    let prompt = |session: &str| json!({"profile":"hermes-prompts","session":session,"request":"go","text":"test"});
    assert!(call("agent_send", prompt("atlas")).await["result"].is_null());
    let sent = call("agent_send", prompt(sid)).await;
    assert_eq!(
        sent["result"]["structuredContent"]["stopReason"], "end_turn",
        "{sent}"
    );
    consent.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(call("agent_list", json!({"profile":"hermes-prompts"})).await["result"].is_null());
    let create = json!({"profile":"sandbox","request":"one"});
    let new = call("agent_new", create.clone()).await;
    let id = new["result"]["structuredContent"]["session"]
        .as_str()
        .unwrap();
    assert!(id.starts_with("new-"));
    assert!(call("agent_new", create).await["result"].is_null());
    assert_eq!(
        search(id, "orchid").await["result"]["structuredContent"],
        json!({"session":id,"hits":[],"more":false})
    );
    let outside = search("outside", "orchid").await;
    assert!(
        outside["error"].is_object() && outside["result"].is_null(),
        "{outside}"
    );
    let after = call("agent_list", profile).await;
    assert_eq!(
        after["result"]["structuredContent"]["sessions"],
        json!(["atlas", id])
    );
    assert!(
        call(
            "agent_read",
            json!({"profile":"sandbox","session":"outside"})
        )
        .await["result"]
            .is_null()
    );
    println!(
        "loopback: discovery, subscription gate, list, find, read, search, create, duplicate rejection, re-list, workspace denial passed"
    );
}
