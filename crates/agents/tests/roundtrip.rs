use dotway_agents::*;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io::{self, BufRead},
    sync::Mutex,
    time::Duration,
};

#[derive(Default)]
struct Fake {
    keys: Mutex<HashSet<Key>>,
    calls: Mutex<Vec<String>>,
    recent: Option<Vec<String>>,
}
impl Ledger for Fake {
    fn claim(&self, key: Key) -> Result<()> {
        if self.keys.lock().unwrap().insert(key) {
            Ok(())
        } else {
            Err(Error::Duplicate)
        }
    }
}
impl Dot for Fake {
    fn open(&self, b: &Binding) -> Result<String> {
        assert_eq!(b, &binding());
        Ok("s".into())
    }
    fn message(&self, s: &Scope, request: &str, text: &str) -> Result<String> {
        assert_eq!(s, &scope());
        assert_eq!(request, "once");
        assert_eq!(text, "hello");
        self.calls.lock().unwrap().push("send".into());
        Ok("world".into())
    }
    fn history(&self, s: &Scope, limit: usize) -> Result<Vec<String>> {
        assert_eq!(s, &scope());
        if let Some(records) = &self.recent {
            assert_eq!(limit, 100);
            self.calls.lock().unwrap().push("search".into());
            return Ok(records.clone());
        }
        assert_eq!(limit, 2);
        self.calls.lock().unwrap().push("history".into());
        Ok(vec!["old".into()])
    }
}
fn binding() -> Binding {
    Binding {
        owner: "fixture".into(),
        agent: "local".into(),
        cwd: std::env::current_dir().unwrap(),
    }
}
fn scope() -> Scope {
    Scope {
        binding: binding(),
        session: "s".into(),
    }
}
fn allow() -> Permissions {
    Permissions {
        launch: true,
        list: true,
        load: true,
        create: true,
        send: true,
        history: true,
        cancel: true,
    }
}
fn fixture(mode: &str) {
    let mut turn = None;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let q: Value = serde_json::from_str(&line).unwrap();
        let id = &q["id"];
        let result = match q["method"].as_str().unwrap_or("") {
            "initialize" => {
                json!({"protocolVersion":1,"agentCapabilities":{"loadSession":mode=="full","sessionCapabilities":{"list":{}}}})
            }
            "session/list" => {
                json!({"sessions":[{"sessionId":"s","cwd":binding().cwd},{"sessionId":"bad","cwd":"elsewhere"}]})
            }
            "session/load" => {
                update("old");
                json!({})
            }
            "session/new" => json!({"sessionId":"s"}),
            "session/prompt" => {
                assert!(turn.replace(id.clone()).is_none());
                assert_eq!(q["params"]["sessionId"], "s");
                if q["params"]["prompt"][0]["text"] == "wait" {
                    continue;
                }
                println!(
                    "{}",
                    json!({"jsonrpc":"2.0","id":88,"method":"session/request_permission","params":{"sessionId":"s"}})
                );
                continue;
            }
            "" => {
                assert_eq!(q["result"]["outcome"]["outcome"], "cancelled");
                update("world");
                println!(
                    "{}",
                    json!({"jsonrpc":"2.0","id":turn.take().unwrap(),"result":{"stopReason":"end_turn"}})
                );
                continue;
            }
            "session/cancel" => {
                println!(
                    "{}",
                    json!({"jsonrpc":"2.0","id":turn.take().unwrap(),"result":{"stopReason":"cancelled"}})
                );
                continue;
            }
            _ => panic!(),
        };
        println!("{}", json!({"jsonrpc":"2.0","id":id,"result":result}));
    }
}
fn update(t: &str) {
    println!(
        "{}",
        json!({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":t}}}})
    );
}
fn launch<'a>(db: &'a Fake, p: Permissions, mode: &str) -> Result<Client<'a>> {
    Client::spawn(
        Approved {
            binding: binding(),
            program: std::env::current_exe().unwrap(),
            args: vec![mode.into()],
            permissions: p,
            loadable: vec!["s".into()],
        },
        db,
        Duration::from_secs(5),
    )
}
fn client() {
    let db = Fake::default();
    assert!(matches!(
        launch(&db, Permissions::default(), "full"),
        Err(Error::Denied)
    ));
    let mut c = launch(
        &db,
        Permissions {
            launch: true,
            ..Permissions::default()
        },
        "full",
    )
    .unwrap();
    assert_eq!(c.new_session(), Err(Error::Denied));
    assert_eq!(c.list(), Err(Error::Denied));
    assert_eq!(c.load("s"), Err(Error::Denied));
    assert_eq!(c.prompt("s", "once", "hello"), Err(Error::Denied));
    assert_eq!(c.cancel(), Err(Error::Denied));
    assert!(db.keys.lock().unwrap().is_empty());
    drop(c);
    let mut c = launch(&db, allow(), "full").unwrap();
    assert_eq!(c.load("bad"), Err(Error::Denied));
    assert_eq!(c.list().unwrap(), ["s"]);
    assert!(c.prompt("bad", "once", "hello").is_err());
    assert_eq!(c.load("s").unwrap(), ["old"]);
    c.prompt("s", "once", "hello").unwrap();
    assert_eq!(c.finish().unwrap().chunks, ["world"]);
    c.prompt("s", "second", "wait").unwrap();
    let cancel = std::sync::atomic::AtomicBool::new(true);
    assert_eq!(c.finish_cancellable(&cancel).unwrap().stop, "cancelled");
    drop(c);
    let mut c = launch(&db, allow(), "basic").unwrap();
    assert!(matches!(c.load("s"), Err(Error::Unsupported)));
    assert_eq!(c.prompt("s", "fresh", "hello"), Err(Error::Stale));
    assert_eq!(c.new_session().unwrap(), "s");
    assert!(matches!(
        c.prompt("s", "once", "hello"),
        Err(Error::Duplicate)
    ));
}
fn rpc(id: i32, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
fn run(server: Server, db: &Fake, requests: Vec<Value>) -> Vec<Value> {
    let input = requests
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>();
    let mut out = vec![];
    server.serve(db, db, input.as_bytes(), &mut out).unwrap();
    out.split(|&b| b == b'\n')
        .filter(|b| !b.is_empty())
        .map(|b| serde_json::from_slice(b).unwrap())
        .collect()
}
fn servers() {
    let db = Fake::default();
    let init = rpc(
        1,
        "initialize",
        json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}),
    );
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let send = rpc(
        3,
        "tools/call",
        json!({"name":"message_dot","arguments":{"requestId":"once","text":"hello"}}),
    );
    let history = rpc(
        4,
        "tools/call",
        json!({"name":"bridge_history","arguments":{"limit":2}}),
    );
    bridge_search(init.clone(), ready.clone());
    let mut attack = send.clone();
    attack["params"]["arguments"]["sessionId"] = json!("other");
    let requests = vec![
        init,
        ready,
        rpc(2, "tools/list", json!({})),
        attack,
        send,
        history,
    ];
    let denied = run(
        Server::mcp(scope(), Permissions::default()),
        &db,
        requests.clone(),
    );
    assert_eq!(denied[1]["result"]["tools"], json!([]));
    assert!(db.calls.lock().unwrap().is_empty());
    for n in 0..2 {
        let out = run(Server::mcp(scope(), allow()), &db, requests.clone());
        assert!(out[2]["error"].is_object());
        if n == 0 {
            assert_eq!(out[3]["result"]["content"][0]["text"], "world");
        } else {
            assert!(out[3]["error"].is_object());
        }
        assert_eq!(
            out[4]["result"]["structuredContent"]["records"],
            json!(["old"])
        );
        assert_eq!(out[4]["result"]["content"][0]["text"], r#"["old"]"#);
    }
    assert_eq!(*db.calls.lock().unwrap(), ["send", "history", "history"]);
    let db = Fake::default();
    let prompt = rpc(
        4,
        "session/prompt",
        json!({"sessionId":"s","prompt":[{"type":"text","text":"hello"}],"_meta":{"dotbridge/requestId":"once"}}),
    );
    let mut stale = prompt.clone();
    stale["params"]["sessionId"] = json!("bad");
    let requests = vec![
        rpc(1, "initialize", json!({"protocolVersion":1})),
        rpc(
            2,
            "session/new",
            json!({"cwd":binding().cwd,"mcpServers":[]}),
        ),
        stale,
        prompt.clone(),
        prompt,
    ];
    let denied = run(
        Server::acp(
            binding(),
            Permissions {
                create: true,
                ..Permissions::default()
            },
        ),
        &db,
        requests.clone(),
    );
    assert!(denied[3]["error"].is_object());
    let unavailable = run(
        Server::acp(binding(), allow()),
        &db,
        vec![
            requests[0].clone(),
            rpc(5, "session/list", json!({})),
            rpc(
                6,
                "session/load",
                json!({"cwd":binding().cwd,"mcpServers":[],"sessionId":"s"}),
            ),
        ],
    );
    assert_eq!(
        unavailable[0]["result"]["agentCapabilities"]["loadSession"],
        false
    );
    assert!(unavailable[0]["result"]["agentCapabilities"]["sessionCapabilities"]["list"].is_null());
    assert!(unavailable[1]["error"].is_object() && unavailable[2]["error"].is_object());
    assert!(db.calls.lock().unwrap().is_empty());
    let out = run(Server::acp(binding(), allow()), &db, requests);
    assert!(out[2]["error"].is_object());
    assert_eq!(out[3]["params"]["update"]["content"]["text"], "world");
    assert_eq!(out[4]["result"]["stopReason"], "end_turn");
    assert!(out[5]["error"].is_object());
    assert_eq!(*db.calls.lock().unwrap(), ["send"]);
    uncertain_delivery();
}
fn bridge_search(init: Value, ready: Value) {
    let db = Fake {
        recent: Some(vec![
            "unrelated".into(),
            "First MATCH".into(),
            "match two".into(),
        ]),
        ..Fake::default()
    };
    let search = |id, args: Value| {
        rpc(
            id,
            "tools/call",
            json!({"name":"bridge_search","arguments":args}),
        )
    };
    let mut requests = vec![
        init,
        ready,
        rpc(2, "tools/list", json!({})),
        search(3, json!({"query":"MaTcH"})),
    ];
    let listed = |reply: &Value| {
        reply["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "bridge_search")
    };
    let denied = run(
        Server::mcp(
            scope(),
            Permissions {
                history: false,
                ..allow()
            },
        ),
        &db,
        requests.clone(),
    );
    assert!(!listed(&denied[1]));
    assert!(denied[2]["error"].is_object());
    assert!(db.calls.lock().unwrap().is_empty());

    requests.extend([
        search(4, json!({"query":"MaTcH","limit":1})),
        search(5, json!({"query":" \t "})),
        search(6, json!({"query":""})),
        search(7, json!({"query":"match","limit":0})),
        search(8, json!({"query":"match","limit":101})),
        search(9, json!({"query":"match","sessionId":"other"})),
    ]);
    let policy = Permissions {
        history: true,
        ..Permissions::default()
    };
    let out = run(Server::mcp(scope(), policy), &db, requests);
    assert_eq!(out.len(), 9);
    assert!(listed(&out[1]));
    for (reply, expected) in [
        (&out[2], json!(["First MATCH", "match two"])),
        // A bounded search keeps the most recent match.
        (&out[3], json!(["match two"])),
    ] {
        let result = &reply["result"];
        assert_eq!(result["structuredContent"]["records"], expected);
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(text == expected || text["records"] == expected);
    }
    for reply in &out[4..] {
        assert!(reply["error"].is_object());
    }
    assert_eq!(*db.calls.lock().unwrap(), ["search", "search"]);
}
fn uncertain_delivery() {
    struct Offline;
    impl Dot for Offline {
        fn open(&self, _: &Binding) -> Result<String> {
            panic!()
        }
        fn message(&self, _: &Scope, _: &str, _: &str) -> Result<String> {
            Err(Error::Timeout)
        }
        fn history(&self, _: &Scope, _: usize) -> Result<Vec<String>> {
            panic!()
        }
    }
    let db = Fake::default();
    let input = vec![
        rpc(1, "initialize", json!({"protocolVersion":"2025-06-18"})),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        rpc(
            2,
            "tools/call",
            json!({"name":"message_dot","arguments":{"requestId":"once","text":"hello"}}),
        ),
    ];
    let lines = input.iter().map(|v| format!("{v}\n")).collect::<String>();
    let mut out = vec![];
    Server::mcp(scope(), allow())
        .serve(&Offline, &db, lines.as_bytes(), &mut out)
        .unwrap();
    assert!(String::from_utf8(out).unwrap().contains("Transport failed"));
    let retry = run(Server::mcp(scope(), allow()), &db, input);
    assert_eq!(retry[1]["error"]["code"], -32001);
    assert!(db.calls.lock().unwrap().is_empty());
}
fn facade_roundtrip() {
    let db = Fake::default();
    let mut client = launch(&db, allow(), "facade").unwrap();
    assert_eq!(client.list(), Err(Error::Unsupported));
    let session = client.new_session().unwrap();
    client.prompt(&session, "once", "hello").unwrap();
    let reply = client.finish().unwrap();
    assert_eq!(reply.stop, "end_turn");
    assert_eq!(reply.chunks, ["world"]);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("facade") {
        let db = Fake::default();
        return Server::acp(binding(), allow()).stdio(&db, &db).unwrap();
    }
    if let Some(mode) = std::env::args()
        .nth(1)
        .filter(|v| v == "full" || v == "basic")
    {
        return fixture(&mode);
    }
    facade_roundtrip();
    client();
    println!("ACP subprocess: permissions, capability, scope, replay, prompt and cancel passed");
    servers();
    println!("MCP and ACP stdio: denial, scoped dispatch and replay checks passed");
}
