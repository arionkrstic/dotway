//! Remote agent-facing MCP over the cloud router, with isolated temporary ledgers.
mod common;
use common::*;

fn policy(dir: &Path) -> String {
    json!({
        "owner":"owner",
        "profiles":[
            {"id":"agent-a","channel":"default","workspace":dir,"dot":{"send":true,"history":true}},
            {"id":"agent-b","channel":"default","workspace":dir,"dot":{"send":true,"history":true}}
        ]
    })
    .to_string()
}

async fn setup() -> (tempfile::TempDir, Cloud, Arc<Fake>, Host, String) {
    let dir = tempfile::tempdir().unwrap();
    let fake = Arc::new(Fake::default());
    let cloud = open(&dir.path().join("ledger"), fake.clone());
    let oauth = login(&cloud).await;
    assert!(rpc(&cloud, &oauth, "events/subscribe", sub()).await["result"]["id"].is_string());
    let host = cloud
        .desktop_routes(policy(dir.path()).as_bytes(), Arc::new(|| true))
        .unwrap();
    fake.0.lock().unwrap().clear();
    (dir, cloud, fake, host, oauth)
}

async fn post(
    cloud: &Cloud,
    authorization: Option<&str>,
    body: &str,
) -> (u16, axum::http::HeaderMap, Value) {
    let mut request_builder =
        Request::post("/agent/mcp").header("content-type", "application/json");
    if let Some(value) = authorization {
        request_builder = request_builder.header("authorization", value);
    }
    request(
        cloud.router(),
        request_builder.body(Body::from(body.to_owned())).unwrap(),
    )
    .await
}

async fn call(cloud: &Cloud, token: &str, body: Value) -> (u16, axum::http::HeaderMap, Value) {
    let authorization = format!("Bearer {token}");
    let body = body.to_string();
    post(cloud, Some(&authorization), &body).await
}

fn ping(id: i64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"ping"})
}

#[tokio::test]
async fn agent_credentials_default_disabled_and_bearer_boundaries() {
    let (_dir, cloud, _fake, _host, _oauth) = setup().await;
    assert!(!cloud.agent_access_enabled());
    assert_eq!(cloud.issue_agent_credential("agent-a"), Err(Error::Denied));

    cloud.set_agent_access(true);
    assert!(cloud.agent_access_enabled());
    for profile in ["", "missing"] {
        assert!(cloud.issue_agent_credential(profile).is_err());
    }
    let credential = cloud.issue_agent_credential("agent-a").unwrap();
    assert_eq!(credential.token.len(), 43);
    assert!(
        credential
            .token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_eq!(credential.profile, "agent-a");
    assert_eq!(credential.id, credential.session);
    assert!(!format!("{credential:?}").contains(&credential.token));
    assert!(
        !cloud
            .agent_credential_status(&credential.id)
            .unwrap()
            .confirmed
    );
    assert!(!cloud.agent_reply_received(&credential.id).unwrap());

    let (status, _, _) = request(
        cloud.router(),
        Request::get("/agent/mcp").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, 405);
    let (status, _, _) = request(
        cloud.router(),
        Request::post("/agent/mcp")
            .header("origin", "https://example.invalid")
            .header("authorization", format!("Bearer {}", credential.token))
            .header("content-type", "application/json")
            .body(Body::from(ping(2).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 403);

    let body = ping(1).to_string();
    let bad = [
        None,
        Some("Bearer ".to_string()),
        Some(format!("Bearer {}", "A".repeat(42))),
        Some(format!("Bearer {}", "A".repeat(44))),
        Some(format!("Bearer {}", "A".repeat(43))),
        Some(format!("Bearer {}.{}", "a".repeat(64), credential.token)),
        Some(format!("bearer {}", credential.token)),
    ];
    for authorization in bad {
        let (status, _, _) = post(&cloud, authorization.as_deref(), &body).await;
        assert_eq!(status, 401, "{authorization:?}");
    }

    let mut duplicate = Request::post("/agent/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", credential.token))
        .body(Body::from(body.clone()))
        .unwrap();
    duplicate.headers_mut().append(
        "authorization",
        format!("Bearer {}", credential.token).parse().unwrap(),
    );
    let (status, _, _) = request(cloud.router(), duplicate).await;
    assert_eq!(status, 401);

    let (status, _, reply) = call(&cloud, &credential.token, ping(2)).await;
    assert_eq!(status, 200);
    assert_eq!(reply["result"], json!({}));
}

#[tokio::test]
async fn remote_agent_exposes_only_scoped_messaging_tools() {
    let (_dir, cloud, fake, _host, oauth) = setup().await;
    cloud.set_agent_access(true);
    let credential = cloud.issue_agent_credential("agent-a").unwrap();

    let (status, _, init) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    let (status, _, list) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, 200);
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "message_dot",
            "bridge_receipt",
            "bridge_history",
            "bridge_search"
        ]
    );
    for tool in tools {
        assert!(
            tool["inputSchema"]["properties"].get("files").is_none(),
            "{tool}"
        );
    }

    let (status, _, _) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
    )
    .await;
    assert_eq!(status, 202);

    for name in [
        "read_app_file",
        "upload_app_file",
        "reply_to_app",
        "send_to_app",
        "agent_send",
        "agent_new",
        "agent_profiles",
    ] {
        let (status, _, reply) = call(
            &cloud,
            &credential.token,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":{}}}),
        )
        .await;
        assert_eq!(status, 200);
        assert!(reply["error"].is_object(), "{name}: {reply}");
    }

    let before = fake.0.lock().unwrap().len();
    let (status, _, files) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"message_dot","arguments":{
            "requestId":"file-request","text":"secret-file",
            "files":[{"name":"a.txt","mimeType":"text/plain","data":"YQ=="}]
        }}}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(files["error"].is_object(), "{files}");
    assert!(!files.to_string().contains("secret-file"));
    assert_eq!(fake.0.lock().unwrap().len(), before);

    let (status, _, extra) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"message_dot","arguments":{
            "requestId":"extra","text":"hi","sessionId":"mcp"
        }}}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(extra["error"].is_object(), "{extra}");
    assert_eq!(fake.0.lock().unwrap().len(), before);

    let (status, _, acp) = call(
        &cloud,
        &credential.token,
        json!({"jsonrpc":"2.0","id":6,"method":"session/new","params":{"cwd":"/","mcpServers":[]}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(acp["error"]["code"], -32601);

    let oauth_authorization = format!("Bearer {oauth}");
    let oauth_body = ping(7).to_string();
    let (status, _, _) = post(&cloud, Some(&oauth_authorization), &oauth_body).await;
    assert_eq!(status, 401);

    let (status, _, _) = request(
        cloud.router(),
        Request::post("/mcp")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", credential.token))
            .body(Body::from(ping(8).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_agent_round_trip_isolation_and_revocation() {
    let (_dir, cloud, fake, _host, oauth) = setup().await;
    cloud.set_agent_access(true);
    let a = cloud.issue_agent_credential("agent-a").unwrap();
    let b = cloud.issue_agent_credential("agent-b").unwrap();
    let a2 = cloud.issue_agent_credential("agent-a").unwrap();
    assert_ne!(a.token, b.token);
    assert_ne!(a.id, b.id);
    assert_ne!(a.id, a2.id);
    let (status, _, _) = call(&cloud, &a.token, ping(1)).await;
    assert_eq!(status, 200);
    let (status, _, _) = call(
        &cloud,
        &a.token,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(!cloud.agent_reply_received(&a.id).unwrap());

    let send_a = call(
        &cloud,
        &a.token,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"message_dot","arguments":{
            "requestId":"remote-1","text":"hello remote"
        }}}),
    );
    let dot_reply = async {
        for _ in 0..250 {
            let event = fake
                .0
                .lock()
                .unwrap()
                .iter()
                .find(|event| event["data"]["text"] == "hello remote")
                .cloned();
            if let Some(event) = event {
                let request_id = event["data"]["request_id"].as_str().unwrap().to_owned();
                let progress = rpc(
                    &cloud,
                    &oauth,
                    "tools/call",
                    json!({"name":"report_progress","arguments":{"request_id":request_id,"text":"working","idempotency_key":"remote-progress"}}),
                )
                .await;
                assert_eq!(progress["result"]["isError"], false, "{progress}");
                let (status, _, pending) = call(
                    &cloud,
                    &a.token,
                    json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bridge_receipt","arguments":{"requestId":"remote-1"}}}),
                )
                .await;
                assert_eq!(status, 200);
                assert_eq!(
                    pending["result"]["structuredContent"]["record"]["receipt"]["status"],
                    "Admitted",
                    "{pending}"
                );
                assert!(!cloud.agent_reply_received(&a.id).unwrap());
                return rpc(
                    &cloud,
                    &oauth,
                    "tools/call",
                    json!({"name":"reply_to_app","arguments":{"request_id":request_id,"text":"reply for a"}}),
                )
                .await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("remote message was not dispatched");
    };
    let ((status, _, response), dot) = tokio::join!(send_a, dot_reply);
    assert_eq!(status, 200, "{response}");
    assert_eq!(dot["result"]["isError"], false, "{dot}");
    assert_eq!(response["result"]["content"][0]["text"], "reply for a");
    assert!(cloud.agent_reply_received(&a.id).unwrap());
    assert!(!cloud.agent_reply_received(&a2.id).unwrap());
    assert!(!cloud.agent_reply_received(&b.id).unwrap());

    for (request_id, expected_status) in [("remote-1", -32002)] {
        let (status, _, reply) = call(
            &cloud,
            &b.token,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bridge_receipt","arguments":{"requestId":request_id}}}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(reply["error"]["code"], expected_status, "{reply}");
        assert!(!reply.to_string().contains("reply for a"));
    }
    for (name, args, field) in [
        ("bridge_history", json!({"limit":10}), "records"),
        ("bridge_search", json!({"query":"reply for a"}), "records"),
    ] {
        let (status, _, reply) = call(
            &cloud,
            &b.token,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":name,"arguments":args}}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            reply["result"]["structuredContent"][field],
            json!([]),
            "{name}: {reply}"
        );
        assert!(!reply.to_string().contains("reply for a"));
    }

    let (status, _, receipt) = call(
        &cloud,
        &a.token,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"bridge_receipt","arguments":{"requestId":"remote-1"}}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        receipt["result"]["structuredContent"]["record"]["requestId"],
        "remote-1"
    );
    assert!(receipt.to_string().contains("reply for a"));

    cloud.revoke_agent_credential(&a.id).unwrap();
    let (status, _, _) = call(&cloud, &a.token, ping(7)).await;
    assert_eq!(status, 401);
    let (status, _, _) = call(&cloud, &a2.token, ping(70)).await;
    assert_eq!(status, 200);
    let (status, _, _) = call(&cloud, &b.token, ping(8)).await;
    assert_eq!(status, 200);
    assert!(cloud.agent_credential_status(&a.id).is_err());
    assert!(cloud.revoke_agent_credential(&a.id).is_err());

    cloud.revoke_all_agent_credentials().unwrap();
    let (status, _, _) = call(&cloud, &b.token, ping(9)).await;
    assert_eq!(status, 401);

    let c = cloud.issue_agent_credential("agent-a").unwrap();
    cloud.set_agent_access(false);
    let (status, _, _) = call(&cloud, &c.token, ping(10)).await;
    assert_eq!(status, 401);
    assert_eq!(cloud.issue_agent_credential("agent-a"), Err(Error::Denied));

    cloud.set_agent_access(true);
    let d = cloud.issue_agent_credential("agent-a").unwrap();
    cloud.set_local_access(false);
    let (status, _, _) = call(&cloud, &d.token, ping(11)).await;
    assert_eq!(status, 401);
    cloud.set_local_access(true);
    let (status, _, _) = call(&cloud, &d.token, ping(12)).await;
    assert_eq!(status, 200);
    cloud.disconnect().unwrap();
    assert!(!cloud.agent_access_enabled());
    let (status, _, _) = call(&cloud, &d.token, ping(13)).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn remote_agent_rate_and_size_limits() {
    let (_dir, cloud, _fake, _host, _oauth) = setup().await;
    cloud.set_agent_access(true);
    let limited = cloud.issue_agent_credential("agent-a").unwrap();
    for request_number in 0..AGENT_MCP_RATE_LIMIT {
        let (status, _, reply) = call(&cloud, &limited.token, ping(request_number as i64)).await;
        assert_eq!(status, 200, "request {request_number}: {reply}");
    }
    let (status, headers, _) = call(&cloud, &limited.token, ping(999)).await;
    assert_eq!(status, 429);
    assert_eq!(headers.get("retry-after").unwrap().to_str().unwrap(), "60");

    let fresh = cloud.issue_agent_credential("agent-b").unwrap();
    let (status, _, _) = call(&cloud, &fresh.token, ping(1)).await;
    assert_eq!(status, 200);
    let fresh_authorization = format!("Bearer {}", fresh.token);
    let huge = "x".repeat(AGENT_MCP_MAX_BODY + 1);
    let (status, _, _) = post(&cloud, Some(&fresh_authorization), &huge).await;
    assert_eq!(status, 413);

    let malformed = post(&cloud, Some(&fresh_authorization), "{not json").await;
    assert_eq!(malformed.0, 400);

    let before = _fake.0.lock().unwrap().len();
    let (status, _, too_long) = call(
        &cloud,
        &fresh.token,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"message_dot","arguments":{
            "requestId":"big","text":"x".repeat(65537)
        }}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(too_long["error"]["code"], -32602, "{too_long}");
    assert_eq!(_fake.0.lock().unwrap().len(), before);
}

#[tokio::test]
async fn remote_agent_credentials_are_session_memory_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let fake = Arc::new(Fake::default());
    let cloud = open(&path, fake.clone());
    let oauth = login(&cloud).await;
    rpc(&cloud, &oauth, "events/subscribe", sub()).await;
    let host = cloud
        .desktop_routes(policy(dir.path()).as_bytes(), Arc::new(|| true))
        .unwrap();
    cloud.set_agent_access(true);
    let credential = cloud.issue_agent_credential("agent-a").unwrap();
    drop(host);
    drop(cloud);

    let reopened = open(&path, fake);
    assert!(!reopened.agent_access_enabled());
    let host = reopened
        .desktop_routes(policy(dir.path()).as_bytes(), Arc::new(|| true))
        .unwrap();
    reopened.set_agent_access(true);
    let (status, _, _) = call(&reopened, &credential.token, ping(1)).await;
    assert_eq!(status, 401);
    drop(host);
}
