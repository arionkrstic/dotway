mod common;
use common::*;
fn scope() -> Session {
    Session {
        owner: "owner".into(),
        agent: "a".into(),
        session: "s".into(),
    }
}
struct Receiver(Mutex<Vec<String>>);
impl Transport for Receiver {
    fn post(&self, w: Webhook) -> Result<Response, Error> {
        let v: Value = serde_json::from_slice(&w.body).unwrap();
        self.0.lock().unwrap().push(w.signature);
        Ok(Response {
            status: if v["type"] == "verification" {
                200
            } else {
                410
            },
            body: json!({"challenge":v["challenge"]}),
        })
    }
}
fn open_receiver(path: &Path, receiver: Arc<dyn Transport>) -> Cloud {
    Cloud::open(
        path,
        Config {
            endpoint: Endpoint::new(
                "https://bridge.example",
                "https://chatgpt.com/connector/oauth/callback",
            )
            .unwrap(),
            owner: "owner".into(),
            client_id: "app".into(),
            client_secret: "x".repeat(32),
            key: [5; 32],
            approve: Arc::new(|_| true),
        },
        receiver,
    )
    .unwrap()
}

#[tokio::test]
async fn oauth_rejects_wrong_pkce_verifier_then_allows_fresh_login() {
    let dir = tempfile::tempdir().unwrap();
    let c = open(&dir.path().join("db"), Arc::new(Fake::default()));
    let callback = "https://chatgpt.com/connector/oauth/callback";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43)));
    let url = format!(
        "/authorize?response_type=code&client_id=app&redirect_uri={callback}&state=test\
         &resource=https://bridge.example/mcp&scope=events:read\
         &code_challenge_method=S256&code_challenge={challenge}"
    );
    let (_, headers, _) = request(c.router(), Request::get(url).body(Body::empty()).unwrap()).await;
    let redirect = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1;
    let form = format!(
        "grant_type=authorization_code&code={code}&client_id=app&client_secret={}\
         &redirect_uri={callback}&resource=https://bridge.example/mcp&code_verifier={}",
        "x".repeat(32),
        "w".repeat(43)
    );
    let req = Request::post("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let (status, _, body) = request(c.router(), req).await;
    assert_eq!(status, 400);
    assert_eq!(body, json!({"error":"invalid_grant"}));
    assert!(!c.authorized().unwrap());

    let token = login(&c).await;
    assert!(c.authorized().unwrap());
    assert!(rpc(&c, &token, "events/list", json!({})).await["result"]["events"].is_array());
}

#[tokio::test]
async fn webhook_requires_matching_challenge_and_success_status_before_dispatch() {
    #[derive(Default)]
    struct RetryReceiver {
        fake: Fake,
    }
    impl Transport for RetryReceiver {
        fn post(&self, w: Webhook) -> Result<Response, Error> {
            let mut response = self.fake.post(w)?;
            match self.fake.0.lock().unwrap().len() {
                1 => response.body = json!({"challenge":"wrong"}),
                2 => response.status = 503,
                _ => {}
            }
            Ok(response)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let receiver = Arc::new(RetryReceiver::default());
    let c = open_receiver(&dir.path().join("db"), receiver.clone());
    let token = login(&c).await;
    for _ in 0..2 {
        let failed = rpc(&c, &token, "events/subscribe", sub()).await;
        assert_eq!(failed["error"]["code"], -32015);
        assert_eq!(failed["error"]["data"]["reason"], "challenge_failed");
        assert!(c.subscriptions().unwrap().is_empty());
        assert!(matches!(
            c.dispatch(&scope(), "k", "default", "message"),
            Err(Error::NoSubscription)
        ));
    }
    let result = rpc(&c, &token, "events/subscribe", sub()).await;
    assert!(result["result"]["id"].is_string());
    assert_eq!(c.subscriptions().unwrap().len(), 1);
    let receipt = c.dispatch(&scope(), "k", "default", "message").unwrap();
    let posts = receiver.fake.0.lock().unwrap();
    assert_eq!(posts.len(), 4);
    assert!(posts[..3].iter().all(|v| v["type"] == "verification"));
    assert_eq!(posts[3]["data"]["request_id"], receipt.request_id);
}

#[tokio::test]
async fn rotate_then_gone() {
    let dir = tempfile::tempdir().unwrap();
    let r = Arc::new(Receiver(Mutex::new(vec![])));
    let c = open_receiver(&dir.path().join("db"), r.clone());
    let t = login(&c).await;
    let mut invalid = sub();
    invalid["delivery"]["secret"] = json!("whsec_YWJj");
    assert!(rpc(&c, &t, "events/subscribe", invalid).await["error"].is_object());
    assert!(r.0.lock().unwrap().is_empty());
    let mut p = sub();
    let id = rpc(&c, &t, "events/subscribe", p.clone()).await["result"]["id"].clone();
    let initial = c.renewal_binding().unwrap().unwrap();
    assert_eq!(
        rpc(&c, &t, "events/subscribe", p.clone()).await["result"]["id"],
        id
    );
    assert_eq!(c.renewal_binding().unwrap().unwrap(), initial);
    p["delivery"]["secret"] = json!(format!("whsec_{}", STANDARD.encode([8; 32])));
    assert_eq!(rpc(&c, &t, "events/subscribe", p).await["result"]["id"], id);
    assert_ne!(c.renewal_binding().unwrap().unwrap(), initial);
    assert!(matches!(
        c.dispatch(&scope(), "k", "default", "message"),
        Err(Error::Rejected(410))
    ));
    assert_eq!(r.0.lock().unwrap()[2].split_whitespace().count(), 2);
    assert!(c.subscriptions().unwrap().is_empty());
    assert!(c.renewal_binding().unwrap().is_none());
}

#[test]
fn shared_issuer_requires_device_client_id() {
    let dir = tempfile::tempdir().unwrap();
    let open = |client_id: String| {
        Cloud::open(
            &dir.path().join("shared"),
            Config {
                endpoint: Endpoint::new(
                    dotway_cloud::RELAY_ORIGIN,
                    "https://chatgpt.com/connector_platform_oauth_redirect",
                )
                .unwrap(),
                owner: "owner".into(),
                client_id,
                client_secret: "s".repeat(43),
                key: [4; 32],
                approve: Arc::new(|_| false),
            },
            Arc::new(Receiver(Mutex::new(vec![]))),
        )
    };
    for invalid in ["A".repeat(64), "f".repeat(63), "g".repeat(64)] {
        assert!(matches!(open(invalid), Err(Error::Invalid)));
    }
    assert!(open("a1".repeat(32)).is_ok());
}

#[test]
fn rejects_non_https() {
    assert!(
        Endpoint::new(
            "https://bridge.example",
            "https://evil.example/connector/oauth/callback"
        )
        .is_err()
    );
    assert!(
        Endpoint::new(
            "https://bridge.example",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        )
        .is_ok()
    );
    assert!(
        Endpoint::new(
            "http://example.com",
            "https://chatgpt.com/connector/oauth/callback"
        )
        .is_err()
    );
}
#[tokio::test]
async fn round_trip() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("test.db");
    let f = Arc::new(Fake::default());
    let c = open(&path, f.clone());
    assert_eq!(rpc(&c, "bad", "events/subscribe", sub()).await, 401);
    assert!(f.0.lock().unwrap().is_empty());
    let t = login(&c).await;
    for _ in 0..2 {
        assert!(rpc(&c, &t, "events/subscribe", sub()).await["result"]["id"].is_string());
    }
    let send = |c: &Cloud, key: &str| c.dispatch(&scope(), key, "default", key);
    let id = send(&c, "hello").unwrap().request_id;
    assert_eq!(send(&c, "hello").unwrap().request_id, id);
    assert_eq!(f.0.lock().unwrap().len(), 2);
    assert_eq!(f.0.lock().unwrap()[1]["data"]["request_id"], id);
    let progress = json!({"name":"report_progress","arguments":{"request_id":id,"text":"working","idempotency_key":"p1"}});
    for _ in 0..2 {
        assert_eq!(
            rpc(&c, &t, "tools/call", progress.clone()).await["result"]["isError"],
            false
        );
    }
    assert_eq!(c.receive(&scope()).unwrap().unwrap().kind, Kind::Progress);
    let reply = json!({"name":"reply_to_app","arguments":{"request_id":id,"text":"answer"}});
    assert_eq!(rpc(&c, "bad", "tools/call", reply.clone()).await, 401);
    for _ in 0..2 {
        assert!(rpc(&c, &t, "tools/call", reply.clone()).await["result"]["content"].is_array());
    }
    let other = Session {
        session: "other".into(),
        ..scope()
    };
    assert!(c.receive(&other).unwrap().is_none());
    assert_eq!(c.receive(&scope()).unwrap().unwrap().kind, Kind::Final);
    let push = json!({"name":"send_to_app","arguments":{"text":"data only","idempotency_key":"k"}});
    for _ in 0..2 {
        rpc(&c, &t, "tools/call", push.clone()).await;
    }
    assert!(c.receive(&scope()).unwrap().is_none());
    assert_eq!(c.receive_push("default").unwrap().unwrap().kind, Kind::Push);
    assert!(c.receive_push("default").unwrap().is_none());
    assert!(matches!(send(&c, "uncertain"), Err(Error::Uncertain)));
    drop(c);
    let c = open(&path, f.clone());
    assert!(matches!(send(&c, "uncertain"), Err(Error::Uncertain)));
    assert_eq!(f.0.lock().unwrap().len(), 3);
    assert!(c.receive(&scope()).unwrap().is_none());
    assert!(c.authorized().unwrap());
    // Completion survives a restart without closing the thread.
    let follow = json!({"name":"reply_to_app","arguments":{"request_id":id,"text":"unblocked","followup_key":"f1"}});
    let update = json!({"name":"report_progress","arguments":{"request_id":id,"text":"resuming","idempotency_key":"p2"}});
    for msg in [&update, &follow, &follow, &reply, &update] {
        assert_eq!(
            rpc(&c, &t, "tools/call", msg.clone()).await["result"]["isError"],
            false
        );
    }
    let mut clash = follow.clone();
    clash["arguments"]["text"] = json!("changed");
    assert!(rpc(&c, &t, "tools/call", clash).await["error"].is_object());
    assert!(c.receive(&other).unwrap().is_none());
    assert_eq!(c.receive(&scope()).unwrap().unwrap().text, "resuming");
    assert_eq!(c.receive(&scope()).unwrap().unwrap().text, "unblocked");
    assert!(c.receive(&scope()).unwrap().is_none());
    assert_eq!(f.0.lock().unwrap().len(), 3);
    let plain =
        json!({"name":"reply_to_app","arguments":{"request_id":id,"text":"ordinary later answer"}});
    for msg in [&plain, &reply, &plain] {
        assert_eq!(
            rpc(&c, &t, "tools/call", msg.clone()).await["result"]["isError"],
            false
        );
    }
    drop(c);
    let c = open(&path, f.clone());
    assert_eq!(
        rpc(&c, &t, "tools/call", plain).await["result"]["isError"],
        false
    );
    assert!(c.receive(&other).unwrap().is_none());
    assert_eq!(
        c.receive(&scope()).unwrap().unwrap().text,
        "ordinary later answer"
    );
    assert!(c.receive(&scope()).unwrap().is_none());
    let late = send(&c, "late").unwrap();
    c.close_session(&scope()).unwrap();
    assert!(rpc(&c, &t, "tools/call", follow).await["error"].is_object());
    let stale =
        json!({"name":"reply_to_app","arguments":{"request_id":late.request_id,"text":"late"}});
    assert!(rpc(&c, &t, "tools/call", stale).await["error"].is_object());
    assert!(send(&c, "stale").is_err());
    rpc(&c, &t, "events/unsubscribe", sub()).await;
    assert!(c.subscriptions().unwrap().is_empty());
    c.disconnect().unwrap();
    assert!(!c.authorized().unwrap());
    assert_eq!(rpc(&c, &t, "tools/list", json!({})).await, 401);
}
