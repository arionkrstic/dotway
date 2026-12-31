use super::*;
use axum::body::{Body, to_bytes};
use dotway_cloud::{Error, Webhook};
use serde_json::{Value, json};
const ADDRESS: &str = "https://bridge.example.org";
const CB: &str = "https://chatgpt.com/connector/oauth/test";

#[test]
fn legacy_identity_has_no_consent_and_preferences_round_trip() {
    let mut raw = serde_json::to_value(Identity::fresh()).unwrap();
    raw.as_object_mut().unwrap().remove("preferences");
    let mut id: Identity = serde_json::from_value(raw).unwrap();
    assert!(id.preferences.is_none());
    id.preferences = Some(Preferences {
        scope: Scope {
            id: id.id.clone(),
            origin: ADDRESS.into(),
            callback: CB.into(),
            binding: Some("subscription".into()),
            policy: Some("policy".into()),
        },
        choices: Choices {
            local: false,
            dot: true,
            chats: false,
            posts: true,
            wake: true,
            prompts: true,
            files: true,
        },
    });
    let loaded: Identity = serde_json::from_slice(&serde_json::to_vec(&id).unwrap()).unwrap();
    assert!(loaded.preferences == id.preferences);
    let mut legacy = serde_json::to_value(&id).unwrap();
    let choices = legacy["preferences"]["choices"].as_object_mut().unwrap();
    choices.remove("files");
    choices.remove("posts");
    choices.remove("wake");
    let loaded: Identity = serde_json::from_value(legacy).unwrap();
    assert!(!loaded.preferences.as_ref().unwrap().choices.files);
    assert!(!loaded.preferences.as_ref().unwrap().choices.posts);
    assert!(!loaded.preferences.as_ref().unwrap().choices.wake);
}

struct Echo;
impl Transport for Echo {
    fn post(&self, w: Webhook) -> Result<dotway_cloud::Response, Error> {
        assert_eq!(w.url, "https://receiver.example/hook");
        let body: Value = serde_json::from_slice(&w.body).unwrap();
        Ok(dotway_cloud::Response {
            status: 200,
            body: json!({"challenge":body["challenge"]}),
        })
    }
}
async fn json_response(response: Response) -> Value {
    assert_eq!(response.status(), 200);
    serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap()
}
#[tokio::test]
async fn challenge_rotates_and_cancel_closes_existing_gateway() {
    let front = Arc::new(Mutex::new(Front::new()));
    let cancel = Arc::new(AtomicBool::new(false));
    let app = gateway(front.clone(), cancel.clone(), Arc::default());
    let get = |path: &str| {
        app.clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
    };
    assert_eq!(get("/mcp").await.unwrap().status(), 404);
    let (path, value) = front.lock().unwrap().challenge();
    assert!(!path.contains(&value));
    let response = get(&path).await.unwrap();
    assert_eq!(to_bytes(response.into_body(), 100).await.unwrap(), value);
    let (new, _) = front.lock().unwrap().challenge();
    assert_ne!(path, new);
    assert_eq!(get(&path).await.unwrap().status(), 404);
    cancel.store(true, SeqCst);
    assert_eq!(get(&new).await.unwrap().status(), 503);
}

#[tokio::test]
async fn registration_has_discovery_but_no_oauth_or_management() {
    let app = discovery(ADDRESS);
    let get = |path: &str| {
        app.clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
    };
    for path in ["/authorize", "/token", "/agents", "/admin"] {
        assert_eq!(get(path).await.unwrap().status(), 404);
    }
    let res = json_response(
        get("/.well-known/oauth-protected-resource/mcp")
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(res["resource"], format!("{ADDRESS}/mcp"));
    let response = app
        .oneshot(Request::post("/mcp").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    assert!(
        response.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains(ADDRESS)
    );
}

fn approval_request() -> Approval {
    Approval {
        client_id: "fixture".into(),
        callback: CB.into(),
        scopes: "events:read".into(),
    }
}

#[test]
fn cancellation_overrides_a_queued_approval() {
    let gate = Gate {
        armed: AtomicBool::new(true),
        cancel: Arc::default(),
    };
    assert!(!gate.ask(approval_request(), |prompt| {
        prompt.answer.send(true).unwrap();
        gate.cancel.store(true, SeqCst);
    }));
    assert!(gate.cancel.load(SeqCst));
    gate.arm();
    assert!(!gate.ask(approval_request(), |_| panic!("cancelled gate prompted")));
}

#[test]
fn denial_consumes_the_arm_and_stale_decisions_cannot_answer_a_new_request() {
    let gate = Gate {
        armed: AtomicBool::new(true),
        cancel: Arc::default(),
    };
    let mut stale = None;
    assert!(!gate.ask(approval_request(), |prompt| {
        prompt.answer.send(false).unwrap();
        stale = Some(prompt.answer);
    }));
    let stale = stale.unwrap();
    assert!(!gate.ask(approval_request(), |_| panic!("denial left gate armed")));
    gate.arm();
    assert!(gate.ask(approval_request(), |prompt| {
        assert!(stale.send(true).is_err());
        prompt.answer.send(true).unwrap();
    }));
}

#[tokio::test]
async fn local_decision_exact_callback_exchange_subscription_and_restart() {
    exercise(ADDRESS).await;
    exercise(dotway_cloud::RELAY_ORIGIN).await;
}
async fn exercise(address: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.sqlite");
    let entry =
        keyring::Entry::new_with_credential(Box::new(keyring::mock::MockCredential::default()));
    let mut identity = Identity::load(&entry, &path).unwrap();
    if address == dotway_cloud::RELAY_ORIGIN {
        identity.bind_relay(&path).unwrap();
        let key = identity.relay_key.as_ref().unwrap();
        assert_eq!(identity.id, format!("{:x}", Sha256::digest(key)));
        assert_ne!(identity.secret, *key);
    }
    identity.callback = Some(CB.into());
    identity.store(&entry).unwrap();
    let gate = Arc::new(Gate {
        armed: AtomicBool::new(false),
        cancel: Arc::default(),
    });
    let decision = Arc::new(AtomicBool::new(false));
    let approval = {
        let gate = gate.clone();
        let decision = decision.clone();
        Arc::new(move |req| {
            gate.ask(req, |prompt| {
                assert_eq!(prompt.request.callback, CB);
                prompt.answer.send(decision.load(SeqCst)).unwrap();
            })
        })
    };
    let open =
        |callback: &str| identity.open(&path, address, callback, approval.clone(), Arc::new(Echo));
    assert!(open("https://chatgpt.com/connector/oauth/different").is_err());
    {
        let cloud = open(CB).unwrap();
        let front = Arc::new(Mutex::new(Front::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        front.lock().unwrap().router =
            Some(observed(cloud.router(), move |msg| tx.send(msg).unwrap()));
        let app = gateway(front, Arc::default(), Arc::default());
        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
        let get = |callback: &str| {
            let url = format!(
                "/authorize?response_type=code&client_id={}&redirect_uri={callback}&state=fixture&resource={address}/mcp&code_challenge_method=S256&code_challenge={challenge}",
                identity.id
            );
            app.clone()
                .oneshot(Request::get(url).body(Body::empty()).unwrap())
        };
        gate.arm();
        assert_eq!(
            get("https://chatgpt.com/connector/oauth/test2")
                .await
                .unwrap()
                .status(),
            400
        );
        assert!(
            get(CB).await.unwrap().headers()["location"]
                .to_str()
                .unwrap()
                .contains("access_denied")
        );
        decision.store(true, SeqCst);
        assert!(
            get(CB).await.unwrap().headers()["location"]
                .to_str()
                .unwrap()
                .contains("access_denied")
        );
        assert!(!cloud.authorized().unwrap());
        gate.arm();
        let redirect = get(CB).await.unwrap();
        let location = Url::parse(redirect.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(redirect.status(), 303);
        assert!(
            location
                .query_pairs()
                .any(|(k, v)| k == "iss" && v == address)
        );
        let code = location
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        for suffix in ["", "&client_secret=incorrect"] {
            let response=app.clone().oneshot(Request::post("/token").header("content-type","application/x-www-form-urlencoded").header("tailscale-user-login","owner@example.org").body(Body::from(format!("grant_type=authorization_code&code={code}&client_id={}&redirect_uri={CB}&resource={address}/mcp&code_verifier={verifier}{suffix}",identity.id))).unwrap()).await.unwrap();
            assert_eq!(response.status(), 400);
            assert!(!cloud.authorized().unwrap());
        }
        for value in [None, Some(identity.secret.as_str())] {
            let mut req = Request::post("/mcp")
                .header("content-type", "application/json")
                .header("tailscale-user-login", "owner@example.org")
                .header("x-forwarded-for", "127.0.0.1");
            if let Some(v) = value {
                req = req.header("authorization", format!("Bearer {v}"));
            }
            let response = app
                .clone()
                .oneshot(
                    req.body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                    ))
                    .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 401);
        }
        let token=json_response(app.clone().oneshot(Request::post("/token")
            .header("content-type","application/x-www-form-urlencoded")
            .body(Body::from(format!("grant_type=authorization_code&code={code}&client_id={}&client_secret={}&redirect_uri={CB}&resource={address}/mcp&code_verifier={verifier}",identity.id,identity.secret))).unwrap()).await.unwrap()).await;
        assert_eq!(token["access_token"].as_str().unwrap().len(), 43);
        assert_eq!(token["scope"], "events:read messages:reply agents:act");
        assert_eq!(token["resource"], format!("{address}/mcp"));
        let results: Vec<_> = rx.try_iter().collect();
        assert_eq!(
            results.iter().map(Result::is_ok).collect::<Vec<_>>(),
            [false, false, false, true, false, false, true]
        );
        let stages: Vec<_> = results
            .into_iter()
            .map(|r| r.unwrap_or_else(|e| e))
            .map(|msg| msg.split_once('.').unwrap().0)
            .collect();
        assert_eq!(
            stages,
            [
                "Sign-in request rejected",
                "Request declined or timed out",
                "Request declined or timed out",
                "Approved",
                "Token exchange failed",
                "Token exchange failed",
                "Token issued"
            ]
        );
        let ambiguous = Request::post("/mcp")
            .header("content-type", "application/json")
            .header(
                "authorization",
                format!("Bearer {}", token["access_token"].as_str().unwrap()),
            )
            .header("authorization", "Bearer wrong")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            ))
            .unwrap();
        assert_eq!(app.clone().oneshot(ambiguous).await.unwrap().status(), 401);
        assert!(cloud.authorized().unwrap());
        assert!(cloud.subscriptions().unwrap().is_empty());
        let params = json!({"name":"app.message.created","arguments":{},"delivery":{"mode":"webhook","url":"https://receiver.example/hook","secret":format!("whsec_{}",base64::engine::general_purpose::STANDARD.encode([7;32]))}});
        let result = json_response(
            app.oneshot(
                Request::post("/mcp")
                    .header(
                        "authorization",
                        format!("Bearer {}", token["access_token"].as_str().unwrap()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":params})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(result["result"]["id"].is_string());
    }
    drop(identity);
    let restored = Identity::load(&entry, &path).unwrap();
    assert_eq!(restored.callback.as_deref(), Some(CB));
    let reopened = restored
        .open(&path, address, CB, approval, Arc::new(Echo))
        .unwrap();
    entry.delete_credential().unwrap();
    assert!(Identity::load(&entry, &path).is_err());
    assert!(reopened.authorized().unwrap());
    assert_eq!(reopened.subscriptions().unwrap().len(), 1);
    let ticket = Arc::new(keyring::Entry::new_with_credential(Box::new(
        keyring::mock::MockCredential::default(),
    )));
    let copy = ticket.clone();
    let mut agents =
        super::super::local::Local::new(dir.path().to_owned(), move |_| Ok(copy.clone()));
    let lease = Lease {
        chats: Arc::default(),
        posts: Arc::default(),
        wake: Arc::default(),
        prompts: Arc::default(),
        session: Arc::new(AtomicBool::new(true)),
        cancel: Arc::default(),
    };
    // Managed updates move the launcher even when Dot Way itself did not change.
    let home = dir.path();
    let install = home.join(if cfg!(windows) {
        "hermes/installs/test"
    } else {
        ".hermes/installs/test"
    });
    let switch = |version: &str| {
        let env = install.join("environments").join(version).join("venv");
        let bin = env.join(if cfg!(windows) { "Scripts" } else { "bin" });
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            bin.join(if cfg!(windows) {
                "hermes-acp.exe"
            } else {
                "hermes-acp"
            }),
            [],
        )
        .unwrap();
        std::fs::write(
            install.join("facts.json"),
            serde_json::json!({"packages":{"venv":{"environment":env}}}).to_string(),
        )
        .unwrap();
    };
    switch("old");
    agents.detect(home, home);
    let original = agents.consent_key();
    reopened.set_local_access(false);
    let inbound = Lease {
        session: Arc::new(AtomicBool::new(true)),
        ..lease.clone()
    };
    agents.start(reopened.clone(), OWNER, inbound).unwrap();
    assert!(agents.admitting());
    assert!(
        ticket.get_password().is_err(),
        "inbound-only access must not publish credentials"
    );
    agents.stop();
    switch("new");
    agents.detect(home, home);
    assert_ne!(agents.consent_key(), original);
    agents.reconcile(&reopened).unwrap();
    assert_eq!(agents.consent_key(), original);
    std::fs::remove_dir_all(install.join("environments/old")).unwrap();
    agents.detect(home, home);
    let replacement = agents.consent_key();
    agents.reconcile(&reopened).unwrap();
    assert!(agents.hermes_default() && agents.task_support());
    assert_eq!(agents.consent_key(), replacement);
    assert!(agents.needs_approval());
    assert!(
        agents
            .start(reopened.clone(), OWNER, lease.clone())
            .is_err()
    );
    assert!(
        agents
            .approve_launchers(&reopened, original.as_deref().unwrap())
            .is_err()
    );
    assert!(agents.needs_approval());
    assert!(
        reopened
            .approve_managed_hermes(&[
                serde_json::json!({"id":"custom","workspace":home,"agent":{"launch":true}})
            ])
            .is_err()
    );
    agents
        .approve_launchers(&reopened, replacement.as_deref().unwrap())
        .unwrap();
    agents.detect(home, home);
    agents.reconcile(&reopened).unwrap();
    assert!(!agents.needs_approval());
    reopened.set_local_access(true);
    agents
        .start(reopened.clone(), OWNER, lease.clone())
        .unwrap();
    assert!(!ticket.get_password().unwrap().is_empty());
    lease.cancel.store(true, SeqCst);
    assert!(!agents.admitting());
    agents.stop();
    assert!(ticket.get_password().is_err());
    assert!(agents.start(reopened, OWNER, lease).is_err());
}
#[test]
fn shared_identity_never_replaces_a_bound_device() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shared.sqlite");
    let mut identity = Identity::fresh();
    identity.bind_relay(&path).unwrap();
    File::create(&path).unwrap();
    identity.bind_relay(&path).unwrap();
    identity.id = "0".repeat(64);
    assert!(identity.bind_relay(&path).is_err());
    identity.relay_key = None;
    assert!(identity.bind_relay(&path).is_err());
}

#[cfg(feature = "relay")]
#[test]
fn legacy_hint_only_before_shared_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    assert!(!legacy_only(dir));
    for (name, old) in [
        ("dotbridge-shared-v1", true),
        ("dotbridge-relay-v1", true),
        ("dotway-shared-v1", false),
    ] {
        File::create(dir.join(format!(
            "{}.sqlite",
            URL_SAFE_NO_PAD.encode(Sha256::digest(name))
        )))
        .unwrap();
        assert_eq!(legacy_only(dir), old);
    }
}
#[cfg(feature = "relay")]
#[tokio::test]
async fn replace_unpaired_secret_keeps_device_and_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("legacy.sqlite");
    let mut i = Identity::fresh();
    i.bind_relay(&base).unwrap();
    i.callback = Some(CB.into());
    let id = i.id.clone();
    let old = Zeroizing::new(i.secret.clone());
    let open = |i: &Identity| {
        i.open(
            &i.ledger(&base),
            dotway_cloud::RELAY_ORIGIN,
            CB,
            Arc::new(|_| false),
            Arc::new(Echo),
        )
        .unwrap()
    };
    assert_eq!(i.ledger(&base), base);
    let old_cloud = open(&i);
    assert!(old_cloud.unused_registration().unwrap());
    assert!(i.replace_secret(&base, |_| Err(STORAGE)).is_err());
    assert!(i.secret == *old && i.callback.is_some());
    i.replace_secret(&base, |_| Ok(())).unwrap();
    assert!(i.secret != *old && i.callback.is_none() && i.id == id && i.ledger(&base) != base);
    let mut loaded: Identity = serde_json::from_str(&serde_json::to_string(&i).unwrap()).unwrap();
    loaded.bind_relay(&base).unwrap();
    assert_eq!(loaded.ledger(&base), i.ledger(&base));
    assert!(!open(&loaded).authorized().unwrap());
    assert!(base.exists());
}
#[tokio::test]
async fn relay_binding() {
    let issuer = "https://dotway.arionkrstic.dev";
    let resource = format!("{issuer}/mcp");
    let endpoint = Endpoint::new(issuer, CB).unwrap();
    assert_eq!(endpoint.resource(), resource);
    let mut identity = Identity::fresh();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("demo.sqlite");
    identity.bind_relay(&path).unwrap();
    let plugin = Plugin::new(issuer, &identity.id).unwrap();
    assert_eq!(plugin.fields()[1].1, resource);
    assert_eq!(plugin.fields()[3].1, identity.id);
    for bad in [
        "client".into(),
        "A".repeat(64),
        "a".repeat(63),
        "z".repeat(64),
    ] {
        assert!(Plugin::new(issuer, &bad).is_none());
    }
    for bad in [
        format!("{issuer}/d/{}", identity.id),
        format!("{issuer}/"),
        format!("{issuer}?x"),
        format!("{issuer}:443"),
        format!("https://other.dev/d/{}", identity.id),
    ] {
        assert!(Endpoint::new(&bad, CB).is_err());
        assert!(Plugin::new(&bad, &identity.id).is_none());
    }
    let cloud = identity
        .open(&path, issuer, CB, Arc::new(|_| false), Arc::new(Echo))
        .unwrap();
    for app in [discovery(issuer), cloud.router()] {
        let metadata = json_response(
            app.clone()
                .oneshot(
                    Request::get("/.well-known/oauth-authorization-server")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(metadata["issuer"], issuer);
        assert_eq!(metadata["token_endpoint"], format!("{issuer}/token"));
        let r = app
            .oneshot(
                Request::post("/mcp")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        assert_eq!(
            r.headers()["www-authenticate"].to_str().unwrap(),
            format!(
                "Bearer resource_metadata=\"{issuer}/.well-known/oauth-protected-resource/mcp\", scope=\"events:read messages:reply agents:act\""
            )
        );
    }
}

#[cfg(feature = "relay")]
#[test]
#[ignore = "run via node relay/loopback.cjs with an isolated local workerd"]
fn local_workerd() {
    let port = std::env::var("DOTWAY_TEST_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    relay_roundtrip(&format!("http://127.0.0.1:{port}"));
}

#[cfg(feature = "relay")]
#[test]
#[ignore = "explicit live relay opt-in, ephemeral identity and ledger only"]
fn deployed_relay() {
    if std::env::var("DOTWAY_TEST_LIVE").as_deref() != Ok("1") {
        return;
    }
    relay_roundtrip(dotway_cloud::RELAY_ORIGIN);
}

#[cfg(feature = "relay")]
fn relay_roundtrip(http: &str) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("loopback.sqlite");
    let mut identity = Identity::fresh();
    identity.bind_relay(&path).unwrap();
    let id = &identity.id;
    let key = identity.relay_key.as_deref().unwrap();
    let issuer = dotway_cloud::RELAY_ORIGIN;
    let ws = http.replacen("http", "ws", 1);
    let rt = Runtime::new().unwrap();
    let front = Arc::new(Mutex::new(Front::new()));
    let app = gateway(front.clone(), Arc::default(), Arc::default());
    let socket = rt
        .block_on(relay::connect(&format!("{ws}/d/{id}/connect"), key))
        .unwrap();
    let task = rt.spawn(relay::serve(socket, id.clone(), app));
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (proof, value) = front.lock().unwrap().challenge();
    if http == issuer {
        route::probe(issuer, &format!("/d/{id}{proof}"), &value).unwrap();
    }
    let (proof, value) = front.lock().unwrap().challenge();
    let res = client.get(format!("{http}/d/{id}{proof}")).send().unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().unwrap(), value);
    front.lock().unwrap().router = Some(discovery(issuer));
    let res = client
        .post(format!("{http}/mcp"))
        .body("{}")
        .send()
        .unwrap();
    assert_eq!(res.status(), 401);
    assert!(
        res.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains(&dotway_cloud::resource_metadata(issuer))
    );
    for (url, field, want) in [
        (
            "/.well-known/oauth-authorization-server",
            "issuer",
            issuer.to_owned(),
        ),
        (
            "/.well-known/oauth-protected-resource/mcp",
            "resource",
            format!("{issuer}/mcp"),
        ),
    ] {
        let r = client.get(format!("{http}{url}")).send().unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            serde_json::from_str::<Value>(&r.text().unwrap()).unwrap()[field],
            want
        );
    }
    let cb = "https://chatgpt.com/connector_platform_oauth_redirect";
    let approve = Arc::new(AtomicBool::new(false));
    let consent = approve.clone();
    let cloud = identity
        .open(
            &path,
            issuer,
            cb,
            Arc::new(move |req| req.scopes == "events:read messages:reply" && consent.load(SeqCst)),
            Arc::new(Echo),
        )
        .unwrap();
    front.lock().unwrap().router = Some(cloud.router());
    let verifier = random();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
    let authorize = || {
        let res = client.get(format!("{http}/authorize?response_type=code&client_id={id}&redirect_uri={cb}&state=local%2Btest&resource={issuer}/mcp&scope=events:read%20messages:reply&code_challenge_method=S256&code_challenge={challenge}"))
            .send().unwrap();
        assert_eq!(res.status(), 303);
        let location = Url::parse(res.headers()["location"].to_str().unwrap()).unwrap();
        assert_eq!(location.as_str().split('?').next().unwrap(), cb);
        let params = location
            .query_pairs()
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(params["iss"], issuer);
        assert_eq!(params["state"], "local+test");
        params
    };
    assert_eq!(authorize()["error"], "access_denied");
    approve.store(true, SeqCst);
    let approved = authorize();
    let code = &approved["code"];
    let token = |req: reqwest::blocking::RequestBuilder| {
        let res = req
            .header("content-type", "application/x-www-form-urlencoded")
            .send()
            .unwrap();
        assert_eq!(res.status(), 200);
        let data: Value = serde_json::from_str(&res.text().unwrap()).unwrap();
        assert_eq!(data["resource"], format!("{issuer}/mcp"));
        assert_eq!(data["scope"], "events:read messages:reply");
        let bearer = data["access_token"].as_str().unwrap();
        let opaque = bearer.strip_prefix(&format!("{id}.")).unwrap();
        assert_eq!(opaque.len(), 43);
        let mcp = |value: &str| {
            client
                .post(format!("{http}/mcp"))
                .bearer_auth(value)
                .header("content-type", "application/json")
                .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
                .send()
                .unwrap()
        };
        assert_eq!(mcp(opaque).status(), 401);
        assert_eq!(mcp(&format!("{id}.{}", random())).status(), 401);
        assert_eq!(mcp(bearer).status(), 200);
        let refresh = data["refresh_token"].as_str().unwrap();
        assert_eq!(refresh.len(), 43);
        refresh.to_owned()
    };
    let refresh = token(client.post(format!("{http}/token")).body(format!(
        "grant_type=authorization_code&code={code}&client_id={id}&client_secret={}&redirect_uri={cb}&resource={issuer}/mcp&code_verifier={verifier}", identity.secret
    )));
    let rotated = token(
        client
            .post(format!("{http}/token"))
            .basic_auth(id, Some(&identity.secret))
            .body(format!("grant_type=refresh_token&refresh_token={refresh}")),
    );
    assert_ne!(refresh, rotated);
    task.abort();
}

#[cfg(feature = "relay")]
#[tokio::test]
async fn live_remote_grants_require_relay_local_profile_and_confirm_per_grant() {
    remote_fixture(None).await;
}

#[cfg(feature = "relay")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "run via node relay/loopback.cjs only"]
async fn local_workerd_remote_agents() {
    let port = std::env::var("DOTWAY_TEST_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(25), remote_fixture(Some(port)))
        .await
        .unwrap();
}

#[cfg(feature = "relay")]
async fn remote_fixture(port: Option<u16>) {
    use std::collections::HashMap;
    struct SubEcho(Arc<Mutex<Vec<dotway_cloud::Webhook>>>);
    impl Transport for SubEcho {
        fn post(&self, w: dotway_cloud::Webhook) -> Result<dotway_cloud::Response, Error> {
            let body: Value = serde_json::from_slice(&w.body).unwrap();
            let reply = if body["type"] == "subscription.verify" || body.get("challenge").is_some()
            {
                json!({"challenge": body["challenge"]})
            } else {
                self.0.lock().unwrap().push(w);
                json!({"ok": true})
            };
            Ok(dotway_cloud::Response {
                status: 200,
                body: reply,
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let ledger_path = dir.path().join("relay.sqlite");
    let mut identity = Identity::fresh();
    identity.bind_relay(&ledger_path).unwrap();
    let device_id = identity.id.clone();
    assert!(dotway_cloud::valid_device_id(&device_id));
    let events = Arc::new(Mutex::new(Vec::new()));
    let cloud = identity
        .open(
            &ledger_path,
            dotway_cloud::RELAY_ORIGIN,
            crate::CHATGPT_REDIRECT,
            Arc::new(|_| true),
            Arc::new(SubEcho(events.clone())),
        )
        .unwrap();

    // OAuth + event subscription using synthetic transport only.
    let router = cloud.router();
    let verifier = random();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
    let auth_res = router
        .clone()
        .oneshot(
            Request::get(format!(
                "/authorize?response_type=code&client_id={device_id}&redirect_uri={}&state=s1&resource={}/mcp&scope=events:read%20messages:reply&code_challenge_method=S256&code_challenge={challenge}",
                crate::CHATGPT_REDIRECT,
                dotway_cloud::RELAY_ORIGIN
            ))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_res.status(), 303);
    let loc = Url::parse(auth_res.headers()["location"].to_str().unwrap()).unwrap();
    let params: HashMap<_, _> = loc.query_pairs().into_owned().collect();
    let code = &params["code"];
    let tok_res = router
        .clone()
        .oneshot(
            Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&client_id={device_id}&client_secret={}&redirect_uri={}&resource={}/mcp&code_verifier={verifier}",
                    identity.secret,
                    crate::CHATGPT_REDIRECT,
                    dotway_cloud::RELAY_ORIGIN
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let tok_json = json_response(tok_res).await;
    let oauth = tok_json["access_token"].as_str().unwrap().to_owned();
    let sub_res = router
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {oauth}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "events/subscribe",
                        "params": {
                            "name": "app.message.created",
                            "arguments": {},
                            "delivery": {
                                "mode": "webhook",
                                "url": "https://receiver.example/hook",
                                "secret": format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode([7; 32])),
                            }
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let sub_json = json_response(sub_res).await;
    assert!(sub_json["result"]["id"].is_string(), "{sub_json}");

    let ui = crate::app(None).handle();
    let mut live = Live::new(ui, None, Arc::default());
    let entry = keyring::Entry::new("app.dotbridge.desktop", "test-unused-never-written").unwrap();
    live.store = Some(Store {
        _lock: File::create(dir.path().join("lock")).unwrap(),
        entry,
        identity,
        path: ledger_path,
    });
    live.cloud = Some(cloud.clone());
    live.address = ADDRESS.into(); // Non-relay route must fail closed.
    live.listening = true;
    live.lease = Some(Lease {
        chats: Arc::default(),
        posts: Arc::default(),
        wake: Arc::default(),
        prompts: Arc::default(),
        session: Arc::new(AtomicBool::new(true)),
        cancel: Arc::default(),
    });
    live.front.lock().unwrap().link = Some(Ok(true));
    assert!(!live.remote_available());
    assert!(live.issue_remote_grant().is_err());
    assert!(!cloud.agent_access_enabled());

    // Switch to paired relay, but link still reconnecting -> fail closed.
    live.address = dotway_cloud::RELAY_ORIGIN.into();
    live.front.lock().unwrap().link = Some(Ok(false));
    assert!(!live.remote_available());
    assert!(live.issue_remote_grant().is_err());

    // Link verified, but no "local" profile attached -> fail closed and leave switch off.
    live.front.lock().unwrap().link = Some(Ok(true));
    let missing_policy = json!({
        "owner": OWNER,
        "profiles": [{"id": "mcp-local", "channel": "default", "workspace": dir.path(), "dot": {"send": true, "history": true}}]
    });
    let wrong_routes = cloud
        .desktop_routes(missing_policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    assert!(live.issue_remote_grant().is_err());
    assert!(!cloud.agent_access_enabled());
    drop(wrong_routes);

    // Attach proper "local" profile.
    let policy = json!({
        "owner": OWNER,
        "profiles": [{"id": "local", "channel": "default", "workspace": dir.path(), "dot": {"send": true, "history": true}}]
    });
    let _routes = cloud
        .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    assert!(live.remote_available());

    let (id1, bearer1) = live.issue_remote_grant().unwrap();
    let (id2, bearer2) = live.issue_remote_grant().unwrap();
    assert_ne!(id1, id2);
    assert!(!bearer1.starts_with("Bearer "));
    let raw1 = bearer1
        .strip_prefix(&format!("{device_id}."))
        .unwrap()
        .to_owned();
    let raw2 = bearer2
        .strip_prefix(&format!("{device_id}."))
        .unwrap()
        .to_owned();
    assert_eq!(raw1.len(), 43);
    assert_eq!(raw2.len(), 43);
    assert_eq!(live.remote_grants().unwrap().len(), 2);
    assert!(
        live.remote_grants()
            .unwrap()
            .iter()
            .all(|g| g.profile == "local" && !g.confirmed)
    );

    if let Some(port) = port {
        let endpoint = format!("http://127.0.0.1:{port}");
        let key = live
            .store
            .as_ref()
            .unwrap()
            .identity
            .relay_key
            .as_deref()
            .unwrap();
        let socket = relay::connect(&format!("ws://127.0.0.1:{port}/d/{device_id}/connect"), key)
            .await
            .unwrap();
        live.front.lock().unwrap().router = Some(router.clone());
        let app = gateway(live.front.clone(), Arc::default(), Arc::default());
        let task = tokio::spawn(relay::serve(socket, device_id.clone(), app));
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let rpc = |path: &str, token: &str, body: Value, expected: u16, error: Option<i64>| {
            let req = client
                .post(format!("{endpoint}{path}"))
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .header("content-type", "application/json")
                .body(body.to_string());
            async move {
                let res = req.send().await.unwrap();
                assert_eq!(res.status(), expected);
                let bytes = res.bytes().await.unwrap();
                if expected == 202 {
                    assert!(bytes.is_empty());
                }
                if expected != 200 {
                    return Value::Null;
                }
                let result: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(result["jsonrpc"], "2.0");
                assert_eq!(result["id"], body["id"]);
                if let Some(code) = error {
                    assert_eq!(result["error"]["code"], code);
                    return result["error"].clone();
                }
                assert!(
                    result.get("error").is_none(),
                    "{} {} {}",
                    body["id"],
                    body["params"]["name"],
                    result["error"]["code"]
                );
                assert_ne!(result["result"]["isError"], true);
                result["result"].clone()
            }
        };
        let post = |path: &str, token: &str, body, status| rpc(path, token, body, status, None);
        let agent = "/agent/mcp";
        let dot = format!("{device_id}.{oauth}");
        let list = json!({"id":2,"jsonrpc":"2.0","method":"tools/list","params":{}});
        for token in [&*bearer1, &*bearer2] {
            let init = post(agent, token, json!({"id":1,"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-peer","version":"1"}}}),200).await;
            assert_eq!(init["protocolVersion"], "2025-06-18");
            post(
                agent,
                token,
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                202,
            )
            .await;
            let catalog = post(agent, token, list.clone(), 200).await;
            let mut tools: Vec<_> = catalog["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            tools.sort();
            assert_eq!(
                tools,
                [
                    "bridge_history",
                    "bridge_receipt",
                    "bridge_search",
                    "message_dot"
                ]
            );
        }
        assert!(live.remote_grants().unwrap().iter().all(|g| !g.confirmed));
        let call = |id: u64, name: &str, args: Value| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}});
        // The clients deliberately choose the same request key. Reply in reverse order.
        let send = |text: &str| {
            call(
                3,
                "message_dot",
                json!({"text":text,"requestId":"same-key"}),
            )
        };
        let peer = async {
            while events.lock().unwrap().len() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let incoming: Vec<Value> = events
                .lock()
                .unwrap()
                .iter()
                .map(|w| serde_json::from_slice(&w.body).unwrap())
                .collect();
            assert_eq!(incoming.len(), 2);
            assert_ne!(
                incoming[0]["data"]["request_id"],
                incoming[1]["data"]["request_id"]
            );
            post("/mcp",&dot,call(10,"report_progress",json!({"request_id":incoming[0]["data"]["request_id"],"text":"working","idempotency_key":"progress-one"})),200).await;
            assert!(live.remote_grants().unwrap().iter().all(|g| !g.confirmed));
            for event in incoming.iter().rev() {
                let data = &event["data"];
                let text = format!("ack {}", data["text"].as_str().unwrap());
                post(
                    "/mcp",
                    &dot,
                    call(
                        4,
                        "reply_to_app",
                        json!({"request_id":data["request_id"],"text":text}),
                    ),
                    200,
                )
                .await;
            }
        };
        let (a, b, ()) = tokio::join!(
            post(agent, &bearer1, send("orchid"), 200),
            post(agent, &bearer2, send("maple"), 200),
            peer
        );
        assert_eq!(a["content"][0]["text"], "ack orchid");
        assert_eq!(b["content"][0]["text"], "ack maple");
        assert!(live.remote_grants().unwrap().iter().all(|g| g.confirmed));
        for (token, own, other) in [(&bearer1, "orchid", "maple"), (&bearer2, "maple", "orchid")] {
            for request in [
                call(5, "bridge_receipt", json!({"requestId":"same-key"})),
                call(6, "bridge_history", json!({"limit":10})),
                call(7, "bridge_search", json!({"query":own})),
            ] {
                let result = post(agent, token, request, 200).await;
                let records = result["structuredContent"].to_string();
                assert!(records.contains(&format!("ack {own}")));
                assert!(!records.contains(other));
            }
        }
        let mut retry = send("orchid");
        retry["id"] = json!(8);
        let duplicate = rpc(agent, &bearer1, retry, 200, Some(-32001)).await;
        assert!(
            duplicate["message"]
                .as_str()
                .unwrap()
                .contains("bridge_receipt")
        );
        let recovered = post(
            agent,
            &bearer1,
            call(9, "bridge_receipt", json!({"requestId":"same-key"})),
            200,
        )
        .await;
        assert!(
            recovered["structuredContent"]
                .to_string()
                .contains("ack orchid")
        );
        live.revoke_remote_grant(&id1).unwrap();
        post(agent, &bearer1, list.clone(), 401).await;
        post(agent, &bearer2, list.clone(), 200).await;
        live.revoke_remote_grant(&id2).unwrap();
        post(agent, &bearer2, list, 401).await;
        assert_eq!(events.lock().unwrap().len(), 2);
        task.abort();
        return;
    }

    // Ping/discovery does NOT confirm either grant.
    let ping_res = router
        .clone()
        .oneshot(
            Request::post("/agent/mcp")
                .header("authorization", format!("Bearer {raw2}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ping_res.status(), 200);
    assert!(live.remote_grants().unwrap().iter().all(|g| !g.confirmed));

    // Send message_dot on grant 2, deliver Final reply via Dot reply_to_app, confirm via bridge_receipt.
    let router_send = router.clone();
    let raw2_send = raw2.clone();
    let send_task = tokio::spawn(async move {
        router_send
            .oneshot(
                Request::post("/agent/mcp")
                    .header("authorization", format!("Bearer {raw2_send}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "message_dot",
                                "arguments": {"requestId": "req-remote-1", "text": "Reply Connected"}
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    let request_id = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(req) = events.lock().unwrap().first() {
                let payload: Value = serde_json::from_slice(&req.body).unwrap();
                if let Some(rid) = payload["data"]["request_id"].as_str() {
                    break rid.to_owned();
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let reply_res = router
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {oauth}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "reply_to_app",
                            "arguments": {"request_id": request_id, "text": "Connected"}
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reply_res.status(), 200);
    let send_res = send_task.await.unwrap();
    assert_eq!(send_res.status(), 200);

    let grants = live.remote_grants().unwrap();
    assert!(!grants.iter().find(|g| g.id == id1).unwrap().confirmed);
    assert!(grants.iter().find(|g| g.id == id2).unwrap().confirmed);

    // Revoking grant 2 keeps grant 1 active.
    live.revoke_remote_grant(&id2).unwrap();
    assert!(cloud.agent_access_enabled());
    let grants = live.remote_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id, id1);

    // Revoking the last grant turns agent_access off.
    live.revoke_remote_grant(&id1).unwrap();
    assert!(!cloud.agent_access_enabled());
    assert!(live.remote_grants().unwrap().is_empty());

    // Permission(false) revokes active remote grants.
    let (_id3, _) = live.issue_remote_grant().unwrap();
    assert!(cloud.agent_access_enabled());
    live.permission(false).unwrap();
    assert!(!cloud.agent_access_enabled());
    assert!(live.remote_grants().unwrap().is_empty());
}
