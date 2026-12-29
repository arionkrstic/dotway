//! Outbound only. Dispatch protocol frames to the existing gated router, never to a URL or port.
use super::*;
use axum::body::{Body, to_bytes};
use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeMap;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, client::IntoClientRequest, protocol::WebSocketConfig},
};

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
const UNAVAILABLE: Fault = "Dot Way relay unavailable. Try again or choose another connection.";

pub(super) async fn connect(url: &str, key: &str) -> Result<Socket, Fault> {
    // Velopack also enables aws-lc. Tungstenite needs an unambiguous TLS default.
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    let mut request = url.into_client_request().map_err(|_| UNAVAILABLE)?;
    let auth = Zeroizing::new(format!("Device {key}"));
    let mut value = axum::http::HeaderValue::from_str(&auth).map_err(|_| STORAGE)?;
    value.set_sensitive(true);
    request.headers_mut().insert("authorization", value);
    let limits = WebSocketConfig::default()
        .max_message_size(Some(1048576))
        .max_frame_size(Some(1048576));
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(10),
        connect_async_with_config(request, Some(limits), true),
    )
    .await
    .map_err(|_| UNAVAILABLE)?
    .map_err(|err| match err {
        tokio_tungstenite::tungstenite::Error::Http(response)
            if matches!(response.status().as_u16(), 401 | 403) =>
        {
            "The relay rejected this device. Check your registration."
        }
        _ => UNAVAILABLE,
    })?;
    Ok(ws)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    id: String,
    device: String,
    path: String,
    method: String,
    headers: BTreeMap<String, String>,
    body: String,
}
fn is_token_43(p: &str) -> bool {
    p.len() == 43
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn is_json_content_type(value: &str) -> bool {
    let mut parts = value.split(';');
    let Some(media) = parts.next() else {
        return false;
    };
    if !media.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(param), None) => param.split_once('=').is_some_and(|(k, v)| {
            let v = v.trim();
            k.trim().eq_ignore_ascii_case("charset")
                && (v.eq_ignore_ascii_case("utf-8") || v.eq_ignore_ascii_case("\"utf-8\""))
        }),
        _ => false,
    }
}

impl Frame {
    fn valid(&self, device: &str) -> bool {
        if self.device != device
            || self.id.len() != 36
            || self.body.len() > 131072
            || self.path.len() > 8300
            || self.headers.iter().any(|(k, v)| {
                !matches!(k.as_str(), "authorization" | "origin" | "content-type")
                    || v.len() > 4096
                    || v.contains(',')
            })
        {
            return false;
        }
        match (self.method.as_str(), self.path.as_str()) {
            ("POST", "/mcp" | "/token") => true,
            ("POST", "/agent/mcp") => {
                !self.body.is_empty()
                    && !self.headers.contains_key("origin")
                    && self
                        .headers
                        .get("authorization")
                        .is_some_and(|v| v.strip_prefix("Bearer ").is_some_and(is_token_43))
                    && self
                        .headers
                        .get("content-type")
                        .is_some_and(|v| is_json_content_type(v))
            }
            ("GET", path) if self.body.is_empty() => {
                path.starts_with("/authorize?")
                    || path
                        .strip_prefix("/.well-known/dotbridge-")
                        .is_some_and(is_token_43)
            }
            _ => false,
        }
    }
    async fn dispatch(self, app: Router) -> Message {
        let mut req = Request::builder()
            .method(self.method.as_str())
            .uri(self.path);
        for (k, v) in self.headers {
            if k == "authorization" {
                if let Ok(mut value) = axum::http::HeaderValue::from_str(&v) {
                    value.set_sensitive(true);
                    req = req.header(k, value);
                    continue;
                }
            }
            req = req.header(k, v);
        }
        let res = match req.body(Body::from(self.body)) {
            Ok(req) => app.oneshot(req).await.unwrap(),
            Err(_) => StatusCode::BAD_REQUEST.into_response(),
        };
        let (parts, body) = res.into_parts();
        let mut headers = BTreeMap::new();
        if let Some(location) = parts.headers.get("location").and_then(|h| h.to_str().ok()) {
            headers.insert("location", location);
        }
        let text = to_bytes(body, 524288)
            .await
            .ok()
            .and_then(|b| String::from_utf8(b.to_vec()).ok());
        let status = if text.is_some() {
            parts.status.as_u16()
        } else {
            502
        };
        let reply=serde_json::json!({"id":self.id,"status":status,"headers":headers,"body":text.unwrap_or_default()}).to_string();
        Message::Text(reply.into())
    }
}

#[test]
fn relay_tls_sends_client_hello_without_panicking() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("wss://{}/connect", listener.local_addr().unwrap());
            let peer = tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.read_u8().await.unwrap()
            });
            assert!(connect(&url, "fixture").await.is_err());
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), peer)
                    .await
                    .unwrap()
                    .unwrap(),
                0x16
            );
        });
}

#[test]
fn relay_recovers_without_a_click() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        use tokio_tungstenite::accept_async;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/connect", listener.local_addr().unwrap());
        let device = "b".repeat(64);
        let mut state = Front::new();
        state.link = Some(Ok(false));
        state.router = Some(Router::new().fallback(|| async { "ready" }));
        let front = Arc::new(Mutex::new(state));
        let app = gateway(front.clone(), Arc::default(), Arc::default());
        let observed = front.clone();
        let peer = tokio::spawn(async move {
            let mut first = accept_async(listener.accept().await.unwrap().0).await.unwrap();
            first.close(None).await.unwrap();
            let mut second = accept_async(listener.accept().await.unwrap().0).await.unwrap();
            while observed.lock().unwrap().link != Some(Ok(true)) {
                tokio::task::yield_now().await;
            }
            let request = serde_json::json!({"device":"b".repeat(64),"id":"x".repeat(36),"method":"POST","path":"/mcp","headers":{},"body":"{}"});
            second.send(Message::Text(request.to_string().into())).await.unwrap();
            let response = second.next().await.unwrap().unwrap();
            assert_eq!(serde_json::from_str::<serde_json::Value>(response.to_text().unwrap()).unwrap()["body"], "ready");
        });
        let host = tokio::spawn(supervise(url, Zeroizing::new("fixture".into()), device, app, front, |_,_,_| Ok(())));
        tokio::time::timeout(Duration::from_secs(3),peer).await.expect("relay did not reconnect").unwrap();
        host.abort();
        assert!(host.await.unwrap_err().is_cancelled());
    });
}

#[test]
fn relay_retries_failed_proof_but_stops_on_identity_mismatch() {
    use std::sync::atomic::AtomicUsize;
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("ws://{}/connect", listener.local_addr().unwrap());
            let front = Arc::new(Mutex::new(Front::new()));
            front.lock().unwrap().link = Some(Ok(false));
            let app = gateway(front.clone(), Arc::default(), Arc::default());
            let host = tokio::spawn(supervise(
                url,
                Zeroizing::new("fixture".into()),
                "b".repeat(64),
                app,
                front.clone(),
                |_, _, _| {
                    if CHECKS.fetch_add(1, SeqCst) == 0 {
                        Err(OFFLINE)
                    } else {
                        Err(route::MISMATCH)
                    }
                },
            ));
            tokio::time::timeout(Duration::from_secs(4), async {
                let _first = tokio_tungstenite::accept_async(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                let _second = tokio_tungstenite::accept_async(listener.accept().await.unwrap().0)
                    .await
                    .unwrap();
                host.await.unwrap();
            })
            .await
            .unwrap();
            assert_eq!(CHECKS.load(SeqCst), 2);
            assert_eq!(front.lock().unwrap().link, Some(Err(route::MISMATCH)));
        });
}

#[test]
fn frame_requires_matching_device() {
    let device = "a".repeat(64);
    let mut value = serde_json::json!({
        "id":"00000000-0000-0000-0000-000000000001", "device":device,
        "method":"POST", "path":"/mcp", "headers":{}, "body":"{}"
    });
    let frame: Frame = serde_json::from_value(value.clone()).unwrap();
    assert!(frame.valid(&device));
    assert!(!frame.valid(&"b".repeat(64)));
    value.as_object_mut().unwrap().remove("device");
    assert!(serde_json::from_value::<Frame>(value).is_err());
}

#[test]
fn agent_mcp_frame_validates_method_headers_and_body() {
    let device = "a".repeat(64);
    let secret = "B".repeat(43);
    let make = |method: &str, path: &str, headers: serde_json::Value, body: &str| {
        serde_json::from_value::<Frame>(serde_json::json!({
            "id":"00000000-0000-0000-0000-000000000001",
            "device":device,
            "method":method,
            "path":path,
            "headers":headers,
            "body":body,
        }))
        .unwrap()
    };
    assert!(
        make(
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
            }),
            "{}",
        )
        .valid(&device)
    );
    assert!(
        make(
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json; charset=UTF-8",
            }),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .valid(&device)
    );
    assert!(
        make(
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json; charset=\"utf-8\"",
            }),
            "{}",
        )
        .valid(&device)
    );
    // Wrong device, GET method, query string, empty body, Origin, bad auth, bad content-type.
    assert!(
        !make(
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
            }),
            "{}",
        )
        .valid(&"b".repeat(64))
    );
    for (method, path, headers, body) in [
        (
            "GET",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
            }),
            "",
        ),
        (
            "POST",
            "/agent/mcp?x=1",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
                "origin": "https://chatgpt.com",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {device}.{secret}"),
                "content-type": "application/json",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "content-type": "application/json",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {}", "B".repeat(42)),
                "content-type": "application/json",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "text/plain",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json; charset=latin1",
            }),
            "{}",
        ),
        (
            "POST",
            "/agent/mcp",
            serde_json::json!({
                "authorization": format!("Bearer {secret}"),
                "content-type": "application/json",
            }),
            "",
        ),
    ] {
        assert!(!make(method, path, headers, body).valid(&device));
    }
}

#[test]
fn agent_mcp_dispatch_preserves_202_and_marks_authorization_sensitive() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let device = "a".repeat(64);
            let secret = "B".repeat(43);
            let expected = format!("Bearer {secret}");
            let app = Router::new().fallback(move |req: Request| {
                let expected = expected.clone();
                async move {
                    assert_eq!(req.method(), "POST");
                    assert_eq!(req.uri().path(), "/agent/mcp");
                    let auth = req.headers().get("authorization").unwrap();
                    assert!(auth.is_sensitive());
                    assert_eq!(auth.to_str().unwrap(), expected);
                    assert!(req.headers().get("origin").is_none());
                    StatusCode::ACCEPTED
                }
            });
            let frame: Frame = serde_json::from_value(serde_json::json!({
                "id":"00000000-0000-0000-0000-000000000001",
                "device":device,
                "method":"POST",
                "path":"/agent/mcp",
                "headers":{
                    "authorization": format!("Bearer {secret}"),
                    "content-type": "application/json",
                },
                "body": r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            }))
            .unwrap();
            assert!(frame.valid(&device));
            let msg = frame.dispatch(app).await;
            let reply: serde_json::Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
            assert_eq!(reply["id"], "00000000-0000-0000-0000-000000000001");
            assert_eq!(reply["status"], 202);
            assert_eq!(reply["body"], "");
        });
}

// One owner for the socket. Keep the router, grants and ledger alive across reconnects.
pub(super) async fn supervise(
    url: String,
    key: Zeroizing<String>,
    device: String,
    app: Router,
    front: Arc<Mutex<Front>>,
    probe: fn(&str, &str, &str) -> Result<(), Fault>,
) {
    let mut delay = Duration::ZERO;
    loop {
        let started = Instant::now();
        let result = match connect(&url, &key).await {
            Ok(ws) => tokio::select! {
                _ = serve(ws, device.clone(), app.clone()) => Err(UNAVAILABLE),
                result = verify_link(&device, &front, probe) => result,
            },
            Err(e) => Err(e),
        };
        let retry = result == Err(UNAVAILABLE);
        {
            let mut state = front.lock().unwrap();
            state.proof = None;
            if state.link == Some(Ok(true)) && started.elapsed() >= Duration::from_secs(10) {
                delay = Duration::ZERO;
            }
            state.link = Some(if retry {
                Ok(false)
            } else {
                result.map(|_| false)
            });
        }
        if !retry {
            return;
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        delay = (delay * 2).clamp(Duration::from_millis(250), Duration::from_secs(8));
    }
}

async fn verify_link(
    device: &str,
    front: &Mutex<Front>,
    probe: fn(&str, &str, &str) -> Result<(), Fault>,
) -> Result<(), Fault> {
    loop {
        let (path, value) = front.lock().unwrap().challenge();
        let path = format!("/d/{device}{path}");
        let result =
            tokio::task::spawn_blocking(move || probe(dotway_cloud::RELAY_ORIGIN, &path, &value))
                .await
                .map_err(|_| UNAVAILABLE)?;
        {
            let mut state = front.lock().unwrap();
            state.proof = None;
            match result {
                Ok(()) => state.link = Some(Ok(true)),
                Err(route::MISMATCH) => return Err(route::MISMATCH),
                Err(_) => return Err(UNAVAILABLE),
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

pub(super) async fn serve(mut ws: Socket, device: String, app: Router) {
    let mut jobs = tokio::task::JoinSet::new();
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
        _=heartbeat.tick()=>{
            if awaiting_pong || !matches!(tokio::time::timeout(Duration::from_secs(5),ws.send(Message::Ping(Default::default()))).await,Ok(Ok(()))){break;}
            awaiting_pong = true;
        },
        message=ws.next()=>match message {
        Some(Ok(Message::Pong(_)))=>awaiting_pong=false,
        Some(Ok(Message::Text(text)))=>{
        let Ok(frame)=serde_json::from_str::<Frame>(&text) else {break;};
        if !frame.valid(&device) || jobs.len()>=16 {break;}
        jobs.spawn(frame.dispatch(app.clone()));
        },
        Some(Ok(Message::Ping(_)))=>continue,
        _=>break,
        },
        reply=jobs.join_next(),if !jobs.is_empty()=>{
        let Some(Ok(reply))=reply else {break;};
        if !matches!(tokio::time::timeout(Duration::from_secs(5),ws.send(reply)).await,Ok(Ok(()))){break;}
        }
        }
    }
}
