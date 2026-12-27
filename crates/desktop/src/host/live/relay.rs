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
    .map_err(|_| UNAVAILABLE)?;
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
            ("GET", path) if self.body.is_empty() => {
                path.starts_with("/authorize?")
                    || path
                        .strip_prefix("/.well-known/dotbridge-")
                        .is_some_and(|p| {
                            p.len() == 43
                                && p.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                        })
            }
            _ => false,
        }
    }
    async fn dispatch(self, app: Router) -> Message {
        let mut req = Request::builder()
            .method(self.method.as_str())
            .uri(self.path);
        for (k, v) in self.headers {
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

pub(super) async fn serve(mut ws: Socket, device: String, app: Router) {
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
        message=ws.next()=>match message {
        Some(Ok(Message::Text(text)))=>{
        let Ok(frame)=serde_json::from_str::<Frame>(&text) else {break;};
        if !frame.valid(&device) || jobs.len()>=16 {break;}
        jobs.spawn(frame.dispatch(app.clone()));
        },
        Some(Ok(Message::Ping(_)|Message::Pong(_)))=>continue,
        _=>break,
        },
        reply=jobs.join_next(),if !jobs.is_empty()=>{
        let Some(Ok(reply))=reply else {break;};
        if !matches!(tokio::time::timeout(Duration::from_secs(5),ws.send(reply)).await,Ok(Ok(()))){break;}
        }
        }
    }
}
