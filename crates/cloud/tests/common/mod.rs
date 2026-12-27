pub use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
pub use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
pub use dotway_cloud::*;
pub use hmac::{Hmac, Mac};
pub use serde_json::{Value, json};
pub use sha2::{Digest, Sha256};
pub use std::{
    path::Path,
    sync::{Arc, Mutex},
};
pub use tower::ServiceExt;

#[derive(Default)]
pub struct Fake(pub Mutex<Vec<Value>>);
impl Transport for Fake {
    fn post(&self, w: Webhook) -> Result<Response, Error> {
        assert_eq!(w.url, "https://receiver.example/hook");
        let mut mac = Hmac::<Sha256>::new_from_slice(&[7; 32]).unwrap();
        mac.update(format!("{}.{}.", w.id, w.timestamp).as_bytes());
        mac.update(&w.body);
        assert_eq!(
            w.signature,
            format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
        );
        let v: Value = serde_json::from_slice(&w.body).unwrap();
        self.0.lock().unwrap().push(v.clone());
        if v["data"]["text"] == "uncertain" {
            return Err(Error::Uncertain);
        }
        Ok(Response {
            status: 200,
            body: json!({"challenge":v["challenge"]}),
        })
    }
}
pub fn open(path: &Path, f: Arc<Fake>) -> Cloud {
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
        f,
    )
    .unwrap()
}
pub async fn request(app: Router, r: Request<Body>) -> (u16, axum::http::HeaderMap, Value) {
    let r = app.oneshot(r).await.unwrap();
    let (s, b) = r.into_parts();
    (
        s.status.as_u16(),
        s.headers,
        serde_json::from_slice(&to_bytes(b, 100000).await.unwrap()).unwrap_or_default(),
    )
}
pub async fn login(c: &Cloud) -> String {
    login_with(c, "").await
}
pub async fn login_with(c: &Cloud, extra: &str) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43)));
    let url = format!(
        "/authorize?response_type=code&client_id=app&redirect_uri=https://chatgpt.com/connector/oauth/callback&state=random&resource=https://bridge.example/mcp&code_challenge_method=S256&code_challenge={challenge}&scope=events:read%20messages:reply{extra}"
    );
    let get = |url: String| request(c.router(), Request::get(url).body(Body::empty()).unwrap());
    assert_eq!(get(url.replace("callback", "callback-evil")).await.0, 400);
    let (_, h, _) = get(url).await;
    let loc = url::Url::parse(h["location"].to_str().unwrap()).unwrap();
    assert!(
        loc.query_pairs()
            .any(|(k, v)| k == "iss" && v == "https://bridge.example")
    );
    let code = loc
        .query_pairs()
        .find(|p| p.0 == "code")
        .unwrap()
        .1
        .into_owned();
    let post = || {
        request(c.router(),Request::post("/token").header("content-type","application/x-www-form-urlencoded").body(Body::from(format!("grant_type=authorization_code&code={code}&client_id=app&client_secret={}&redirect_uri=https://chatgpt.com/connector/oauth/callback&resource=https://bridge.example/mcp&code_verifier={}","x".repeat(32),"v".repeat(43)))).unwrap())
    };
    let (_, _, v) = post().await;
    assert_eq!(post().await.0, 400);
    v["access_token"].as_str().unwrap().into()
}
pub async fn rpc(c: &Cloud, t: &str, m: &str, p: Value) -> Value {
    let (s, _, v) = request(
        c.router(),
        Request::post("/mcp")
            .header("authorization", format!("Bearer {t}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"id":1,"jsonrpc":"2.0","method":m,"params":p}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    if s == 401 {
        return json!(401);
    }
    assert_eq!(s, 200);
    v
}
pub fn sub() -> Value {
    json!({"name":"app.message.created","arguments":{},"delivery":{"mode":"webhook","url":"https://receiver.example/hook","secret":format!("whsec_{}",STANDARD.encode([7;32]))}})
}
