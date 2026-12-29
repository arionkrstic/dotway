use super::*;
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use tokio::task::spawn_blocking;
mod rpc;
const SCOPES: [&str; 3] = ["events:read", "messages:reply", "agents:act"];

impl Cloud {
    /// For in-process testing or mounting on a loopback-only listener.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/.well-known/oauth-protected-resource", get(resource))
            .route("/.well-known/oauth-protected-resource/mcp", get(resource))
            .route("/.well-known/oauth-authorization-server", get(metadata))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/mcp", post(mcp))
            .route("/agent/mcp", post(agent_mcp))
            .layer(DefaultBodyLimit::max(AGENT_MCP_MAX_BODY))
            .with_state(self.clone())
    }
    /// Pass port 0 to let the OS select a free loopback port.
    pub async fn bind(
        &self,
        port: u16,
    ) -> std::io::Result<(
        std::net::SocketAddr,
        tokio::task::JoinHandle<std::io::Result<()>>,
    )> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        let local = listener.local_addr()?;
        let router = self.router();
        Ok((
            local,
            tokio::spawn(async move { axum::serve(listener, router).await }),
        ))
    }
}
async fn resource(State(c): State<Cloud>) -> Json<Value> {
    let e = &c.0.config.endpoint;
    Json(
        json!({"resource":e.resource(),"authorization_servers":[e.issuer],"scopes_supported":SCOPES}),
    )
}
async fn metadata(State(c): State<Cloud>) -> Json<Value> {
    let i = &c.0.config.endpoint.issuer;
    Json(json!({"issuer":i,
        "authorization_response_iss_parameter_supported":true,
        "authorization_endpoint":format!("{i}/authorize"),"token_endpoint":format!("{i}/token"),"scopes_supported":SCOPES,"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["client_secret_post","client_secret_basic"],"code_challenge_methods_supported":["S256"]}))
}
#[derive(Deserialize)]
struct Auth {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    state: String,
    resource: String,
    scope: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
}
fn invalid() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error":"invalid_grant"})),
    )
        .into_response()
}
async fn authorize(State(c): State<Cloud>, Query(a): Query<Auth>) -> Response {
    let cfg = &c.0.config;
    let scope = a.scope.unwrap_or_else(|| SCOPES.join(" "));
    if a.client_id != cfg.client_id
        || a.redirect_uri != cfg.endpoint.callback
        || a.response_type != "code"
        || a.resource != cfg.endpoint.resource()
        || a.state.is_empty()
        || a.code_challenge_method != "S256"
        || !URL_SAFE_NO_PAD
            .decode(&a.code_challenge)
            .is_ok_and(|v| v.len() == 32)
        || scope.trim().is_empty()
        || !scope.split_whitespace().all(|s| SCOPES.contains(&s))
    {
        return invalid();
    }
    spawn_blocking(move || {
        let mut u = Url::parse(&a.redirect_uri).unwrap();
        u.query_pairs_mut()
            .append_pair("iss", &c.0.config.endpoint.issuer)
            .append_pair("state", &a.state);
        if !(c.0.config.approve)(Approval {
            client_id: a.client_id,
            callback: a.redirect_uri.clone(),
            scopes: scope.clone(),
        }) {
            u.query_pairs_mut().append_pair("error", "access_denied");
            return Redirect::to(u.as_str()).into_response();
        }
        let code = random();
        if c.update(|l| {
            l.grant(&code, "code", &scope, 60000, a.code_challenge);
            Ok(())
        })
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        u.query_pairs_mut().append_pair("code", &code);
        (
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            Redirect::to(u.as_str()),
        )
            .into_response()
    })
    .await
    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
impl Ledger {
    pub(super) fn grant(
        &mut self,
        value: &str,
        kind: &str,
        scope: &str,
        ttl: i64,
        challenge: String,
    ) {
        self.grants.retain(|_, g| g.expires > now());
        self.grants.insert(
            hash(value),
            Grant {
                kind: kind.into(),
                scope: scope.into(),
                expires: now() + ttl,
                challenge,
            },
        );
    }
    pub(super) fn access(&self, token: &str, scope: &str) -> Result<()> {
        let g = self.grants.get(&hash(token)).ok_or(Error::Denied)?;
        if g.kind != "access"
            || g.expires <= now()
            || (!scope.is_empty() && !g.scope.split_whitespace().any(|s| s == scope))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
#[derive(Deserialize)]
struct Token {
    grant_type: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    resource: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
}
async fn token(State(c): State<Cloud>, headers: HeaderMap, Form(t): Form<Token>) -> Response {
    let cfg = &c.0.config;
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
        .and_then(|s| STANDARD.decode(s).ok())
        .and_then(|v| String::from_utf8(v).ok());
    let auth = match (
        headers.get_all(header::AUTHORIZATION).iter().count(),
        basic,
        t.client_id,
        t.client_secret,
    ) {
        (1, Some(v), None, None) => same(&v, &format!("{}:{}", cfg.client_id, cfg.client_secret)),
        (0, None, Some(id), Some(secret)) => {
            id == cfg.client_id && same(&secret, &cfg.client_secret)
        }
        _ => false,
    };
    if !auth
        || t.resource
            .as_ref()
            .is_some_and(|r| r != &cfg.endpoint.resource())
    {
        return invalid();
    }
    let (kind, value) = match t.grant_type.as_str() {
        "authorization_code"
            if t.redirect_uri.as_ref() == Some(&cfg.endpoint.callback) && t.resource.is_some() =>
        {
            ("code", t.code)
        }
        "refresh_token" => ("refresh", t.refresh_token),
        _ => return invalid(),
    };
    let Some(value) = value else { return invalid() };
    let result = spawn_blocking(move || {
        c.update(|l| {
            let g = l.grants.remove(&hash(&value)).ok_or(Error::Denied)?;
            if g.kind != kind || g.expires <= now() || t.scope.is_some_and(|s| s != g.scope) {
                return Err(Error::Denied);
            }
            if kind == "code" {
                let v = t.code_verifier.ok_or(Error::Denied)?;
                if !(43..=128).contains(&v.len())
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                    || !same(&hash(&v), &g.challenge)
                {
                    return Err(Error::Denied);
                }
            }
            let access = random();
            let refresh = random();
            l.grant(&access, "access", &g.scope, 3600000, String::new());
            l.grant(&refresh, "refresh", &g.scope, 2592000000, String::new());
            Ok(json!({
            "access_token":access,"refresh_token":refresh,"token_type":"Bearer",
            "expires_in":3600,"scope":g.scope,"resource":c.0.config.endpoint.resource()
            }))
        })
    })
    .await;
    match result {
        Ok(Ok(v)) => ([(header::CACHE_CONTROL, "no-store")], Json(v)).into_response(),
        _ => invalid(),
    }
}
async fn agent_mcp(State(c): State<Cloud>, h: HeaderMap, body: String) -> Response {
    if h.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
        )
            .into_response()
    };
    if body.len() > AGENT_MCP_MAX_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return unauthorized();
    };
    let Some(token) = value
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned)
    else {
        return unauthorized();
    };
    match spawn_blocking(move || c.agent_mcp(&token, body.as_bytes())).await {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => StatusCode::ACCEPTED.into_response(),
        Ok(Err(AgentMcpError::Unauthorized)) => unauthorized(),
        Ok(Err(AgentMcpError::RateLimited)) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
        )
            .into_response(),
        Ok(Err(AgentMcpError::TooLarge)) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Ok(Err(AgentMcpError::BadRequest)) => StatusCode::BAD_REQUEST.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn mcp(State(c): State<Cloud>, h: HeaderMap, Json(v): Json<Value>) -> Response {
    if h.get_all(header::ORIGIN)
        .iter()
        .any(|o| o != "https://chatgpt.com" && o != c.0.config.endpoint.issuer.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let bearer = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_owned();
    let challenge = format!(
        "Bearer resource_metadata=\"{}\", scope=\"events:read messages:reply agents:act\"",
        resource_metadata(&c.0.config.endpoint.issuer)
    );
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, challenge)],
        )
            .into_response()
    };
    if h.get_all(header::AUTHORIZATION).iter().count() != 1 || bearer.len() != 43 {
        return unauthorized();
    }
    match spawn_blocking(move || c.rpc(&bearer, v)).await {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => StatusCode::ACCEPTED.into_response(),
        Ok(Err(Error::Denied)) => unauthorized(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
