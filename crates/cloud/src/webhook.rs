use super::*;
use hmac::{Hmac, Mac};
use std::{
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    time::Duration,
};

pub struct Webhook {
    pub url: String,
    pub id: String,
    pub timestamp: i64,
    pub signature: String,
    pub subscription: String,
    pub body: Vec<u8>,
}
pub struct Response {
    pub status: u16,
    pub body: Value,
}
/// Trusted blocking transport. Never redirect, retry or log requests.
pub trait Transport: Send + Sync {
    fn post(&self, request: Webhook) -> std::result::Result<Response, Error>;
}
/// Opt-in outbound transport. IPv4 only; pin validated DNS at each connection.
pub struct Https;
pub(super) fn validate(s: &str) -> Result<Url> {
    let u = Url::parse(s).map_err(|_| Error::Invalid)?;
    if u.scheme() != "https"
        || u.domain().is_none()
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || s.contains(['\\', '\r', '\n', '\t', ' '])
    {
        return Err(Error::Invalid);
    }
    Ok(u)
}
fn public(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else { return false };
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
impl Transport for Https {
    fn post(&self, w: Webhook) -> Result<Response> {
        let url = validate(&w.url)?;
        let host = url.domain().ok_or(Error::Invalid)?;
        let addr = (host, 443)
            .to_socket_addrs()
            .map_err(|_| Error::Uncertain)?
            .find(|a| public(a.ip()))
            .ok_or(Error::Denied)?;
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .resolve(host, addr)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| Error::Uncertain)?;
        let r = client
            .post(url)
            .header("content-type", "application/json")
            .header("webhook-id", w.id)
            .header("webhook-timestamp", w.timestamp.to_string())
            .header("webhook-signature", w.signature)
            .header("X-MCP-Subscription-Id", w.subscription)
            .body(w.body)
            .send()
            .map_err(|_| Error::Uncertain)?;
        let status = r.status().as_u16();
        let mut bytes = Vec::new();
        r.take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Uncertain)?;
        let body = if bytes.len() > 16384 {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_default()
        };
        Ok(Response { status, body })
    }
}
impl Destination {
    pub(super) fn sign(&self, id: &str, v: Value) -> Result<Webhook> {
        let body = serde_json::to_vec(&v).map_err(|_| Error::Invalid)?;
        if body.len() > 262144 {
            return Err(Error::Invalid);
        }
        let timestamp = now() / 1000;
        let sign = |key: &[u8]| -> Result<String> {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| Error::Invalid)?;
            mac.update(format!("{id}.{timestamp}.").as_bytes());
            mac.update(&body);
            Ok(format!(
                "v1,{}",
                STANDARD.encode(mac.finalize().into_bytes())
            ))
        };
        let mut signature = sign(&self.key)?;
        if let Some((old, until)) = &self.previous {
            if *until > now() {
                signature.push(' ');
                signature.push_str(&sign(old)?);
            }
        }
        Ok(Webhook {
            url: self.url.clone(),
            subscription: self.info.id.clone(),
            id: id.into(),
            body,
            timestamp,
            signature,
        })
    }
}
impl Cloud {
    pub(super) fn subscribe(&self, p: &Value, remove: bool, token: &str) -> Result<Value> {
        let d = &p["delivery"];
        let url = d["url"].as_str().ok_or(Error::Invalid)?;
        validate(url)?;
        let args = p.get("arguments").cloned().unwrap_or(json!({}));
        let channel = args
            .get("channel")
            .map_or(Some("default"), Value::as_str)
            .ok_or(Error::Invalid)?;
        if !channel_ok(channel)
            || !args
                .as_object()
                .is_some_and(|a| a.keys().all(|k| k == "channel"))
            || p["name"] != EVENT
            || d["mode"] != "webhook"
            || !p["cursor"].is_null()
        {
            return Err(Error::Invalid);
        }
        let identity = json!([self.0.config.owner,url,EVENT,{"channel":channel}]).to_string();
        let id = format!("sub_{:x}", Sha256::digest(identity));
        if remove {
            return self.update(|l| {
                l.access(token, "events:read")?;
                l.subs.remove(&id);
                Ok(json!({}))
            });
        }
        let ttl = match &p["ttlMs"] {
            Value::Null => 86400000,
            v => v
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or(Error::Invalid)?
                .min(86400000),
        };
        let key = STANDARD
            .decode(
                d["secret"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("whsec_"))
                    .ok_or(Error::Invalid)?,
            )
            .map_err(|_| Error::Invalid)?;
        if !(24..=64).contains(&key.len()) {
            return Err(Error::Invalid);
        }
        let verified = self.update(|l| {
            Ok(l.subs
                .get(&id)
                .filter(|old| old.key == key)
                .map_or(0, |old| old.verified))
        })?;
        let mut dest = Destination {
            generation: random(),
            info: Subscription {
                id: id.clone(),
                channel: channel.into(),
                expires_ms: 0,
            },
            url: url.into(),
            verified,
            key,
            previous: None,
        };
        if verified <= now() - 300000 {
            let challenge = random();
            let start = std::time::Instant::now();
            let r = self
                .0
                .transport
                .post(dest.sign(
                    &format!("verify_{}", random()),
                    json!({"type":"verification","challenge":challenge}),
                )?)
                .map_err(|_| Error::Challenge)?;
            if start.elapsed() > Duration::from_secs(15)
                || !(200..300).contains(&r.status)
                || !same(&challenge, r.body["challenge"].as_str().unwrap_or(""))
            {
                return Err(Error::Challenge);
            }
            dest.verified = now();
        }
        self.update(|l| {
            l.access(token, "events:read")?;
            if let Some(old) = l.subs.remove(&id) {
                if old.key == dest.key {
                    dest.generation.clone_from(&old.generation);
                }
                dest.previous = if old.key != dest.key {
                    Some((old.key, now() + 300000))
                } else {
                    old.previous.filter(|(_, until)| *until > now())
                };
            }
            dest.info.expires_ms = now() + ttl;
            let expiry = iso(dest.info.expires_ms);
            l.subs.insert(id.clone(), dest);
            Ok(json!({"id":id,"refreshBefore":expiry,"cursor":null,"truncated":false}))
        })
    }
}
#[test]
fn deny_special_addresses() {
    for s in [
        "127.0.0.1",
        "10.1.1.1",
        "169.254.169.254",
        "192.168.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "203.0.113.1",
    ] {
        assert!(!public(s.parse().unwrap()))
    }
}
