#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
};

mod attachment;
mod client;
pub use attachment::Attachment;
mod server;
pub use client::{Approved, Client, Turn};
pub use server::Server;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Binding {
    pub owner: String,
    pub agent: String,
    pub cwd: PathBuf,
}
impl Binding {
    fn check(&self) -> Result<()> {
        valid(&self.owner)?;
        valid(&self.agent)?;
        if !self.cwd.is_absolute() || self.cwd.to_str().is_none() {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Scope {
    pub binding: Binding,
    pub session: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Direction {
    ToAgent,
    ToDot,
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Key {
    pub scope: Scope,
    pub direction: Direction,
    pub request: String,
}
/// Atomically reserve a key before dispatch. Fail closed even on uncertain writes.
pub trait Ledger {
    fn claim(&self, key: Key) -> Result<()>;
}
/// Trusted local transport. Recheck scope, revocation and freshness on each call.
pub trait Dot {
    /// Optional persistence for standard ACP list/load. Never native Dot history.
    fn supports_sessions(&self) -> bool {
        false
    }
    fn sessions(&self, _binding: &Binding, _after: Option<&str>) -> Result<Vec<String>> {
        Err(Error::Unsupported)
    }
    fn replay(&self, _scope: &Scope) -> Result<Vec<(String, String)>> {
        Err(Error::Unsupported)
    }
    fn resume(&self, _scope: &Scope) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn open(&self, binding: &Binding) -> Result<String>;
    fn message(&self, scope: &Scope, request: &str, text: &str) -> Result<String>;
    /// Inline data only. An existing text backend never silently drops a file.
    fn files_enabled(&self) -> bool {
        false
    }
    fn message_with_files(
        &self,
        scope: &Scope,
        request: &str,
        text: &str,
        files: &[Attachment],
    ) -> Result<(String, Vec<Attachment>)> {
        if !files.is_empty() {
            return Err(Error::Unsupported);
        }
        self.message(scope, request, text)
            .map(|reply| (reply, vec![]))
    }
    fn reply_files(&self, _scope: &Scope, _request: &str) -> Result<Vec<Attachment>> {
        Ok(vec![])
    }
    fn receipt(&self, _scope: &Scope, _request: &str) -> Result<String> {
        Err(Error::Unsupported)
    }
    fn reopen(&self, _scope: &Scope, _request: &str) -> Result<Value> {
        Err(Error::Unsupported)
    }
    fn history(&self, scope: &Scope, limit: usize) -> Result<Vec<String>>;
}
#[derive(Clone, Copy, Default, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Permissions {
    pub launch: bool,
    pub list: bool,
    pub load: bool,
    pub create: bool,
    pub send: bool,
    pub history: bool,
    pub cancel: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Unsupported,
    Duplicate,
    Invalid,
    Stale,
    Busy,
    Timeout,
    Disconnected,
    Remote,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Disconnected
    }
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}
fn valid(s: &str) -> Result<&str> {
    if s.trim().is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
        Err(Error::Invalid)
    } else {
        Ok(s)
    }
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    valid(v[k].as_str().ok_or(Error::Invalid)?)
}
fn body(s: &str) -> Result<&str> {
    if s.trim().is_empty() || s.len() > 65536 {
        Err(Error::Invalid)
    } else {
        Ok(s)
    }
}
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;
const MAX: u64 = 1024 * 1024;
const MAX_ATTACHMENT_FRAME: u64 = 36 * 1024 * 1024;

fn is_valid_id(id: &Value) -> bool {
    id.is_i64() || id.is_u64() || id.is_string()
}

fn is_attachment_block(block: &Value) -> bool {
    match block["type"].as_str() {
        Some("image" | "audio") => block["data"].is_string(),
        Some("resource") => {
            let r = &block["resource"];
            r["blob"].is_string() || r["text"].is_string()
        }
        _ => false,
    }
}

fn is_eligible_mcp_request(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && is_valid_id(&v["id"])
        && v["method"] == "tools/call"
        && v["params"]["name"] == "message_dot"
        && v["params"]["arguments"]["files"]
            .as_array()
            .is_some_and(|a| {
                (1..=4).contains(&a.len())
                    && a.iter()
                        .all(|item| item.is_object() && item["data"].is_string())
            })
}

fn is_eligible_mcp_response(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && is_valid_id(&v["id"])
        && v.get("error").is_none()
        && v["result"]["content"]
            .as_array()
            .is_some_and(|blocks| blocks.iter().any(is_attachment_block))
}

fn is_eligible_acp_prompt(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && is_valid_id(&v["id"])
        && v["method"] == "session/prompt"
        && v["params"]["prompt"]
            .as_array()
            .is_some_and(|blocks| blocks.iter().any(is_attachment_block))
}

fn is_eligible_acp_update(v: &Value) -> bool {
    v["jsonrpc"] == "2.0"
        && v.get("id").is_none()
        && v["method"] == "session/update"
        && v["params"]["update"]["sessionUpdate"] == "agent_message_chunk"
        && match &v["params"]["update"]["content"] {
            Value::Array(items) => items.iter().any(is_attachment_block),
            block => is_attachment_block(block),
        }
}

fn read_frame_len(
    r: &mut impl BufRead,
    allow_attachments: bool,
    eligible: impl FnOnce(&Value) -> bool,
) -> Result<Option<(Value, u64)>> {
    use io::Read;
    let max = if allow_attachments {
        MAX_ATTACHMENT_FRAME
    } else {
        MAX
    };
    let mut line = vec![];
    if r.take(max + 1).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    let len = line.len() as u64;
    if len > max || line.last() != Some(&b'\n') {
        return Err(Error::Invalid);
    }
    let v: Value = serde_json::from_slice(&line).map_err(|_| Error::Invalid)?;
    if len > MAX && !eligible(&v) {
        return Err(Error::Invalid);
    }
    Ok(Some((v, len)))
}

#[cfg(test)]
fn frame(r: &mut impl BufRead) -> Result<Option<Value>> {
    read_frame_len(r, false, |_| false).map(|opt| opt.map(|(v, _)| v))
}

fn write_frame_limit(w: &mut impl Write, v: &Value, max: u64) -> Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|_| Error::Invalid)?;
    if bytes.len() as u64 >= max {
        return Err(Error::Invalid);
    }
    w.write_all(&bytes)?;
    w.write_all(b"\n")?;
    w.flush()?;
    Ok(())
}

fn write_frame(w: &mut impl Write, v: &Value) -> Result<()> {
    write_frame_limit(w, v, MAX)
}
fn response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}
fn failure(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_constant_and_frame_bounds() {
        assert_eq!(MAX_ATTACHMENT_BYTES, 25 * 1024 * 1024);
        assert_eq!(MAX, 1024 * 1024);
        assert_eq!(MAX_ATTACHMENT_FRAME, 36 * 1024 * 1024);

        let big_text = "x".repeat(MAX as usize + 1);
        let ping =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"x":"{big_text}"}}}}"#);
        let mut ping_line = ping.into_bytes();
        ping_line.push(b'\n');
        assert_eq!(frame(&mut ping_line.as_slice()), Err(Error::Invalid));
        assert_eq!(
            read_frame_len(&mut ping_line.as_slice(), true, is_eligible_mcp_request),
            Err(Error::Invalid)
        );
        assert_eq!(
            write_frame(
                &mut Vec::new(),
                &json!({"jsonrpc":"2.0","id":1,"result":{"x":"a".repeat(MAX as usize)}})
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            write_frame_limit(
                &mut Vec::new(),
                &json!({"x":"a".repeat(MAX_ATTACHMENT_FRAME as usize)}),
                MAX_ATTACHMENT_FRAME
            ),
            Err(Error::Invalid)
        );

        let large_data = "A".repeat(MAX as usize + 1024);
        let mcp_attach = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"r","text":"hi",
                    "files":[{"name":"a.bin","mimeType":"application/octet-stream","data":large_data}]
                }}
            })
        );
        assert_eq!(
            read_frame_len(&mut mcp_attach.as_bytes(), false, is_eligible_mcp_request),
            Err(Error::Invalid)
        );
        let (parsed, len) =
            read_frame_len(&mut mcp_attach.as_bytes(), true, is_eligible_mcp_request)
                .unwrap()
                .unwrap();
        assert_eq!(len, mcp_attach.len() as u64);
        assert!(is_eligible_mcp_request(&parsed));

        let empty_files = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"r","text":big_text,"files":[]
                }}
            })
        );
        assert_eq!(
            read_frame_len(&mut empty_files.as_bytes(), true, is_eligible_mcp_request),
            Err(Error::Invalid)
        );

        let history = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":4,"method":"tools/call",
                "params":{"name":"bridge_history","arguments":{"limit":1,"pad":big_text}}
            })
        );
        assert_eq!(
            read_frame_len(&mut history.as_bytes(), true, is_eligible_mcp_request),
            Err(Error::Invalid)
        );

        let acp_text = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":5,"method":"session/prompt",
                "params":{"sessionId":"s","prompt":[{"type":"text","text":big_text}]}
            })
        );
        assert_eq!(
            read_frame_len(&mut acp_text.as_bytes(), true, is_eligible_acp_prompt),
            Err(Error::Invalid)
        );

        let acp_attach = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":6,"method":"session/prompt",
                "params":{"sessionId":"s","prompt":[{"type":"image","mimeType":"image/png","data":large_data}]}
            })
        );
        assert_eq!(
            read_frame_len(&mut acp_attach.as_bytes(), false, is_eligible_acp_prompt),
            Err(Error::Invalid)
        );
        assert!(
            read_frame_len(&mut acp_attach.as_bytes(), true, is_eligible_acp_prompt)
                .unwrap()
                .is_some()
        );

        let update_ok = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","method":"session/update",
                "params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"resource","resource":{"uri":"dotway://attachment/a.bin","blob":large_data}}}}
            })
        );
        assert!(
            read_frame_len(&mut update_ok.as_bytes(), true, is_eligible_acp_update)
                .unwrap()
                .is_some()
        );
        let update_user = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","method":"session/update",
                "params":{"sessionId":"s","update":{"sessionUpdate":"user_message_chunk","content":{"type":"resource","resource":{"uri":"dotway://attachment/a.bin","blob":large_data}}}}
            })
        );
        assert_eq!(
            read_frame_len(&mut update_user.as_bytes(), true, is_eligible_acp_update),
            Err(Error::Invalid)
        );

        let over_frame = format!(
            "{}\n",
            json!({
                "jsonrpc":"2.0","id":7,"method":"tools/call",
                "params":{"name":"message_dot","arguments":{
                    "requestId":"r","text":"hi",
                    "files":[{"name":"a.bin","mimeType":"application/octet-stream","data":"A".repeat(MAX_ATTACHMENT_FRAME as usize)}]
                }}
            })
        );
        assert_eq!(
            read_frame_len(&mut over_frame.as_bytes(), true, is_eligible_mcp_request),
            Err(Error::Invalid)
        );
    }
}
