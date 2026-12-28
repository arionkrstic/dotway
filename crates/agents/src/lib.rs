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
const MAX: u64 = 1024 * 1024;
fn frame(r: &mut impl BufRead) -> Result<Option<Value>> {
    use io::Read;
    let mut line = vec![];
    if r.take(MAX + 1).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.len() as u64 > MAX || line.last() != Some(&b'\n') {
        return Err(Error::Invalid);
    }
    Ok(Some(
        serde_json::from_slice(&line).map_err(|_| Error::Invalid)?,
    ))
}
fn write_frame(w: &mut impl Write, v: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|_| Error::Invalid)?;
    if bytes.len() as u64 >= MAX {
        return Err(Error::Invalid);
    }
    w.write_all(&bytes)?;
    w.write_all(b"\n")?;
    w.flush()?;
    Ok(())
}
fn response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":result})
}
fn failure(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
