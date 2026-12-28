use dotway_agents::{Error, Result};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: u64 = 8 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

fn payload(session: Option<&str>) -> Result<Value> {
    if session.is_some_and(|id| !super::valid(id)) {
        return Err(Error::Invalid);
    }
    Ok(match session {
        Some(id) => json!({"op":"read","session":id}),
        None => json!({"op":"list"}),
    })
}

fn response(output: impl Read, limit: u64) -> Result<Value> {
    let mut bytes = Vec::new();
    output.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Invalid);
    }
    match serde_json::from_slice(&bytes) {
        Ok(array @ Value::Array(_)) => Ok(array),
        _ => Err(Error::Invalid),
    }
}

pub(super) fn action(
    p: &super::Profile,
    name: &str,
    session: &str,
    query: &str,
    page: u64,
) -> Result<Value> {
    let call = |input| {
        request(
            p.policy.program.as_deref().ok_or(Error::Denied)?,
            &p.policy.workspace,
            input,
            &p.stop,
        )
    };
    if matches!(name, "agent_list" | "agent_find" | "agent_session") {
        let rows = call(payload(None)?)?;
        let mut visible = rows.as_array().ok_or(Error::Invalid)?.iter();
        if name == "agent_session" {
            return visible
                .find(|v| v["sessionId"] == session)
                .cloned()
                .ok_or(Error::Denied);
        }
        let q = query.to_lowercase();
        let details: Vec<_> = visible
            .filter(|v| {
                ["sessionId", "title"].iter().any(|k| {
                    v[*k]
                        .as_str()
                        .is_some_and(|s| s.to_lowercase().contains(&q))
                })
            })
            .cloned()
            .collect();
        return super::search::list_page(details, page);
    }
    if !matches!(
        name,
        "agent_read" | "agent_search" | "agent_semantic_search"
    ) {
        return Err(Error::Denied);
    }
    type Batch = (Vec<(String, Vec<String>)>, Option<u64>, Option<String>);
    let (histories, next, oversized): Batch = if session.is_empty() {
        serde_json::from_value(call(json!({"op":"batch","page":page}))?)
            .map_err(|_| Error::Invalid)?
    } else {
        let chunks: Vec<String> =
            serde_json::from_value(call(payload(Some(session))?)?).map_err(|_| Error::Invalid)?;
        if name == "agent_read" {
            return super::search::read_page(&chunks, page);
        }
        if name == "agent_search" {
            return Ok(super::search::keyword(session, query, &chunks));
        }
        (vec![(session.to_owned(), chunks)], None, None)
    };
    let mut result = super::search::search(query, name == "agent_semantic_search", histories);
    if let Some(id) = oversized {
        result["partialSession"] = json!(id);
    }
    if let Some(offset) = next {
        result["nextPage"] = json!(offset);
        result["truncated"] = json!(true);
    }
    Ok(result)
}

pub(super) fn post(
    p: &super::Profile,
    session: &str,
    request_id: &str,
    text: &str,
) -> Result<Value> {
    report(p, session, request_id, text, false)
}

pub(super) fn wake(
    p: &super::Profile,
    session: &str,
    request_id: &str,
    text: &str,
) -> Result<Value> {
    report(p, session, request_id, text, true)
}

fn report(
    p: &super::Profile,
    session: &str,
    request_id: &str,
    text: &str,
    wake: bool,
) -> Result<Value> {
    if !super::valid(session)
        || !super::valid(request_id)
        || text.trim().is_empty()
        || text.len() > 65536
    {
        return Err(Error::Invalid);
    }
    let mut data = json!({"session":session,"request_id":request_id,"text":text});
    if wake {
        data["wake"] = json!(true);
    }
    let receipt = invoke(
        p.policy.program.as_deref().ok_or(Error::Denied)?,
        &p.policy.workspace,
        data,
        &p.stop,
        true,
    )?;
    report_receipt(session, wake, receipt)
}

fn report_receipt(session: &str, wake: bool, receipt: Value) -> Result<Value> {
    if wake {
        if receipt != json!([session, "accepted"]) {
            return Err(Error::Remote);
        }
        return Ok(json!({"sessionId":session,"status":"accepted"}));
    }
    if receipt != json!([session, "stored"]) {
        return Err(Error::Remote);
    }
    Ok(json!({"sessionId":session,"status":"stored","turnStarted":false}))
}

fn request(python: &Path, workspace: &Path, input: Value, stop: &AtomicBool) -> Result<Value> {
    invoke(python, workspace, input, stop, false)
}

fn invoke_timeout(posting: bool, input: &Value) -> Duration {
    // Discovery, four gateway calls and detach can take 25s before startup costs.
    if posting && input.get("wake").and_then(Value::as_bool) == Some(true) {
        Duration::from_secs(35)
    } else {
        TIMEOUT
    }
}

fn invoke(
    python: &Path,
    workspace: &Path,
    input: Value,
    stop: &AtomicBool,
    posting: bool,
) -> Result<Value> {
    let deadline = Instant::now() + invoke_timeout(posting, &input);
    let check = || {
        if stop.load(Ordering::Acquire) {
            Err(Error::Disconnected)
        } else if Instant::now() >= deadline {
            Err(Error::Timeout)
        } else {
            Ok(())
        }
    };
    check()?;
    if !python.is_absolute() || !workspace.is_absolute() {
        return Err(Error::Denied);
    }
    let input = input.to_string();
    let mut command = Command::new(python);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if !python
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::Denied);
        }
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }

    // Keep OS and home paths, not the bridge's credentials or Python overrides.
    command.env_clear();
    for key in [
        "SystemRoot",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "HOME",
        "TMP",
        "TEMP",
        "TMPDIR",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    check()?;
    command.args(["-I", "-B", "-c"]);
    if posting {
        command.args([
            concat!(
                include_str!("hermes_reader.py"),
                "\n",
                include_str!("hermes_poster.py")
            ),
            "post",
        ]);
    } else {
        command.arg(include_str!("hermes_reader.py"));
    }
    let mut child = command
        .current_dir(workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    // Both pipe directions can block. Supervise separately, and never join
    // a blocked worker on cancellation (a descendant could hold a pipe).
    let result = (|| {
        let mut stdin = child.stdin.take().ok_or(Error::Disconnected)?;
        let stdout = child.stdout.take().ok_or(Error::Disconnected)?;
        let worker = thread::Builder::new().spawn(move || {
            stdin.write_all(input.as_bytes())?;
            drop(stdin);
            response(stdout, MAX_OUTPUT)
        })?;
        loop {
            check()?;
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(Error::Remote);
                }
            }
            if worker.is_finished() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let array = worker.join().map_err(|_| Error::Disconnected)??;
        // EOF alone does not imply a successful exit.
        loop {
            check()?;
            if let Some(status) = child.try_wait()? {
                return status.success().then_some(array).ok_or(Error::Remote);
            }
            thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_budget_covers_discovery_four_rpcs_and_detach() {
        assert!(invoke_timeout(true, &json!({"wake":true})) > Duration::from_secs(25));
        assert_eq!(invoke_timeout(true, &json!({})), TIMEOUT);
        assert_eq!(invoke_timeout(false, &json!({"wake":true})), TIMEOUT);
    }

    #[test]
    fn wake_requires_exact_admission_not_a_passive_receipt() {
        let accepted = json!(["target", "accepted"]);
        assert_eq!(
            report_receipt("target", true, accepted.clone()).unwrap(),
            json!({"sessionId":"target", "status":"accepted"})
        );
        assert!(report_receipt("other", true, accepted.clone()).is_err());
        assert!(report_receipt("target", false, accepted).is_err());
        assert!(report_receipt("target", true, json!(["target", "stored"])).is_err());
    }

    #[test]
    fn session_is_data_only() {
        let id = "α ' \" & | $(echo)";
        assert_eq!(
            payload(Some(id)).unwrap(),
            json!({"op":"read","session":id})
        );
        assert_eq!(payload(None).unwrap(), json!({"op":"list"}));
        for invalid in ["", "   ", "a\nb", &"x".repeat(4097)] {
            assert_eq!(payload(Some(invalid)), Err(Error::Invalid));
        }
    }

    #[test]
    fn bounded_single_array() {
        assert_eq!(response(&b"[1]"[..], 3).unwrap(), json!([1]));
        for bad in ["[]  ", "{}", "[]x", "["] {
            assert_eq!(response(bad.as_bytes(), 3), Err(Error::Invalid));
        }
    }

    #[test]
    fn stopped_before_launch() {
        let missing = std::env::current_dir().unwrap().join("missing-python.exe");
        assert_eq!(
            request(
                &missing,
                missing.parent().unwrap(),
                json!({"op":"list"}),
                &AtomicBool::new(true)
            ),
            Err(Error::Disconnected)
        );
    }
}
