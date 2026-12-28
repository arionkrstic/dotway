//! Real stdio clients, temporary profiles and a signed fake webhook.
#[allow(dead_code)]
mod common;
use common::*;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

struct Client(Child, mpsc::Receiver<String>);
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Client {
    fn open(path: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dotway-stdio"))
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in lines.map_while(|line| line.ok()) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut client = Self(child, rx);
        client.write(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}));
        assert!(client.read()["result"].is_object());
        client.write(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}));
        client
    }
    fn write(&mut self, msg: Value) {
        let mut bytes = serde_json::to_vec(&msg).unwrap();
        bytes.push(b'\n');
        let stdin = self.0.stdin.as_mut().unwrap();
        stdin
            .write_all(&bytes)
            .unwrap_or_else(|e| panic!("failed writing stdio frame ({} bytes): {e}", bytes.len()));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("failed flushing stdio frame ({} bytes): {e}", bytes.len()));
    }
    fn call(&mut self, id: u32, name: &str, args: Value) {
        self.write(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}));
    }
    fn read(&self) -> Value {
        let line = self
            .1
            .recv_timeout(STDIO_TIMEOUT)
            .unwrap_or_else(|e| panic!("timed out or closed waiting for stdio reply: {e}"));
        serde_json::from_str(&line).unwrap()
    }
}

const CHUNK_BYTES: usize = 73_728;
const MAX_LOCAL_BYTES: usize = 25 * 1024 * 1024;
const MAX_DOT_BYTES: usize = 131_072;
const WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const STDIO_TIMEOUT: Duration = Duration::from_secs(120);

impl Client {
    fn invoke(&mut self, id: u32, name: &str, args: Value) -> Value {
        self.call(id, name, args);
        let response = self.read();
        assert_eq!(response["id"], id);
        response
    }
}

const PNG: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

fn content(response: &Value) -> &Value {
    assert!(response["result"].is_object(), "{response}");
    assert_ne!(response["result"]["isError"], true, "{response}");
    &response["result"]["content"]
}

fn rejected(response: &Value) {
    assert!(
        response["error"].is_object() || response["result"]["isError"] == true,
        "{response}"
    );
}

fn check_file(block: &Value, expected: &Value) {
    let encoded = if expected["mimeType"] == "image/png" {
        assert_eq!(block["type"], "image");
        assert_eq!(block["mimeType"], expected["mimeType"]);
        &block["data"]
    } else {
        assert_eq!(block["type"], "resource");
        assert_eq!(block["resource"]["mimeType"], expected["mimeType"]);
        &block["resource"]["blob"]
    };
    assert_eq!(
        STANDARD.decode(encoded.as_str().unwrap()).unwrap(),
        STANDARD.decode(expected["data"].as_str().unwrap()).unwrap()
    );
}

fn check_reply(response: &Value, files: &Value) {
    let blocks = content(response).as_array().unwrap();
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0]["type"], "text");
    assert!(blocks[0]["text"].as_str().unwrap().contains("processed"));
    check_file(&blocks[1], &files[0]);
    check_file(&blocks[2], &files[1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn attachments_round_trip_once_and_stay_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let webhook = Arc::new(Fake::default());
    let cloud = open(&dir.path().join("ledger"), webhook.clone());
    let token = login(&cloud).await;
    rpc(&cloud, &token, "events/subscribe", sub()).await;
    webhook.0.lock().unwrap().clear();
    let channel = cloud.subscriptions().unwrap()[0].channel.clone();
    let ids = ["client-one", "client-two"];
    let profiles = ids.map(|id| {
        json!({"id":id,"channel":channel,"workspace":dir.path(),
               "dot":{"send":true,"history":true}})
    });
    let policy = json!({"owner":"owner","profiles":profiles});
    let host = cloud
        .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    cloud.set_local_access(true);
    let listeners = ids.map(|id| host.listen(id, Protocol::Mcp).unwrap());
    let [mut app, mut other] = [0, 1].map(|i| {
        let path = dir.path().join(ids[i]);
        std::fs::write(&path, listeners[i].ticket()).unwrap();
        Client::open(&path)
    });

    let input = json!([
        {"name":"pixel.png","mimeType":"image/png","data":PNG},
        {"name":"input.bin","mimeType":"application/octet-stream",
         "data":STANDARD.encode([0, 255, 251, 254, 0, 128, 13])}
    ]);
    let message = json!({"requestId":"exchange","text":"inspect","files":input});
    cloud.set_file_access(false);
    let mut blocked = message.clone();
    blocked["requestId"] = json!("blocked");
    rejected(&app.invoke(2, "message_dot", blocked));
    assert!(webhook.0.lock().unwrap().is_empty());

    cloud.set_file_access(true);
    app.call(3, "message_dot", message.clone());
    for _ in 0..200 {
        if !webhook.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let events = webhook.0.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    let data = &events[0]["data"];
    assert_eq!(data["text"], "inspect");
    assert_eq!(
        data["metadata"]["files"],
        json!([
            {"name":"pixel.png","mimeType":"image/png","size":STANDARD.decode(PNG).unwrap().len()},
            {"name":"input.bin","mimeType":"application/octet-stream","size":7}
        ])
    );
    for file in input.as_array().unwrap() {
        assert!(
            !events[0]
                .to_string()
                .contains(file["data"].as_str().unwrap())
        );
    }
    let request = data["request_id"].as_str().unwrap();
    let read = |index: usize| json!({"name":"read_app_file","arguments":{"request_id":request,"index":index}});
    for index in [1, 0, 1] {
        let result = rpc(&cloud, &token, "tools/call", read(index)).await;
        check_file(&content(&result)[0], &input[index]);
    }
    rejected(&rpc(&cloud, &token, "tools/call", read(2)).await);

    // Reverse the order and change the binary so echoing the upload cannot pass.
    let output = json!([
        {"name":"output.bin","mimeType":"application/octet-stream",
         "data":STANDARD.encode([255, 0, 128, 13, 10])},
        input[0]
    ]);
    let reply = json!({"name":"reply_to_app","arguments":{
        "request_id":request,"text":"processed","files":output
    }});
    cloud.set_file_access(false);
    let denied = rpc(&cloud, &token, "tools/call", read(0)).await;
    rejected(&denied);
    assert!(!denied.to_string().contains(PNG));
    rejected(&rpc(&cloud, &token, "tools/call", reply.clone()).await);
    cloud.set_file_access(true);

    for _ in 0..2 {
        content(&rpc(&cloud, &token, "tools/call", reply.clone()).await);
    }
    let response = app.read();
    assert_eq!(response["id"], 3);
    check_reply(&response, &output);
    let mut changed = reply;
    changed["arguments"]["files"][0]["data"] = json!(STANDARD.encode([1, 2, 3]));
    rejected(&rpc(&cloud, &token, "tools/call", changed).await);

    rejected(&app.invoke(4, "message_dot", message));
    assert_eq!(webhook.0.lock().unwrap().len(), 1);
    let key = json!({"requestId":"exchange"});
    check_reply(&app.invoke(5, "bridge_receipt", key.clone()), &output);
    let foreign = other.invoke(2, "bridge_receipt", key);
    rejected(&foreign);
    let foreign = foreign.to_string();
    assert!(!foreign.contains("processed"));
    assert!(!foreign.contains(PNG));
    assert!(!foreign.contains(output[0]["data"].as_str().unwrap()));

    // Switching off sharing immediately removes the payload from old receipts.
    cloud.set_file_access(false);
    let receipt = app.invoke(6, "bridge_receipt", json!({"requestId":"exchange"}));
    assert_eq!(content(&receipt).as_array().unwrap().len(), 1);
    assert!(!receipt.to_string().contains(PNG));

    // A later opt-in must not authorize a request admitted while sharing was off.
    other.call(
        3,
        "message_dot",
        json!({"requestId":"exchange","text":"text only"}),
    );
    for _ in 0..200 {
        if webhook.0.lock().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let second = webhook.0.lock().unwrap()[1]["data"]["request_id"].clone();
    assert_ne!(second, request);
    cloud.set_file_access(true);
    let mut answer = json!({"name":"reply_to_app","arguments":{
        "request_id":second,"text":"second reply","files":output
    }});
    rejected(&rpc(&cloud, &token, "tools/call", answer.clone()).await);
    answer["arguments"].as_object_mut().unwrap().remove("files");
    content(&rpc(&cloud, &token, "tools/call", answer).await);
    let response = other.read();
    assert_eq!(
        content(&response),
        &json!([{"type":"text","text":"second reply"}])
    );
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn summarize_value(v: &Value) -> Value {
    match v {
        Value::String(s) if s.len() > 96 => Value::String(format!("<str len={}>", s.len())),
        Value::Array(items) => {
            let mut out: Vec<Value> = items.iter().take(16).map(summarize_value).collect();
            if items.len() > 16 {
                out.push(Value::String(format!("<{} more items>", items.len() - 16)));
            }
            Value::Array(out)
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), summarize_value(val)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn summarize(v: &Value) -> String {
    let s = summarize_value(v).to_string();
    if s.len() > 1024 {
        let mut end = 1024;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...<truncated len={}>", &s[..end], s.len())
    } else {
        s
    }
}

fn assert_bytes_eq(label: &str, actual: &[u8], expected: &[u8]) {
    if actual == expected {
        return;
    }
    let first_diff = actual
        .iter()
        .zip(expected.iter())
        .position(|(a, b)| a != b)
        .map(|i| {
            format!(
                "offset {i}: actual=0x{:02x} expected=0x{:02x}",
                actual[i], expected[i]
            )
        })
        .unwrap_or_else(|| "prefix matches".into());
    panic!(
        "{label}: byte mismatch (actual len={}, sha256={}; expected len={}, sha256={}; {first_diff})",
        actual.len(),
        sha256_hex(actual),
        expected.len(),
        sha256_hex(expected),
    );
}

fn b64_samples(b64: &str) -> Vec<&str> {
    if b64.len() <= 64 {
        return vec![b64];
    }
    let mid = b64.len() / 2 - 32;
    vec![&b64[..64], &b64[mid..mid + 64], &b64[b64.len() - 64..]]
}

fn ok_result<'a>(response: &'a Value, ctx: &str) -> &'a Value {
    assert!(
        response["result"].is_object(),
        "{ctx}: expected result object, got {}",
        summarize(response)
    );
    assert_ne!(
        response["result"]["isError"],
        true,
        "{ctx}: unexpected tool error: {}",
        summarize(response)
    );
    &response["result"]
}

fn assert_rejected(response: &Value, ctx: &str) {
    assert!(
        response == 401 || response["error"].is_object() || response["result"]["isError"] == true,
        "{ctx}: expected rejection, got {}",
        summarize(response)
    );
}

fn check_no_leak(value: &Value, samples: &[&str], ctx: &str) {
    let serialized = value.to_string();
    for sample in samples {
        assert!(!serialized.contains(sample), "{ctx}: leaked payload bytes");
    }
}

fn check_file_bytes(block: &Value, name: &str, mime: &str, expected: &[u8]) {
    assert_eq!(
        block["_meta"]["dotway/name"], name,
        "attachment name mismatch"
    );
    let encoded = if matches!(
        mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    ) {
        assert_eq!(block["type"], "image", "expected image block for {name}");
        assert_eq!(block["mimeType"], mime, "mime mismatch for {name}");
        block["data"].as_str()
    } else {
        assert_eq!(
            block["type"], "resource",
            "expected resource block for {name}"
        );
        assert_eq!(
            block["resource"]["mimeType"], mime,
            "mime mismatch for {name}"
        );
        block["resource"]["blob"].as_str()
    }
    .unwrap_or_else(|| panic!("missing base64 payload for {name}: {}", summarize(block)));
    let actual = STANDARD
        .decode(encoded)
        .unwrap_or_else(|e| panic!("invalid base64 payload for {name}: {e}"));
    assert_bytes_eq(name, &actual, expected);
}

fn check_reply_files(
    response: &Value,
    text_substr: &str,
    files: &[(&str, &str, &[u8])],
    ctx: &str,
) {
    let blocks = ok_result(response, ctx)["content"]
        .as_array()
        .unwrap_or_else(|| panic!("{ctx}: missing content array"));
    assert_eq!(blocks.len(), 1 + files.len(), "{ctx}: block count mismatch");
    assert_eq!(blocks[0]["type"], "text", "{ctx}: first block must be text");
    assert!(
        blocks[0]["text"]
            .as_str()
            .is_some_and(|s| s.contains(text_substr)),
        "{ctx}: reply text missing {text_substr:?}"
    );
    for (i, (name, mime, bytes)) in files.iter().enumerate() {
        check_file_bytes(&blocks[1 + i], name, mime, bytes);
    }
}

fn check_webhook_summary(
    event: &Value,
    expected_text: &str,
    expected_files: &[(&str, &str, &[u8])],
    ctx: &str,
) {
    let serialized = event.to_string();
    assert!(
        serialized.len() <= 16_384,
        "{ctx}: webhook event too large: {} bytes",
        serialized.len()
    );
    let data = &event["data"];
    assert_eq!(data["text"], expected_text, "{ctx}: webhook text mismatch");
    let expected_meta: Vec<Value> = expected_files
        .iter()
        .map(|(name, mime, bytes)| json!({"name":name,"mimeType":mime,"size":bytes.len()}))
        .collect();
    assert_eq!(
        data["metadata"]["files"],
        Value::Array(expected_meta),
        "{ctx}: webhook file summaries mismatch: {}",
        summarize(&data["metadata"])
    );
    for (name, _, bytes) in expected_files {
        let b64 = STANDARD.encode(bytes);
        let samples = b64_samples(&b64);
        check_no_leak(event, &samples, &format!("{ctx} ({name})"));
    }
}

async fn mcp_rpc_raw(cloud: &Cloud, token: &str, raw_body: Vec<u8>) -> (u16, usize, Value) {
    let response = cloud
        .router()
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(raw_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 524_288)
        .await
        .unwrap_or_else(|e| panic!("MCP response exceeded relay bound (status={status}): {e}"));
    let len = body.len();
    let value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    (status, len, value)
}

async fn mcp_rpc(cloud: &Cloud, token: &str, method: &str, params: Value) -> (usize, Value) {
    let raw = serde_json::to_vec(&json!({"id":1,"jsonrpc":"2.0","method":method,"params":params}))
        .unwrap();
    assert!(
        raw.len() <= MAX_DOT_BYTES,
        "Dot request too large for {method}: {} bytes > {MAX_DOT_BYTES}",
        raw.len()
    );
    let req_len = raw.len();
    let (status, resp_len, value) = mcp_rpc_raw(cloud, token, raw).await;
    if status == 401 {
        return (req_len, json!(401));
    }
    assert_eq!(
        status,
        200,
        "unexpected HTTP status for {method}: {}",
        summarize(&value)
    );
    assert!(
        resp_len <= MAX_DOT_BYTES,
        "Dot response too large for {method}: {resp_len} bytes > {MAX_DOT_BYTES}"
    );
    (req_len, value)
}

async fn tool_call(cloud: &Cloud, token: &str, name: &str, args: Value) -> Value {
    mcp_rpc(
        cloud,
        token,
        "tools/call",
        json!({"name":name,"arguments":args}),
    )
    .await
    .1
}

async fn tool_call_sized(cloud: &Cloud, token: &str, name: &str, args: Value) -> (usize, Value) {
    mcp_rpc(
        cloud,
        token,
        "tools/call",
        json!({"name":name,"arguments":args}),
    )
    .await
}

async fn upload_chunk(
    cloud: &Cloud,
    token: &str,
    request_id: &str,
    name: &str,
    mime_type: &str,
    offset: usize,
    total: usize,
    data: &str,
) -> Value {
    tool_call(
        cloud,
        token,
        "upload_app_file",
        json!({
            "request_id": request_id,
            "name": name,
            "mimeType": mime_type,
            "offset": offset,
            "total": total,
            "data": data,
        }),
    )
    .await
}

async fn read_app_file_all(
    cloud: &Cloud,
    token: &str,
    request_id: &str,
    index: usize,
) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut offset: u64 = 0;
    let mut chunks = 0usize;
    loop {
        let resp = tool_call(
            cloud,
            token,
            "read_app_file",
            json!({"request_id":request_id,"index":index,"offset":offset}),
        )
        .await;
        let result = ok_result(&resp, &format!("read_app_file idx={index} off={offset}"));
        let sc = &result["structuredContent"];
        let data_b64 = sc["data"].as_str().unwrap_or_else(|| {
            panic!(
                "read_app_file idx={index} off={offset}: missing structuredContent.data in {}",
                summarize(&resp)
            )
        });
        let chunk = STANDARD.decode(data_b64).unwrap_or_else(|e| {
            panic!("read_app_file idx={index} off={offset}: invalid standard base64: {e}")
        });
        assert!(
            !chunk.is_empty() && chunk.len() <= CHUNK_BYTES,
            "read_app_file idx={index} off={offset}: chunk len {} out of 1..={CHUNK_BYTES}",
            chunk.len()
        );
        offset += chunk.len() as u64;
        out.extend_from_slice(&chunk);
        chunks += 1;
        match sc.get("next_offset") {
            Some(Value::Null) => return (out, chunks),
            Some(v) => {
                let next = v.as_u64().unwrap_or_else(|| {
                    panic!(
                        "read_app_file idx={index} off={offset}: next_offset must be non-negative integer or null, got {}",
                        summarize(v)
                    )
                });
                assert_eq!(
                    next, offset,
                    "read_app_file idx={index}: next_offset {next} != expected offset {offset}"
                );
            }
            None => panic!(
                "read_app_file idx={index} off={offset}: missing next_offset in {}",
                summarize(sc)
            ),
        }
        assert!(
            chunks <= 1024,
            "read_app_file idx={index}: too many chunks ({chunks})"
        );
    }
}

async fn wait_for_event(
    webhook: &Arc<Fake>,
    index: usize,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> Value {
    let deadline = std::time::Instant::now() + WAIT_TIMEOUT;
    loop {
        {
            let events = webhook.0.lock().unwrap();
            if let Some(ev) = events.get(index) {
                return ev.clone();
            }
        }
        if stop.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst)) {
            panic!("stopped before webhook event {index} arrived");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for webhook event {index}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    webhook: Arc<Fake>,
    cloud: Cloud,
    token: String,
    host: Host,
    _listeners: [Ipc; 2],
    app: Client,
    other: Client,
}

async fn setup_loopback(extra_scope: &str, extra_profiles: Vec<Value>) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let webhook = Arc::new(Fake::default());
    let cloud = open(&dir.path().join("ledger"), webhook.clone());
    let token = login_with(&cloud, extra_scope).await;
    ok_result(
        &rpc(&cloud, &token, "events/subscribe", sub()).await,
        "subscribe",
    );
    webhook.0.lock().unwrap().clear();
    let channel = cloud.subscriptions().unwrap()[0].channel.clone();
    let ids = ["client-one", "client-two"];
    let mut profiles: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({"id":id,"channel":channel,"workspace":dir.path(),
                   "dot":{"send":true,"history":true}})
        })
        .collect();
    profiles.extend(extra_profiles);
    let policy = json!({"owner":"owner","profiles":profiles});
    let host = cloud
        .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    cloud.set_local_access(true);
    let listeners = ids.map(|id| host.listen(id, Protocol::Mcp).unwrap());
    let [app, other] = [0, 1].map(|i| {
        let path = dir.path().join(ids[i]);
        std::fs::write(&path, listeners[i].ticket()).unwrap();
        Client::open(&path)
    });
    Harness {
        _dir: dir,
        webhook,
        cloud,
        token,
        host,
        _listeners: listeners,
        app,
        other,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_attachments_chunk_read_upload_and_receipt() {
    let mut h = setup_loopback("", vec![]).await;
    let png_bytes = STANDARD.decode(PNG).unwrap();
    // 29 * 73728 + 1000 = 2_139_112 bytes (> 2 MiB, remainder 1 mod 3 -> "==" padding).
    let max = std::env::var_os("DOTWAY_TEST_MAX").is_some();
    let input_large = pattern(
        if max {
            25 * 1024 * 1024 - png_bytes.len()
        } else {
            29 * CHUNK_BYTES + 1_000
        },
        0x31,
    );
    let input_large_b64 = STANDARD.encode(&input_large);
    let input_samples = b64_samples(&input_large_b64);
    // 29 * 73728 + 2000 = 2_140_112 bytes (> 2 MiB, remainder 2 mod 3 -> "=" padding).
    let output_small = [255u8, 0, 128, 13, 10];
    let output_large = pattern(
        if max {
            25 * 1024 * 1024 - output_small.len()
        } else {
            29 * CHUNK_BYTES + 2_000
        },
        0xA7,
    );
    let output_large_b64 = STANDARD.encode(&output_large);
    let output_samples = b64_samples(&output_large_b64);
    let output_small_b64 = STANDARD.encode(output_small);

    let input_json = json!([
        {"name":"input-large.bin","mimeType":"application/octet-stream","data":input_large_b64},
        {"name":"pixel.png","mimeType":"image/png","data":PNG}
    ]);
    let message = json!({"requestId":"big-exchange","text":"inspect large","files":input_json});

    h.cloud.set_file_access(false);
    let mut blocked = json!({"text":"blocked", "files":[input_json[1]]});
    blocked["requestId"] = json!("big-blocked");
    assert_rejected(
        &h.app.invoke(2, "message_dot", blocked),
        "message_dot while file access off",
    );
    assert!(h.webhook.0.lock().unwrap().is_empty());

    h.cloud.set_file_access(true);
    h.app.call(3, "message_dot", message.clone());
    let event = wait_for_event(&h.webhook, 0, None).await;
    check_webhook_summary(
        &event,
        "inspect large",
        &[
            ("input-large.bin", "application/octet-stream", &input_large),
            ("pixel.png", "image/png", &png_bytes),
        ],
        "big webhook",
    );
    let request = event["data"]["request_id"].as_str().unwrap().to_owned();

    let (read_large, read_chunks) = read_app_file_all(&h.cloud, &h.token, &request, 0).await;
    assert_eq!(read_chunks, input_large.len().div_ceil(CHUNK_BYTES));
    assert_bytes_eq("read input-large.bin", &read_large, &input_large);

    let (read_png, png_chunks) = read_app_file_all(&h.cloud, &h.token, &request, 1).await;
    assert_eq!(png_chunks, 1, "expected 1 chunk for pixel.png");
    assert_bytes_eq("read pixel.png", &read_png, &png_bytes);

    // Repeating the same chunk offset must return identical bytes and next_offset.
    for offset in [0usize, CHUNK_BYTES] {
        let first = tool_call(
            &h.cloud,
            &h.token,
            "read_app_file",
            json!({"request_id":request,"index":0,"offset":offset}),
        )
        .await;
        let second = tool_call(
            &h.cloud,
            &h.token,
            "read_app_file",
            json!({"request_id":request,"index":0,"offset":offset}),
        )
        .await;
        let s1 = &ok_result(&first, "repeat read 1")["structuredContent"];
        let s2 = &ok_result(&second, "repeat read 2")["structuredContent"];
        assert_eq!(s1["next_offset"], s2["next_offset"]);
        let b1 = STANDARD.decode(s1["data"].as_str().unwrap()).unwrap();
        let b2 = STANDARD.decode(s2["data"].as_str().unwrap()).unwrap();
        assert_bytes_eq("idempotent read chunk", &b1, &b2);
        assert_bytes_eq(
            "expected read chunk slice",
            &b1,
            &input_large[offset..offset + CHUNK_BYTES],
        );
    }

    // Upload output-small.bin before output-large.bin so uploaded_files ordering is tested.
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &request,
            "output-small.bin",
            "application/octet-stream",
            0,
            output_small.len(),
            &output_small_b64,
        )
        .await,
        "upload output-small.bin",
    );

    let total_out = output_large.len();
    let chunk_count = total_out.div_ceil(CHUNK_BYTES);
    for idx in 0..chunk_count {
        let offset = idx * CHUNK_BYTES;
        let end = (offset + CHUNK_BYTES).min(total_out);
        let chunk_b64 = STANDARD.encode(&output_large[offset..end]);
        ok_result(
            &upload_chunk(
                &h.cloud,
                &h.token,
                &request,
                "output-large.bin",
                "application/octet-stream",
                offset,
                total_out,
                &chunk_b64,
            )
            .await,
            &format!("upload output-large.bin chunk {idx}"),
        );
        if idx == 0 {
            ok_result(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    0,
                    total_out,
                    &chunk_b64,
                )
                .await,
                "duplicate upload chunk 0",
            );
            let mut altered = output_large[..end].to_vec();
            altered[0] ^= 0xFF;
            assert_rejected(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    0,
                    total_out,
                    &STANDARD.encode(&altered),
                )
                .await,
                "modified duplicate chunk 0",
            );
            ok_result(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    2 * CHUNK_BYTES,
                    total_out,
                    &STANDARD.encode(&output_large[2 * CHUNK_BYTES..3 * CHUNK_BYTES]),
                )
                .await,
                "out-of-sequence gap chunk",
            );
            ok_result(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    17,
                    total_out,
                    &STANDARD.encode(&output_large[17..33]),
                )
                .await,
                "out-of-sequence overlapping chunk",
            );
        } else if idx == 15 {
            ok_result(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    offset,
                    total_out,
                    &chunk_b64,
                )
                .await,
                "duplicate upload middle chunk",
            );
        } else if idx == chunk_count - 2 {
            let premature = json!({
                "request_id": request,
                "text": "processed large",
                "uploaded_files": ["output-large.bin", "output-small.bin"]
            });
            assert_rejected(
                &tool_call(&h.cloud, &h.token, "reply_to_app", premature).await,
                "commit incomplete upload",
            );
            assert!(
                h.app.1.try_recv().is_err(),
                "incomplete commit must not deliver a reply"
            );
        } else if idx == chunk_count - 1 {
            ok_result(
                &upload_chunk(
                    &h.cloud,
                    &h.token,
                    &request,
                    "output-large.bin",
                    "application/octet-stream",
                    offset,
                    total_out,
                    &chunk_b64,
                )
                .await,
                "duplicate upload final chunk",
            );
        }
    }

    let reply_args = json!({
        "request_id": request,
        "text": "processed large",
        "uploaded_files": ["output-large.bin", "output-small.bin"]
    });
    h.cloud.set_file_access(false);
    for offset in [0usize, CHUNK_BYTES] {
        let denied = tool_call(
            &h.cloud,
            &h.token,
            "read_app_file",
            json!({"request_id":request,"index":0,"offset":offset}),
        )
        .await;
        assert_rejected(&denied, "read_app_file after revocation");
        check_no_leak(&denied, &input_samples, "revoked read_app_file");
    }
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &request,
            "output-large.bin",
            "application/octet-stream",
            0,
            total_out,
            &STANDARD.encode(&output_large[..CHUNK_BYTES]),
        )
        .await,
        "duplicate upload after revocation",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &request,
            "denied.bin",
            "application/octet-stream",
            0,
            4,
            &STANDARD.encode([1, 2, 3, 4]),
        )
        .await,
        "new upload after revocation",
    );
    assert_rejected(
        &tool_call(&h.cloud, &h.token, "reply_to_app", reply_args.clone()).await,
        "reply_to_app commit after revocation",
    );
    assert!(
        h.app.1.try_recv().is_err(),
        "revoked commit must not deliver a reply"
    );

    h.cloud.set_file_access(true);
    for attempt in 0..2 {
        let (req_len, resp) =
            tool_call_sized(&h.cloud, &h.token, "reply_to_app", reply_args.clone()).await;
        assert!(
            req_len < 1_024,
            "reply_to_app commit request too large: {req_len} bytes"
        );
        ok_result(&resp, &format!("reply_to_app commit attempt {attempt}"));
    }
    let response = h.app.read();
    assert_eq!(response["id"], 3);
    let expected_output = [
        (
            "output-large.bin",
            "application/octet-stream",
            output_large.as_slice(),
        ),
        (
            "output-small.bin",
            "application/octet-stream",
            output_small.as_slice(),
        ),
    ];
    check_reply_files(&response, "processed large", &expected_output, "app reply");

    let mut changed_text = reply_args.clone();
    changed_text["text"] = json!("mutated large");
    assert_rejected(
        &tool_call(&h.cloud, &h.token, "reply_to_app", changed_text).await,
        "conflicting reply text",
    );
    let mut changed_order = reply_args;
    changed_order["uploaded_files"] = json!(["output-small.bin", "output-large.bin"]);
    assert_rejected(
        &tool_call(&h.cloud, &h.token, "reply_to_app", changed_order).await,
        "conflicting uploaded_files order",
    );

    assert_rejected(
        &h.app.invoke(4, "message_dot", message),
        "duplicate message_dot",
    );
    assert_eq!(h.webhook.0.lock().unwrap().len(), 1);
    let key = json!({"requestId":"big-exchange"});
    check_reply_files(
        &h.app.invoke(5, "bridge_receipt", key.clone()),
        "processed large",
        &expected_output,
        "app bridge_receipt",
    );
    let foreign = h.other.invoke(2, "bridge_receipt", key);
    assert_rejected(&foreign, "foreign bridge_receipt");
    check_no_leak(&foreign, &output_samples, "foreign receipt output");
    check_no_leak(
        &foreign,
        &[&output_small_b64, "processed large"],
        "foreign receipt meta",
    );

    // Revoking file access immediately strips large attachments from old receipts.
    h.cloud.set_file_access(false);
    let stripped = h
        .app
        .invoke(6, "bridge_receipt", json!({"requestId":"big-exchange"}));
    assert_eq!(
        ok_result(&stripped, "stripped receipt")["content"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    check_no_leak(&stripped, &output_samples, "stripped receipt");
    check_no_leak(&stripped, &[&output_small_b64], "stripped receipt small");

    // A request admitted while sharing was off cannot gain upload or return_files rights later.
    h.other.call(
        3,
        "message_dot",
        json!({"requestId":"big-exchange","text":"text only"}),
    );
    let second_event = wait_for_event(&h.webhook, 1, None).await;
    let second = second_event["data"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(second, request);
    h.cloud.set_file_access(true);
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &second,
            "late.bin",
            "application/octet-stream",
            0,
            4,
            &STANDARD.encode([1, 2, 3, 4]),
        )
        .await,
        "upload on text-only request after re-enable",
    );
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":second,"text":"no","uploaded_files":["late.bin"]}),
        )
        .await,
        "uploaded_files commit on text-only request",
    );
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":second,"text":"no","return_files":[0]}),
        )
        .await,
        "return_files on text-only request",
    );
    ok_result(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":second,"text":"second reply"}),
        )
        .await,
        "text-only reply",
    );
    let other_reply = h.other.read();
    assert_eq!(
        &ok_result(&other_reply, "other text-only reply")["content"],
        &json!([{"type":"text","text":"second reply"}])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn large_attachments_return_files_and_forward_by_reference() {
    let peer_dir = tempfile::tempdir().unwrap();
    let peer_webhook = Arc::new(Fake::default());
    let peer_cloud = open(&peer_dir.path().join("peer-ledger"), peer_webhook.clone());
    let peer_token = login(&peer_cloud).await;
    ok_result(
        &rpc(&peer_cloud, &peer_token, "events/subscribe", sub()).await,
        "peer subscribe",
    );
    peer_webhook.0.lock().unwrap().clear();
    let peer_channel = peer_cloud.subscriptions().unwrap()[0].channel.clone();
    let peer_policy = json!({
        "owner": "owner",
        "profiles": [{
            "id": "peer-sink",
            "channel": peer_channel,
            "workspace": peer_dir.path(),
            "dot": {"create": true, "send": true, "history": true, "load": true, "list": true}
        }]
    });
    let _peer_host = peer_cloud
        .desktop_routes(peer_policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    peer_cloud.set_local_access(true);
    peer_cloud.set_file_access(true);
    let peer_ipc = _peer_host.listen("peer-sink", Protocol::Acp).unwrap();
    let peer_ticket = peer_dir.path().join("peer-ticket");
    std::fs::write(&peer_ticket, peer_ipc.ticket()).unwrap();

    let peer_agent = json!({
        "id": "peer-agent",
        "workspace": peer_dir.path(),
        "program": env!("CARGO_BIN_EXE_dotway-stdio"),
        "args": [peer_ticket],
        "channel": "default",
        "agent": {
            "launch": true,
            "list": true,
            "load": true,
            "history": true,
            "create": true,
            "send": true,
            "cancel": true
        },
        "dot": {}
    });
    let mut h = setup_loopback("%20agents:act", vec![peer_agent]).await;
    let png_bytes = STANDARD.decode(PNG).unwrap();
    let input_large = pattern(29 * CHUNK_BYTES + 1_000, 0x5D);
    let input_large_b64 = STANDARD.encode(&input_large);
    let input_samples = b64_samples(&input_large_b64);
    let input_json = json!([
        {"name":"input-large.bin","mimeType":"application/octet-stream","data":input_large_b64},
        {"name":"pixel.png","mimeType":"image/png","data":PNG}
    ]);

    h.cloud.set_file_access(true);
    h.app.call(
        2,
        "message_dot",
        json!({"requestId":"fwd-exchange","text":"forward me","files":input_json}),
    );
    let event = wait_for_event(&h.webhook, 0, None).await;
    let expected_inputs = [
        (
            "input-large.bin",
            "application/octet-stream",
            input_large.as_slice(),
        ),
        ("pixel.png", "image/png", png_bytes.as_slice()),
    ];
    check_webhook_summary(
        &event,
        "forward me",
        &expected_inputs,
        "forward source webhook",
    );
    let request = event["data"]["request_id"].as_str().unwrap().to_owned();

    // Forwarding by app_request_id must fail while sharing is off without dispatching to peer.
    let caps = tool_call(
        &h.cloud,
        &h.token,
        "agent_capabilities",
        json!({"profile":"peer-agent"}),
    )
    .await;
    let cap_data = &ok_result(&caps, "peer agent_capabilities")["structuredContent"];
    assert_eq!(cap_data["files"], true, "{}", summarize(cap_data));
    assert_eq!(cap_data["images"], true, "{}", summarize(cap_data));
    let created = tool_call(
        &h.cloud,
        &h.token,
        "agent_new",
        json!({"profile":"peer-agent","request":"peer-sess-1"}),
    )
    .await;
    let peer_session = ok_result(&created, "agent_new")["structuredContent"]["session"]
        .as_str()
        .unwrap()
        .to_owned();
    let forward_args = json!({
        "profile": "peer-agent",
        "session": peer_session,
        "request": "fwd-once",
        "text": "forward large",
        "app_request_id": request,
    });
    h.cloud.set_file_access(false);
    assert_rejected(
        &tool_call(&h.cloud, &h.token, "agent_send", forward_args.clone()).await,
        "agent_send app_request_id while sharing off",
    );
    assert!(peer_webhook.0.lock().unwrap().is_empty());

    h.cloud.set_file_access(true);
    let done = std::sync::atomic::AtomicBool::new(false);
    let send_task = async {
        let res = tool_call_sized(&h.cloud, &h.token, "agent_send", forward_args.clone()).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        res
    };
    let peer_task = async {
        let deadline = std::time::Instant::now() + WAIT_TIMEOUT;
        let peer_event = loop {
            {
                let events = peer_webhook.0.lock().unwrap();
                if let Some(ev) = events.first() {
                    break Some(ev.clone());
                }
            }
            if done.load(std::sync::atomic::Ordering::SeqCst) {
                break None;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for forwarded peer webhook"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }?;
        check_webhook_summary(
            &peer_event,
            "forward large",
            &expected_inputs,
            "peer webhook",
        );
        let peer_req = peer_event["data"]["request_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (peer_large, peer_chunks) =
            read_app_file_all(&peer_cloud, &peer_token, &peer_req, 0).await;
        let (peer_png, peer_png_chunks) =
            read_app_file_all(&peer_cloud, &peer_token, &peer_req, 1).await;
        ok_result(
            &tool_call(
                &peer_cloud,
                &peer_token,
                "reply_to_app",
                json!({"request_id":peer_req,"text":"peer received"}),
            )
            .await,
            "peer reply_to_app",
        );
        Some((peer_large, peer_chunks, peer_png, peer_png_chunks))
    };
    let ((send_req_len, send_resp), peer_outcome) = tokio::join!(send_task, peer_task);
    assert!(
        send_req_len < 1_024,
        "agent_send reference request too large: {send_req_len} bytes"
    );
    let send_data = &ok_result(&send_resp, "agent_send forward")["structuredContent"];
    assert_eq!(send_data["stopReason"], "end_turn");
    assert_eq!(send_data["chunks"], json!(["peer received"]));
    let (peer_large, peer_chunks, peer_png, peer_png_chunks) =
        peer_outcome.expect("peer webhook was never delivered");
    assert_eq!(
        peer_chunks, 30,
        "expected 30 chunks on forwarded large file"
    );
    assert_bytes_eq("forwarded input-large.bin", &peer_large, &input_large);
    assert_eq!(peer_png_chunks, 1);
    assert_bytes_eq("forwarded pixel.png", &peer_png, &png_bytes);

    assert_rejected(
        &tool_call(&h.cloud, &h.token, "agent_send", forward_args).await,
        "duplicate agent_send forward",
    );
    assert_eq!(peer_webhook.0.lock().unwrap().len(), 1);

    // Return the originals by reference in reversed order via a small Dot call.
    let return_args = json!({
        "request_id": request,
        "text": "returned originals",
        "return_files": [1, 0]
    });
    h.cloud.set_file_access(false);
    assert_rejected(
        &tool_call(&h.cloud, &h.token, "reply_to_app", return_args.clone()).await,
        "return_files while sharing off",
    );
    h.cloud.set_file_access(true);
    for attempt in 0..2 {
        let (req_len, resp) =
            tool_call_sized(&h.cloud, &h.token, "reply_to_app", return_args.clone()).await;
        assert!(
            req_len < 1_024,
            "reply_to_app return_files request too large: {req_len} bytes"
        );
        ok_result(&resp, &format!("return_files attempt {attempt}"));
    }
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":request,"text":"returned originals","return_files":[0,1]}),
        )
        .await,
        "conflicting return_files order",
    );
    let expected_reversed = [expected_inputs[1], expected_inputs[0]];
    let reply = h.app.read();
    assert_eq!(reply["id"], 2);
    check_reply_files(
        &reply,
        "returned originals",
        &expected_reversed,
        "return_files reply",
    );
    let key = json!({"requestId":"fwd-exchange"});
    check_reply_files(
        &h.app.invoke(3, "bridge_receipt", key.clone()),
        "returned originals",
        &expected_reversed,
        "return_files receipt",
    );
    let foreign = h.other.invoke(2, "bridge_receipt", key);
    assert_rejected(&foreign, "foreign return_files receipt");
    check_no_leak(&foreign, &input_samples, "foreign return_files receipt");

    // Local-access disablement and permanent profile revocation both deny file calls.
    h.cloud.set_local_access(false);
    let local_off = tool_call(
        &h.cloud,
        &h.token,
        "read_app_file",
        json!({"request_id":request,"index":0,"offset":0}),
    )
    .await;
    assert_rejected(&local_off, "read_app_file while local access off");
    check_no_leak(&local_off, &input_samples, "local-off read_app_file");
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &request,
            "local-off.bin",
            "application/octet-stream",
            0,
            4,
            &STANDARD.encode([1, 2, 3, 4]),
        )
        .await,
        "upload_app_file while local access off",
    );

    h.cloud.set_local_access(true);
    h.host.revoke("client-one").unwrap();
    let revoked_read = tool_call(
        &h.cloud,
        &h.token,
        "read_app_file",
        json!({"request_id":request,"index":0,"offset":0}),
    )
    .await;
    assert_rejected(&revoked_read, "read_app_file after profile revoke");
    check_no_leak(&revoked_read, &input_samples, "revoked profile read");
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &request,
            "revoked.bin",
            "application/octet-stream",
            0,
            4,
            &STANDARD.encode([1, 2, 3, 4]),
        )
        .await,
        "upload_app_file after profile revoke",
    );
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":request,"text":"after revoke","return_files":[0]}),
        )
        .await,
        "return_files after profile revoke",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn attachment_chunk_validation_limits_and_revocation() {
    let mut h = setup_loopback("", vec![]).await;
    h.cloud.set_file_access(true);

    // Request A: exact 1-chunk file (73728 bytes, remainder 0 mod 3) + validation matrix.
    let exact = pattern(CHUNK_BYTES, 0x22);
    let exact_b64 = STANDARD.encode(&exact);
    h.app.call(
        2,
        "message_dot",
        json!({"requestId":"limits-a","text":"exact chunk","files":[
            {"name":"exact.bin","mimeType":"application/octet-stream","data":exact_b64}
        ]}),
    );
    let event_a = wait_for_event(&h.webhook, 0, None).await;
    check_webhook_summary(
        &event_a,
        "exact chunk",
        &[("exact.bin", "application/octet-stream", &exact)],
        "exact webhook",
    );
    let req_a = event_a["data"]["request_id"].as_str().unwrap().to_owned();
    let (exact_read, exact_chunks) = read_app_file_all(&h.cloud, &h.token, &req_a, 0).await;
    assert_eq!(
        exact_chunks, 1,
        "exact 73728 bytes must finish with next_offset=null"
    );
    assert_bytes_eq("exact.bin", &exact_read, &exact);

    for bad_read in [
        json!({"request_id":req_a,"index":1,"offset":0}),
        json!({"request_id":req_a,"index":4,"offset":0}),
        json!({"request_id":req_a,"index":0,"offset":CHUNK_BYTES}),
        json!({"request_id":req_a,"index":0,"offset":CHUNK_BYTES + 1}),
        json!({"request_id":req_a,"index":0,"offset":-1}),
        json!({"request_id":req_a,"index":0,"offset":"0"}),
        json!({"request_id":"req_missing","index":0,"offset":0}),
        json!({"request_id":req_a,"index":0,"offset":0,"extra":true}),
    ] {
        assert_rejected(
            &tool_call(&h.cloud, &h.token, "read_app_file", bad_read).await,
            "invalid read_app_file",
        );
    }

    // Raw chunk over 73728 bytes (still fits HTTP 128 KiB limit).
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_a,
            "too-big-chunk.bin",
            "application/octet-stream",
            0,
            CHUNK_BYTES + 1,
            &STANDARD.encode(vec![0x33u8; CHUNK_BYTES + 1]),
        )
        .await,
        "upload chunk over 73728 bytes",
    );
    // Oversized inbound Dot HTTP body (> 128 KiB).
    let oversized_body = serde_json::to_vec(&json!({
        "id": 1,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": "upload_app_file",
            "arguments": {
                "request_id": req_a,
                "name": "http-oversized.bin",
                "mimeType": "application/octet-stream",
                "offset": 0,
                "total": 100_000,
                "data": STANDARD.encode(vec![0x5Au8; 100_000])
            }
        }
    }))
    .unwrap();
    assert!(oversized_body.len() > MAX_DOT_BYTES);
    let (over_status, _, over_val) = mcp_rpc_raw(&h.cloud, &h.token, oversized_body).await;
    assert!(
        over_status == 413
            || over_status == 400
            || over_val["error"].is_object()
            || over_val["result"]["isError"] == true,
        "oversized Dot call must be rejected: status={over_status} body={}",
        summarize(&over_val)
    );

    // Bad base64, bounds, names, MIME types, invalid offset and extra fields.
    for (name, mime, offset, total, data, label) in [
        (
            "empty.bin",
            "application/octet-stream",
            0,
            4,
            String::new(),
            "empty data",
        ),
        (
            "urlsafe.bin",
            "application/octet-stream",
            0,
            2,
            "_w==".into(),
            "url-safe base64",
        ),
        (
            "unpadded.bin",
            "application/octet-stream",
            0,
            1,
            "YQ".into(),
            "unpadded base64",
        ),
        (
            "newline.bin",
            "application/octet-stream",
            0,
            1,
            "YQ==\n".into(),
            "newline base64",
        ),
        (
            "nonzero.bin",
            "application/octet-stream",
            0,
            1,
            "YR==".into(),
            "non-canonical trailing bits",
        ),
        (
            "zero-total.bin",
            "application/octet-stream",
            0,
            0,
            "AA==".into(),
            "zero total",
        ),
        (
            "over-25m.bin",
            "application/octet-stream",
            0,
            MAX_LOCAL_BYTES + 1,
            STANDARD.encode(vec![1u8; CHUNK_BYTES]),
            "total over 25 MiB",
        ),
        (
            "../escape.bin",
            "application/octet-stream",
            0,
            1,
            "AQ==".into(),
            "traversal name",
        ),
        (
            "sub/file.bin",
            "application/octet-stream",
            0,
            1,
            "AQ==".into(),
            "slash name",
        ),
        (
            "CON.txt",
            "text/plain",
            0,
            1,
            "AQ==".into(),
            "reserved windows name",
        ),
        ("", "text/plain", 0, 1, "AQ==".into(), "empty name"),
        ("bad-mime.bin", "", 0, 1, "AQ==".into(), "empty mime"),
        (
            "bad-mime2.bin",
            "text/*",
            0,
            1,
            "AQ==".into(),
            "wildcard mime",
        ),
        (
            "bad-mime3.bin",
            "text/plain; charset=utf-8",
            0,
            1,
            "AQ==".into(),
            "parameterized mime",
        ),
        (
            "skip-start.bin",
            "application/octet-stream",
            CHUNK_BYTES + 11,
            CHUNK_BYTES + 10,
            STANDARD.encode([2u8; 10]),
            "offset past declared total",
        ),
        (
            "overflow.bin",
            "application/octet-stream",
            0,
            4,
            STANDARD.encode([1u8; 5]),
            "chunk exceeds total",
        ),
    ] {
        assert_rejected(
            &upload_chunk(&h.cloud, &h.token, &req_a, name, mime, offset, total, &data).await,
            label,
        );
    }
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            "req_missing",
            "x.bin",
            "application/octet-stream",
            0,
            1,
            "AQ==",
        )
        .await,
        "upload to unknown request_id",
    );
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "upload_app_file",
            json!({"request_id":req_a,"name":"x.bin","mimeType":"application/octet-stream","offset":0,"total":1,"data":"AQ==","extra":true}),
        )
        .await,
        "upload with extra argument",
    );

    // Max 4 files per request; ASCII case-insensitive duplicates rejected.
    let four = [
        ("f0.bin", [10u8]),
        ("f1.bin", [20u8]),
        ("f2.bin", [30u8]),
        ("f3.bin", [40u8]),
    ];
    for (name, byte) in four {
        ok_result(
            &upload_chunk(
                &h.cloud,
                &h.token,
                &req_a,
                name,
                "application/octet-stream",
                0,
                1,
                &STANDARD.encode(byte),
            )
            .await,
            &format!("upload {name}"),
        );
    }
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_a,
            "f4.bin",
            "application/octet-stream",
            0,
            1,
            &STANDARD.encode([50u8]),
        )
        .await,
        "5th upload file",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_a,
            "F0.BIN",
            "application/octet-stream",
            0,
            1,
            &STANDARD.encode([10u8]),
        )
        .await,
        "case-insensitive duplicate upload name",
    );
    for bad_reply in [
        json!({"request_id":req_a,"text":"bad","uploaded_files":[]}),
        json!({"request_id":req_a,"text":"bad","uploaded_files":["never-uploaded.bin"]}),
        json!({"request_id":req_a,"text":"bad","uploaded_files":["f0.bin","f0.bin"]}),
        json!({"request_id":req_a,"text":"bad","uploaded_files":["f0.bin"],
               "files":[{"name":"inline.bin","mimeType":"application/octet-stream","data":"AA=="}]}),
        json!({"request_id":req_a,"text":"bad","uploaded_files":["f0.bin"],"return_files":[0]}),
    ] {
        assert_rejected(
            &tool_call(&h.cloud, &h.token, "reply_to_app", bad_reply).await,
            "invalid uploaded_files reply_to_app",
        );
    }
    ok_result(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":req_a,"text":"four files","uploaded_files":["f0.bin","f1.bin","f2.bin","f3.bin"]}),
        )
        .await,
        "commit 4 uploaded files",
    );
    let reply_a = h.app.read();
    check_reply_files(
        &reply_a,
        "four files",
        &[
            ("f0.bin", "application/octet-stream", &four[0].1),
            ("f1.bin", "application/octet-stream", &four[1].1),
            ("f2.bin", "application/octet-stream", &four[2].1),
            ("f3.bin", "application/octet-stream", &four[3].1),
        ],
        "four-file reply",
    );

    // Request C: two-chunk sequence, idempotency, conflict, incomplete commit, post-complete deny.
    let two_chunk = pattern(CHUNK_BYTES + 100, 0x7E);
    h.app.call(
        3,
        "message_dot",
        json!({"requestId":"limits-two-chunk","text":"two chunk","files":[
            {"name":"seed.bin","mimeType":"application/octet-stream","data":STANDARD.encode([7u8])}
        ]}),
    );
    let event_c = wait_for_event(&h.webhook, 1, None).await;
    let req_c = event_c["data"]["request_id"].as_str().unwrap().to_owned();
    let chunk0_b64 = STANDARD.encode(&two_chunk[..CHUNK_BYTES]);
    let chunk1_b64 = STANDARD.encode(&two_chunk[CHUNK_BYTES..]);
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            0,
            two_chunk.len(),
            &chunk0_b64,
        )
        .await,
        "two-chunk chunk 0",
    );
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            CHUNK_BYTES + 1,
            two_chunk.len(),
            &STANDARD.encode(&two_chunk[CHUNK_BYTES + 1..CHUNK_BYTES + 2]),
        )
        .await,
        "two-chunk gap",
    );
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            10,
            two_chunk.len(),
            &STANDARD.encode(&two_chunk[10..20]),
        )
        .await,
        "two-chunk overlap",
    );
    let mut bad_c0 = two_chunk[..CHUNK_BYTES].to_vec();
    bad_c0[0] ^= 1;
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            0,
            two_chunk.len(),
            &STANDARD.encode(&bad_c0),
        )
        .await,
        "two-chunk modified chunk 0",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "text/plain",
            0,
            two_chunk.len(),
            &chunk0_b64,
        )
        .await,
        "two-chunk changed mimeType",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            0,
            two_chunk.len() + 1,
            &chunk0_b64,
        )
        .await,
        "two-chunk changed total",
    );
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            0,
            two_chunk.len(),
            &chunk0_b64,
        )
        .await,
        "two-chunk duplicate chunk 0",
    );
    assert_rejected(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":req_c,"text":"incomplete","uploaded_files":["two-chunk.bin"]}),
        )
        .await,
        "two-chunk incomplete commit",
    );
    assert!(h.app.1.try_recv().is_err());
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            CHUNK_BYTES,
            two_chunk.len(),
            &STANDARD.encode([0x44u8; 101]),
        )
        .await,
        "two-chunk chunk 1 overflow",
    );
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            CHUNK_BYTES,
            two_chunk.len(),
            &chunk1_b64,
        )
        .await,
        "two-chunk chunk 1",
    );
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            CHUNK_BYTES,
            two_chunk.len(),
            &chunk1_b64,
        )
        .await,
        "two-chunk duplicate chunk 1",
    );
    ok_result(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":req_c,"text":"two-chunk done","uploaded_files":["two-chunk.bin"]}),
        )
        .await,
        "two-chunk commit",
    );
    check_reply_files(
        &h.app.read(),
        "two-chunk done",
        &[("two-chunk.bin", "application/octet-stream", &two_chunk)],
        "two-chunk reply",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "late.bin",
            "application/octet-stream",
            0,
            1,
            "AQ==",
        )
        .await,
        "post-complete new upload",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_c,
            "two-chunk.bin",
            "application/octet-stream",
            0,
            two_chunk.len(),
            &STANDARD.encode(&bad_c0),
        )
        .await,
        "post-complete modified chunk",
    );

    // Request B: aggregate 25 MiB cap across multiple uploaded files; incomplete staging never leaks.
    h.app.call(
        4,
        "message_dot",
        json!({"requestId":"limits-agg","text":"agg cap","files":[
            {"name":"agg.bin","mimeType":"application/octet-stream","data":STANDARD.encode([9u8])}
        ]}),
    );
    let event_b = wait_for_event(&h.webhook, 2, None).await;
    let req_b = event_b["data"]["request_id"].as_str().unwrap().to_owned();
    let filler_b64 = STANDARD.encode(vec![0xABu8; CHUNK_BYTES]);
    ok_result(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_b,
            "cap-a.bin",
            "application/octet-stream",
            0,
            15 * 1024 * 1024,
            &filler_b64,
        )
        .await,
        "aggregate upload 15 MiB",
    );
    assert_rejected(
        &upload_chunk(
            &h.cloud,
            &h.token,
            &req_b,
            "cap-b.bin",
            "application/octet-stream",
            0,
            10 * 1024 * 1024 + 1,
            &filler_b64,
        )
        .await,
        "aggregate upload exceeding 25 MiB",
    );
    ok_result(
        &tool_call(
            &h.cloud,
            &h.token,
            "reply_to_app",
            json!({"request_id":req_b,"text":"cap checked"}),
        )
        .await,
        "text-only reply after abandoned upload",
    );
    assert_eq!(
        ok_result(&h.app.read(), "cap checked reply")["content"],
        json!([{"type":"text","text":"cap checked"}])
    );

    // Local message_dot rejects > 4 files and > 25 MiB aggregate decoded bytes before dispatch.
    let five_files: Vec<Value> = (0..5)
        .map(|i| json!({"name":format!("m{i}.bin"),"mimeType":"application/octet-stream","data":"AQ=="}))
        .collect();
    assert_rejected(
        &h.app.invoke(
            5,
            "message_dot",
            json!({"requestId":"too-many-files","text":"five","files":five_files}),
        ),
        "message_dot with 5 files",
    );
    let over_local = json!([
        {"name":"a.bin","mimeType":"application/octet-stream","data":STANDARD.encode(vec![1u8; 7 * 1024 * 1024])},
        {"name":"b.bin","mimeType":"application/octet-stream","data":STANDARD.encode(vec![2u8; 6 * 1024 * 1024])},
        {"name":"c.bin","mimeType":"application/octet-stream","data":STANDARD.encode(vec![3u8; 6 * 1024 * 1024])},
        {"name":"d.bin","mimeType":"application/octet-stream","data":STANDARD.encode(vec![4u8; 6 * 1024 * 1024 + 1])}
    ]);
    assert_rejected(
        &h.app.invoke(
            6,
            "message_dot",
            json!({"requestId":"over-25m","text":"too big","files":over_local}),
        ),
        "message_dot over 25 MiB aggregate",
    );
    assert_eq!(h.webhook.0.lock().unwrap().len(), 3);
}
