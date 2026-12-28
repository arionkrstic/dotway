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
        writeln!(self.0.stdin.as_mut().unwrap(), "{msg}").unwrap();
    }
    fn call(&mut self, id: u32, name: &str, args: Value) {
        self.write(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}));
    }
    fn read(&self) -> Value {
        let line = self.1.recv_timeout(Duration::from_secs(10)).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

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
