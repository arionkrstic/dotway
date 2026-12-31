//! Concurrent real stdio helpers with a simulated Dot transport and no live accounts.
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

#[tokio::test(flavor = "multi_thread")]
async fn two_agents_same_key_reverse_replies_and_shared_revocation() {
    for ids in [["client-grok", "client-muse"], ["local", "client-hermes"]] {
        exercise_pair(ids).await;
    }
}

async fn exercise_pair(ids: [&str; 2]) {
    let dir = tempfile::tempdir().unwrap();
    let f = Arc::new(Fake::default());
    let c = open(&dir.path().join("ledger"), f.clone());
    let t = login(&c).await;
    rpc(&c, &t, "events/subscribe", sub()).await;
    f.0.lock().unwrap().clear(); // Discard the subscription handshake.
    let channel = c.subscriptions().unwrap()[0].channel.clone();
    let profiles = ids.map(|id| json!({"id":id,"channel":channel,"workspace":dir.path(),"dot":{"send":true,"history":true}}));
    let policy = json!({"owner":"owner","profiles":profiles});
    let host = c
        .desktop_routes(policy.to_string().as_bytes(), Arc::new(|| true))
        .unwrap();
    c.set_local_access(true);
    let listeners = ids.map(|id| host.listen(id, Protocol::Mcp).unwrap());
    let mut clients = [0, 1].map(|i| {
        let path = dir.path().join(ids[i]);
        std::fs::write(&path, listeners[i].ticket()).unwrap();
        let mut app = Client::open(&path);
        app.call(2, "message_dot", json!({"requestId":"k","text":ids[i]}));
        app
    });
    for _ in 0..200 {
        if f.0.lock().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let events = f.0.lock().unwrap().clone();
    assert_eq!(events.len(), 2);
    let requests = ids.map(|id| {
        events.iter().find(|e| e["data"]["text"] == id).unwrap()["data"]["request_id"].clone()
    });
    assert_ne!(requests[0], requests[1]);
    for i in [1, 0] {
        assert!(!c.client_health(Some((ids[i], "k"))).unwrap().2);
        let r = rpc(&c, &t, "tools/call", json!({"name":"reply_to_app","arguments":{"request_id":requests[i],"text":format!("reply-{i}")}})).await;
        assert!(r["result"].is_object(), "{r}");
        let response = clients[i].read().to_string();
        assert!(response.contains(&format!("reply-{i}")), "{response}");
        for _ in 0..100 {
            if c.client_health(Some((ids[i], "k"))).unwrap().2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (_, tested, matched) = c.client_health(Some((ids[i], "k"))).unwrap();
        assert!(matched && tested.contains(ids[i]));
        let (unrelated, _, confirmed) = c.client_health(Some((ids[i], "different"))).unwrap();
        assert!(!confirmed);
        assert_eq!(
            unrelated.stage, 0,
            "old replies cannot complete a new setup"
        );
        if i == 1 {
            assert_eq!(c.client_health(Some((ids[0], "k"))).unwrap().0.stage, 2);
        }
    }
    for (i, client) in clients.iter_mut().enumerate() {
        client.call(3, "bridge_receipt", json!({"requestId":"k"}));
        let receipt = client.read().to_string();
        assert!(
            receipt.contains(&format!("reply-{i}"))
                && !receipt.contains(&format!("reply-{}", 1 - i)),
            "{receipt}"
        );
    }
    c.set_local_access(false);
    for client in &mut clients {
        client.call(
            4,
            "message_dot",
            json!({"requestId":"new","text":"blocked"}),
        );
        drop(client.0.stdin.take());
    }
    for client in &mut clients {
        for _ in 0..200 {
            if client.0.try_wait().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            client
                .0
                .try_wait()
                .unwrap()
                .is_some_and(|status| !status.success())
        );
        assert!(client.1.try_recv().is_err());
    }
    assert_eq!(f.0.lock().unwrap().len(), 2);
}
