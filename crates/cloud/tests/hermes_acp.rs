//! Requires an isolated gateway with a seeded two-message ACP session. No live profiles.
#[allow(dead_code)]
mod common;
use common::*;
use serde_json::json;
use std::{path::PathBuf, sync::Arc};
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated fixture gateway"]
async fn isolated_hermes() {
    let cwd = PathBuf::from(std::env::var_os("DOTWAY_FIXTURE_HOME").unwrap());
    assert!(cwd.is_absolute() && cwd.join("dotway-test-only").is_file());
    assert_eq!(std::env::var_os("USERPROFILE").unwrap(), cwd.as_os_str());
    assert_eq!(
        std::env::var_os("LOCALAPPDATA").unwrap(),
        cwd.join("AppData").join("Local").as_os_str()
    );
    let program = std::env::var("DOTWAY_FIXTURE_ACP").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("agents.json");
    std::fs::write(&cfg,json!({"owner":"owner","profiles":[{"id":"hermes","workspace":cwd,"program":program,"workspace_history":true,"agent":{"launch":true,"list":true,"load":true,"history":true,"create":true}}]}).to_string()).unwrap();
    let c = open(&dir.path().join("ledger"), Arc::new(Fake::default()));
    let t = login_with(&c, "%20agents:act").await;
    c.set_dot_access(false);
    let schemas = rpc(&c, &t, "tools/list", json!({})).await.to_string();
    for name in [
        "agent_list",
        "agent_find",
        "agent_read",
        "agent_search",
        "agent_new",
    ] {
        assert!(schemas.contains(name));
    }
    rpc(&c, &t, "events/subscribe", sub()).await;
    let _host = c
        .desktop_routes(&std::fs::read(&cfg).unwrap(), Arc::new(|| true))
        .unwrap();
    let list = json!({"name":"agent_list","arguments":{"profile":"hermes"}});
    assert_eq!(rpc(&c, &t, "tools/call", list.clone()).await, 401);
    c.set_dot_access(true);
    let limited = login(&c).await;
    assert_eq!(rpc(&c, &limited, "tools/call", list.clone()).await, 401);
    assert!(
        rpc(&c, &limited, "tools/list", json!({}))
            .await
            .to_string()
            .contains("agent_list")
    );
    let profiles = rpc(
        &c,
        &t,
        "tools/call",
        json!({"name":"agent_profiles","arguments":{}}),
    )
    .await;
    assert_eq!(
        profiles["result"]["structuredContent"]["profiles"],
        json!(["hermes"])
    );
    for (name, mut args, expected) in [
        ("agent_list", json!({}), "test_acp_dotway"),
        ("agent_find", json!({"query":"COBALT"}), "test_acp_dotway"),
        (
            "agent_read",
            json!({"session":"test_acp_dotway"}),
            "fixture reply",
        ),
        (
            "agent_search",
            json!({"session":"test_acp_dotway","query":"needle"}),
            "cobalt needle",
        ),
        ("agent_new", json!({"request":"create-once"}), "session"),
    ] {
        args["profile"] = json!("hermes");
        let r = rpc(&c, &t, "tools/call", json!({"name":name,"arguments":args})).await;
        assert!(
            r["result"]["structuredContent"]
                .to_string()
                .contains(expected),
            "{name}: {:?}",
            r["error"]
        );
        if name == "agent_new" {
            assert!(
                r["result"]["structuredContent"]["session"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
            );
        }
        println!("{name} OK");
    }
}
