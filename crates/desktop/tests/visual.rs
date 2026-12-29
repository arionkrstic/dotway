//! cargo test --test visual -- --ignored
use std::{fs, path::Path, process::Command};

#[test]
#[ignore = "renders native Rune frames to target/visual"]
fn render_onboarding() {
    let out = std::env::var_os("DOTWAY_VISUAL_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/visual"));
    fs::create_dir_all(&out).unwrap();
    let scenarios = [
        #[cfg(feature = "relay")]
        ("relay", "Pair Dot Way", ""),
        #[cfg(feature = "relay")]
        (
            "preparing",
            "Preparing your plugin",
            r#"[{"t":0.1,"type":"tap","key":"enable"}]"#,
        ),
        #[cfg(feature = "relay")]
        (
            "cancel-pairing",
            "Pair Dot Way",
            r#"[{"t":0.1,"type":"tap","key":"enable"},{"t":0.6,"type":"tap","key":"cancel"}]"#,
        ),
        (
            "confirm",
            "Start over?",
            r#"[{"t":0.2,"type":"tap","key":"restart"}]"#,
        ),
        (
            "cancel-restart",
            "Continue to Dot Way",
            r#"[{"t":0.2,"type":"tap","key":"restart"},{"t":0.7,"type":"tap","key":"keep-setup"}]"#,
        ),
        ("setup", "Check Tailscale Funnel", ""),
        (
            "check",
            "Checking Tailscale Funnel…",
            r#"[{"t":0.2,"type":"tap","key":"check-funnel"}]"#,
        ),
        (
            "keyboard",
            "Checking Tailscale Funnel…",
            r#"[{"t":0.45,"focus_key":"check-funnel"},{"t":0.65,"type":"key","name":"Enter"}]"#,
        ),
        (
            "continue-registration",
            "Checking connection",
            r#"[{"t":0.3,"type":"tap","key":"save"}]"#,
        ),
        ("pairing", "Open ChatGPT plugins", ""),
        ("subscription", "Copy prompt", ""),
        ("missing", "Download Tailscale", ""),
        ("dns", "Open Tailscale DNS", ""),
        ("ready", "Start Tailscale Funnel", ""),
        ("waiting", "Verifying the public address", ""),
        ("delayed", "Funnel guide", ""),
        (
            "cloud",
            "Download cloudflared",
            r#"[{"t":0.2,"type":"tap","key":"cloudflare"}]"#,
        ),
        ("review", "Done, what's next?", ""),
        #[cfg(feature = "relay")]
        ("upgrade", "The relay address changed", ""),
        ("approval", "Allow this ChatGPT request?", ""),
        (
            "approved",
            "Finishing sign-in…",
            r#"[{"t":0.2,"type":"tap","key":"approve"}]"#,
        ),
        (
            "denied",
            "Let’s try signing in again",
            r#"[
            {"t":0.1,"focus_key":"deny"},
            {"t":0.2,"type":"key","name":"Enter"}
        ]"#,
        ),
        ("subscribed", "Connect an agent", ""),
        ("active", "Copy", ""),
        ("done", "Finish", ""),
        ("settings", "Tools", ""),
        ("reconnecting", "Reconnecting…", ""),
        ("agent-done", "Connection successful!", ""),
        ("agent-waiting", "Copy a new prompt", ""),
        (
            "agent-access",
            "Allow session access",
            r#"[{"t":0.2,"type":"tap","key":"dot"}]"#,
        ),
        (
            "add",
            "Connect another agent",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"}]"#,
        ),
        (
            "muse",
            "Copy setup prompt",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.65,"type":"tap","key":"client-muse"}]"#,
        ),
        (
            "hosted-muse",
            "secure form",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.65,"type":"tap","key":"client-muse-hosted"}]"#,
        ),
        (
            "grok-bot",
            "Authorization",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.65,"type":"tap","key":"client-grok-bot"}]"#,
        ),
        (
            "grok",
            "Grok Build",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.65,"type":"tap","key":"client-grok"}]"#,
        ),
        (
            "agent-back",
            "Connect another agent",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.55,"type":"tap","key":"client-muse"},{"t":0.95,"type":"tap","key":"back"}]"#,
        ),
        ("remote-setup", "Copy access token", ""),
        ("remote-waiting", "Copy test prompt", ""),
        ("remote-multiple", "Revoke all", ""),
        ("remote-done", "Connection successful!", ""),
        ("remote-unavailable", "relay connection", ""),
        (
            "remote-back",
            "Connect another agent",
            r#"[{"t":0.2,"type":"tap","key":"add-agent"},{"t":0.55,"type":"tap","key":"client-remote"},{"t":0.95,"type":"tap","key":"back"}]"#,
        ),
        (
            "scope",
            "Session access",
            r#"[{"t":0.2,"type":"tap","key":"scope"}]"#,
        ),
        (
            "details",
            "Total requests",
            r#"[{"t": 0.2, "type": "tap", "key": "details"}]"#,
        ),
        (
            "settings-bottom",
            "arionkrstic.dev",
            r#"[{"t":0.1,"type":"wheel","x":150,"y":350,"dy":-550},{"t": 0.2, "focus_key": "author"}]"#,
        ),
        (
            "settings-back",
            "Tools",
            r#"[{"t": 0.2, "type": "tap", "key": "details"}, {"t": 0.6, "type": "tap", "key": "back"}]"#,
        ),
        (
            "reset-review",
            "Reset this connection?",
            r#"[{"t": 0.2, "type": "tap", "key": "details"}, {"t": 0.6, "type": "tap", "key": "reset"}]"#,
        ),
        (
            "update-offer",
            if cfg!(windows) {
                "Update and restart"
            } else {
                "Open installer"
            },
            r#"[{"t":0.1,"type":"wheel","x":150,"y":350,"dy":-550},{"t":0.2,"focus_key":"install"}]"#,
        ),
        (
            "update-progress",
            "Dot Way will restart",
            r#"[{"t":0.1,"type":"wheel","x":150,"y":350,"dy":-550}]"#,
        ),
        (
            "update-check",
            "Updates aren’t available in this build.",
            r#"[{"t":0.1,"type":"wheel","x":150,"y":350,"dy":-550},{"t": 0.2, "focus_key": "check-updates"}, {"t": 0.5, "type": "key", "name": "Enter"},{"t":0.85,"type":"wheel","x":150,"y":350,"dy":-200}]"#,
        ),
        (
            "custom",
            "bridge.example.org",
            r#"[
            {"t":0.3,"type":"tap","key":"custom"},
            {"t":0.5,"focus_key":"origin"},
            {"t":0.6,"type":"type","text":"https://bridge.example.org","every":0.01}
        ]"#,
        ),
        (
            "registration",
            "••••••••",
            r#"[
            {"t":0.1,"focus_key":"field-4"},
            {"t":0.2,"type":"key","name":"Enter"}
        ]"#,
        ),
    ];
    for (size, early) in [
        ("360x640", false),
        ("520x640", false),
        ("360x640", true),
        ("520x640", true),
    ] {
        for (scenario, expected, script) in scenarios {
            // Settling would hide a checkmark or action that animates despite reduced motion.
            if early && !matches!(scenario, "subscribed" | "active" | "done" | "remote-done") {
                continue;
            }
            let suffix = if early { "-reduced-early" } else { "" };
            let stem = out.join(format!("{scenario}-{size}{suffix}"));
            let png = stem.with_extension("png");
            let tree = stem.with_extension("json");
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_dotway-desktop"));
            cmd.args(["--size", size, "--snap"])
                .arg(&png)
                .arg("--tree")
                .arg(&tree)
                .args(["--scale", "1"]);
            if early {
                cmd.args(["--at", "0.05"]);
            } else {
                cmd.args(["--at", "1.5", "--settle"]);
            }
            if size == "520x640" {
                cmd.args(["--theme", "light"]);
            }
            let reduced = early || size == "520x640";
            if reduced {
                cmd.args(["--prefer", "reduce-motion"]);
            }
            if matches!(
                scenario,
                "pairing"
                    | "agent-done"
                    | "agent-waiting"
                    | "agent-access"
                    | "add"
                    | "scope"
                    | "muse"
                    | "hosted-muse"
                    | "grok-bot"
                    | "grok"
                    | "agent-back"
                    | "remote-setup"
                    | "remote-waiting"
                    | "remote-multiple"
                    | "remote-done"
                    | "remote-unavailable"
                    | "remote-back"
                    | "confirm"
                    | "cancel-restart"
                    | "subscription"
                    | "missing"
                    | "dns"
                    | "ready"
                    | "waiting"
                    | "delayed"
                    | "upgrade"
                    | "review"
                    | "registration"
                    | "continue-registration"
                    | "approval"
                    | "denied"
                    | "approved"
                    | "subscribed"
                    | "active"
                    | "done"
                    | "settings"
                    | "details"
                    | "settings-bottom"
                    | "settings-back"
                    | "reset-review"
                    | "update-check"
                    | "update-offer"
                    | "update-progress"
                    | "reconnecting"
            ) {
                cmd.args([
                    "--scene",
                    if matches!(scenario, "confirm" | "cancel-restart") {
                        "pairing"
                    } else if scenario == "continue-registration" {
                        "registration"
                    } else if matches!(
                        scenario,
                        "details"
                            | "add"
                            | "scope"
                            | "muse"
                            | "hosted-muse"
                            | "grok-bot"
                            | "grok"
                            | "agent-back"
                            | "remote-back"
                            | "settings-bottom"
                            | "settings-back"
                            | "reset-review"
                            | "update-check"
                    ) {
                        "settings"
                    } else if matches!(scenario, "denied" | "approved") {
                        "approval"
                    } else {
                        scenario
                    },
                ]);
            }
            let mut script = script.to_string();
            if cfg!(feature = "relay") && matches!(scenario, "setup" | "check" | "keyboard") {
                let tap = r#"{"t":0.06,"type":"tap","key":"advanced"}"#;
                script = if script.is_empty() {
                    format!("[{tap}]")
                } else {
                    format!("[{tap},{}", &script[1..])
                };
            }
            if cfg!(feature = "relay") && matches!(scenario, "cloud" | "custom") {
                script = format!(
                    r#"[{{"t":0.03,"type":"tap","key":"advanced"}},{}"#,
                    &script[1..]
                );
            }
            if !script.is_empty() {
                let steps = stem.with_extension("steps.json");
                fs::write(&steps, script).unwrap();
                cmd.arg("--script").arg(steps);
            }
            // The Windows hosted renderer can exit between frames. Retry only the
            // isolated process, never a snapshot, layout or interaction assertion.
            let hosted_windows = cfg!(windows) && std::env::var_os("GITHUB_ACTIONS").is_some();
            let attempts = if hosted_windows { 2 } else { 1 };
            for attempt in 1..=attempts {
                for file in [&png, &tree] {
                    if file.exists() {
                        fs::remove_file(file).unwrap();
                    }
                }
                let status = cmd.status().unwrap();
                if status.success() {
                    break;
                }
                assert!(attempt < attempts, "{stem:?}: renderer {status}");
                eprintln!("{stem:?}: renderer {status}, retrying once");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            assert!(fs::metadata(&png).unwrap().len() > 1000);
            let json = fs::read_to_string(tree).unwrap();
            assert!(json.contains("dot-way-wordmark"));
            assert!(
                !json.to_lowercase().contains("callback")
                    && !json.contains("connector_platform_oauth_redirect")
            );
            for removed in [
                "Check authorization",
                "Check subscription",
                "Allow public access",
                "Block agents",
                "Allow local agents",
                "Local agents can access Dot",
                " seconds",
                " minutes",
                "Pause",
                "Quit",
            ] {
                assert!(!json.contains(removed), "{removed}");
            }
            let actions: &[&str] = match scenario {
                "registration" | "review" => &["back", "plugins", "field-4", "save"],
                "approval" => &["approve", "deny"],
                "pairing" | "denied" => &["back", "restart"],
                "subscription" => &["copy-subscription", "settings"],
                "done" => &["finish", "confirmed"],
                "active" => &["copy-agent", "settings"],
                "settings" | "settings-back" | "settings-bottom" => &[
                    "connected",
                    "dot",
                    "scope",
                    "add-agent",
                    "tasks",
                    "files",
                    "health-check",
                    "close-tray",
                    "startup",
                    "details",
                    "app-version",
                    "check-updates",
                    "credit",
                    "author",
                    "author-underline",
                ],
                "update-offer" => &["later", "install"],
                "update-check" => &[
                    "app-version",
                    "check-updates",
                    "credit",
                    "author",
                    "author-underline",
                ],
                "details" => &["back", "reset", "change-gateway"],
                "scope" => &["back", "desktop-chats", "desktop-posts", "desktop-wake"],
                "add" | "agent-back" | "remote-back" => &[
                    "back",
                    "client-muse",
                    "client-grok",
                    "client-pi",
                    "client-other",
                    "client-remote",
                    "client-grok-bot",
                    "client-muse-hosted",
                ],
                "remote-setup" | "hosted-muse" | "grok-bot" => &[
                    "back",
                    "copy-remote-url",
                    "copy-remote-token",
                    "copy-remote-prompt",
                ],
                "remote-waiting" => &[
                    "back",
                    "copy-remote-url",
                    "copy-remote-token",
                    "copy-remote-prompt",
                    "cancel-remote",
                    "active-remote-grants",
                    "revoke-remote-1",
                ],
                "remote-multiple" => &[
                    "back",
                    "copy-remote-url",
                    "copy-remote-token",
                    "copy-remote-prompt",
                    "cancel-remote",
                    "active-remote-grants",
                    "revoke-remote-1",
                    "revoke-remote-2",
                    "revoke-all-remote",
                    "new-remote-grant",
                ],
                "remote-done" => &["back", "finish-remote", "confirmed"],
                "remote-unavailable" => &["back"],
                "grok" | "muse" => &["back", "copy-setup"],
                "reset-review" => &["cancel-reset", "confirm-reset"],
                "subscribed" => &["next", "settings", "confirmed"],
                _ => &[],
            };
            let tree: serde_json::Value = serde_json::from_str(&json).unwrap();
            if reduced {
                assert_eq!(tree["reduced_motion"], true, "{stem:?}");
            }
            if matches!(scenario, "registration" | "review" | "pairing") {
                let rect = |key: &str| {
                    tree["elements"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|e| e["key"] == key)
                        .unwrap()["rect"][0]
                        .as_f64()
                        .unwrap()
                };
                assert!(rect("plugins-external") > rect("registration-label"));
            }
            let width = if size == "360x640" { 360. } else { 520. };
            let scrollable_settings = matches!(
                scenario,
                "settings" | "settings-back" | "settings-bottom" | "update-check" | "reconnecting"
            );
            let rect4 = |key: &str| {
                let node = tree["elements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["key"] == key)
                    .unwrap_or_else(|| panic!("{stem:?}: missing {key}"));
                [0, 1, 2, 3].map(|i: usize| node["rect"][i].as_f64().unwrap())
            };
            let scrollable_remote = matches!(scenario, "remote-waiting" | "remote-multiple");
            let content_bounds = if scrollable_settings {
                let [px, py, pw, ph] = rect4("page");
                let [cx, cy, cw, ch] = rect4("content");
                assert!(
                    px >= 0. && px + pw <= width && py >= 40. && py + ph <= 640. && ph > 0.,
                    "{stem:?}: page viewport invalid: [{px}, {py}, {pw}, {ph}]"
                );
                assert!(
                    cx >= 0. && cx + cw <= width && cw > 0. && ch > 0.,
                    "{stem:?}: content bounds invalid: [{cx}, {cy}, {cw}, {ch}]"
                );
                assert!(
                    ch > ph,
                    "{stem:?}: expected scrollable settings content ({ch}) taller than viewport ({ph})"
                );
                assert!(
                    !tree["elements"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["key"] == "about"),
                    "{stem:?}: separate about link should be removed"
                );
                let [ax, ay, aw, ah] = rect4("author");
                let [ux, uy, uw, uh] = rect4("author-underline");
                if matches!(scenario, "settings-bottom" | "update-check") {
                    assert!(
                        ay + ah <= py + ph && ay >= py,
                        "credit not visible {ay} {ah}"
                    );
                }
                assert!(
                    ux >= ax
                        && ux + uw <= ax + aw
                        && uy >= ay
                        && uy + uh <= ay + ah
                        && uw > 0.
                        && uh >= 1.,
                    "{stem:?}: author underline outside link: author=[{ax}, {ay}, {aw}, {ah}] underline=[{ux}, {uy}, {uw}, {uh}]"
                );
                assert!(
                    cy + ch - (ay + ah) >= 12.,
                    "{stem:?}: missing bottom padding under author"
                );
                Some((cy, ch))
            } else if scrollable_remote {
                let [cx, cy, cw, ch] = rect4("content");
                assert!(cx >= 0. && cx + cw <= width && cw > 0. && ch > 0.);
                Some((cy, ch))
            } else {
                None
            };
            for key in actions {
                let node = tree["elements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["key"] == *key)
                    .unwrap_or_else(|| panic!("{stem:?}: missing {key}"));
                let [x, y, w, h] = [0, 1, 2, 3].map(|i: usize| node["rect"][i].as_f64().unwrap());
                if *key == "back" {
                    assert!(x < 28. && y < 75. && w <= 44., "Back misplaced: {node}");
                }
                if scrollable_settings
                    && !matches!(
                        *key,
                        "health-check" | "app-version" | "credit" | "author-underline"
                    )
                {
                    assert!(h >= 48., "{key} too short: {h}");
                }
                if matches!(*key, "deny" | "restart" | "stop" | "settings") {
                    assert!(y >= 572., "Expected footer: {node}");
                }
                let in_vertical_bounds = match content_bounds {
                    Some((cy, ch)) => {
                        (*key == "back" && y >= 0. && y + h <= 40.) || (y >= cy && y + h <= cy + ch)
                    }
                    None => (*key == "back" || y >= 40.) && y + h <= 640.,
                };
                assert!(
                    x >= 0.
                        && x + w <= width
                        && in_vertical_bounds
                        && w > 0.
                        && h > 0.
                        && node["opacity"].as_f64().unwrap() > 0.9,
                    "{stem:?}: {key} not visible: {node}"
                );
            }
            if scenario == "subscription" {
                assert!(json.contains("Paste this prompt into your chat with Dot"));
                assert!(json.contains("Waiting for Dot"));
                assert!(!json.contains("verified"));
            }
            if scenario == "active" {
                assert!(!json.contains("Connection successful!") && !json.contains("Finish"));
            }
            if scenario == "subscribed" {
                assert!(json.contains("Dot is ready!"));
                assert!(!json.contains("Finish"));
            }
            if scenario == "done" {
                assert!(
                    json.contains("Connection successful!")
                        && !json.contains("Copy prompt")
                        && !json.contains("Prompt copied")
                );
            }
            if scenario == "approval" {
                assert!(
                    json.contains("0123456789abcdef")
                        && json
                            .contains("You choose whether Dot can access your agents in Settings.")
                );
            }
            if scenario == "cloud" {
                assert!(!json.contains("Start Cloudflare Tunnel"));
            }
            if scenario == "pairing" {
                assert!(
                    json.contains("Create as a plugin") && json.contains("Continue to Dot Way")
                );
                #[cfg(feature = "relay")]
                assert!(!json.contains("Replace client secret") && !json.contains("Error 400"));
            }
            if scenario == "registration" {
                assert!(json.contains("connection-divider") && json.contains("secret-divider"));
            }
            let expected_version = {
                let raw = env!("CARGO_PKG_VERSION").trim();
                let normalized = raw.strip_prefix('v').unwrap_or(raw);
                let parts: Vec<&str> = normalized.split('.').collect();
                if normalized == "0.2.2+b" {
                    "v0.2.2b".to_owned()
                } else if parts.len() == 3
                    && parts[2] == "0"
                    && !normalized.contains('-')
                    && !normalized.contains('+')
                {
                    format!("v{}.{}", parts[0], parts[1])
                } else {
                    format!("v{normalized}")
                }
            };
            if scrollable_settings {
                assert!(
                    json.contains(&expected_version)
                        && json.contains("Check for updates")
                        && json.contains("Created by Arion Krstic")
                        && json.contains("arionkrstic.dev"),
                    "{stem:?}: missing inline version, update, or author copy"
                );
                assert!(
                    !json.contains("About & updates"),
                    "{stem:?}: separate About & updates page label should be removed"
                );
            }
            if matches!(scenario, "settings" | "settings-back" | "settings-bottom") {
                assert!(json.contains("Dot can read and create sessions"));
                assert!(json.contains("Dot can run and stop tasks"));
                assert!(json.contains("Share files with Dot"));
                assert!(json.contains("Connect another agent"));
                assert!(!json.contains("Hermes"));
                for hidden in ["Total requests", "Reset connection"] {
                    assert!(!json.contains(hidden), "{stem:?}: unexpected {hidden}");
                }
            }
            if matches!(scenario, "relay" | "cancel-pairing") {
                assert!(
                    json.contains("Connect your local agents to Dot in ChatGPT.")
                        && !json.contains("client secret")
                        && !json.contains("Cloudflare relay")
                );
                assert!(
                    json.contains("Advanced")
                        && !json.contains("Tailscale Funnel")
                        && !json.contains("Custom HTTPS")
                        && !json.contains("Cloudflare Tunnel")
                );
                assert!(
                    !json.contains("guide")
                        && !json.contains("Check Tailscale")
                        && !json.contains("automatically")
                );
            }
            if scenario == "setup" {
                assert!(!json.contains("guide") && !json.contains("Checking Tailscale"));
            }
            if matches!(scenario, "setup" | "missing" | "dns") {
                assert!(json.contains("Check Tailscale Funnel"));
                assert!(!json.contains("automatically"));
            }
            if matches!(scenario, "check" | "keyboard" | "setup") {
                assert!(!json.contains("Start Tailscale Funnel"));
            }
            if matches!(scenario, "pairing" | "subscription" | "missing" | "dns") {
                assert!(!json.contains("Start Tailscale Funnel"));
            }
            if scenario == "approved" {
                for text in [
                    "Restart sign-in",
                    "Start over",
                    "Let’s try",
                    "Subscribe to events",
                ] {
                    assert!(!json.contains(text), "unexpected {text}");
                }
            }
            if matches!(scenario, "pairing" | "denied") {
                assert!(json.contains("Back") && json.contains("Start over"));
            }
            if scenario == "registration" {
                for label in [
                    "Add Custom MCP Server",
                    "Connection",
                    "Advanced OAuth settings",
                    "Done, what's next?",
                    "Copy Client ID",
                    "Copy Client secret",
                ] {
                    assert!(json.contains(label), "Missing {label}");
                }
                assert!(!json.contains("MCP server URL"));
            }
            assert!(json.contains(expected), "{scenario} missing {expected}");
            assert!(!json.contains("Client secret copied"));
            if scenario.starts_with("remote-") {
                for forbidden in ["Bearer ", "mcp-local", "fixture-grant-"] {
                    assert!(
                        !json.contains(forbidden),
                        "{stem:?}: unexpected {forbidden}"
                    );
                }
            }
            if scenario == "remote-setup" {
                for required in [
                    dotway_desktop::REMOTE_MCP_URL,
                    "bearer-token",
                    "quit Dot Way",
                    "message Dot",
                    "own history",
                ] {
                    assert!(json.contains(required), "{stem:?}: missing {required}");
                }
                for absent in ["Remote agents", "Revoke", "Cancel"] {
                    assert!(!json.contains(absent), "{stem:?}: unexpected {absent}");
                }
            }
            if scenario == "remote-waiting" {
                assert!(json.contains("Save the token"));
                assert!(!json.contains("Paste the test prompt into chat"));
                for required in [
                    "Remote agents",
                    "Remote agent 1",
                    "Waiting",
                    "Revoke",
                    "Cancel",
                ] {
                    assert!(json.contains(required), "{stem:?}: missing {required}");
                }
                assert!(!json.contains("Connection successful!"));
            }
            if scenario == "remote-multiple" {
                for required in [
                    "Remote agent 1",
                    "Remote agent 2",
                    "Confirmed",
                    "Waiting",
                    "Revoke all",
                    "Create another token",
                ] {
                    assert!(json.contains(required), "{stem:?}: missing {required}");
                }
            }
            if scenario == "remote-done" {
                for required in [
                    "Connection successful!",
                    "Finish",
                    "Your agent received Dot’s reply.",
                ] {
                    assert!(json.contains(required), "{stem:?}: missing {required}");
                }
                for absent in [
                    "Copy test prompt",
                    "Copy access token",
                    "Copy server URL",
                    "Remote agents",
                    "Revoke",
                    "copied",
                ] {
                    assert!(!json.contains(absent), "{stem:?}: unexpected {absent}");
                }
            }
            if scenario == "remote-unavailable" {
                assert!(json.contains("Remote agents need an active relay connection."));
                for absent in ["Copy access token", "Copy test prompt"] {
                    assert!(!json.contains(absent), "{stem:?}: unexpected {absent}");
                }
            }
        }
    }
}
