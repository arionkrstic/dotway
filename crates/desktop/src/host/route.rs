use super::*;
use reqwest::blocking::Client;
use serde_json::Value;
use std::{
    env,
    io::{BufRead, BufReader, Read},
    net::{IpAddr, ToSocketAddrs},
    process::{Child, Command, Stdio},
};

const TS: Fault =
    "Install Tailscale on PATH, sign in and enable Funnel for this device. Then try again.";
const CF: Fault = "Install cloudflared on PATH and allow Quick Tunnels. Then try again.";
const CONFLICT: Fault =
    "Tailscale already serves a route or its configuration is unknown. Choose a different address.";

pub(super) struct Owned(Child);

#[test]
fn foreground_child_is_reaped() {
    use std::fs::File;
    const FIXTURE: &str = "DOTWAY_TEST_CHILD_LOCK";
    if let Some(path) = env::var_os(FIXTURE) {
        let lock = File::open(path).unwrap();
        lock.lock().unwrap();
        thread::sleep(Duration::from_secs(15));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lock");
    let lock = File::create(&path).unwrap();
    let child = Owned(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "host::route::foreground_child_is_reaped"])
            .env(FIXTURE, &path)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..250 {
        if lock.try_lock().is_err() {
            drop(child);
            lock.try_lock().unwrap();
            return;
        }
        lock.unlock().unwrap();
        thread::sleep(Duration::from_millis(20));
    }
    panic!("fixture child never acquired lock");
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Owned {
    pub fn check(&mut self) -> Result<(), Fault> {
        match self.0.try_wait() {
            Ok(None) => Ok(()),
            _ => Err(OFFLINE),
        }
    }
}
fn cli(name: &str, help: Fault) -> Result<Command, Fault> {
    let file = format!("{name}{}", env::consts::EXE_SUFFIX);
    let mut paths: Vec<_> = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    #[cfg(windows)]
    if name == "tailscale" {
        paths.insert(0, std::path::PathBuf::from(r"C:\Program Files\Tailscale"));
    }
    #[cfg(not(windows))]
    paths.extend(["/opt/homebrew/bin".into(), "/usr/local/bin".into()]);
    #[cfg(target_os = "macos")]
    if name == "tailscale" {
        paths.push("/Applications/Tailscale.app/Contents/MacOS".into());
    }
    let path = paths
        .into_iter()
        .filter(|p| p.is_absolute())
        .map(|p| {
            #[cfg(target_os = "macos")]
            if name == "tailscale"
                && p == std::path::Path::new("/Applications/Tailscale.app/Contents/MacOS")
            {
                return p.join("Tailscale");
            }
            p.join(&file)
        })
        .filter(|p| p.is_file())
        .find(|_p| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                _p.metadata()
                    .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            }
            #[cfg(not(unix))]
            {
                true
            }
        })
        .ok_or(help)?;
    let mut cmd = Command::new(path);
    cmd.env_clear();
    for key in [
        "SystemRoot",
        "WINDIR",
        "TMPDIR",
        "TEMP",
        "TMP",
        "PATH",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "XDG_RUNTIME_DIR",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    Ok(cmd)
}

pub(super) fn unused(raw: &str) -> bool {
    serve_prep(raw) == Prep::Ready
}
fn serve_prep(raw: &str) -> Prep {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(config)) if config.is_empty() => Prep::Ready,
        Ok(Value::Object(_)) => Prep::Conflict,
        _ => Prep::Unknown,
    }
}
fn inspect(args: &[&str], cancel: &AtomicBool) -> Result<String, Fault> {
    let mut p = Owned(
        cli("tailscale", TS)?
            .args(args)
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| TS)?,
    );
    let out = p.0.stdout.take().unwrap();
    let read = thread::spawn(move || {
        let mut buf = String::new();
        out.take(1024 * 1024).read_to_string(&mut buf).map(|_| buf)
    });
    for _ in 0..80 {
        if cancel.load(SeqCst) {
            return Err(STOPPED);
        }
        if let Some(status) = p.0.try_wait().map_err(|_| TS)? {
            if !status.success() {
                return Err(TS);
            }
            return read.join().map_err(|_| TS)?.map_err(|_| TS);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(TS)
}

pub(super) fn quick_url(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|word| {
        let stem = word
            .strip_prefix("https://")?
            .strip_suffix(".trycloudflare.com")?;
        (!stem.is_empty()
            && stem
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        .then(|| word.to_owned())
    })
}

pub(super) fn launch(
    route: Route,
    input: Option<String>,
    port: u16,
    cancel: &AtomicBool,
) -> Result<(String, Option<Owned>), Fault> {
    let local = format!("http://127.0.0.1:{port}");
    if cancel.load(SeqCst) {
        return Err(STOPPED);
    }
    match route {
        #[cfg(feature = "relay")]
        Route::Relay => Err(OFFLINE),
        Route::Custom => Ok((input.as_deref().and_then(origin).ok_or(OFFLINE)?, None)),
        Route::Tailscale => {
            let status: Value =
                serde_json::from_str(&inspect(&["status", "--json", "--peers=false"], cancel)?)
                    .map_err(|_| TS)?;
            if status["BackendState"] != "Running" {
                return Err("Open Tailscale and sign in on this device, then try again.");
            }
            let host = status
                .pointer("/Self/DNSName")
                .and_then(Value::as_str)
                .ok_or(TS)?
                .trim_end_matches('.');
            let public = origin(&format!("https://{host}"))
                .filter(|u| u.ends_with(".ts.net"))
                .ok_or(TS)?;
            if !unused(&inspect(&["serve", "status", "--json"], cancel)?) {
                return Err(CONFLICT);
            }
            // Foreground only. Never use --bg, reset or off (these can affect another owner).
            if cancel.load(SeqCst) {
                return Err(STOPPED);
            }
            let child = cli("tailscale", TS)?
                .args(["funnel", "--https=443", &local])
                .spawn()
                .map_err(|_| TS)?;
            Ok((public, Some(Owned(child))))
        }
        Route::Cloudflare => {
            let mut cmd = cli("cloudflared", CF)?;
            // Never use the default named tunnel, ingress config or credentials.
            let dir = tempfile::tempdir().map_err(|_| CF)?;
            let config = dir.path().join("empty.yml");
            std::fs::write(&config, "{}\n").map_err(|_| CF)?;
            cmd.args(["tunnel", "--config"]).arg(&config);
            let mut p = Owned(
                cmd.args([
                    "--no-autoupdate",
                    "--metrics",
                    "127.0.0.1:0",
                    "--url",
                    &local,
                ])
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| CF)?,
            );
            let err = p.0.stderr.take().unwrap();
            let (tx, rx) = mpsc::sync_channel(1);
            thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    if let Some(url) = quick_url(&line) {
                        let _ = tx.try_send(url);
                    }
                }
            });
            for _ in 0..200 {
                if cancel.load(SeqCst) {
                    return Err(STOPPED);
                }
                p.check().map_err(|_| CF)?;
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(url) => return Ok((url, Some(p))),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    _ => {}
                }
            }
            Err(CF)
        }
    }
}

// Pin a public IPv4 at each probe; never follow a redirect to a local service.
fn public(ip: IpAddr) -> bool {
    let IpAddr::V4(v) = ip else { return false };
    !matches!(
        v.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0 | 168, ..]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}
const FUNNEL_DNS: Fault = "The public address still hasn’t appeared after 10 minutes. Check Tailscale’s service status or choose Cloudflare Tunnel.";
const DNS_SERVICE: Fault = "Couldn’t check Funnel through Cloudflare DNS. Check your network or choose another connection.";
const HTTPS: Fault = "Couldn’t establish HTTPS. Check the tunnel and certificate, then retry.";
pub(super) const MISMATCH: Fault = "This address points to another service. Check where your address forwards before reconnecting.";
fn funnel_ip(reply: &Value) -> Result<IpAddr, Fault> {
    reply["Answer"]
        .as_array()
        .ok_or(FUNNEL_DNS)?
        .iter()
        .filter(|r| r["type"] == 1)
        .filter_map(|r| r["data"].as_str()?.parse::<IpAddr>().ok())
        .find(|ip| public(*ip))
        .ok_or(FUNNEL_DNS)
}
pub(super) fn probe(address: &str, path: &str, expected: &str) -> Result<(), Fault> {
    let url = Url::parse(address).map_err(|_| OFFLINE)?;
    let host = url.domain().ok_or(OFFLINE)?;
    let addr = if host.ends_with(".ts.net") {
        // On the owner device MagicDNS usually resolves to the private tailnet.
        // Resolve only the public Funnel hostname (never the proof path) externally.
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| DNS_SERVICE)?;
        let mut bytes = Vec::new();
        client
            .get("https://cloudflare-dns.com/dns-query")
            .query(&[("name", host), ("type", "A")])
            .header("accept", "application/dns-json")
            .send()
            .map_err(|_| DNS_SERVICE)?
            .error_for_status()
            .map_err(|_| DNS_SERVICE)?
            .take(16384)
            .read_to_end(&mut bytes)
            .map_err(|_| DNS_SERVICE)?;
        let reply: Value = serde_json::from_slice(&bytes).map_err(|_| DNS_SERVICE)?;
        (funnel_ip(&reply)?, 443).into()
    } else {
        (host, 443)
            .to_socket_addrs()
            .map_err(|_| "Check your domain spelling and DNS settings.")?
            .find(|a| public(a.ip()))
            .ok_or("Use an address with a public IPv4 record for ChatGPT.")?
    };
    let client = Client::builder()
        .no_proxy()
        .resolve(host, addr)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()
        .map_err(|_| HTTPS)?;
    let res = client
        .get(format!("{address}{path}"))
        .send()
        .map_err(|_| HTTPS)?;
    if res.status() != 200 {
        return Err(
            "The tunnel opened but didn’t reach Dot Way. Check forwarding for /.well-known/ and retry.",
        );
    }
    let mut value = String::new();
    res.take(128)
        .read_to_string(&mut value)
        .map_err(|_| HTTPS)?;
    if value == expected {
        Ok(())
    } else {
        Err(MISMATCH)
    }
}
#[test]
fn funnel_never_accepts_magicdns_as_public_proof() {
    let private = serde_json::json!({"Answer":[{"type":1,"data":"100.70.1.2"},{"type":1,"data":"127.0.0.1"}]});
    assert_eq!(funnel_ip(&private), Err(FUNNEL_DNS));
    let mixed =
        serde_json::json!({"Answer":[{"type":1,"data":"100.70.1.2"},{"type":1,"data":"1.1.1.1"}]});
    assert_eq!(funnel_ip(&mixed).unwrap().to_string(), "1.1.1.1");
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Prep {
    #[default]
    Idle,
    Checking,
    Install,
    Login,
    Dns,
    Https,
    Permission,
    Conflict,
    Unknown,
    Ready,
}
fn prerequisites(v: &Value) -> Prep {
    match v["BackendState"].as_str() {
        Some("Running") => {}
        Some("NeedsLogin" | "Stopped") => return Prep::Login,
        _ => return Prep::Unknown,
    }
    if v["CurrentTailnet"]["MagicDNSEnabled"] == false {
        return Prep::Dns;
    }
    let Some(host) = v["Self"]["DNSName"].as_str() else {
        return Prep::Unknown;
    };
    if !host.trim_end_matches('.').ends_with(".ts.net") {
        return Prep::Dns;
    }
    if !v["CertDomains"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|d| d == host.trim_end_matches('.')))
    {
        return Prep::Https;
    }
    let Some(caps) = v["Self"]["CapMap"].as_object() else {
        return Prep::Unknown;
    };
    if !caps.contains_key("funnel")
        || !caps.keys().any(|k| {
            k.strip_prefix("https://tailscale.com/cap/funnel-ports?ports=")
                .is_some_and(|ports| ports.split(',').any(|p| p == "443"))
        })
    {
        return Prep::Permission;
    }
    Prep::Ready
}
pub(crate) fn prepare(cancel: &AtomicBool) -> Prep {
    if cli("tailscale", TS).is_err() {
        return Prep::Install;
    }
    let Ok(raw) = inspect(&["status", "--json", "--peers=false"], cancel) else {
        return Prep::Unknown;
    };
    let Ok(status) = serde_json::from_str(&raw) else {
        return Prep::Unknown;
    };
    let prep = prerequisites(&status);
    if prep != Prep::Ready {
        return prep;
    }
    match inspect(&["serve", "status", "--json"], cancel) {
        Ok(s) => serve_prep(&s),
        Err(_) => Prep::Unknown,
    }
}
#[test]
fn funnel_login_requires_a_known_backend_state() {
    for state in ["NeedsLogin", "Stopped"] {
        let status = serde_json::json!({"BackendState": state});
        assert_eq!(prerequisites(&status), Prep::Login);
    }
    for status in [
        serde_json::json!({}),
        serde_json::json!({"BackendState": false}),
        serde_json::json!({"BackendState": "Starting"}),
        serde_json::json!({"BackendState": "NeedsMachineAuth"}),
        serde_json::json!({"BackendState": "Unexpected"}),
    ] {
        assert_eq!(prerequisites(&status), Prep::Unknown);
    }
}
#[test]
fn funnel_serve_status_requires_an_empty_object_for_readiness() {
    assert_eq!(serve_prep("{}"), Prep::Ready);
    assert_eq!(serve_prep(r#"{"TCP":{"443":{}}}"#), Prep::Conflict);
    for raw in ["", "{", "null", "[]"] {
        assert_eq!(serve_prep(raw), Prep::Unknown);
        assert!(!unused(raw));
    }
}
#[test]
fn onboarding_checks() {
    let mut status = serde_json::json!({"BackendState":"Stopped","CurrentTailnet":{"MagicDNSEnabled":false},"Self":{"DNSName":"pc.example.ts.net.","CapMap":{}}});
    assert_eq!(prerequisites(&status), Prep::Login);
    status["BackendState"] = "Running".into();
    assert_eq!(prerequisites(&status), Prep::Dns);
    status["CurrentTailnet"]["MagicDNSEnabled"] = true.into();
    assert_eq!(prerequisites(&status), Prep::Https);
    status["CertDomains"] = serde_json::json!(["pc.example.ts.net"]);
    assert_eq!(prerequisites(&status), Prep::Permission);
    status["Self"]["CapMap"] =
        serde_json::json!({"funnel":[],"https://tailscale.com/cap/funnel-ports?ports=443,8443":[]});
    assert_eq!(prerequisites(&status), Prep::Ready);
}
pub(super) fn cloud_installed() -> bool {
    cli("cloudflared", CF).is_ok()
}
#[test]
#[ignore = "Read-only local Tailscale readiness on a configured computer"]
fn installed_tailscale_ready() {
    assert_eq!(prepare(&AtomicBool::new(false)), Prep::Ready);
}
