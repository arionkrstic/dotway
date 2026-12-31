use super::*;
use crate::catalog::{Adapter, Agent};
use dotway_cloud::{Host, Ipc, Protocol};
use serde_json::{Value, json};
use std::path::PathBuf;
const POLICY: Fault = "Check Dot Way agents.json, profile permissions and subscription channel.";
struct Ticket {
    entry: Arc<keyring::Entry>,
    _listener: Ipc,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let _ = self.entry.delete_credential();
    }
}
type Vault = Box<dyn Fn(&str) -> Result<Arc<keyring::Entry>, Fault> + Send>;
fn hermes_program(home: &std::path::Path, data: &std::path::Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "hermes-acp.exe"
    } else {
        "hermes-acp"
    };
    let mut candidates = vec![
        home.join(".local/bin").join(name),
        home.join(".hermes/hermes-agent/venv")
            .join(if cfg!(windows) { "Scripts" } else { "bin" })
            .join(name),
    ];
    {
        // Use the installed environment, not a Windows Store execution alias.
        let installs = if cfg!(windows) {
            data.join("hermes/installs")
        } else {
            home.join(".hermes/installs")
        };
        let mut managed = vec![];
        for item in std::fs::read_dir(installs).into_iter().flatten().flatten() {
            let base = item.path();
            let facts = base.join("facts.json");
            let Ok(bytes) = std::fs::read(&facts) else {
                continue;
            };
            let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let Some(path) = v["packages"]["venv"]["environment"].as_str() else {
                continue;
            };
            let dir = PathBuf::from(path);
            let Some(version) = dir.parent().and_then(|p| p.file_name()) else {
                continue;
            };
            let expected = base.join("environments").join(version).join("venv");
            if (dir == expected
                || (cfg!(windows)
                    && dir
                        .components()
                        .map(|c| c.as_os_str().to_ascii_lowercase())
                        .eq(expected
                            .components()
                            .map(|c| c.as_os_str().to_ascii_lowercase()))))
                && !dir
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                managed.push((
                    facts.metadata().and_then(|m| m.modified()).ok(),
                    expected
                        .join(if cfg!(windows) { "Scripts" } else { "bin" })
                        .join(name),
                ));
            }
        }
        managed.sort();
        candidates.extend(managed.into_iter().rev().map(|(_, p)| p));
    }
    if !cfg!(windows) {
        candidates.extend(
            [
                "/usr/local/bin/hermes-acp",
                "/opt/homebrew/bin/hermes-acp",
                "/usr/bin/hermes-acp",
            ]
            .map(PathBuf::from),
        );
    }
    let mut available = candidates
        .into_iter()
        .filter(|p| p.is_absolute() && p.is_file());
    available
        .clone()
        .find(|p| reader_python(p).is_some())
        .or_else(|| available.next())
}
pub(super) struct Local {
    adapters: Vec<Adapter>,
    hermes: Option<(PathBuf, PathBuf)>,
    pending: Option<String>,
    dir: PathBuf,
    vault: Vault,
    host: Option<Host>,
    tickets: Vec<Ticket>,
    lease: Option<Lease>,
}
impl Local {
    fn configuration(&self, owner: &str) -> Result<(Value, bool), Fault> {
        let path = self.dir.join("agents.json");
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() && meta.len() <= 65536 => {
                let bytes = std::fs::read(path).map_err(|_| POLICY)?;
                Cloud::desktop_configuration(&bytes, owner).map_err(|_| POLICY)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok((json!({"owner":owner,"profiles":[]}), true))
            }
            _ => Err(POLICY),
        }
    }
    // An existing add-on (including the documented OpenCode example) owns its
    // workspace. Never add a broader history or task grant alongside it.
    fn selected<'a>(&'a self, policy: &'a Value) -> impl Iterator<Item = &'a Adapter> {
        self.adapters.iter().filter(move |app| {
            let id = app.agent.id();
            let tasks = format!("{id}-prompts");
            !policy["profiles"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["id"] == id || p["id"] == tasks))
        })
    }
    fn merge(&self, policy: &mut Value, channel: &str) -> Result<(), Fault> {
        let mut profiles = vec![
            json!({"id":"local","workspace":self.dir,"channel":channel,"dot":{"create":true,"send":true,"history":true,"load":true}}),
        ];
        if let Some((program, workspace)) = &self.hermes {
            if let Some(python) = reader_python(program) {
                profiles.push(json!({"id":"hermes-desktop","workspace":workspace,"program":python,"workspace_history":true,"agent":{"launch":true,"list":true,"load":true,"history":true}}));
            }
            profiles.push(json!({"id":"hermes-prompts","program":program,"workspace":workspace,"agent":{"launch":true,"create":true,"list":true,"load":true,"history":true,"send":true,"cancel":true}}));
            profiles.push(json!({"id":"hermes","program":program,"workspace":workspace,"workspace_history":true,"agent":{"launch":true,"create":true,"list":true,"load":true,"history":true}}));
        }
        for app in self.selected(policy) {
            let id = app.agent.id();
            profiles.push(json!({"id":id, "program":app.program, "args":app.args, "workspace":app.workspace, "workspace_history":true,"agent":{"launch":true,"create":true,"list":true,"load":true,"history":true}}));
            profiles.push(json!({"id":format!("{id}-prompts"),"program":app.program,"args":app.args,"workspace":app.workspace,"agent":{"launch":true,"create":true,"list":true,"load":true,"history":true,"send":true,"cancel":true}}));
        }
        for app in Agent::ALL {
            profiles.push(json!({"id":app.client(), "workspace":self.dir, "channel":channel, "dot":{"send":true,"history":true}}));
        }
        let extra = policy["profiles"].as_array_mut().ok_or(POLICY)?;
        if extra
            .iter()
            .any(|item| profiles.iter().any(|p| p["id"] == item["id"]))
        {
            return Err(POLICY);
        }
        profiles.append(extra);
        *extra = profiles;
        Ok(())
    }
    pub(super) fn new(
        dir: PathBuf,
        vault: impl Fn(&str) -> Result<Arc<keyring::Entry>, Fault> + Send + 'static,
    ) -> Self {
        Self {
            dir,
            hermes: None,
            pending: None,
            adapters: vec![],
            vault: Box::new(vault),
            host: None,
            tickets: vec![],
            lease: None,
        }
    }
    pub(super) fn discover(mut self) -> Self {
        if let (Some(home), Some(data)) = (dirs::home_dir(), dirs::data_local_dir()) {
            self.detect(&home, &data);
        }
        self
    }
    pub(super) fn detect(&mut self, home: &std::path::Path, data: &std::path::Path) {
        self.hermes = hermes_program(home, data).map(|p| (p, home.into()));
        self.adapters = Agent::ALL
            .into_iter()
            .filter_map(|a| a.detect(home, data))
            .collect();
    }
    fn policy_key(&self) -> Option<String> {
        use sha2::{Digest, Sha256};
        let (mut policy, defaults) = self.configuration(OWNER).ok()?;
        // The actual subscription is bound independently. Include every launch path,
        // argument, workspace and custom grant in the consent comparison.
        if defaults {
            self.merge(&mut policy, "subscription").ok()?;
        }
        Some(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&policy).ok()?)
        ))
    }
    fn default_agents(&self) -> Option<u16> {
        let (policy, defaults) = self.configuration(OWNER).ok()?;
        let hermes = if self.hermes.is_some() {
            Agent::Hermes.bit()
        } else {
            0
        };
        defaults.then(|| {
            self.selected(&policy)
                .fold(hermes, |mask, a| mask | a.agent.bit())
        })
    }
    fn capability(&self, name: &str) -> bool {
        self.configuration(OWNER).is_ok_and(|(policy, defaults)| {
            defaults && (self.hermes.is_some() || self.selected(&policy).next().is_some())
                || policy["profiles"].as_array().is_some_and(|ps| {
                    ps.iter()
                        .any(|p| p["agent"]["launch"] == true && p["agent"][name] == true)
                })
        })
    }
    fn can_prompt(&self) -> bool {
        self.capability("send")
    }
    pub(super) fn admitting(&self) -> bool {
        self.lease.as_ref().is_some_and(Lease::active)
    }
}
fn reader_python(program: &std::path::Path) -> Option<PathBuf> {
    let bin = program.parent()?;
    let python = bin.join(if cfg!(windows) {
        "python.exe"
    } else {
        "python"
    });
    (python.is_file() && bin.parent()?.join("pyvenv.cfg").is_file()).then_some(python)
}
impl Agents for Local {
    fn reconcile(&mut self, cloud: &Cloud) -> Result<(), Fault> {
        self.pending = None;
        let Ok((policy, true)) = self.configuration(OWNER) else {
            return Ok(());
        };
        let conflicts = |local: &Self| {
            let mut merged = policy.clone();
            local.merge(&mut merged, "subscription")?;
            cloud
                .desktop_launcher_conflicts(merged["profiles"].as_array().ok_or(POLICY)?)
                .map_err(|_| STORAGE)
        };
        let changed = conflicts(self)?;
        let hermes_changed = |ids: &std::collections::BTreeSet<String>| {
            ["hermes", "hermes-desktop", "hermes-prompts"]
                .iter()
                .any(|id| ids.contains(*id))
        };
        // Never transfer grants to a relocated launcher. Keep unaffected messaging
        // profiles available, and leave custom policies to strict attachment.
        self.adapters.retain(|a| {
            let id = a.agent.id();
            !changed.contains(id) && !changed.contains(&format!("{id}-prompts"))
        });
        if hermes_changed(&changed)
            && let Some((program, home)) = self.hermes.take()
        {
            // Managed updates retain sibling environments. Only restore one if
            // its full generated policies still match the original pins.
            if let Some(envs) = program
                .ancestors()
                .nth(4)
                .filter(|p| p.ends_with("environments"))
            {
                for item in std::fs::read_dir(envs).into_iter().flatten().flatten() {
                    if !item.file_type().is_ok_and(|t| t.is_dir()) {
                        continue;
                    }
                    let path = item
                        .path()
                        .join("venv")
                        .join(if cfg!(windows) { "Scripts" } else { "bin" })
                        .join(if cfg!(windows) {
                            "hermes-acp.exe"
                        } else {
                            "hermes-acp"
                        });
                    if !path.is_file() {
                        continue;
                    }
                    self.hermes = Some((path, home.clone()));
                    if !hermes_changed(&conflicts(self)?) {
                        break;
                    }
                    self.hermes = None;
                }
                if self.hermes.is_none() {
                    // Retain the detected installation for review, never passive launch.
                    self.hermes = Some((program, home));
                    self.pending = Some(self.policy_key().ok_or(POLICY)?);
                }
            }
        }
        Ok(())
    }
    fn needs_approval(&self) -> bool {
        self.pending.is_some()
    }
    fn approve_launchers(&mut self, cloud: &Cloud, key: &str) -> Result<(), Fault> {
        let Some(expected) = self.pending.as_deref() else {
            return Ok(());
        };
        if key != expected || self.policy_key().as_deref() != Some(key) || !self.hermes_default() {
            return Err(POLICY);
        }
        let mut generated = json!({"owner":OWNER,"profiles":[]});
        self.merge(&mut generated, "subscription")?;
        let profiles = generated["profiles"]
            .as_array()
            .ok_or(POLICY)?
            .iter()
            .filter(|p| {
                matches!(
                    p["id"].as_str(),
                    Some("hermes" | "hermes-desktop" | "hermes-prompts")
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        cloud
            .approve_managed_hermes(&profiles)
            .map_err(|_| POLICY)?;
        self.pending = None;
        Ok(())
    }
    fn consent_key(&self) -> Option<String> {
        self.policy_key()
    }
    fn desktop_agents(&self) -> Option<u16> {
        self.default_agents()
    }
    fn custom_profiles(&self) -> bool {
        self.dir.join("agents.json").is_file()
    }
    fn task_support(&self) -> bool {
        self.can_prompt()
    }
    fn has_reader(&self) -> bool {
        self.hermes
            .as_ref()
            .and_then(|(p, _)| reader_python(p))
            .is_some()
    }
    fn inbound(&self) -> bool {
        self.capability("launch")
    }
    fn hermes_default(&self) -> bool {
        self.hermes.is_some()
            && self
                .configuration(OWNER)
                .is_ok_and(|(_, defaults)| defaults)
    }
    fn start(&mut self, cloud: Cloud, owner: &'static str, lease: Lease) -> Result<(), Fault> {
        self.stop();
        if self.pending.is_some() || !lease.active() || !self.dir.is_absolute() {
            return Err(STOPPED);
        }
        let (mut policy, defaults) = self.configuration(owner)?;
        if defaults {
            let subs = cloud.subscriptions().map_err(|_| STORAGE)?;
            let [sub] = subs.as_slice() else {
                return Err(POLICY);
            };
            self.merge(&mut policy, &sub.channel)?;
        }
        let generated = defaults && self.hermes.is_some();
        let bytes = serde_json::to_vec(&policy).map_err(|_| POLICY)?;
        let profiles = policy["profiles"]
            .as_array()
            .filter(|p| !p.is_empty())
            .ok_or(POLICY)?;
        let guard = lease.clone();
        let gate = Arc::new(move || guard.active());
        let host = cloud
            .desktop_routes_with_wake(
                &bytes,
                gate,
                lease.prompts.clone(),
                lease.chats.clone(),
                generated,
                lease.posts.clone(),
                lease.wake.clone(),
            )
            .map_err(|_| POLICY)?;
        let mut tickets = vec![];
        for p in profiles {
            let id = p["id"].as_str().ok_or(POLICY)?;
            let dot = |k: &str| p["dot"][k] == true;
            for (enabled, prefix, mode) in [
                (dot("send") || dot("history"), "mcp", Protocol::Mcp),
                (
                    dot("list") || dot("create") || dot("load") && dot("history"),
                    "acp",
                    Protocol::Acp,
                ),
            ] {
                if enabled && cloud.local_access_enabled() {
                    let ipc = host.listen(id, mode).map_err(|_| POLICY)?;
                    let entry = (self.vault)(&format!("{prefix}-{id}"))?;
                    entry
                        .set_password(std::str::from_utf8(ipc.ticket()).map_err(|_| STORAGE)?)
                        .map_err(|_| STORAGE)?;
                    tickets.push(Ticket {
                        entry,
                        _listener: ipc,
                    });
                }
            }
        }
        self.host = Some(host);
        self.tickets = tickets;
        self.lease = Some(lease);
        if !self.admitting() {
            self.stop();
            return Err(STOPPED);
        }
        Ok(())
    }
    fn stop(&mut self) {
        if let Some(lease) = self.lease.take() {
            lease.session.store(false, SeqCst);
        }
        self.host.take();
        self.tickets.clear();
    }
}
#[cfg(test)]
#[test]
fn explicit_adapter_workspace_wins_over_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let program = bin.join(format!("opencode{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&program, []).unwrap();
    let policy = json!({"owner":"desktop","include_defaults":true,"profiles":[{"id":"opencode","program":program,"workspace":bin,"args":["acp","--pure"],"agent":{"launch":true,"list":true}}]});
    std::fs::write(home.join("agents.json"), policy.to_string()).unwrap();
    let mut local = Local::new(home.into(), |_| panic!("no live credentials"));
    local.detect(home, home);
    let (mut policy, _) = local.configuration(OWNER).unwrap();
    local.merge(&mut policy, "test").unwrap();
    assert_eq!(local.default_agents(), Some(0));
    assert!(local.inbound() && !local.can_prompt());
    let profiles = policy["profiles"].as_array().unwrap();
    assert!(!profiles.iter().any(|p| p["id"] == "opencode-prompts"));
    assert_eq!(
        profiles.iter().find(|p| p["id"] == "opencode").unwrap()["workspace"],
        json!(bin)
    );
}
#[cfg(test)]
#[test]
fn alternate_adapter_paths_work_without_a_shell() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    for (app, name) in [
        (Agent::Grok, ".bin/grok"),
        (Agent::Muse, ".local/bin/muse-acp"),
        (Agent::Pi, ".local/bin/pi-acp"),
        (Agent::Codex, ".local/bin/codex-acp"),
    ] {
        let program = home.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, []).unwrap();
        let detected = app.detect(home, home).unwrap();
        assert_eq!(detected.program, program);
        if app != Agent::Grok {
            assert!(detected.args.is_empty());
        }
    }
}
#[cfg(test)]
#[test]
fn detected_agents_have_separate_messaging_history_and_task_scopes() {
    use crate::catalog::Agent;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let bin = home.join(".local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["grok", "muse", "opencode"] {
        std::fs::write(
            bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
            [],
        )
        .unwrap();
    }
    std::fs::write(bin.join("codex-acp.cmd"), []).unwrap();
    let mut local = Local::new(home.into(), |_| panic!("no live credentials"));
    let original = local.policy_key().unwrap();
    local.detect(home, home);
    assert_ne!(local.policy_key().unwrap(), original);
    assert!(local.inbound() && local.can_prompt());
    let (mut policy, _) = local.configuration(OWNER).unwrap();
    local.merge(&mut policy, "test").unwrap();
    let profiles = policy["profiles"].as_array().unwrap();
    let profile = |id: &str| profiles.iter().find(|p| p["id"] == id).unwrap();
    assert!(!profiles.iter().any(|p| p["id"] == "codex"));
    for (id, args) in [
        ("grok", json!(["agent", "stdio"])),
        ("muse", json!(["acp"])),
        ("opencode", json!(["acp"])),
    ] {
        let read = profile(id);
        let task = profile(&format!("{id}-prompts"));
        assert_eq!(read["args"], args);
        assert_eq!(task["args"], args);
        assert_eq!(read["workspace"], json!(home));
        assert_eq!(read["workspace_history"], true);
        assert_ne!(read["agent"]["send"], true);
        assert_ne!(task["workspace_history"], true);
        assert_eq!(task["agent"]["send"], true);
        assert_eq!(task["agent"]["cancel"], true);
    }
    for agent in Agent::ALL {
        let client = profile(agent.client());
        assert_eq!(client["dot"]["send"], true);
        assert_eq!(client["dot"]["history"], true);
        assert!(client["agent"].is_null());
        assert_eq!(client["channel"], "test");
    }
    let path = home.join("agents.json");
    std::fs::write(&path,r#"{"owner":"desktop","profiles":[{"id":"custom","workspace":"X","agent":{"launch":true,"send":true}}]}"#).unwrap();
    assert!(local.can_prompt());
    assert_eq!(local.default_agents(), None);
    std::fs::write(path, "{").unwrap();
    assert!(local.policy_key().is_none());
}
#[test]
fn custom_profiles_only_keep_hermes_when_explicitly_requested() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut local = Local::new(root.into(), |_| panic!("no live credentials"));
    local.hermes = Some((root.join("hermes-acp"), root.into()));
    let mut policy = json!({"owner":"desktop","profiles":[{"id":"other","workspace":root,"agent":{"launch":true,"list":true}}]});
    let save = |v: &Value| std::fs::write(root.join("agents.json"), v.to_string()).unwrap();
    save(&policy);
    assert!(!local.hermes_default());
    policy["include_defaults"] = json!(true);
    save(&policy);
    assert!(local.hermes_default());
    let (mut combined, _) = local.configuration(OWNER).unwrap();
    local.merge(&mut combined, "default").unwrap();
    assert_eq!(
        combined["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["local", "hermes-prompts", "hermes"]
            .into_iter()
            .chain(Agent::ALL.map(Agent::client))
            .chain(["other"])
            .collect::<Vec<_>>()
    );
    let mut collision = policy.clone();
    collision["profiles"][0]["id"] = json!("hermes-desktop");
    save(&collision);
    assert!(local.configuration(OWNER).is_err());
    let mut elevated = policy.clone();
    elevated["profiles"][0]["agent"]["send"] = json!(true);
    save(&elevated);
    assert!(local.configuration(OWNER).is_err());
    policy["include_defaults"] = json!("true");
    save(&policy);
    assert!(!local.hermes_default());
}
#[test]
fn hermes_discovery_requires_the_installed_binary() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(hermes_program(root, root).is_none());
    let bin = root.join(".local/bin").join(if cfg!(windows) {
        "hermes-acp.exe"
    } else {
        "hermes-acp"
    });
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, []).unwrap();
    assert_eq!(hermes_program(root, root), Some(bin));
}
#[cfg(all(test, windows))]
#[test]
fn windows_legacy_scripts_and_case_insensitive_managed_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let old = root.join(".hermes/hermes-agent/venv/Scripts/hermes-acp.exe");
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    std::fs::write(&old, []).unwrap();
    assert_eq!(hermes_program(root, root).as_ref(), Some(&old));
    std::fs::remove_file(old).unwrap();
    let install = root.join("hermes/installs/test");
    let venv = install.join("environments/new/venv");
    let exe = venv.join("Scripts/hermes-acp.exe");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, []).unwrap();
    let set = |path: &str| {
        std::fs::write(
            install.join("facts.json"),
            json!({"packages":{"venv":{"environment":path}}}).to_string(),
        )
        .unwrap()
    };
    let path = venv
        .to_str()
        .unwrap()
        .replace('\\', "/")
        .replace("environments/", "Environments/");
    set(&path.replace("new/", "new/../new/"));
    assert!(hermes_program(root, root).is_none());
    set(&path);
    assert_eq!(hermes_program(root, root), Some(exe));
}
impl Drop for Local {
    fn drop(&mut self) {
        self.stop()
    }
}
