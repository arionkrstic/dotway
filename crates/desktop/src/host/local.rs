use super::*;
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
        home.join(".hermes/hermes-agent/venv/bin").join(name),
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
            if dir.file_name().is_some_and(|x| x == "venv")
                && dir.parent().and_then(|p| p.parent())
                    == Some(base.join("environments").as_path())
                && !dir
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                managed.push((
                    facts.metadata().and_then(|m| m.modified()).ok(),
                    dir.join(if cfg!(windows) { "Scripts" } else { "bin" })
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
    hermes: Option<(PathBuf, PathBuf)>,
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
        let extra = policy["profiles"].as_array_mut().ok_or(POLICY)?;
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
            vault: Box::new(vault),
            host: None,
            tickets: vec![],
            lease: None,
        }
    }
    pub(super) fn discover(mut self) -> Self {
        if let (Some(home), Some(data)) = (dirs::home_dir(), dirs::data_local_dir())
            && let Some(program) = hermes_program(&home, &data)
        {
            self.hermes = Some((program, home));
        }
        self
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
    fn has_reader(&self) -> bool {
        self.hermes
            .as_ref()
            .and_then(|(p, _)| reader_python(p))
            .is_some()
    }
    fn inbound(&self) -> bool {
        self.dir.join("agents.json").is_file() || self.hermes_default()
    }
    fn hermes_default(&self) -> bool {
        self.hermes.is_some()
            && self
                .configuration(OWNER)
                .is_ok_and(|(_, defaults)| defaults)
    }
    fn start(&mut self, cloud: Cloud, owner: &'static str, lease: Lease) -> Result<(), Fault> {
        self.stop();
        if !lease.active() || !self.dir.is_absolute() {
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
        let host = if generated {
            cloud.desktop_routes_with_consent(
                &bytes,
                gate,
                lease.prompts.clone(),
                lease.chats.clone(),
            )
        } else {
            cloud.desktop_routes(&bytes, gate)
        }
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
                if enabled {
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
        ["local", "hermes-prompts", "hermes", "other"]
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
impl Drop for Local {
    fn drop(&mut self) {
        self.stop()
    }
}
