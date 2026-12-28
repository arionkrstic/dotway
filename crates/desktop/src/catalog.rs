//! Fixed client identities. A messaging ticket is never an ACP launch grant.
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Agent {
    Grok,
    Muse,
    Hermes,
    OpenCode,
    Pi,
    Codex,
    Other,
}

pub(crate) struct Adapter {
    pub agent: Agent,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub workspace: PathBuf,
}

impl Agent {
    pub const ALL: [Self; 7] = [
        Self::Grok,
        Self::Muse,
        Self::Hermes,
        Self::OpenCode,
        Self::Pi,
        Self::Codex,
        Self::Other,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Grok => "Grok Build",
            Self::Muse => "Muse Code",
            Self::Hermes => "Hermes",
            Self::OpenCode => "OpenCode",
            Self::Pi => "Pi",
            Self::Codex => "Codex",
            Self::Other => "Another MCP client",
        }
    }
    pub fn client(self) -> &'static str {
        match self {
            Self::Grok => "client-grok",
            Self::Muse => "client-muse",
            Self::Hermes => "client-hermes",
            Self::OpenCode => "client-opencode",
            Self::Pi => "client-pi",
            Self::Codex => "client-codex",
            Self::Other => "client-other",
        }
    }
    pub fn id(self) -> &'static str {
        self.client().strip_prefix("client-").unwrap()
    }
    pub fn bit(self) -> u16 {
        1 << self as u16
    }
    pub fn setup(self) -> &'static str {
        match self {
            Self::Grok => {
                "Paste this in Grok Build on this computer. Approve the local server in Grok if asked."
            }
            Self::Muse => {
                "Paste this in Muse Code on this computer. Approve Dot Way in Muse if asked."
            }
            Self::Hermes => {
                "Paste this in Hermes. Approve the server in that chat and keep it open for the reply."
            }
            Self::Pi => "Paste this in Pi with its MCP extension enabled. Approve the tool in Pi.",
            Self::OpenCode => {
                "Paste this in OpenCode and approve the tool there. Reopen the session if prompted."
            }
            Self::Codex => {
                "Paste this in Codex. Approve the server there and reopen the session if prompted."
            }
            Self::Other => {
                "Paste this into a local agent that supports MCP over stdio. Approve the tool in that app."
            }
        }
    }
    pub fn adapter_hint(self) -> &'static str {
        match self {
            Self::Grok => {
                "For session access, install Grok Build with agent stdio support and reopen Dot Way."
            }
            Self::Muse => {
                "For session access, install Muse Code with experimental ACP or muse-acp and reopen Dot Way."
            }
            Self::Hermes => "For session access, install Hermes ACP and reopen Dot Way.",
            Self::Pi => "For session access, install pi-acp and reopen Dot Way.",
            Self::OpenCode => "For session access, install OpenCode with ACP and reopen Dot Way.",
            Self::Codex => "For session access, install codex-acp and reopen Dot Way.",
            Self::Other => "For session access, add an approved ACP adapter in agents.json.",
        }
    }
    // Resolve only fixed entry points, never a shell shim, PATH, or an installer.
    pub fn detect(self, home: &Path, data: &Path) -> Option<Adapter> {
        let (binary, args): (&str, &[&str]) = match self {
            Self::Grok => ("grok", &["agent", "stdio"]),
            Self::Muse => ("muse", &["acp"]),
            Self::OpenCode => ("opencode", &["acp"]),
            Self::Pi => ("pi-acp", &[]),
            Self::Codex => ("codex-acp", &[]),
            Self::Hermes | Self::Other => return None,
        };
        let mut dirs = vec![home.join(".local/bin")];
        match self {
            Self::Grok => dirs.extend([home.join(".grok/bin"), home.join(".bin")]),
            Self::Muse => dirs.push(home.join(".muse/bin")),
            Self::OpenCode => dirs.push(home.join(".opencode/bin")),
            _ => (),
        }
        if cfg!(windows) {
            dirs.push(data.join("Programs").join(binary));
            dirs.push(home.join("AppData/Roaming/npm"));
        } else if !cfg!(test) {
            dirs.extend(["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"].map(PathBuf::from));
        }
        let launch = |program, args| Adapter {
            agent: self,
            program,
            args,
            workspace: home.into(),
        };
        let exe = |name: &str| format!("{name}{}", std::env::consts::EXE_SUFFIX);
        // An explicitly installed adapter can work with an older Muse CLI.
        if self == Self::Muse
            && let Some(path) = dirs
                .iter()
                .map(|dir| dir.join(exe("muse-acp")))
                .find(|p| p.is_absolute() && p.is_file())
        {
            return Some(launch(path, vec![]));
        }
        for dir in dirs.iter().filter(|dir| dir.is_absolute()) {
            let program = dir.join(exe(binary));
            if program.is_file() {
                return Some(launch(
                    program,
                    args.iter().map(|s| s.to_string()).collect(),
                ));
            }
            if cfg!(windows) {
                let program = dir.join("node_modules/opencode-ai/bin/opencode.exe");
                if self == Self::OpenCode && program.is_file() {
                    return Some(launch(program, vec!["acp".into()]));
                }
                let node = dir.join("node.exe");
                let script = dir.join("node_modules/pi-acp/dist/index.js");
                if self == Self::Pi && node.is_file() && script.is_file() {
                    return Some(launch(node, vec![script.to_str()?.into()]));
                }
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Test {
    pub agent: Agent,
    nonce: u128,
}
impl Test {
    pub fn new(agent: Agent) -> Self {
        let mut bytes: [u8; 16] = rand::random();
        bytes[6] = bytes[6] & 0x0f | 0x40;
        bytes[8] = bytes[8] & 0x3f | 0x80;
        Self {
            agent,
            nonce: u128::from_be_bytes(bytes),
        }
    }
    pub fn key(self) -> String {
        let raw = format!("{:032x}", self.nonce);
        format!(
            "{}-{}-{}-{}-{}",
            &raw[..8],
            &raw[8..12],
            &raw[12..16],
            &raw[16..20],
            &raw[20..]
        )
    }
    pub fn matches(self, profile: &str, request: &str) -> bool {
        profile == self.agent.client() && request == self.key()
    }
    pub fn prompt(self, helper: &Path) -> String {
        let profile = format!("mcp-{}", self.agent.client());
        let config = serde_json::json!({"command":helper,"args":["--profile",profile]});
        let key = self.key();
        let name = self.agent.name();
        let note = match self.agent {
            Agent::Hermes => format!("If pending, run the configured executable with --profile {profile} --wait {key} using terminal background=true notify=true in this chat. On notification read bridge_receipt."),
            _ => "If pending or timed out, check bridge_receipt with that same requestId until final.".into(),
        };
        let install = match self.agent {
            Agent::Grok => {
                "Use Grok Build’s local stdio MCP settings (grok mcp add with -- before the executable). Keep the profile arguments separate."
            }
            Agent::Muse => {
                "Use Muse Code’s local MCP settings. Check muse mcp add --help for your version and verify the server with muse mcp list."
            }
            Agent::OpenCode => {
                "Use the local MCP format with type local and command as an array containing the executable and both arguments."
            }
            Agent::Pi => {
                "Use the configured MCP extension; if missing, ask before installing anything."
            }
            Agent::Codex => "Use Codex’s local MCP configuration with separate command and args.",
            _ => {
                "Use the client’s local stdio configuration. If manual setup is needed, show the exact steps."
            }
        };
        format!(
            "Connect this {name} session to Dot Way using local MCP: {config}. {install} Ask before changing settings, preserve other servers and reuse an identical configuration. Reconnect an existing Dot Way server before the test. Verify message_dot and bridge_receipt are listed on that server. If the connection drops after sending, reconnect and check bridge_receipt with the original requestId. Never automatically resend. Use a distinct server name if needed. Keep this session open. After I approve access here, call this server’s message_dot once with requestId {key} and text asking Dot to return Connected via reply_to_app with the event’s original request_id. {note} Never resend a pending request. Show the final reply. This one-off test grants no access to other chats or authority to run tasks. Follow host policy; ask for an explicit Yes or No before sensitive actions."
        )
    }
}
