//! Native shell. Only the bridge may publish verified facts; a dispatched action
//! never implies that a route, OAuth grant or subscription exists.
#![forbid(unsafe_code)]

mod catalog;
mod clipboard;
mod host;
pub use host::{Agents, Lease, Service};
mod native;
mod settings;
pub mod update;
mod view;
pub use native::{Desktop, app};

use url::Url;
pub use zeroize::Zeroizing;

pub const CHATGPT_REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

pub const PLUGINS: &str = "https://chatgpt.com/plugins";

pub const REMOTE_MCP_URL: &str = "https://dotway.arionkrstic.dev/agent/mcp";

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    #[cfg(feature = "relay")]
    #[default]
    Relay,
    #[cfg_attr(not(feature = "relay"), default)]
    Tailscale,
    Cloudflare,
    Custom,
}

/// Initial selections, not a grant. Only Connect applies them to the approved scope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    pub sessions: bool,
    pub tasks: bool,
    pub files: bool,
    pub chats: bool,
    pub posts: bool,
    pub wake: bool,
}
impl Default for Access {
    fn default() -> Self {
        Self {
            sessions: true,
            tasks: true,
            files: true,
            chats: true,
            posts: true,
            wake: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Connect(Access),
    Pause,
    WatchSetup {
        profile: &'static str,
        request: String,
    },
    IssueRemoteAgent {
        attempt: u64,
    },
    CancelRemoteAgent {
        attempt: u64,
    },
    RevokeRemoteAgent {
        id: String,
    },
    RevokeAllRemoteAgents,
    Finish {
        request: String,
    },
    Reset,
    Dot(bool),
    HermesChats(bool),
    HermesPosts(bool),
    HermesWake(bool),
    HermesPrompts(bool),
    Files(bool),
    CheckFunnel,
    Enable {
        route: Route,
        origin: Option<String>,
    },
    RegisterCallback(String),
    Back,
    StartOver,
    ReplaceSecret,
    CheckSubscription,
    Retry,
    Permission(bool),
    Reconnect,
    Hide,
    Quit,
}

pub fn close(tray_visible: bool) -> Action {
    if tray_visible {
        Action::Hide
    } else {
        Action::Quit
    }
}

#[derive(Default)]
pub struct Model {
    pub route: Route,
    pub origin: String,
}

fn https(input: &str) -> Option<Url> {
    if !input.starts_with("https://")
        || input.contains(['\\', '@', '#'])
        || input.chars().any(char::is_whitespace)
    {
        return None;
    }
    let url = Url::parse(input).ok()?;
    let domain = url.domain()?.trim_end_matches('.');
    if !domain.contains('.') || domain.ends_with(".localhost") || domain.ends_with(".local") {
        return None;
    }
    Some(url)
}

fn origin(input: &str) -> Option<String> {
    let url = https(input)?;
    if url.origin().ascii_serialization() == dotway_cloud::RELAY_ORIGIN
        || url.port().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || input[8..].trim_end_matches('/').contains('/')
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

impl Model {
    pub fn select(&mut self, route: Route) {
        self.route = route;
    }
    pub fn request(&self) -> Option<Action> {
        let origin = match self.route {
            Route::Custom => Some(origin(&self.origin)?),
            _ => None,
        };
        Some(Action::Enable {
            route: self.route,
            origin,
        })
    }
    pub fn finish_registration(&self, saved: &str) -> Action {
        let redirect = if saved.is_empty() {
            CHATGPT_REDIRECT
        } else {
            saved
        };
        Action::RegisterCallback(redirect.into())
    }
}

/// Contains public paste values only. Never pass credentials in either argument.
pub struct Plugin {
    url: String,
    client_id: String,
}
impl Plugin {
    pub fn new(verified_origin: &str, client_id: &str) -> Option<Self> {
        if client_id.trim().is_empty() {
            return None;
        }
        let address = if verified_origin == dotway_cloud::RELAY_ORIGIN {
            if !dotway_cloud::valid_device_id(client_id) {
                return None;
            }
            verified_origin.to_owned()
        } else {
            origin(verified_origin)?
        };
        Some(Self {
            url: format!("{address}/mcp"),
            client_id: client_id.into(),
        })
    }
    pub fn fields(&self) -> [(&'static str, &str); 5] {
        [
            ("Name", "Dot Way"),
            ("Connection", &self.url),
            ("Authentication", "OAuth"),
            ("Client ID", &self.client_id),
            ("Client secret", "••••••••"),
        ]
    }
}

#[derive(Default)]
pub enum ViewState {
    #[default]
    Setup,
    Checking,
    Register {
        plugin: Plugin,
        expected_callback: String,
    },
    AwaitOAuth,
    CompletingSignIn,
    Pairing,
    AwaitSubscription,
    Subscribed,
    AgentsActive,
    CloudOnly,
    Problem(&'static str),
    Expired,
    Offline,
    RouteConflict,
    Unavailable,
}

/// Implement on the UI thread. Queue slow work, then publish results with
/// app.handle().update(move |desktop, _| desktop.apply(state)). Enforce disconnect
/// at admission, revalidate inputs/ownership in the backend and stop owned work
/// on Quit. Only resolve secrets from credential storage on explicit copy.
pub trait Bridge: 'static {
    fn attach(&mut self, _handle: rune::AppHandle<Desktop>) {}
    fn dispatch(&mut self, action: Action);
    fn client_secret(&mut self) -> Option<Zeroizing<String>> {
        None
    }
    fn remote_token(&mut self, _id: &str) -> Option<Zeroizing<String>> {
        None
    }
}
