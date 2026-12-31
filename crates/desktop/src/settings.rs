use super::*;
use crate::native::RemoteClient;
#[cfg(any(windows, test))]
mod login;

#[cfg(windows)]
pub(crate) fn startup(change: Option<bool>) -> Option<bool> {
    login::startup(change.map_or(login::Request::Inspect, login::Request::Set))
}

#[cfg(not(windows))]
pub(crate) fn startup(change: Option<bool>) -> Option<bool> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.to_str()?;
    #[cfg(target_os = "macos")]
    let (file, body) = (
        dirs::home_dir()?.join("Library/LaunchAgents/app.dotbridge.desktop.plist"),
        mac_login(exe),
    );
    #[cfg(not(target_os = "macos"))]
    let (file, body) = (
        dirs::config_dir()?.join("autostart/dotbridge.desktop"),
        linux_login(exe)?,
    );
    let old = match std::fs::symlink_metadata(&file) {
        Ok(m) if m.is_file() && m.len() < 32768 && std::fs::read_to_string(&file).ok()? == body => {
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        _ => return None,
    };
    match change {
        Some(true) if !old => {
            use std::io::Write;
            std::fs::create_dir_all(file.parent()?).ok()?;
            std::fs::File::create_new(&file)
                .ok()?
                .write_all(body.as_bytes())
                .ok()?;
            startup(None)
        }
        Some(false) if old => {
            std::fs::remove_file(file).ok()?;
            startup(None)
        }
        _ => Some(old),
    }
}
#[cfg(any(test, target_os = "macos"))]
fn mac_login(exe: &str) -> String {
    let path = exe
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>app.dotbridge.desktop</string><key>ProgramArguments</key><array><string>{path}</string></array><key>RunAtLoad</key><true/></dict></plist>"#
    )
}
#[cfg(any(test, target_os = "linux"))]
fn linux_login(exe: &str) -> Option<String> {
    if exe.chars().any(char::is_control) {
        return None;
    }
    let path = exe
        .replace('\\', r"\\\\")
        .replace('%', "%%")
        .replace('"', r#"\\""#)
        .replace('`', r"\\`")
        .replace('$', r"\\$");
    Some(format!(
        "[Desktop Entry]\nType=Application\nName=Dot Way\nExec=\"{path}\"\n"
    ))
}
fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}
fn remember_login(marker: &std::path::Path) -> bool {
    match std::fs::File::create_new(marker) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::AlreadyExists && marker.is_file(),
    }
}

fn first_login(
    marker: &std::path::Path,
    mut apply: impl FnMut(Option<bool>) -> Option<bool>,
) -> bool {
    if marker.try_exists().unwrap_or(true) {
        return apply(None) == Some(true);
    }
    let Some(dir) = marker.parent() else {
        return false;
    };
    if private_dir(dir).is_err() {
        return apply(None) == Some(true);
    }
    if apply(Some(true)) != Some(true) {
        return false;
    }
    // Return the verified Run state even if the marker needs a retry.
    remember_login(marker);
    true
}
pub(crate) fn initial_login() -> bool {
    if rune::is_headless() {
        return true;
    }
    #[cfg(windows)]
    let apply = |change| {
        login::startup(match change {
            Some(true) => login::Request::Initialize,
            _ => login::Request::Inspect,
        })
    };
    #[cfg(not(windows))]
    let apply = startup;
    dirs::data_local_dir()
        .is_some_and(|dir| first_login(&dir.join("DotBridge/login-initialized"), apply))
}
pub(crate) fn tray_policy(path: &std::path::Path, change: Option<bool>) -> std::io::Result<bool> {
    use std::fs;
    match change {
        Some(true) if path.try_exists()? => fs::remove_file(path)?,
        Some(false) => {
            private_dir(path.parent().unwrap())?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
        }
        _ => {}
    }
    Ok(!path.try_exists()?)
}
#[cfg(feature = "relay")]
pub(crate) fn relay_enabled(change: Option<bool>) -> Option<bool> {
    if rune::is_headless() {
        return change.or(Some(true));
    }
    let path = dirs::data_local_dir()?.join("DotBridge/bridge-off");
    tray_policy(&path, change).ok()
}

pub(crate) fn close_to_tray(change: Option<bool>) -> Option<bool> {
    if rune::is_headless() {
        return change.or(Some(true));
    }
    tray_policy(
        &dirs::data_local_dir()?.join("DotBridge/quit-on-close"),
        change,
    )
    .ok()
}
impl Desktop {
    fn set_tray(&mut self, on: bool) {
        if close_to_tray(Some(on)) == Some(on) {
            self.quit_on_close = !on;
            self.notice = "";
        } else {
            self.notice = "Couldn’t save the close setting.";
        }
    }

    pub(crate) fn open_settings(&mut self) {
        self.leave_remote();
        self.setup_test = None;
        self.first_request = None;
        self.first_confirmed = false;
        self.settings_page = SettingsPage::Main;
        self.confirm_reset = false;
        self.settings = true;
        self.notice = "";
    }
    pub(crate) fn finish(&mut self) {
        if crate::view::delivered(self)
            && let Some(request) = self.first_request.clone()
        {
            self.send(Action::Finish { request });
        }
    }
    fn set_startup(&mut self, on: bool) {
        if !rune::is_headless() && startup(Some(on)) == Some(on) {
            self.startup = on;
            // A manual choice may follow a failed first-run attempt.
            if dirs::data_local_dir().is_some_and(|dir| {
                let dir = dir.join("DotBridge");
                private_dir(&dir).is_ok() && remember_login(&dir.join("login-initialized"))
            }) {
                self.notice = "";
                return;
            }
        }
        self.notice = "Couldn’t update login settings.";
    }
    pub(crate) fn settings_back(&mut self) {
        match self.settings_page {
            SettingsPage::Main => self.close_settings(),
            SettingsPage::Client(_) => {
                self.setup_test = None;
                self.settings_page = SettingsPage::Add;
                self.notice = "";
            }
            SettingsPage::Remote => {
                self.leave_remote();
                self.settings_page = SettingsPage::Add;
            }
            _ => self.open_settings(),
        }
    }
    pub(crate) fn close_settings(&mut self) {
        self.settings = false;
        self.confirm_reset = false;
        self.notice = "";
    }
    fn set_dot(&mut self, on: bool) {
        if on {
            self.notice = "";
            self.settings_page = SettingsPage::Scope;
        } else {
            self.send(Action::Dot(false));
        }
    }
    #[cfg(feature = "relay")]
    pub(crate) fn restore_relay(&mut self, enabled: bool) {
        if self.finished
            || !matches!(self.state, ViewState::Setup)
            || self.model.route != crate::Route::Relay
        {
            return;
        }
        self.gateway = dotway_cloud::RELAY_ORIGIN.into();
        self.finished = true;
        self.open_settings();
        if enabled && let Some(action) = self.model.request() {
            self.send(action);
        }
    }
    fn set_connected(&mut self, on: bool) {
        #[cfg(feature = "relay")]
        if self.model.route == crate::Route::Relay && relay_enabled(Some(on)) != Some(on) {
            if !on {
                self.send(Action::Pause);
            }
            self.notice = "Couldn’t save the bridge setting.";
            return;
        }
        if on {
            if let Some(a) = self.model.request() {
                self.send(a);
            }
        } else {
            self.send(Action::Pause);
        }
    }
    fn reset_connection(&mut self) {
        self.send(Action::Reset);
    }
    fn change_gateway(&mut self) {
        self.close_settings();
        self.finished = false;
        self.send(Action::StartOver);
    }
}
use crate::catalog::Agent;
use rune::{Cursor, El, TextStyle, col, el, row, text, tok::type_};

use crate::update::{
    UpdateAvailability, UpdateError, UpdateOffer, Updater, UserApproval, installer, native::Release,
};

const UPDATE_AND_RESTART_LABEL: &str = "Update and restart";
const INSTALL_UPDATE_LABEL: &str = "Open installer";
const OPEN_ARCHIVE_LABEL: &str = "Open archive";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeOutcome {
    Quit,
    Status(&'static str),
}

fn native_restarts(windows: bool, name: &str) -> bool {
    windows && name.ends_with(".exe")
}

fn native_update_label(windows: bool, name: &str) -> &'static str {
    if name.ends_with(".tar.gz") {
        OPEN_ARCHIVE_LABEL
    } else if native_restarts(windows, name) {
        UPDATE_AND_RESTART_LABEL
    } else {
        INSTALL_UPDATE_LABEL
    }
}

fn installing_copy(restarts: bool, archive: bool) -> &'static str {
    if restarts {
        "Downloading and verifying. Dot Way will restart when it’s ready."
    } else if archive {
        "Downloading and verifying the archive…"
    } else {
        "Downloading and verifying the update…"
    }
}

fn native_install_outcome(
    windows: bool,
    name: &str,
    result: Result<(), UpdateError>,
) -> NativeOutcome {
    match result {
        Ok(()) if native_restarts(windows, name) => NativeOutcome::Quit,
        Ok(()) if name.ends_with(".tar.gz") => {
            NativeOutcome::Status("Extract the archive into a new folder.")
        }
        Ok(()) => NativeOutcome::Status("Finish the update in the installer."),
        Err(e) => NativeOutcome::Status(e.user_message()),
    }
}

fn display_version(raw: &str) -> String {
    let trimmed = raw.trim();
    let normalized = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if normalized == "0.2.2+b" {
        return "v0.2.2b".into();
    }
    if let Ok(parsed) = semver::Version::parse(normalized)
        && parsed.patch == 0
        && parsed.pre.is_empty()
        && parsed.build.is_empty()
    {
        return format!("v{}.{}", parsed.major, parsed.minor);
    }
    format!("v{normalized}")
}

fn update_available_copy(version: &semver::Version) -> String {
    format!(
        "Dot Way {} is available.",
        display_version(&version.to_string())
    )
}

#[derive(Default)]
pub(crate) enum Updates {
    #[default]
    Idle,
    Checking,
    Offer(Box<UpdateOffer>),
    Native(Box<Release>),
    Installing,
    OpeningInstaller,
    OpeningArchive,
    Status(&'static str),
}
impl Desktop {
    fn check_updates(&mut self) {
        if !matches!(self.updates, Updates::Idle | Updates::Status(_)) {
            return;
        }
        let Some(handle) = self.window.clone() else {
            return;
        };
        if rune::is_headless() {
            self.updates = Updates::Status("Updates aren’t available in this build.");
            return;
        }
        self.updates = Updates::Checking;
        std::thread::spawn(move || {
            if !crate::update::UpdateConfig::is_configured() {
                let result = installer::check();
                handle.update(move |s, _| {
                    s.updates = match result {
                        Ok(Some(o)) => Updates::Native(Box::new(o)),
                        Ok(None) => Updates::Status("No newer version available."),
                        Err(e) => Updates::Status(e.user_message()),
                    }
                });
                return;
            }
            let result = Updater::from_build_env().and_then(|u| u.check_for_updates());
            handle.update(move |s, _| {
                s.updates = match result {
                    Ok(UpdateAvailability::Available(o)) => Updates::Offer(Box::new(o)),
                    Ok(UpdateAvailability::NoReleases { .. }) => {
                        Updates::Status("No releases available.")
                    }
                    Ok(UpdateAvailability::UpToDate { .. }) => {
                        Updates::Status("Dot Way is up to date.")
                    }
                    Err(e) => Updates::Status(e.user_message()),
                }
            });
        });
    }
    fn install_update(&mut self) {
        let Some(handle) = self.window.clone() else {
            return;
        };
        if rune::is_headless() {
            return;
        }
        if let Updates::Native(offer) = &self.updates {
            let release = offer.clone();
            let restarts = native_restarts(cfg!(windows), &release.name);
            let archive = release.name.ends_with(".tar.gz");
            self.updates = if restarts {
                Updates::Installing
            } else if archive {
                Updates::OpeningArchive
            } else {
                Updates::OpeningInstaller
            };
            std::thread::spawn(move || {
                let result = installer::install(&release);
                match native_install_outcome(cfg!(windows), &release.name, result) {
                    NativeOutcome::Quit => handle.quit(),
                    NativeOutcome::Status(msg) => {
                        handle.update(move |s, _| s.updates = Updates::Status(msg));
                    }
                }
            });
            return;
        }
        if !matches!(self.updates, Updates::Offer(_)) {
            return;
        }
        let Updates::Offer(offer) = std::mem::replace(&mut self.updates, Updates::Installing)
        else {
            return;
        };
        let approval = UserApproval::confirm(&offer);
        std::thread::spawn(move || {
            let result = (|| -> Result<(), UpdateError> {
                let u = Updater::from_build_env()?;
                let staged = u.download_and_verify(&offer, &approval, None)?;
                u.wait_exit_then_apply(&staged, &approval, true, &[])
            })();
            match result {
                Ok(()) => {
                    handle.quit();
                }
                Err(e) => {
                    handle.update(move |s, _| s.updates = Updates::Status(e.user_message()));
                }
            }
        });
    }
}
// Access permissions are independent of connection health.
fn connection_status(s: &Desktop) -> Option<&'static str> {
    if s.starting && matches!(s.state, ViewState::Checking) {
        Some("Connecting…")
    } else if !s.health.online {
        Some("Offline")
    } else if s.health.reconnecting {
        Some("Reconnecting…")
    } else if !s.health.authorized {
        Some("Sign-in required")
    } else if !s.health.subscribed {
        Some("Waiting for event subscription")
    } else {
        None
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsPage {
    #[default]
    Main,
    Connection,
    Add,
    Client(Agent),
    Remote,
    Scope,
}

impl crate::view::Style {
    pub(super) fn settings_switch(
        &self,
        key: &'static str,
        label: &'static str,
        on: bool,
        set: fn(&mut Desktop, bool),
    ) -> El {
        let t = self.t;
        let track = row()
            .size(34., 20.)
            .padding(3.)
            .radius(10.)
            .motion(self.spring)
            .fill(if on { t.text } else { t.text_secondary })
            .child(
                el().size(if on { 14. } else { 0. }, 14.)
                    .motion(self.spring),
            )
            .child(el().size(14., 14.).radius(7.).fill(t.bg));
        row()
            .key(key)
            .role("switch")
            .label(label)
            .checked(on)
            .focusable(true)
            .press_on_return()
            .focus_ring(2., 2., t.indicator)
            .cursor(Cursor::Pointer)
            .radius(6.)
            .px(14.)
            .min_h(50.)
            .gap(12.)
            .center_y()
            .hover(t.hover)
            .press(t.press)
            .motion(self.spring)
            .on_press(move |s: &mut Desktop| set(s, !on))
            .child(
                text(label)
                    .font(type_::BODY)
                    .color(t.text)
                    .grow(1.)
                    .min_w(0.)
                    .wrap(),
            )
            .child(track)
    }

    fn settings_link(&self, key: &'static str, label: &'static str, page: SettingsPage) -> El {
        let t = self.t;
        row()
            .key(key)
            .role("button")
            .label(label)
            .focusable(true)
            .press_on_return()
            .focus_ring(2., 2., t.indicator)
            .cursor(Cursor::Pointer)
            .radius(6.)
            .px(14.)
            .min_h(50.)
            .center_y()
            .hover(t.hover)
            .press(t.press)
            .motion(self.spring)
            .on_press(move |s: &mut Desktop| {
                if page == SettingsPage::Remote {
                    s.open_remote();
                    s.remote_client = match key {
                        "client-grok-bot" => RemoteClient::GrokBot,
                        "client-muse-hosted" => RemoteClient::Muse,
                        _ => RemoteClient::Other,
                    };
                } else {
                    s.settings_page = page;
                    s.notice = "";
                }
            })
            .child(text(label).font(type_::BODY).color(t.text).grow(1.))
            .child(
                text(if page == SettingsPage::Add {
                    "+"
                } else {
                    "→"
                })
                .font(TextStyle::new(18., 500.))
                .color(t.text_secondary),
            )
    }
    pub(super) fn settings(&self, s: &Desktop) -> El {
        let t = self.t;
        let title = match s.settings_page {
            SettingsPage::Main => "Settings",
            SettingsPage::Connection => "Connection details",
            SettingsPage::Add => "Connect another agent",
            SettingsPage::Scope => "Session access",
            SettingsPage::Client(agent) => agent.name(),
            SettingsPage::Remote => s.remote_client.name(),
        };
        let mut header = row().center_y().child(
            text(title)
                .font(TextStyle::new(24., 600.))
                .color(t.text)
                .grow(1.),
        );
        if s.settings_page == SettingsPage::Main && connection_status(s).is_none() {
            header = header
                .gap(6.)
                .child(
                    text("✓")
                        .key("health-check")
                        .font(TextStyle::new(17., 600.))
                        .color(t.text),
                )
                .child(text("Connected").font(type_::BODY).color(t.text_secondary));
        }
        let mut panel = col().gap(14.).child(header);
        if !s.notice.is_empty()
            && !(s.settings_page == SettingsPage::Remote && s.remote_setup_confirmed())
        {
            panel = panel.child(self.info(s.notice));
        }
        match s.settings_page {
            SettingsPage::Main => panel.child(self.preferences(s)),
            SettingsPage::Connection => panel.child(self.connection_details(s)),
            SettingsPage::Add => panel.child(self.choose_agent(s)),
            SettingsPage::Client(agent) => panel.child(self.connect_agent(s, agent)),
            SettingsPage::Remote => panel.child(self.remote_agent(s)),
            SettingsPage::Scope => panel.child(self.session_scope(s)),
        }
    }
    fn choose_agent(&self, s: &Desktop) -> El {
        let section = |title: &'static str, group: El| {
            col()
                .gap(9.)
                .child(text(title).font(type_::TITLE).color(self.t.text))
                .child(group)
        };
        let mut remote = col().radius(10.).fill(self.t.card);
        for (key, client) in [
            ("client-grok-bot", RemoteClient::GrokBot),
            ("client-muse-hosted", RemoteClient::Muse),
            ("client-remote", RemoteClient::Other),
        ] {
            remote = remote.child(self.settings_link(key, client.name(), SettingsPage::Remote));
        }
        let mut panel = col().gap(18.).child(section("Remote", remote));
        if !s.health.local || s.health.adapters.is_none() {
            return panel;
        }
        for tested in [false, true] {
            let mut group = col().radius(10.).fill(self.t.card);
            let mut any = false;
            for agent in Agent::ALL {
                if (s.health.tested & agent.bit() != 0) == tested {
                    any = true;
                    group = group.child(self.settings_link(
                        agent.client(),
                        agent.name(),
                        SettingsPage::Client(agent),
                    ));
                }
            }
            if any {
                panel = panel.child(section(
                    if tested {
                        "Previously tested"
                    } else {
                        "On this computer"
                    },
                    group,
                ));
            }
        }
        panel
    }
    fn connect_agent(&self, s: &Desktop, agent: Agent) -> El {
        let h = s.health;
        if !h.local || !h.subscribed || h.adapters.is_none() {
            return self.info("Return to Settings and check the bridge connection.");
        }
        let mut panel = col().gap(16.);
        let probe = s.setup_test.filter(|test| test.agent == agent);
        if probe.is_some() && probe == h.confirmed {
            return panel
                .child(row().center().child(self.checkmark(60.)))
                .child(self.heading("Connection successful!"))
                .child(self.info("Your agent received Dot’s reply."))
                .child(
                    self.button("finish-agent", "Finish", true, true, Desktop::open_settings)
                        .h(48.),
                );
        }
        panel = panel
            .child(self.info(agent.setup()))
            .child(
                self.button(
                    "copy-setup",
                    if probe.is_some() {
                        "Copy a new prompt"
                    } else {
                        "Copy setup prompt"
                    },
                    true,
                    true,
                    move |s| s.copy_setup(agent),
                )
                .h(48.),
            )
            .child(
                self.info(if probe.is_some() {
                    "Prompt copied. Waiting for delivery to this agent…"
                } else {
                    "We’ll check that this agent receives Dot’s reply."
                })
                .min_h(40.),
            );
        if h.adapters.is_some_and(|mask| mask & agent.bit() != 0) {
            panel.child(self.info(if h.dot {
                "Dot can also use this agent’s approved sessions."
            } else {
                "You can allow session access separately in Settings."
            }))
        } else {
            panel.child(self.info(agent.adapter_hint()))
        }
    }
    fn active_remote_grants(&self, s: &Desktop) -> Option<El> {
        if s.remote_grants.is_empty() {
            return None;
        }
        let t = self.t;
        let mut list = col().radius(10.).fill(t.card);
        for grant in &s.remote_grants {
            let id = grant.id.clone();
            let client = s.remote_clients.get(&grant.id).copied().unwrap_or_default();
            let title = format!("{} {}", client.name(), grant.number);
            let revoke_label = format!("Revoke {title}");
            let status = if grant.confirmed {
                "Confirmed"
            } else {
                "Waiting"
            };
            let revoke = row()
                .key(format!("revoke-remote-{}", grant.number))
                .role("button")
                .label(revoke_label)
                .focusable(true)
                .press_on_return()
                .focus_ring(2., 2., t.indicator)
                .cursor(Cursor::Pointer)
                .radius(6.)
                .px(12.)
                .h(36.)
                .center()
                .fill(t.bg)
                .hover(t.hover)
                .press(t.press)
                .motion(self.spring)
                .on_press(move |s: &mut Desktop| s.revoke_remote(id.clone()))
                .child(text("Revoke").font(type_::TITLE).color(t.text));
            list = list.child(
                row()
                    .key(format!("remote-grant-{}", grant.number))
                    .min_h(50.)
                    .px(14.)
                    .gap(10.)
                    .center_y()
                    .child(
                        text(title)
                            .font(type_::BODY)
                            .color(t.text)
                            .grow(1.)
                            .min_w(0.)
                            .truncate(),
                    )
                    .child(text(status).font(type_::LABEL).color(t.text_secondary))
                    .child(revoke),
            );
        }
        let mut section = col()
            .key("active-remote-grants")
            .gap(9.)
            .child(text("Remote agents").font(type_::TITLE).color(t.text))
            .child(list);
        if s.remote_grants.len() >= 2 {
            section = section.child(
                self.button(
                    "revoke-all-remote",
                    "Revoke all",
                    false,
                    true,
                    Desktop::revoke_all_remote,
                )
                .fill(t.card)
                .h(44.),
            );
        }
        Some(section)
    }
    fn remote_agent(&self, s: &Desktop) -> El {
        let t = self.t;
        if s.remote_setup_confirmed() {
            return col()
                .gap(16.)
                .child(row().center().child(self.checkmark(60.)))
                .child(self.heading("Connection successful!"))
                .child(self.info("Your agent received Dot’s reply."))
                .child(
                    self.button(
                        "finish-remote",
                        "Finish",
                        true,
                        true,
                        Desktop::finish_remote,
                    )
                    .h(48.),
                );
        }
        let has_grant = s.remote_setup_id.is_some();
        if !s.remote_available && !has_grant && !s.remote_issuing {
            let mut panel = col()
                .gap(16.)
                .child(self.info("Remote agents need an active relay connection."));
            if let Some(grants) = self.active_remote_grants(s) {
                panel = panel.child(grants);
            }
            return panel;
        }
        let muse = s.remote_client == RemoteClient::Muse;
        let grok = s.remote_client == RemoteClient::GrokBot;
        let instructions = match s.remote_client {
            RemoteClient::GrokBot => {
                "Open Connect apps → Add a custom connector. Choose Remote HTTPS and paste the server URL."
            }
            RemoteClient::Muse => "Send the setup prompt to Muse.",
            RemoteClient::Other => "Add this MCP server in your agent",
        };
        let first = (muse || grok) && !has_grant && !s.remote_setup_copied;
        let mut copy_url = self
            .button(
                "copy-remote-url",
                if muse {
                    "Copy setup prompt"
                } else {
                    "Copy server URL"
                },
                first,
                true,
                Desktop::copy_remote_url,
            )
            .h(48.);
        if !first {
            copy_url = copy_url.fill(t.card);
        }
        let token_label = if s.remote_issuing {
            "Creating access token…"
        } else if grok {
            "Copy header value"
        } else {
            "Copy access token"
        };
        let token_enabled = !s.remote_issuing && (has_grant || s.remote_available);
        let mut copy_token = self
            .button(
                "copy-remote-token",
                token_label,
                !has_grant && !first,
                token_enabled,
                Desktop::copy_remote_token,
            )
            .h(48.);
        if (has_grant || first) && token_enabled {
            copy_token = copy_token.fill(t.card);
        }
        let copy_prompt = self
            .button(
                "copy-remote-prompt",
                "Copy test prompt",
                has_grant,
                has_grant,
                Desktop::copy_remote_prompt,
            )
            .h(48.);
        let status = if s.remote_issuing {
            "Creating an access token…"
        } else if has_grant && s.remote_test.is_some() {
            "Waiting for Dot’s reply…"
        } else if has_grant && s.remote_copied {
            if grok || muse {
                "Save the connector, then copy the test prompt."
            } else {
                "Save the token, then copy the test prompt."
            }
        } else if has_grant {
            "Copy your credential to finish connecting."
        } else {
            "We’ll check when this agent receives Dot’s reply."
        };
        let mut panel = col()
            .gap(12.)
            .child(self.info(
                "This agent can message Dot and read its own history until you disconnect or quit Dot Way.",
            ))
            .child(
                col()
                    .gap(6.)
                    .child(
                        col()
                            .px(14.)
                            .py(10.)
                            .radius(10.)
                            .fill(t.card)
                            .gap(2.)
                            .child(text(instructions).font(type_::LABEL).color(t.text_secondary).wrap())
                            .child(
                                text(crate::REMOTE_MCP_URL)
                                    .font(type_::BODY)
                                    .color(t.text)
                                    .wrap(),
                            ),
                    )
                    .child(copy_url),
            )
            .child(
                col()
                    .gap(6.)
                    .child(self.info(
                        match s.remote_client {
                            RemoteClient::GrokBot => "Paste the full value in the Authorization header. Keep it out of chat.",
                            RemoteClient::Muse => "Paste the token only in Muse’s secure form. Never send it in chat.",
                            RemoteClient::Other => "Paste the token into your agent’s bearer-token setting. Keep it out of chat.",
                        },
                    ))
                    .child(copy_token),
            )
            .child(copy_prompt)
            .child(self.info(status).min_h(20.));
        if s.remote_issuing || has_grant {
            panel = panel.child(
                self.button(
                    "cancel-remote",
                    "Cancel",
                    false,
                    true,
                    Desktop::cancel_remote_setup,
                )
                .fill(t.card)
                .h(42.),
            );
        }
        if let Some(grants) = self.active_remote_grants(s) {
            panel = panel.child(grants);
        }
        if has_grant && !s.remote_issuing && s.remote_available {
            panel = panel.child(
                self.button(
                    "new-remote-grant",
                    "Create another token",
                    false,
                    true,
                    Desktop::start_another_remote,
                )
                .fill(t.card)
                .h(44.),
            );
        }
        panel
    }
    fn session_scope(&self, s: &Desktop) -> El {
        let h = s.health;
        if !h.inbound || !h.agent_grant || !h.subscribed {
            return self.info("Reconnect in ChatGPT and approve agent access first.");
        }
        let mut panel = col().gap(16.);
        let names = Agent::ALL
            .into_iter()
            .filter(|app| h.adapters.is_some_and(|m| m & app.bit() != 0))
            .map(Agent::name)
            .collect::<Vec<_>>();
        if !names.is_empty() {
            let apps = names.join(", ");
            let scope = if h.dot {
                format!(
                    "Dot can read and create sessions in your home folder with these agents: {apps}."
                )
            } else {
                format!(
                    "Allow Dot to read and create sessions in your home folder with these agents: {apps}?"
                )
            };
            panel = panel.child(self.info(&scope));
        }
        if names.is_empty() || h.custom {
            panel = panel.child(
                self.info("Your custom profiles limit Dot to their approved actions and folders."),
            );
        }
        if !h.dot {
            return panel
                .child(self.info("Running tasks requires separate permission."))
                .child(
                    self.button("allow-sessions", "Allow session access", true, true, |s| {
                        s.open_settings();
                        s.send(Action::Dot(true));
                    })
                    .h(48.),
                );
        }
        if h.has_reader {
            panel = panel.child(
                col()
                    .gap(9.)
                    .child(text("Hermes Desktop").font(type_::TITLE).color(self.t.text))
                    .child(
                        col()
                            .radius(10.)
                            .fill(self.t.card)
                            .child(self.settings_switch(
                                "desktop-chats",
                                "Read visible chats in the default profile",
                                h.chats,
                                |s, on| s.send(Action::HermesChats(on)),
                            ))
                            .child(if h.chats {
                                self.settings_switch(
                                    "desktop-posts",
                                    "Dot can post reports to these chats",
                                    h.posts,
                                    |s, on| s.send(Action::HermesPosts(on)),
                                )
                            } else {
                                col()
                            })
                            .child(if h.posts && h.prompts {
                                self.settings_switch(
                                    "desktop-wake",
                                    "Dot can wake Hermes for reports",
                                    h.wake,
                                    |s, on| s.send(Action::HermesWake(on)),
                                )
                            } else {
                                col()
                            }),
                    ),
            );
        }
        if h.posts && !h.prompts && h.tasks_available {
            panel = panel.child(self.info(
                "To wake Hermes for reports, turn on “Dot can run and stop tasks” in Settings.",
            ));
        } else if h.posts && h.prompts {
            panel =
                panel.child(self.info(
                    "Waking a chat starts a new turn with that chat’s tools and permissions.",
                ));
        }
        panel
    }
    fn preferences(&self, s: &Desktop) -> El {
        let t = self.t;
        let h = &s.health;
        let heading =
            |label: &'static str| text(label).font(TextStyle::new(16., 600.)).color(t.text);
        let group = || col().radius(10.).fill(t.card);
        let mut connection = group().child(self.settings_switch(
            "connected",
            "Bridge connection",
            h.online || (s.starting && matches!(s.state, ViewState::Checking)),
            Desktop::set_connected,
        ));
        if let Some(issue) = connection_status(s) {
            connection = connection.child(self.info(issue));
        }
        let mut panel = col().gap(24.).child(connection.child(self.settings_link(
            "details",
            "Connection details",
            SettingsPage::Connection,
        )));
        if h.subscribed
            && (h.inbound || h.local || h.dot || matches!(s.state, ViewState::Subscribed))
        {
            let mut controls = group();
            if !h.local && matches!(s.state, ViewState::Subscribed) {
                controls = controls.child(
                    self.button("connect-agent", "Connect an agent", false, true, |s| {
                        s.close_settings();
                    })
                    .h(50.),
                );
            }
            if h.inbound && !h.agent_grant {
                controls = controls.child(self.info(
                    "To use sessions, reconnect Dot Way in ChatGPT and approve agent access.",
                ));
            } else if h.inbound && h.review_access.is_none() && !h.launcher_changed {
                controls = controls.child(self.settings_switch(
                    "dot",
                    "Dot can read and create sessions",
                    h.dot,
                    Desktop::set_dot,
                ));
                if h.tasks_available && h.dot {
                    controls = controls.child(self.settings_switch(
                        "tasks",
                        "Dot can run and stop tasks",
                        h.prompts,
                        |s, on| s.send(Action::HermesPrompts(on)),
                    ));
                }
                if h.dot {
                    controls = controls.child(self.settings_link(
                        "scope",
                        "Session access",
                        SettingsPage::Scope,
                    ));
                }
            }
            if h.local || h.dot {
                controls = controls.child(self.settings_switch(
                    "files",
                    "Share files with Dot",
                    h.files,
                    |s, on| s.send(Action::Files(on)),
                ));
            }
            if (h.local && h.adapters.is_some())
                || s.remote_available
                || !s.remote_grants.is_empty()
            {
                controls = controls.child(self.settings_link(
                    "add-agent",
                    "Connect another agent",
                    SettingsPage::Add,
                ));
            }
            panel = panel.child(col().gap(9.).child(heading("Tools")).child(controls));
        }
        let startup = self.settings_switch(
            "startup",
            "Start Dot Way at login",
            s.startup,
            Desktop::set_startup,
        );
        let desktop = group().child(startup).child(self.settings_switch(
            "close-tray",
            "Close to system tray",
            !s.quit_on_close,
            Desktop::set_tray,
        ));
        panel
            .child(col().gap(9.).child(heading("Desktop")).child(desktop))
            .child(self.updates(s))
            .child(self.credit())
    }
    fn connection_details(&self, s: &Desktop) -> El {
        let t = self.t;
        let h = &s.health;
        let mut requests = col().gap(16.).padding(16.).radius(10.).fill(t.card);
        for (label, count) in [
            ("Total requests", h.total),
            ("Completed", h.completed),
            ("Failed", h.failures),
        ] {
            requests = requests.child(
                row()
                    .center_y()
                    .child(
                        text(label)
                            .font(type_::BODY)
                            .color(t.text_secondary)
                            .grow(1.),
                    )
                    .child(text(count.to_string()).font(type_::TITLE).color(t.text)),
            );
        }
        let mut actions = col().gap(18.);
        if s.confirm_reset {
            actions = actions
                .child(self.info("Reset this connection? You’ll need to set it up again."))
                .child(
                    row()
                        .gap(8.)
                        .child(
                            self.button("cancel-reset", "Cancel", false, true, |s| {
                                s.confirm_reset = false;
                            })
                            .grow(1.),
                        )
                        .child(
                            self.button("confirm-reset", "Reset connection", true, true, |s| {
                                if std::mem::take(&mut s.confirm_reset) {
                                    s.reset_connection();
                                }
                            })
                            .grow(1.),
                        ),
                );
        } else {
            if !s.gateway.is_empty() {
                actions = actions.child(
                    col()
                        .padding(16.)
                        .radius(10.)
                        .fill(t.card)
                        .gap(8.)
                        .child(text("Gateway").font(type_::BODY).color(t.text_secondary))
                        .child(
                            text(s.gateway.trim_start_matches("https://").to_string())
                                .font(type_::BODY)
                                .color(t.text)
                                .wrap(),
                        ),
                );
            }
            if h.local {
                actions = actions.child(
                    self.button(
                        "disconnect-clients",
                        "Disconnect local clients",
                        false,
                        true,
                        |s| {
                            s.send(Action::Permission(false));
                        },
                    )
                    .h(48.),
                );
            }
            actions = actions
                .child(
                    self.button(
                        "change-gateway",
                        "Change gateway",
                        true,
                        true,
                        Desktop::change_gateway,
                    )
                    .h(44.),
                )
                .child(
                    self.button("reset", "Reset connection…", false, h.online, |s| {
                        s.confirm_reset = true;
                    })
                    .h(44.),
                );
        }
        let panel = col().gap(28.);
        let panel = if h.online || h.total > 0 {
            panel.child(requests)
        } else {
            panel
        };
        panel.child(actions)
    }
    fn updates(&self, s: &Desktop) -> El {
        let t = self.t;
        let check = self
            .button(
                "check-updates",
                "Check for updates",
                true,
                true,
                Desktop::check_updates,
            )
            .h(48.);
        let progress = |message: &str| row().min_h(48.).center().child(self.info(message));
        let body = match &s.updates {
            Updates::Idle => check,
            Updates::Status(msg) => col().gap(12.).child(self.info(msg)).child(check),
            Updates::Checking => progress("Checking for updates…"),
            Updates::Installing => progress(installing_copy(true, false)),
            Updates::OpeningInstaller => progress(installing_copy(false, false)),
            Updates::OpeningArchive => progress(installing_copy(false, true)),
            Updates::Offer(_) | Updates::Native(_) => {
                let (message, label) = match &s.updates {
                    Updates::Offer(o) => {
                        (update_available_copy(&o.version), UPDATE_AND_RESTART_LABEL)
                    }
                    Updates::Native(o) => (
                        format!("Dot Way {} is available.", display_version(&o.version)),
                        native_update_label(cfg!(windows), &o.name),
                    ),
                    _ => unreachable!(),
                };
                col().gap(12.).child(self.info(&message)).child(
                    row()
                        .gap(8.)
                        .child(
                            self.button("later", "Not now", false, true, |s| {
                                s.updates = Updates::Idle
                            })
                            .fill(t.card)
                            .h(48.)
                            .px(4.)
                            .flex_basis(0.)
                            .grow(1.),
                        )
                        .child(
                            self.button("install", label, true, true, Desktop::install_update)
                                .h(48.)
                                .px(4.)
                                .flex_basis(0.)
                                .grow(1.),
                        ),
                )
            }
        };
        let header = row()
            .center_y()
            .gap(12.)
            .child(
                text("Updates")
                    .font(TextStyle::new(16., 600.))
                    .color(t.text)
                    .grow(1.),
            )
            .child(
                text(display_version(env!("CARGO_PKG_VERSION")))
                    .key("app-version")
                    .font(type_::BODY)
                    .color(t.text_secondary),
            );
        col().gap(9.).child(header).child(body)
    }
    fn credit(&self) -> El {
        let t = self.t;
        col()
            .key("credit")
            .center()
            .child(self.info("Created by Arion Krstic"))
            .child(
                row()
                    .key("author")
                    .role("button")
                    .label("arionkrstic.dev")
                    .focusable(true)
                    .press_on_return()
                    .focus_ring(2., 2., t.indicator)
                    .cursor(Cursor::Pointer)
                    .radius(6.)
                    .px(8.)
                    .min_h(48.)
                    .center()
                    .hover(t.hover)
                    .press(t.press)
                    .motion(self.spring)
                    .on_press(|s: &mut Desktop| {
                        if !rune::is_headless() && open::that("https://arionkrstic.dev").is_err() {
                            s.notice = "https://arionkrstic.dev";
                        }
                    })
                    .child(
                        col()
                            .gap(1.)
                            .child(text("arionkrstic.dev").font(type_::BODY).color(t.text))
                            .child(el().key("author-underline").h(1.).w_full().fill(t.text)),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_default_can_retry_without_overriding_later_opt_out() {
        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("initialized");
        for failure in [None, Some(false)] {
            assert!(!first_login(&marker, |_| {
                assert!(!marker.exists());
                failure
            }));
            assert!(!marker.exists());
        }
        assert!(first_login(&marker, |change| {
            assert!(!marker.exists());
            assert_eq!(change, Some(true));
            Some(true)
        }));
        assert!(marker.exists());
        assert!(!first_login(&marker, |change| {
            assert_eq!(change, None);
            Some(false)
        }));
    }

    #[test]
    fn startup_defaults_on_once() {
        assert!(linux_login("/bin/a b%u").unwrap().contains("b%%u"));
        assert!(linux_login("a\nb").is_none());
        assert!(mac_login("/a&b").contains("a&amp;b"));
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("initialized");
        let mut state = false;
        assert!(first_login(&path, |change| {
            state = change.unwrap_or(state);
            Some(state)
        }));
        assert!(state);
        assert!(!first_login(&path, |change| {
            assert_eq!(change, None);
            Some(false)
        }));
    }
    #[test]
    fn close_policy_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quit-on-close");
        assert_eq!(tray_policy(&path, None).unwrap(), true);
        for enabled in [false, true] {
            assert_eq!(tray_policy(&path, Some(enabled)).unwrap(), enabled);
            let restored = tray_policy(&path, None).unwrap();
            assert_eq!(restored, enabled);
            assert_eq!(
                close(restored),
                if enabled { Action::Hide } else { Action::Quit }
            );
        }
    }
    #[test]
    fn healthy_requires_all_three_checks_but_neither_access_permission() {
        let mut s = Desktop::default();
        s.health.local = false;
        s.health.dot = false;
        for bits in 0..8 {
            s.health.online = bits & 1 != 0;
            s.health.authorized = bits & 2 != 0;
            s.health.subscribed = bits & 4 != 0;
            assert_eq!(connection_status(&s).is_none(), bits == 7);
        }
        s.health.reconnecting = true;
        assert_eq!(connection_status(&s), Some("Reconnecting…"));
    }
    #[test]
    fn formats_release_version_dynamically() {
        for (raw, expected) in [
            ("1.0.0", "v1.0"),
            ("0.1.0", "v0.1"),
            ("2.3.0", "v2.3"),
            ("1.2.3", "v1.2.3"),
            ("0.2.2+b", "v0.2.2b"),
            ("1.0.0-beta.1", "v1.0.0-beta.1"),
            ("1.0.0+build.5", "v1.0.0+build.5"),
            ("v1.0.0", "v1.0"),
            ("custom", "vcustom"),
        ] {
            assert_eq!(display_version(raw), expected, "{raw}");
        }
    }
    #[test]
    fn main_settings_inlines_version_updates_and_author() {
        fn find<'a>(node: &'a El, key: &str) -> Option<&'a El> {
            if node.key_ref() == Some(key) {
                return Some(node);
            }
            node.children.iter().find_map(|child| find(child, key))
        }
        let mut s = Desktop::default();
        s.settings = true;
        s.finished = true;
        s.health = crate::native::Health {
            online: true,
            authorized: true,
            subscribed: true,
            local: true,
            inbound: true,
            adapters: Some(Agent::Muse.bit()),
            tasks_available: true,
            has_reader: true,
            dot: true,
            agent_grant: true,
            ..Default::default()
        };
        for dark in [false, true] {
            let style = crate::view::Style {
                t: rune::tok::theme(dark),
                spring: rune::Spring::NONE,
            };
            let tree = style.settings(&s);
            assert!(find(&tree, "about").is_none());
            assert!(find(&tree, "local").is_none());
            for key in [
                "connected",
                "details",
                "dot",
                "scope",
                "add-agent",
                "tasks",
                "startup",
                "close-tray",
                "app-version",
                "check-updates",
                "credit",
                "author",
                "author-underline",
            ] {
                assert!(find(&tree, key).is_some(), "dark={dark} missing {key}");
            }
            assert!(find(&tree, "check-updates").unwrap().cold.focus.enabled);
            assert!(find(&tree, "author").unwrap().cold.focus.enabled);
        }
    }
    #[test]
    fn updates_offer_shows_confirmation_and_keeps_credit() {
        fn find<'a>(node: &'a El, key: &str) -> Option<&'a El> {
            if node.key_ref() == Some(key) {
                return Some(node);
            }
            node.children.iter().find_map(|child| find(child, key))
        }
        let offer = UpdateOffer {
            repository: "https://github.com/dotway-test/dotway".into(),
            channel: "win".into(),
            package_id: "DotWay".into(),
            current_version: semver::Version::parse("1.0.0").unwrap(),
            version: semver::Version::parse("1.2.0").unwrap(),
            file_name: "DotWay-1.2.0-full.nupkg".into(),
            size: 1024,
            sha256: "0".repeat(64),
            notes_markdown: String::new(),
        };
        assert_eq!(
            update_available_copy(&offer.version),
            "Dot Way v1.2 is available."
        );
        assert_eq!(INSTALL_UPDATE_LABEL, "Open installer");
        let style = crate::view::Style {
            t: rune::tok::theme(false),
            spring: rune::Spring::NONE,
        };
        let mut s = Desktop::default();
        s.settings = true;
        s.updates = Updates::Offer(Box::new(offer));
        let tree = style.settings(&s);
        assert!(find(&tree, "check-updates").is_none());
        assert!(find(&tree, "later").unwrap().cold.focus.enabled);
        assert!(find(&tree, "install").unwrap().cold.focus.enabled);
        for key in ["app-version", "credit", "author", "author-underline"] {
            assert!(find(&tree, key).is_some(), "missing {key}");
        }
        s.updates = Updates::Checking;
        let checking = style.settings(&s);
        assert!(find(&checking, "check-updates").is_none());
        assert!(find(&checking, "install").is_none());
        s.updates = Updates::Installing;
        let installing = style.settings(&s);
        assert!(find(&installing, "check-updates").is_none());
        assert!(find(&installing, "install").is_none());
        s.updates = Updates::Status("Dot Way is up to date.");
        let status = style.settings(&s);
        assert!(find(&status, "check-updates").is_some());
    }
    #[test]
    fn native_update_labels_match_platform_handoff_contract() {
        assert_eq!(UPDATE_AND_RESTART_LABEL, "Update and restart");
        assert_eq!(INSTALL_UPDATE_LABEL, "Open installer");
        assert_eq!(OPEN_ARCHIVE_LABEL, "Open archive");

        assert!(native_restarts(true, "DotWay-Windows-AMD64-Setup.exe"));
        assert_eq!(
            native_update_label(true, "DotWay-Windows-AMD64-Setup.exe"),
            UPDATE_AND_RESTART_LABEL
        );
        assert!(!native_restarts(false, "DotWay-Windows-AMD64-Setup.exe"));
        assert_eq!(
            native_update_label(false, "DotWay-Windows-AMD64-Setup.exe"),
            INSTALL_UPDATE_LABEL
        );

        for name in [
            "DotWay-Darwin-arm64.dmg",
            "DotWay-Darwin-x86_64.dmg",
            "DotWay-Linux-x86_64.deb",
            "DotWay-Linux-aarch64.deb",
        ] {
            for windows in [false, true] {
                assert!(!native_restarts(windows, name), "windows={windows} {name}");
                assert_eq!(
                    native_update_label(windows, name),
                    INSTALL_UPDATE_LABEL,
                    "windows={windows} {name}"
                );
            }
        }

        for name in ["DotWay-Linux-x86_64.tar.gz", "DotWay-Linux-aarch64.tar.gz"] {
            for windows in [false, true] {
                assert!(!native_restarts(windows, name), "windows={windows} {name}");
                assert_eq!(
                    native_update_label(windows, name),
                    OPEN_ARCHIVE_LABEL,
                    "windows={windows} {name}"
                );
            }
        }
    }
    #[test]
    fn installing_progress_copy_is_honest_per_mode() {
        let restart_copy = installing_copy(true, false);
        assert_eq!(
            restart_copy,
            "Downloading and verifying. Dot Way will restart when it’s ready."
        );
        assert!(!restart_copy.contains("Finish the update in the installer"));

        let installer_copy = installing_copy(false, false);
        assert_eq!(installer_copy, "Downloading and verifying the update…");
        assert!(!installer_copy.contains("restart"));

        let archive_copy = installing_copy(false, true);
        assert_eq!(archive_copy, "Downloading and verifying the archive…");
        assert!(!archive_copy.contains("restart"));
    }
    #[test]
    fn native_install_outcome_quits_only_on_windows_exe_success() {
        assert_eq!(
            native_install_outcome(true, "DotWay-Windows-AMD64-Setup.exe", Ok(())),
            NativeOutcome::Quit
        );
        for name in [
            "DotWay-Windows-AMD64-Setup.exe",
            "DotWay-Darwin-arm64.dmg",
            "DotWay-Linux-x86_64.deb",
        ] {
            assert_eq!(
                native_install_outcome(false, name, Ok(())),
                NativeOutcome::Status("Finish the update in the installer."),
                "non-windows {name}"
            );
        }
        for windows in [false, true] {
            assert_eq!(
                native_install_outcome(windows, "DotWay-Linux-x86_64.tar.gz", Ok(())),
                NativeOutcome::Status("Extract the archive into a new folder."),
                "windows={windows} archive"
            );
        }
        for error in [
            UpdateError::UnsignedOrInvalidSignature,
            UpdateError::IntegrityMismatch("installer length"),
            UpdateError::Network("offline".into()),
            UpdateError::Io("denied".into()),
            UpdateError::Backend("helper".into()),
            UpdateError::FeedUnavailable,
            UpdateError::RateLimited,
        ] {
            for (windows, name) in [
                (true, "DotWay-Windows-AMD64-Setup.exe"),
                (false, "DotWay-Darwin-arm64.dmg"),
                (false, "DotWay-Linux-x86_64.deb"),
                (false, "DotWay-Linux-x86_64.tar.gz"),
            ] {
                assert_eq!(
                    native_install_outcome(windows, name, Err(error.clone())),
                    NativeOutcome::Status(error.user_message()),
                    "windows={windows} {name} {error:?}"
                );
            }
        }
    }
    #[test]
    fn updates_native_and_opening_states_render_expected_controls() {
        fn find<'a>(node: &'a El, key: &str) -> Option<&'a El> {
            if node.key_ref() == Some(key) {
                return Some(node);
            }
            node.children.iter().find_map(|child| find(child, key))
        }
        let release = Release {
            version: "1.2.0".into(),
            name: "DotWay-Windows-AMD64-Setup.exe".into(),
            url: "https://github.com/dotway-test/dotway/releases/download/v1.2/DotWay-Windows-AMD64-Setup.exe".into(),
            size: 1024,
            signature_url: "https://github.com/dotway-test/dotway/releases/download/v1.2/DotWay-Windows-AMD64-Setup.exe.sig".into(),
        };
        for dark in [false, true] {
            let style = crate::view::Style {
                t: rune::tok::theme(dark),
                spring: rune::Spring::NONE,
            };
            let mut s = Desktop::default();
            s.settings = true;
            s.updates = Updates::Native(Box::new(release.clone()));
            let offer = style.settings(&s);
            assert!(find(&offer, "check-updates").is_none());
            assert!(find(&offer, "later").unwrap().cold.focus.enabled);
            assert!(find(&offer, "install").unwrap().cold.focus.enabled);
            for key in ["app-version", "credit", "author", "author-underline"] {
                assert!(find(&offer, key).is_some(), "dark={dark} missing {key}");
            }
            for state in [
                Updates::Installing,
                Updates::OpeningInstaller,
                Updates::OpeningArchive,
            ] {
                s.updates = state;
                let tree = style.settings(&s);
                assert!(find(&tree, "check-updates").is_none());
                assert!(find(&tree, "install").is_none());
                for key in ["app-version", "credit", "author", "author-underline"] {
                    assert!(find(&tree, key).is_some(), "dark={dark} missing {key}");
                }
            }
            s.updates = Updates::Status("Couldn’t complete the update. Try again later.");
            let status = style.settings(&s);
            assert!(find(&status, "check-updates").is_some());
        }
    }

    #[test]
    fn remote_agent_row_and_views_follow_ui_and_secret_rules() {
        fn find<'a>(node: &'a El, key: &str) -> Option<&'a El> {
            if node.key_ref() == Some(key) {
                return Some(node);
            }
            node.children.iter().find_map(|child| find(child, key))
        }
        let mut s = Desktop::default();
        s.settings = true;
        s.finished = true;
        s.health = crate::native::Health {
            online: true,
            authorized: true,
            subscribed: true,
            local: true,
            adapters: Some(Agent::Muse.bit()),
            ..Default::default()
        };
        let t = rune::tok::theme(true);
        let style = crate::view::Style {
            t,
            spring: rune::Spring::NONE,
        };
        // Hosted services must not alias their local coding clients.
        s.settings_page = SettingsPage::Add;
        let picker = style.settings(&s);
        for key in [
            "client-grok-bot",
            "client-muse-hosted",
            "client-grok",
            "client-muse",
            "client-remote",
            "client-other",
        ] {
            assert!(find(&picker, key).is_some(), "missing {key}");
        }

        // Guided setup before issuing a grant: Copy test prompt stays disabled until grant exists.
        s.settings_page = SettingsPage::Remote;
        s.remote_available = true;
        let setup = style.settings(&s);
        assert!(find(&setup, "copy-remote-url").unwrap().cold.focus.enabled);
        assert!(
            find(&setup, "copy-remote-token")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(
            !find(&setup, "copy-remote-prompt")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(find(&setup, "active-remote-grants").is_none());
        assert!(find(&setup, "cancel-remote").is_none());

        // Waiting with multiple concurrent grants.
        s.remote_setup_id = Some("grant-1".into());
        s.remote_copied = true;
        s.sync_remote(
            true,
            vec![
                dotway_cloud::AgentCredentialStatus {
                    id: "grant-1".into(),
                    profile: "local".into(),
                    session: "grant-1".into(),
                    confirmed: false,
                },
                dotway_cloud::AgentCredentialStatus {
                    id: "grant-2".into(),
                    profile: "local".into(),
                    session: "grant-2".into(),
                    confirmed: true,
                },
            ],
        );
        let waiting = style.settings(&s);
        assert!(find(&waiting, "cancel-remote").unwrap().cold.focus.enabled);
        assert!(
            find(&waiting, "copy-remote-prompt")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(
            find(&waiting, "copy-remote-token")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(find(&waiting, "active-remote-grants").is_some());
        assert!(
            find(&waiting, "revoke-remote-1")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(
            find(&waiting, "revoke-remote-2")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(
            find(&waiting, "revoke-all-remote")
                .unwrap()
                .cold
                .focus
                .enabled
        );
        assert!(
            find(&waiting, "new-remote-grant")
                .unwrap()
                .cold
                .focus
                .enabled
        );

        // Success view shows only Finish and checkmark, hiding prompt/token/revoke.
        s.sync_remote(
            true,
            vec![dotway_cloud::AgentCredentialStatus {
                id: "grant-1".into(),
                profile: "local".into(),
                session: "grant-1".into(),
                confirmed: true,
            }],
        );
        let done = style.settings(&s);
        assert!(find(&done, "finish-remote").unwrap().cold.focus.enabled);
        assert!(find(&done, "confirmed").is_some());
        assert!(find(&done, "copy-remote-prompt").is_none());
        assert!(find(&done, "copy-remote-token").is_none());
        assert!(find(&done, "active-remote-grants").is_none());

        // Unavailable route fails closed on issuing while still allowing revocation.
        s.open_remote();
        s.remote_available = false;
        let unavailable = style.settings(&s);
        assert!(find(&unavailable, "copy-remote-token").is_none());
        assert!(find(&unavailable, "revoke-remote-1").is_some());
    }
}
