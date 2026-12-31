use super::*;

#[test]
fn back_reviews_saved_fields_without_rotation_or_rearming() {
    let mut h = Host::new(Fake {
        saved: true,
        ..Default::default()
    });
    let enable = Action::Enable {
        route: Route::Custom,
        origin: Some("https://bridge.example.org".into()),
    };
    for arm in [false, true] {
        assert!(matches!(h.step(enable.clone()), ViewState::AwaitOAuth));
        if arm {
            h.step(Action::Reconnect);
        }
        for action in [
            Action::Back,
            Action::CheckSubscription,
            Action::RegisterCallback("https://chatgpt.com/connector/oauth/b".into()),
        ] {
            assert!(
                matches!(h.step(action),ViewState::Register{expected_callback,..} if expected_callback==CB)
            );
            assert!(h.io.review && h.io.saved && !h.io.armed);
        }
        h.step(Action::RegisterCallback(CB.into()));
        assert!(!h.io.review && h.io.armed && h.io.saved);
        assert!(matches!(h.step(Action::Retry), ViewState::Setup));
        assert!(!h.io.active && h.io.saved);
    }
}
#[test]
fn restart_returns_to_registration_not_the_same_dead_end() {
    let mut h = Host::new(Fake {
        saved: true,
        ..Default::default()
    });
    let enable = Action::Enable {
        route: Route::Custom,
        origin: Some("https://bridge.example.org".into()),
    };
    h.step(enable.clone());
    h.step(Action::Reconnect);
    assert!(matches!(h.step(Action::StartOver), ViewState::Setup));
    assert!(!h.io.active && !h.io.armed);
    assert!(
        matches!(h.step(enable),ViewState::Register{expected_callback,..} if expected_callback==CB)
    );
    assert!(h.io.saved && h.io.review && !h.io.armed);
}
#[test]
fn repair_before_sign_in_only() {
    let mut h = Host::new(Fake {
        saved: true,
        ..Default::default()
    });
    let enable = Action::Enable {
        route: Route::Custom,
        origin: Some("https://bridge.example.org".into()),
    };
    assert!(matches!(h.step(enable.clone()), ViewState::AwaitOAuth));
    assert!(matches!(
        h.step(Action::ReplaceSecret),
        ViewState::Register { .. }
    ));
    assert!(!h.io.saved);
    assert!(matches!(
        h.step(Action::RegisterCallback(crate::CHATGPT_REDIRECT.into())),
        ViewState::AwaitOAuth
    ));
    h.io.auth = true;
    assert!(matches!(
        h.step(Action::ReplaceSecret),
        ViewState::AwaitSubscription
    ));
    assert!(h.io.saved);
}
#[test]
fn onboarding_denial_subscription_disconnect_and_exit() {
    let mut h = Host::new(Fake::default());
    let enable = || Action::Enable {
        route: Route::Custom,
        origin: Some("https://bridge.example.org".into()),
    };
    assert!(matches!(h.step(enable()), ViewState::Register { .. }));
    assert!(matches!(
        h.step(Action::RegisterCallback(
            "https://chatgpt.com.evil/connector/oauth/a".into()
        )),
        ViewState::Register { .. }
    ));
    assert!(!h.io.active);
    assert!(matches!(
        h.step(Action::RegisterCallback(CB.into())),
        ViewState::Register { .. }
    ));
    assert!(matches!(
        h.step(Action::RegisterCallback(
            "https://chatgpt.com/connector_platform_oauth_redirect".into()
        )),
        ViewState::AwaitOAuth
    ));
    assert!(matches!(
        h.step(Action::Permission(true)),
        ViewState::AwaitOAuth
    ));
    assert!(!h.io.allowed);
    h.io.auth = true;
    assert!(matches!(
        h.step(Action::CheckSubscription),
        ViewState::AwaitSubscription
    ));
    h.io.sub = true;
    assert!(matches!(
        h.step(Action::CheckSubscription),
        ViewState::Subscribed
    ));
    h.step(Action::Permission(true));
    assert!(h.io.allowed);
    h.io.auth = false;
    assert!(matches!(
        h.step(Action::CheckSubscription),
        ViewState::Expired
    ));
    assert!(!h.io.allowed);
    h.io.auth = true;
    h.step(Action::Permission(true));
    assert!(h.io.allowed);
    h.step(Action::Retry);
    assert!(!h.io.active && !h.io.allowed);

    assert!(!h.io.active);
    assert!(matches!(h.step(enable()), ViewState::Subscribed));
    assert!(!h.io.allowed);
    h.step(Action::Quit);
    assert!(!h.io.active);
}

#[test]
fn permissions_are_independent_and_revoke_on_subscription_loss() {
    let mut x = Host::new(Fake {
        auth: true,
        sub: true,
        saved: true,
        ..Default::default()
    });
    x.step(Action::Enable {
        route: Route::Custom,
        origin: None,
    });
    x.step(Action::Dot(true));
    assert!(!x.chats && !x.posts);
    x.step(Action::HermesPosts(true));
    assert!(!x.posts && !x.io.lease_posts);
    x.step(Action::HermesChats(true));
    assert!(x.chats && !x.posts && !x.io.lease_posts);
    assert!(!x.prompts);
    x.step(Action::HermesPosts(true));
    assert!(x.posts && x.io.lease_posts && !x.prompts);
    x.step(Action::HermesPrompts(true));
    assert!(x.prompts && x.posts && x.io.lease_posts);
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesWake(true));
    assert!(x.wake && x.io.lease_wake);
    x.step(Action::HermesPrompts(false));
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesPrompts(true));
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesWake(true));
    x.step(Action::HermesPosts(false));
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesPosts(true));
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesWake(true));
    x.step(Action::HermesChats(false));
    assert!(!x.chats && !x.posts && !x.io.lease_chats && !x.io.lease_posts && x.prompts);
    assert!(!x.wake && !x.io.lease_wake);
    x.step(Action::HermesChats(true));
    assert!(x.chats && !x.posts && !x.io.lease_posts);
    x.step(Action::HermesPosts(true));
    assert!(x.posts && x.io.lease_posts);
    x.step(Action::Dot(false));
    assert!(!x.chats && !x.posts && !x.io.lease_posts);
    x.step(Action::Dot(true));
    assert!(!x.chats && !x.posts);
    x.step(Action::HermesChats(true));
    assert!(x.chats && !x.posts);
    x.step(Action::HermesPosts(true));
    assert!(x.posts && x.io.lease_posts);
    assert!(!x.prompts);
    x.step(Action::HermesPrompts(true));
    assert!(x.io.allowed);
    assert!(!x.allowed);
    x.step(Action::Permission(true));
    assert!(x.io.lease_chats && x.io.lease_posts && x.io.lease_prompts);
    x.step(Action::Permission(false));
    assert!(x.io.lease_chats && x.io.lease_posts && x.io.lease_prompts);
    x.step(Action::HermesPrompts(false));
    assert!(x.posts && x.io.lease_posts && !x.prompts && !x.io.lease_prompts);
    x.step(Action::HermesPrompts(true));
    x.step(Action::HermesPosts(false));
    assert!(!x.posts && !x.io.lease_posts && x.chats && x.io.lease_chats && x.prompts);
    x.step(Action::HermesPosts(true));
    assert!(x.posts && x.io.lease_posts);
    assert!(x.io.allowed);
    assert!(x.prompts);
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    assert!(!x.io.allowed && !x.prompts && !x.posts && !x.io.lease_posts);
}
#[test]
fn same_subscription_renewal_recovers_only_approved_directions() {
    let mut x = Host::new(Fake {
        auth: true,
        sub: true,
        saved: true,
        ..Default::default()
    });
    x.step(Action::Enable {
        route: Route::Custom,
        origin: None,
    });
    x.step(Action::Dot(true));
    x.step(Action::HermesChats(true));
    x.step(Action::HermesPosts(true));
    assert!(x.io.allowed && x.chats && x.posts && x.io.lease_posts);
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    assert!(!x.io.allowed && !x.chats && !x.posts && !x.io.lease_posts);
    x.io.sub = true;
    x.step(Action::CheckSubscription);
    assert!(
        x.io.allowed && x.dot && x.chats && x.posts && x.io.lease_posts && !x.prompts && !x.allowed
    );
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    x.io.binding_changed = true;
    x.io.sub = true;
    x.step(Action::CheckSubscription);
    assert!(!x.dot && !x.chats && !x.posts && !x.io.lease_posts && !x.io.allowed);
}

const CB: &str = "https://chatgpt.com/connector/oauth/a";
#[derive(Default)]
struct Fake {
    preferences: Option<Preferences>,
    policy: Option<&'static str>,
    fail: bool,
    remote_ready: bool,
    remote_seq: u64,
    remote_grants: Vec<dotway_cloud::AgentCredentialStatus>,
    lease_chats: bool,
    lease_posts: bool,
    lease_wake: bool,
    lease_prompts: bool,
    lease_files: bool,
    no_reader: bool,
    no_prompts: bool,
    ambiguous: bool,
    binding_changed: bool,
    active: bool,
    auth: bool,
    sub: bool,
    allowed: bool,
    saved: bool,
    review: bool,
    armed: bool,
}
impl Backend for Fake {
    fn preferences(&self) -> Option<&Preferences> {
        // Like Live, stop releases the opened identity, not the durable record.
        self.preferences.as_ref().filter(|_| self.active)
    }
    fn save_preferences(&mut self, value: Option<Preferences>) -> Result<(), Fault> {
        self.preferences = value;
        Ok(())
    }
    fn consent_key(&self) -> Option<String> {
        self.policy.map(String::from)
    }
    fn set_chats(&mut self, on: bool) {
        self.lease_chats = self.allowed && on;
    }
    fn set_posts(&mut self, on: bool) {
        self.lease_posts = self.allowed && on;
    }
    fn set_wake(&mut self, on: bool) {
        self.lease_wake = self.allowed && on;
    }
    fn set_files(&mut self, on: bool) {
        self.lease_files = on && self.allowed;
    }
    fn set_prompts(&mut self, on: bool) {
        self.lease_prompts = self.allowed && on;
    }
    fn reset(&mut self) -> Result<(), Fault> {
        Ok(())
    }
    fn renewal_binding(&self) -> Result<Option<String>, Fault> {
        if self.fail {
            return Err(STORAGE);
        }
        Ok((!self.ambiguous).then(|| self.binding_changed.to_string()))
    }
    fn chats_available(&self) -> Result<bool, Fault> {
        Ok(!self.no_reader)
    }
    fn prompts_available(&self) -> Result<bool, Fault> {
        Ok(!self.no_prompts)
    }
    fn enable(&mut self, _: Route, _: Option<String>) -> Result<Registration, Fault> {
        Ok(Registration {
            origin: "https://bridge.example.org".into(),
            id: "fixture".into(),
            callback: self.saved.then(|| CB.into()),
        })
    }
    fn review(&mut self, on: bool) {
        self.review = on;
        self.armed = false;
    }
    fn arm(&mut self) {
        self.armed = true;
    }
    fn replace_secret(&mut self) -> Result<(), Fault> {
        self.saved = false;
        Ok(())
    }
    fn start(&mut self, _: &str) -> Result<(), Fault> {
        self.saved = true;
        self.active = true;
        Ok(())
    }
    fn status(&mut self) -> Result<(bool, bool), Fault> {
        Ok((self.auth, self.sub))
    }
    fn permission(&mut self, on: bool) -> Result<(), Fault> {
        // Model a backend that replaces its lease on every access change.
        self.lease_chats = false;
        self.lease_posts = false;
        self.lease_wake = false;
        self.lease_prompts = false;
        self.lease_files = false;
        self.allowed = on;
        Ok(())
    }
    fn stop(&mut self) {
        self.armed = false;
        self.active = false;
        self.allowed = false;
        self.lease_chats = false;
        self.lease_posts = false;
        self.lease_wake = false;
        self.lease_prompts = false;
        self.lease_files = false;
        self.remote_grants.clear();
    }
    fn remote_available(&self) -> bool {
        self.remote_ready && self.allowed
    }
    fn issue_remote_grant(&mut self) -> Result<(String, Zeroizing<String>), Fault> {
        if !self.remote_available() {
            return Err(REMOTE_UNAVAILABLE);
        }
        self.remote_seq += 1;
        let id = format!("grant-{}", self.remote_seq);
        let token = Zeroizing::new(format!("{}.b{:042}", "a".repeat(64), self.remote_seq));
        self.remote_grants.push(dotway_cloud::AgentCredentialStatus {
            id: id.clone(),
            profile: "local".into(),
            session: id.clone(),
            confirmed: false,
        });
        Ok((id, token))
    }
    fn remote_grants(&self) -> Result<Vec<dotway_cloud::AgentCredentialStatus>, Fault> {
        Ok(self.remote_grants.clone())
    }
    fn revoke_remote_grant(&mut self, id: &str) -> Result<(), Fault> {
        let before = self.remote_grants.len();
        self.remote_grants.retain(|g| g.id != id);
        if self.remote_grants.len() == before {
            Err(REMOTE_UNAVAILABLE)
        } else {
            Ok(())
        }
    }
    fn revoke_all_remote_grants(&mut self) -> Result<(), Fault> {
        self.remote_grants.clear();
        Ok(())
    }
}

fn enable_saved() -> Action {
    Action::Enable {
        route: Route::Custom,
        origin: None,
    }
}

fn approved() -> Host<Fake> {
    let mut h = Host::new(Fake {
        saved: true,
        auth: true,
        sub: true,
        policy: Some("policy-a"),
        ..Default::default()
    });
    h.step(enable_saved());
    h.step(Action::Permission(true));
    h.step(Action::Dot(true));
    h
}

#[test]
fn restart_is_offline_and_installs_optional_consent_on_the_new_lease() {
    for (chats, posts, prompts) in [
        (false, false, false),
        (false, false, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ] {
        let mut h = approved();
        h.step(Action::HermesChats(chats));
        h.step(Action::HermesPosts(posts));
        h.step(Action::HermesPrompts(prompts));
        h.step(Action::HermesWake(true));
        assert_eq!(h.io.lease_wake, chats && posts && prompts);
        h.step(Action::Quit);
        let mut h = Host::new(h.io);
        assert!(!h.io.active && !h.io.allowed);
        assert!(matches!(h.step(enable_saved()), ViewState::AgentsActive));
        assert!(h.dot && h.allowed);
        assert_eq!(
            (h.io.lease_chats, h.io.lease_posts, h.io.lease_prompts),
            (chats, posts, prompts)
        );
        assert_eq!(h.io.lease_wake, chats && posts && prompts);
    }
}

#[test]
fn sharing_is_opt_in_and_bound_to_the_active_agent_scope() {
    let mut h = approved();
    assert!(!h.files && !h.io.lease_files);
    h.step(Action::Files(true));
    h.step(Action::Dot(false));
    assert!(h.io.lease_files && !h.prompts && h.allowed);
    h.step(Action::Quit);
    assert!(!h.io.lease_files);
    let mut h = Host::new(h.io);
    h.step(enable_saved());
    assert!(h.files && h.io.lease_files);
    h.step(Action::Permission(false));
    h.step(Action::Dot(true));
    assert!(!h.files && !h.io.lease_files);
    h.step(Action::Files(true));
    assert!(h.io.lease_files);
    h.step(Action::Files(false));
    assert!(!h.io.lease_files && h.dot);
    h.step(Action::Files(true));
    h.io.binding_changed = true;
    h.step(Action::CheckSubscription);
    assert!(!h.files && !h.io.lease_files);
}

fn approved_wake() -> Host<Fake> {
    let mut h = approved();
    h.step(Action::HermesChats(true));
    h.step(Action::HermesPosts(true));
    h.step(Action::HermesPrompts(true));
    h.step(Action::HermesWake(true));
    assert!(h.wake && h.io.lease_wake);
    h
}

#[test]
fn reader_gap_on_restart_preserves_prompts_and_recovers_approved_wake() {
    let mut h = approved_wake();
    h.step(Action::Quit);
    h.io.no_reader = true;
    h.step(enable_saved());
    assert!(h.dot && h.io.lease_prompts && !h.io.lease_chats && !h.io.lease_posts);
    assert!(!h.wake && !h.io.lease_wake);
    h.step(Action::Permission(false));
    assert!(!h.allowed && h.io.lease_prompts && !h.io.lease_wake);
    assert!(h.io.preferences.as_ref().unwrap().choices.wake);
    h.io.no_reader = false;
    h.step(Action::CheckSubscription);
    assert!(!h.allowed && h.io.lease_chats && h.io.lease_posts && h.io.lease_prompts);
    assert!(h.wake && h.io.lease_wake);
}

#[test]
fn prompt_gap_across_renewal_recovers_wake_only_for_the_same_scope() {
    for changed in [false, true] {
        let mut h = approved_wake();
        h.io.no_prompts = true;
        h.step(Action::CheckSubscription);
        assert!(h.io.lease_posts && !h.io.lease_prompts && !h.io.lease_wake);
        h.io.sub = false;
        h.step(Action::CheckSubscription);
        assert!(!h.io.allowed && !h.io.lease_wake);
        h.io.binding_changed = changed;
        h.io.sub = true;
        h.step(Action::CheckSubscription);
        assert!(!h.wake && !h.io.lease_wake);
        h.io.no_prompts = false;
        h.io.binding_changed = false;
        h.step(Action::CheckSubscription);
        assert_eq!(h.io.lease_prompts, !changed);
        assert_eq!(h.wake, !changed);
        assert_eq!(h.io.lease_wake, !changed);
    }
}

#[test]
fn revoking_wake_or_a_prerequisite_during_a_gap_survives_recovery() {
    for revoke in [
        Action::HermesWake(false),
        Action::HermesPrompts(false),
        Action::HermesPosts(false),
        Action::HermesChats(false),
        Action::Dot(false),
    ] {
        let mut h = approved_wake();
        h.io.no_reader = true;
        h.step(Action::CheckSubscription);
        h.step(revoke);
        h.io.no_reader = false;
        h.step(Action::CheckSubscription);
        assert!(!h.wake && !h.io.lease_wake);
        h.step(Action::Dot(true));
        h.step(Action::HermesChats(true));
        h.step(Action::HermesPosts(true));
        h.step(Action::HermesPrompts(true));
        assert!(h.io.lease_posts && h.io.lease_prompts && !h.io.lease_wake);
    }
}

#[test]
fn wake_requested_while_not_ready_is_not_a_deferred_grant() {
    let mut h = approved_wake();
    h.step(Action::HermesWake(false));
    h.io.no_prompts = true;
    h.step(Action::HermesWake(true));
    assert!(!h.wake && !h.io.lease_wake);
    h.step(Action::Quit);
    h.io.no_prompts = false;
    h.step(enable_saved());
    assert!(h.io.lease_posts && h.io.lease_prompts && !h.io.lease_wake);
}

#[test]
fn transient_lookup_error_stops_but_does_not_forget() {
    let mut h = approved();
    h.step(Action::Permission(false));
    h.step(Action::HermesPrompts(true));
    h.io.fail = true;
    assert!(matches!(
        h.step(Action::CheckSubscription),
        ViewState::Problem(_)
    ));
    assert!(!h.io.allowed && !h.io.active);
    h.io.fail = false;
    h.step(Action::Retry);
    h.step(enable_saved());
    assert!(h.dot && !h.allowed && h.io.lease_prompts && !h.io.lease_chats);
}

#[test]
fn scope_changes_require_review_even_if_the_old_scope_returns() {
    for action in [Action::StartOver, Action::Reset] {
        let mut h = approved();
        h.step(action);
        h.step(enable_saved());
        assert!(!h.io.allowed && h.io.preferences.is_none());
    }
    for change in 0..6 {
        let mut h = approved();
        h.step(Action::Quit);
        match change {
            0 => h.io.auth = false,
            1 => h.io.binding_changed = true,
            2 => h.io.policy = Some("policy-b"),
            3 => h.io.policy = None,
            4 => h.io.ambiguous = true,
            _ => h.io.preferences.as_mut().unwrap().scope.id = "another".into(),
        }
        h.step(enable_saved());
        assert!(!h.io.allowed);
        let saved =
            h.io.preferences
                .as_ref()
                .expect("remember choices without a grant");
        assert!(saved.scope.policy.is_none() && saved.choices.local && saved.choices.dot);
        h.step(Action::Quit);
        h.io.auth = true;
        h.io.binding_changed = false;
        h.io.ambiguous = false;
        h.io.policy = Some("policy-a");
        h.step(enable_saved());
        assert!(!h.io.allowed);
    }
}

#[test]
fn opt_out_survives_a_failed_poll_without_erasing_other_choices() {
    let mut h = approved();
    h.step(Action::HermesChats(true));
    h.step(Action::HermesPosts(true));
    h.step(Action::HermesPrompts(true));
    h.io.fail = true;
    h.step(Action::HermesPosts(false));
    h.io.fail = false;
    h.step(enable_saved());
    assert!(h.allowed && h.dot && h.io.lease_prompts && h.io.lease_chats && !h.io.lease_posts);

    h.step(Action::HermesPosts(true));
    assert!(h.io.lease_posts);
    h.io.fail = true;
    h.step(Action::HermesChats(false));
    h.io.fail = false;
    h.step(enable_saved());
    assert!(h.allowed && h.dot && h.io.lease_prompts && !h.io.lease_chats && !h.io.lease_posts);
}

#[test]
fn policy_auth_and_retry_keep_saved_tools_without_restoring_access() {
    for change in 0..3 {
        let mut h = approved_wake();
        h.step(Action::Files(false));
        h.step(Action::HermesPrompts(false));
        match change {
            0 => h.io.auth = false,
            1 => h.io.policy = Some("policy-b"),
            _ => {
                h.step(Action::Retry);
            }
        }
        if change != 2 {
            h.step(Action::CheckSubscription);
        }
        h.step(Action::Quit);
        let mut h = Host::new(h.io);
        h.io.auth = true;
        h.step(enable_saved());
        assert!(!h.allowed && !h.dot);
        let selection = h.io.preferences.as_ref().unwrap().choices.selection();
        assert!(selection.sessions && selection.chats && !selection.files && !selection.tasks);
        h.step(Action::Connect(selection));
        assert!(h.allowed && h.dot && h.chats && !h.files && !h.prompts);
        h.step(Action::Quit);
        h.step(enable_saved());
        assert!(h.allowed && h.dot && !h.files && !h.prompts);
    }
}

#[test]
fn reconnect_after_disabling_every_tool_stays_messaging_only() {
    let mut h = approved_wake();
    h.step(Action::Dot(false));
    h.step(Action::Files(false));
    h.step(Action::Permission(false));
    h.step(Action::Quit);
    let mut h = Host::new(h.io);
    h.step(enable_saved());
    assert!(!h.allowed && !h.dot);
    assert!(
        h.io.preferences.is_some(),
        "remember all-off, not fresh setup"
    );
    h.step(Action::Connect(crate::Access::default()));
    assert!(h.allowed && !h.dot && !h.files && !h.chats && !h.posts && !h.prompts && !h.wake);
}

#[test]
fn subscription_gap_opt_out_keeps_unrelated_choices() {
    let mut h = approved_wake();
    h.io.sub = false;
    h.step(Action::CheckSubscription);
    h.step(Action::HermesWake(false));
    assert!(!h.io.allowed && !h.io.lease_wake);
    h.io.sub = true;
    h.step(Action::CheckSubscription);
    assert!(h.allowed && h.dot && h.chats && h.posts && h.prompts && !h.wake);
}

#[test]
fn temporary_pause_keeps_choices_and_does_not_keep_access() {
    let mut h = approved_wake();
    h.step(Action::Files(true));
    h.step(Action::HermesWake(false));
    h.step(Action::Pause);
    assert!(!h.allowed && !h.io.active && !h.dot);
    h.step(enable_saved());
    assert!(h.allowed && h.dot && h.files && h.chats && h.posts && h.prompts && !h.wake);
}

#[test]
fn connect_defaults_and_manual_opt_out_survive_restart() {
    let mut h = Host::new(Fake {
        saved: true,
        auth: true,
        sub: true,
        policy: Some("a"),
        ..Default::default()
    });
    h.step(enable_saved());
    assert!(!h.allowed && !h.dot);
    h.step(Action::Connect(crate::Access::default()));
    assert!(h.allowed && h.dot && h.files && h.chats && h.posts && h.prompts && h.wake);
    h.step(Action::Files(false));
    h.step(Action::HermesPrompts(false));
    h.step(Action::Quit);
    let mut h = Host::new(h.io);
    h.step(enable_saved());
    assert!(h.allowed && h.dot && !h.files && h.chats && h.posts && !h.prompts && !h.wake);
    h.step(Action::Permission(false));
    h.step(Action::Connect(crate::Access::default()));
    assert!(h.allowed && h.dot && !h.files && !h.prompts && !h.wake);
}

#[test]
fn renewal_gap_on_enable_waits_for_the_same_subscription() {
    for changed in [false, true] {
        let mut h = approved();
        h.step(Action::HermesChats(true));
        h.step(Action::HermesPosts(true));
        h.step(Action::Quit);
        h.io.sub = false;
        h.step(enable_saved());
        h.step(Action::CheckSubscription);
        assert!(!h.io.allowed && !h.io.lease_chats && !h.io.lease_posts);
        h.io.binding_changed = changed;
        h.io.sub = true;
        h.step(Action::CheckSubscription);
        assert_eq!(h.io.allowed, !changed);
        assert_eq!(h.io.lease_chats, !changed);
        assert_eq!(h.io.lease_posts, !changed);
        assert!(!h.io.lease_prompts);
    }
}

#[test]
fn live_policy_change_revokes_and_unkeyed_grants_are_session_only() {
    let mut h = approved();
    h.io.policy = None;
    h.step(Action::CheckSubscription);
    assert!(!h.io.allowed && h.io.preferences.as_ref().unwrap().scope.policy.is_none());
    h.io.preferences = None;
    h.step(Action::Dot(true));
    assert!(h.dot);
    h.step(Action::Quit);
    h.step(enable_saved());
    assert!(!h.dot);
}

#[test]
fn one_shot_admission_is_disarmed_after_use() {
    let gate = Gate {
        armed: AtomicBool::new(false),
        cancel: Arc::default(),
    };
    let request = || Approval {
        client_id: "fixture".into(),
        callback: CB.into(),
        scopes: "events:read".into(),
    };
    gate.arm();
    assert!(gate.ask(request(), |p| p.answer.send(true).unwrap()));
    assert!(!gate.ask(request(), |_| panic!("unexpected replay")));
}
#[test]
fn stale_or_cancelled_prompt_cannot_grant() {
    let gate = Gate {
        armed: AtomicBool::new(false),
        cancel: Arc::default(),
    };
    let approval = || Approval {
        client_id: "fixture".into(),
        callback: CB.into(),
        scopes: "events:read".into(),
    };
    assert!(!gate.ask(approval(), |_| panic!("expired")));
    gate.arm();
    assert!(!gate.ask(approval(), |p| {
        gate.cancel.store(true, SeqCst);
        p.answer.send(true).unwrap()
    }));
}

#[test]
fn route_checks_fail_closed() {
    for bad in [
        "",
        "null",
        r#"{"Web":{"other":{}}}"#,
        r#"{"TCP":{"443":{}}}"#,
    ] {
        assert!(!unused(bad));
    }
    assert!(unused("{}"));
    assert_eq!(
        quick_url("INF https://abc-123.trycloudflare.com  |").as_deref(),
        Some("https://abc-123.trycloudflare.com")
    );
    assert!(quick_url("https://abc.trycloudflare.com.attacker.org").is_none());
}

#[test]
fn reset_invalidates_old_lease_before_worker_receives_it() {
    let mut service = Service::default();
    let old = service.cancel.clone();
    let (tx, rx) = mpsc::channel();
    service.tx = Some(tx);
    service.dispatch(Action::Reset);
    assert!(old.load(SeqCst));
    let (action, current) = rx.recv().unwrap();
    assert_eq!(action, Action::Reset);
    assert!(!current.load(SeqCst));
    assert!(!Arc::ptr_eq(&old, &current));
}

#[test]
fn remote_grant_requires_authorized_local_and_available_route() {
    let mut h = Host::new(Fake::default());
    assert!(!h.remote_available());
    assert!(h.issue_remote_grant().is_err());

    let mut h = Host::new(Fake {
        saved: true,
        auth: true,
        sub: true,
        remote_ready: true,
        ..Default::default()
    });
    h.step(enable_saved());
    assert!(!h.allowed);
    assert!(!h.remote_available());
    assert!(h.issue_remote_grant().is_err());

    h.step(Action::Permission(true));
    assert!(h.remote_available());
    let (id1, tok1) = h.issue_remote_grant().unwrap();
    let (id2, tok2) = h.issue_remote_grant().unwrap();
    assert_ne!(id1, id2);
    assert_ne!(tok1.as_str(), tok2.as_str());
    assert!(!tok1.starts_with("Bearer "));
    assert_eq!(h.remote_grants().unwrap().len(), 2);

    h.io.remote_ready = false;
    assert!(!h.remote_available());
    assert!(h.issue_remote_grant().is_err());
    // Revocation still succeeds when issuing is unavailable.
    h.revoke_remote_grant(&id1).unwrap();
    assert_eq!(h.remote_grants().unwrap().len(), 1);
    assert_eq!(h.remote_grants().unwrap()[0].id, id2);
    h.revoke_all_remote_grants().unwrap();
    assert!(h.remote_grants().unwrap().is_empty());
}

#[test]
fn cancel_remote_attempt_fences_prior_attempts_without_blocking_next() {
    let mut service = Service::default();
    service.dispatch(Action::CancelRemoteAgent { attempt: 1 });
    assert_eq!(service.remote_min_attempt.load(SeqCst), 2);
    service.dispatch(Action::CancelRemoteAgent { attempt: 0 });
    assert_eq!(service.remote_min_attempt.load(SeqCst), 2);
    service.remote_tokens
        .lock()
        .unwrap()
        .insert("g1".into(), Zeroizing::new("secret-token".into()));
    assert!(service.remote_token("g1").is_some());
    service.dispatch(Action::Retry);
    assert!(service.remote_tokens.lock().unwrap().is_empty());
}

#[test]
fn remote_actions_debug_never_contains_bearer_tokens() {
    for action in [
        Action::IssueRemoteAgent { attempt: 7 },
        Action::CancelRemoteAgent { attempt: 7 },
        Action::RevokeRemoteAgent {
            id: "opaque-grant-id".into(),
        },
        Action::RevokeAllRemoteAgents,
    ] {
        let rendered = format!("{action:?}");
        assert!(!rendered.contains("Bearer "));
    }
}
