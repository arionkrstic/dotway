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
    assert!(!x.chats);
    x.step(Action::HermesChats(true));
    assert!(x.chats);
    assert!(!x.prompts);
    x.step(Action::HermesPrompts(true));
    assert!(x.prompts);
    x.step(Action::Dot(false));
    assert!(!x.chats);
    x.step(Action::Dot(true));
    assert!(!x.chats);
    x.step(Action::HermesChats(true));
    assert!(x.chats);
    assert!(!x.prompts);
    x.step(Action::HermesPrompts(true));
    assert!(x.io.allowed);
    assert!(!x.allowed);
    x.step(Action::Permission(true));
    x.step(Action::Permission(false));
    assert!(x.io.allowed);
    assert!(x.prompts);
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    assert!(!x.io.allowed && !x.prompts);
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
    assert!(x.io.allowed && x.chats);
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    assert!(!x.io.allowed && !x.chats);
    x.io.sub = true;
    x.step(Action::CheckSubscription);
    assert!(x.io.allowed && x.dot && x.chats && !x.prompts && !x.allowed);
    x.io.sub = false;
    x.step(Action::CheckSubscription);
    x.io.binding_changed = true;
    x.io.sub = true;
    x.step(Action::CheckSubscription);
    assert!(!x.dot && !x.chats && !x.io.allowed);
}

const CB: &str = "https://chatgpt.com/connector/oauth/a";
#[derive(Default)]
struct Fake {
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
    fn renewal_binding(&self) -> Option<String> {
        Some(self.binding_changed.to_string())
    }
    fn prompts_available(&self) -> bool {
        true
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
        self.allowed = on;
        Ok(())
    }
    fn stop(&mut self) {
        self.armed = false;
        self.active = false;
        self.allowed = false
    }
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
