use super::*;
use rune::{
    Align, Cx, El, ScrollSpec, Spring, TextStyle, Transition, col, el, row, text, text_input,
    tok::{self, Theme, type_},
};

#[test]
fn past_delivery_cannot_complete_a_reconnect() {
    let mut s = Desktop::default();
    s.apply(ViewState::AgentsActive);
    s.finished = true;
    s.health.stage = 4;
    s.health.completed = 3;
    assert!(!delivered(&s));
}

#[test]
fn only_confirmed_delivery_can_finish() {
    fn find<'a>(node: &'a El, key: &str) -> Option<&'a El> {
        if node.key_ref() == Some(key) {
            return Some(node);
        }
        node.children.iter().find_map(|child| find(child, key))
    }
    let style = Style {
        t: tok::theme(false),
        spring: Spring::NONE,
    };
    let mut s = Desktop::default();
    s.apply(ViewState::AgentsActive);
    s.first_request = Some("current".into());
    s.first_confirmed = true;
    for stage in 0..=4 {
        for failed in [false, true] {
            s.health.stage = stage;
            s.health.failed = failed;
            let done = stage == 4 && !failed;
            let page = style.content(&s);
            assert_eq!(find(&page, "delivery-success").is_some(), done);
            assert_eq!(find(&page, "finish").is_some(), done);
            assert_eq!(find(&page, "copy-agent").is_none(), done);
            if done {
                assert!(find(&page, "finish").unwrap().cold.focus.enabled);
            }
            for i in 0..4 {
                let row = find(&page, &format!("stage-{i}")).unwrap();
                assert_eq!(
                    find(row, "confirmed").is_some(),
                    i < stage && (i < 3 || done)
                );
            }
        }
    }
    s.health.failed = false;
    s.state = ViewState::Subscribed;
    assert!(!delivered(&s));
}

#[test]
fn delivery_keeps_milestones_mounted_through_success() {
    let mut s = Desktop::default();
    s.apply(ViewState::AgentsActive);
    s.first_request = Some("current".into());
    s.first_confirmed = true;
    for spring in [Spring::NONE, Spring::new(0.10, 0.)] {
        let style = Style {
            t: tok::theme(false),
            spring,
        };
        for stage in 0..=4 {
            s.health.stage = stage;
            let page = style.page(&s);
            assert_eq!(page.key_ref(), Some("delivery"));
            let header = if stage == 4 {
                "delivery-success"
            } else {
                "delivery-test"
            };
            assert_eq!(page.children[0].key_ref(), Some(header));
            let stages = &page.children[1];
            assert_eq!(stages.key_ref(), Some("milestones"));
            assert_eq!(stages.children.len(), 4);
            for (i, row) in stages.children.iter().enumerate() {
                assert_eq!(row.key_ref(), Some(format!("stage-{i}").as_str()));
                let mark = if i < usize::from(stage) {
                    "confirmed"
                } else {
                    "pending"
                };
                assert_eq!(row.children[0].key_ref(), Some(mark));
                assert_eq!(row.children[1].key_ref(), Some("label"));
            }
        }
    }
}

#[test]
fn typing_and_notices_do_not_restart_page_motion() {
    let style = Style {
        t: tok::theme(false),
        spring: Spring::NONE,
    };
    let mut s = Desktop::default();
    s.apply(ViewState::Setup);
    s.model.select(Route::Custom);
    let before = style.page(&s);
    s.model.origin = "https://bridge.example.org".into();
    s.notice = "Check the address.";
    let after = style.page(&s);
    assert!(before.key_ref().is_some());
    assert_eq!(before.key_ref(), after.key_ref());
    s.apply(ViewState::Checking);
    assert_ne!(after.key_ref(), style.page(&s).key_ref());
}

pub(crate) fn delivered(s: &Desktop) -> bool {
    matches!(s.state, ViewState::AgentsActive)
        && s.first_request.is_some()
        && s.first_confirmed
        && s.health.stage == 4
        && !s.health.failed
}

pub(super) struct Style {
    pub(super) t: Theme,
    pub(super) spring: Spring,
}

impl Style {
    // Key only the changing subtree. Never remount a focused input on each keystroke.
    fn enter(&self, node: El, effect: Transition, spring: Spring) -> El {
        if self.spring == Spring::NONE {
            node.transition(Transition::none())
        } else {
            node.transition(Transition::asymmetric(effect, Transition::identity()))
                .transition_motion(spring, Spring::NONE)
        }
    }

    pub(super) fn checkmark(&self, size: f32) -> El {
        self.enter(
            row()
                .key("confirmed")
                .size(size, size)
                .center()
                .radius(size / 2.)
                .fill(self.t.text)
                .child(
                    text("✓")
                        .font(TextStyle::new(size * 0.63, 600.))
                        .color(self.t.bg),
                ),
            Transition::scale(0.76).combined(Transition::opacity()),
            Spring::new(0.32, 0.12),
        )
    }

    pub(super) fn button(
        &self,
        key: &'static str,
        label: &'static str,
        primary: bool,
        enabled: bool,
        press: impl Fn(&mut Desktop) + 'static,
    ) -> El {
        let t = self.t;
        let mut b = row()
            .key(key)
            .role("button")
            .label(label)
            .focusable(enabled)
            .press_on_return()
            .disabled(!enabled)
            .focus_ring(2., 2., t.indicator)
            .radius(6.)
            .px(12.)
            .h(36.)
            .center()
            .motion(self.spring)
            .fill(if primary && enabled { t.text } else { t.bg })
            .child(
                text(label)
                    .font(type_::TITLE)
                    .color(if !enabled || !primary {
                        t.text_secondary
                    } else if primary {
                        t.bg
                    } else {
                        t.text
                    }),
            );
        if enabled {
            b = b
                .cursor(rune::Cursor::Pointer)
                .hover(if primary { t.text_secondary } else { t.hover })
                .press(if primary { t.indicator } else { t.press })
                .on_press(press);
        }
        b
    }
    pub(super) fn heading(&self, title: &str) -> El {
        text(title.to_owned())
            .font(TextStyle::new(20., 600.).lh(26.))
            .w_full()
            .align(Align::Center)
            .color(self.t.text)
            .wrap()
    }
    pub(super) fn info(&self, copy: &str) -> El {
        text(copy.to_owned())
            .font(type_::BODY.lh(19.))
            .w_full()
            .align(Align::Center)
            .color(self.t.text_secondary)
            .wrap()
    }
    pub(super) fn input(&self, label: &'static str, field: El) -> El {
        col()
            .gap(6.)
            .child(text(label).font(type_::TITLE).color(self.t.text))
            .child(
                row()
                    .h(36.)
                    .px(10.)
                    .center_y()
                    .radius(6.)
                    .fill(self.t.card)
                    .border(1., self.t.control_off)
                    .child(
                        field
                            .label(label)
                            .single_line()
                            .min_w(0.)
                            .grow(1.)
                            .color(self.t.text)
                            .focus_ring(2., 2., self.t.indicator),
                    ),
            )
    }
    pub(super) fn link(
        &self,
        key: &'static str,
        label: &'static str,
        url: &'static str,
        primary: bool,
    ) -> El {
        self.button(key, label, primary, true, move |s| {
            if !rune::is_headless() && open::that(url).is_err() {
                s.notice = url;
            }
        })
    }
    fn registration_button(&self, mut button: El, label: &'static str) -> El {
        button.children.clear();
        button
            .fill(rune::Color::WHITE)
            .border(1., self.t.control_off)
            .hover(rune::hex("#ededed").unwrap())
            .press(rune::hex("#d6d6d6").unwrap())
            .child(
                text(label)
                    .key("registration-label")
                    .font(type_::TITLE)
                    .color(rune::Color::BLACK),
            )
    }
    fn plugins(&self) -> El {
        static EXTERNAL: rune::Icon = rune::Icon {
            name: "dotway-external-link",
            view: 20.,
            body: r#"<path d="M9 4H4a1 1 0 0 0-1 1v11a1 1 0 0 0 1 1h11a1 1 0 0 0 1-1v-5M12 3h5v5M17 3l-9 9" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>"#,
        };
        const LABEL: &str = "Open ChatGPT plugins";
        self.registration_button(self.link("plugins", LABEL, PLUGINS, true), LABEL)
            .gap(7.)
            .child(
                rune::icon(&EXTERNAL, 16.)
                    .key("plugins-external")
                    .color(rune::Color::BLACK),
            )
    }
    fn guide(&self, primary: bool) -> El {
        self.link(
            "guide",
            "Open Funnel guide",
            "https://tailscale.com/docs/features/tailscale-funnel",
            primary,
        )
    }
    fn setup(&self, s: &Desktop) -> El {
        let t = self.t;
        let mut routes = col().gap(4.);
        for (route, key, name) in [
            #[cfg(feature = "relay")]
            (Route::Relay, "relay", "Dot Way relay"),
            (Route::Tailscale, "tailscale", "Tailscale Funnel"),
            (Route::Cloudflare, "cloudflare", "Cloudflare Tunnel"),
            (Route::Custom, "custom", "Custom HTTPS"),
        ] {
            #[cfg(feature = "relay")]
            if route == Route::Relay {
                continue;
            }
            let selected = s.model.route == route;
            let item = row()
                .key(key)
                .label(name)
                .role("radio")
                .cursor(rune::Cursor::Pointer)
                .checked(selected)
                .press_on_return()
                .focusable(true)
                .focus_ring(2., 2., t.indicator)
                .h(44.)
                .px(12.)
                .center_y()
                .gap(10.)
                .radius(8.)
                .fill(if selected { t.control_off } else { t.card })
                .hover(t.hover)
                .press(t.press)
                .motion(self.spring)
                .on_press(move |s: &mut Desktop| {
                    s.notice = "";
                    s.model.select(route)
                })
                .child(el().size(16., 16.).radius(8.).border(
                    if selected { 5. } else { 1. },
                    if selected { t.text } else { t.indicator },
                ))
                .child(text(name).font(type_::BODY).color(t.text).grow(1.));
            routes = routes.child(item);
        }
        let mut body = col().gap(16.).child(self.heading(
            if s.model.route == Route::default() && cfg!(feature = "relay") {
                "Pair Dot Way"
            } else {
                "Advanced"
            },
        ));
        if !cfg!(feature = "relay") || s.model.route != Route::default() {
            body = body.child(routes);
        }
        if s.model.route == Route::Custom {
            let address = self.input(
                "Public HTTPS address",
                text_input(&s.address, type_::BODY)
                    .key("origin")
                    .on_edit(|s: &mut Desktop| &mut s.address)
                    .on_input_change(|s: &mut Desktop, _| {
                        s.model.origin = s.address.text.to_string();
                    }),
            );
            let error = if !s.model.origin.is_empty() && origin(&s.model.origin).is_none() {
                "Enter an HTTPS address without a path."
            } else {
                ""
            };
            body = body.child(
                address
                    .key("custom-address")
                    .child(self.info(error).min_h(19.)),
            );
        }
        use host::Prep::*;
        if !s.notice.is_empty() {
            body = body.child(self.info(s.notice));
        }
        let action = match s.model.route {
            #[cfg(feature = "relay")]
            Route::Relay => {
                body = body.child(self.info("Connect your local agents to Dot in ChatGPT."));
                if s.legacy_relay {
                    body=body.child(self.info("The relay address changed. Start pairing, then create a new ChatGPT plugin with the new address, Client ID and Client secret."));
                }
                "Start pairing"
            }
            Route::Tailscale => {
                let dns = "https://login.tailscale.com/admin/dns";
                let download = "https://tailscale.com/download";
                let check = || {
                    self.button(
                        "check-funnel",
                        if s.prep == Checking {
                            "Checking Tailscale Funnel…"
                        } else {
                            "Check Tailscale Funnel"
                        },
                        true,
                        s.prep != Checking,
                        Desktop::check_funnel,
                    )
                };
                let help = match s.prep {
                    Idle | Checking => return body.child(check()),
                    Install => Some((
                        "Install Tailscale on this computer, then open it and sign in.",
                        "Download Tailscale",
                        download,
                    )),
                    Login => Some((
                        "Open Tailscale on this computer. Choose Log in, finish in your browser and turn on the connection.",
                        "Open sign-in guide",
                        "https://tailscale.com/docs/install",
                    )),
                    Dns => Some((
                        "In the DNS settings, turn on MagicDNS. Under HTTPS Certificates, select Enable HTTPS. Ask your network admin if these controls are unavailable.",
                        "Open Tailscale DNS",
                        dns,
                    )),
                    Https => Some((
                        "Under HTTPS Certificates, select Enable HTTPS and confirm. Your device name will appear in public certificate records.",
                        "Open Tailscale DNS",
                        dns,
                    )),
                    Permission => Some((
                        "Ask your Tailscale admin to allow Funnel on port 443 for this device. The guide explains the Funnel permission under nodeAttrs.",
                        "Open Funnel guide",
                        "https://tailscale.com/docs/features/tailscale-funnel",
                    )),
                    Conflict => Some((
                        "Tailscale is already serving another connection. Leave it running and select Cloudflare Tunnel above, or review your Serve settings.",
                        "Open Serve guide",
                        "https://tailscale.com/docs/features/tailscale-serve",
                    )),
                    Unknown => Some((
                        "Open Tailscale and check that it’s connected. If you just installed it, reopen Dot Way so it can find Tailscale.",
                        "Open Tailscale guide",
                        "https://tailscale.com/docs/install",
                    )),
                    Ready => None,
                };
                if let Some((steps, label, url)) = help {
                    return body
                        .child(self.info(steps))
                        .child(check())
                        .child(self.link("fix", label, url, false));
                }
                body = body.child(self.info(
                    "Tailscale is ready. Start Funnel to verify your public plugin address.",
                ));
                "Start Tailscale Funnel"
            }
            Route::Cloudflare => {
                if !s.cloud_installed {
                    return body.child(self.info("Install cloudflared, then exit Dot Way from the tray and reopen it.")).child(self.link("cloud-help","Download cloudflared","https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/",true));
                }
                body=body.child(self.info("Each new tunnel creates a public address. Update the plugin address in ChatGPT after each restart."));
                "Start Cloudflare Tunnel"
            }
            Route::Custom => {
                body=body.child(self.info("Forward all paths to http://127.0.0.1:39481. Enter your public domain without a path."));
                "Verify HTTPS address"
            }
        };
        body.child(self.info("You’ll get a public link to add to ChatGPT. Your agents stay private until you allow access."))
            .child(self.button("enable", action,true,s.model.request().is_some(),|s|{if let Some(action)=s.model.request(){s.send(action);}}))
    }

    fn footer(&self, s: &Desktop) -> Option<El> {
        use ViewState::*;
        if s.settings || delivered(s) {
            return None;
        }
        let bar = row().key("footer").w_full().padding(12.).gap(6.);
        let item = |b: El| b.flex_basis(0.).grow(1.).px(2.);
        if let Some(prompt) = &s.prompt {
            let id = prompt.id;
            let decide = move |allow| {
                move |s: &mut Desktop| {
                    if s.prompt.as_ref().is_some_and(|p| p.id == id)
                        && let Some(prompt) = s.prompt.take()
                    {
                        if prompt.answer.send(allow).is_ok() && allow {
                            s.apply(ViewState::CompletingSignIn);
                        } else {
                            s.apply(ViewState::AwaitOAuth);
                        }
                    }
                }
            };
            return Some(
                bar.child(item(self.button(
                    "deny",
                    "Deny access",
                    false,
                    true,
                    decide(false),
                )))
                .child(item(self.button(
                    "approve",
                    "Allow access",
                    true,
                    true,
                    decide(true),
                ))),
            );
        }
        match s.state {
            #[cfg(feature = "relay")]
            Setup if s.model.route == Route::Relay => Some(
                bar.center().child(
                    self.button("advanced", "Advanced", false, true, |s| {
                        s.model.select(Route::Tailscale)
                    })
                    .w(110.),
                ),
            ),
            #[cfg(feature = "relay")]
            Checking if s.starting && s.model.route == Route::Relay => Some(bar.child(item(
                self.button("cancel", "Cancel", false, true, |s| s.send(Action::Retry)),
            ))),
            CompletingSignIn => {
                Some(bar.child(item(
                    self.button("cancel", "Cancel", false, true, |s| s.send(Action::Retry)),
                )))
            }
            Pairing | AwaitOAuth => Some(bar.child(item(self.button(
                "restart",
                "Start over",
                false,
                true,
                |s| s.confirm_restart = true,
            )))),
            AwaitSubscription | Subscribed | CloudOnly | AgentsActive | Expired => {
                let mut bar = bar;
                if !matches!(s.state, Expired) {
                    bar = bar.child(item(self.button(
                        "settings",
                        "Settings",
                        false,
                        true,
                        |s| s.open_settings(),
                    )));
                }
                Some(bar.child(item(
                    self.button("stop", "Disconnect", false, true, |s| s.send(Action::Retry)),
                )))
            }
            _ => None,
        }
    }
    fn detail(&self, label: &str, value: &str) -> El {
        let mut group = col().gap(3.).child(
            text(label.to_owned())
                .font(type_::TITLE)
                .color(self.t.text)
                .align(Align::Center)
                .w_full(),
        );
        let chars = value.chars().collect::<Vec<_>>();
        let lines = chars.len().div_ceil(34).max(1);
        for part in chars.chunks(chars.len().div_ceil(lines).max(1)) {
            group = group.child(self.info(&part.iter().collect::<String>()));
        }
        group
    }
    fn registration(&self, s: &Desktop, p: &Plugin, expected: &str) -> El {
        let t = self.t;
        let review = !expected.is_empty();
        let mut fields = col().gap(4.);
        for (i, (label, value)) in p.fields().into_iter().enumerate() {
            if i == 2 {
                continue;
            }
            if i == 3 {
                fields = fields.child(
                    el().key("connection-divider")
                        .h(1.)
                        .w_full()
                        .fill(t.control_off),
                );
                fields = fields.child(self.info(
                    "Choose OAuth, then open Advanced OAuth settings and paste these two values.",
                ));
            }
            fields = fields.child(
                row()
                    .key(format!("field-{i}"))
                    .role("button")
                    .label(format!("Copy {label}"))
                    .cursor(rune::Cursor::Pointer)
                    .press_on_return()
                    .focusable(true)
                    .focus_ring(2., 2., t.indicator)
                    .radius(6.)
                    .fill(t.card)
                    .px(12.)
                    .h(46.)
                    .center_y()
                    .gap(8.)
                    .hover(t.hover)
                    .press(t.press)
                    .motion(self.spring)
                    .on_press(move |s: &mut Desktop| s.copy(i))
                    .child(
                        col()
                            .grow(1.)
                            .min_w(0.)
                            .gap(2.)
                            .child(text(label).font(type_::LABEL).color(t.text_secondary))
                            .child(
                                text(value.to_owned())
                                    .font(type_::BODY)
                                    .color(t.text)
                                    .truncate(),
                            ),
                    )
                    .child(text("Copy").font(type_::TITLE).color(t.text)),
            );
        }
        fields = fields.child(
            el().key("secret-divider")
                .h(1.)
                .w_full()
                .fill(t.control_off),
        );
        const DONE: &str = "Done, what's next?";
        let page = col()
            .gap(if review { 5. } else { 8. })
            .child(self.heading(if review {
                "Review registration"
            } else {
                "Register the plugin"
            }))
            .child(self.info(if review {
                "Check that the connection and client ID in ChatGPT match the ones below."
            } else {
                "In ChatGPT, click Add, then Add Custom MCP Server. Copy the name and connection below."
            }))
            .child(self.plugins())
            .child(fields)
            .child(self.info(s.notice).min_h(19.))
            .child(self.registration_button(self.button("save", DONE, true, true, |s| {
                if let ViewState::Register { expected_callback, .. } = &s.state {
                    s.send(s.model.finish_registration(expected_callback));
                }
            }), DONE));
        #[cfg(feature = "relay")]
        if review && s.model.route == Route::Relay {
            return page
                .child(self.info("Update ChatGPT if you replace the secret."))
                .child(self.button(
                    "replace-secret",
                    "Replace client secret",
                    false,
                    true,
                    |s| s.send(Action::ReplaceSecret),
                ));
        }
        page
    }

    fn agents(&self, s: &Desktop) -> El {
        let done = delivered(s);
        let mut stages = col().key("milestones").gap(6.);
        for (i, label) in [
            "Local request received",
            "Forwarded to Dot",
            "Dot responded",
            "Delivered to agent",
        ]
        .into_iter()
        .enumerate()
        {
            let complete = i < usize::from(s.health.stage) && (i < 3 || done);
            let status = if complete { "Complete" } else { "Pending" };
            let mark = if complete {
                self.checkmark(20.)
            } else {
                el().key("pending")
                    .size(20., 20.)
                    .radius(10.)
                    .border(1., self.t.indicator)
            };
            stages = stages.child(
                row()
                    .key(format!("stage-{i}"))
                    .center_y()
                    .gap(12.)
                    .h(30.)
                    .label(format!("{label}: {status}"))
                    .child(mark)
                    .child(
                        text(label)
                            .key("label")
                            .font(type_::BODY)
                            .motion(self.spring)
                            .color(if complete {
                                self.t.text
                            } else {
                                self.t.text_secondary
                            }),
                    ),
            );
        }
        // Swap only the instructions; prior checks must not replay on delivery.
        if done {
            let success = col()
                .gap(18.)
                .key("delivery-success")
                .child(el().h(24.))
                .child(row().center().child(self.checkmark(68.)))
                .child(self.heading("Connection successful!"))
                .child(self.info("Your agent received Dot’s reply."))
                .child(
                    self.button("finish", "Finish", true, true, |s| {
                        if delivered(s) {
                            s.finish()
                        }
                    })
                    .h(44.),
                );
            return col()
                .gap(18.)
                .child(self.enter(
                    success,
                    Transition::offset(0., 6.).combined(Transition::opacity()),
                    Spring::new(0.34, 0.),
                ))
                .child(stages);
        }
        let instructions = col()
            .gap(12.)
            .key("delivery-test")
            .child(self.heading("Connect your agent"))
            .child(
                self.info(if s.health.failed {
                    "The request was rejected. Check the agent’s connection and try again."
                } else {
                    "Paste the prompt into your agent’s chat and approve Dot Way. Keep the chat open for the reply."
                })
                .min_h(38.),
            )
            .child(self.button("copy-agent", "Copy setup prompt", true, true, |s| s.copy_agent()))
            .child(self.info(s.notice).min_h(19.));
        col().gap(12.).child(instructions).child(stages)
    }

    fn page(&self, s: &Desktop) -> El {
        let key = if s.settings {
            format!("settings-{:?}", s.settings_page)
        } else if let Some(prompt) = &s.prompt {
            format!("approval-{}", prompt.id)
        } else {
            match &s.state {
                ViewState::AgentsActive => "delivery".to_owned(),
                ViewState::Setup
                    if cfg!(feature = "relay") && s.model.route == Route::default() =>
                {
                    "pairing-start".to_owned()
                }
                ViewState::Register {
                    expected_callback, ..
                } if !expected_callback.is_empty() => "registration-review".to_owned(),
                _ => format!("page-{:?}", std::mem::discriminant(&s.state)),
            }
        };
        self.enter(
            self.content(s).key(key),
            Transition::offset(0., 4.).combined(Transition::opacity()),
            Spring::new(0.30, 0.),
        )
    }

    fn content(&self, s: &Desktop) -> El {
        use ViewState::*;
        if s.settings {
            return self.settings(s);
        }
        if let Some(prompt) = &s.prompt {
            return col()
                .gap(16.)
                .child(self.heading("Allow this ChatGPT request?"))
                .child(self.info("Only click Allow if you just clicked Connect in ChatGPT."))
                .child(
                    col()
                        .gap(8.)
                        .padding(12.)
                        .radius(8.)
                        .fill(self.t.card)
                        .child(self.detail("Client ID", &prompt.request.client_id))
                        .child(self.info(if prompt.request.scopes.split_whitespace().any(|s|s=="agents:act") {"ChatGPT can exchange messages. You choose whether Dot can access your agents in Settings."} else {"ChatGPT can exchange messages. This request doesn’t include agent access."})),
                );
        }
        let (title, info, button, action) = match &s.state {
            Setup => return self.setup(s),
            Register {
                plugin,
                expected_callback,
            } => return self.registration(s, plugin, expected_callback),
            #[cfg(feature = "relay")]
            Checking if s.starting && s.model.route == Route::Relay => {
                return col().gap(16.)
                    .child(self.heading("Preparing your plugin…"))
                    .child(self.info("We’re getting your link ready. This should only take a moment. Then you’ll add Dot Way in ChatGPT."));
            }
            Checking if s.starting && s.model.route == Route::Tailscale => {
                return col()
                    .gap(16.)
                    .child(self.heading("Waiting for Tailscale"))
                    .child(
                        self.info(
                            "Verifying the public address. Registration opens when it’s ready.",
                        ),
                    )
                    .child(self.button("cancel", "Cancel setup", false, true, |s| {
                        s.send(Action::Retry)
                    }));
            }
            Checking => {
                return col()
                    .gap(16.)
                    .child(self.heading("Checking connection…"))
                    .child(
                        self.button("cancel", "Cancel", false, true, |s| s.send(Action::Retry)),
                    );
            }
            Problem(message) => {
                let mut body = col()
                    .gap(16.)
                    .child(self.heading("Couldn’t connect"))
                    .child(self.info(
                        if message.starts_with("The public address still hasn’t appeared after ")
                        {
                            "Check that Tailscale is connected or try Cloudflare Tunnel."
                        } else {
                            message
                        },
                    ));
                if s.model.route == Route::Tailscale {
                    body = body.child(self.guide(false)).child(self.button(
                        "switch-cloud",
                        "Use Cloudflare instead",
                        false,
                        true,
                        |s| {
                            s.model.select(Route::Cloudflare);
                            s.send(Action::Retry)
                        },
                    ));
                    if !s.notice.is_empty() {
                        body = body.child(self.info(s.notice));
                    }
                }
                return body.child(self.button(
                    "retry",
                    "Try again",
                    true,
                    s.model.request().is_some(),
                    |s| {
                        if let Some(a) = s.model.request() {
                            s.send(a)
                        }
                    },
                ));
            }
            CompletingSignIn => {
                return col()
                    .gap(16.)
                    .child(self.heading("Finishing sign-in…"))
                    .child(self.info("Waiting for ChatGPT to confirm access."));
            }
            Pairing => {
                let mut body = col().gap(16.)
                    .child(self.heading("Connect Dot Way in ChatGPT"))
                    .child(self.info("Back in ChatGPT, click Create as a plugin. On the next card, click Continue to Dot Way, then Connect."))
                    .child(self.plugins())
                    .child(self.info(s.sign_in.unwrap_or("Waiting for ChatGPT. You’ll approve access here.")));
                if !s.notice.is_empty() {
                    body = body.child(self.info(s.notice));
                }
                return body;
            }
            AwaitSubscription => {
                let body = col().gap(16.)
                    .child(self.heading("Let Dot receive messages"))
                    .child(self.info("Paste this prompt into your chat with Dot to turn on messages from local agents."))
                    .child(self.button("copy-subscription", "Copy prompt", true, true, |s| {
                        s.copy_subscription()
                    }))
                    .child(self.info(s.notice).min_h(19.))
                    .child(self.info("Waiting for Dot to subscribe…"));
                return body;
            }
            Subscribed | CloudOnly => {
                let mut body = col().gap(8.).child(
                    row()
                        .center()
                        .gap(10.)
                        .child(self.checkmark(26.))
                        .child(self.heading("Dot is ready!").w(128.)),
                );
                if matches!(s.state, Subscribed) {
                    let h = &s.health;
                    let p = s.selection;
                    body =
                        body.child(self.info(
                            "Local agents can message Dot and read their own bridge history.",
                        ));
                    if h.launcher_changed {
                        body = body.child(
                            self.info("Hermes moved. Connect to approve the new installation."),
                        );
                    } else if h.review_access.is_some() {
                        body =
                            body.child(self.info("Review your saved tools before reconnecting."));
                    }
                    if h.saved_access {
                        body =
                            body.child(self.info("Reconnecting keeps your saved tool settings."));
                    } else {
                        let mut tools = col().radius(10.).fill(self.t.card);
                        if h.inbound && h.agent_grant {
                            let names = crate::catalog::Agent::ALL
                                .into_iter()
                                .filter(|app| h.adapters.is_some_and(|bits| bits & app.bit() != 0))
                                .map(crate::catalog::Agent::name)
                                .collect::<Vec<_>>();
                            if !names.is_empty() {
                                body = body.child(self.info(&format!(
                                    "Agents in your home folder: {}.",
                                    names.join(", ")
                                )));
                            }
                            if names.is_empty() || h.custom {
                                body = body.child(self.info(
                                    "Custom profiles use their approved folders and actions.",
                                ));
                            }
                            tools = tools.child(self.settings_switch(
                                "initial-sessions",
                                "Dot can read and create sessions",
                                p.sessions,
                                |s, on| s.selection.sessions = on,
                            ));
                            if p.sessions && h.tasks_available {
                                tools = tools.child(self.settings_switch(
                                    "initial-tasks",
                                    "Dot can run and stop tasks",
                                    p.tasks,
                                    |s, on| s.selection.tasks = on,
                                ));
                            }
                            if p.sessions && h.has_reader {
                                tools = tools.child(self.settings_switch(
                                    "initial-chats",
                                    "Read visible Hermes chats",
                                    p.chats,
                                    |s, on| s.selection.chats = on,
                                ));
                                if p.chats {
                                    tools = tools.child(self.settings_switch(
                                        "initial-posts",
                                        "Post reports to those chats",
                                        p.posts,
                                        |s, on| s.selection.posts = on,
                                    ));
                                    if p.posts && p.tasks && h.tasks_available {
                                        tools = tools.child(self.settings_switch(
                                            "initial-wake",
                                            "Start a turn when a report arrives",
                                            p.wake,
                                            |s, on| s.selection.wake = on,
                                        ));
                                    }
                                }
                            }
                        }
                        body = body.child(tools.child(self.settings_switch(
                            "initial-files",
                            "Share files with Dot",
                            p.files,
                            |s, on| s.selection.files = on,
                        )));
                        if h.inbound && h.agent_grant && h.tasks_available && p.sessions && p.tasks
                        {
                            body =
                                body.child(self.info(
                                    "Tasks and turns use your agent’s tools and permissions.",
                                ));
                        }
                    }
                    body = body.child(
                        self.button(
                            "next",
                            "Connect an agent",
                            true,
                            true,
                            Desktop::connect_local,
                        )
                        .h(44.),
                    );
                } else {
                    body = body.child(self.info("No local agents are configured."));
                }
                return body;
            }
            AgentsActive => return self.agents(s),
            AwaitOAuth => (
                "Let’s try signing in again",
                "Click Restart sign-in. In ChatGPT Plugins, find Dot Way under Apps and click Connect. Then come back here to approve it.",
                "Restart sign-in",
                Action::Reconnect,
            ),
            Offline => (
                "Bridge offline",
                "Check your network and public address.",
                "Retry connection",
                Action::Retry,
            ),
            Expired => (
                "Authorization expired",
                "Restart sign-in and reconnect Dot Way in ChatGPT Plugins.",
                "Restart sign-in",
                Action::Reconnect,
            ),
            RouteConflict => (
                "Address already in use",
                "Choose another address to keep the existing route.",
                "Choose another address",
                Action::Retry,
            ),
            Unavailable => (
                "Bridge unavailable",
                "This standalone app has no bridge service. No public address was enabled.",
                "Back to setup",
                Action::Retry,
            ),
        };
        let mut body = col()
            .gap(16.)
            .child(self.heading(title))
            .child(self.info(info))
            .child(self.button("next", button, true, true, move |s| {
                if matches!(s.state, Unavailable | RouteConflict) {
                    s.apply(Setup);
                } else {
                    s.send(action.clone());
                }
            }));
        if matches!(s.state, AwaitOAuth | Expired)
            && let Some(status) = s.sign_in
        {
            body = body.child(self.info(status));
        }

        body
    }
}

fn wordmark() -> rune::Pixels {
    thread_local! {
        static MARK: rune::Pixels = {
            let (w, h, rgba) = rune::image::svg_rgba(include_bytes!("../assets/dot-way.svg"), 352)
                .expect("valid embedded Dot Way wordmark");
            let p = rune::Pixels::new();
            p.set(w,h,rgba);
            p
        };
    }
    MARK.with(Clone::clone)
}

pub(crate) fn view(s: &Desktop, cx: &mut Cx<Desktop>) -> El {
    let mut t = tok::theme(cx.system_dark());
    // Rune's light switch thumb is white; outlines need contrast on white cards.
    t.indicator = t.text_secondary;
    if cx.system_reduced_motion() {
        cx.reduced_motion(true);
    }
    let style = Style {
        t,
        spring: if cx.system_reduced_motion() || cx.is_reduced_motion() {
            Spring::NONE
        } else {
            Spring::new(0.10, 0.)
        },
    };
    use ViewState::*;
    let advanced =
        cfg!(feature = "relay") && matches!(s.state, Setup) && s.model.route != Route::default();
    let back = if s.settings {
        !s.finished || s.settings_page != crate::settings::SettingsPage::Main
    } else {
        advanced
            || s.prompt.is_none()
                && matches!(
                    s.state,
                    Register { .. } | AwaitOAuth | Pairing | Problem(_) | Unavailable | Expired
                )
    };
    let mut header = row().key("titlebar").w_full().h(40.).center_y();
    if back {
        header = header.child(
            row()
                .key("back")
                .role("button")
                .label("Back")
                .size(40., 40.)
                .center()
                .focusable(true)
                .press_on_return()
                .focus_ring(2., 2., t.indicator)
                .cursor(rune::Cursor::Pointer)
                .hover(t.hover)
                .child(text("←").font(TextStyle::new(21., 500.)).color(t.text))
                .on_press(|s: &mut Desktop| {
                    if s.settings {
                        s.settings_back();
                    } else {
                        match s.state {
                            Setup => {
                                s.model.select(Route::default());
                                s.notice = "";
                            }
                            Pairing | AwaitOAuth => s.send(Action::Back),
                            Register { .. } => s.send(Action::StartOver),
                            Unavailable => s.apply(Setup),
                            _ => s.send(Action::Retry),
                        }
                    }
                }),
        );
    }
    let header = header.child(
        row()
            .key("window-drag")
            .grow(1.)
            .h(40.)
            .px(if back { 4. } else { 20. })
            .center_y()
            .window_drag()
            .child(
                el().key("dot-way-wordmark")
                    .role("img")
                    .label("Dot Way")
                    .size(88., 22.)
                    .pixels(&wordmark())
                    .pixels_tint(if cx.system_dark() {
                        rune::Color::WHITE
                    } else {
                        rune::Color::BLACK
                    }),
            ),
    );
    let body = style.page(s);
    let page = col().w_full().h_full().fill(t.bg).child(header).child(
        col()
            .key("page")
            .w_full()
            .grow(1.)
            .min_h(0.)
            .scroll(ScrollSpec::default())
            .child(col().key("content").w_full().padding(16.).child(body)),
    );
    let page = match style.footer(s) {
        Some(bar) => page.child(bar),
        None => page,
    };
    if !s.confirm_restart || s.prompt.is_some() {
        return page;
    }
    page.child(
        col()
            .key("restart-overlay")
            .absolute(0., 0.)
            .w_full()
            .h_full()
            .fill(t.bg)
            .center()
            .padding(16.)
            .child(
                col()
                    .key("restart-dialog")
                    .role("alertdialog")
                    .label("Start over?")
                    .modal_trap()
                    .focus_return("restart")
                    .w_full()
                    .padding(16.)
                    .gap(14.)
                    .radius(10.)
                    .fill(t.card)
                    .child(style.heading("Start over?"))
                    .child(style.info(
                        "Pairing will stop. Your saved credentials will stay on this device.",
                    ))
                    .child(style.button("keep-setup", "Keep pairing", true, true, |s| {
                        s.confirm_restart = false
                    }))
                    .child(
                        style
                            .button("confirm-restart", "Start over", false, true, |s| {
                                s.send(Action::StartOver)
                            })
                            .fill(t.card),
                    ),
            ),
    )
}
