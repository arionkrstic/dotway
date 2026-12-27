use dotway_desktop::*;

#[test]
fn custom_route_requires_valid_https() {
    let mut s = Model::default();
    s.select(Route::Custom);
    for bad in [
        "http://host.example",
        "https://user:pw@host.example",
        "https://host.example/a",
        "https://host.example?x",
        "https://host.example#f",
        "https://localhost",
        "https://dotway.arionkrstic.dev",
        "https://127.0.0.1",
    ] {
        s.origin = bad.into();
        assert!(s.request().is_none(), "{bad}");
    }
}

#[test]
fn ordered_fields_are_safe_to_render() {
    let plugin = Plugin::new("https://bridge.example.org", "client").unwrap();
    assert_eq!(
        plugin.fields(),
        [
            ("Name", "Dot Way"),
            ("Connection", "https://bridge.example.org/mcp"),
            ("Authentication", "OAuth"),
            ("Client ID", "client"),
            ("Client secret", "••••••••"),
        ]
    );
}

#[test]
fn registration_uses_chatgpt_default_and_preserves_existing_pin() {
    let s = Model::default();
    let saved = "https://chatgpt.com/connector/oauth/a";
    assert_eq!(
        s.finish_registration(""),
        Action::RegisterCallback("https://chatgpt.com/connector_platform_oauth_redirect".into())
    );
    assert_eq!(
        s.finish_registration(saved),
        Action::RegisterCallback(saved.into())
    );
}
