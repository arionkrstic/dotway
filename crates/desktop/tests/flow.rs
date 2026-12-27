use dotway_desktop::*;

#[test]
fn explicit_start_uses_selected_route() {
    for route in [Route::Tailscale, Route::Cloudflare, Route::Custom] {
        let mut s = Model::default();
        s.select(route);
        s.origin = "https://bridge.example.org".into();
        assert!(matches!(s.request(), Some(Action::Enable { route: r, .. }) if r == route));
    }
}

#[test]
fn close_requires_recovery() {
    assert_eq!(close(true), Action::Hide);
    assert_eq!(close(false), Action::Quit);
}
#[cfg(feature = "relay")]
#[test]
fn relay_first() {
    let model = Model::default();
    assert_eq!(model.route, Route::Relay);
    assert_eq!(
        model.request(),
        Some(Action::Enable {
            route: Route::Relay,
            origin: None,
        })
    );
}
