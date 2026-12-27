#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    use dotway_desktop::{Service, app};
    if dotway_desktop::update::UpdateConfig::is_configured() && !rune::is_headless() {
        dotway_desktop::update::handle_startup_hooks();
    }
    if rune::is_headless() {
        app(Some(Box::new(Service::default()))).run();
    } else {
        app(Some(Box::new(Service::connected()))).run();
    }
}
