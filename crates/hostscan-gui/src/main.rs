//! Desktop window for hostscan.
//!
//! It shows what the command-line programs find and starts them when asked. It
//! reads nothing from the system itself, except for its own settings.

mod app;
mod desktop;
mod engine;
mod field;
mod icon;
mod look;
mod mark;
mod menu;
mod motion;
mod pages;
mod report;
mod scroll;
mod sheet;
mod spring;
mod widgets;

use std::process::ExitCode;

use eframe::egui::{IconData, ViewportBuilder, vec2};
use eframe::{NativeOptions, Renderer};

/// Must match the name of the `.desktop` file, so that the desktop finds the
/// icon.
const APP_ID: &str = "hostscan";

/// For desktops that do not look for the `.desktop` file: 64 by 64 pixels.
const ICON: &[u8] = include_bytes!("../assets/icon-64.rgba");

fn main() -> ExitCode {
    // The dock looks for the icon as soon as the window appears.
    menu::update();
    let options = NativeOptions {
        viewport: ViewportBuilder::default()
            .with_app_id(APP_ID)
            .with_title("hostscan")
            .with_icon(IconData {
                rgba: ICON.to_vec(),
                width: 64,
                height: 64,
            })
            .with_inner_size(vec2(1160.0, 780.0))
            .with_min_inner_size(vec2(900.0, 560.0))
            .with_decorations(false)
            .with_transparent(true),
        renderer: Renderer::Glow,
        ..NativeOptions::default()
    };
    let result = eframe::run_native(
        "hostscan",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: the window could not be opened: {error}");
            ExitCode::FAILURE
        }
    }
}
