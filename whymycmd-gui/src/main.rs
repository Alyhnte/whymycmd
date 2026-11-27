//! `whymycmd-gui` — a dark eframe/egui front end for the typed app facade.
//!
//! Tray icon and desktop notifications are intentionally **omitted**: a tray
//! needs its own Win32 message-loop integration, and no tray crate integrates
//! cleanly with eframe's winit-owned loop without unsafe window handle plumbing.
//! Rather than fake a tray, all live status is shown in the window header and
//! the Sources page. The facade still receives notifications through the
//! bounded `ChannelNotifier` in `backend.rs`.

mod app;
mod backend;
mod i18n;
mod viewmodel;

use std::sync::Arc;

use eframe::egui;
use whymycmd_app::App;
use whymycmd_core::Paths;

use crate::app::GuiApp;

fn main() -> eframe::Result<()> {
    let paths = match Paths::resolve() {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("cannot resolve whymycmd home: {err}");
            std::process::exit(1);
        }
    };
    let app = match App::new(&paths) {
        Ok(app) => Arc::new(app),
        Err(err) => {
            eprintln!("cannot open whymycmd application: {err}");
            std::process::exit(1);
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("whymycmd-gui")
            .with_title("whymycmd")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 600.0]),
        renderer: eframe::Renderer::Glow,
        centered: true,
        ..eframe::NativeOptions::default()
    };

    let gui_app = app.clone();
    eframe::run_native(
        "whymycmd",
        options,
        Box::new(move |cc| {
            let ctx = &cc.egui_ctx;
            ctx.set_visuals(egui::Visuals::dark());
            let mut style = (*ctx.style()).clone();
            style.visuals.panel_fill = egui::Color32::from_rgb(0x0E, 0x12, 0x18);
            style.visuals.window_fill = egui::Color32::from_rgb(0x16, 0x1B, 0x22);
            style.visuals.extreme_bg_color = egui::Color32::from_rgb(0x0A, 0x0D, 0x12);
            style.visuals.widgets.noninteractive.bg_fill =
                egui::Color32::from_rgb(0x1A, 0x20, 0x28);
            style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(0x22, 0x2A, 0x35);
            style.visuals.selection.bg_fill = egui::Color32::from_rgb(0x2D, 0x4A, 0x6B);
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            ctx.set_style(style);
            Ok(Box::new(GuiApp::new(gui_app.clone())) as Box<dyn eframe::App>)
        }),
    )
}
