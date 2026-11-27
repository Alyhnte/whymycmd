//! System-tray icon built from our own bundled artwork.
//!
//! `tray-icon` owns its platform event loop; the egui render loop only polls
//! its receiver, so no window-handle plumbing crosses the two loops.

use image::{GenericImageView, ImageFormat};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

/// Keep the icon alive for as long as the window exists.
pub struct Tray {
    _icon: TrayIcon,
}

/// Create the tray icon from embedded PNG bytes.
pub fn spawn(png: &[u8]) -> Result<Tray, String> {
    let image = image::load_from_memory_with_format(png, ImageFormat::Png)
        .map_err(|error| format!("decode tray icon: {error}"))?;
    let (width, height) = image.dimensions();
    let icon = Icon::from_rgba(image.to_rgba8().into_raw(), width, height)
        .map_err(|error| format!("build tray icon: {error}"))?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon)
        .with_tooltip("whymycmd")
        .with_menu_on_left_click(false)
        .build()
        .map_err(|error| format!("install tray icon: {error}"))?;
    Ok(Tray { _icon: tray })
}

/// Next tray event, if any. Called from the egui update tick.
pub fn next_event() -> Option<TrayIconEvent> {
    TrayIconEvent::receiver().try_recv().ok()
}

/// Whether a tray event should restore the window.
pub fn should_show(event: &TrayIconEvent) -> bool {
    matches!(
        event,
        TrayIconEvent::Click { .. } | TrayIconEvent::DoubleClick { .. }
    )
}
