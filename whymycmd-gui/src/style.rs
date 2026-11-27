//! Design system for the egui front end: palettes, cards, badges and charts.

use eframe::egui;
use egui::{Color32, Context, CornerRadius, Stroke, Ui, Vec2};

/// Three built-in palettes. Runtime switchable; no external assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Midnight,
    Slate,
    Light,
}

#[allow(dead_code)]
impl Theme {
    pub const ALL: [Theme; 3] = [Theme::Midnight, Theme::Slate, Theme::Light];

    pub fn next(self) -> Self {
        match self {
            Theme::Midnight => Theme::Slate,
            Theme::Slate => Theme::Light,
            Theme::Light => Theme::Midnight,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Theme::Midnight => "Midnight",
            Theme::Slate => "Slate",
            Theme::Light => "Light",
        }
    }

    fn palette(self) -> Palette {
        match self {
            Theme::Midnight => Palette {
                panel: hex(0x0A, 0x0F, 0x16),
                card: hex(0x12, 0x1A, 0x25),
                input: hex(0x0D, 0x14, 0x1D),
                hover: hex(0x1C, 0x2B, 0x3A),
                text: hex(0xE7, 0xEF, 0xF7),
                muted: hex(0x8A, 0x9A, 0xAE),
                accent: hex(0x14, 0xE3, 0xA8),
                accent2: hex(0x22, 0xD3, 0xEE),
                border: hex(0x22, 0x33, 0x45),
            },
            Theme::Slate => Palette {
                panel: hex(0x12, 0x14, 0x1B),
                card: hex(0x1B, 0x1F, 0x2B),
                input: hex(0x15, 0x18, 0x22),
                hover: hex(0x27, 0x2C, 0x3C),
                text: hex(0xEC, 0xEE, 0xF6),
                muted: hex(0x9A, 0xA1, 0xB5),
                accent: hex(0xA7, 0x8B, 0xFA),
                accent2: hex(0x60, 0xA5, 0xFA),
                border: hex(0x2F, 0x35, 0x46),
            },
            Theme::Light => Palette {
                panel: hex(0xF3, 0xF6, 0xFA),
                card: hex(0xFF, 0xFF, 0xFF),
                input: hex(0xEA, 0xEF, 0xF5),
                hover: hex(0xDD, 0xE6, 0xF1),
                text: hex(0x1B, 0x24, 0x32),
                muted: hex(0x5F, 0x6C, 0x7D),
                accent: hex(0x0B, 0x8F, 0x6B),
                accent2: hex(0x1D, 0x6F, 0xB8),
                border: hex(0xD5, 0xDE, 0xEA),
            },
        }
    }

    /// Apply the full visual style. Called once when the window opens and on switch.
    pub fn apply(self, ctx: &Context) {
        let p = self.palette();
        let mut style = (*ctx.style()).clone();
        style.override_font_id = Some(egui::FontId::proportional(16.0));
        let dark = self != Theme::Light;
        let mut visuals = if dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = p.panel;
        visuals.window_fill = p.card;
        visuals.extreme_bg_color = p.input;
        visuals.widgets.noninteractive.bg_fill = p.card;
        visuals.widgets.noninteractive.fg_stroke.color = p.text;
        visuals.widgets.inactive.bg_fill = p.card;
        visuals.widgets.inactive.fg_stroke.color = p.text;
        visuals.widgets.hovered.bg_fill = p.hover;
        visuals.widgets.hovered.fg_stroke.color = p.text;
        visuals.widgets.active.bg_fill = p.accent;
        visuals.widgets.active.fg_stroke.color = if dark {
            Color32::from_rgb(0x06, 0x12, 0x10)
        } else {
            Color32::WHITE
        };
        visuals.selection.bg_fill = p.accent.gamma_multiply(0.35);
        visuals.hyperlink_color = p.accent;
        visuals.faint_bg_color = p.card;
        for w in [
            &mut visuals.widgets.noninteractive,
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
        ] {
            w.corner_radius = CornerRadius::same(8);
        }
        style.visuals = visuals;
        style.spacing.item_spacing = Vec2::new(10.0, 7.0);
        style.spacing.button_padding = Vec2::new(11.0, 6.0);
        ctx.set_style(style);
    }

    pub fn panel(self) -> Color32 {
        self.palette().panel
    }

    pub fn card(self) -> Color32 {
        self.palette().card
    }

    pub fn accent(self) -> Color32 {
        self.palette().accent
    }

    pub fn accent2(self) -> Color32 {
        self.palette().accent2
    }

    pub fn muted(self) -> Color32 {
        self.palette().muted
    }

    pub fn border(self) -> Color32 {
        self.palette().border
    }
}

struct Palette {
    panel: Color32,
    card: Color32,
    input: Color32,
    hover: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent2: Color32,
    border: Color32,
}

fn hex(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// A rounded, outlined container with generous inner padding.
pub fn card(ui: &mut Ui, theme: Theme, content: impl FnOnce(&mut Ui)) {
    egui::Frame {
        inner_margin: egui::Margin::same(12),
        outer_margin: egui::Margin::symmetric(2, 4),
        corner_radius: CornerRadius::same(12),
        fill: theme.card(),
        stroke: Stroke::new(1.0_f32, theme.border()),
        ..Default::default()
    }
    .show(ui, content);
}

/// A small coloured label used for risk, confidence and source chips.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(text.len().clamp(4, 28) as f32 * 6.6 + 14.0, 20.0),
        egui::Sense::hover(),
    );
    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), color.gamma_multiply(0.22));
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0_f32, color),
        egui::StrokeKind::Inside,
    );
    ui.put(
        rect,
        egui::Label::new(text.to_string())
            .truncate()
            .halign(egui::Align::Center),
    );
    response
}

/// A hero-style metric tile.
pub fn stat_tile(ui: &mut Ui, theme: Theme, label: &str, value: &str, accent: Color32, width: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 74.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(12), theme.card());
    painter.rect_stroke(
        rect,
        CornerRadius::same(12),
        Stroke::new(1.0_f32, theme.border()),
        egui::StrokeKind::Inside,
    );
    let origin = rect.left_top() + Vec2::new(14.0, 10.0);
    painter.text(
        origin,
        egui::Align2::LEFT_TOP,
        value,
        egui::FontId::proportional(26.0),
        accent,
    );
    painter.text(
        origin + Vec2::new(0.0, 36.0),
        egui::Align2::LEFT_TOP,
        label,
        egui::FontId::proportional(11.0),
        theme.muted(),
    );
}

/// A section title with a short accent rule underneath.
pub fn section(ui: &mut Ui, title: &str, theme: Theme) {
    ui.add_space(4.0);
    ui.label(egui::RichText::new(title).size(15.0).strong());
    let width = ui.available_width();
    let rect = ui
        .allocate_exact_size(Vec2::new(width, 2.0), egui::Sense::hover())
        .0;
    ui.painter().rect_filled(
        rect,
        CornerRadius::same(1),
        theme.accent().gamma_multiply(0.45),
    );
    ui.add_space(4.0);
}

/// Empty state with a soft circular glyph and a hint.
pub fn empty_state(ui: &mut Ui, theme: Theme, title: &str, hint: &str) {
    ui.add_space(32.0);
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(104.0, 104.0), egui::Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 48.0_f32, theme.accent().gamma_multiply(0.10));
        ui.painter().circle_stroke(
            rect.center(),
            48.0_f32,
            Stroke::new(2.0_f32, theme.accent().gamma_multiply(0.55)),
        );
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "◈",
            egui::FontId::proportional(42.0),
            theme.accent(),
        );
        ui.add_space(16.0);
        ui.label(egui::RichText::new(title).size(24.0).strong());
        ui.label(egui::RichText::new(hint).size(15.0).color(theme.muted()));
    });
}

/// Horizontal bar chart drawn directly with the egui painter.
pub fn bars(ui: &mut Ui, theme: Theme, rows: &[(String, usize, Color32)]) {
    let max = rows
        .iter()
        .map(|(_, value, _)| *value)
        .max()
        .unwrap_or(1)
        .max(1);
    for (label, value, color) in rows {
        ui.horizontal(|ui| {
            ui.set_width(ui.available_width());
            let (rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width() * 0.62, 13.0),
                egui::Sense::hover(),
            );
            ui.painter()
                .rect_filled(rect, CornerRadius::same(6), theme.border());
            let filled = rect.width() * (*value as f32 / max as f32);
            if filled > 0.0 {
                let mut bar = rect;
                bar.set_width(filled);
                ui.painter().rect_filled(bar, CornerRadius::same(6), *color);
            }
            ui.label(
                egui::RichText::new(format!("{label}  {value}"))
                    .size(12.0)
                    .color(theme.muted()),
            );
        });
    }
}

/// A soft animated status dot (uses the global animation clock).
pub fn live_dot(ui: &mut Ui, color: Color32) {
    let time = ui.ctx().input(|input| input.time);
    let pulse = 4.0 + ((time * 2.0).sin() + 1.0) as f32 * 1.6;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0, 12.0), egui::Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), pulse, color.gamma_multiply(0.35));
    ui.painter().circle_filled(rect.center(), 3.6_f32, color);
}
