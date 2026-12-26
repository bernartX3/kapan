//! Renkler, yazı tipleri ve ortak düğmeler.

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText, Stroke};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Palette {
    pub page: Color32,
    pub card: Color32,
    pub line: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub danger: Color32,
    pub warn: Color32,
    pub good: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub const LIGHT: Palette = Palette {
    page: rgb(0xF1F4F5),
    card: rgb(0xFFFFFF),
    line: rgb(0xD5DCDF),
    text: rgb(0x172024),
    muted: rgb(0x55636A),
    accent: rgb(0x0C5454),
    on_accent: rgb(0xFFFFFF),
    danger: rgb(0xB3261E),
    warn: rgb(0x8A5200),
    good: rgb(0x1C7443),
};

pub const DARK: Palette = Palette {
    page: rgb(0x12181A),
    card: rgb(0x1B2326),
    line: rgb(0x324045),
    text: rgb(0xE7EDEE),
    muted: rgb(0xA0AEB4),
    accent: rgb(0x5CC4BC),
    on_accent: rgb(0x0B2524),
    danger: rgb(0xF58E85),
    warn: rgb(0xEDB65A),
    good: rgb(0x74D39B),
};

pub fn palette(ui: &egui::Ui) -> Palette {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

fn strong_family() -> FontFamily {
    FontFamily::Name("strong".into())
}

pub fn strong_font(size: f32) -> FontId {
    FontId::new(size, strong_family())
}

pub fn strong(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(strong_font(size))
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut strong_list = fonts.families[&FontFamily::Proportional].clone();
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe-strong", "seguisb.ttf")] {
        if let Ok(bytes) = std::fs::read(format!(r"{dir}\Fonts\{file}")) {
            fonts.font_data.insert(name.into(), Arc::new(FontData::from_owned(bytes)));
            if name == "segoe" {
                fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, name.into());
            } else {
                strong_list.insert(0, name.into());
            }
        }
    }
    fonts.families.insert(strong_family(), strong_list);
    ctx.set_fonts(fonts);

    for (theme, p) in [(egui::Theme::Light, LIGHT), (egui::Theme::Dark, DARK)] {
        ctx.style_mut_of(theme, |s| {
            use egui::TextStyle::*;
            s.text_styles.insert(Body, FontId::proportional(15.0));
            s.text_styles.insert(Button, FontId::proportional(15.0));
            s.text_styles.insert(Small, FontId::proportional(13.0));
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(14.0, 7.0);
            let v = &mut s.visuals;
            v.panel_fill = p.page;
            v.window_fill = p.card;
            v.window_stroke = Stroke::new(1.0, p.line);
            v.override_text_color = Some(p.text);
            v.hyperlink_color = p.accent;
            v.selection.bg_fill = p.accent.gamma_multiply(0.35);
            for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
                w.corner_radius = CornerRadius::same(6);
                w.weak_bg_fill = p.card;
                w.bg_stroke = Stroke::new(1.0, p.line);
                w.expansion = 0.0;
            }
            v.widgets.inactive.bg_fill = p.page;
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
            v.widgets.active.bg_stroke = Stroke::new(2.0, p.accent);
        });
    }
}

/// Ana eylem düğmesi.
pub fn primary(ui: &mut egui::Ui, enabled: bool, text: &str) -> bool {
    let p = palette(ui);
    let b = egui::Button::new(strong(text, 15.0).color(p.on_accent)).fill(p.accent).stroke(Stroke::NONE);
    ui.add_enabled(enabled, b).clicked()
}

pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = palette(ui);
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(10)
        .inner_margin(18)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}
