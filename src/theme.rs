//! Windows 11's look: its fonts and icons, neutral layers, and the accent
//! colour the user picked in Settings. Red means one thing: no way back.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontFamily, FontId, Rect, Response, RichText, Sense,
    Stroke, StrokeKind, TextStyle, Theme, WidgetInfo, pos2, vec2,
};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy)]
pub struct Palette {
    /// Title bar and navigation.
    pub base: Color32,
    /// The content layer on top of it.
    pub layer: Color32,
    pub card: Color32,
    pub control: Color32,
    pub control_hover: Color32,
    pub control_line: Color32,
    /// Hover and selection in lists and on the title bar.
    pub subtle: Color32,
    pub subtle_pressed: Color32,
    /// The current page on the title bar.
    pub selected: Color32,
    pub line: Color32,
    pub ink: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub danger: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const LIGHT: Palette = Palette {
    base: rgb(0xF3F3F3),
    layer: rgb(0xF9F9F9),
    card: rgb(0xFFFFFF),
    control: rgb(0xFEFEFE),
    control_hover: rgb(0xF5F5F5),
    control_line: rgb(0xCFCFCF),
    subtle: rgb(0xE9E9E9),
    subtle_pressed: rgb(0xEDEDED),
    selected: rgb(0xE0E0E0),
    line: rgb(0xE5E5E5),
    ink: rgb(0x1B1B1B),
    muted: rgb(0x5D5D5D),
    accent: rgb(0x005FB8),
    on_accent: Color32::WHITE,
    danger: rgb(0xC42B1C),
};

const DARK: Palette = Palette {
    base: rgb(0x202020),
    layer: rgb(0x272727),
    card: rgb(0x2F2F2F),
    control: rgb(0x373737),
    control_hover: rgb(0x3E3E3E),
    control_line: rgb(0x4A4A4A),
    subtle: rgb(0x2D2D2D),
    subtle_pressed: rgb(0x292929),
    selected: rgb(0x383838),
    line: rgb(0x3A3A3A),
    ink: rgb(0xFFFFFF),
    muted: rgb(0xC5C5C5),
    accent: rgb(0x60CDFF),
    on_accent: Color32::BLACK,
    danger: rgb(0xC42B1C),
};

static PALETTES: OnceLock<[Palette; 2]> = OnceLock::new();

pub fn palette(ui: &egui::Ui) -> Palette {
    let [light, dark] = PALETTES.get_or_init(with_accent);
    if ui.visuals().dark_mode { *dark } else { *light }
}

/// Windows keeps the accent in eight shades, lightest first, as RGBA.
fn with_accent() -> [Palette; 2] {
    let (mut light, mut dark) = (LIGHT, DARK);
    let shades = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent")
        .and_then(|k| k.get_raw_value("AccentPalette"));
    if let Ok(shades) = shades
        && shades.bytes.len() >= 32
    {
        let shade = |i: usize| {
            let c = &shades.bytes[i * 4..];
            Color32::from_rgb(c[0], c[1], c[2])
        };
        light.accent = shade(4);
        dark.accent = shade(1);
    }
    for p in [&mut light, &mut dark] {
        let [r, g, b, _] = p.accent.to_array().map(f32::from);
        let brightness = 0.299 * r + 0.587 * g + 0.114 * b;
        p.on_accent = if brightness > 140.0 { Color32::BLACK } else { Color32::WHITE };
    }
    [light, dark]
}

pub fn strong() -> FontFamily {
    FontFamily::Name("strong".into())
}

fn icons() -> FontFamily {
    FontFamily::Name("icons".into())
}

/// Glyphs from Segoe Fluent Icons, also present in Windows 10's icon font.
pub mod icon {
    pub const MINIMISE: &str = "\u{E921}";
    pub const MAXIMISE: &str = "\u{E922}";
    pub const RESTORE: &str = "\u{E923}";
    pub const CLOSE: &str = "\u{E8BB}";
    pub const SEARCH: &str = "\u{E721}";
    pub const CHECK: &str = "\u{E73E}";
    pub const APPS: &str = "\u{E71D}";
    pub const REGISTRY: &str = "\u{E74C}";
    pub const FOLDER: &str = "\u{E8B7}";
    pub const HISTORY: &str = "\u{E81C}";
    pub const SETTINGS: &str = "\u{E713}";
}

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx, false);
    #[cfg(debug_assertions)]
    if std::env::var_os("VANISH_LIGHT").is_some() {
        ctx.set_theme(Theme::Light);
    }
    let [light, dark] = *PALETTES.get_or_init(with_accent);
    for (theme, p) in [(Theme::Light, light), (Theme::Dark, dark)] {
        ctx.style_mut_of(theme, |style| {
            let body = FontFamily::Proportional;
            style.text_styles = [
                (TextStyle::Small, FontId::new(11.5, body.clone())),
                (TextStyle::Body, FontId::new(13.0, body.clone())),
                (TextStyle::Button, FontId::new(13.0, body.clone())),
                (TextStyle::Monospace, FontId::new(12.0, body)),
                (TextStyle::Heading, FontId::new(22.0, strong())),
            ]
            .into();
            style.spacing.item_spacing = vec2(8.0, 8.0);
            style.spacing.button_padding = vec2(14.0, 4.0);
            style.spacing.interact_size.y = 28.0;
            style.spacing.icon_width = 12.0;
            style.interaction.selectable_labels = false;

            let v = &mut style.visuals;
            v.indent_has_left_vline = false;
            v.panel_fill = p.layer;
            v.window_fill = p.card;
            v.extreme_bg_color = p.control;
            v.override_text_color = Some(p.ink);
            v.weak_text_color = Some(p.muted);
            v.window_stroke = Stroke::new(1.0, p.line);
            v.window_corner_radius = CornerRadius::same(8);
            v.menu_corner_radius = CornerRadius::same(8);
            v.selection.bg_fill = p.accent.gamma_multiply(0.35);
            v.selection.stroke = Stroke::new(1.0, p.ink);
            for w in [
                &mut v.widgets.noninteractive,
                &mut v.widgets.inactive,
                &mut v.widgets.hovered,
                &mut v.widgets.active,
                &mut v.widgets.open,
            ] {
                w.corner_radius = CornerRadius::same(4);
                w.bg_fill = p.control;
                w.weak_bg_fill = p.control;
                w.bg_stroke = Stroke::new(1.0, p.control_line);
                w.fg_stroke = Stroke::new(1.0, p.ink);
                w.expansion = 0.0;
            }
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
            v.widgets.hovered.weak_bg_fill = p.control_hover;
            v.widgets.active.weak_bg_fill = p.subtle_pressed;
        });
    }
}

/// Uses the fonts Windows already has, which keeps them out of the exe.
/// `wide` adds the large Asian fonts, loaded only when an app name needs them.
pub fn install_fonts(ctx: &egui::Context, wide: bool) {
    let dir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let dir = std::path::Path::new(&dir).join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    let mut body = Vec::new();
    let mut bold = Vec::new();
    let mut glyphs = Vec::new();
    let mut load = |file: &str, lists: &mut [&mut Vec<String>]| {
        let bytes = std::fs::read(dir.join(file));
        if let Ok(bytes) = &bytes {
            fonts.font_data.insert(file.into(), Arc::new(egui::FontData::from_owned(bytes.clone())));
            lists.iter_mut().for_each(|l| l.push(file.into()));
        }
        bytes.is_ok()
    };
    load("seguisb.ttf", &mut [&mut bold]);
    load("segoeui.ttf", &mut [&mut body, &mut bold]);
    load("arial.ttf", &mut [&mut body, &mut bold]);
    load("seguisym.ttf", &mut [&mut body, &mut bold]);
    if !load("SegoeIcons.ttf", &mut [&mut glyphs]) {
        load("segmdl2.ttf", &mut [&mut glyphs]);
    }
    if wide {
        for file in ["msyh.ttc", "YuGothM.ttc", "malgun.ttf"] {
            load(file, &mut [&mut body, &mut bold]);
        }
    }
    glyphs.extend(body.iter().cloned());
    fonts.families.insert(FontFamily::Proportional, body.clone());
    fonts.families.insert(FontFamily::Monospace, body);
    fonts.families.insert(strong(), bold);
    fonts.families.insert(icons(), glyphs);
    ctx.set_fonts(fonts);
}

// ---- controls -------------------------------------------------------------

fn focus_ring(ui: &egui::Ui, rect: Rect, r: &Response, p: &Palette) {
    if r.has_focus() {
        ui.painter().rect_stroke(rect.expand(2.0), 6.0, Stroke::new(2.0, p.ink), StrokeKind::Inside);
    }
}

fn filled(ui: &mut egui::Ui, text: &str, fill: Color32, ink: Color32, enabled: bool) -> Response {
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        for (state, strength) in [(&mut w.inactive, 1.0), (&mut w.hovered, 0.9), (&mut w.active, 0.8)] {
            state.weak_bg_fill = fill.gamma_multiply(strength);
            state.bg_stroke = Stroke::NONE;
        }
        ui.add_enabled(enabled, egui::Button::new(RichText::new(text).color(ink)))
    })
    .inner
}

/// The one main action on a page.
pub fn accent_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> Response {
    let p = palette(ui);
    filled(ui, text, p.accent, p.on_accent, enabled)
}

/// For what cannot be undone.
pub fn danger_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> Response {
    let p = palette(ui);
    filled(ui, text, p.danger, Color32::WHITE, enabled)
}

/// Where the text of a check box starts, to line up what goes below it.
pub const CHECK_INDENT: f32 = 28.0;

/// A Windows check box. Long text is cut off with an ellipsis.
pub fn check(ui: &mut egui::Ui, on: &mut bool, mixed: bool, text: RichText) -> Response {
    let p = palette(ui);
    let label = text.text().to_string();
    let room = (ui.available_width() - CHECK_INDENT).max(20.0);
    let galley = egui::WidgetText::from(text).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        room,
        TextStyle::Body,
    );
    let size = vec2(CHECK_INDENT + galley.size().x, galley.size().y.max(ui.spacing().interact_size.y));
    let (rect, mut r) = ui.allocate_exact_size(size, Sense::click());
    if r.clicked() {
        *on = !*on;
        r.mark_changed();
    }
    let state = *on;
    let enabled = ui.is_enabled();
    r.widget_info(|| WidgetInfo::selected(egui::Role::CheckBox, enabled, state, &label));
    if ui.is_rect_visible(rect) {
        let square = Rect::from_center_size(pos2(rect.left() + 8.0, rect.center().y), vec2(16.0, 16.0));
        let painter = ui.painter();
        if *on || mixed {
            let fill = if r.hovered() { p.accent.gamma_multiply(0.9) } else { p.accent };
            painter.rect_filled(square, 4.0, fill);
            if mixed {
                let dash = Rect::from_center_size(square.center(), vec2(7.0, 1.5));
                painter.rect_filled(dash, 0.5, p.on_accent);
            } else {
                let font = FontId::new(10.5, icons());
                painter.text(square.center(), Align2::CENTER_CENTER, icon::CHECK, font, p.on_accent);
            }
        } else {
            let fill = if r.hovered() { p.control_hover } else { p.control };
            painter.rect(square, 4.0, fill, Stroke::new(1.0, p.muted.gamma_multiply(0.8)), StrokeKind::Inside);
        }
        let at = pos2(rect.left() + CHECK_INDENT, rect.center().y - galley.size().y / 2.0);
        painter.galley(at, galley, p.ink);
        focus_ring(ui, square, &r, &p);
    }
    r
}

/// A section switch on the title bar, on a soft background when current.
pub fn tab(ui: &mut egui::Ui, glyph: &str, text: &str, current: bool, enabled: bool) -> Response {
    let p = palette(ui);
    let ink = if enabled || current { p.ink } else { p.muted.gamma_multiply(0.6) };
    let galley = ui.painter().layout_no_wrap(text.into(), FontId::proportional(13.0), ink);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, r) = ui.allocate_exact_size(vec2(galley.size().x + 48.0, 32.0), sense);
    r.widget_info(|| WidgetInfo::selected(egui::Role::Button, enabled, current, text));
    if current || (enabled && r.hovered()) {
        let fill = if current { p.selected } else { p.subtle };
        ui.painter().rect_filled(rect, 4.0, fill);
    }
    let painter = ui.painter();
    let font = FontId::new(14.0, icons());
    painter.text(pos2(rect.left() + 19.0, rect.center().y), Align2::CENTER_CENTER, glyph, font, ink);
    painter.galley(pos2(rect.left() + 34.0, rect.center().y - galley.size().y / 2.0), galley, ink);
    focus_ring(ui, rect, &r, &p);
    r
}

pub const CAPTION_WIDTH: f32 = 46.0;

/// Minimise, maximise or close. `state` overrides hover and press for the
/// button Windows tracks itself.
pub fn caption_button(
    ui: &mut egui::Ui,
    rect: Rect,
    glyph: &str,
    name: &str,
    state: Option<(bool, bool)>,
) -> Response {
    let p = palette(ui);
    let r = ui.interact(rect, ui.scope_id().with(name), Sense::click());
    r.widget_info(|| WidgetInfo::labeled(egui::Role::Button, true, name));
    let (hover, down) = state.unwrap_or((r.hovered(), r.is_pointer_button_down_on()));
    let closing = glyph == icon::CLOSE;
    let focused = ui.input(|i| i.viewport().focused.unwrap_or(true));
    let mut ink = if focused || hover { p.ink } else { p.muted.gamma_multiply(0.7) };
    if hover || down {
        let fill = match (closing, down) {
            (true, false) => p.danger,
            (true, true) => p.danger.gamma_multiply(0.9),
            (false, false) => p.subtle,
            (false, true) => p.subtle_pressed,
        };
        if closing {
            ink = Color32::WHITE;
        }
        ui.painter().rect_filled(rect, 0.0, fill);
    }
    let font = FontId::new(10.0, icons());
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, glyph, font, ink);
    r
}

/// The search box: a magnifier, and an accent line while typing.
pub fn search(ui: &mut egui::Ui, text: &mut String, hint: &str) -> Response {
    let p = palette(ui);
    let edit = egui::TextEdit::singleline(text)
        .hint_text(hint)
        .margin(egui::Margin { left: 10, right: 32, top: 6, bottom: 6 })
        .desired_width(f32::INFINITY);
    let r = ui
        .scope(|ui| {
            ui.visuals_mut().selection.stroke = Stroke::new(1.0, p.control_line);
            ui.add(edit)
        })
        .inner;
    let painter = ui.painter();
    let at = pos2(r.rect.right() - 17.0, r.rect.center().y);
    painter.text(at, Align2::CENTER_CENTER, icon::SEARCH, FontId::new(12.0, icons()), p.muted);
    let (width, color) = if r.has_focus() { (2.0, p.accent) } else { (1.0, p.muted) };
    let y = r.rect.bottom() - width / 2.0;
    painter.hline((r.rect.left() + 2.0)..=(r.rect.right() - 2.0), y, Stroke::new(width, color));
    r
}

/// The raised box Windows 11 groups settings in.
pub fn card<R>(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = palette(ui);
    egui::Frame::NONE
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(18, 14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui)
        })
        .inner
}
