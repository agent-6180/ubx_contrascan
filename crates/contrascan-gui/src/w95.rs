//! Windows 95 look with UBX branding (#4A60FF header).

use eframe::egui::{self, Color32, Rounding, Stroke};

pub const BG: Color32 = Color32::from_rgb(192, 192, 192);
pub const LIGHT: Color32 = Color32::from_rgb(255, 255, 255);
pub const DARK: Color32 = Color32::from_rgb(128, 128, 128);
/// Helper text that must stay readable on the gray face.
pub const NOTE: Color32 = Color32::from_rgb(56, 56, 56);
pub const BLACK: Color32 = Color32::from_rgb(0, 0, 0);
pub const NAVY: Color32 = Color32::from_rgb(0, 0, 128);
pub const UBX_BLUE: Color32 = Color32::from_rgb(0x4A, 0x60, 0xFF);
pub const GREEN: Color32 = Color32::from_rgb(0, 110, 0);
pub const RED: Color32 = Color32::from_rgb(180, 0, 0);
pub const ORANGE: Color32 = Color32::from_rgb(190, 90, 0);

pub fn apply(ctx: &egui::Context) {
    let mut v = egui::Visuals::light();
    v.panel_fill = BG;
    v.window_fill = BG;
    v.extreme_bg_color = LIGHT; // text edits, tables
    v.faint_bg_color = Color32::from_rgb(232, 232, 232); // table stripes
    v.window_rounding = Rounding::ZERO;
    v.menu_rounding = Rounding::ZERO;
    v.window_stroke = Stroke::new(1.0_f32, BLACK);
    v.selection.bg_fill = NAVY;
    v.selection.stroke = Stroke::new(1.0_f32, LIGHT);
    v.hyperlink_color = NAVY;
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = Rounding::ZERO;
        w.fg_stroke = Stroke::new(1.0_f32, BLACK);
    }
    v.widgets.noninteractive.bg_fill = BG;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, DARK);
    v.widgets.inactive.bg_fill = BG;
    v.widgets.inactive.weak_bg_fill = BG;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, DARK);
    v.widgets.hovered.bg_fill = Color32::from_rgb(208, 208, 208);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(208, 208, 208);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BLACK);
    v.widgets.active.bg_fill = Color32::from_rgb(170, 170, 170);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(170, 170, 170);
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, BLACK);
    // "Open" paints the active window's title bar and open menus/combos: navy with white text, as in Windows 95.
    v.widgets.open.bg_fill = NAVY;
    v.widgets.open.weak_bg_fill = NAVY;
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, LIGHT);
    // egui keeps one style per theme and follows the system theme where it can read it (Windows).
    // Styling only the theme that is active at start left a PC in the other mode drawing with
    // egui's defaults, such as a pale selection under white text. Set both and pin the theme.
    ctx.set_theme(egui::ThemePreference::Light);
    ctx.set_visuals_of(egui::Theme::Light, v.clone());
    ctx.set_visuals_of(egui::Theme::Dark, v);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(6.0, 5.0);
        style.spacing.button_padding = egui::vec2(8.0, 3.0);
    });
}

fn bevel(painter: &egui::Painter, r: egui::Rect, raised: bool) {
    let (tl, br) = if raised { (LIGHT, BLACK) } else { (DARK, LIGHT) };
    painter.line_segment([r.left_top(), r.right_top()], Stroke::new(1.5_f32, tl));
    painter.line_segment([r.left_top(), r.left_bottom()], Stroke::new(1.5_f32, tl));
    painter.line_segment([r.left_bottom(), r.right_bottom()], Stroke::new(1.5_f32, br));
    painter.line_segment([r.right_top(), r.right_bottom()], Stroke::new(1.5_f32, br));
}

/// Grouped section with a bevelled border and a bold caption.
pub fn group<R>(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let inner = egui::Frame::none().fill(BG).inner_margin(egui::Margin::same(7.0)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(egui::RichText::new(title).strong().color(NAVY));
        ui.add_space(2.0);
        add(ui)
    });
    bevel(ui.painter(), inner.response.rect, false);
    bevel(ui.painter(), inner.response.rect.shrink(1.5), true);
    inner.inner
}

pub fn sunken<R>(ui: &mut egui::Ui, fill: Color32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let inner = egui::Frame::none().fill(fill).inner_margin(egui::Margin::same(4.0)).show(ui, add);
    bevel(ui.painter(), inner.response.rect, false);
    inner.inner
}

/// Bevelled push button that can be disabled.
pub fn button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let galley_w = (text.len() as f32 * 7.2 + 22.0).max(76.0);
    button_sized(ui, text, enabled, egui::vec2(galley_w, 24.0), false)
}

/// Bevelled button with an explicit size; `default` draws the heavy black
/// border Windows 95 used for the default (Enter) button.
pub fn button_sized(ui: &mut egui::Ui, text: &str, enabled: bool, size: egui::Vec2, default: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, if enabled { egui::Sense::click() } else { egui::Sense::hover() });
    if default && ui.is_rect_visible(rect) {
        ui.painter().rect_stroke(rect.expand(1.0), 0.0, Stroke::new(1.5_f32, BLACK));
    }
    let font = if default { 15.0 } else { 13.0 };
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let pressed = enabled && resp.is_pointer_button_down_on();
        p.rect_filled(rect, 0.0, BG);
        bevel(p, rect, !pressed);
        if resp.has_focus() {
            p.rect_stroke(rect.shrink(4.0), 0.0, Stroke::new(1.0_f32, DARK));
        }
        let pos = if pressed {
            rect.center() + egui::vec2(1.0, 1.0)
        } else {
            rect.center()
        };
        let color = if enabled { BLACK } else { DARK };
        p.text(pos, egui::Align2::CENTER_CENTER, text, egui::FontId::proportional(font), color);
    }
    resp
}

/// Windows 95 desktop teal, behind the splash dialog.
pub const TEAL: Color32 = Color32::from_rgb(0, 128, 128);

/// Dialog frame: grey face, black outline, hard drop shadow.
pub fn window_frame() -> egui::Frame {
    egui::Frame::window(&egui::Style::default())
        .fill(BG)
        .rounding(Rounding::ZERO)
        .stroke(Stroke::new(1.0_f32, BLACK))
        .shadow(egui::epaint::Shadow {
            offset: egui::vec2(3.0, 3.0),
            blur: 0.0,
            spread: 0.0,
            color: BLACK,
        })
        .inner_margin(egui::Margin::same(10.0))
}

/// Navy-to-UBX-blue caption strip, like an active Windows 95 title bar.
pub fn title_strip(ui: &mut egui::Ui, text: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::hover());
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.left_top(), NAVY);
    mesh.colored_vertex(rect.right_top(), UBX_BLUE);
    mesh.colored_vertex(rect.right_bottom(), UBX_BLUE);
    mesh.colored_vertex(rect.left_bottom(), NAVY);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    ui.painter().add(egui::Shape::mesh(mesh));
    ui.painter().text(
        rect.left_center() + egui::vec2(8.0, 0.0),
        egui::Align2::LEFT_CENTER,
        text,
        egui::FontId::proportional(14.0),
        LIGHT,
    );
}

/// Property-sheet style tab; the selected tab is raised and joins the page below.
pub fn tab(ui: &mut egui::Ui, text: &str, selected: bool, color: Color32) -> egui::Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), egui::FontId::proportional(13.0), color);
    let size = egui::vec2(galley.size().x + 22.0, if selected { 28.0 } else { 24.0 });
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size.x, 28.0), egui::Sense::click());
    let r = egui::Rect::from_min_size(egui::pos2(rect.left(), rect.bottom() - size.y), size);
    let p = ui.painter();
    p.rect_filled(r, 0.0, if selected { BG } else { Color32::from_rgb(180, 180, 180) });
    p.line_segment([r.left_bottom(), r.left_top()], Stroke::new(1.5_f32, LIGHT));
    p.line_segment([r.left_top(), r.right_top()], Stroke::new(1.5_f32, LIGHT));
    p.line_segment([r.right_top(), r.right_bottom()], Stroke::new(1.5_f32, BLACK));
    let font = egui::FontId::proportional(13.0);
    let pos = r.center();
    if selected {
        p.text(pos + egui::vec2(0.5, 0.0), egui::Align2::CENTER_CENTER, text, font.clone(), color);
    }
    p.text(pos, egui::Align2::CENTER_CENTER, text, font, color);
    resp
}

/// Window caption text: bold white on the navy title bar.
pub fn title(text: &str) -> egui::RichText {
    egui::RichText::new(text).strong().color(LIGHT)
}
