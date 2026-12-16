use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "暗色主题",
            Self::Light => "亮色主题",
        }
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode, zoom: f32) {
    let mut visuals = match mode {
        ThemeMode::Dark => {
            let mut v = Visuals::dark();
            v.panel_fill = Color32::from_rgb(20, 22, 28);
            v.window_fill = Color32::from_rgb(26, 29, 36);
            v.extreme_bg_color = Color32::from_rgb(15, 17, 22);
            v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(45, 50, 62));
            v.selection.bg_fill = Color32::from_rgb(59, 130, 246);
            v.hyperlink_color = Color32::from_rgb(96, 165, 250);
            v
        }
        ThemeMode::Light => {
            let mut v = Visuals::light();
            v.panel_fill = Color32::from_rgb(248, 250, 252);
            v.window_fill = Color32::from_rgb(255, 255, 255);
            v.extreme_bg_color = Color32::from_rgb(241, 245, 249);
            v.selection.bg_fill = Color32::from_rgb(37, 99, 235);
            v.hyperlink_color = Color32::from_rgb(37, 99, 235);
            v
        }
    };

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = Style {
        visuals,
        ..Style::default()
    };
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.url_in_tooltip = true;

    ctx.set_theme(match mode {
        ThemeMode::Dark => egui::ThemePreference::Dark,
        ThemeMode::Light => egui::ThemePreference::Light,
    });
    ctx.set_style_of(
        match mode {
            ThemeMode::Dark => egui::Theme::Dark,
            ThemeMode::Light => egui::Theme::Light,
        },
        style,
    );
    ctx.set_pixels_per_point(zoom);
}
