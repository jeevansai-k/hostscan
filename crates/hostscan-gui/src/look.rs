//! Colours, type and sizes. The window is always dark.

use std::sync::Arc;

use eframe::egui::epaint::text::VariationCoords;
use eframe::egui::text::{LayoutJob, TextFormat, TextWrapping};
use eframe::egui::{
    Color32, Context, FontData, FontDefinitions, FontFamily, FontId, Stroke, Theme, vec2,
};

use crate::desktop::Settings;
use crate::report::Tier;

/// Height of the strip at the top that content scrolls under.
pub(crate) const HEADER: f32 = 64.0;
pub(crate) const SIDEBAR: f32 = 220.0;
/// Space between the edge of the page and its content.
pub(crate) const MARGIN: f32 = 36.0;

/// Neutral greys with one accent. The other colours mean something: how urgent
/// a package is, from warm and bright to cool and dark. They were chosen with a
/// simulation of colour blindness, so that no two of the six look alike, even
/// if a level is missing and others are next to each other.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Look {
    pub(crate) window: Color32,
    pub(crate) sidebar: Color32,
    pub(crate) panel: Color32,
    /// Something that lies on a track, such as the chosen filter.
    pub(crate) raised: Color32,
    pub(crate) text: Color32,
    pub(crate) secondary: Color32,
    /// For drawings. Too faint for text.
    pub(crate) faint: Color32,
    pub(crate) line: Color32,
    /// For fields, tracks and quiet buttons.
    pub(crate) fill: Color32,
    pub(crate) hover: Color32,
    pub(crate) press: Color32,
    pub(crate) accent: Color32,
    pub(crate) on_accent: Color32,
    pub(crate) red: Color32,
    pub(crate) amber: Color32,
    pub(crate) planned: Color32,
    pub(crate) low: Color32,
    /// Packages without known vulnerabilities. For drawings, too dark for text.
    pub(crate) clean: Color32,
    /// Packages that were not checked. For drawings, too dark for text.
    pub(crate) unknown: Color32,
    pub(crate) reduced_motion: bool,
}

impl Look {
    pub(crate) fn new(settings: Settings) -> Self {
        let mut look = Self {
            window: Color32::from_rgb(18, 18, 20),
            sidebar: Color32::from_rgb(12, 12, 14),
            panel: Color32::from_rgb(27, 27, 30),
            raised: Color32::from_rgb(58, 58, 64),
            text: Color32::from_rgb(237, 237, 239),
            secondary: Color32::from_rgb(161, 161, 170),
            faint: Color32::from_rgb(74, 74, 82),
            line: Color32::from_white_alpha(18),
            fill: Color32::from_white_alpha(15),
            hover: Color32::from_white_alpha(9),
            press: Color32::from_white_alpha(24),
            accent: Color32::from_rgb(98, 196, 158),
            on_accent: Color32::from_rgb(8, 28, 20),
            red: Color32::from_rgb(232, 118, 108),
            amber: Color32::from_rgb(239, 172, 19),
            planned: Color32::from_rgb(233, 239, 156),
            low: Color32::from_rgb(107, 166, 239),
            clean: Color32::from_rgb(33, 120, 78),
            unknown: Color32::from_rgb(130, 94, 186),
            reduced_motion: settings.reduced_motion,
        };
        if settings.more_contrast {
            look.window = Color32::from_rgb(10, 10, 11);
            look.secondary = Color32::from_rgb(208, 208, 214);
            look.faint = Color32::from_rgb(128, 128, 136);
            look.line = Color32::from_white_alpha(110);
        }
        look
    }

    pub(crate) fn tier(&self, tier: Tier) -> Color32 {
        match tier {
            Tier::ActNow => self.red,
            Tier::High => self.amber,
            Tier::Planned => self.planned,
            Tier::Low => self.low,
        }
    }

    pub(crate) fn hairline(&self) -> Stroke {
        Stroke::new(1.0, self.line)
    }

    /// Passes the colours on to the few built-in widgets that are used.
    pub(crate) fn apply(&self, ctx: &Context) {
        ctx.set_theme(Theme::Dark);
        ctx.style_mut_of(Theme::Dark, |style| {
            let visuals = &mut style.visuals;
            visuals.override_text_color = Some(self.text);
            visuals.panel_fill = self.window;
            visuals.window_fill = self.panel;
            visuals.window_stroke = self.hairline();
            visuals.text_cursor.stroke.color = self.accent;
            visuals.selection.bg_fill = self.accent.gamma_multiply(0.35);
            visuals.selection.stroke = Stroke::new(1.0, self.text);
            style.spacing.item_spacing = vec2(8.0, 0.0);
            style.interaction.selectable_labels = true;
        });
    }
}

/// Size, weight and kind of text. The rest follows from the size.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Type {
    size: f32,
    weight: f32,
    is_mono: bool,
}

impl Type {
    pub(crate) const DISPLAY: Self = Self::new(36.0, 540.0);
    pub(crate) const TITLE: Self = Self::new(18.0, 560.0);
    pub(crate) const HEADING: Self = Self::new(15.0, 560.0);
    pub(crate) const BODY: Self = Self::new(14.0, 400.0);
    pub(crate) const STRONG: Self = Self::new(14.0, 540.0);
    pub(crate) const SMALL: Self = Self::new(12.5, 410.0);
    pub(crate) const LABEL: Self = Self::new(12.5, 540.0);
    /// Numbers, versions and identifiers, whose digits line up.
    pub(crate) const CODE: Self = Self::mono(12.5, 420.0);

    pub(crate) const fn new(size: f32, weight: f32) -> Self {
        Self {
            size,
            weight,
            is_mono: false,
        }
    }

    pub(crate) const fn mono(size: f32, weight: f32) -> Self {
        Self {
            size,
            weight,
            is_mono: true,
        }
    }

    /// Large letters look too far apart, small ones too close.
    fn tracking(self) -> f32 {
        let factor = match self.size {
            s if s >= 26.0 => -0.034,
            s if s >= 18.0 => -0.018,
            s if s >= 14.0 => -0.004,
            _ => 0.004,
        };
        self.size * factor
    }

    /// Lines of large text can be closer together.
    fn leading(self) -> f32 {
        let factor = match self.size {
            s if s >= 26.0 => 1.1,
            s if s >= 18.0 => 1.25,
            _ => 1.48,
        };
        (self.size * factor).round()
    }

    pub(crate) fn format(self, color: Color32) -> TextFormat {
        let family = if self.is_mono {
            FontFamily::Monospace
        } else {
            FontFamily::Proportional
        };
        TextFormat {
            font_id: FontId::new(self.size, family),
            extra_letter_spacing: self.tracking(),
            line_height: Some(self.leading()),
            coords: VariationCoords::new([(b"wght", self.weight)]),
            color,
            ..TextFormat::default()
        }
    }

    pub(crate) fn job(self, text: &str, color: Color32) -> LayoutJob {
        LayoutJob::single_section(text.to_owned(), self.format(color))
    }

    /// One line that ends in "…" if it does not fit.
    pub(crate) fn line(self, text: &str, color: Color32, width: f32) -> LayoutJob {
        let mut job = self.job(text, color);
        job.wrap = TextWrapping {
            max_width: width.max(0.0),
            max_rows: 1,
            break_anywhere: true,
            ..TextWrapping::default()
        };
        job
    }
}

pub(crate) fn install_font(ctx: &Context) {
    let mut fonts = FontDefinitions::empty();
    for (name, data, family, other) in [
        (
            "Geist",
            &include_bytes!("../assets/Geist.ttf")[..],
            FontFamily::Proportional,
            "Geist Mono",
        ),
        (
            "Geist Mono",
            &include_bytes!("../assets/GeistMono.ttf")[..],
            FontFamily::Monospace,
            "Geist",
        ),
    ] {
        fonts
            .font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(data)));
        fonts
            .families
            .insert(family, vec![name.to_owned(), other.to_owned()]);
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use eframe::egui::Rgba;

    use super::*;

    /// Contrast as in WCAG.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let luminance = |color: Color32| {
            let color = Rgba::from(color);
            0.2126 * color.r() + 0.7152 * color.g() + 0.0722 * color.b() + 0.05
        };
        let (a, b) = (luminance(a), luminance(b));
        a.max(b) / a.min(b)
    }

    /// Text must have a contrast of at least 4.5 to 1.
    #[test]
    fn everything_can_be_read() {
        for more_contrast in [false, true] {
            let look = Look::new(Settings {
                more_contrast,
                ..Settings::default()
            });
            for background in [look.window, look.sidebar, look.panel] {
                for color in [
                    look.text,
                    look.secondary,
                    look.accent,
                    look.red,
                    look.amber,
                    look.planned,
                    look.low,
                ] {
                    let ratio = contrast(color, background);
                    assert!(ratio >= 4.5, "{color:?} on {background:?}: {ratio}");
                }
            }
            for drawing in [look.clean, look.unknown] {
                assert!(contrast(drawing, look.window) >= 3.0, "{drawing:?}");
            }
            assert!(contrast(look.text, look.raised) >= 4.5);
            assert!(contrast(look.on_accent, look.accent) >= 4.5);
        }
    }
}
