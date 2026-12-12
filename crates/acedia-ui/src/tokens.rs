#![forbid(unsafe_code)]

use rune::Color;
use rune::tok::{Family, TextStyle};

pub const VIEWPORT_W: f32 = 1280.0;
pub const VIEWPORT_H: f32 = 760.0;
pub const MIN_W: f32 = 980.0;
pub const MIN_H: f32 = 620.0;
pub const TOP_BAR_H: f32 = 44.0;
pub const PANEL_HEADER_H: f32 = 36.0;
pub const PANEL_PADDING: f32 = 14.0;
pub const PANEL_RADIUS: f32 = 10.0;

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub bg: Color,
    pub canvas: Color,
    pub surface: Color,
    pub alt: Color,
    pub hover: Color,
    pub active: Color,
    pub border: Color,
    pub focus: Color,
    pub ink: Color,
    pub secondary: Color,
    pub muted: Color,
    pub inverse: Color,
    pub solid: Color,
    pub track: Color,
    pub grid: Color,
    pub shadow: Color,
}

impl Theme {
    pub fn gray(lightness: f32, alpha: f32) -> Color {
        Color::from_oklab([lightness.clamp(0.0, 1.0), 0.0, 0.0, alpha.clamp(0.0, 1.0)])
    }

    pub fn for_appearance(dark: bool) -> Self {
        if dark {
            Self {
                bg: Self::gray(0.085, 1.0),
                canvas: Self::gray(0.120, 1.0),
                surface: Self::gray(0.155, 0.96),
                alt: Self::gray(0.195, 0.96),
                hover: Self::gray(0.245, 1.0),
                active: Self::gray(0.300, 1.0),
                border: Self::gray(0.960, 0.11),
                focus: Self::gray(0.960, 0.48),
                ink: Self::gray(0.950, 1.0),
                secondary: Self::gray(0.700, 1.0),
                muted: Self::gray(0.485, 1.0),
                inverse: Self::gray(0.090, 1.0),
                solid: Self::gray(0.930, 1.0),
                track: Self::gray(0.960, 0.09),
                grid: Self::gray(0.960, 0.055),
                shadow: Self::gray(0.0, 0.35),
            }
        } else {
            Self {
                bg: Self::gray(0.960, 1.0),
                canvas: Self::gray(0.935, 1.0),
                surface: Self::gray(0.990, 0.98),
                alt: Self::gray(0.925, 0.98),
                hover: Self::gray(0.875, 1.0),
                active: Self::gray(0.820, 1.0),
                border: Self::gray(0.075, 0.13),
                focus: Self::gray(0.075, 0.40),
                ink: Self::gray(0.120, 1.0),
                secondary: Self::gray(0.380, 1.0),
                muted: Self::gray(0.525, 1.0),
                inverse: Self::gray(0.985, 1.0),
                solid: Self::gray(0.135, 1.0),
                track: Self::gray(0.075, 0.10),
                grid: Self::gray(0.075, 0.05),
                shadow: Self::gray(0.0, 0.12),
            }
        }
    }

    pub fn all_colors(self) -> [Color; 16] {
        [
            self.bg,
            self.canvas,
            self.surface,
            self.alt,
            self.hover,
            self.active,
            self.border,
            self.focus,
            self.ink,
            self.secondary,
            self.muted,
            self.inverse,
            self.solid,
            self.track,
            self.grid,
            self.shadow,
        ]
    }
}

pub fn lc(value: &str) -> String {
    value.to_lowercase().replace('·', " ")
}

pub const FONT_PANEL: TextStyle = TextStyle::new(12.5, 540.0).lh(18.0);
pub const FONT_BODY: TextStyle = TextStyle::new(12.0, 420.0).lh(18.0);
pub const FONT_LABEL: TextStyle = TextStyle::new(11.0, 520.0).lh(16.0);
pub const FONT_MONO: TextStyle = TextStyle::new(11.0, 430.0)
    .lh(16.0)
    .family(Family::SystemMono)
    .features("'tnum' 1");
pub const FONT_MICRO: TextStyle = TextStyle::new(10.0, 440.0)
    .lh(15.0)
    .family(Family::SystemMono)
    .features("'tnum' 1");
pub const FONT_LARGE: TextStyle = TextStyle::new(17.0, 580.0).lh(23.0).features("'tnum' 1");
