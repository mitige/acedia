#![forbid(unsafe_code)]
//! sober monochrome rune desktop, floating panels and dynamic workspaces.

mod forms;
mod graph;
mod host;
mod layout;
mod models;
mod panels;
mod state;
mod tokens;
mod view;

pub use acedia_runtime::TaskControl;
pub use graph::{CoverageLayout, ExplorationLayout, coverage_layout, exploration_layout};
pub use host::{
    DesktopShell, build_app, default_data_dir, default_layout_path, live_state, mask_proxy_url,
    run_desktop,
};
pub use layout::{Rect, fills_viewport, stage_geometry};
pub use state::{
    AppState, FloatingPanel, IntentControl, ModelView, PanelKind, SavedPanel, TaskRequest,
    UiLayout, UiOp,
};
pub use tokens::{
    FONT_BODY, FONT_LABEL, FONT_MICRO, FONT_MONO, FONT_PANEL, MIN_H, MIN_W, Theme, VIEWPORT_H,
    VIEWPORT_W, lc,
};
pub use view::{UiHostState, view_for, view_for_state};

#[cfg(test)]
mod runtime_tests;
#[cfg(test)]
mod tests;
