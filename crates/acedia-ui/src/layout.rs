#![forbid(unsafe_code)]

use crate::state::{AppState, PanelKind};

const MARGIN: f32 = 16.0;
const GUTTER: f32 = 16.0;
const TOP: f32 = 56.0;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub fn right(self) -> f32 {
        self.x + self.w
    }

    fn bottom(self) -> f32 {
        self.y + self.h
    }

    fn area(self) -> f32 {
        self.w.max(0.0) * self.h.max(0.0)
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.x < other.right()
            && self.right() > other.x
            && self.y < other.bottom()
            && self.bottom() > other.y
    }
}

fn columns(workspace: usize) -> (&'static [f32], usize) {
    match workspace {
        0 => (&[0.22, 0.53, 0.25], 3),
        1 => (&[0.36, 0.64], 2),
        2 => (&[0.28, 0.34, 0.38], 3),
        3 => (&[0.40, 0.60], 2),
        4 => (&[0.50, 0.50], 2),
        5 => (&[0.32, 0.68], 2),
        _ => (&[0.44, 0.56], 2),
    }
}

fn column_of(kind: PanelKind) -> usize {
    match kind {
        PanelKind::Tasks
        | PanelKind::Findings
        | PanelKind::Agents
        | PanelKind::Assets
        | PanelKind::Approvals
        | PanelKind::Settings => 0,
        PanelKind::Exploration
        | PanelKind::Traffic
        | PanelKind::Coverage
        | PanelKind::Tools
        | PanelKind::Workspace
        | PanelKind::Integrations
        | PanelKind::Browser
        | PanelKind::Reports
        | PanelKind::Logs
        | PanelKind::Activity => 1,
        PanelKind::Chat | PanelKind::Models => 2,
    }
}

pub fn reflow(state: &mut AppState) {
    let (width_fractions, column_count) = columns(state.active_workspace);
    let usable_width = (state.viewport_w - MARGIN * 2.0).max(120.0);
    let mut present = Vec::new();
    for (column, _) in width_fractions.iter().enumerate().take(column_count) {
        let has_panels = state.panels.iter().any(|panel| {
            panel.workspace == state.active_workspace
                && !panel.minimized
                && column_of(panel.kind).min(column_count - 1) == column
        });
        if has_panels {
            present.push((column, width_fractions[column]));
        }
    }
    let total_fraction: f32 = present
        .iter()
        .map(|(_, fraction)| fraction)
        .sum::<f32>()
        .max(0.001);
    for &(column, fraction) in &present {
        let prior_fraction: f32 = present
            .iter()
            .take_while(|(index, _)| *index < column)
            .map(|(_, fraction)| fraction)
            .sum();
        let x0 = MARGIN + usable_width * prior_fraction / total_fraction;
        let x1 = MARGIN + usable_width * (prior_fraction + fraction) / total_fraction;
        let mut kinds: Vec<PanelKind> = PanelKind::ALL
            .into_iter()
            .filter(|kind| {
                state.panels.iter().any(|panel| {
                    panel.workspace == state.active_workspace
                        && !panel.minimized
                        && panel.kind == *kind
                        && column_of(panel.kind).min(column_count - 1) == column
                })
            })
            .collect();
        kinds.sort_by_key(|kind| {
            PanelKind::ALL
                .iter()
                .position(|candidate| candidate == kind)
                .unwrap_or(0)
        });
        let count = kinds.len().max(1);
        for (row, kind) in kinds.into_iter().enumerate() {
            let row_top = TOP
                + (state.viewport_h - TOP - MARGIN) * row as f32 / count as f32
                + row as f32 * GUTTER;
            let row_bottom = if row + 1 == count {
                state.viewport_h - MARGIN
            } else {
                TOP + (state.viewport_h - TOP - MARGIN) * (row + 1) as f32 / count as f32
                    + row as f32 * GUTTER
            };
            if let Some(panel) = state.panels.iter_mut().find(|panel| panel.kind == kind) {
                panel.x = x0;
                panel.y = row_top;
                panel.w = (x1
                    - x0
                    - if column + 1 < column_count {
                        GUTTER
                    } else {
                        0.0
                    })
                .max(160.0);
                panel.h = (row_bottom - row_top).max(120.0);
            }
        }
    }
}

pub fn stage_geometry(state: &AppState) -> Vec<(PanelKind, Rect)> {
    let mut clone = state.clone();
    reflow(&mut clone);
    clone
        .panels
        .into_iter()
        .filter(|panel| panel.workspace == clone.active_workspace && !panel.minimized)
        .map(|panel| {
            (
                panel.kind,
                Rect {
                    x: panel.x,
                    y: panel.y,
                    w: panel.w,
                    h: panel.h,
                },
            )
        })
        .collect()
}

pub fn fills_viewport(state: &AppState, epsilon: f32) -> bool {
    let cells = stage_geometry(state);
    let workspace_area = (state.viewport_w - 2.0 * MARGIN) * (state.viewport_h - TOP - MARGIN);
    let gutters = 16.0 * (state.viewport_w + state.viewport_h);
    let area: f32 = cells.iter().map(|(_, rect)| rect.area()).sum();
    if workspace_area <= 0.0 || area < workspace_area - gutters.max(epsilon) {
        return false;
    }
    for (index, (_, first)) in cells.iter().enumerate() {
        if first.x < 0.0
            || first.y < 56.0
            || first.right() > state.viewport_w + epsilon
            || first.bottom() > state.viewport_h + epsilon
        {
            return false;
        }
        for (_, later) in cells.iter().skip(index + 1) {
            if first.overlaps(*later) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    #[test]
    fn every_workspace_is_fully_tiled_without_overlap() {
        for workspace in 0..6 {
            let mut state = AppState::demo();
            state.switch_workspace(workspace);
            for (w, h) in [
                (1280.0, 760.0),
                (980.0, 620.0),
                (1920.0, 1080.0),
                (900.0, 1100.0),
            ] {
                state.handle_viewport_resize(w, h);
                let cells = stage_geometry(&state);
                assert!(
                    !cells.is_empty(),
                    "workspace {workspace} is empty at {w}×{h}"
                );
                for (i, (_, first)) in cells.iter().enumerate() {
                    assert!(first.w >= 160.0 && first.h >= 120.0);
                    for (_, later) in cells.iter().skip(i + 1) {
                        assert!(
                            !first.overlaps(*later),
                            "workspace {workspace} overlaps at {w}×{h}"
                        );
                    }
                }
                for (_, rect) in &cells {
                    assert!(rect.right() <= w);
                    assert!(rect.bottom() <= h);
                }
            }
        }
    }

    #[test]
    fn responsive_tiling_uses_the_whole_large_viewport() {
        let mut state = AppState::demo();
        state.handle_viewport_resize(1920.0, 1080.0);
        let task = state.panel(PanelKind::Tasks);
        assert!(
            task.w > 380.0,
            "fullscreen side panel did not grow: {}",
            task.w
        );
        let graph = state.panel(PanelKind::Exploration);
        assert!(graph.w > 950.0);
        assert_eq!(graph.h, 1008.0);
    }
}
