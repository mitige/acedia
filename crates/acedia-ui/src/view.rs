#![forbid(unsafe_code)]

use crate::panels;
use crate::state::{AppState, PanelKind, UiOp};
use crate::tokens::*;
use rune::tok::motion;
use rune::{Align, Cursor, Drag, El, Phase, ScrollSpec, Shape, Tx, canvas, col, el, row, text};

pub trait UiHostState: 'static {
    fn ui_mut(&mut self) -> &mut AppState;
}

impl UiHostState for AppState {
    fn ui_mut(&mut self) -> &mut AppState {
        self
    }
}

pub(crate) fn action<S: UiHostState>(node: El, f: impl Fn(&mut AppState) + 'static) -> El {
    node.on_press(move |state: &mut S| f(state.ui_mut()))
}

pub(crate) fn chip(key: &str, label: &str, active: bool, theme: Theme) -> El {
    let label = lc(label);
    el().key(key.to_owned())
        .role("button")
        .label(label.clone())
        .h(26.0)
        .px(10.0)
        .radius(6.0)
        .continuous_corners()
        .center()
        .cursor(Cursor::Pointer)
        .fill(if active { theme.solid } else { theme.alt })
        .border(1.0, if active { theme.solid } else { theme.border })
        .hover(if active { theme.solid } else { theme.hover })
        .press(if active { theme.solid } else { theme.active })
        .motion(motion::SNAPPY)
        .child(
            text(label)
                .font(FONT_LABEL)
                .color(if active { theme.inverse } else { theme.ink }),
        )
}

/// Capture the rendered identity, not whichever row is active at poll time.
pub(crate) fn queued_chip<S: UiHostState>(
    key: &str,
    label: &str,
    theme: Theme,
    operation: Option<UiOp>,
) -> El {
    match operation {
        Some(operation) => action::<S>(chip(key, label, false, theme), move |state| {
            state.pending_ops.push(operation.clone());
        }),
        None => disabled_chip(key, label, theme),
    }
}

pub(crate) fn disabled_chip(key: &str, label: &str, theme: Theme) -> El {
    let label = lc(label);
    el().key(key.to_owned())
        .role("button")
        .label(label.clone())
        .description(format!("disabled: {label}"))
        .disabled(true)
        .h(26.0)
        .px(10.0)
        .radius(6.0)
        .center()
        .cursor(Cursor::NotAllowed)
        .fill(theme.surface)
        .border(1.0, theme.border)
        .child(text(label).font(FONT_LABEL).color(theme.muted))
}

pub(crate) fn hairline(theme: Theme) -> El {
    el().w_full().h(1.0).fill(theme.border)
}

pub(crate) fn body_text(value: &str, theme: Theme) -> El {
    text(lc(value))
        .font(FONT_BODY)
        .color(theme.secondary)
        .wrap()
}

pub(crate) fn key_value(label: &str, value: &str, theme: Theme) -> El {
    row()
        .w_full()
        .justify_between()
        .center_y()
        .gap(12.0)
        .child(text(lc(label)).font(FONT_MICRO).color(theme.muted))
        .child(text(lc(value)).font(FONT_MONO).color(theme.ink).truncate())
}

pub(crate) fn meter(fraction: f32, theme: Theme) -> El {
    let fraction = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    el().w_full().h(4.0).radius(2.0).fill(theme.track).child(
        el().w((fraction * 100.0).max(0.0))
            .h_full()
            .fill(theme.solid),
    )
}

pub(crate) fn stat(label: &str, value: &str, theme: Theme) -> El {
    col()
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(text(lc(value)).font(FONT_LARGE).color(theme.ink).truncate())
        .child(text(lc(label)).font(FONT_MICRO).color(theme.muted))
}

pub(crate) fn list_row(
    key: &str,
    title: &str,
    subtitle: &str,
    right: &str,
    selected: bool,
    theme: Theme,
) -> El {
    let right = (!right.is_empty()).then(|| {
        text(lc(right))
            .font(FONT_MICRO)
            .color(if selected {
                theme.inverse
            } else {
                theme.secondary
            })
            .truncate()
    });
    let mut side = el().w(88.0).min_w(0.0).align(Align::End);
    if let Some(right) = right {
        side = side.child(right);
    }
    el().key(key.to_owned())
        .w_full()
        .px(10.0)
        .py(9.0)
        .radius(7.0)
        .fill(if selected { theme.solid } else { theme.alt })
        .border(1.0, if selected { theme.solid } else { theme.border })
        .cursor(Cursor::Pointer)
        .hover(if selected { theme.solid } else { theme.hover })
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(lc(title))
                                .font(FONT_BODY)
                                .color(if selected { theme.inverse } else { theme.ink })
                                .truncate(),
                        )
                        .child(
                            text(lc(subtitle))
                                .font(FONT_MICRO)
                                .color(if selected { theme.inverse } else { theme.muted })
                                .truncate(),
                        ),
                )
                .child(side),
        )
}

fn floating_panel<S: UiHostState>(
    state: &AppState,
    panel: &crate::state::FloatingPanel,
    theme: Theme,
) -> El {
    let kind = panel.kind;
    let focused = state.focused_panel == kind;
    let header = row()
        .key(format!("drag-{}", kind.title()))
        .w_full()
        .h(PANEL_HEADER_H)
        .px(PANEL_PADDING)
        .justify_between()
        .center_y()
        .border_sides([0.0, 0.0, 1.0, 0.0], theme.border)
        .cursor(if state.panels_locked {
            Cursor::Default
        } else if panel.drag_origin.is_some() {
            Cursor::Grabbing
        } else {
            Cursor::Grab
        })
        .on_drag(move |host: &mut S, drag: &mut Drag, _tx: &mut Tx| {
            let state = host.ui_mut();
            if state.panels_locked {
                if matches!(drag.phase, Phase::Down) {
                    state.focus_panel(kind);
                }
                return;
            }
            match drag.phase {
                Phase::Down => {
                    if drag.clicks >= 2 {
                        state.toggle_maximize(kind);
                        return;
                    }
                    state.focus_panel(kind);
                    let panel = state.panel_mut(kind);
                    panel.restore_rect = None;
                    panel.drag_origin = Some((panel.x, panel.y));
                }
                Phase::Move => {
                    let Some((x, y)) = state.panel(kind).drag_origin else {
                        return;
                    };
                    if drag.cancelled() {
                        let panel = state.panel_mut(kind);
                        panel.x = x;
                        panel.y = y;
                    } else {
                        let original = state.panel(kind).clone();
                        let (x, y) =
                            state.clamp_panel_position(&original, x + drag.dx, y + drag.dy);
                        let panel = state.panel_mut(kind);
                        panel.x = x;
                        panel.y = y;
                    }
                }
                Phase::Up => {
                    let panel = state.panel_mut(kind);
                    if drag.cancelled()
                        && let Some((x, y)) = panel.drag_origin
                    {
                        panel.x = x;
                        panel.y = y;
                    }
                    panel.drag_origin = None;
                }
            }
        })
        .child(text(kind.title()).font(FONT_PANEL).color(if focused {
            theme.ink
        } else {
            theme.secondary
        }))
        .child(action::<S>(
            el().key(format!("min-{}", kind.title()))
                .role("button")
                .label(format!("diminish {}", kind.title()))
                .size(22.0, 22.0)
                .radius(6.0)
                .center()
                .cursor(Cursor::Pointer)
                .hover(theme.hover)
                .press(theme.active)
                .child(text("–").font(FONT_LABEL).color(theme.secondary)),
            move |state| state.toggle_minimize(kind),
        ));
    let inner_width = (panel.w - PANEL_PADDING * 2.0).max(120.0);
    let content = panels::panel_body::<S>(state, kind, inner_width, theme);
    let body = col()
        .key(format!("scroll-{}", kind.title()))
        .w_full()
        .grow(1.0)
        .px(PANEL_PADDING)
        .py(12.0)
        .scroll(ScrollSpec::default())
        .child(content.w(inner_width));
    let grip = el()
        .key(format!("resize-{}", kind.title()))
        .role("button")
        .label(format!("resize {}", kind.title()))
        .absolute(panel.w - 24.0, panel.h - 24.0)
        .size(22.0, 22.0)
        .cursor(Cursor::ResizeNwse)
        .child(
            canvas(
                Shape::new()
                    .line(
                        [20.0, 10.0],
                        [10.0, 20.0],
                        1.0,
                        rune::LineCap::Round,
                        theme.muted,
                    )
                    .line(
                        [20.0, 16.0],
                        [16.0, 20.0],
                        1.0,
                        rune::LineCap::Round,
                        theme.muted,
                    )
                    .view_box(22.0, 22.0),
            )
            .w_full()
            .h_full(),
        )
        .on_drag(move |host: &mut S, drag: &mut Drag, _tx: &mut Tx| {
            let state = host.ui_mut();
            if state.panels_locked {
                if matches!(drag.phase, Phase::Down) {
                    state.focus_panel(kind);
                }
                return;
            }
            match drag.phase {
                Phase::Down => {
                    state.focus_panel(kind);
                    let panel = state.panel_mut(kind);
                    panel.restore_rect = None;
                    panel.resize_origin = Some((panel.w, panel.h));
                }
                Phase::Move => {
                    let Some((w, h)) = state.panel(kind).resize_origin else {
                        return;
                    };
                    let (w, h) = state.clamp_panel_size(kind, w + drag.dx, h + drag.dy);
                    let panel = state.panel_mut(kind);
                    panel.w = w;
                    panel.h = h;
                }
                Phase::Up => {
                    if drag.cancelled() {
                        let _ = state.cancel_active_drag();
                    } else {
                        state.panel_mut(kind).resize_origin = None;
                    }
                }
            }
        });
    let panel_el = col()
        .key(kind.key_id())
        .absolute(panel.x, panel.y)
        .size(panel.w, panel.h)
        .radius(PANEL_RADIUS)
        .continuous_corners()
        .backdrop_blur(if state.panels_locked { 0.0 } else { 20.0 })
        .fill(theme.surface)
        .border(1.0, if focused { theme.focus } else { theme.border })
        .shadow(
            8.0,
            if state.panels_locked { 0.0 } else { 24.0 },
            theme.shadow,
        )
        .on_background_press(move |host: &mut S| host.ui_mut().focus_panel(kind))
        .child(header)
        .child(body);
    if state.panels_locked {
        panel_el
    } else {
        panel_el.child(grip)
    }
}

pub fn view_for_state<S: UiHostState>(state: &AppState) -> El {
    let theme = Theme::for_appearance(state.dark);
    let mut workspaces = row().gap(4.0).center_y();
    for (index, number) in state.workspaces.iter().enumerate() {
        let active = index == state.active_workspace;
        workspaces = workspaces.child(action::<S>(
            el().key(format!("ws-{index}"))
                .role("button")
                .label(format!("workspace {number}"))
                .size(26.0, 26.0)
                .radius(6.0)
                .continuous_corners()
                .center()
                .cursor(Cursor::Pointer)
                .fill(if active { theme.solid } else { theme.alt })
                .border(1.0, if active { theme.solid } else { theme.border })
                .child(text(format!("{number}")).font(FONT_MICRO).color(if active {
                    theme.inverse
                } else {
                    theme.secondary
                })),
            move |state| state.switch_workspace(index),
        ));
    }
    let mut left = row()
        .gap(14.0)
        .center_y()
        .child(text("acedia").font(FONT_PANEL).color(theme.ink))
        .child(workspaces);
    let minimized: Vec<PanelKind> = state
        .panels
        .iter()
        .filter(|p| p.workspace == state.active_workspace && p.minimized)
        .map(|p| p.kind)
        .collect();
    if !minimized.is_empty() {
        let mut dock = row().key("dock-bar").gap(5.0).center_y();
        for kind in minimized {
            dock = dock.child(action::<S>(
                chip(
                    &format!("dock-{}", kind.title()),
                    kind.title(),
                    false,
                    theme,
                ),
                move |state| state.toggle_minimize(kind),
            ));
        }
        left = left.child(dock);
    }
    let controls = row()
        .gap(6.0)
        .center_y()
        .child(queued_chip::<S>(
            "save-project",
            "save",
            theme,
            state.workspace_error.is_none().then_some(UiOp::Save),
        ))
        // "new task" asks for the title, the company and the authorized
        // targets. it no longer creates an empty draft without a target.
        .child(action::<S>(
            chip("new-task", "new task", state.task_form.open, theme),
            |state| {
                if state.task_form.open {
                    state.cancel_forms();
                } else {
                    state.open_task_form();
                    state.show_panel(PanelKind::Tasks);
                }
            },
        ))
        .child(action::<S>(
            chip(
                "toggle-panel-lock",
                if state.panels_locked {
                    "float panels"
                } else {
                    "lock panels"
                },
                false,
                theme,
            ),
            |state| state.toggle_panels_locked(),
        ))
        .child(action::<S>(
            chip(
                "toggle-theme",
                if state.dark { "dark" } else { "light" },
                false,
                theme,
            ),
            |state| state.dark = !state.dark,
        ))
        .child(
            el().key("window-minimize")
                .role("button")
                .label("minimize window")
                .size(26.0, 26.0)
                .radius(6.0)
                .center()
                .fill(theme.alt)
                .border(1.0, theme.border)
                .cursor(Cursor::Pointer)
                .on_press_tx(|_s: &mut S, tx: &mut Tx| tx.minimize())
                .child(text("–").font(FONT_LABEL).color(theme.secondary)),
        )
        .child(
            el().key("window-close")
                .role("button")
                .label("close window")
                .size(26.0, 26.0)
                .radius(6.0)
                .center()
                .fill(theme.alt)
                .border(1.0, theme.border)
                .cursor(Cursor::Pointer)
                .on_press_tx(|_s: &mut S, tx: &mut Tx| tx.close_window())
                .child(text("×").font(FONT_LABEL).color(theme.secondary)),
        );
    let top = row()
        .key("top-bar")
        .w_full()
        .h(TOP_BAR_H)
        .px(16.0)
        .justify_between()
        .center_y()
        .fill(theme.surface)
        .border_sides([0.0, 0.0, 1.0, 0.0], theme.border)
        .window_drag()
        .child(left)
        .child(controls);
    let lines = (0..8).fold(Shape::new(), |shape, index| {
        let y = 72.0 + index as f32 * 88.0;
        shape.line(
            [0.0, y],
            [VIEWPORT_W, y],
            1.0,
            rune::LineCap::Butt,
            theme.grid,
        )
    });
    let canvas_el = canvas(lines.view_box(VIEWPORT_W, VIEWPORT_H))
        .w_full()
        .h_full()
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0));
    let mut stage = el()
        .key("workspace-stage")
        .w_full()
        .h_full()
        .fill(theme.bg)
        .on_layout(|host: &mut S, [_, _, w, h]| host.ui_mut().handle_viewport_resize(w, h))
        .child(canvas_el)
        .child(top);
    let mut visible: Vec<usize> = state
        .panels
        .iter()
        .enumerate()
        .filter(|(_, panel)| panel.workspace == state.active_workspace && !panel.minimized)
        .map(|(index, _)| index)
        .collect();
    visible.sort_by_key(|index| state.panels[*index].z_order);
    for index in visible {
        stage = stage.child(floating_panel::<S>(state, &state.panels[index], theme));
    }
    col().w_full().h_full().fill(theme.bg).child(stage)
}

pub fn view_for(state: &AppState) -> El {
    view_for_state::<AppState>(state)
}
