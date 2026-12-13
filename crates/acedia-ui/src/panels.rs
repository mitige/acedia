#![forbid(unsafe_code)]

use crate::forms;
use crate::graph::{LABEL_HEIGHT, LABEL_WIDTH, coverage_layout, exploration_layout};
use crate::state::{AppState, IntentControl, PanelKind, UiOp};
use crate::tokens::*;
use crate::view::{
    UiHostState, action, body_text, chip, disabled_chip, hairline, key_value, list_row, meter,
    queued_chip, stat,
};
use acedia_core::{FindingStatus, NodeKind, NodeStatus, VerificationStatus};
use rune::{Cursor, Shape, canvas, col, el, row, text};

pub(crate) fn panel_body<S: UiHostState>(
    state: &AppState,
    kind: PanelKind,
    width: f32,
    theme: Theme,
) -> rune::El {
    match kind {
        PanelKind::Tasks => tasks::<S>(state, width, theme),
        PanelKind::Exploration => exploration::<S>(state, width, theme),
        PanelKind::Chat => chat::<S>(state, theme),
        PanelKind::Findings => findings::<S>(state, theme),
        PanelKind::Traffic => traffic::<S>(state, width, theme),
        PanelKind::Coverage => coverage(state, width, theme),
        PanelKind::Agents => agents::<S>(state, theme),
        PanelKind::Tools => tools(theme),
        PanelKind::Models => models::<S>(state, theme),
        PanelKind::Assets => assets::<S>(state, theme),
        PanelKind::Workspace => workspace::<S>(state, theme),
        PanelKind::Integrations => integrations::<S>(state, theme),
        PanelKind::Approvals => approvals::<S>(state, theme),
        PanelKind::Browser => browser::<S>(state, theme),
        PanelKind::Reports => reports::<S>(state, theme),
        PanelKind::Settings => settings::<S>(state, theme),
        PanelKind::Logs => logs::<S>(state, theme),
        PanelKind::Activity => activity::<S>(state, theme),
    }
}

fn selected_task_id(state: &AppState) -> Option<uuid::Uuid> {
    state
        .selected_task
        .filter(|id| state.project.tasks.get(id).is_some_and(|t| t.id == *id))
}

fn no_data(text: &str, theme: Theme) -> rune::El {
    col()
        .w_full()
        .min_w(0.0)
        .py(18.0)
        .child(body_text(text, theme))
}

fn tasks<S: UiHostState>(state: &AppState, _width: f32, theme: Theme) -> rune::El {
    let task_id = selected_task_id(state);
    let selected = task_id.and_then(|id| state.project.tasks.get(&id));
    use acedia_core::TaskPhase;
    use acedia_runtime::TaskControl;
    let review = task_id
        .filter(|_| state.workspace_error.is_none())
        .and_then(|id| state.project.task_review(id));
    let control = |action: TaskControl| {
        review
            .filter(|_| selected.is_some_and(|task| action.available(task)))
            .map(|review| UiOp::Control { review, action })
    };
    let queue = review
        .filter(|_| {
            selected.is_some_and(|task| {
                matches!(
                    task.phase,
                    TaskPhase::Draft | TaskPhase::Ready | TaskPhase::Paused | TaskPhase::Running
                )
            })
        })
        .map(|r| r.target);
    // "add intent" toggles a form for the operator's own direction and target.
    // it is never a placeholder and never queues a blank intent.
    let add_intent = match queue {
        Some(target) => action::<S>(
            chip(
                "task-queue-intent",
                "add intent",
                state.intent_form.form.open,
                theme,
            ),
            move |state| {
                if state.intent_form.form.open {
                    state.intent_form.close();
                } else {
                    state.open_intent_form(target);
                }
            },
        ),
        None => disabled_chip("task-queue-intent", "add intent", theme),
    };
    let mut content = col()
        .gap(9.0)
        .child(
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip("task-new", "new task", state.task_form.open, theme),
                    |state| {
                        if state.task_form.open {
                            state.cancel_forms();
                        } else {
                            state.open_task_form();
                        }
                    },
                ))
                .child(add_intent)
                // starting a task is the operator's explicit go: the engine
                // begins advancing it in this session.
                .child(match control(TaskControl::Start) {
                    Some(operation) => {
                        action::<S>(chip("task-start", "start", false, theme), move |state| {
                            state.pending_ops.push(operation.clone());
                            state.pending_ops.push(UiOp::Engine(true));
                        })
                    }
                    None => disabled_chip("task-start", "start", theme),
                })
                .child(queued_chip::<S>(
                    "task-pause",
                    "pause",
                    theme,
                    control(TaskControl::Pause),
                ))
                .child(queued_chip::<S>(
                    "task-resume",
                    "resume",
                    theme,
                    control(TaskControl::Resume),
                ))
                // a settled task returns to ready once it has an open goal
                // and budget left to work with.
                .child(queued_chip::<S>(
                    "task-reopen",
                    "reopen",
                    theme,
                    control(TaskControl::Reopen),
                )),
        )
        .child(hairline(theme));
    if let Some(error) = state.task_error.as_ref().or(state.workspace_error.as_ref()) {
        content = content.child(body_text(error, theme));
    }
    // engine, budget and capture controls stay in one compact row near the top:
    // on a populated task the end of this panel scrolls away.
    let engine_status = if state.engine_on {
        "engine running: every running task advances until it is paused, settled or out of budget."
    } else {
        "engine idle: no model is called. start a task or run the engine to let the planner and workers work."
    };
    let budget_button = match review {
        Some(_) => action::<S>(
            chip(
                "task-budget",
                "change budget",
                state.budget_form.form.open,
                theme,
            ),
            move |s| {
                if s.budget_form.form.open {
                    s.budget_form.close();
                    return;
                }
                let selected = selected_task_id(s);
                if let Some(review) = selected.and_then(|id| s.project.task_review(id))
                    && let Some(task) = selected.and_then(|id| s.project.tasks.get(&id))
                {
                    s.open_budget_form(
                        review,
                        task.budget.max_tokens.max(1),
                        task.budget.max_turns.max(1),
                    );
                }
            },
        ),
        None => disabled_chip("task-budget", "change budget", theme),
    };
    content = content
        .child(
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip(
                        "engine-toggle",
                        if state.engine_on {
                            "stop engine"
                        } else {
                            "run engine"
                        },
                        state.engine_on,
                        theme,
                    ),
                    |state| {
                        let next = !state.engine_on;
                        state.pending_ops.push(UiOp::Engine(next));
                    },
                ))
                .child(action::<S>(
                    chip(
                        "task-capture",
                        if state.capture_enabled {
                            "stop capture"
                        } else {
                            "start capture"
                        },
                        state.capture_enabled,
                        theme,
                    ),
                    |state| {
                        let next = !state.capture_enabled;
                        state.capture_enabled = next;
                        state.pending_ops.push(UiOp::SwitchCapture(next));
                    },
                ))
                .child(budget_button),
        )
        .child(body_text(engine_status, theme));
    if state.budget_form.form.open {
        content = content.child(forms::budget_form::<S>(state, theme));
    }
    if let Some(note) = state.engine_note.as_ref() {
        content = content.child(body_text(note, theme));
    }
    // how the unfinished tasks stand in regard to the target gate and to
    // turbo mode. the count is read from the tasks as they are stored. when
    // they cannot be read, the panel says so. it never shows a count of zero
    // it cannot vouch for.
    match &state.posture {
        Ok(posture)
            if posture.ungated_unfinished_tasks > 0 || posture.turbo_unfinished_tasks > 0 =>
        {
            content = content.child(body_text(&format!("{}.", lc(&posture.summary())), theme));
        }
        Ok(_) => {}
        Err(_) => {
            content = content.child(body_text(
                "the target gate posture is unavailable: the stored tasks could not be read.",
                theme,
            ))
        }
    }
    // an intent form belongs to the current selection and comes first, so
    // it stays reachable even while a longer form is open below it.
    if state.intent_form.form.open {
        content = content
            .child(forms::intent_form::<S>(state, theme))
            .child(body_text(
                "the worker receives the summary, target and details as its task.",
                theme,
            ));
    }
    if state.task_form.open {
        content = content.child(forms::task_form::<S>(state, theme));
    }
    for (id, task) in &state.project.tasks {
        let active = task_id == Some(*id);
        let company = state
            .project
            .companies
            .get(&task.company_id)
            .filter(|c| c.id == task.company_id)
            .map_or("unknown company", |c| c.name.as_str());
        let scope = if state.project.tasks.len() > 1 {
            format!("{} / {company}", &id.simple().to_string()[..8])
        } else {
            format!("{} scope rules", task.scope.len())
        };
        let row = list_row(
            &format!("task-{id}"),
            &task.title,
            &scope,
            task.phase.label(),
            active,
            theme,
        );
        let selected_id = *id;
        content = content.child(action::<S>(row, move |state| {
            state.select_task(Some(selected_id));
        }));
    }
    if state.project.tasks.is_empty() {
        content = content.child(no_data(
            "no task yet. new task asks for a title, the company and the authorized targets.",
            theme,
        ));
    }

    if let Some(task) = selected {
        let id = task.id;
        // why a settled task ended and what it produced, as the engine
        // recorded it. a reopened task keeps its earlier settlement here.
        if let Some(outcome) = state.project.latest_outcome(task.id) {
            content = content
                .child(body_text(&format!("outcome: {}", outcome.reason), theme))
                .child(key_value(
                    "goals",
                    &format!("{} met / {} open", outcome.goals_met, outcome.goals_open),
                    theme,
                ))
                .child(key_value(
                    "directions",
                    &format!(
                        "{} done / {} failed / {} cancelled",
                        outcome.directions_done,
                        outcome.directions_failed,
                        outcome.directions_cancelled
                    ),
                    theme,
                ))
                .child(key_value(
                    "findings",
                    &format!(
                        "{} / {} verified",
                        outcome.findings, outcome.findings_verified
                    ),
                    theme,
                ))
                .child(key_value("facts", &outcome.facts.to_string(), theme))
                .child(key_value(
                    "spent",
                    &format!("{} tokens / {} turns", outcome.tokens, outcome.turns),
                    theme,
                ))
                .child(key_value(
                    "settlements",
                    &state
                        .project
                        .outcomes
                        .iter()
                        .filter(|earlier| earlier.task_id == task.id)
                        .count()
                        .to_string(),
                    theme,
                ));
            // what the closing round wrote is the model's account of the work.
            let summary = outcome.closing.summary.trim();
            if !summary.is_empty() {
                content = content.child(body_text(
                    &format!("closing summary: {}", lc(summary)),
                    theme,
                ));
            }
            for lesson in outcome.closing.lessons.iter().take(8) {
                content = content.child(body_text(&format!("lesson: {}", lc(lesson)), theme));
            }
        }
        let (tested, total) = state.project.coverage(task.id);
        // turning the gate on narrows the task and happens at once. turning
        // it off can widen the task, so it waits for a second click.
        let gate_toggle = if state.gate_confirm {
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip("gate-confirm", "turn it off", true, theme),
                    move |s| {
                        s.gate_confirm = false;
                        if let Some(review) = s.project.task_review(id) {
                            s.pending_ops.push(UiOp::SetTargetGate {
                                review,
                                gate: false,
                            });
                        }
                    },
                ))
                .child(action::<S>(
                    chip("gate-keep", "keep the gate on", false, theme),
                    |s| s.gate_confirm = false,
                ))
        } else if task.target_gate {
            action::<S>(chip("gate-off", "turn the gate off", false, theme), |s| {
                s.gate_confirm = true
            })
        } else {
            action::<S>(
                chip("gate-on", "turn the gate on", false, theme),
                move |s| {
                    if let Some(review) = s.project.task_review(id) {
                        s.pending_ops
                            .push(UiOp::SetTargetGate { review, gate: true });
                    }
                },
            )
        };
        // turning turbo mode off happens at once. turning it on lets the task
        // act without an operator, so the first click only asks.
        let turbo_toggle = if state.turbo_confirm {
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip("turbo-confirm", "turn it on", true, theme),
                    move |s| {
                        s.turbo_confirm = false;
                        if let Some(review) = s.project.task_review(id) {
                            s.pending_ops.push(UiOp::SetTurbo {
                                review,
                                turbo: true,
                            });
                        }
                    },
                ))
                .child(action::<S>(
                    chip("turbo-keep", "keep it off", false, theme),
                    |s| s.turbo_confirm = false,
                ))
        } else if task.turbo {
            action::<S>(
                chip("turbo-off", "turn turbo off", false, theme),
                move |s| {
                    if let Some(review) = s.project.task_review(id) {
                        s.pending_ops.push(UiOp::SetTurbo {
                            review,
                            turbo: false,
                        });
                    }
                },
            )
        } else {
            action::<S>(chip("turbo-on", "turn turbo on", false, theme), |s| {
                s.turbo_confirm = true
            })
        };
        content = content
            .child(hairline(theme))
            .child(key_value(
                "authorized",
                if task.authorized { "yes" } else { "no" },
                theme,
            ))
            .child(key_value(
                "target gate",
                if task.target_gate {
                    "on. a host that no scope rule names is reached only through a request the operator approves"
                } else if task.target_gate_opt_out {
                    "off by the operator's choice. a host that no scope rule names may be reached without a request"
                } else {
                    "off. the task has no scope rule, so a host may be reached without a request"
                },
                theme,
            ))
            .child(key_value(
                "turbo",
                if task.turbo {
                    "on. a request of this task is accepted without an operator, except one marked for an operator"
                } else {
                    "off. each request of this task waits for an operator"
                },
                theme,
            ))
            .child(
                row()
                    .gap(5.0)
                    .flex_wrap()
                    .child(gate_toggle)
                    .child(turbo_toggle),
            )
            .child(key_value(
                "capture proxy",
                state
                    .capture_proxy
                    .map(|address| address.to_string())
                    .as_deref()
                    .unwrap_or("off"),
                theme,
            ))
            .child(key_value(
                "socks5 listener",
                state
                    .socks5_proxy
                    .map(|address| address.to_string())
                    .as_deref()
                    .unwrap_or("off"),
                theme,
            ))
            .child(key_value(
                "tool proxy",
                state
                    .proxy_hint
                    .as_deref()
                    .unwrap_or("start the task and capture"),
                theme,
            ));
        // every rule can be removed. an allow rule narrows the task when it
        // goes, so it is removed at once. a deny rule may be the only thing
        // holding a host back, so its removal waits for a second click.
        for (index, rule) in task.scope.iter().enumerate() {
            // the press handlers outlive this frame, so they own the rule.
            let rule = rule.clone();
            let item = col()
                .grow(1.0)
                .min_w(0.0)
                .child(
                    text(lc(forms::scope_label(&rule)))
                        .font(FONT_MICRO)
                        .color(theme.muted),
                )
                .child(
                    text(lc(&rule.pattern))
                        .font(FONT_MONO)
                        .color(theme.ink)
                        .truncate(),
                );
            let pending_rule = state.scope_confirm.clone();
            let remove = match pending_rule.as_ref() {
                Some(pending) if *pending == rule => row()
                    .gap(5.0)
                    .flex_wrap()
                    .child(action::<S>(
                        chip(&format!("scope-confirm-{index}"), "remove it", true, theme),
                        move |s| {
                            s.scope_confirm = None;
                            if let Some(review) = s.project.task_review(id) {
                                s.pending_ops.push(UiOp::RemoveScopeRule {
                                    review,
                                    rule: rule.clone(),
                                });
                            }
                        },
                    ))
                    .child(action::<S>(
                        chip(&format!("scope-keep-{index}"), "keep", false, theme),
                        |s| s.scope_confirm = None,
                    )),
                _ => action::<S>(
                    chip(&format!("scope-remove-{index}"), "remove", false, theme),
                    move |s| {
                        if rule.decision == acedia_core::ScopeDecision::Allow {
                            if let Some(review) = s.project.task_review(id) {
                                s.pending_ops.push(UiOp::RemoveScopeRule {
                                    review,
                                    rule: rule.clone(),
                                });
                            }
                        } else {
                            s.scope_confirm = Some(rule.clone());
                        }
                    },
                ),
            };
            content = content.child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .gap(8.0)
                    .child(item)
                    .child(remove),
            );
        }

        content = content
            .child(hairline(theme))
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .child(stat("covered", &format!("{tested}/{total}"), theme))
                    .child(stat("worker slots", &task.worker_count.to_string(), theme))
                    .child(stat(
                        "profiles",
                        &task.llm_profile_ids.len().to_string(),
                        theme,
                    )),
            )
            .child(key_value(
                "task tokens",
                &task.budget.used_tokens.to_string(),
                theme,
            ))
            .child(key_value(
                "task turns",
                &task.budget.used_turns.to_string(),
                theme,
            ))
            .child(meter(
                task.budget.used_tokens as f32 / task.budget.max_tokens.max(1) as f32,
                theme,
            ))
            .child(key_value(
                "rotation",
                if task.llm_rotate {
                    "successive intents"
                } else {
                    "ordered failover"
                },
                theme,
            ));
    }
    content
}

fn exploration<S: UiHostState>(state: &AppState, width: f32, theme: Theme) -> rune::El {
    let Some(task_id) = selected_task_id(state) else {
        return col().child(no_data(
            "select a task to inspect its reasoning and provenance graph.",
            theme,
        ));
    };
    let mut nodes: Vec<_> = state
        .project
        .nodes
        .values()
        .filter(|node| node.task_id == task_id)
        .collect();
    nodes.sort_by_key(|node| (node.created_at, node.kind.label()));
    let layout = exploration_layout(nodes.clone(), &state.project.edges, width);
    let height = layout.height;
    let mut shape = Shape::new();
    for edge in &layout.edges {
        let from = layout.cell_for(edge.from);
        let to = layout.cell_for(edge.to);
        shape = shape.line(
            [from.x + from.w, from.y + from.h * 0.5],
            [to.x, to.y + to.h * 0.5],
            1.2,
            rune::LineCap::Round,
            theme.focus,
        );
    }
    let mut result = col().gap(9.0).child(
        row()
            .w_full()
            .gap(8.0)
            .child(stat(
                "goal chain",
                &state
                    .project
                    .nodes
                    .values()
                    .filter(|node| node.task_id == task_id && node.kind == NodeKind::Goal)
                    .count()
                    .to_string(),
                theme,
            ))
            .child(stat(
                "frontier",
                &state
                    .project
                    .nodes
                    .values()
                    .filter(|node| {
                        node.task_id == task_id
                            && node.kind == NodeKind::Intent
                            && matches!(node.status, NodeStatus::Open | NodeStatus::Queued)
                    })
                    .count()
                    .to_string(),
                theme,
            ))
            .child(stat(
                "anchors",
                &state
                    .project
                    .anchors
                    .iter()
                    .filter(|(node_id, _)| {
                        state
                            .project
                            .nodes
                            .get(node_id)
                            .is_some_and(|node| node.task_id == task_id)
                    })
                    .count()
                    .to_string(),
                theme,
            )),
    );
    // the hypothesis tree of the selected task: what is believed, how firmly,
    // and what the next planning turn should do.
    let ranked = acedia_core::rank_hypotheses(
        state
            .project
            .hypotheses
            .values()
            .filter(|hypothesis| hypothesis.task_id == task_id),
    );
    let strongest = ranked
        .first()
        .map(|hypothesis| format!("{:.2}", hypothesis.posterior))
        .unwrap_or_else(|| "none".into());
    let routing = acedia_core::route(state.project.routing_signals(task_id));
    result = result.child(
        row()
            .w_full()
            .gap(8.0)
            .child(stat("open hypotheses", &ranked.len().to_string(), theme))
            .child(stat("strongest belief", &strongest, theme))
            .child(stat("next turn", routing.route.label(), theme)),
    );
    for hypothesis in ranked.into_iter().take(4) {
        result = result.child(hairline(theme)).child(
            col()
                .w_full()
                .gap(3.0)
                .child(
                    text(lc(&hypothesis.title))
                        .font(FONT_BODY)
                        .color(theme.ink)
                        .truncate(),
                )
                .child(
                    text(lc(&format!(
                        "{}  belief {:.2}  verified evidence {}  approach {}",
                        hypothesis.status.label(),
                        hypothesis.posterior,
                        hypothesis.verified_evidence(),
                        hypothesis.approach.label()
                    )))
                    .font(FONT_MICRO)
                    .color(theme.secondary),
                ),
        );
    }
    // the goals of the task and whether each is met. an open goal is what a
    // settled task can be reopened to work on.
    let review = state
        .workspace_error
        .is_none()
        .then(|| state.project.task_review(task_id))
        .flatten();
    let mut goals: Vec<_> = state
        .project
        .nodes
        .values()
        .filter(|node| {
            node.task_id == task_id
                && node.kind == NodeKind::Goal
                && node.status != NodeStatus::Superseded
        })
        .collect();
    goals.sort_by_key(|node| node.created_at);
    for goal in &goals {
        result = result.child(hairline(theme)).child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .gap(8.0)
                .child(
                    col().grow(1.0).min_w(0.0).child(
                        text(lc(&goal.title))
                            .font(FONT_BODY)
                            .color(theme.ink)
                            .truncate(),
                    ),
                )
                .child(
                    text(lc(goal.status.label()))
                        .font(FONT_MICRO)
                        .color(theme.secondary),
                ),
        );
    }
    // the directions of the task that nobody has finished. a direction can
    // be held back, resumed or cancelled from here.
    let mut directions: Vec<_> = state
        .project
        .nodes
        .values()
        .filter(|node| node.task_id == task_id && node.kind == NodeKind::Intent)
        .filter(|node| node.status.is_open_direction())
        .collect();
    directions.sort_by_key(|node| node.created_at);
    directions.truncate(8);
    if !directions.is_empty() {
        result = result.child(text("open directions").font(FONT_MICRO).color(theme.muted));
    }
    for node in &directions {
        let intent = node.id;
        let tag = &intent.simple().to_string()[..8];
        let paused = node.status == NodeStatus::Paused;
        let mut controls = row().gap(5.0).flex_wrap();
        if paused {
            controls = controls.child(action::<S>(
                chip(&format!("direction-resume-{tag}"), "resume", false, theme),
                move |state| {
                    if let Some(review) = review {
                        state.queue_direction(review, intent, IntentControl::Resume);
                    }
                },
            ));
        } else {
            controls = controls.child(action::<S>(
                chip(&format!("direction-pause-{tag}"), "pause", false, theme),
                move |state| {
                    if let Some(review) = review {
                        state.queue_direction(review, intent, IntentControl::Pause);
                    }
                },
            ));
        }
        controls = controls.child(action::<S>(
            chip(&format!("direction-cancel-{tag}"), "cancel", false, theme),
            move |state| {
                if let Some(review) = review {
                    state.queue_direction(review, intent, IntentControl::Cancel);
                }
            },
        ));
        result = result.child(hairline(theme)).child(
            col()
                .w_full()
                .gap(5.0)
                .child(
                    row().w_full().justify_between().center_y().gap(8.0).child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .child(
                                text(lc(&node.title))
                                    .font(FONT_BODY)
                                    .color(theme.ink)
                                    .truncate(),
                            )
                            .child(
                                text(lc(node.status.label()))
                                    .font(FONT_MICRO)
                                    .color(theme.secondary),
                            ),
                    ),
                )
                .child(controls),
        );
    }
    if let Some(notice) = state.direction_notice.as_ref() {
        result = result.child(body_text(notice, theme));
    }
    result = result.child(match review {
        Some(review) => action::<S>(
            chip("goal-add", "add goal", state.goal_form.form.open, theme),
            move |state| {
                if state.goal_form.form.open {
                    state.goal_form.close();
                } else {
                    state.open_goal_form(review);
                }
            },
        ),
        None => disabled_chip("goal-add", "add goal", theme),
    });
    if state.goal_form.form.open {
        result = result.child(forms::goal_form::<S>(state, theme));
    }
    let mut graph = el()
        .w_full()
        .h(height.max(116.0))
        .child(canvas(shape.view_box(width, height)).w_full().h_full());
    for node in &nodes {
        let cell = layout.cell_for(node.id);
        let node_id = node.id;
        let emphasized = node.kind == NodeKind::Goal || node.status == NodeStatus::Met;
        let status = match node.status {
            NodeStatus::Claimed => {
                format!("claimed {}", node.assignee.as_deref().unwrap_or("worker"))
            }
            status => status.label().into(),
        };
        let node_el = el()
            .key(format!("graph-node-{}", node.id))
            .absolute(cell.x, cell.y)
            .size(cell.w, cell.h)
            .radius(7.0)
            .fill(if emphasized { theme.solid } else { theme.alt })
            .border(
                1.0,
                if emphasized {
                    theme.solid
                } else {
                    theme.border
                },
            )
            .cursor(Cursor::Pointer)
            .child(
                col()
                    .w_full()
                    .px(9.0)
                    .py(8.0)
                    .gap(4.0)
                    .child(
                        text(lc(node.kind.label()))
                            .font(FONT_MICRO)
                            .color(if emphasized {
                                theme.inverse
                            } else {
                                theme.muted
                            }),
                    )
                    .child(
                        text(lc(&node.title))
                            .font(FONT_BODY)
                            .color(if emphasized { theme.inverse } else { theme.ink })
                            .truncate(),
                    )
                    .child(text(lc(&status)).font(FONT_MICRO).color(if emphasized {
                        theme.inverse
                    } else {
                        theme.secondary
                    })),
            );
        graph = graph.child(action::<S>(node_el, move |state| {
            state.selected_node = Some(node_id);
        }));
    }
    result = result.child(graph);
    let lineage: Vec<_> = nodes
        .iter()
        .filter(|node| {
            state
                .selected_node
                .map(|id| id == node.id)
                .unwrap_or_else(|| matches!(node.kind, NodeKind::Fact | NodeKind::Finding))
        })
        .collect();
    for node in lineage {
        result = result.child(hairline(theme)).child(
            col()
                .w_full()
                .gap(3.0)
                .child(text(lc(&node.title)).font(FONT_BODY).color(theme.ink))
                .child(text(lc(&node.body)).font(FONT_BODY).color(theme.secondary)),
        );
    }
    result
}

fn chat<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let Some(id) = selected_task_id(state) else {
        return no_data("select a task to write to its main agent.", theme);
    };
    // a live task shows its stored conversation. the sample conversation
    // belongs to the fixture scene only.
    if state.fixture_task != Some(id) {
        return live_chat::<S>(state, id, theme);
    }
    let mut content = col()
        .gap(9.0)
        .child(body_text("fixture conversation", theme));
    let messages = [
        ("operator", "inspect only the declared loopback service."),
        (
            "main agent",
            "the endpoint is anchored to the active goal. no network call was needed for this fixture.",
        ),
        ("operator", "keep the response with any later finding."),
    ];
    for (actor, message) in messages {
        content = content.child(
            col()
                .w_full()
                .gap(4.0)
                .px(10.0)
                .py(9.0)
                .radius(7.0)
                .fill(if actor == "operator" {
                    theme.alt
                } else {
                    theme.surface
                })
                .child(text(actor).font(FONT_MICRO).color(theme.muted))
                .child(text(message).font(FONT_BODY).color(theme.ink).wrap()),
        );
    }
    content.child(hairline(theme)).child(body_text(
        "a sample conversation from the fixture scene. a live task holds its own messages here.",
        theme,
    ))
}

/// the conversation between the operator and the main agent of a live task.
fn live_chat<S: UiHostState>(state: &AppState, id: uuid::Uuid, theme: Theme) -> rune::El {
    let conversation: Vec<_> = state
        .project
        .conversation_of(id)
        .into_iter()
        .rev()
        .take(30)
        .collect();
    let mut content = col().gap(9.0);
    for message in conversation.into_iter().rev() {
        content = content.child(
            col()
                .w_full()
                .gap(4.0)
                .px(10.0)
                .py(9.0)
                .radius(7.0)
                .fill(
                    if message.role == acedia_core::model::ConversationRole::Operator {
                        theme.alt
                    } else {
                        theme.surface
                    },
                )
                .child(
                    text(message.role.label())
                        .font(FONT_MICRO)
                        .color(theme.muted),
                )
                .child(
                    text(lc(&message.text))
                        .font(FONT_BODY)
                        .color(theme.ink)
                        .wrap(),
                ),
        );
    }
    if state.project.conversation_of(id).is_empty() {
        content = content.child(no_data(
            "no messages yet. ask what the work has established, or name a direction to add, hold back or drop.",
            theme,
        ));
    }
    if let Some(error) = state.chat_error.as_ref() {
        content = content.child(body_text(error, theme));
    }
    if state.chat_form.open {
        content = content.child(forms::chat_form::<S>(state, theme));
    } else {
        content = content.child(action::<S>(
            chip("chat-open", "write", false, theme),
            |state| state.chat_form.start(1, &[""]),
        ));
    }
    content.child(hairline(theme)).child(body_text(
        "the main agent answers from what the work recorded and spends from the task budget. it can add, hold back or drop a direction. it cannot change the goals, widen the scope, contact a target or record a finding.",
        theme,
    ))
}

fn findings<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let task_id = selected_task_id(state);
    let visible: Vec<_> = state
        .project
        .findings
        .values()
        .filter(|finding| Some(finding.task_id) == task_id)
        .collect();
    let verified = visible
        .iter()
        .filter(|finding| {
            finding.status == FindingStatus::Verified
                && finding.verification_status == VerificationStatus::Verified
        })
        .count();
    let retests = state
        .project
        .retests
        .iter()
        .filter(|retest| {
            state
                .project
                .findings
                .get(&retest.finding_id)
                .is_some_and(|finding| Some(finding.task_id) == task_id)
        })
        .count();
    let mut content = col()
        .gap(9.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(stat("total", &visible.len().to_string(), theme))
                .child(stat("verified", &verified.to_string(), theme))
                .child(stat("retests", &retests.to_string(), theme)),
        )
        .child(hairline(theme));
    if let Some(notice) = state
        .workspace_error
        .as_ref()
        .or(state.report_notice.as_ref())
    {
        content = content.child(body_text(notice, theme));
    }
    for finding in &visible {
        let row = list_row(
            &format!("finding-{}", finding.id),
            &finding.title,
            &finding.class,
            &format!("poe {}", finding.poe),
            false,
            theme,
        );
        content = content
            .child(row)
            .child(key_value("finding id", &finding.id.to_string(), theme))
            .child(key_value(
                "triage",
                &finding.status.label().replace('_', " "),
                theme,
            ))
            .child(key_value(
                "assessment",
                finding.verification_status.label(),
                theme,
            ))
            .child(key_value(
                "evidence",
                &format!(
                    "{} bound / v{}",
                    finding.traffic.len(),
                    finding.evidence_version
                ),
                theme,
            ));
        content = content.child(key_value("report", state.report_label(finding), theme));
        if !finding.verification_note.is_empty() {
            content = content.child(body_text(&finding.verification_note, theme));
        }
        content = content.child(queued_chip::<S>(
            &format!("export-finding-{}", finding.id),
            "export full markdown",
            theme,
            state.finding_target(finding.id).map(UiOp::ExportFinding),
        ));
    }
    if visible.is_empty() {
        content = content.child(no_data("no findings for this task.", theme));
    }
    content.child(hairline(theme))
        .child(body_text("verification requires poe 3 or 4 and matching quotes in proof or verification responses. baseline and supporting records do not count as proof.", theme))
}

fn traffic<S: UiHostState>(state: &AppState, _width: f32, theme: Theme) -> rune::El {
    if let Some(error) = &state.workspace_error {
        return no_data(error, theme);
    }
    let Some(target) = selected_task_id(state).and_then(|task| state.project.task_target(task))
    else {
        return no_data("select a task to review recorded exchanges.", theme);
    };
    let fixture = state.fixture_task == Some(target.id);
    let mut content = col().gap(9.0);
    // the exchange the operator selected, or the first of the list.
    let exchange = state
        .traffic
        .as_ref()
        .and_then(|page| page.rows.as_ref())
        .filter(|rows| !rows.is_empty())
        .map(|rows| {
            state
                .selected_traffic
                .and_then(|id| rows.iter().find(|row| row.id == id))
                .unwrap_or(&rows[0])
                .id
        });
    if fixture {
        content = content.child(body_text("fixture exchange", theme));
    } else {
        content = content.child(
            row()
                .gap(6.0)
                .flex_wrap()
                .child(queued_chip::<S>(
                    "traffic-refresh",
                    "refresh",
                    theme,
                    Some(UiOp::RefreshTraffic(target)),
                ))
                // the selected exchange is sent again as it was recorded. the
                // request passes the gate of any other request of the task.
                .child(match exchange {
                    Some(id) => action::<S>(
                        chip("traffic-replay", "replay", false, theme),
                        move |state| {
                            if state
                                .traffic
                                .as_ref()
                                .and_then(|page| page.rows.as_ref())
                                .is_some_and(|rows| rows.iter().any(|row| row.id == id))
                            {
                                state.pending_ops.push(UiOp::ReplayTraffic(id));
                            }
                        },
                    ),
                    None => disabled_chip("traffic-replay", "replay", theme),
                }),
        );
    }
    if let Some(notice) = &state.traffic_notice {
        content = content.child(body_text(notice, theme));
    }
    let Some(page) = state.traffic.as_ref().filter(|page| page.target == target) else {
        return content.child(no_data("no summaries loaded for this task.", theme));
    };
    let Some(rows) = page.rows.as_ref() else {
        return content.child(no_data("capture summaries are unavailable.", theme));
    };
    if rows.is_empty() {
        return content.child(no_data("no recorded exchanges for this task.", theme));
    }
    let selected = state
        .selected_traffic
        .and_then(|id| rows.iter().find(|row| row.id == id))
        .unwrap_or(&rows[0]);
    content = content
        .child(key_value(
            "response bytes",
            &selected.response_bytes.to_string(),
            theme,
        ))
        .child(key_value(
            "response body",
            if selected.status.is_none() {
                "unknown"
            } else if selected.response_complete {
                "complete"
            } else {
                "preview only"
            },
            theme,
        ))
        .child(body_text(
            "up to 200 recent exchanges. urls, headers and bodies are hidden.",
            theme,
        ));
    for exchange in rows {
        let id = exchange.id;
        let item = list_row(
            &format!("traffic-{id}"),
            &format!("{} / {}", exchange.method, &id.simple().to_string()[..8]),
            &format!(
                "{} ms / {} bytes",
                exchange.duration_ms, exchange.response_bytes
            ),
            &exchange
                .status
                .map_or_else(|| "unknown".to_owned(), |s| s.to_string()),
            selected.id == id,
            theme,
        );
        content = content.child(action::<S>(item, move |s| {
            if s.selected_task == Some(target.id)
                && s.traffic.as_ref().is_some_and(|p| p.target == target)
            {
                s.selected_traffic = Some(id);
            }
        }));
    }
    content
}

// Labels need neither query parameters nor embedded URL credentials.
fn asset_label(value: &str) -> &str {
    let label = value.split(['?', '#']).next().unwrap_or_default();
    label.rsplit('@').next().unwrap_or_default()
}

fn coverage(state: &AppState, width: f32, theme: Theme) -> rune::El {
    let Some(task_id) = selected_task_id(state) else {
        return col().child(no_data("no company scope to visualize.", theme));
    };
    let layout = coverage_layout(&state.project, task_id, width, 165.0);
    if layout.points.is_empty() {
        return col().child(no_data("no assets for this company.", theme));
    }
    let mut points: Vec<_> = layout.points.iter().collect();
    points.sort_by(|(_, a), (_, b)| a.y.total_cmp(&b.y).then(a.x.total_cmp(&b.x)));
    let graph_height = points
        .iter()
        .map(|(_, p)| p.y + LABEL_HEIGHT / 2.0 + 6.0)
        .fold(165.0, f32::max);
    let label_width = LABEL_WIDTH.min(width);
    let mut shape = Shape::new();
    for (from, to) in &layout.edges {
        if let (Some(a), Some(b)) = (layout.points.get(from), layout.points.get(to)) {
            shape = shape.line(
                [a.x, a.y],
                [b.x, b.y],
                1.0,
                rune::LineCap::Round,
                theme.border,
            );
        }
    }
    let mut canvas_row = el().w_full().h(graph_height).child(
        canvas(shape.view_box(width, graph_height))
            .w_full()
            .h_full(),
    );
    for (id, point) in points {
        let label = asset_label(&state.project.assets[id].value);
        canvas_row = canvas_row.child(
            el().absolute(point.x - label_width / 2.0, point.y - LABEL_HEIGHT / 2.0)
                .size(label_width, LABEL_HEIGHT)
                .px(6.0)
                .radius(5.0)
                .fill(if point.tested { theme.solid } else { theme.alt })
                .border(
                    1.0,
                    if point.tested {
                        theme.solid
                    } else {
                        theme.focus
                    },
                )
                .center()
                .child(
                    text(lc(label))
                        .font(FONT_MICRO)
                        .color(if point.tested {
                            theme.inverse
                        } else {
                            theme.secondary
                        })
                        .truncate(),
                ),
        );
    }
    let total = layout.points.len();
    let tested = layout.points.values().filter(|point| point.tested).count();
    col()
        .gap(9.0)
        .child(key_value(
            "company scope",
            &format!("{} untested", total - tested),
            theme,
        ))
        .child(canvas_row)
        .child(key_value(
            "tested coverage",
            &format!("{tested} of {total}"),
            theme,
        ))
        .child(meter(
            if total == 0 {
                0.0
            } else {
                tested as f32 / total as f32
            },
            theme,
        ))
}

fn agents<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    // two roles run here. the rows show the chain and rotation of the
    // selected task as stored, not an example assignment.
    let task = selected_task_id(state).and_then(|id| state.project.tasks.get(&id));
    let chain = |task: Option<&acedia_core::Task>| match task {
        Some(task) if !task.llm_profile_ids.is_empty() => task.llm_profile_ids.join(", "),
        Some(_) => "no model profile assigned".into(),
        None => "select a task".into(),
    };
    let mut content = col().gap(9.0);
    for (index, (role, bound, model)) in [
        ("planner", "sole intent generator", chain(task)),
        (
            "worker",
            "claims one intent",
            task.map(|task| {
                if task.llm_rotate {
                    "rotates chain".to_owned()
                } else {
                    "ordered failover".to_owned()
                }
            })
            .unwrap_or_else(|| "select a task".into()),
        ),
        (
            "main agent",
            "task conversation",
            task.map(|_| "chat panel".to_owned())
                .unwrap_or_else(|| "select a task".into()),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        content = content.child(list_row(
            &format!("agent-{index}"),
            role,
            bound,
            &model,
            index == 1,
            theme,
        ));
    }
    content = content
        .child(hairline(theme))
        .child(key_value(
            "worker slots",
            &task
                .map(|task| task.worker_count.to_string())
                .unwrap_or_default(),
            theme,
        ))
        .child(key_value(
            "intents per worker",
            &task
                .map(|task| {
                    format!(
                        "{} turns / {} tokens",
                        task.intent_budget.max_turns, task.intent_budget.max_tokens
                    )
                })
                .unwrap_or_default(),
            theme,
        ));
    // the model chain of the selected task, in the order it is tried. every
    // change is queued with the review of the task it was read from.
    match (
        task,
        selected_task_id(state).and_then(|id| state.project.task_review(id)),
    ) {
        (Some(task), Some(_)) => {
            let rotate = task.llm_rotate;
            for (index, id) in task.llm_profile_ids.iter().enumerate() {
                let without: Vec<String> = task
                    .llm_profile_ids
                    .iter()
                    .filter(|other| *other != id)
                    .cloned()
                    .collect();
                // the order is the rank: without rotation the chain is tried
                // from the first entry. each entry moves one step at a time.
                let mut up = task.llm_profile_ids.clone();
                let mut down = task.llm_profile_ids.clone();
                if index > 0 {
                    up.swap(index, index - 1);
                }
                if index + 1 < task.llm_profile_ids.len() {
                    down.swap(index, index + 1);
                }
                let last = index + 1 == task.llm_profile_ids.len();
                // recorded health: a profile that failed three times running
                // is skipped for half a minute before it is tried again.
                let health = state
                    .models
                    .iter()
                    .find(|model| model.id == *id)
                    .map(|model| model.health.clone())
                    .unwrap_or_else(|| "not saved".into());
                content = content.child(
                    col()
                        .w_full()
                        .gap(5.0)
                        .child(
                            row()
                                .w_full()
                                .justify_between()
                                .center_y()
                                .gap(8.0)
                                .child(
                                    col()
                                        .grow(1.0)
                                        .min_w(0.0)
                                        .child(
                                            text(lc(id))
                                                .font(FONT_MONO)
                                                .color(theme.ink)
                                                .truncate(),
                                        )
                                        .child(
                                            text(lc(&health))
                                                .font(FONT_MICRO)
                                                .color(theme.secondary),
                                        ),
                                )
                                .child(action::<S>(
                                    chip(&format!("chain-remove-{index}"), "remove", false, theme),
                                    move |state| {
                                        state.queue_chain(without.clone(), rotate);
                                    },
                                )),
                        )
                        .child(
                            row()
                                .gap(5.0)
                                .flex_wrap()
                                .child(if index == 0 {
                                    disabled_chip(&format!("chain-up-{index}"), "up", theme)
                                } else {
                                    action::<S>(
                                        chip(&format!("chain-up-{index}"), "up", false, theme),
                                        move |state| state.queue_chain(up.clone(), rotate),
                                    )
                                })
                                .child(if last {
                                    disabled_chip(&format!("chain-down-{index}"), "down", theme)
                                } else {
                                    action::<S>(
                                        chip(&format!("chain-down-{index}"), "down", false, theme),
                                        move |state| state.queue_chain(down.clone(), rotate),
                                    )
                                }),
                        ),
                );
            }
            let mut add = row().gap(5.0).flex_wrap();
            let mut offered = 0;
            for profile in &state.saved_profiles {
                if task.llm_profile_ids.contains(&profile.id) {
                    continue;
                }
                offered += 1;
                let mut with = task.llm_profile_ids.clone();
                with.push(profile.id.clone());
                add = add.child(action::<S>(
                    chip(
                        &format!("chain-add-{}", profile.id),
                        &profile.id,
                        false,
                        theme,
                    ),
                    move |state| state.queue_chain(with.clone(), rotate),
                ));
            }
            if offered > 0 {
                content = content.child(
                    row()
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(text("add to chain").font(FONT_MICRO).color(theme.muted))
                        .child(add),
                );
            }
            let current = task.llm_profile_ids.clone();
            content = content
                .child(action::<S>(
                    chip(
                        "chain-rotate",
                        if rotate {
                            "rotation on"
                        } else {
                            "rotation off"
                        },
                        rotate,
                        theme,
                    ),
                    move |state| state.queue_chain(current.clone(), !rotate),
                ))
                .child(body_text(
                    "the chain is tried in order. with rotation on, each intent starts at the next profile. a profile is removed in the models panel only after no task names it.",
                    theme,
                ));
        }
        _ => {
            content = content.child(no_data("select a task to choose its model chain.", theme));
        }
    }
    content = content.child(body_text(
        "the goals, retester, auto and pentest roles of the upstream application do not run here. a planner opens directions, workers execute them, and the main agent answers in chat.",
        theme,
    ));
    content
}

/// the running tool registry, not a hand-written list: what each role may
/// call, what needs configuration, and what is registered without a handler.
fn tools(theme: Theme) -> rune::El {
    use acedia_agent::runtime::{IMPLEMENTED_TOOLS, OPTIONAL_TOOLS};
    use acedia_agent::tools::{AgentRole, ToolCatalog};
    let catalog = ToolCatalog::built_in();
    let bound = |role: AgentRole| -> String {
        catalog
            .resolve(role)
            .into_iter()
            .map(|tool| tool.name)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let unhandled: Vec<String> = catalog
        .all()
        .filter(|tool| tool.enabled)
        .map(|tool| tool.name.clone())
        .filter(|name| {
            !IMPLEMENTED_TOOLS.contains(&name.as_str()) && !OPTIONAL_TOOLS.contains(&name.as_str())
        })
        .collect();
    let mut content = col().gap(9.0);
    for (name, tools) in [
        ("planner may call", bound(AgentRole::Planner)),
        ("worker may call", bound(AgentRole::Worker)),
        ("needs configuration", OPTIONAL_TOOLS.join(" ")),
        ("registered without a handler", unhandled.join(" ")),
    ] {
        content = content.child(
            col()
                .w_full()
                .gap(5.0)
                .px(10.0)
                .py(9.0)
                .radius(7.0)
                .fill(theme.alt)
                .child(text(name).font(FONT_BODY).color(theme.ink))
                .child(text(tools).font(FONT_MICRO).color(theme.secondary).wrap()),
        );
    }
    content.child(body_text("read-only view of the running registry. a tool without a handler answers not implemented. an optional tool names the capability it needs, such as capture, execution or a configured scanner.", theme))
}

fn models<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let mut content = crate::models::controls::<S>(state, theme);
    if state.profile_form.open {
        return content;
    }
    for model in &state.models {
        content = content.child(
            col()
                .w_full()
                .gap(5.0)
                .px(10.0)
                .py(10.0)
                .radius(7.0)
                .fill(theme.alt)
                .border(1.0, theme.border)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .gap(8.0)
                        .child(text(lc(&model.id)).font(FONT_BODY).color(theme.ink))
                        .child(
                            text(lc(&model.health))
                                .font(FONT_MICRO)
                                .color(theme.secondary),
                        ),
                )
                .child(
                    text(lc(&model.model))
                        .font(FONT_MONO)
                        .color(theme.secondary),
                )
                .child(key_value(
                    &model.provider,
                    &format!("{} calls", model.calls),
                    theme,
                ))
                .child(key_value(
                    "priority / context",
                    &match (model.context_window, model.max_output_tokens) {
                        (Some(window), Some(out)) => {
                            format!("{} / {window} tokens ({out} out)", model.priority)
                        }
                        (Some(window), None) => format!("{} / {window} tokens", model.priority),
                        (None, Some(out)) => format!("{} / unknown ({out} out)", model.priority),
                        (None, None) => format!("{} / unknown", model.priority),
                    },
                    theme,
                ))
                .child(key_value(
                    "effort",
                    model
                        .reasoning_effort
                        .map_or("default", acedia_llm::ReasoningEffort::label),
                    theme,
                ))
                .child(key_value(
                    "input / output",
                    &format!("{} / {}", model.input_tokens, model.output_tokens),
                    theme,
                ))
                .child(key_value(
                    "context per call",
                    &if model.context_calls > 0 {
                        format!(
                            "{} bytes over {} calls, {}% read from cache",
                            model.context_bytes, model.context_calls, model.cache_read_percent
                        )
                    } else {
                        "no call measured".to_owned()
                    },
                    theme,
                ))
                .child(
                    row()
                        .gap(5.0)
                        .flex_wrap()
                        .child(
                            match state
                                .saved_profiles
                                .iter()
                                .find(|saved| saved.id == model.id)
                            {
                                Some(saved) => {
                                    let copy = saved.clone();
                                    action::<S>(
                                        chip(
                                            &format!("profile-edit-{}", model.id),
                                            "edit",
                                            false,
                                            theme,
                                        ),
                                        move |state| state.profile_form.edit(&copy),
                                    )
                                }
                                None => disabled_chip(
                                    &format!("profile-edit-{}", model.id),
                                    "edit",
                                    theme,
                                ),
                            },
                        )
                        .child(action::<S>(
                            chip(
                                &format!("profile-remove-{}", model.id),
                                "remove",
                                false,
                                theme,
                            ),
                            {
                                let id = model.id.clone();
                                move |state| state.pending_ops.push(UiOp::RemoveProfile(id.clone()))
                            },
                        ))
                        // a cooling profile can be tried again at once.
                        .child(if model.cooldown_ms > 0 {
                            action::<S>(
                                chip(
                                    &format!("profile-recover-{}", model.id),
                                    "recover now",
                                    false,
                                    theme,
                                ),
                                {
                                    let id = model.id.clone();
                                    move |state| {
                                        state.pending_ops.push(UiOp::RecoverProfile(id.clone()))
                                    }
                                },
                            )
                        } else {
                            disabled_chip(
                                &format!("profile-recover-{}", model.id),
                                "recover now",
                                theme,
                            )
                        })
                        // the judge is named per profile. naming a judge
                        // lets commands run without an operator, so the first
                        // click only asks.
                        .child(if state.judge.as_deref() == Some(model.id.as_str()) {
                            action::<S>(
                                chip(
                                    &format!("profile-judge-{}", model.id),
                                    "no judge",
                                    false,
                                    theme,
                                ),
                                |state| state.pending_ops.push(UiOp::SetJudge(None)),
                            )
                        } else if state.judge_confirm.as_deref() == Some(model.id.as_str()) {
                            row()
                                .gap(5.0)
                                .flex_wrap()
                                .child(action::<S>(
                                    chip(
                                        &format!("judge-confirm-{}", model.id),
                                        "let it judge",
                                        true,
                                        theme,
                                    ),
                                    {
                                        let id = model.id.clone();
                                        move |state| {
                                            state.judge_confirm = None;
                                            state
                                                .pending_ops
                                                .push(UiOp::SetJudge(Some(id.clone())));
                                        }
                                    },
                                ))
                                .child(action::<S>(
                                    chip(
                                        &format!("judge-keep-{}", model.id),
                                        "not now",
                                        false,
                                        theme,
                                    ),
                                    |state| state.judge_confirm = None,
                                ))
                        } else {
                            action::<S>(
                                chip(
                                    &format!("profile-judge-{}", model.id),
                                    "use as judge",
                                    false,
                                    theme,
                                ),
                                {
                                    let id = model.id.clone();
                                    move |state| state.judge_confirm = Some(id.clone())
                                },
                            )
                        }),
                ),
        );
    }
    if state.models.is_empty() {
        content = content.child(no_data(
            "no profiles saved. add a profile to this application home.",
            theme,
        ));
    } else {
        content = content.child(body_text("counts cover recent calls in this session. checking settings does not test connectivity or credentials.", theme));
    }
    content
}

fn assets<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let task_id = selected_task_id(state);
    let company = task_id
        .and_then(|id| state.project.tasks.get(&id))
        .map(|task| task.company_id);
    let review = task_id
        .filter(|_| state.workspace_error.is_none())
        .and_then(|id| state.project.task_review(id));
    // "add scope" opens a one-line allow rule for the selected task. the
    // upstream asset sync has no implementation here, so it has no button.
    let add_scope = match review {
        Some(review) => action::<S>(
            chip("assets-add", "add scope", state.scope_form.form.open, theme),
            move |state| {
                if state.scope_form.form.open {
                    state.scope_form.close();
                } else {
                    state.open_scope_form(review);
                }
            },
        ),
        None => disabled_chip("assets-add", "add scope", theme),
    };
    let task_target = task_id
        .filter(|_| state.workspace_error.is_none())
        .and_then(|id| state.project.task_target(id));
    let mut actions = row().gap(5.0).flex_wrap().child(add_scope);
    if state.nuclei_configured {
        let scan_button = match task_target {
            Some(target) => action::<S>(
                chip("assets-nuclei-scan", "queue nuclei scan", false, theme),
                move |state| {
                    state.pending_ops.push(UiOp::QueueDirectedIntent {
                        target,
                        summary: "nuclei scan on in-scope assets".into(),
                        target_hint: None,
                        body: "run nuclei_scan with assets: true and mode: \"tech\" first, then mode: \"targeted\" (auto_tags: true) using observed stack tags; verify every match with recorded http requests before report_finding.".into(),
                    });
                },
            ),
            None => disabled_chip("assets-nuclei-scan", "queue nuclei scan", theme),
        };
        actions = actions.child(scan_button);
    }
    let mut content = col().gap(9.0).child(actions).child(hairline(theme));
    // how much of the scope was examined and what is still open. the line
    // is built again from the recorded verdicts each time it is drawn, and
    // it never says that a target is clean.
    if let Some(task) = task_id
        && let Some(ledger) = state.project.coverage_ledger(task)
    {
        content = content.child(key_value("coverage", &ledger.summary(), theme));
        if ledger.covered {
            content = content.child(body_text(&ledger.completeness.caveat, theme));
        }
        // each open item names the asset it is about.
        for gap in ledger.gaps.iter().take(8) {
            let value = state
                .project
                .assets
                .get(&gap.asset_id)
                // the same label as the asset row: no query and no credential.
                .map(|asset| lc(asset_label(&asset.value)))
                .unwrap_or_default();
            content = content.child(key_value(gap.kind.as_str(), &value, theme));
        }
    }
    if state.scope_form.form.open {
        content = content.child(forms::scope_form::<S>(state, theme));
    }
    // the search expression narrows the assets of the selected task's company.
    // an expression that breaks a rule is shown with its reason and lists
    // nothing.
    let expression = state.asset_query.text.trim().to_owned();
    let mut refused: Option<String> = None;
    let mut matches = None;
    let mut visible: Vec<acedia_core::Asset> = state
        .project
        .assets
        .values()
        .filter(|asset| Some(asset.company_id) == company)
        .cloned()
        .collect();
    // the list is ordered by kind and value. an identifier is random, so the
    // order of the map must never decide what the operator sees first.
    visible.sort_by(|left, right| (&left.kind, &left.value).cmp(&(&right.kind, &right.value)));
    if let Some(company) = company.filter(|_| !expression.is_empty()) {
        match acedia_core::assets_query::search(
            &state.project,
            acedia_core::assets_query::Scope::Company(company),
            &expression,
            None,
        ) {
            Ok((found, total)) => {
                matches = Some(total);
                visible = found;
            }
            Err(error) => {
                refused = Some(error.to_string());
                visible.clear();
            }
        }
    }
    content = content.child(forms::field::<S>(
        "assets-search",
        "search assets",
        "domain=example.com and port>8000",
        &state.asset_query,
        true,
        theme,
        |state| &mut state.asset_query,
    ));
    if let Some(reason) = refused.as_deref() {
        content = content.child(body_text(reason, theme));
    } else if let Some(total) = matches {
        content = content.child(key_value(
            "matches",
            &format!("{} of {total}", visible.len()),
            theme,
        ));
    }
    for asset in visible.iter().take(200) {
        let kind_label = match asset.kind {
            acedia_core::AssetKind::RootDomain => "root domain",
            acedia_core::AssetKind::Ip => "ip",
            acedia_core::AssetKind::Subdomain => "subdomain",
            acedia_core::AssetKind::App => "app",
            acedia_core::AssetKind::Service => "service",
            acedia_core::AssetKind::Endpoint => "endpoint",
        };
        content = content.child(key_value(kind_label, asset_label(&asset.value), theme));
    }
    if visible.is_empty() && refused.is_none() {
        content = content.child(no_data("assets are deduplicated by company, type and normalized value. agents submit observations instead of choosing identity keys.", theme));
    }
    content = content.child(hairline(theme)).child(key_value(
        "shared across tasks",
        "company graph",
        theme,
    ));
    if task_id.is_some() {
        content = content.child(body_text(
            "asset sync from scopesentry is not available in this build. targets come from the task form, an allow rule or recorded observations.",
            theme,
        ));
    }
    content
}

fn workspace<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let mut content = col().gap(9.0);
    if let Some(error) = &state.workspace_error {
        content = content.child(body_text(error, theme));
    }
    let Some(id) = selected_task_id(state) else {
        return content.child(no_data(
            "select a task to see its storage locations.",
            theme,
        ));
    };
    content.child(key_value("task", &state.project.tasks[&id].title, theme))
        .child(key_value("workspace", "tasks/<task id>/", theme))
        .child(key_value("report", "reports/<task id>.md", theme))
        .child(hairline(theme))
        .child(body_text("export a saved task from reports. the markdown file is outside the task workspace. file browsing and uploads are unavailable.", theme))
        .child(action::<S>(chip("workspace-reports", "open reports", false, theme), |s| s.show_panel(PanelKind::Reports)))
}

fn integrations<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let mut content = col().gap(9.0);
    for (index, (name, description, ready)) in [
        (
            "scopesentry",
            "project or task asset sync",
            state.scopesentry_configured,
        ),
        ("ghidra", "static binary analysis", state.ghidra_configured),
        (
            "nuclei",
            "template scanner through the task proxy",
            state.nuclei_configured,
        ),
        ("search", "brave, tavily or keenable", false),
        ("mcp", "stdio, http and sse tools", false),
        ("chat bridge", "approval and operator relay", false),
        ("notifications", "email, webhook and chat channels", false),
        ("archives", "local or object storage", false),
    ]
    .into_iter()
    .enumerate()
    {
        let row = list_row(
            &format!("integration-{index}"),
            name,
            description,
            if ready { "configured" } else { "optional" },
            false,
            theme,
        );
        if name == "nuclei" {
            content = content.child(action::<S>(row, |state| {
                state.show_panel(PanelKind::Settings);
            }));
        } else {
            content = content.child(row);
        }
    }
    content.child(hairline(theme)).child(body_text("optional sidecars are never required for the desktop to start. disabled connectors return a clear capability error.", theme))
}

/// the recent decisions on tool calls, and how the results of commands were
/// classified. only the final decision of a call is kept, so a call a rule
/// allowed and the gate then stopped is one block.
fn decisions(state: &AppState, mut content: rune::El, theme: Theme) -> rune::El {
    let selected = selected_task_id(state);
    let results = ["ok", "error", "blocked"]
        .iter()
        .map(|class| {
            format!(
                "{} {}",
                class,
                state.attributions.get(class).copied().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    content = content.child(key_value("command results", &results, theme));
    let shown: Vec<_> = state
        .decisions
        .iter()
        .filter(|entry| selected.is_none_or(|task| entry.task_id == Some(task)))
        .take(8)
        .collect();
    if shown.is_empty() {
        return content.child(no_data(
            "no decision on a tool call yet. a call of a worker that passes or is stopped is kept here.",
            theme,
        ));
    }
    for entry in shown {
        // a command that may hold a secret is withheld, as in the requests.
        let command = if acedia_core::model::reviewable_command(&entry.command) {
            entry.command.clone()
        } else {
            "withheld".to_owned()
        };
        let mut item = col()
            .w_full()
            .gap(4.0)
            .child(hairline(theme))
            .child(key_value(
                &lc(entry.action.label()),
                &format!("{} {}", entry.tool, lc(&command)),
                theme,
            ));
        if !entry.reason.is_empty() {
            item = item.child(body_text(&lc(&entry.reason), theme));
        }
        content = content.child(item);
    }
    content
}

fn approvals<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    use acedia_core::ApprovalDecision;
    let history = state.approval_history;
    let showing_decisions = state.approval_decisions;
    let mut content = col().gap(12.0).child(
        row()
            .gap(6.0)
            .flex_wrap()
            .child(action::<S>(
                chip(
                    "approvals-pending",
                    "pending",
                    !history && !showing_decisions,
                    theme,
                ),
                |s| {
                    s.approval_history = false;
                    s.approval_decisions = false;
                },
            ))
            .child(action::<S>(
                chip(
                    "approvals-history",
                    "history",
                    history && !showing_decisions,
                    theme,
                ),
                |s| {
                    s.approval_history = true;
                    s.approval_decisions = false;
                },
            ))
            .child(action::<S>(
                chip("approvals-decisions", "decisions", showing_decisions, theme),
                |s| s.approval_decisions = !s.approval_decisions,
            ))
            .child(action::<S>(
                chip("approvals-refresh", "refresh", false, theme),
                |s| s.pending_ops.push(UiOp::RefreshApprovals),
            )),
    );
    // how fast requests to one host are sent. it paces the requests of
    // commands through the recording proxy and the requests of acedia's own
    // http client. it sits with the other controls of the proxy.
    content = content.child(
        row()
            .gap(5.0)
            .flex_wrap()
            .child(key_value("noise", "", theme))
            .child(action::<S>(
                chip(
                    "noise-off",
                    "off",
                    state.noise == acedia_net::NoiseProfile::Off,
                    theme,
                ),
                |s| {
                    s.pending_ops
                        .push(UiOp::SetNoise(acedia_net::NoiseProfile::Off))
                },
            ))
            .child(action::<S>(
                chip(
                    "noise-quiet",
                    "quiet",
                    state.noise == acedia_net::NoiseProfile::Quiet,
                    theme,
                ),
                |s| {
                    s.pending_ops
                        .push(UiOp::SetNoise(acedia_net::NoiseProfile::Quiet))
                },
            ))
            .child(action::<S>(
                chip(
                    "noise-balanced",
                    "balanced",
                    state.noise == acedia_net::NoiseProfile::Balanced,
                    theme,
                ),
                |s| {
                    s.pending_ops
                        .push(UiOp::SetNoise(acedia_net::NoiseProfile::Balanced))
                },
            ))
            .child(action::<S>(
                chip(
                    "noise-aggressive",
                    "aggressive",
                    state.noise == acedia_net::NoiseProfile::Aggressive,
                    theme,
                ),
                |s| {
                    s.pending_ops
                        .push(UiOp::SetNoise(acedia_net::NoiseProfile::Aggressive))
                },
            )),
    );
    if let Some(error) = &state.approval_error {
        content = content.child(body_text(error, theme));
    }
    if state.approval_decisions {
        return decisions(state, content, theme);
    }
    let Some(task) = selected_task_id(state).and_then(|id| state.project.tasks.get(&id)) else {
        return content.child(no_data("select a task to review requests.", theme));
    };
    content = content.child(key_value("task", &task.title, theme));
    let mut empty = true;
    for approval in state.approval_views.iter().filter(|a| {
        a.review.task_id == task.id && (a.decision != ApprovalDecision::Pending) == history
    }) {
        empty = false;
        let review = approval.review;
        let id = review.id;
        let tag = format!("{} / {}", approval.subject, &id.simple().to_string()[..8]);
        let mut item = col()
            .w_full()
            .gap(9.0)
            .child(hairline(theme))
            .child(event_row(&tag, &approval.risk, theme));
        if !approval.risk_reasons.is_empty() {
            item = item.child(body_text(&approval.risk_reasons.join("; "), theme));
        }
        if history {
            let status = if approval.applied {
                "allowed, scope applied"
            } else {
                approval.decision.label()
            };
            item = item.child(key_value(status, approval.decided_by, theme));
        } else if approval.read_only {
            item = item.child(body_text(
                "read only. the original request or intent hold cannot be confirmed.",
                theme,
            ));
        } else {
            let question = approval.subject == "operator question";
            let mut controls = row().gap(6.0).flex_wrap();
            if let Some(detail) = &approval.text {
                item = item.child(text(lc(detail)).font(FONT_BODY).color(theme.ink).wrap());
                if question {
                    let answer_edit = state.question_answers.get(&id).cloned().unwrap_or_default();
                    item = item.child(
                        rune::text_input(&answer_edit, FONT_MONO)
                            .single_line()
                            .key(format!("question-answer-{id}"))
                            .label("operator answer")
                            .w_full()
                            .h(30.0)
                            .px(8.0)
                            .py(6.0)
                            .radius(5.0)
                            .fill(theme.alt)
                            .border(
                                1.0,
                                if answer_edit.focused {
                                    theme.focus
                                } else {
                                    theme.border
                                },
                            )
                            .color(theme.ink)
                            .placeholder("optional answer for the worker", theme.secondary)
                            .on_edit(move |host: &mut S| {
                                host.ui_mut().question_answers.entry(id).or_default()
                            }),
                    );
                }
                let label = if question {
                    "release intent"
                } else if approval.command {
                    "allow once"
                } else if approval.subject == "company scope" {
                    "add to company scope"
                } else {
                    "add to task scope"
                };
                controls = controls.child(action::<S>(
                    chip(&format!("approval-allow-{id}"), label, false, theme),
                    move |s| {
                        let answer = question
                            .then(|| {
                                s.question_answers
                                    .get(&id)
                                    .map(|edit| edit.text.trim().to_owned())
                                    .filter(|text| !text.is_empty())
                            })
                            .flatten();
                        if let Some(answer) = answer {
                            s.pending_ops.push(UiOp::AnswerQuestion { review, answer });
                        } else {
                            s.pending_ops.push(UiOp::Decide {
                                review,
                                allow: true,
                            });
                        }
                    },
                ));
                // a command can also be allowed for good. the rule holds the
                // program and its subcommands, never a flag or an expansion,
                // and a program that may never be allowed is refused.
                if approval.command {
                    controls = controls.child(action::<S>(
                        chip(
                            &format!("approval-always-{id}"),
                            "always allow",
                            false,
                            theme,
                        ),
                        move |s| s.pending_ops.push(UiOp::AlwaysAllow(review)),
                    ));
                }
            } else {
                item = item.child(body_text(
                    "input withheld. this request cannot be allowed here.",
                    theme,
                ));
            }
            let label = if question { "cancel intent" } else { "deny" };
            item = item.child(controls.child(action::<S>(
                chip(&format!("approval-deny-{id}"), label, false, theme),
                move |s| {
                    s.pending_ops.push(UiOp::Decide {
                        review,
                        allow: false,
                    })
                },
            )));
        }
        content = content.child(item);
    }
    // a direction that waits for an answer no request can confirm. nothing
    // is inferred for it and it is not run again: the operator can only
    // cancel it, which lets a finished task settle.
    let mut waiting: Vec<_> = state
        .project
        .nodes
        .values()
        .filter(|node| {
            node.task_id == task.id
                && node.kind == NodeKind::Intent
                && node.status == NodeStatus::Waiting
        })
        .collect();
    waiting.sort_by_key(|node| node.created_at);
    let answerable = state.project.waiting_questions();
    let mut unanswerable = 0;
    if !history {
        for node in waiting
            .iter()
            .filter(|node| !answerable.contains_key(&node.id))
        {
            unanswerable += 1;
            let intent = node.id;
            let review = state.project.task_review(task.id);
            content = content.child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(hairline(theme))
                    .child(event_row(
                        "waiting direction without a request",
                        &lc(&node.title),
                        theme,
                    ))
                    .child(body_text(
                        "this direction waits for an answer, but no request for it can be confirmed. nothing is inferred and it is not run again. cancel it to let the task continue or settle.",
                        theme,
                    ))
                    .child(match review {
                        Some(review) => action::<S>(
                            chip(
                                &format!("cancel-waiting-{}", &intent.simple().to_string()[..8]),
                                "cancel direction",
                                false,
                                theme,
                            ),
                            move |state| {
                                state.queue_direction(
                                    review,
                                    intent,
                                    IntentControl::Cancel,
                                )
                            },
                        ),
                        None => disabled_chip("cancel-waiting", "cancel direction", theme),
                    }),
            );
        }
    }
    if empty && unanswerable == 0 {
        content = content.child(no_data(
            if history {
                "no decisions for this task."
            } else {
                "no pending requests for this task."
            },
            theme,
        ));
    }
    content
}

fn browser<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    col()
        .gap(9.0)
        .child(row().gap(5.0).flex_wrap().child(action::<S>(
            chip(
                "browser-capture",
                if state.capture_enabled {
                    "stop capture"
                } else {
                    "start capture"
                },
                state.capture_enabled,
                theme,
            ),
            |state| {
                state.capture_enabled = !state.capture_enabled;
                let enabled = state.capture_enabled;
                state.pending_ops.push(UiOp::SwitchCapture(enabled));
            },
        )))
        .child(key_value(
            "local listener",
            &state
                .capture_proxy
                .map(|a| a.to_string())
                .unwrap_or_else(|| "off".into()),
            theme,
        ))
        .child(body_text(
            "capture controls the local recording proxy. it does not start or isolate a browser.",
            theme,
        ))
        .child(hairline(theme))
        .child(disabled_chip("browser-takeover", "take over", theme))
        .child(body_text(
            "shared browser sessions and operator takeover are unavailable.",
            theme,
        ))
}

fn reports<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let target = state
        .selected_task
        .and_then(|id| state.project.task_target(id));
    let mut content = col().gap(9.0).child(queued_chip::<S>(
        "report-export",
        "export markdown",
        theme,
        target
            .filter(|_| state.workspace_error.is_none())
            .map(UiOp::ExportReport),
    ));
    if let Some(notice) = state
        .workspace_error
        .as_ref()
        .or(state.report_notice.as_ref())
    {
        content = content.child(body_text(notice, theme));
    }
    let Some(target) = target else {
        return content.child(no_data("select a task before exporting.", theme));
    };
    let task = &state.project.tasks[&target.id];
    let owner = &state.project.companies[&task.company_id];
    let title = if state.project.tasks.len() > 1 {
        format!("{} / {}", &task.id.simple().to_string()[..8], task.title)
    } else {
        task.title.clone()
    };
    content.child(key_value("task", &title, theme))
        .child(key_value("company", &owner.name, theme))
        .child(key_value("findings", "up to 8 kib per report", theme))
        .child(key_value("evidence", "ids and verification notes", theme))
        .child(key_value("coverage", "tested and total", theme))
        .child(key_value("activity", "workspace events", theme))
        .child(hairline(theme))
        .child(body_text(
            "this file may contain private text. review it before sharing. export one finding in full from the findings panel.",
            theme,
        ))
}

fn settings<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let mut content = col()
        .gap(9.0)
        .child(key_value("untrusted boundary", "nonce framed", theme))
        .child(key_value("sandbox", "isolated backend required", theme))
        .child(key_value("database", "sqlite wal", theme))
        .child(key_value("secret storage", "aes 256 gcm", theme))
        .child(key_value("target agent", "acedia", theme))
        .child(hairline(theme))
        .child(key_value("noise governor", "per host", theme))
        .child(
            row()
                .gap(5.0)
                .flex_wrap()
                .child(action::<S>(
                    chip(
                        "settings-noise-off",
                        "off",
                        state.noise == acedia_net::NoiseProfile::Off,
                        theme,
                    ),
                    |s| {
                        s.pending_ops
                            .push(UiOp::SetNoise(acedia_net::NoiseProfile::Off))
                    },
                ))
                .child(action::<S>(
                    chip(
                        "settings-noise-quiet",
                        "quiet",
                        state.noise == acedia_net::NoiseProfile::Quiet,
                        theme,
                    ),
                    |s| {
                        s.pending_ops
                            .push(UiOp::SetNoise(acedia_net::NoiseProfile::Quiet))
                    },
                ))
                .child(action::<S>(
                    chip(
                        "settings-noise-balanced",
                        "balanced",
                        state.noise == acedia_net::NoiseProfile::Balanced,
                        theme,
                    ),
                    |s| {
                        s.pending_ops
                            .push(UiOp::SetNoise(acedia_net::NoiseProfile::Balanced))
                    },
                ))
                .child(action::<S>(
                    chip(
                        "settings-noise-aggressive",
                        "aggressive",
                        state.noise == acedia_net::NoiseProfile::Aggressive,
                        theme,
                    ),
                    |s| {
                        s.pending_ops
                            .push(UiOp::SetNoise(acedia_net::NoiseProfile::Aggressive))
                    },
                )),
        );
    for (label, level) in [
        ("quiet", "2/s  burst 4  one in flight"),
        ("balanced", "5/s  burst 10  two in flight"),
        ("aggressive", "20/s  burst 40  four in flight"),
    ] {
        content = content.child(key_value(label, level, theme));
    }
    content = content
        .child(hairline(theme))
        .child(key_value("request pacing", state.noise.label(), theme))
        .child(key_value(
            "capture proxy",
            state
                .capture_proxy
                .map(|address| address.to_string())
                .as_deref()
                .unwrap_or("off"),
            theme,
        ))
        .child(action::<S>(
            chip(
                "settings-capture",
                if state.capture_enabled {
                    "stop capture"
                } else {
                    "start capture"
                },
                state.capture_enabled,
                theme,
            ),
            |s| {
                let next = !s.capture_enabled;
                s.capture_enabled = next;
                s.pending_ops.push(UiOp::SwitchCapture(next));
            },
        ));
    // the execution backend is an explicit operator choice. it stays
    // disabled, and every agent command fails closed, until it is made.
    let mut backends = row().gap(5.0).flex_wrap();
    for (key, label, choice) in [
        (
            "execution-disabled",
            "disabled",
            acedia_runtime::ExecutionChoice::Disabled,
        ),
        (
            "execution-local",
            "local development",
            acedia_runtime::ExecutionChoice::LocalDevelopment,
        ),
    ] {
        backends = backends.child(action::<S>(
            chip(key, label, state.execution == choice, theme),
            move |state| {
                if state.execution != choice {
                    state.pending_ops.push(UiOp::SetExecution(choice));
                }
            },
        ));
    }
    content = content
        .child(hairline(theme))
        .child(key_value("agent execution", state.execution.label(), theme))
        .child(backends)
        .child(body_text(
            "disabled: no agent command runs. local development: commands run on this machine without a sandbox, and a network command reaches targets only through the recording proxy.",
            theme,
        ))
        .child(hairline(theme))
        .child(key_value(
            "nuclei",
            if state.nuclei_configured {
                "configured"
            } else {
                "not configured"
            },
            theme,
        ));
    if let Some(config) = state.nuclei_stored.as_ref() {
        content = content.child(key_value(
            "nuclei limits",
            &format!(
                "{} req/s, {} concurrent",
                config.rate_limit, config.concurrency
            ),
            theme,
        ));
    }
    if state.nuclei_form.open {
        content = content.child(forms::nuclei_form::<S>(state, theme));
    } else {
        let mut nuclei_buttons = row()
            .gap(5.0)
            .flex_wrap()
            .child(action::<S>(
                chip(
                    "nuclei-configure",
                    if state.nuclei_configured {
                        "change paths"
                    } else {
                        "configure"
                    },
                    false,
                    theme,
                ),
                |state| {
                    state.open_nuclei_form();
                    if let Some(config) = state.nuclei_stored.clone() {
                        state.nuclei_form.fields[0].text = config.program.display().to_string();
                        state.nuclei_form.fields[1].text = config.templates.display().to_string();
                        state.nuclei_form.fields[2].text = config.rate_limit.to_string();
                        state.nuclei_form.fields[3].text = config.concurrency.to_string();
                    }
                },
            ))
            .child(action::<S>(
                chip("nuclei-detect", "detect installed", false, theme),
                |state| {
                    state.pending_ops.push(UiOp::DetectNuclei);
                },
            ));
        if state.nuclei_configured {
            nuclei_buttons = nuclei_buttons.child(action::<S>(
                chip("nuclei-clear", "clear", false, theme),
                |state| {
                    state.pending_ops.push(UiOp::SaveNuclei(None));
                },
            ));
        }
        content = content.child(nuclei_buttons);
        if let Some(notice) = &state.nuclei_form.notice {
            content = content.child(body_text(notice, theme));
        }
    }
    content = content.child(body_text(
        "the scanner needs agent execution, a running capture and these two paths. it scans only targets an allow rule names, and never downloads the program or its templates.",
        theme,
    ))
        .child(action::<S>(
            chip("layout-reset", "reset panel layout", false, theme),
            |state| {
                state.reset_layout();
                state.pending_ops.push(UiOp::ResetLayout);
            },
        ));
    content
}

fn event_row(title: &str, detail: &str, theme: Theme) -> rune::El {
    row()
        .w_full()
        .gap(10.0)
        .center_y()
        .justify_between()
        .child(text(lc(title)).font(FONT_BODY).color(theme.ink).truncate())
        .child(
            text(lc(detail))
                .font(FONT_MONO)
                .color(theme.secondary)
                .truncate(),
        )
}

fn logs<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    let errors = state.log_errors_only;
    let mut content = col().gap(8.0).child(
        row()
            .gap(5.0)
            .flex_wrap()
            .child(action::<S>(chip("logs-all", "all", !errors, theme), |s| {
                s.log_errors_only = false
            }))
            .child(action::<S>(
                chip("logs-errors", "errors", errors, theme),
                |s| s.log_errors_only = true,
            )),
    );
    let mut empty = true;
    let task = selected_task_id(state);
    for event in state
        .project
        .activities
        .iter()
        .rev()
        .filter(|e| e.task_id.is_none() || e.task_id == task)
        .filter(|e| {
            !errors
                || e.event.ends_with("_error")
                || e.event.ends_with("_failed")
                || e.event == "runtime_unavailable"
        })
        .take(30)
    {
        empty = false;
        content = content.child(event_row(
            &event.event.replace('_', " "),
            &event.actor,
            theme,
        ));
        // never relay arbitrary tool output or free-form notes into this list.
        if matches!(
            event.event.as_str(),
            "activity_error" | "activity_review" | "runtime_error" | "project_error"
        ) {
            content = content.child(body_text(&event.detail, theme));
        }
    }
    if empty {
        content = content.child(no_data("no matching workspace events.", theme));
    }
    content
}

fn activity<S: UiHostState>(state: &AppState, theme: Theme) -> rune::El {
    use crate::state::ReceiptView;
    use acedia_core::store::PageDirection::{After, Before, Latest};
    let Some(task) = selected_task_id(state) else {
        return no_data("select a task to review its tool calls.", theme);
    };
    let Some(view) = state.receipts.as_ref().filter(|v| v.task() == task) else {
        return no_data("no tool receipts loaded for this task.", theme);
    };
    let button = |label: &str, direction| {
        action::<S>(
            chip(&format!("receipts-{label}"), label, false, theme),
            move |s| {
                s.pending_ops.push(UiOp::LoadActivity { task, direction });
            },
        )
    };
    let mut controls = row().gap(5.0).flex_wrap().child(button("latest", Latest));
    let ReceiptView::Page(page, direction) = view else {
        return col()
            .gap(9.0)
            .child(controls)
            .child(body_text("could not read tool receipts.", theme));
    };
    if let Some(first) = page.entries.first()
        && (matches!(direction, After(_)) || page.has_more)
    {
        controls = controls.child(button("older", Before(first.cursor)));
    }
    if let Some(last) = page.entries.last()
        && (matches!(direction, Before(_)) || (matches!(direction, After(_)) && page.has_more))
    {
        controls = controls.child(button("newer", After(last.cursor)));
    }
    let mut content = col().gap(9.0).child(controls);
    if page.held || page.pending + page.quarantined > 0 {
        content = content.child(body_text(&format!(
            "review before resuming: {} pending, {} quarantined. check effects before repeating any action.",page.pending,page.quarantined), theme));
    }
    if page.entries.is_empty() {
        return content.child(no_data("no tool calls on this page.", theme));
    }
    for entry in page.entries.iter().rev() {
        let title = format!("#{}  {}", entry.cursor, entry.tool.replace('_', " "));
        let status = if entry.success { "ok" } else { "failed" };
        content = content.child(event_row(
            &title,
            &format!("{} / {} / {status}", entry.worker, entry.sequence),
            theme,
        ));
    }
    content
}
