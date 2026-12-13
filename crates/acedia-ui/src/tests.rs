#![forbid(unsafe_code)]

use crate::state::{AppState, PanelKind};
use crate::tokens::{Theme, VIEWPORT_H, VIEWPORT_W};
use crate::view::view_for;
use rune::{Color, Cx, Env, Runtime};

const SCENES: [&str; 11] = [
    "dark",
    "light",
    "empty",
    "findings",
    "reports",
    "models",
    "profile",
    "assets",
    "approvals",
    "logs",
    "minimized",
];

fn runtime(state: AppState) -> Runtime<AppState> {
    runtime_sized(state, VIEWPORT_W, VIEWPORT_H)
}

fn runtime_sized(state: AppState, width: f32, height: f32) -> Runtime<AppState> {
    let mut runtime = Runtime::new(
        state,
        |state, _cx: &mut Cx<AppState>| view_for(state),
        (width, height),
        Env::new(true, 1.0),
    );
    runtime.on_key = Some(|state, event, _tx| state.handle_key_event(event));
    runtime.frame(0.0);
    runtime.frame(0.016);
    runtime
}

fn settle(runtime: &mut Runtime<AppState>) {
    for step in 0..16 {
        runtime.frame(1.0 + step as f64 / 60.0);
    }
}

fn press(runtime: &mut Runtime<AppState>, key: &str) {
    let (x, y) = runtime
        .find(key)
        .unwrap_or_else(|| panic!("missing interactive key {key}"));
    runtime.pointer_move(x, y);
    runtime.pointer_down(x, y);
    runtime.pointer_up(x, y);
    settle(runtime);
}

fn assert_zero_chroma(color: Color, context: &str) {
    let lab = color.to_oklab();
    assert!(
        lab[1].abs() < 1e-4 && lab[2].abs() < 1e-4,
        "{context}: {color:?} {lab:?}"
    );
    assert!(
        (color.r - color.g).abs() < 1e-4 && (color.g - color.b).abs() < 1e-4,
        "{context}: rgb is chromatic"
    );
}

#[test]
fn all_scenes_and_panels_are_zero_chroma_oklab() {
    for dark in [true, false] {
        for color in Theme::for_appearance(dark).all_colors() {
            assert_zero_chroma(color, "theme token");
        }
    }
    for name in SCENES {
        let rt = runtime(AppState::named_scene(name));
        assert!(!rt.elements().is_empty());
        for element in rt.elements() {
            assert_zero_chroma(element.fill, &format!("{name} {:?}", element.key));
            if let Some(color) = element.border_color {
                assert_zero_chroma(color, &format!("{name} border"));
            }
            if let Some(color) = element.text_color {
                assert_zero_chroma(color, &format!("{name} text"));
            }
        }
    }
}

#[test]
fn every_visible_and_accessibility_string_is_lowercase() {
    for workspace in 0..6 {
        let mut state = AppState::named_scene("dark");
        state.switch_workspace(workspace);
        let rt = runtime(state);
        for element in rt.elements() {
            for value in [element.text.as_deref(), element.label.as_deref()]
                .into_iter()
                .flatten()
            {
                assert!(
                    !value.chars().any(char::is_uppercase),
                    "uppercase in workspace {workspace}: {value}"
                );
                assert!(!value.contains('·'), "middle dot in workspace {workspace}");
            }
        }
    }
}

#[test]
fn no_status_footer_double_title_eyebrow_or_panel_meta() {
    for workspace in 0..6 {
        let mut state = AppState::named_scene("dark");
        state.switch_workspace(workspace);
        let rt = runtime(state.clone());
        assert!(rt.find("dock-bar").is_none());
        let elements = rt.elements();
        for panel in state
            .panels
            .iter()
            .filter(|panel| panel.workspace == workspace)
        {
            let header_key = format!("drag-{}", panel.kind.title());
            let header_idx = elements
                .iter()
                .position(|element| element.key.as_deref() == Some(header_key.as_str()))
                .expect("panel header exists");
            assert_eq!(
                elements
                    .iter()
                    .filter(|element| element.parent == Some(header_idx))
                    .count(),
                2,
                "header must contain only title and diminish"
            );
            let panel_idx = elements
                .iter()
                .position(|element| element.key.as_deref() == Some(panel.kind.key_id()))
                .expect("panel exists");
            assert_eq!(
                elements
                    .iter()
                    .filter(|element| element.parent == Some(panel_idx))
                    .count(),
                if state.panels_locked { 2 } else { 3 }
            );
        }
    }
}

#[test]
fn theme_workspace_minimize_and_carried_panel_are_interactive() {
    let mut rt = runtime(AppState::named_scene("dark"));
    press(&mut rt, "toggle-theme");
    assert!(!rt.state.dark);
    press(&mut rt, "min-chat");
    assert!(rt.state.panel(PanelKind::Chat).minimized);
    assert!(rt.find("dock-bar").is_some());
    press(&mut rt, "dock-chat");
    assert!(!rt.state.panel(PanelKind::Chat).minimized);
    press(&mut rt, "ws-1");
    assert_eq!(rt.state.active_workspace, 1);
    assert!(rt.find("panel-findings").is_some());
    assert!(rt.find("panel-tasks").is_none());
}

#[test]
fn panel_drag_clamps_to_viewport_and_escape_rolls_back() {
    let mut rt = runtime(AppState::named_scene("dark"));
    press(&mut rt, "toggle-panel-lock");
    assert!(!rt.state.panels_locked);
    assert!(rt.find("resize-tasks").is_some());
    let (x, y) = rt.find("drag-tasks").unwrap();
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    for step in 1..=8 {
        rt.pointer_move(x - step as f32 * 30.0, y + step as f32 * 10.0);
        settle(&mut rt);
    }
    assert_eq!(rt.state.panel(PanelKind::Tasks).x, 8.0);
    rt.key(rune::KeyEvent {
        key: rune::Key::Escape,
        mods: rune::Mods::default(),
    });
    settle(&mut rt);
    assert_eq!(rt.state.panel(PanelKind::Tasks).x, 16.0);
    assert!(rt.state.panel(PanelKind::Tasks).drag_origin.is_none());
}

#[test]
fn all_workspaces_render_their_assigned_panels() {
    let expected = [
        vec![PanelKind::Tasks, PanelKind::Exploration, PanelKind::Chat],
        vec![PanelKind::Findings, PanelKind::Traffic, PanelKind::Coverage],
        vec![PanelKind::Agents, PanelKind::Tools, PanelKind::Models],
        vec![
            PanelKind::Assets,
            PanelKind::Workspace,
            PanelKind::Integrations,
        ],
        vec![PanelKind::Approvals, PanelKind::Browser, PanelKind::Reports],
        vec![PanelKind::Settings, PanelKind::Logs, PanelKind::Activity],
    ];
    for (index, panels) in expected.into_iter().enumerate() {
        let mut state = AppState::named_scene("dark");
        state.switch_workspace(index);
        let rt = runtime(state);
        for kind in panels {
            assert!(
                rt.find(kind.key_id()).is_some(),
                "{kind:?} missing in workspace {index}"
            );
        }
    }
}

#[test]
fn exploration_panel_shows_the_hypothesis_tree_and_routing() {
    let mut workspace = acedia_core::Workspace::demo();
    let task_id = *workspace.tasks.keys().next().unwrap();
    let goal_id = workspace
        .nodes
        .values()
        .find(|node| node.kind == acedia_core::NodeKind::Goal)
        .unwrap()
        .id;
    let hypothesis_id = workspace
        .upsert_hypothesis(
            goal_id,
            vec![],
            "Gateway leaks Internal Headers",
            "the gateway forwards internal headers to the client",
            acedia_core::Approach::Configuration,
            acedia_core::EdgeOp::Root,
            acedia_core::Author::Ai,
            0.5,
            "a response without the internal header",
        )
        .unwrap();
    workspace.attach_hypothesis_evidence(
        hypothesis_id,
        acedia_core::HypothesisEvidence {
            id: uuid::Uuid::new_v4(),
            fact_id: None,
            summary: "x-internal: yes".into(),
            source: "target_response".into(),
            delta_log_odds: 1.0,
            verified: true,
            at: 0,
            recheck_horizon_secs: None,
        },
    );
    let mut state = AppState::basic(workspace);
    state.selected_task = Some(task_id);
    let mut rt = runtime(state);
    settle(&mut rt);
    let view: Vec<String> = rt
        .elements()
        .iter()
        .filter_map(|element| element.text.clone())
        .collect();
    let view = view.join("\n");
    assert!(view.contains("gateway leaks internal headers"), "{view}");
    assert!(view.contains("verified evidence 1"));
    assert!(view.contains("next turn"));
    assert!(view.contains("strongest belief"));
}

#[test]
fn findings_counts_and_stored_assessments_follow_the_selected_task() {
    use acedia_core::{Id, Retest};
    let mut state = AppState::named_scene("findings");
    let task = state.selected_task.unwrap();
    let other = Id::new_v4();
    let visible_text = |state: AppState| {
        let mut rt = runtime(state);
        settle(&mut rt);
        rt.elements()
            .iter()
            .filter_map(|e| e.text.clone())
            .collect::<Vec<_>>()
            .join("\n")
    };
    for (owner, title, assessment) in [
        (other, "foreign fixture", "verified"),
        (task, "My Fixture", "not_assessed"),
    ] {
        let id = Id::new_v4();
        let row = serde_json::from_value(serde_json::json!({
            "id":id,"node_id":Id::new_v4(),"task_id":owner,"title":title,"class":"Fixture",
            "severity":"info","confidence":0.5,"poe":4,"status":"verified",
            "verification_status":assessment,"verification_note":"", "asset_ids":[],"evidence_ids":[],
            "original_evidence_preserved":true,"quotes":["private fixture"],"evidence_version":2
        })).unwrap();
        state.project.findings.insert(id, row);
        if owner == other {
            state.project.retests.push(Retest {
                id: Id::new_v4(),
                finding_id: id,
                result: "inconclusive".into(),
                conditions: String::new(),
                at: 0,
            });
            let view = visible_text(state.clone());
            assert!(view.contains("no findings for this task."));
            assert!(view.contains("0\ntotal\n0\nverified\n0\nretests"), "{view}");
        }
    }
    let view = visible_text(state);
    assert!(view.contains("1\ntotal\n0\nverified\n0\nretests"), "{view}");
    assert!(
        view.contains("my fixture")
            && view.contains("not assessed")
            && view.contains("0 bound / v2")
    );
    assert!(!view.contains("foreign fixture") && !view.contains("private fixture"));
}

#[test]
fn report_scene_is_an_offline_fixture_with_distinct_lowercase_freshness_labels() {
    for dark in [true, false] {
        let mut state = AppState::named_scene("reports");
        state.dark = dark;
        assert_eq!(state.fixture_task, state.selected_task);
        assert_eq!(state.project.findings.len(), 2);
        assert!(!format!("{state:?}").contains("not for display"));
        let mut rt = runtime(state);
        settle(&mut rt);
        let elements = rt.elements();
        let labels = elements
            .iter()
            .flat_map(|el| [el.text.as_deref(), el.label.as_deref()])
            .flatten()
            .collect::<Vec<_>>();
        for expected in [
            "fixture review",
            "fixture handoff",
            "stale",
            "current",
            "export full markdown",
        ] {
            assert!(labels.contains(&expected), "{labels:?}");
        }
        assert!(
            labels
                .iter()
                .all(|s| !s.contains('·') && !s.chars().any(char::is_uppercase))
        );
    }
}

#[test]
fn report_freshness_is_task_local_and_never_renders_the_body_or_claims() {
    use acedia_core::Id;
    for (version, body, expected) in [
        (1, "private-report", "stale"),
        (-1, "private-report", "stale"),
        (2, "private-report", "current"),
        (1, "", "not written"),
    ] {
        let mut state = AppState::named_scene("findings");
        let task = state.selected_task.unwrap();
        for owner in [task, Id::new_v4()] {
            let id = Id::new_v4();
            let row = serde_json::from_value(serde_json::json!({
                "id":id,"node_id":Id::new_v4(),"task_id":owner,"title":"local note","class":"test",
                "severity":"info","confidence":0.5,"poe":0,"status":"suspected",
                "verification_note":"", "asset_ids":[],"evidence_ids":[],"quotes":[],
                "original_evidence_preserved":true,"evidence_version":2,"report":body,
                "report_quotes":["private-quote"],"report_evidence_version":version
            }))
            .unwrap();
            state.project.findings.insert(id, row);
        }
        let mut rt = runtime(state);
        settle(&mut rt);
        let elements = rt.elements();
        let strings = elements
            .iter()
            .flat_map(|el| [el.text.as_deref(), el.label.as_deref()])
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(
            strings.iter().filter(|s| **s == expected).count(),
            1,
            "{strings:?}"
        );
        assert!(strings.iter().all(|s| !s.contains("private-")));
    }
}

#[test]
fn coverage_and_assets_handle_empty_scopes_and_hide_url_credentials() {
    use acedia_core::{Asset, AssetKind};
    let mut state = AppState::named_scene("findings");
    let company = state.project.tasks[&state.selected_task.unwrap()].company_id;
    state.project.assets.clear();
    let empty = runtime(state.clone());
    assert!(
        empty
            .elements()
            .iter()
            .any(|element| element.text.as_deref() == Some("no assets for this company."))
    );
    state.project.insert_asset(Asset::new(
        company,
        AssetKind::Endpoint,
        "http://user:fixture-secret@localhost/status?auth=fixture-secret#private-fragment",
        None,
    ));
    for workspace in [1, 3] {
        state.switch_workspace(workspace);
        let rt = runtime(state.clone());
        let view = rt
            .elements()
            .iter()
            .flat_map(|el| [el.text.clone(), el.label.clone()])
            .flatten()
            .collect::<Vec<_>>()
            .join("\n");
        assert!(view.contains("localhost/status"), "{view}");
        assert!(!view.contains("fixture-secret") && !view.contains("private-fragment"));
    }
}

#[test]
fn approval_controls_bind_exact_requests_hide_private_input_and_separate_history() {
    use crate::state::{ApprovalView, UiOp};
    use acedia_core::{Approval, Id};
    let mut scene = AppState::named_scene("approvals");
    let task = scene.selected_task.unwrap();
    let pending = scene
        .project
        .approvals
        .values()
        .find(|a| a.target.is_some())
        .unwrap()
        .clone();
    let mut copy = pending.clone();
    copy.id = Id::from_u128(0x337b71a3 << 96);
    copy.created_at = 3;
    let mut past = pending.clone();
    past.id = Id::from_u128(0xc4138384 << 96);
    assert!(past.decide(false, "operator"));
    let command = Approval::pending(task, "bash", "private-command --token secret", 80);
    let opaque = Approval::pending(task, "private-subject", "private-payload", 0);
    let foreign = Approval::pending(Id::new_v4(), "bash", "private-foreign", 99);
    for a in [&copy, &past, &command, &opaque, &foreign] {
        scene.project.approvals.insert(a.id, a.clone());
    }
    scene.approval_views = ApprovalView::list(&scene.project, Some(task));
    assert!(!format!("{:?}", scene.approval_views).contains("private"));
    let view = |rt: &Runtime<AppState>| {
        rt.elements()
            .iter()
            .flat_map(|el| [el.text.clone(), el.label.clone()])
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut rt = runtime(scene);
    settle(&mut rt);
    let text = view(&rt);
    assert!(
        text.contains("fixture.localhost") && text.contains("input withheld"),
        "{text}"
    );
    for marker in [
        "private-command",
        "private-subject",
        "secret",
        "private-foreign",
        "c4138384",
    ] {
        assert!(!text.contains(marker));
    }
    assert!(!text.chars().any(char::is_uppercase));
    for a in [&command, &opaque, &foreign, &past] {
        assert!(rt.find(&format!("approval-allow-{}", a.id)).is_none());
    }
    for a in [&foreign, &past] {
        assert!(rt.find(&format!("approval-deny-{}", a.id)).is_none());
    }
    press(&mut rt, &format!("approval-allow-{}", copy.id));
    press(&mut rt, &format!("approval-deny-{}", pending.id));
    assert_eq!(
        rt.state.pending_ops,
        [
            UiOp::Decide {
                review: copy.review(),
                allow: true
            },
            UiOp::Decide {
                review: pending.review(),
                allow: false
            }
        ]
    );
    press(&mut rt, "approvals-history");
    let history = view(&rt);
    assert!(
        history.contains("c4138384") && history.contains("denied") && history.contains("operator"),
        "{history}"
    );
    assert!(!history.contains("fixture.localhost"));
    assert!(rt.find(&format!("approval-deny-{}", past.id)).is_none());
    assert!(rt.find(&format!("approval-allow-{}", copy.id)).is_none());
    press(&mut rt, "approvals-pending");
    press(&mut rt, "approvals-refresh");
    assert_eq!(rt.state.pending_ops.last(), Some(&UiOp::RefreshApprovals));
    assert!(view(&rt).contains("fixture.localhost"));
}

#[test]
fn missing_or_replaced_holds_are_read_only_in_the_review_panel() {
    use crate::state::ApprovalView;
    use acedia_core::{Approval, ExplorationNode, NodeKind};
    let mut scene = AppState::named_scene("approvals");
    let task = scene.selected_task.unwrap();
    let intent = scene
        .project
        .insert_node(ExplorationNode::new(
            task,
            NodeKind::Intent,
            "hold",
            "fixture",
        ))
        .unwrap();
    let stale = scene.project.ask_operator(intent, "stale question?");
    scene.project.nodes.get_mut(&intent).unwrap().fence += 1;
    let current = scene.project.ask_operator(intent, "current question?");
    let mut legacy = Approval::pending(task, "operator question", "legacy question?", 0);
    legacy.node_id = Some(intent);
    scene.project.approvals.insert(legacy.id, legacy.clone());
    scene.approval_views = ApprovalView::list(&scene.project, Some(task));
    let mut rt = runtime(scene);
    settle(&mut rt);
    for id in [legacy.id, stale] {
        for action in ["allow", "deny"] {
            assert!(
                rt.find(&format!("approval-{action}-{id}")).is_none(),
                "{action}: {id}"
            );
        }
    }
    assert!(rt.find(&format!("approval-allow-{current}")).is_some());
    assert!(rt.find(&format!("approval-deny-{current}")).is_some());
}

#[test]
fn receipt_controls_and_log_filters_never_render_another_tasks_rows() {
    use crate::state::{ReceiptView, UiOp};
    use acedia_core::store::PageDirection;
    let mut scene = AppState::named_scene("logs");
    let task = scene.selected_task.unwrap();
    scene
        .project
        .activity(Some(task), "operator", "activity_error", "Review required");
    scene.project.activity(
        Some(uuid::Uuid::new_v4()),
        "hidden",
        "activity_error",
        "private event",
    );
    let Some(ReceiptView::Page(page, _)) = &mut scene.receipts else {
        panic!("fixture page")
    };
    page.pending = 1;
    page.held = true;
    page.has_more = true;
    page.entries[0].worker = "Planner".into();
    let view = |rt: &Runtime<AppState>| {
        rt.elements()
            .iter()
            .filter_map(|e| e.text.clone())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut rt = runtime(scene);
    settle(&mut rt);
    let initial = view(&rt);
    assert!(
        initial.contains("1 pending, 0 quarantined") && initial.contains("planner / 1 / ok"),
        "{initial}"
    );
    assert!(!initial.contains("private event") && initial.contains("review required"));
    press(&mut rt, "logs-errors");
    assert!(rt.state.log_errors_only && !view(&rt).contains("scope approved"));
    press(&mut rt, "receipts-older");
    assert_eq!(
        rt.state.pending_ops,
        [UiOp::LoadActivity {
            task,
            direction: PageDirection::Before(1)
        }]
    );
    let mut switched = rt.state.clone();
    switched.selected_task = None;
    let empty = view(&runtime(switched));
    assert!(
        !empty.contains("pending,")
            && !empty.contains("review required")
            && !empty.contains("planner /")
    );
}

#[test]
fn invalid_layout_does_not_hide_new_panels() {
    let mut state = AppState::named_scene("dark");
    let mut layout = state.layout();
    layout.panels.clear();
    layout.workspace_count = 1;
    state.apply_layout(&layout);
    for index in 0..6 {
        state.switch_workspace(index);
        let _ = runtime_with_shared_view(&state);
    }
}

#[test]
fn locked_panels_tile_fullscreen_and_ignore_draggers() {
    let mut rt = runtime(AppState::named_scene("dark"));
    assert!(rt.state.panels_locked);
    assert!(rt.find("resize-tasks").is_none());
    let original = rt.state.panel(PanelKind::Tasks).clone();
    let (x, y) = rt.find("drag-tasks").unwrap();
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_move(x - 240.0, y + 170.0);
    rt.pointer_up(x - 240.0, y + 170.0);
    settle(&mut rt);
    assert_eq!(rt.state.panel(PanelKind::Tasks).x, original.x);
    assert_eq!(rt.state.panel(PanelKind::Tasks).y, original.y);

    drop(rt);
    let mut rt = runtime_sized(AppState::named_scene("dark"), 1920.0, 1080.0);
    let expected_task_width = (rt.state.viewport_w - 32.0) * 0.22 - 16.0;
    assert!(
        (rt.state.panel(PanelKind::Tasks).w - expected_task_width).abs() < 0.01,
        "unexpected task width, got {} expected {}",
        rt.state.panel(PanelKind::Tasks).w,
        expected_task_width,
    );
    assert!(rt.state.panel(PanelKind::Exploration).w > 950.0);
    assert!(crate::fills_viewport(&rt.state, 0.01));
    press(&mut rt, "min-chat");
    assert!(rt.state.panel(PanelKind::Chat).minimized);
    assert!(crate::fills_viewport(&rt.state, 0.01));
    press(&mut rt, "dock-chat");
    assert!(!rt.state.panel(PanelKind::Chat).minimized);
    let marker = rt.state.panel(PanelKind::Tasks).clone();
    rt.state.focus_panel(PanelKind::Exploration);
    assert_eq!(rt.state.panel(PanelKind::Tasks).x, marker.x);
    assert_eq!(rt.state.panel(PanelKind::Tasks).y, marker.y);
    assert!(crate::fills_viewport(&rt.state, 0.01));
}

fn runtime_with_shared_view(state: &AppState) -> Vec<String> {
    let mut clone = AppState::basic(state.project.clone());
    clone.apply_layout(&state.layout());
    let rt = runtime(clone);
    rt.elements()
        .iter()
        .filter_map(|element| element.key.clone())
        .collect()
}
