#![forbid(unsafe_code)]

use acedia_core::{Finding, Id, Severity, Workspace};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Markdown,
    Json,
    Csv,
    Har,
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("task does not exist")]
    UnknownTask,
    #[error("select a standalone finding from this task")]
    UnknownFinding,
    #[error("report could not be encoded: {0}")]
    Json(#[from] serde_json::Error),
}

// Quoting a CSV field protects delimiters, not spreadsheet evaluation. Also
// cover importers that strip initial whitespace or a byte order mark.
fn csv_cell(value: &str) -> String {
    let trimmed = value.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let guard =
        if value.starts_with(['\t', '\r', '\n']) || trimmed.starts_with(['=', '+', '-', '@']) {
            "'"
        } else {
            ""
        };
    let text = value.replace('"', "\"\"").replace(['\r', '\n'], " ");
    format!("\"{guard}{text}\"")
}

const INLINE_BYTES: usize = 8 << 10;

// A bare, matching delimiter of at least the opening width closes the block.
// A shorter run, the other character or an info string inside it is data.
fn open_fence(body: &str) -> Option<&str> {
    let mut open: Option<&str> = None;
    for line in body.split(['\r', '\n']) {
        let line = line.trim_start_matches([' ', '\t']);
        let Some(&symbol @ (b'`' | b'~')) = line.as_bytes().first() else {
            continue;
        };
        let width = line.bytes().take_while(|&b| b == symbol).count();
        if width < 3 {
            continue;
        }
        let (run, rest) = line.split_at(width);
        if let Some(start) = open {
            if run.starts_with(start) && rest.trim().is_empty() {
                open = None;
            }
        } else if symbol != b'`' || !rest.contains('`') {
            open = Some(run);
        }
    }
    open
}

#[derive(Clone, Copy)]
enum Detail {
    Inline,
    Full,
}

fn write_finding(out: &mut String, finding: &Finding, detail: Detail) {
    let (heading, label) = match detail {
        Detail::Inline => ("###", "**detailed report:**"),
        Detail::Full => ("#", "## detailed report"),
    };
    out.push_str(&format!(
        "{heading} {}\n\nfinding id: {}\n\n",
        finding.title.to_lowercase(),
        finding.id
    ));
    out.push_str(&format!(
        "class: {}\n\nseverity: {:?}\n\nstatus: {}\n\ndeclared poe: {}\n\nverification: {}\n\nevidence version: {}\n\n",
        finding.class, finding.severity, finding.status.label(), finding.poe,
        finding.verification_status.label(), finding.evidence_version
    ).to_lowercase());
    if !finding.verification_note.is_empty() {
        out.push_str(&format!("{}\n\n", finding.verification_note.to_lowercase()));
    }
    let ids = finding
        .evidence_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    out.push_str(&format!("evidence: {}\n\n", ids.join(", ")));
    if finding.report_stale() {
        out.push_str("the evidence has changed; the detailed report needs updating.\n\n");
    }
    let body = finding.report.trim();
    if body.is_empty() {
        return;
    }
    out.push_str(label);
    out.push_str("\n\n");
    let clipped = matches!(detail, Detail::Inline) && body.len() > INLINE_BYTES;
    let shown = if clipped {
        body[..body.floor_char_boundary(INLINE_BYTES)].trim_end()
    } else {
        body
    };
    out.push_str(shown);
    // Even a short malformed body must not swallow the next finding.
    if matches!(detail, Detail::Inline)
        && let Some(delimiter) = open_fence(shown)
    {
        out.push('\n');
        out.push_str(delimiter);
    }
    out.push_str("\n\n");
    if clipped {
        out.push_str(
            "_detailed report truncated at 8 kib; export this finding to read the full text._\n\n",
        );
    }
}

/// The standalone record includes its disposition even when the task summary
/// excludes it. No task timeline, sibling records or report claims are copied.
pub fn generate_finding_report(
    workspace: &Workspace,
    task: Id,
    id: Id,
) -> Result<String, ReportError> {
    if workspace.tasks.get(&task).is_none_or(|t| t.id != task) {
        return Err(ReportError::UnknownTask);
    }
    let row = workspace
        .standalone_finding(task, id)
        .ok_or(ReportError::UnknownFinding)?;
    let mut out = String::new();
    write_finding(&mut out, row, Detail::Full);
    Ok(out)
}

pub fn generate_report(
    workspace: &Workspace,
    task_id: Id,
    format: ReportFormat,
) -> Result<String, ReportError> {
    let task = workspace
        .tasks
        .get(&task_id)
        .filter(|task| task.id == task_id)
        .ok_or(ReportError::UnknownTask)?;
    let mut findings = Vec::new();
    for (&id, finding) in &workspace.findings {
        if finding.task_id == task_id {
            findings.push(
                workspace
                    .standalone_finding(task_id, id)
                    .ok_or(ReportError::UnknownFinding)?,
            );
        }
    }
    // Unknown sorts after low, not above critical as descending enum order
    // would imply. Equal ranks retain their order in the workspace.
    findings.sort_by_key(|finding| match finding.severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info | Severity::Unknown => 4,
    });
    let (tested, total) = workspace.coverage(task_id);
    match format {
        ReportFormat::Json => Ok(serde_json::to_string_pretty(&json!({
            "schema": "acedia.report.v1",
            "task": task,
            "findings": findings.iter().map(|finding| {
                let mut row = serde_json::to_value(finding)?;
                // The claim set is private input for rechecking proof. It is
                // stored in the workspace but not part of this export.
                if let Some(fields) = row.as_object_mut() {
                    fields.remove("report_quotes");
                    fields.insert("report_stale".into(), json!(finding.report_stale()));
                }
                Ok(row)
            }).collect::<Result<Vec<_>, serde_json::Error>>()?,
            "coverage": {"tested": tested, "total": total},
            "outcome": workspace.latest_outcome(task_id),
            "settlements": workspace.outcomes.iter().filter(|outcome| outcome.task_id == task_id).count(),
            "activity": workspace.activities.iter().filter(|event| event.task_id == Some(task_id)).collect::<Vec<_>>(),
            "assets": workspace.assets.values().filter(|asset| asset.company_id == task.company_id).collect::<Vec<_>>(),
            "retests": workspace.retests.iter().filter(|retest| findings.iter().any(|finding| finding.id == retest.finding_id)).collect::<Vec<_>>(),
        }))?),
        ReportFormat::Markdown => {
            let mut out = format!("# {}\n\n", task.title.to_lowercase());
            out.push_str(&format!("coverage: {tested}/{total}\n\n"));
            // A settled task states why it ended and what it produced. The
            // figures are the engine's own count, not a model's summary.
            if let Some(outcome) = workspace.latest_outcome(task_id) {
                let settlements = workspace
                    .outcomes
                    .iter()
                    .filter(|earlier| earlier.task_id == task_id)
                    .count();
                out.push_str(&format!(
                    "## outcome\n\nphase: {}\nreason: {}\ngoals: {} met, {} open\ndirections: {} done, {} failed, {} cancelled\nfindings: {} ({} verified)\nfacts: {}\nspent: {} tokens in {} turns\nsettlements: {settlements}\n\n",
                    outcome.phase.label(),
                    outcome.reason.to_lowercase(),
                    outcome.goals_met,
                    outcome.goals_open,
                    outcome.directions_done,
                    outcome.directions_failed,
                    outcome.directions_cancelled,
                    outcome.findings,
                    outcome.findings_verified,
                    outcome.facts,
                    outcome.tokens,
                    outcome.turns,
                ));
                // what the closing round wrote is the model's own account of
                // the work. it is kept with the figures and marked as such.
                let summary = outcome.closing.summary.trim();
                if !summary.is_empty() {
                    out.push_str(&format!(
                        "closing summary (the model's account of the work, not a verified one):\n\n{summary}\n\n"
                    ));
                }
                if !outcome.closing.lessons.is_empty() {
                    out.push_str("lessons kept with the outcome (written by the model):\n\n");
                    for lesson in &outcome.closing.lessons {
                        out.push_str(&format!("- {}\n", lesson.trim()));
                    }
                    out.push('\n');
                }
            }
            // A disposition is not the same as a verification result. Keep
            // all rows in the tabular exports; omit dismissed findings here.
            let total = findings.len();
            findings.retain(|f| !f.status.is_dismissed());
            let excluded = total - findings.len();
            if excluded > 0 {
                out.push_str(&format!("excluded after triage: {excluded}\n\n"));
            }
            out.push_str("## findings\n\n");
            for finding in &findings {
                write_finding(&mut out, finding, Detail::Inline);
            }
            out.push_str("## activity\n\n");
            for event in workspace
                .activities
                .iter()
                .filter(|event| event.task_id == Some(task_id))
            {
                out.push_str(&format!(
                    "- {}: {}\n",
                    event.event.to_lowercase(),
                    event.detail.to_lowercase()
                ));
            }
            Ok(out)
        }
        ReportFormat::Csv => {
            let mut out =
                "id,title,class,severity,status,poe,evidence,verification,evidence_version\n"
                    .to_owned();
            for finding in findings {
                let fields = [
                    finding.id.to_string(),
                    finding.title.clone(),
                    finding.class.clone(),
                    format!("{:?}", finding.severity).to_lowercase(),
                    finding.status.label().to_owned(),
                    finding.poe.to_string(),
                    finding
                        .evidence_ids
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" "),
                    finding.verification_status.label().to_owned(),
                    finding.evidence_version.to_string(),
                ];
                out.push_str(
                    &fields
                        .iter()
                        .map(|field| csv_cell(field))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            Ok(out)
        }
        ReportFormat::Har => Ok(serde_json::to_string_pretty(&json!({
            "log": {
                "version": "1.2",
                "creator": {"name": "acedia", "version": env!("CARGO_PKG_VERSION")},
                "entries": [],
                "comment": "use traffic export for captured exchanges; evidence references remain in the json and markdown reports"
            }
        }))?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acedia_core::Workspace;

    #[test]
    fn exports_distinguish_declared_level_from_stored_assessment() {
        let mut project = Workspace::demo();
        let task = *project.tasks.keys().next().unwrap();
        let id = Id::new_v4();
        let finding = serde_json::from_value(json!({
            "id": id, "task_id":task, "node_id":Id::new_v4(), "title":"local fixture",
            "class":"test", "severity":"info", "confidence":0.4, "poe":4, "status":"suspected",
            "verification_status":"unverified", "verification_note":"no proof traffic bound",
            "evidence_ids":[], "quotes":[], "asset_ids":[], "original_evidence_preserved":true,
            "evidence_version":7
        }))
        .unwrap();
        project.findings.insert(id, finding);
        let markdown = generate_report(&project, task, ReportFormat::Markdown).unwrap();
        assert!(
            markdown.contains("declared poe: 4\n\nverification: unverified\n\nevidence version: 7")
        );
        let json = generate_report(&project, task, ReportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["findings"][0]["verification_status"], "unverified");
        let csv = generate_report(&project, task, ReportFormat::Csv).unwrap();
        assert!(csv.contains("\"suspected\",\"4\",\"\",\"unverified\",\"7\""));
    }

    fn add_finding(ws: &mut Workspace, task: Id, key: u128, severity: &str, title: &str) {
        let id = Id::from_u128(key);
        let row = serde_json::from_value(json!({
            "id": id, "task_id":task, "node_id":Id::new_v4(), "title":title,
            "class":"test", "severity":severity, "confidence":0.4, "poe":1, "status":"suspected",
            "verification_note":"no proof traffic bound", "evidence_ids":[], "quotes":[],
            "asset_ids":[], "original_evidence_preserved":true
        }))
        .unwrap();
        ws.findings.insert(id, row);
    }

    fn with_detail(report: &str, version: i64) -> (Workspace, Id, Id) {
        let mut ws = Workspace::demo();
        let task = *ws.tasks.keys().next().unwrap();
        add_finding(&mut ws, task, 1, "high", "first");
        add_finding(&mut ws, task, 2, "low", "second");
        let id = Id::from_u128(1);
        let mut row = json!(ws.findings[&id]);
        row["report"] = json!(report);
        row["report_evidence_version"] = json!(version);
        row["evidence_version"] = json!(3);
        ws.findings.insert(id, serde_json::from_value(row).unwrap());
        (ws, task, id)
    }

    const WARNING: &str = "the evidence has changed; the detailed report needs updating.";
    const SHORT: &str = "_detailed report truncated at 8 kib";

    #[test]
    fn task_detail_warns_once_before_stale_text_and_not_for_absent_or_current_reports() {
        for (body, version, stale) in [
            ("Private Note", 2, true),
            ("Private Note", -1, true),
            ("Private Note", 3, false),
            ("", 2, false),
        ] {
            let (ws, task, id) = with_detail(body, version);
            let md = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
            assert_eq!(md.matches(WARNING).count(), usize::from(stale));
            assert_eq!(md.contains("**detailed report:**"), !body.is_empty());
            assert!(md.contains(body) && md.contains(&id.to_string()));
            if stale {
                assert!(md.find(WARNING).unwrap() < md.find(body).unwrap());
            }
        }
    }

    #[test]
    fn inline_detail_cuts_on_character_boundaries_and_repairs_only_open_fences() {
        for (start, close) in [
            ("```text\n", "```"),
            ("intro\n  ````\n```\n", "````"),
            ("~~~text\n", "~~~"),
            ("```\nx\n```\n", ""),
            ("plain\n", ""),
        ] {
            let prefix = format!("{start}{}", "a".repeat(8190 - start.len()));
            let (ws, task, _) = with_detail(&format!("{prefix}€tail"), 3);
            let md = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
            assert!(md.contains(&prefix));
            assert!(!md.contains('€') && !md.contains("tail\n"));
            let after = md.split_once(&prefix).unwrap().1;
            let (before_note, rest) = after.split_once(SHORT).unwrap();
            assert_eq!(before_note.trim(), close);
            assert!(rest.contains("### second") && rest.contains("## activity"));
        }
        let exact = "é".repeat(4096);
        let (ws, task, _) = with_detail(&exact, 3);
        let md = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
        assert!(md.contains(&exact) && !md.contains(SHORT));
    }

    #[test]
    fn single_finding_retains_full_body_and_shared_quality_without_other_records_or_report_claims()
    {
        let body = format!("## Case matters\n{}\nend", "台".repeat(8000));
        for (version, stale) in [(3, false), (2, true), (-1, true)] {
            let (mut ws, task, id) = with_detail(&body, version);
            let row = ws.findings.get_mut(&id).unwrap();
            row.report_quotes = Some(vec!["private-claim".into()]);
            let node = row.node_id;
            let before = ws.clone();
            let full = generate_finding_report(&ws, task, id).unwrap();
            let summary = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
            assert!(full.contains(&body) && full.contains("## detailed report"));
            assert!(
                !full.contains(SHORT) && !full.contains("second") && !full.contains("## activity")
            );
            assert!(summary.contains(SHORT) && !summary.contains(&body));
            for md in [&full, &summary] {
                assert_eq!(md.matches(WARNING).count(), usize::from(stale));
                assert!(
                    md.contains("verification: not assessed")
                        && md.contains("no proof traffic bound")
                );
                if stale {
                    assert!(md.find(WARNING).unwrap() < md.find("Case matters").unwrap());
                }
                assert!(!md.contains("private-claim"));
            }
            let json = generate_report(&ws, task, ReportFormat::Json).unwrap();
            let exported = serde_json::from_str::<serde_json::Value>(&json).unwrap();
            assert_eq!(exported["findings"][0]["report"], body);
            assert_eq!(exported["findings"][0]["report_stale"], stale);
            assert!(!json.contains("private-claim") && !json.contains("report_quotes"));
            assert!(
                !generate_report(&ws, task, ReportFormat::Csv)
                    .unwrap()
                    .contains("private-claim")
            );
            assert_eq!(ws, before);
            assert!(generate_finding_report(&ws, task, node).is_err());
            assert!(generate_finding_report(&ws, Id::new_v4(), id).is_err());
            for dismissed in [
                acedia_core::FindingStatus::Duplicate,
                acedia_core::FindingStatus::Ignored,
                acedia_core::FindingStatus::FalsePositive,
            ] {
                ws.findings.get_mut(&id).unwrap().status = dismissed;
                assert!(
                    !generate_report(&ws, task, ReportFormat::Markdown)
                        .unwrap()
                        .contains("Case matters")
                );
            }
            assert!(
                generate_finding_report(&ws, task, id)
                    .unwrap()
                    .contains("status: false_positive")
            );
            ws.findings.get_mut(&id).unwrap().id = Id::new_v4();
            assert!(generate_finding_report(&ws, task, id).is_err());
            assert!(generate_report(&ws, task, ReportFormat::Markdown).is_err());
        }
    }

    #[test]
    fn only_a_matching_bare_fence_closes_an_inline_block() {
        for (body, close) in [
            ("~~~rust\n```\n~~~text\nx", "~~~"),
            ("````\r\n```\r\n`````  ", ""),
            ("```data\n~~~\n```` more", "```"),
            ("```contains `backticks`\nplain", ""),
        ] {
            let (ws, task, id) = with_detail(body, 3);
            let task_md = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
            let after = task_md.split_once(body.trim()).unwrap().1;
            assert_eq!(after.split_once("### second").unwrap().0.trim(), close);
            assert!(!task_md.contains(SHORT));
            let full = generate_finding_report(&ws, task, id).unwrap();
            assert!(full.ends_with(&format!("{}\n\n", body.trim())));
        }
    }

    #[test]
    fn task_markdown_orders_known_severities_and_counts_only_its_own_exclusions() {
        use acedia_core::{FindingStatus, VerificationStatus};
        let mut ws = Workspace::demo();
        let task = *ws.tasks.keys().next().unwrap();
        for (i, label) in [
            "unknown", "low", "high", "medium", "critical", "info", "high",
        ]
        .into_iter()
        .enumerate()
        {
            add_finding(&mut ws, task, i as u128 + 1, label, &format!("item {i}"));
        }
        add_finding(&mut ws, task, 8, "critical", "dismissed title");
        add_finding(&mut ws, Id::new_v4(), 9, "critical", "foreign title");
        for key in [8, 9] {
            ws.findings.get_mut(&Id::from_u128(key)).unwrap().status = FindingStatus::FalsePositive;
        }
        ws.findings
            .get_mut(&Id::from_u128(2))
            .unwrap()
            .verification_status = VerificationStatus::FalsePositive;
        ws.findings.get_mut(&Id::from_u128(4)).unwrap().status = FindingStatus::Fixed;
        let before = ws.clone();
        let md = generate_report(&ws, task, ReportFormat::Markdown).unwrap();
        assert_eq!(
            md.lines()
                .filter_map(|s| s.strip_prefix("### "))
                .collect::<Vec<_>>(),
            [
                "item 4", "item 2", "item 6", "item 3", "item 1", "item 0", "item 5"
            ]
        );
        assert!(md.contains("excluded after triage: 1"));
        assert!(md.contains("verification: false positive") && md.contains("status: fixed"));
        assert!(!md.contains("dismissed title") && !md.contains("foreign title"));
        // Tabular exports retain the disposition for review.
        for format in [ReportFormat::Csv, ReportFormat::Json] {
            let export = generate_report(&ws, task, format).unwrap();
            assert!(export.contains("dismissed title") && !export.contains("foreign title"));
            assert!(export.contains("\"false_positive\""));
            assert!(export.find("item 4").unwrap() < export.find("item 2").unwrap());
            assert!(export.find("item 1").unwrap() < export.find("item 0").unwrap());
        }
        assert_eq!(ws, before);
    }

    #[test]
    fn spreadsheet_cells_quote_formula_prefixes_and_keep_one_row_per_finding() {
        let mut ws = Workspace::demo();
        let task = *ws.tasks.keys().next().unwrap();
        for value in [
            "=1+2",
            "+123",
            "-1",
            "@sum",
            "\tformula",
            "\rformula",
            "  =name",
            "\n@name",
            "\u{feff}=name",
        ] {
            add_finding(&mut ws, task, 1, "info", value);
            ws.findings.get_mut(&Id::from_u128(1)).unwrap().class =
                "=cell,\"quoted\"\r\nnext".into();
            let csv = generate_report(&ws, task, ReportFormat::Csv).unwrap();
            assert_eq!(csv.lines().count(), 2);
            let printable = value.replace(['\r', '\n'], " ");
            assert!(
                csv.contains(&format!(
                    ",\"'{printable}\",\"'=cell,\"\"quoted\"\"  next\","
                )),
                "{csv}"
            );
            let json = generate_report(&ws, task, ReportFormat::Json).unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&json).unwrap()["findings"][0]["title"],
                value
            );
        }
    }

    #[test]
    fn inconsistent_task_keys_are_not_report_identities() {
        let mut project = Workspace::demo();
        let id = *project.tasks.keys().next().unwrap();
        project.tasks.get_mut(&id).unwrap().id = Id::new_v4();
        for format in [
            ReportFormat::Markdown,
            ReportFormat::Csv,
            ReportFormat::Json,
        ] {
            assert!(matches!(
                generate_report(&project, id, format),
                Err(ReportError::UnknownTask)
            ));
        }
    }

    #[test]
    fn report_keeps_the_current_task_and_workflow() {
        let project = Workspace::demo();
        let task = *project.tasks.keys().next().unwrap();
        let markdown = generate_report(&project, task, ReportFormat::Markdown).unwrap();
        assert!(markdown.contains("http evidence walkthrough"));
        let json = generate_report(&project, task, ReportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["coverage"]["total"], 2);
        let csv = generate_report(&project, task, ReportFormat::Csv).unwrap();
        assert!(csv.starts_with("id,title"));
    }

    #[test]
    fn a_settled_task_reports_its_recorded_outcome() {
        use acedia_core::TaskOutcome;
        let mut project = Workspace::demo();
        let task = *project.tasks.keys().next().unwrap();
        // a task that has not settled has no outcome to report.
        let plain = generate_report(&project, task, ReportFormat::Markdown).unwrap();
        assert!(!plain.contains("## outcome"));
        let json = generate_report(&project, task, ReportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["outcome"].is_null());
        assert_eq!(parsed["settlements"], 0);
        project.outcomes.push(TaskOutcome {
            id: Id::from_u128(1),
            task_id: task,
            phase: acedia_core::TaskPhase::Timeout,
            reason: "task budget entered forced wrap-up".into(),
            goals_met: 1,
            goals_open: 0,
            directions_done: 2,
            directions_failed: 1,
            directions_cancelled: 3,
            findings: 4,
            findings_verified: 1,
            facts: 5,
            tokens: 12_000,
            turns: 40,
            at: 7,
            closing: acedia_core::ClosingNote {
                summary: "the loopback service exposed one unauthenticated status route".into(),
                lessons: vec![
                    "the status route answers without a session cookie".into(),
                    "a redirect on this host moves to a port no rule names".into(),
                ],
            },
        });
        let markdown = generate_report(&project, task, ReportFormat::Markdown).unwrap();
        assert!(
            markdown.contains("closing summary (the model's account of the work, not a verified one):\n\nthe loopback service"),
            "{markdown}"
        );
        assert!(
            markdown.contains("lessons kept with the outcome (written by the model):\n\n- the status route answers without a session cookie\n- a redirect on this host moves to a port no rule names"),
            "{markdown}"
        );
        for line in [
            "## outcome",
            "phase: timeout",
            "reason: task budget entered forced wrap-up",
            "goals: 1 met, 0 open",
            "directions: 2 done, 1 failed, 3 cancelled",
            "findings: 4 (1 verified)",
            "facts: 5",
            "spent: 12000 tokens in 40 turns",
            "settlements: 1",
        ] {
            assert!(markdown.contains(line), "missing {line}");
        }
        // a later settlement is the one shown. the earlier one is still counted.
        project.outcomes.push(TaskOutcome {
            id: Id::from_u128(2),
            task_id: task,
            phase: acedia_core::TaskPhase::Done,
            reason: "all 2 goals met".into(),
            goals_met: 2,
            ..project.outcomes[0].clone()
        });
        let markdown = generate_report(&project, task, ReportFormat::Markdown).unwrap();
        assert!(markdown.contains("phase: done"));
        assert!(!markdown.contains("phase: timeout"));
        assert!(markdown.contains("settlements: 2"));
        let json = generate_report(&project, task, ReportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["outcome"]["phase"], "done");
        assert_eq!(parsed["outcome"]["findings_verified"], 1);
        assert_eq!(parsed["outcome"]["id"], Id::from_u128(2).to_string());
        assert_eq!(parsed["settlements"], 2);
        // an outcome belongs to its own task.
        let other = *project.tasks.keys().nth(1).unwrap_or(&task);
        if other != task {
            let markdown = generate_report(&project, other, ReportFormat::Markdown).unwrap();
            assert!(!markdown.contains("## outcome"));
        }
    }
}
