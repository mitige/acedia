//! observed behavior of the nuclei stage: named capabilities, an explicit
//! scope gate, sealed ingestion and the one-day scan memo. a local script
//! stands in for the scanner; no target is contacted.

use super::super::{NucleiConfig, ProxyLink, ToolContext, ToolError, ToolResult, ToolRuntime};
use super::{Fixture, data};
use acedia_core::Id;
use acedia_core::guard::SecretBox;
use acedia_core::model::{Asset, AssetKind, CoverageOutcome, EdgeKind, NodeKind};
use acedia_net::access::TokenBook;
use acedia_net::{ExecutionBackend, TrafficBook};
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// the stand-in scanner. it records every argument, copies the target list
/// it was given, and writes the output the test placed in the task
/// directory. `tail` decides the exit status and the diagnostics.
fn scanner(directory: &Path, tail: &str) -> PathBuf {
    let program = directory.join("nuclei-fixture");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\necho run >> \"$HOME/runs.log\"\nprev=''\nfor arg in \"$@\"; do\n  printf '%s\\n' \"$prev\" >> \"$HOME/argv.log\"\n  if [ \"$prev\" = '-l' ]; then cat \"$arg\" >> \"$HOME/seen.log\"; echo >> \"$HOME/seen.log\"; fi\n  if [ \"$prev\" = '-o' ]; then out=\"$arg\"; fi\n  if [ \"$prev\" = '-severity' ]; then printf 'severity:%s\\n' \"$arg\" >> \"$HOME/flags.log\"; fi\n  prev=\"$arg\"\ndone\nprintf '%s\\n' \"$prev\" >> \"$HOME/argv.log\"\ncat \"$HOME/fixture-output.jsonl\" > \"$out\"\n{tail}\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    program
}

struct Scan {
    runtime: ToolRuntime,
    workspace: Arc<RwLock<acedia_core::Workspace>>,
    task: Id,
    intent: Id,
    fence: u64,
    home: PathBuf,
    _keep: [tempfile::TempDir; 2],
}

impl Scan {
    /// a claimed worker of a running, authorized task with every capability
    /// of the scanner except the ones a test removes on purpose.
    fn new(tail: &str) -> Self {
        let tools = tempfile::tempdir().unwrap();
        let run = tempfile::tempdir().unwrap();
        let mut base = Fixture::new();
        let task = base.task_id;
        let intent = base.intent_id;
        let fence = base.fence;
        let secrets = SecretBox::new([5; 32]);
        let traffic = TrafficBook::new(tools.path().join("captures"), secrets).unwrap();
        let access = Arc::new(TokenBook::new());
        let token = access.issue(task);
        assert!(access.register(task, &token));
        let listener = Arc::new(RwLock::new(Some(
            "127.0.0.1:18080".parse::<std::net::SocketAddr>().unwrap(),
        )));
        let templates = tools.path().join("templates");
        std::fs::create_dir(&templates).unwrap();
        // the handler creates the task directory on first use; the fixture
        // places its files there beforehand.
        let home = run.path().join(task.to_string());
        std::fs::create_dir_all(&home).unwrap();
        base.runtime =
            ToolRuntime::isolated(Arc::clone(&base.workspace), base.runtime.pool.clone())
                .with_execution(ExecutionBackend::LocalDevelopmentOnly)
                .with_traffic(traffic)
                .with_nuclei(Some(NucleiConfig {
                    program: scanner(tools.path(), tail),
                    templates,
                    rate_limit: 20,
                    concurrency: 5,
                }))
                .with_run_root(run.path().to_path_buf(), run.path().join("spill"))
                .with_proxy_link(ProxyLink {
                    access,
                    address: listener,
                    socks_address: Arc::new(RwLock::new(None)),
                });
        Self {
            runtime: base.runtime,
            workspace: base.workspace,
            task,
            intent,
            fence,
            home,
            _keep: [tools, run],
        }
    }

    fn worker(&self) -> ToolContext {
        ToolContext::worker(self.task, self.intent, self.fence, "worker-0")
    }

    async fn scan(&self, arguments: Value) -> ToolResult {
        self.runtime
            .call(&self.worker(), "nuclei_scan", arguments)
            .await
    }

    fn lines(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.home.join(name))
            .map(|text| text.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn asset(&self, kind: AssetKind, value: &str) -> Id {
        let company = self.workspace.read().tasks[&self.task].company_id;
        self.workspace
            .write()
            .insert_asset(Asset::new(company, kind, value, None))
            .0
    }

    fn ledger(&self) -> Vec<(String, CoverageOutcome)> {
        let workspace = self.workspace.read();
        let mut rows: Vec<_> = workspace
            .coverage_of(self.task)
            .iter()
            .filter_map(|entry| {
                let asset = workspace.assets.get(&entry.asset_id)?;
                Some((asset.value.clone(), entry.outcome))
            })
            .collect();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows
    }

    async fn untested(&self) -> Vec<String> {
        let result = self
            .runtime
            .call(&self.worker(), "list_untested_assets", json!({}))
            .await;
        assert!(result.ok, "{}", result.output);
        serde_json::from_str::<Vec<Value>>(&result.output)
            .unwrap()
            .into_iter()
            .map(|row| row["value"].as_str().unwrap_or_default().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn nuclei_scan_names_each_missing_capability_before_reading_a_target() {
    let scan = Scan::new("");
    let targets = json!({"targets": ["http://127.0.0.1/"]});
    scan.runtime.set_execution(ExecutionBackend::Disabled);
    let refused = scan.scan(targets.clone()).await;
    assert!(matches!(refused.error, Some(ToolError::Capability(_))));
    assert!(
        refused.output.contains("execution backend"),
        "{}",
        refused.output
    );
    scan.runtime.set_execution(ExecutionBackend::Bubblewrap {
        executable: PathBuf::from("/nonexistent/bwrap"),
    });
    assert!(
        scan.scan(targets.clone())
            .await
            .output
            .contains("local development")
    );
    scan.runtime
        .set_execution(ExecutionBackend::LocalDevelopmentOnly);
    let NucleiConfig {
        program, templates, ..
    } = scan.runtime.nuclei_config().unwrap();
    scan.runtime.set_nuclei_config(None);
    assert!(
        scan.scan(targets.clone())
            .await
            .output
            .contains("not configured")
    );
    scan.runtime.set_nuclei_config(Some(NucleiConfig {
        program: PathBuf::from("nuclei"),
        templates: templates.clone(),
        rate_limit: 20,
        concurrency: 5,
    }));
    assert!(
        scan.scan(targets.clone())
            .await
            .output
            .contains("absolute path")
    );
    scan.runtime.set_nuclei_config(Some(NucleiConfig {
        program,
        templates,
        rate_limit: 0,
        concurrency: 5,
    }));
    assert!(
        scan.scan(targets.clone())
            .await
            .output
            .contains("rate limit")
    );
    scan.runtime.set_nuclei_config(Some(NucleiConfig {
        program: PathBuf::from("/nonexistent/nuclei"),
        templates: PathBuf::from("/nonexistent/templates"),
        rate_limit: 20,
        concurrency: 5,
    }));
    assert!(
        scan.scan(targets)
            .await
            .output
            .contains("installed executable")
    );
    // the planner is not bound to the scanner.
    let planner = ToolContext::planner(scan.task);
    let refused = scan
        .runtime
        .call(
            &planner,
            "nuclei_scan",
            json!({"targets": ["http://127.0.0.1/"]}),
        )
        .await;
    assert!(matches!(refused.error, Some(ToolError::NotBound(_, _))));
    assert!(scan.lines("runs.log").is_empty(), "no scanner ran");
}

#[tokio::test]
async fn a_missing_capture_listener_stops_the_scan_before_the_program() {
    let scan = Scan::new("");
    let runtime = scan.runtime.clone().with_proxy_link(ProxyLink {
        access: Arc::new(TokenBook::new()),
        address: Arc::new(RwLock::new(None)),
        socks_address: Arc::new(RwLock::new(None)),
    });
    let refused = runtime
        .call(
            &scan.worker(),
            "nuclei_scan",
            json!({"targets": ["http://127.0.0.1/"]}),
        )
        .await;
    assert!(
        refused.output.contains("capture is not running"),
        "{}",
        refused.output
    );
    assert!(scan.lines("runs.log").is_empty());
}

#[tokio::test]
async fn nuclei_scan_refuses_targets_that_are_not_scan_targets() {
    let scan = Scan::new("");
    assert!(
        scan.scan(json!({}))
            .await
            .output
            .contains("pass targets or assets")
    );
    for target in [
        "http://user:secret@127.0.0.1/",
        "file:///etc/passwd",
        "ftp://127.0.0.1/",
        "127.0.0.1/admin",
        "127.0.0.1\n8080",
        "",
    ] {
        let refused = scan.scan(json!({"targets": [target]})).await;
        assert!(
            matches!(refused.error, Some(ToolError::InvalidInput(_))),
            "{target:?}: {refused:?}"
        );
    }
    // a scope rule never reaches a management address.
    let denied = scan
        .scan(json!({"targets": ["http://169.254.169.254/"]}))
        .await;
    assert_eq!(
        denied.error,
        Some(ToolError::Denied(
            "management and metadata addresses are never scanned".into()
        ))
    );
    for list in ["Critical", "high medium", "high,,low", "-jsonl"] {
        let refused = scan
            .scan(json!({"targets": ["http://127.0.0.1/"], "severity": list}))
            .await;
        assert!(
            matches!(refused.error, Some(ToolError::InvalidInput(_))),
            "{list}: {refused:?}"
        );
    }
    let too_many: Vec<String> = (0..65).map(|n| format!("10.0.0.{n}")).collect();
    assert!(
        scan.scan(json!({"targets": too_many}))
            .await
            .output
            .contains("at most 64")
    );
    assert!(scan.lines("runs.log").is_empty());
}

#[tokio::test]
async fn nuclei_scan_passes_only_explicitly_allowed_targets_to_the_scanner() {
    let scan = Scan::new("exit 0");
    std::fs::write(
        scan.home.join("fixture-output.jsonl"),
        concat!(
            "{\"template-id\":\"a\",\"matched-at\":\"http://127.0.0.1/\",\"info\":{\"name\":\"fixture a\",\"severity\":\"high\"}}\n",
            "{\"template-id\":\"b\",\"matched-at\":\"http://example.test/\",\"info\":{\"name\":\"fixture b\",\"severity\":\"critical\"}}\n",
            "{\"template-id\":\"c\",\"matched-at\":\"http://other.test/\",\"info\":{\"name\":\"fixture c\",\"severity\":\"low\"}}\n"
        ),
    )
    .unwrap();
    scan.asset(AssetKind::Ip, "127.0.0.1");
    scan.asset(AssetKind::RootDomain, "example.test");
    scan.asset(AssetKind::RootDomain, "other.test");
    let result = scan
        .scan(json!({"targets": [
            "HTTP://127.0.0.1/",
            "http://127.0.0.1/",
            "http://example.test/app",
            "http://blocked.test/",
            "http://127.0.0.2/"
        ]}))
        .await;
    assert!(result.ok, "{}", result.output);
    let value = data(&result.output);
    assert!(
        result.output.starts_with("<untrusted_output_"),
        "{}",
        result.output
    );
    // one host is scanned once, in lowercase; denied and undeclared hosts
    // never reach the program.
    assert_eq!(
        value["targets"],
        json!(["http://127.0.0.1/", "http://example.test/app"])
    );
    assert_eq!(value["out_of_scope"], json!(["http://blocked.test/"]));
    assert_eq!(value["needs_approval"], json!(["http://127.0.0.2/"]));
    assert_eq!(
        scan.lines("seen.log"),
        ["http://127.0.0.1/", "http://example.test/app"]
    );
    let argv = scan.lines("argv.log");
    for flag in [
        "-jsonl",
        "-silent",
        "-nc",
        "-duc",
        "-no-interactsh",
        "-etags",
        "dos,fuzz",
        "-l",
        "-o",
        "-t",
        "-rl",
        "20",
        "-c",
        "5",
    ] {
        assert!(
            argv.contains(&flag.to_owned()),
            "missing {flag} in {argv:?}"
        );
    }
    assert!(
        !argv.iter().any(|arg| arg.starts_with("-update")),
        "{argv:?}"
    );
    // the ingest drops a match whose host is outside the task: a redirect
    // can move a match to a host the scan never targeted.
    assert_eq!(value["records"], 3);
    let items = value["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{items:?}");
    assert_eq!(
        value["matches_by_severity"],
        json!({"critical": 1, "high": 1})
    );
    assert_eq!(value["complete"], true);
    assert_eq!(value["clean_targets"], 0);
    // both matched assets stay open as follow-ups.
    assert_eq!(
        scan.ledger(),
        [
            ("127.0.0.1".to_owned(), CoverageOutcome::FollowUp),
            ("example.test".to_owned(), CoverageOutcome::FollowUp)
        ]
    );
    let fact: Id = value["fact_id"].as_str().unwrap().parse().unwrap();
    let workspace = scan.workspace.read();
    let node = &workspace.nodes[&fact];
    assert_eq!(node.title, "nuclei scan: 2 matches on 2 targets");
    assert_eq!(node.kind, NodeKind::Fact);
    assert!(
        workspace.edges.iter().any(|edge| edge.from == scan.intent
            && edge.to == fact
            && edge.kind == EdgeKind::Yields)
    );
    let fields: Value = serde_json::from_str(&node.body).unwrap();
    assert_eq!(fields["kind"], "nuclei_scan");
    assert_eq!(fields["complete"], true);
    assert_eq!(fields["out_of_scope_matches"], 1);
    assert_eq!(fields["source"], "third_party_intel");
    assert!(fields["items"].as_array().unwrap().len() == 2);
    assert!(
        workspace
            .activities
            .iter()
            .any(|activity| activity.event == "nuclei_scan"),
        "the scan is durable activity"
    );
    drop(workspace);
    assert!(
        scan.home
            .join(value["output_file"].as_str().unwrap())
            .is_file()
    );
    assert!(!scan.home.join("nuclei-targets.txt").exists());
    assert!(!scan.home.read_dir().unwrap().flatten().any(|entry| {
        entry
            .file_name()
            .to_string_lossy()
            .ends_with("-targets.txt")
    }));
    assert_eq!(scan.lines("runs.log").len(), 1);
}

#[tokio::test]
async fn a_clean_scan_covers_its_targets_and_is_not_repeated_for_a_day() {
    let scan = Scan::new("exit 0");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    scan.asset(AssetKind::Ip, "127.0.0.1");
    scan.asset(AssetKind::RootDomain, "example.test");
    assert_eq!(scan.untested().await.len(), 3);
    let targets = json!({"targets": ["http://127.0.0.1/", "http://example.test/"]});
    let first = scan.scan(targets.clone()).await;
    assert!(first.ok, "{}", first.output);
    let value = data(&first.output);
    assert_eq!(
        (value["complete"].as_bool(), value["records"].as_u64()),
        (Some(true), Some(0))
    );
    assert_eq!(value["clean_targets"], 2);
    assert_eq!(value["skipped_recent"], json!([]));
    // an empty output of a completed scan is a clean result: it is recorded
    // and covers the targets.
    let fact: Id = value["fact_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        scan.workspace.read().nodes[&fact].title,
        "nuclei scan: 0 matches on 2 targets"
    );
    assert_eq!(
        scan.ledger(),
        [
            ("127.0.0.1".to_owned(), CoverageOutcome::NoIssueFound),
            ("example.test".to_owned(), CoverageOutcome::NoIssueFound)
        ]
    );
    // only the asset outside the task scope is still untested.
    assert_eq!(scan.untested().await, ["localhost"]);
    // the same selection within a day scans nothing and starts no program.
    let second = scan.scan(targets.clone()).await;
    let value = data(&second.output);
    assert_eq!(value["targets"], json!([]));
    assert_eq!(
        value["skipped_recent"],
        json!(["http://127.0.0.1/", "http://example.test/"])
    );
    assert_eq!(scan.lines("runs.log").len(), 1);
    // another selection, or an explicit rescan, scans again.
    scan.scan(json!({"targets": ["http://127.0.0.1/"], "severity": "critical"}))
        .await;
    assert_eq!(scan.lines("runs.log").len(), 2);
    assert_eq!(scan.lines("flags.log"), ["severity:critical"]);
    scan.scan(json!({"targets": ["http://127.0.0.1/"], "rescan": true}))
        .await;
    assert_eq!(scan.lines("runs.log").len(), 3);
}

#[tokio::test]
async fn company_assets_are_scanned_in_scope_without_being_listed() {
    let scan = Scan::new("exit 0");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    scan.asset(AssetKind::RootDomain, "localhost");
    scan.asset(AssetKind::Endpoint, "https://App.Example.test/login");
    scan.asset(AssetKind::Service, "127.0.0.1:8443");
    // an asset value that is not a scan target is skipped, not an error.
    scan.asset(AssetKind::App, "not a host / value");
    let result = scan.scan(json!({"assets": true})).await;
    assert!(result.ok, "{}", result.output);
    let value = data(&result.output);
    // the company's own scope is part of the task scope, so localhost is
    // scanned; a bare service value keeps its host:port form: nothing here
    // invents a scheme for it.
    assert_eq!(
        value["targets"],
        json!([
            "127.0.0.1:8443",
            "https://app.example.test/login",
            "localhost"
        ])
    );
    assert_eq!(value["needs_approval"], json!([]));
    assert_eq!(
        scan.lines("seen.log"),
        [
            "127.0.0.1:8443",
            "https://app.example.test/login",
            "localhost"
        ]
    );
}

#[tokio::test]
async fn a_failed_scan_proves_nothing_and_is_not_remembered() {
    let scan = Scan::new("echo 'template directory is empty' >&2; exit 2");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    scan.asset(AssetKind::Ip, "127.0.0.1");
    let targets = json!({"targets": ["http://127.0.0.1/"]});
    let failed = scan.scan(targets.clone()).await;
    assert!(failed.ok, "{}", failed.output);
    let value = data(&failed.output);
    assert_eq!(value["complete"], false);
    assert_eq!(value["status"], 2);
    assert!(
        value["stderr"]
            .as_str()
            .unwrap()
            .contains("template directory is empty")
    );
    assert!(
        scan.ledger().is_empty(),
        "an incomplete scan closes no check"
    );
    // the scanned asset and the fixture's localhost stay untested.
    assert_eq!(scan.untested().await.len(), 2);
    // nothing was covered, so the next call scans again.
    let again = scan.scan(targets).await;
    let value = data(&again.output);
    assert_eq!(value["skipped_recent"], json!([]));
    assert_eq!(scan.lines("runs.log").len(), 2);
}

#[tokio::test]
async fn an_intercept_rule_can_deny_the_scanner() {
    use acedia_core::guard::{InterceptRule, RuleEffect};
    let mut scan = Scan::new("exit 0");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    scan.runtime = scan.runtime.clone().with_rules(vec![InterceptRule::argv(
        RuleEffect::Deny,
        &["nuclei-fixture"],
    )]);
    let denied = scan.scan(json!({"targets": ["http://127.0.0.1/"]})).await;
    assert_eq!(
        denied.error,
        Some(ToolError::Denied(
            "an intercept rule denies the nuclei scanner".into()
        ))
    );
    assert!(scan.lines("runs.log").is_empty());
}

#[tokio::test]
async fn an_oversized_output_is_not_ingested_and_covers_nothing() {
    // 65 MiB of zeros: above the ingest limit, so the matches it may hold
    // are unknown and the target must not be recorded as clean.
    // a sparse file of 65 MiB and one byte: the size is what matters here,
    // and writing it sparsely keeps the test independent of disk speed.
    let scan = Scan::new("truncate -s 68157441 \"$out\"");
    scan.asset(AssetKind::Ip, "127.0.0.1");
    let result = scan.scan(json!({"targets": ["http://127.0.0.1/"]})).await;
    assert!(result.ok, "{}", result.output);
    let value = data(&result.output);
    assert_eq!(value["complete"], true);
    assert!(
        value["ingest_error"]
            .as_str()
            .unwrap()
            .contains("64 MiB ingest limit")
    );
    assert_eq!(value["clean_targets"], 0);
    assert!(scan.ledger().is_empty());
    // the output stays available to the worker inside the task workspace.
    let output = scan.home.join(value["output_file"].as_str().unwrap());
    assert_eq!(
        std::fs::metadata(output).unwrap().len(),
        65 * 1024 * 1024 + 1
    );
}

#[tokio::test]
async fn nuclei_scan_couples_rate_and_concurrency_to_active_noise_profile() {
    use acedia_net::{NoiseGovernor, NoiseProfile, ScopedHttpClient};
    let mut scan = Scan::new("exit 0");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    let http = ScopedHttpClient::new(NoiseGovernor::new(NoiseProfile::Quiet)).unwrap();
    scan.runtime = scan.runtime.clone().with_http(http);
    let result = scan.scan(json!({"targets": ["http://127.0.0.1/"]})).await;
    assert!(result.ok, "{}", result.output);
    let value = data(&result.output);
    assert_eq!(value["noise_profile"], "quiet");
    assert_eq!(value["effective_rate_limit"], 2);
    assert_eq!(value["effective_concurrency"], 1);
    let argv = scan.lines("argv.log");
    let flag_value = |flag: &str| {
        argv.windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].clone())
    };
    assert_eq!(flag_value("-rl").as_deref(), Some("2"));
    assert_eq!(flag_value("-c").as_deref(), Some("1"));
    assert_eq!(flag_value("-bs").as_deref(), Some("1"));
    assert_eq!(flag_value("-mhe").as_deref(), Some("20"));
    assert_eq!(flag_value("-timeout").as_deref(), Some("5"));
    assert_eq!(flag_value("-retries").as_deref(), Some("1"));
}

#[tokio::test]
async fn nuclei_scan_canonicalizes_default_ports_fragments_and_selection_order_for_memo() {
    let scan = Scan::new("exit 0");
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    let first = scan
        .scan(json!({
            "targets": ["http://127.0.0.1:80/#section", "https://example.test:443/app#top"],
            "severity": "high,critical",
            "tags": "tech,exposure,tech"
        }))
        .await;
    assert!(first.ok, "{}", first.output);
    let value = data(&first.output);
    assert_eq!(
        value["targets"],
        json!(["http://127.0.0.1/", "https://example.test/app"])
    );
    assert_eq!(
        value["selection"],
        "severity:critical,high;tags:exposure,tech"
    );
    assert_eq!(scan.lines("runs.log").len(), 1);
    // same targets and equivalent unordered filters hit the one-day memo.
    let second = scan
        .scan(json!({
            "targets": ["http://127.0.0.1/", "https://example.test/app"],
            "severity": "critical,high",
            "tags": "exposure,tech"
        }))
        .await;
    assert!(second.ok, "{}", second.output);
    let value = data(&second.output);
    assert_eq!(value["targets"], json!([]));
    assert_eq!(
        value["skipped_recent"],
        json!(["http://127.0.0.1/", "https://example.test/app"])
    );
    assert_eq!(scan.lines("runs.log").len(), 1);
}

#[tokio::test]
async fn nuclei_scan_derives_tech_tags_prioritizes_matches_and_feeds_discovered_endpoints() {
    use acedia_core::model::ExplorationNode;
    use acedia_net::Exchange;
    use acedia_net::traffic::CapturedBody;
    let scan = Scan::new("exit 0");
    scan.asset(AssetKind::Ip, "127.0.0.1");
    // record a task fact and an HTTP response header carrying stack fingerprints.
    {
        let mut ws = scan.workspace.write();
        let fact = ExplorationNode::new(
            scan.task,
            NodeKind::Fact,
            "spring actuator detected behind nginx",
            "observed nginx reverse proxy and /actuator/health",
        );
        ws.insert_node(fact).unwrap();
    }
    let exchange = Exchange {
        id: Id::new_v4(),
        task_id: Some(scan.task),
        session_id: None,
        source: "http_tool".into(),
        created_at: acedia_core::now(),
        method: "GET".into(),
        url: "http://127.0.0.1/".into(),
        request_headers: Vec::new(),
        request_body: CapturedBody::new(Vec::new()),
        response_status: Some(200),
        response_headers: vec![("X-Powered-By".into(), "PHP/8.2".into())],
        response_body: CapturedBody::new(Vec::new()),
        duration_ms: 5,
        parent_id: None,
        labels: Default::default(),
        sequence: 0,
    };
    scan.runtime
        .traffic
        .as_ref()
        .unwrap()
        .insert(exchange)
        .unwrap();

    // phase 1: tech fingerprinting preset.
    std::fs::write(scan.home.join("fixture-output.jsonl"), "").unwrap();
    let tech = scan
        .scan(json!({"targets": ["http://127.0.0.1/"], "mode": "tech"}))
        .await;
    assert!(tech.ok, "{}", tech.output);
    let value = data(&tech.output);
    assert_eq!(value["mode"], "tech");
    assert_eq!(
        value["selection"],
        "severity:critical,high,info,low,medium;tags:exposure,misconfig,tech"
    );

    // phase 2: targeted pass derives stack tags, deduplicates & sorts matches by
    // severity, and feeds newly discovered non-root endpoints into company assets.
    std::fs::write(
        scan.home.join("fixture-output.jsonl"),
        concat!(
            "{\"template-id\":\"info-banner\",\"matched-at\":\"http://127.0.0.1/\",\"info\":{\"name\":\"banner\",\"severity\":\"info\"}}\n",
            "{\"template-id\":\"spring-actuator-env\",\"matched-at\":\"http://127.0.0.1/actuator/env\",\"info\":{\"name\":\"actuator env\",\"severity\":\"critical\"}}\n",
            "{\"template-id\":\"spring-actuator-env\",\"matched-at\":\"http://127.0.0.1/actuator/env\",\"info\":{\"name\":\"actuator env dup\",\"severity\":\"critical\"}}\n",
            "{\"template-id\":\"nginx-status\",\"matched-at\":\"http://127.0.0.1/nginx_status\",\"info\":{\"name\":\"nginx status\",\"severity\":\"high\"}}\n"
        ),
    )
    .unwrap();
    let targeted = scan
        .scan(json!({"targets": ["http://127.0.0.1/"], "mode": "targeted"}))
        .await;
    assert!(targeted.ok, "{}", targeted.output);
    let value = data(&targeted.output);
    assert_eq!(value["mode"], "targeted");
    let derived: Vec<String> = value["derived_tags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    assert!(derived.contains(&"nginx".to_owned()), "{derived:?}");
    assert!(derived.contains(&"springboot".to_owned()), "{derived:?}");
    assert!(derived.contains(&"php".to_owned()), "{derived:?}");
    let items = value["items"].as_array().unwrap();
    // duplicate (spring-actuator-env, /actuator/env) removed; sorted critical > high > info.
    assert_eq!(items.len(), 3, "{items:?}");
    assert_eq!(items[0]["severity"], "critical");
    assert_eq!(items[1]["severity"], "high");
    assert_eq!(items[2]["severity"], "info");
    assert_eq!(
        value["verify_next"],
        json!([
            "http://127.0.0.1/actuator/env",
            "http://127.0.0.1/nginx_status",
            "http://127.0.0.1/"
        ])
    );
    assert_eq!(value["discovered_assets"], 2);
    let company_id = scan.workspace.read().tasks[&scan.task].company_id;
    let assets: Vec<String> = scan
        .workspace
        .read()
        .assets
        .values()
        .filter(|a| a.company_id == company_id)
        .map(|a| a.value.clone())
        .collect();
    assert!(
        assets.contains(&"http://127.0.0.1/actuator/env".to_owned()),
        "{assets:?}"
    );
    assert!(
        assets.contains(&"http://127.0.0.1/nginx_status".to_owned()),
        "{assets:?}"
    );
    // root url did not create a redundant asset alongside existing 127.0.0.1 IP asset.
    assert!(
        !assets.contains(&"http://127.0.0.1/".to_owned()),
        "{assets:?}"
    );
}

#[test]
fn nuclei_discover_finds_local_binary_and_templates_offline() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    let home = dir.path().join("home");
    let templates = dir.path().join("custom-templates");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(home.join(".config/nuclei")).unwrap();
    std::fs::create_dir_all(&templates).unwrap();
    let bin = bin_dir.join("nuclei");
    std::fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        home.join(".config/nuclei/.templates-config.json"),
        json!({"nuclei-templates-directory": templates.display().to_string()}).to_string(),
    )
    .unwrap();
    let found =
        NucleiConfig::discover_with(Some(bin_dir.to_str().unwrap()), Some(&home), None, None)
            .unwrap();
    assert_eq!(found.program, bin);
    assert_eq!(found.templates, templates);
    assert_eq!(found.rate_limit, 30);
    assert_eq!(found.concurrency, 10);
    // missing templates gives a clear local error without any network call.
    let empty_home = dir.path().join("empty");
    std::fs::create_dir_all(&empty_home).unwrap();
    let missing_tpl = NucleiConfig::discover_with(
        Some(bin_dir.to_str().unwrap()),
        Some(&empty_home),
        None,
        None,
    );
    assert!(
        missing_tpl
            .unwrap_err()
            .contains("nuclei-templates directory")
    );
}
