#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

pub type Id = Uuid;

pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhase {
    #[default]
    Draft,
    Ready,
    Running,
    Paused,
    Settling,
    Done,
    Timeout,
    Failed,
    Archived,
}

impl TaskPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Settling => "settling",
            Self::Done => "done",
            Self::Timeout => "timeout",
            Self::Failed => "failed",
            Self::Archived => "archived",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeDecision {
    Allow,
    Deny,
    Ask,
}

impl ScopeDecision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRule {
    pub pattern: String,
    #[serde(default = "default_allow")]
    pub decision: ScopeDecision,
}

fn default_allow() -> ScopeDecision {
    ScopeDecision::Allow
}

impl ScopeRule {
    pub fn allow(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            decision: ScopeDecision::Allow,
        }
    }

    pub fn deny(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            decision: ScopeDecision::Deny,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    pub max_tokens: u64,
    pub max_turns: u64,
    pub used_tokens: u64,
    pub used_turns: u64,
}

impl Budget {
    pub fn reserve_tokens(&self) -> u64 {
        (self.max_tokens / 20).max(20_000)
    }

    pub fn reserve_turns(&self) -> u64 {
        2
    }

    pub fn remaining_tokens(&self) -> u64 {
        if self.max_tokens == 0 {
            u64::MAX
        } else {
            self.max_tokens.saturating_sub(self.used_tokens)
        }
    }

    pub fn remaining_turns(&self) -> u64 {
        if self.max_turns == 0 {
            u64::MAX
        } else {
            self.max_turns.saturating_sub(self.used_turns)
        }
    }

    pub fn limited(&self) -> bool {
        self.max_tokens > 0 || self.max_turns > 0
    }

    pub fn inside_wrap_up(&self) -> bool {
        self.limited()
            && (self.remaining_tokens() <= self.reserve_tokens()
                || self.remaining_turns() <= self.reserve_turns())
    }

    pub fn can_start_worker(&self, estimate_tokens: u64, estimate_turns: u64) -> bool {
        !self.limited()
            || (!self.inside_wrap_up()
                && self.remaining_tokens() >= estimate_tokens
                && self.remaining_turns() >= estimate_turns)
    }

    pub fn can_start_planner(&self, planner_tokens: u64, worker_tokens: u64) -> bool {
        !self.limited()
            || (!self.inside_wrap_up()
                && self.remaining_tokens() >= planner_tokens.saturating_add(worker_tokens))
    }

    pub fn record(&mut self, tokens: u64, turns: u64) {
        self.used_tokens = self.used_tokens.saturating_add(tokens);
        self.used_turns = self.used_turns.saturating_add(turns);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskMode {
    #[default]
    Goal,
    Coverage,
}

impl TaskMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Coverage => "coverage",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "goal" => Some(Self::Goal),
            "coverage" => Some(Self::Coverage),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrontierState {
    #[default]
    Untested,
    Running,
    VerifiedClean,
    Vulnerable,
    Waived,
    OutOfScope,
}

impl FrontierState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Untested => "untested",
            Self::Running => "running",
            Self::VerifiedClean => "verified_clean",
            Self::Vulnerable => "vulnerable",
            Self::Waived => "waived",
            Self::OutOfScope => "out_of_scope",
        }
    }

    pub fn is_open(self) -> bool {
        matches!(self, Self::Untested | Self::Running)
    }
}

/// one cell of an Active-SLAM coverage frontier `(surface, risk_area, actor)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierCell {
    pub surface: String,
    pub risk_area: String,
    #[serde(default)]
    pub actor: String,
    pub state: FrontierState,
    #[serde(default)]
    pub asset_id: Option<Id>,
    #[serde(default)]
    pub intent_id: Option<Id>,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub waiver_reason: String,
    #[serde(default)]
    pub waived_by: String,
    #[serde(default)]
    pub updated_at: i64,
}

impl FrontierCell {
    pub fn label(&self) -> String {
        if self.actor.is_empty() {
            format!("{} @ {}", self.risk_area, self.surface)
        } else {
            format!(
                "{} @ {} [actor={}]",
                self.risk_area, self.surface, self.actor
            )
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Task {
    pub id: Id,
    pub company_id: Id,
    pub title: String,
    pub phase: TaskPhase,
    pub authorized: bool,
    pub scope: Vec<ScopeRule>,
    pub budget: Budget,
    pub intent_budget: Budget,
    pub target_gate: bool,
    /// an operator turned the target gate off for this task. such a task is
    /// one of the tasks without a gate, and it is told from a task that never
    /// had one.
    #[serde(default)]
    pub target_gate_opt_out: bool,
    pub turbo: bool,
    /// what the closing round of the task wrote. it waits here until the
    /// task settles, and is then kept with the outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closing: Option<ClosingNote>,
    pub llm_profile_ids: Vec<String>,
    pub llm_rotate: bool,
    pub worker_count: u8,
    pub category: String,
    pub template_id: Option<Id>,
    pub created_at: i64,
    pub updated_at: i64,
    pub end_reason: Option<String>,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub mode: TaskMode,
    #[serde(default)]
    pub coverage_profile: String,
    #[serde(default)]
    pub coverage_risk_classes: Vec<String>,
}

impl Task {
    pub fn new(company_id: Id, title: impl Into<String>, scope: Vec<ScopeRule>) -> Self {
        let stamp = now();
        Self {
            id: Uuid::new_v4(),
            company_id,
            title: title.into(),
            phase: TaskPhase::Draft,
            authorized: false,
            target_gate: !scope.is_empty(),
            target_gate_opt_out: false,
            scope,
            budget: Budget::default(),
            intent_budget: Budget {
                max_tokens: 50_000,
                max_turns: 10,
                used_tokens: 0,
                used_turns: 0,
            },
            turbo: false,
            closing: None,
            llm_profile_ids: Vec::new(),
            llm_rotate: false,
            worker_count: 1,
            category: "pentest".into(),
            template_id: None,
            created_at: stamp,
            updated_at: stamp,
            end_reason: None,
            constraints: Vec::new(),
            mode: TaskMode::Goal,
            coverage_profile: String::new(),
            coverage_risk_classes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Company {
    pub id: Id,
    pub name: String,
    pub scope: Vec<ScopeRule>,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    RootDomain,
    Subdomain,
    Ip,
    Service,
    App,
    Endpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: Id,
    pub company_id: Id,
    pub kind: AssetKind,
    pub value: String,
    pub parent_id: Option<Id>,
    pub dedupe_key: String,
    pub attributes: BTreeMap<String, String>,
}

impl Asset {
    pub fn new(
        company_id: Id,
        kind: AssetKind,
        value: impl Into<String>,
        parent_id: Option<Id>,
    ) -> Self {
        let normalized = value.into().trim().to_lowercase();
        let dedupe_key = format!("{company_id}:{kind:?}:{}", normalized)
            .to_lowercase()
            .replace(' ', "");
        Self {
            id: Uuid::new_v4(),
            company_id,
            kind,
            value: normalized,
            parent_id,
            dedupe_key,
            attributes: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Goal,
    Intent,
    Fact,
    Finding,
    Hint,
    Digest,
}

impl NodeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Intent => "intent",
            Self::Fact => "fact",
            Self::Finding => "finding",
            Self::Hint => "hint",
            Self::Digest => "digest",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    #[default]
    Open,
    Queued,
    Claimed,
    Done,
    Failed,
    Cancelled,
    Met,
    Superseded,
    Waiting,
    /// an open direction the operator or the main agent holds back. it is
    /// not claimed until it is resumed.
    Paused,
}

impl NodeStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Queued => "queued",
            Self::Claimed => "claimed",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Met => "met",
            Self::Superseded => "superseded",
            Self::Waiting => "waiting",
            Self::Paused => "paused",
        }
    }

    /// an intent that still counts as an open direction.
    pub fn is_open_direction(self) -> bool {
        matches!(self, Self::Open | Self::Queued | Self::Paused)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExplorationNode {
    pub id: Id,
    pub task_id: Id,
    pub kind: NodeKind,
    pub status: NodeStatus,
    pub title: String,
    pub body: String,
    pub assignee: Option<String>,
    pub llm_profile_id: Option<String>,
    pub fence: u64,
    pub claim_deadline: i64,
    pub prerequisites: Vec<Id>,
    pub created_at: i64,
    pub updated_at: i64,
    /// final worker message for an executed intent; facts are graph nodes.
    #[serde(default)]
    pub output: Option<String>,
    /// the hypothesis an intent tests, when it tests one.
    #[serde(default)]
    pub hypothesis_id: Option<Id>,
    /// 0 (most urgent) to 10; claimed before lower-priority work.
    #[serde(default = "default_priority")]
    pub priority: u8,
    /// unix time after which the intent may be claimed; 0 is immediately.
    #[serde(default)]
    pub not_before: i64,
}

fn default_priority() -> u8 {
    5
}

impl ExplorationNode {
    pub fn new(
        task_id: Id,
        kind: NodeKind,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        let stamp = now();
        Self {
            id: Uuid::new_v4(),
            task_id,
            kind,
            status: NodeStatus::Open,
            title: title.into(),
            body: body.into(),
            assignee: None,
            llm_profile_id: None,
            fence: 0,
            claim_deadline: 0,
            prerequisites: Vec::new(),
            created_at: stamp,
            updated_at: stamp,
            output: None,
            hypothesis_id: None,
            priority: default_priority(),
            not_before: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Spawns,
    DerivedFrom,
    Yields,
    Proves,
    Covers,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorationEdge {
    pub from: Id,
    pub to: Id,
    pub kind: EdgeKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Draft,
    Suspected,
    Verified,
    Fixed,
    FalsePositive,
    RetestFailed,
    Duplicate,
    Ignored,
}

impl FindingStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Suspected => "suspected",
            Self::Verified => "verified",
            Self::Fixed => "fixed",
            Self::FalsePositive => "false_positive",
            Self::RetestFailed => "retest_failed",
            Self::Duplicate => "duplicate",
            Self::Ignored => "ignored",
        }
    }

    pub fn is_dismissed(self) -> bool {
        matches!(self, Self::FalsePositive | Self::Duplicate | Self::Ignored)
    }
}

/// machine assessment is distinct from the operator's disposition. older
/// workspaces have no such assessment and must not implicitly gain one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Unverified,
    Blocked,
    #[default]
    NotAssessed,
    FalsePositive,
}

impl VerificationStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Blocked => "blocked",
            Self::NotAssessed => "not assessed",
            Self::FalsePositive => "false positive",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: Id,
    pub task_id: Id,
    pub node_id: Id,
    pub title: String,
    pub class: String,
    pub severity: Severity,
    pub confidence: f32,
    pub poe: u8,
    pub status: FindingStatus,
    #[serde(default)]
    pub verification_status: VerificationStatus,
    pub verification_note: String,
    pub evidence_ids: Vec<Id>,
    pub quotes: Vec<String>,
    pub asset_ids: Vec<Id>,
    pub original_evidence_preserved: bool,
    /// increments once per change to the ordered set of bindings.
    #[serde(default)]
    pub evidence_version: u64,
    #[serde(default)]
    pub traffic: Vec<TrafficBinding>,
    /// the reporter replaces this markdown, never the original observation.
    #[serde(default)]
    pub report: String,
    /// -1 means the writer did not supply a version despite bound evidence.
    #[serde(default)]
    pub report_evidence_version: i64,
    /// none predates the first report. an explicit empty set must not fall
    /// back to the original quotes on subsequent verification or binding.
    #[serde(default)]
    pub report_quotes: Option<Vec<String>>,
}

impl Finding {
    pub fn report_stale(&self) -> bool {
        !self.report.is_empty()
            && u64::try_from(self.report_evidence_version).ok() != Some(self.evidence_version)
    }

    pub fn verification_quotes(&self) -> &[String] {
        match &self.report_quotes {
            Some(quotes) => quotes,
            None if self.report.is_empty() => &self.quotes,
            None => &[],
        }
    }
}

/// one ordered, role-tagged binding between a finding and recorded traffic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBinding {
    pub exchange_id: Id,
    pub evidence_id: Option<Id>,
    pub role: TrafficRole,
    pub note: String,
    pub bound_by: String,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRole {
    Baseline,
    Proof,
    Verification,
    #[default]
    Supporting,
}

impl TrafficRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Proof => "proof",
            Self::Verification => "verification",
            Self::Supporting => "supporting",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Baseline,
            Self::Proof,
            Self::Verification,
            Self::Supporting,
        ]
        .into_iter()
        .find(|role| role.label() == value)
    }
}

/// coverage ledger entry: positive, negative, ruled-out and follow-up test
/// outcomes stay distinct; a missing reason is a visible gap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageEntry {
    pub id: Id,
    pub task_id: Id,
    pub asset_id: Id,
    pub node_id: Id,
    pub outcome: CoverageOutcome,
    pub reason: String,
    pub evidence: String,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageOutcome {
    Tested,
    NoIssueFound,
    RuledOut,
    NotApplicable,
    FollowUp,
}

impl CoverageOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tested => "tested",
            Self::NoIssueFound => "no_issue_found",
            Self::RuledOut => "ruled_out",
            Self::NotApplicable => "not_applicable",
            Self::FollowUp => "follow_up",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Tested,
            Self::NoIssueFound,
            Self::RuledOut,
            Self::NotApplicable,
            Self::FollowUp,
        ]
        .into_iter()
        .find(|outcome| outcome.label() == value)
    }

    /// outcomes that close a check only when the agent justifies them.
    pub fn requires_reason(self) -> bool {
        matches!(self, Self::RuledOut | Self::NotApplicable)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    pub id: Id,
    pub task_id: Option<Id>,
    pub at: i64,
    pub actor: String,
    pub event: String,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Pending,
    Allowed,
    Denied,
    Timeout,
}

impl ApprovalDecision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalActor {
    Human,
    System,
}

/// the longest command shown whole for review.
const COMMAND_REVIEW_LIMIT: usize = 2048;

/// words that suggest a request carries a credential. a request containing
/// one is withheld rather than shown or granted.
const SECRET_MARKERS: [&str; 11] = [
    "password",
    "passwd",
    "bearer",
    "api key",
    "secret",
    "token",
    "cookie",
    "credential",
    "authorization",
    "private key",
    "sk-",
];

/// whether a command may be shown to an operator as it is. it is withheld
/// when it is empty, too long to read as a whole, holds a control character,
/// or looks like it carries a secret.
pub fn reviewable_command(command: &str) -> bool {
    !command.trim().is_empty()
        && command.chars().count() <= COMMAND_REVIEW_LIMIT
        && !command.chars().any(char::is_control)
        && !looks_secret(command)
}

fn looks_secret(text: &str) -> bool {
    let lower = text.to_lowercase();
    SECRET_MARKERS.iter().any(|key| lower.contains(key))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: Id,
    pub task_id: Id,
    pub subject: String,
    pub detail: String,
    pub risk: u8,
    pub decision: ApprovalDecision,
    pub decided_by: Option<String>,
    #[serde(default)]
    pub actor_class: Option<ApprovalActor>,
    #[serde(default)]
    pub decided_at: Option<i64>,
    pub created_at: i64,
    /// the intent and claim generation held by an operator question.
    #[serde(default)]
    pub node_id: Option<Id>,
    #[serde(default)]
    pub node_fence: Option<u64>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub company_id: Option<Id>,
    #[serde(default)]
    pub scope_applied_at: Option<i64>,
    /// only an operator may decide this request. turbo mode never accepts it.
    #[serde(default)]
    pub human_only: bool,
    /// what the judge answered, when a judge was asked about this request.
    /// the record says which model answered and what it said.
    #[serde(default)]
    pub judge: Option<crate::judge::JudgeVerdict>,
}

/// the actor recorded with a request that turbo mode accepted.
pub const TURBO_ACTOR: &str = "turbo";
/// the actor recorded with a request that the judge decided.
pub const JUDGE_ACTOR: &str = "judge";

/// opaque identity of the exact request reviewed, including the task, held
/// intent and unabridged input. no untrusted text is carried by a click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalReview {
    pub id: Id,
    pub task_id: Id,
    digest: [u8; 32],
}

impl Approval {
    pub fn review(&self) -> ApprovalReview {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(self).expect("approval contains only json scalars");
        ApprovalReview {
            id: self.id,
            task_id: self.task_id,
            digest: Sha256::digest(bytes).into(),
        }
    }

    /// the risk of this request, computed again from what it holds. the
    /// score stored at creation is not relied on, so a request opened by an
    /// earlier build is scored by the rules of the one reading it.
    pub fn risk_report(&self) -> crate::risk::RiskReport {
        match self.subject.as_str() {
            "bash" => crate::risk::score_command(&self.detail),
            other => crate::risk::score_request(other, &self.detail),
        }
    }

    pub fn pending(task_id: Id, subject: &str, detail: &str, risk: u8) -> Self {
        Self {
            id: Id::new_v4(),
            task_id,
            subject: subject.into(),
            detail: detail.into(),
            risk,
            decision: ApprovalDecision::Pending,
            decided_by: None,
            actor_class: None,
            decided_at: None,
            created_at: now(),
            node_id: None,
            node_fence: None,
            target: None,
            company_id: None,
            scope_applied_at: None,
            human_only: false,
            judge: None,
        }
    }

    /// the judge decided this request. the request is recorded with `judge`
    /// as the one who decided and with what the model answered. the code
    /// took the decision: the model only answered fixed questions.
    pub fn decided_by_judge(mut self, verdict: crate::judge::JudgeVerdict) -> Self {
        use crate::judge::JudgeAction;
        self.judge = Some(verdict.clone());
        match verdict.action {
            JudgeAction::Allow => {
                self.decision = ApprovalDecision::Allowed;
                self.decided_by = Some(JUDGE_ACTOR.to_owned());
                self.decided_at = Some(now());
            }
            JudgeAction::Deny => {
                self.decision = ApprovalDecision::Denied;
                self.decided_by = Some(JUDGE_ACTOR.to_owned());
                self.decided_at = Some(now());
            }
            // the judge could not decide. the request waits for an operator,
            // and its record says why the judge did not decide.
            JudgeAction::Ask => {}
        }
        self
    }

    /// marks a request that only an operator may decide: a rule denies the
    /// command, or the command cannot be read as a whole. turbo mode never
    /// accepts it.
    pub fn marked_human_only(mut self) -> Self {
        self.human_only = true;
        self
    }

    /// whether turbo mode may decide this request now. it never decides a
    /// request marked for an operator, and never one that belongs to no task
    /// or is no longer pending.
    pub fn turbo_may_decide(&self) -> bool {
        self.is_pending()
            && !self.human_only
            && !self.task_id.is_nil()
            // a question put to the operator is answered by an operator.
            && self.node_id.is_none()
            && self.subject != "operator question"
    }

    /// turbo mode accepts the request for a task. the request is recorded
    /// with `turbo` as the one who decided, so that what was accepted
    /// without an operator can be read afterwards. no other actor is
    /// recorded: an operator did not decide.
    pub fn decide_by_turbo(&mut self) -> bool {
        if !self.turbo_may_decide() {
            return false;
        }
        self.decision = ApprovalDecision::Allowed;
        self.decided_by = Some(TURBO_ACTOR.to_owned());
        self.actor_class = None;
        self.decided_at = Some(now());
        true
    }

    /// only a single, canonical, bounded host is reviewable as a grant.
    /// free-form urls, ranges, patterns and ambiguous inputs must be refused,
    /// never truncated to an authority or silently broadened.
    pub fn scope_host(&self) -> Option<&str> {
        let host = self.target.as_deref()?;
        if !self
            .detail
            .strip_prefix(host)
            .is_some_and(|s| s.starts_with(": "))
        {
            return None;
        }
        if !matches!(
            self.subject.as_str(),
            "network access" | "target" | "task scope" | "company scope"
        ) || self.node_id.is_some()
            || self.node_fence.is_some()
            || self.company_id.is_none()
        {
            return None;
        }
        Self::exact_host(host).then_some(host)
    }

    pub fn exact_host(host: &str) -> bool {
        if host.len() > 253 || host.is_empty() {
            return false;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return ip.to_string() == host;
        }
        host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) && matches!(url::Host::parse(host), Ok(url::Host::Domain(domain)) if host == domain)
    }

    /// never forward an arbitrary stored subject, command or agent rationale
    /// into a terminal, history panel, or accessibility label.
    pub fn review_subject(&self) -> &'static str {
        match self.subject.as_str() {
            "task scope" => "task scope",
            "company scope" => "company scope",
            "network access" => "network access",
            "target" => "target",
            "operator question" => "operator question",
            "bash" => "command",
            _ => "other request",
        }
    }

    pub fn review_actor(&self) -> &'static str {
        match (self.actor_class, self.decided_by.as_deref()) {
            (Some(ApprovalActor::Human), Some("operator")) => "operator",
            (Some(ApprovalActor::System), Some("system")) => "system",
            (None, Some("timeout")) => "legacy timeout",
            (None, Some("turbo")) => "turbo",
            (None, Some("judge")) => "judge",
            (None, Some("operator")) => "operator",
            _ if self.is_pending() => "pending",
            _ => "unknown",
        }
    }

    /// only show a single host or a bounded plain-language question. hide
    /// opaque input as a whole; in particular never present a clipped action
    /// as sufficient context for granting it.
    pub fn review_text(&self) -> Option<&str> {
        if self.target.is_some() {
            return self.scope_host();
        }
        if self.subject == "bash" {
            // a command is what the operator must see to allow it. it is
            // withheld when it is too long to read as a whole, when it holds
            // a control character, or when something in it looks like a
            // secret: such a command is rephrased, never approved unread.
            let readable = !self.detail.trim().is_empty()
                && self.detail.chars().count() <= COMMAND_REVIEW_LIMIT
                && !self.detail.chars().any(char::is_control)
                && !looks_secret(&self.detail);
            return readable.then_some(self.detail.as_str());
        }
        if self.subject != "operator question"
            || self.node_id.is_none()
            || self.node_fence.is_none()
            || self.detail.trim().is_empty()
            || self.detail.chars().count() > 512
            || !self
                .detail
                .chars()
                .all(|c| c.is_alphanumeric() || " ,.'?!-()".contains(c))
        {
            return None;
        }
        if looks_secret(&self.detail) || self.detail.split_whitespace().any(|part| part.len() > 40)
        {
            return None;
        }
        Some(&self.detail)
    }

    pub fn is_pending(&self) -> bool {
        self.decision == ApprovalDecision::Pending
            && self.decided_at.is_none()
            && self.actor_class.is_none()
            && self.decided_by.is_none()
            && self.scope_applied_at.is_none()
    }

    /// a question that cannot be matched to a unique hold cannot even be
    /// cancelled. other withheld requests can be denied, never granted.
    pub fn can_review(&self, holds: &BTreeMap<Id, Id>) -> bool {
        self.is_pending()
            && match self.node_id {
                Some(id) => holds.get(&id) == Some(&self.id),
                None => self.subject != "operator question",
            }
    }

    /// only the local operator can issue a human decision. the actor label is
    /// not an authentication mechanism; there is no remote approval endpoint.
    pub fn decide(&mut self, allow: bool, actor: &str) -> bool {
        if actor != "operator" || !self.is_pending() {
            return false;
        }
        self.decision = if allow {
            ApprovalDecision::Allowed
        } else {
            ApprovalDecision::Denied
        };
        self.decided_by = Some(actor.into());
        self.actor_class = Some(ApprovalActor::Human);
        self.decided_at = Some(now());
        true
    }

    pub fn expire(&mut self) -> bool {
        if !self.is_pending() {
            return false;
        }
        self.decision = ApprovalDecision::Timeout;
        self.decided_by = Some("system".into());
        self.actor_class = Some(ApprovalActor::System);
        self.decided_at = Some(now());
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retest {
    pub id: Id,
    pub finding_id: Id,
    pub result: String,
    pub conditions: String,
    pub at: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ModelError {
    #[error("task must explicitly be authorized before it can run")]
    NotAuthorized,
    #[error("task has no declared scope")]
    EmptyScope,
    #[error("unknown task: {0}")]
    UnknownTask(Id),
    #[error("unknown node: {0}")]
    UnknownNode(Id),
    #[error("unknown asset: {0}")]
    UnknownAsset(Id),
    #[error("task and node mismatch")]
    TaskMismatch,
    #[error("goal has no verified direct proof")]
    MissingProof,
    #[error("intent prerequisites are not satisfied")]
    UnmetPrerequisite,
    #[error("closing note: {0}")]
    Closing(&'static str),
    #[error("no unclaimed frontier intent remains")]
    EmptyFrontier,
    #[error("this intent is {0}, so that action does not apply")]
    IntentState(&'static str),
    #[error("unknown request: {0}")]
    UnknownRequest(Id),
    #[error("{0}")]
    Refused(&'static str),
}

/// one side of the conversation between the operator and the main agent
/// of a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationMessage {
    pub id: Id,
    pub task_id: Id,
    pub role: ConversationRole,
    pub text: String,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationRole {
    Operator,
    Assistant,
}

impl ConversationRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Assistant => "main agent",
        }
    }
}

/// messages kept for one task. older ones are dropped when the limit is
/// reached, so the sealed document cannot grow without bound.
pub const CONVERSATION_LIMIT: usize = 200;

/// the longest summary of a closing note, and the longest lesson.
pub const CLOSING_SUMMARY_LIMIT: usize = 1200;
pub const CLOSING_LESSON_LIMIT: usize = 400;
/// how many lessons one closing note may hold.
pub const CLOSING_LESSONS: usize = 8;

/// what the closing round of a task wrote: one summary of the work and the
/// lessons it drew. both are model-authored and may relay text that came from
/// a target, so a reader frames them as data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosingNote {
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub lessons: Vec<String>,
}

impl ClosingNote {
    pub fn is_empty(&self) -> bool {
        self.summary.trim().is_empty() && self.lessons.is_empty()
    }

    /// checks a note before it is stored. nothing is cut: a note that breaks
    /// a bound is refused, so its author writes it again.
    pub fn check(&self) -> Result<(), &'static str> {
        let summary = self.summary.trim();
        if summary.is_empty() {
            return Err("a closing note needs a summary");
        }
        if summary.chars().count() > CLOSING_SUMMARY_LIMIT {
            return Err("the summary of a closing note is over 1200 characters");
        }
        if self.lessons.len() > CLOSING_LESSONS {
            return Err("a closing note holds at most 8 lessons");
        }
        for lesson in &self.lessons {
            let lesson = lesson.trim();
            if lesson.is_empty() {
                return Err("a lesson must not be empty");
            }
            if lesson.chars().count() > CLOSING_LESSON_LIMIT {
                return Err("a lesson is over 400 characters");
            }
        }
        Ok(())
    }
}

/// how the unfinished tasks of a workspace stand in regard to the target
/// gate and to turbo mode. the count of tasks that are without a gate by the
/// operator's choice is a part of the count of tasks without a gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetGatePosture {
    pub ungated_unfinished_tasks: u64,
    pub explicit_opt_out_tasks: u64,
    pub turbo_unfinished_tasks: u64,
    pub observed_at: i64,
}

impl TargetGatePosture {
    /// one line for a panel or a command. it never says that the tasks are
    /// safe: it says what was counted.
    pub fn summary(&self) -> String {
        let mut line = format!(
            "{} unfinished tasks without a target gate",
            self.ungated_unfinished_tasks
        );
        if self.explicit_opt_out_tasks > 0 {
            line.push_str(&format!(
                ", {} of them by the operator's choice",
                self.explicit_opt_out_tasks
            ));
        }
        line.push_str(&format!(
            ". {} unfinished tasks run in turbo",
            self.turbo_unfinished_tasks
        ));
        line
    }
}

/// the record a settled task leaves behind. it is stored with the workspace,
/// so it survives a reopen and appears in an exported report. one task
/// keeps every settlement it had, newest last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub id: Id,
    pub task_id: Id,
    pub phase: TaskPhase,
    pub reason: String,
    pub goals_met: usize,
    pub goals_open: usize,
    pub directions_done: usize,
    pub directions_failed: usize,
    pub directions_cancelled: usize,
    pub findings: usize,
    pub findings_verified: usize,
    pub facts: usize,
    pub tokens: u64,
    pub turns: u64,
    pub at: i64,
    /// what the closing round wrote about the work: one summary and the
    /// lessons it drew. empty when no closing round ran.
    #[serde(default)]
    pub closing: ClosingNote,
}

impl TaskOutcome {
    /// one line for an activity or a log. every figure is named.
    pub fn summary(&self) -> String {
        format!(
            "{}. goals {} met, {} open. directions {} done, {} failed, {} cancelled. findings {} ({} verified). facts {}. spent {} tokens in {} turns",
            self.reason,
            self.goals_met,
            self.goals_open,
            self.directions_done,
            self.directions_failed,
            self.directions_cancelled,
            self.findings,
            self.findings_verified,
            self.facts,
            self.tokens,
            self.turns
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Workspace {
    pub companies: BTreeMap<Id, Company>,
    pub tasks: BTreeMap<Id, Task>,
    pub assets: BTreeMap<Id, Asset>,
    pub nodes: BTreeMap<Id, ExplorationNode>,
    pub edges: Vec<ExplorationEdge>,
    pub anchors: BTreeSet<(Id, Id)>,
    pub findings: BTreeMap<Id, Finding>,
    pub activities: Vec<Activity>,
    pub approvals: BTreeMap<Id, Approval>,
    pub retests: Vec<Retest>,
    #[serde(default)]
    pub coverage: BTreeMap<Id, CoverageEntry>,
    #[serde(default)]
    pub hypotheses: BTreeMap<Id, crate::hypothesis::Hypothesis>,
    #[serde(default)]
    pub objectives: BTreeMap<Id, crate::hypothesis::Subobjective>,
    #[serde(default)]
    pub outcomes: Vec<TaskOutcome>,
    #[serde(default)]
    pub conversation: Vec<ConversationMessage>,
    #[serde(default)]
    pub question_tickets: BTreeMap<Id, crate::hypothesis::QuestionTicket>,
    #[serde(default)]
    pub human_insights: Vec<crate::hypothesis::HumanInsight>,
    #[serde(default)]
    pub frontier: BTreeMap<Id, Vec<FrontierCell>>,
}

/// A queued edit carries no titles or private scope data. A task may make
/// progress while the operator adds an intent or requests a current report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskTarget {
    pub id: Id,
    identity: [u8; 32],
}

/// A replacement can keep the same evidence version. A queued export of a
/// single finding binds the entire reviewed row, not just its id and version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FindingTarget {
    pub task: TaskTarget,
    pub id: Id,
    identity: [u8; 32],
}

impl FindingTarget {
    pub fn filename(self) -> String {
        format!("finding-{}.md", self.id)
    }
}

/// Creating the first draft is also a selection: it must not start inheriting
/// a company which appeared only after the click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DraftTarget {
    pub task: Option<Id>,
    pub company: Option<Id>,
    identity: [u8; 32],
}

/// Start and resume additionally bind the configuration about to be activated.
/// The event id distinguishes two pauses even with identical second timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskReview {
    pub target: TaskTarget,
    phase: TaskPhase,
    transition: Option<Id>,
    configuration: Option<[u8; 32]>,
}

fn selection_digest(value: impl Serialize) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &value).expect("task and company fields are json values");
    hash.finalize().into()
}

impl Workspace {
    /// adds one message to the conversation of a task and drops the oldest
    /// messages of that task beyond the limit.
    pub fn push_conversation(&mut self, task_id: Id, role: ConversationRole, text: &str) -> Id {
        let message = ConversationMessage {
            id: Id::new_v4(),
            task_id,
            role,
            text: text.to_owned(),
            at: now(),
        };
        let id = message.id;
        self.conversation.push(message);
        let mut kept = 0;
        let mut dropped = Vec::new();
        for message in self.conversation.iter().rev() {
            if message.task_id == task_id {
                kept += 1;
                if kept > CONVERSATION_LIMIT {
                    dropped.push(message.id);
                }
            }
        }
        self.conversation
            .retain(|message| !dropped.contains(&message.id));
        id
    }

    /// the conversation of one task, oldest first.
    pub fn conversation_of(&self, task_id: Id) -> Vec<&ConversationMessage> {
        self.conversation
            .iter()
            .filter(|message| message.task_id == task_id)
            .collect()
    }

    /// the newest outcome a task settled with.
    pub fn latest_outcome(&self, task: Id) -> Option<&TaskOutcome> {
        self.outcomes
            .iter()
            .rev()
            .find(|outcome| outcome.task_id == task)
    }

    /// keeps what the closing round wrote on a running task. the note waits
    /// there until the task settles. a later round may replace it.
    pub fn record_closing(&mut self, task: Id, note: ClosingNote) -> Result<(), ModelError> {
        note.check().map_err(ModelError::Closing)?;
        let task = self
            .tasks
            .get_mut(&task)
            .ok_or(ModelError::UnknownTask(task))?;
        if task.phase != TaskPhase::Running {
            return Err(ModelError::Closing(
                "a closing note is written while the task is running",
            ));
        }
        task.closing = Some(note);
        Ok(())
    }

    /// the lessons the settled tasks of a company keep with their outcomes,
    /// newest settlement first. at most eight are returned, so a planner of a
    /// later task reads them in one glance.
    pub fn company_lessons(&self, company: Id) -> Vec<String> {
        let tasks: Vec<Id> = self
            .tasks
            .values()
            .filter(|task| task.company_id == company)
            .map(|task| task.id)
            .collect();
        let mut lessons: Vec<String> = Vec::new();
        for outcome in self.outcomes.iter().rev() {
            if tasks.contains(&outcome.task_id) {
                for lesson in &outcome.closing.lessons {
                    if lessons.len() == CLOSING_LESSONS {
                        return lessons;
                    }
                    if !lessons.contains(lesson) {
                        lessons.push(lesson.clone());
                    }
                }
            }
        }
        lessons
    }

    pub fn task_target(&self, id: Id) -> Option<TaskTarget> {
        let task = self.tasks.get(&id).filter(|t| t.id == id)?;
        let company = self
            .companies
            .get(&task.company_id)
            .filter(|c| c.id == task.company_id)?;
        Some(TaskTarget {
            id,
            identity: selection_digest((id, task.created_at, &task.title, company)),
        })
    }

    /// Exports address the standalone finding, never the node id accepted by
    /// the reporter. Older records may no longer have an exploration node.
    pub fn standalone_finding(&self, task: Id, id: Id) -> Option<&Finding> {
        let finding = self.findings.get(&id)?;
        if id.is_nil()
            || finding.id != id
            || finding.task_id != task
            || finding.node_id == id
            || self.nodes.contains_key(&id)
        {
            return None;
        }
        Some(finding)
    }

    pub fn finding_target(&self, task: Id, id: Id) -> Option<FindingTarget> {
        let finding = self.standalone_finding(task, id)?;
        Some(FindingTarget {
            task: self.task_target(task)?,
            id,
            identity: selection_digest(finding),
        })
    }

    pub fn draft_target(&self, task: Option<Id>) -> Option<DraftTarget> {
        if let Some(id) = task {
            let target = self.task_target(id)?;
            return Some(DraftTarget {
                task,
                company: Some(self.tasks[&id].company_id),
                identity: target.identity,
            });
        }
        if !self.tasks.is_empty() || self.companies.len() > 1 {
            return None;
        }
        let owner = self.companies.first_key_value();
        if owner.is_some_and(|(id, c)| *id != c.id) {
            return None;
        }
        Some(DraftTarget {
            task: None,
            company: owner.map(|(id, _)| *id),
            identity: selection_digest(owner),
        })
    }

    pub fn task_review(&self, id: Id) -> Option<TaskReview> {
        let target = self.task_target(id)?;
        let task = &self.tasks[&id];
        let transition = self
            .activities
            .iter()
            .rev()
            .find(|a| {
                a.task_id == Some(id)
                    && matches!(
                        a.event.as_str(),
                        "task_created"
                            | "draft_created"
                            | "task_started"
                            | "task_paused"
                            | "task_resumed"
                            | "activity_error"
                            | "activity_review"
                    )
            })
            .map(|a| a.id);
        Some(TaskReview {
            target,
            phase: task.phase,
            transition,
            // A running task can only be paused. Consuming tokens or
            // changing worker counters must not invalidate a stop request.
            configuration: (task.phase != TaskPhase::Running).then(|| selection_digest(task)),
        })
    }

    pub fn add_company(&mut self, name: impl Into<String>, scope: Vec<ScopeRule>) -> Id {
        let id = Uuid::new_v4();
        self.companies.insert(
            id,
            Company {
                id,
                name: name.into(),
                scope,
                created_at: now(),
            },
        );
        id
    }

    pub fn create_draft(&mut self, mut task: Task) -> Id {
        task.authorized = false;
        task.phase = TaskPhase::Draft;
        let id = task.id;
        self.tasks.insert(task.id, task);
        self.activity(
            Some(id),
            "operator",
            "draft_created",
            "scope and authorization still required",
        );
        id
    }

    pub fn create_task(&mut self, mut task: Task) -> Result<Id, ModelError> {
        if !task.authorized {
            return Err(ModelError::NotAuthorized);
        }
        let company = self
            .companies
            .get(&task.company_id)
            .ok_or(ModelError::UnknownTask(task.company_id))?;
        let mut scopes = company.scope.clone();
        scopes.extend(task.scope.clone());
        if scopes.is_empty() {
            return Err(ModelError::EmptyScope);
        }
        task.scope = scopes;
        task.target_gate = true;
        task.phase = TaskPhase::Ready;
        let id = task.id;
        self.tasks.insert(id, task);
        self.activity(
            Some(id),
            "operator",
            "task_created",
            "authorized scope recorded",
        );
        Ok(id)
    }

    pub fn insert_node(&mut self, node: ExplorationNode) -> Result<Id, ModelError> {
        if !self.tasks.contains_key(&node.task_id) {
            return Err(ModelError::UnknownTask(node.task_id));
        }
        let id = node.id;
        self.nodes.insert(id, node);
        self.activity(None, "system", "graph_changed", "node inserted");
        Ok(id)
    }

    pub fn insert_asset(&mut self, asset: Asset) -> (Id, bool) {
        if let Some(existing) = self
            .assets
            .values()
            .find(|a| a.dedupe_key == asset.dedupe_key)
        {
            return (existing.id, false);
        }
        let id = asset.id;
        self.assets.insert(id, asset);
        (id, true)
    }

    pub fn anchor(&mut self, node_id: Id, asset_id: Id) -> Result<bool, ModelError> {
        let node = self
            .nodes
            .get(&node_id)
            .ok_or(ModelError::UnknownNode(node_id))?;
        let task = self
            .tasks
            .get(&node.task_id)
            .ok_or(ModelError::UnknownTask(node.task_id))?;
        let asset = self
            .assets
            .get(&asset_id)
            .ok_or(ModelError::UnknownAsset(asset_id))?;
        if asset.company_id != task.company_id {
            return Err(ModelError::TaskMismatch);
        }
        Ok(self.anchors.insert((node_id, asset_id)))
    }

    pub fn connect(&mut self, from: Id, to: Id, kind: EdgeKind) -> Result<(), ModelError> {
        let left = self.nodes.get(&from).ok_or(ModelError::UnknownNode(from))?;
        let right = self.nodes.get(&to).ok_or(ModelError::UnknownNode(to))?;
        if left.task_id != right.task_id {
            return Err(ModelError::TaskMismatch);
        }
        if !self
            .edges
            .iter()
            .any(|e| e.from == from && e.to == to && e.kind == kind)
        {
            self.edges.push(ExplorationEdge { from, to, kind });
        }
        Ok(())
    }

    pub fn claim_next(
        &mut self,
        task_id: Id,
        worker: &str,
        profile: &str,
        ttl: i64,
    ) -> Result<Id, ModelError> {
        let clock = now();
        let mut candidates: Vec<&ExplorationNode> = self
            .nodes
            .values()
            .filter(|node| {
                node.task_id == task_id
                    && node.kind == NodeKind::Intent
                    && matches!(node.status, NodeStatus::Open | NodeStatus::Queued)
                    && node.not_before <= clock
                    && node.prerequisites.iter().all(|prerequisite| {
                        self.nodes
                            .get(prerequisite)
                            .is_some_and(|n| matches!(n.status, NodeStatus::Done | NodeStatus::Met))
                    })
            })
            .collect();
        candidates.sort_by_key(|node| (node.priority, node.created_at, node.id));
        let id = candidates
            .first()
            .map(|node| node.id)
            .ok_or(ModelError::EmptyFrontier)?;
        let node = self.nodes.get_mut(&id).ok_or(ModelError::UnknownNode(id))?;
        node.status = NodeStatus::Claimed;
        node.fence = node.fence.saturating_add(1);
        node.assignee = Some(worker.to_owned());
        node.llm_profile_id = Some(profile.to_owned());
        node.claim_deadline = now().saturating_add(ttl);
        Ok(id)
    }

    fn direction(&self, task: Id, intent: Id) -> Result<&ExplorationNode, ModelError> {
        let node = self
            .nodes
            .get(&intent)
            .ok_or(ModelError::UnknownNode(intent))?;
        if node.task_id != task {
            return Err(ModelError::TaskMismatch);
        }
        if node.kind != NodeKind::Intent {
            return Err(ModelError::IntentState("not a direction"));
        }
        Ok(node)
    }

    /// holds back an open direction. a running or waiting intent keeps its
    /// claim: that work is stopped with `kill_work`, not paused. `false`
    /// when the intent was already paused.
    pub fn pause_intent(&mut self, task: Id, intent: Id) -> Result<bool, ModelError> {
        let status = self.direction(task, intent)?.status;
        match status {
            NodeStatus::Paused => Ok(false),
            NodeStatus::Open | NodeStatus::Queued => {
                let node = self.nodes.get_mut(&intent).expect("checked above");
                node.status = NodeStatus::Paused;
                node.updated_at = now();
                Ok(true)
            }
            _ => Err(ModelError::IntentState(status.label())),
        }
    }

    /// returns a paused direction to the frontier. `false` when it was
    /// already open or queued.
    pub fn resume_intent(&mut self, task: Id, intent: Id) -> Result<bool, ModelError> {
        let status = self.direction(task, intent)?.status;
        match status {
            NodeStatus::Open | NodeStatus::Queued => Ok(false),
            NodeStatus::Paused => {
                let node = self.nodes.get_mut(&intent).expect("checked above");
                node.status = NodeStatus::Queued;
                node.updated_at = now();
                Ok(true)
            }
            _ => Err(ModelError::IntentState(status.label())),
        }
    }

    /// cancels a direction nobody is running. `false` when it was already
    /// cancelled.
    ///
    /// a direction that waits for an answer can be cancelled only when no
    /// request for it can be confirmed: a legacy question without a provable
    /// hold would otherwise hold its task open for good. nothing is inferred
    /// turns the target gate of a task on or off. a task without a gate lets
    /// a request through to a host that no rule of its scope names. so the
    /// gate changes only by this call, and a gate that is turned off is
    /// recorded as the operator's choice.
    pub fn set_target_gate(&mut self, task: Id, gate: bool) -> Result<(), ModelError> {
        let task = self
            .tasks
            .get_mut(&task)
            .ok_or(ModelError::UnknownTask(task))?;
        task.target_gate = gate;
        task.target_gate_opt_out = !gate;
        task.updated_at = now();
        Ok(())
    }

    /// how the unfinished tasks stand. a task is unfinished while it is
    /// neither done, failed, timed out nor archived. the count is read from
    /// the tasks as they are stored, never from what a panel last showed.
    pub fn target_gate_posture(&self) -> TargetGatePosture {
        let mut posture = TargetGatePosture {
            observed_at: now(),
            ..TargetGatePosture::default()
        };
        for task in self.tasks.values() {
            if matches!(
                task.phase,
                TaskPhase::Done | TaskPhase::Failed | TaskPhase::Timeout | TaskPhase::Archived
            ) {
                continue;
            }
            // a task that never had a gate and a task whose gate was turned
            // off are both without a gate. the second is a part of the first.
            if !task.target_gate {
                posture.ungated_unfinished_tasks += 1;
                if task.target_gate_opt_out {
                    posture.explicit_opt_out_tasks += 1;
                }
            }
            // turbo leaves the gate as it is, so it is counted on its own.
            if task.turbo {
                posture.turbo_unfinished_tasks += 1;
            }
        }
        posture
    }

    /// and the direction is never run again. a direction with a request that
    /// can be answered is not cancelled here: the question is answered in
    /// review.
    pub fn cancel_direction(&mut self, task: Id, intent: Id) -> Result<bool, ModelError> {
        let status = self.direction(task, intent)?.status;
        match status {
            NodeStatus::Cancelled => Ok(false),
            NodeStatus::Waiting if !self.waiting_questions().contains_key(&intent) => {
                let node = self.nodes.get_mut(&intent).expect("checked above");
                node.status = NodeStatus::Cancelled;
                node.assignee = None;
                node.updated_at = now();
                Ok(true)
            }
            NodeStatus::Waiting => Err(ModelError::IntentState(
                "waiting on a request that can be answered",
            )),
            NodeStatus::Open | NodeStatus::Queued | NodeStatus::Paused => {
                let node = self.nodes.get_mut(&intent).expect("checked above");
                node.status = NodeStatus::Cancelled;
                node.assignee = None;
                node.updated_at = now();
                Ok(true)
            }
            _ => Err(ModelError::IntentState(status.label())),
        }
    }

    pub fn release_expired_claims(&mut self, clock: i64) -> usize {
        let mut released = 0;
        for node in self.nodes.values_mut() {
            if node.status == NodeStatus::Claimed && node.claim_deadline <= clock {
                node.status = NodeStatus::Open;
                node.assignee = None;
                node.llm_profile_id = None;
                node.claim_deadline = 0;
                released += 1;
            }
        }
        released
    }

    pub fn prove_goal(&mut self, goal_id: Id, finding_id: Id) -> Result<(), ModelError> {
        let finding = self
            .findings
            .get(&finding_id)
            .ok_or(ModelError::MissingProof)?;
        if finding.asset_ids.is_empty()
            || finding.status != FindingStatus::Verified
            || finding.verification_status != VerificationStatus::Verified
            || !self.nodes.get(&finding.node_id).is_some_and(|node| {
                node.task_id == finding.task_id && node.kind == NodeKind::Finding
            })
            || !self.edges.iter().any(|edge| {
                edge.from == finding.node_id && edge.to == goal_id && edge.kind == EdgeKind::Proves
            })
        {
            return Err(ModelError::MissingProof);
        }
        let goal = self
            .nodes
            .get_mut(&goal_id)
            .ok_or(ModelError::UnknownNode(goal_id))?;
        if goal.task_id != finding.task_id
            || goal.kind != NodeKind::Goal
            || matches!(goal.status, NodeStatus::Superseded | NodeStatus::Cancelled)
        {
            return Err(ModelError::MissingProof);
        }
        goal.status = NodeStatus::Met;
        goal.updated_at = now();
        Ok(())
    }

    pub fn coverage(&self, task_id: Id) -> (usize, usize) {
        let Some(task) = self.tasks.get(&task_id) else {
            return (0, 0);
        };
        let assets: Vec<Id> = self
            .assets
            .values()
            .filter(|asset| asset.company_id == task.company_id)
            .map(|asset| asset.id)
            .collect();
        let tested = assets
            .iter()
            .filter(|asset_id| {
                self.anchors.iter().any(|(node_id, anchor_id)| {
                    anchor_id == *asset_id
                        && self.nodes.get(node_id).is_some_and(|node| {
                            node.task_id == task_id && node.status == NodeStatus::Done
                        })
                })
            })
            .count();
        (tested, assets.len())
    }

    pub fn activity(&mut self, task_id: Option<Id>, actor: &str, event: &str, detail: &str) {
        self.activities.push(Activity {
            id: Uuid::new_v4(),
            task_id,
            at: now(),
            actor: actor.to_owned(),
            event: event.to_owned(),
            detail: detail.to_owned(),
        });
    }

    pub fn children_of(&self, id: Id, kind: EdgeKind) -> Vec<Id> {
        self.edges
            .iter()
            .filter(|edge| edge.from == id && edge.kind == kind)
            .map(|edge| edge.to)
            .collect()
    }

    pub fn parents_of(&self, id: Id, kind: EdgeKind) -> Vec<Id> {
        self.edges
            .iter()
            .filter(|edge| edge.to == id && edge.kind == kind)
            .map(|edge| edge.from)
            .collect()
    }

    pub fn task_nodes(&self, task_id: Id, kind: NodeKind) -> Vec<&ExplorationNode> {
        self.nodes
            .values()
            .filter(|node| node.task_id == task_id && node.kind == kind)
            .collect()
    }

    pub fn open_goals(&self, task_id: Id) -> Vec<Id> {
        self.nodes
            .values()
            .filter(|node| {
                node.task_id == task_id
                    && node.kind == NodeKind::Goal
                    && !matches!(node.status, NodeStatus::Met | NodeStatus::Superseded)
            })
            .map(|node| node.id)
            .collect()
    }

    /// open or queued intents whose prerequisites are satisfied and whose
    /// scheduled time has arrived.
    pub fn ready_frontier(&self, task_id: Id) -> Vec<Id> {
        let clock = now();
        self.ready_frontier_at(task_id, clock)
    }

    pub fn ready_frontier_at(&self, task_id: Id, clock: i64) -> Vec<Id> {
        self.nodes
            .values()
            .filter(|node| {
                node.task_id == task_id
                    && node.kind == NodeKind::Intent
                    && matches!(node.status, NodeStatus::Open | NodeStatus::Queued)
                    && node.not_before <= clock
                    && node.prerequisites.iter().all(|prerequisite| {
                        self.nodes.get(prerequisite).is_some_and(|parent| {
                            matches!(parent.status, NodeStatus::Done | NodeStatus::Met)
                        })
                    })
            })
            .map(|node| node.id)
            .collect()
    }

    /// replaces every unmet goal; met goals are kept as history.
    pub fn set_goals(
        &mut self,
        task_id: Id,
        goals: Vec<(String, String)>,
    ) -> Result<Vec<Id>, ModelError> {
        let superseded: Vec<Id> = self
            .nodes
            .values()
            .filter(|node| {
                node.task_id == task_id
                    && node.kind == NodeKind::Goal
                    && node.status != NodeStatus::Met
            })
            .map(|node| node.id)
            .collect();
        let stamp = now();
        for id in &superseded {
            if let Some(node) = self.nodes.get_mut(id) {
                node.status = NodeStatus::Superseded;
                node.updated_at = stamp;
            }
        }
        self.retire_hypotheses_for(&superseded);
        let mut ids = Vec::new();
        for (title, body) in goals {
            let id =
                self.insert_node(ExplorationNode::new(task_id, NodeKind::Goal, title, body))?;
            ids.push(id);
        }
        self.activity(
            Some(task_id),
            "planner",
            "goals_set",
            &format!("{} open goals", ids.len()),
        );
        Ok(ids)
    }

    pub fn add_hint(&mut self, task_id: Id, text: impl Into<String>, source: Option<Id>) -> Id {
        let hint = ExplorationNode::new(task_id, NodeKind::Hint, "hint", text);
        let hint_id = hint.id;
        self.nodes.insert(hint_id, hint);
        if let Some(source) = source
            && let Err(error) = self.connect(source, hint_id, EdgeKind::DerivedFrom)
        {
            self.activity(Some(task_id), "system", "graph_error", &error.to_string());
        }
        self.activity(Some(task_id), "agent", "hint_added", "planning hint");
        hint_id
    }

    /// map each waiting intent to its one outstanding question. duplicates for
    /// the same generation are ambiguous, even if only one looks well-formed.
    /// the desktop, cli and decision writer all use this predicate.
    pub fn waiting_questions(&self) -> BTreeMap<Id, Id> {
        let mut holds = BTreeMap::new();
        for (id, request) in &self.approvals {
            let Some(intent) = request.node_id else {
                continue;
            };
            let Some(node) = self.nodes.get(&intent) else {
                continue;
            };
            if !request.is_pending() || request.node_fence != Some(node.fence) {
                continue;
            }
            let valid = node.id == intent
                && node.kind == NodeKind::Intent
                && node.status == NodeStatus::Waiting
                && node.task_id == request.task_id
                && request.id == *id
                && request.subject == "operator question"
                && request.target.is_none()
                && request.company_id.is_none();
            holds
                .entry(intent)
                .and_modify(|v| *v = None)
                .or_insert(valid.then_some(*id));
        }
        holds
            .into_iter()
            .filter_map(|(intent, id)| Some((intent, id?)))
            .collect()
    }

    /// turbo mode accepts a request for a task in that mode. the mode and
    /// the request are read under the one lock of the workspace, so an
    /// acceptance never lands after the mode was switched off. `None` when
    /// turbo does not decide the request: the task is not in the mode, the
    /// request belongs to no task or is marked for an operator. the request
    /// is then left exactly as it was.
    pub fn accept_for_turbo(&mut self, mut approval: Approval) -> Option<Id> {
        // a request that is already stored is decided where it lies.
        if self.approvals.contains_key(&approval.id) {
            return self.decide_for_turbo(approval.id);
        }
        let turbo = self
            .tasks
            .get(&approval.task_id)
            .filter(|task| task.id == approval.task_id)
            .is_some_and(|task| task.turbo);
        if !turbo || !approval.decide_by_turbo() {
            return None;
        }
        let id = approval.id;
        let task_id = approval.task_id;
        self.approvals.insert(id, approval);
        self.turbo_decided(task_id, id);
        Some(id)
    }

    /// turbo mode decides a request that was raised before and is still
    /// pending, as one does while a worker waits for it. `None` when turbo
    /// does not decide it: the request is left exactly as it was.
    pub fn decide_for_turbo(&mut self, id: Id) -> Option<Id> {
        let (task_id, may) = {
            let approval = self.approvals.get(&id)?;
            (approval.task_id, approval.turbo_may_decide())
        };
        let turbo = self
            .tasks
            .get(&task_id)
            .filter(|task| task.id == task_id)
            .is_some_and(|task| task.turbo);
        if !may || !turbo {
            return None;
        }
        if !self.approvals.get_mut(&id)?.decide_by_turbo() {
            return None;
        }
        self.turbo_decided(task_id, id);
        Some(id)
    }

    fn turbo_decided(&mut self, task_id: Id, id: Id) {
        self.activity(
            Some(task_id),
            TURBO_ACTOR,
            "turbo_approved",
            &id.to_string(),
        );
    }

    /// switches the turbo mode of a task. the switch is one change of the
    /// workspace, like every decision on a request, so the two never
    /// interleave.
    pub fn set_turbo(&mut self, task: Id, turbo: bool) -> Result<(), ModelError> {
        let task = self
            .tasks
            .get_mut(&task)
            .ok_or(ModelError::UnknownTask(task))?;
        task.turbo = turbo;
        task.updated_at = now();
        Ok(())
    }

    /// applies the scope a request asked for, as the one who allowed it
    /// decided. the displayed host becomes an exact rule of the task or of
    /// its company. a request is applied once, and only after it was
    /// allowed. a target request is applied only while the target gate of
    /// the task is on: with the gate off there is nothing to grant.
    pub fn apply_approved_scope(&mut self, id: Id) -> Result<(), ModelError> {
        let approval = self
            .approvals
            .get(&id)
            .filter(|approval| approval.id == id)
            .cloned()
            .ok_or(ModelError::UnknownRequest(id))?;
        let decided = matches!(
            (approval.actor_class, approval.decided_by.as_deref()),
            (Some(ApprovalActor::Human), Some("operator")) | (None, Some(TURBO_ACTOR))
        );
        if approval.decision != ApprovalDecision::Allowed
            || !decided
            || approval.scope_applied_at.is_some()
        {
            return Err(ModelError::Refused(
                "a scope request must be allowed and may be applied only once",
            ));
        }
        let task = self
            .tasks
            .get(&approval.task_id)
            .filter(|task| task.id == approval.task_id)
            .ok_or(ModelError::UnknownTask(approval.task_id))?;
        if approval.subject == "target" && !task.target_gate {
            return Err(ModelError::Refused(
                "the target gate of the task is off, so no target can be granted",
            ));
        }
        let company = approval
            .company_id
            .filter(|company| self.companies.contains_key(company))
            .ok_or(ModelError::UnknownTask(approval.task_id))?;
        let target = approval
            .scope_host()
            .ok_or(ModelError::Refused("missing approved host"))?
            .to_owned();
        let scope = if approval.subject == "company scope" {
            &mut self
                .companies
                .get_mut(&company)
                .ok_or(ModelError::UnknownTask(company))?
                .scope
        } else {
            &mut self
                .tasks
                .get_mut(&approval.task_id)
                .ok_or(ModelError::UnknownTask(approval.task_id))?
                .scope
        };
        let rule = ScopeRule::allow(target);
        if !scope.contains(&rule) {
            scope.push(rule);
        }
        let applied = now();
        let approval = self
            .approvals
            .get_mut(&id)
            .ok_or(ModelError::UnknownTask(id))?;
        approval.scope_applied_at = Some(applied);
        let actor = approval.decided_by.clone().unwrap_or_default();
        let task_id = approval.task_id;
        self.activity(Some(task_id), &actor, "scope_approved", &id.to_string());
        Ok(())
    }

    /// an operator question holds its intent until an operator answers.
    pub fn ask_operator(&mut self, intent_id: Id, question: &str) -> Id {
        let mut approval = Approval::pending(Id::nil(), "operator question", question, 0);
        if let Some(node) = self.nodes.get_mut(&intent_id) {
            approval.task_id = node.task_id;
            approval.node_id = Some(intent_id);
            approval.node_fence = Some(node.fence);
            node.status = NodeStatus::Waiting;
            node.updated_at = now();
        }
        let id = approval.id;
        let task_id = approval.task_id;
        self.approvals.insert(id, approval);
        self.activity(
            Some(task_id),
            "worker",
            "operator_question",
            "intent waits for an operator answer",
        );
        id
    }

    /// a scope or network request never widens scope: it opens a pending
    /// operator approval that the operator must decide.
    pub fn request_scope(&mut self, task_id: Id, subject: &str, target: &str, reason: &str) -> Id {
        let mut approval = Approval::pending(
            task_id,
            subject,
            &format!("{target}: {reason}"),
            crate::risk::score_request(subject, "").score,
        );
        approval.target = Some(target.to_owned());
        approval.company_id = self.tasks.get(&task_id).map(|task| task.company_id);
        let id = approval.id;
        self.approvals.insert(id, approval);
        self.activity(
            Some(task_id),
            "agent",
            "scope_requested",
            "pending operator approval; no access granted",
        );
        id
    }

    pub fn record_coverage(&mut self, mut entry: CoverageEntry) -> Id {
        entry.at = now();
        let id = entry.id;
        self.coverage.insert(id, entry);
        self.activity(
            Some(self.coverage[&id].task_id),
            "worker",
            "coverage_recorded",
            self.coverage[&id].outcome.label(),
        );
        id
    }

    /// the coverage ledger of a task, built again from its recorded verdicts
    /// each time it is read. `None` when the task does not exist.
    pub fn coverage_ledger(&self, task_id: Id) -> Option<crate::coverage::CoverageLedger> {
        crate::coverage::CoverageLedger::build(self, task_id)
    }

    pub fn coverage_of(&self, task_id: Id) -> Vec<&CoverageEntry> {
        self.coverage
            .values()
            .filter(|entry| entry.task_id == task_id)
            .collect()
    }

    pub fn demo() -> Self {
        let mut project = Self::default();
        let company = project.add_company("local laboratory", vec![ScopeRule::allow("localhost")]);
        let mut task = Task::new(
            company,
            "http evidence walkthrough",
            vec![ScopeRule::allow("127.0.0.1")],
        );
        task.authorized = true;
        task.phase = TaskPhase::Running;
        task.llm_profile_ids = vec!["lore".into(), "local".into()];
        task.llm_rotate = true;
        task.worker_count = 2;
        let task_id = project.create_task(task).expect("demo task is authorized");
        project
            .tasks
            .get_mut(&task_id)
            .expect("demo task exists")
            .phase = TaskPhase::Running;
        let domain = project
            .insert_asset(Asset::new(
                company,
                AssetKind::RootDomain,
                "localhost",
                None,
            ))
            .0;
        let endpoint = project
            .insert_asset(Asset::new(
                company,
                AssetKind::Endpoint,
                "http://127.0.0.1/health",
                Some(domain),
            ))
            .0;
        let goal = project
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Goal,
                "prove the evidence chain",
                "capture a bounded response and bind every claim to it",
            ))
            .expect("demo goal");
        let intent = project
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Intent,
                "inspect the health response",
                "read one explicit local endpoint without sending a request",
            ))
            .expect("demo intent");
        project
            .connect(goal, intent, EdgeKind::Spawns)
            .expect("demo edge");
        let fact = project
            .insert_node(ExplorationNode::new(
                task_id,
                NodeKind::Fact,
                "response schema recorded",
                "health response contains the expected version field",
            ))
            .expect("demo fact");
        project
            .connect(intent, fact, EdgeKind::Yields)
            .expect("demo edge");
        project.nodes.get_mut(&intent).expect("intent").status = NodeStatus::Done;
        project.anchor(intent, endpoint).expect("demo anchor");
        project.anchor(fact, endpoint).expect("demo anchor");
        project.activity(
            Some(task_id),
            "planner",
            "intent_dispatched",
            "local read-only walkthrough",
        );
        project.activity(
            Some(task_id),
            "worker",
            "fact_recorded",
            "evidence quotes awaiting review",
        );
        project.activity(Some(task_id), "operator", "scope_approved", "loopback only");
        project
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_command_is_shown_unless_it_cannot_be_read_whole_or_looks_secret() {
        let shown = Approval::pending(Id::nil(), "bash", "whoami --version", 10);
        assert_eq!(shown.review_text(), Some("whoami --version"));
        // a long token such as a url is no reason to withhold a command.
        let url = format!("curl https://fixture.invalid/{}", "a".repeat(80));
        let shown = Approval::pending(Id::nil(), "bash", &url, 10);
        assert_eq!(shown.review_text(), Some(url.as_str()));
        let limit = format!("echo {}", "a".repeat(COMMAND_REVIEW_LIMIT - 5));
        assert!(
            Approval::pending(Id::nil(), "bash", &limit, 10)
                .review_text()
                .is_some()
        );
        for withheld in [
            "private-command --token secret",
            "curl -H 'authorization: bearer fixture' https://fixture.invalid/",
            "cat ~/.aws/credentials",
            "echo \"cookie: session=fixture\"",
            "",
            "   ",
            "echo line\nbreak",
        ] {
            let request = Approval::pending(Id::nil(), "bash", withheld, 10);
            assert_eq!(request.review_text(), None, "{withheld:?}");
        }
        let too_long = format!("echo {}", "a".repeat(COMMAND_REVIEW_LIMIT + 1));
        assert!(
            Approval::pending(Id::nil(), "bash", &too_long, 10)
                .review_text()
                .is_none()
        );
        // a question keeps its own rule: without a confirmed hold it is withheld.
        assert_eq!(
            Approval::pending(Id::nil(), "operator question", "is this complete?", 0).review_text(),
            None
        );
    }

    #[test]
    fn a_closing_note_waits_on_a_running_task_and_its_lessons_reach_later_tasks() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        let mut task = Task::new(company, "first", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        let first = workspace.create_task(task).unwrap();
        // a note that breaks a bound is refused, never cut.
        for (note, error) in [
            (
                ClosingNote {
                    summary: String::new(),
                    lessons: vec![],
                },
                ModelError::Closing("a closing note needs a summary"),
            ),
            (
                ClosingNote {
                    summary: "work".into(),
                    lessons: vec!["a".into(); CLOSING_LESSONS + 1],
                },
                ModelError::Closing("a closing note holds at most 8 lessons"),
            ),
        ] {
            assert_eq!(workspace.record_closing(first, note.clone()), Err(error));
        }
        // a task that is not running takes none.
        workspace.tasks.get_mut(&first).unwrap().phase = TaskPhase::Done;
        assert!(
            workspace
                .record_closing(first, ClosingNote::default())
                .is_err()
        );
        workspace.tasks.get_mut(&first).unwrap().phase = TaskPhase::Running;
        // a later round replaces an earlier note.
        workspace
            .record_closing(
                first,
                ClosingNote {
                    summary: "first attempt".into(),
                    lessons: vec!["an early lesson".into()],
                },
            )
            .unwrap();
        workspace
            .record_closing(
                first,
                ClosingNote {
                    summary: "the work".into(),
                    lessons: vec!["the status route answers without a session".into()],
                },
            )
            .unwrap();
        let note = workspace.tasks[&first].closing.clone().unwrap();
        assert_eq!(note.summary, "the work");
        assert_eq!(note.lessons.len(), 1);
        // only a settled task hands its lessons on.
        assert!(workspace.company_lessons(company).is_empty());
        let settled = |task: Id, reason: &str, lessons: Vec<String>| TaskOutcome {
            id: Id::new_v4(),
            task_id: task,
            phase: TaskPhase::Done,
            reason: reason.into(),
            closing: ClosingNote {
                summary: reason.into(),
                lessons,
            },
            goals_met: 1,
            goals_open: 0,
            directions_done: 1,
            directions_failed: 0,
            directions_cancelled: 0,
            findings: 0,
            findings_verified: 0,
            facts: 1,
            tokens: 10,
            turns: 1,
            at: 1,
        };
        workspace
            .outcomes
            .push(settled(first, "all goals met", note.lessons.clone()));
        // a second task of the same company settled later.
        let mut task = Task::new(company, "second", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        let second = workspace.create_task(task).unwrap();
        workspace.outcomes.push(settled(
            second,
            "all goals met",
            vec![
                "the status route answers without a session".into(),
                "a redirect moves to another port".into(),
            ],
        ));
        // a task of another company is not read.
        let elsewhere = workspace.add_company("elsewhere", vec![]);
        let mut task = Task::new(elsewhere, "elsewhere", vec![ScopeRule::allow("10.0.0.1")]);
        task.authorized = true;
        let other = workspace.create_task(task).unwrap();
        workspace.outcomes.push(settled(
            other,
            "all goals met",
            vec!["elsewhere only".into()],
        ));
        // newest settlement first, each lesson in the order it was written,
        // without a repeated lesson and never more than eight.
        assert_eq!(
            workspace.company_lessons(company),
            [
                "the status route answers without a session".to_owned(),
                "a redirect moves to another port".to_owned(),
            ]
        );
        assert_eq!(workspace.company_lessons(elsewhere), ["elsewhere only"]);
        let mut many = settled(
            first,
            "all goals met",
            (0..12).map(|n| format!("lesson {n}")).collect(),
        );
        many.at = 9;
        workspace.outcomes.push(many);
        assert_eq!(workspace.company_lessons(company).len(), CLOSING_LESSONS);
        // a stored outcome from before notes existed reads back with none.
        let mut old = serde_json::to_value(settled(first, "all goals met", vec![])).unwrap();
        old.as_object_mut().unwrap().remove("closing");
        let restored: TaskOutcome = serde_json::from_value(old).unwrap();
        assert!(restored.closing.is_empty());
    }

    #[test]
    fn a_request_is_scored_again_when_it_is_read() {
        // a request opened by an earlier build carries the number computed
        // then. the reader scores it again from what it holds.
        let mut stored = Approval::pending(Id::nil(), "bash", "rm -rf /tmp/fixture", 0);
        assert_eq!(stored.risk, 0);
        let report = stored.risk_report();
        assert_eq!(report.line(), "risk high 70 / 100");
        assert_eq!(report.level, crate::risk::RiskLevel::High);
        assert!(report.reasons[0].starts_with("destructive command"));
        stored.decide(true, "operator");
        assert_eq!(stored.risk_report().score, 70);
        let question = Approval::pending(Id::nil(), "operator question", "which host?", 99);
        assert_eq!(question.risk_report().line(), "risk low 0 / 100");
        let scope = Approval::pending(Id::nil(), "task scope", "10.0.0.5: fixture", 0);
        assert_eq!(
            scope.risk_report().reasons,
            ["adds a target the agent may contact"]
        );
    }

    #[test]
    fn a_conversation_keeps_the_last_messages_of_each_task() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("local laboratory", vec![]);
        let task = workspace.create_draft(Task::new(company, "fixture", vec![]));
        let other = workspace.create_draft(Task::new(company, "other", vec![]));
        assert!(workspace.conversation_of(task).is_empty());
        for index in 0..(CONVERSATION_LIMIT + 5) {
            workspace.push_conversation(
                task,
                ConversationRole::Operator,
                &format!("message {index}"),
            );
        }
        workspace.push_conversation(other, ConversationRole::Assistant, "kept");
        let kept = workspace.conversation_of(task);
        assert_eq!(kept.len(), CONVERSATION_LIMIT);
        assert_eq!(kept[0].text, "message 5");
        assert_eq!(
            kept.last().unwrap().text,
            format!("message {}", CONVERSATION_LIMIT + 4)
        );
        assert_eq!(kept[0].role, ConversationRole::Operator);
        assert_eq!(kept[0].role.label(), "operator");
        assert_eq!(workspace.conversation_of(other).len(), 1);
        assert_eq!(workspace.conversation_of(other)[0].text, "kept");
    }

    fn task() -> (Workspace, Id, Id) {
        let mut project = Workspace::default();
        let company = project.add_company("lab", vec![ScopeRule::allow("localhost")]);
        let mut task = Task::new(company, "local", vec![]);
        task.authorized = true;
        let id = project.create_task(task).unwrap();
        (project, id, company)
    }

    #[test]
    fn task_creation_fails_closed() {
        let mut project = Workspace::default();
        let company = project.add_company("lab", vec![]);
        assert_eq!(
            project.create_task(Task::new(company, "no", vec![])),
            Err(ModelError::NotAuthorized)
        );
        let mut authorized = Task::new(company, "no", vec![]);
        authorized.authorized = true;
        assert_eq!(project.create_task(authorized), Err(ModelError::EmptyScope));
    }

    #[test]
    fn graph_dedupes_assets_and_rejects_cross_company_anchors() {
        let mut project = Workspace::default();
        let a = project.add_company("a", vec![]);
        let b = project.add_company("b", vec![]);
        let first = project.insert_asset(Asset::new(a, AssetKind::RootDomain, "Example.COM", None));
        let second =
            project.insert_asset(Asset::new(a, AssetKind::RootDomain, "example.com", None));
        assert_eq!(first.0, second.0);
        assert!(!second.1);
        let mut task = Task::new(b, "b", vec![]);
        task.authorized = true;
        project
            .companies
            .get_mut(&b)
            .unwrap()
            .scope
            .push(ScopeRule::allow("b.test"));
        project.create_task(task).unwrap();
        let goal = project
            .insert_node(ExplorationNode::new(
                project.tasks.keys().next().copied().unwrap(),
                NodeKind::Goal,
                "g",
                "b",
            ))
            .unwrap();
        assert_eq!(project.anchor(goal, first.0), Err(ModelError::TaskMismatch));
    }

    #[test]
    fn claim_fencing_and_expiry() {
        let (mut project, task_id, _) = task();
        let intent = project
            .insert_node(ExplorationNode::new(task_id, NodeKind::Intent, "i", "b"))
            .unwrap();
        project.claim_next(task_id, "worker 1", "a", 300).unwrap();
        assert_eq!(
            project.claim_next(task_id, "worker 2", "b", 300),
            Err(ModelError::EmptyFrontier)
        );
        assert_eq!(project.release_expired_claims(now() + 301), 1);
        project.claim_next(task_id, "worker 2", "b", 300).unwrap();
        assert_eq!(project.nodes[&intent].fence, 2);
        assert_eq!(project.nodes[&intent].assignee.as_deref(), Some("worker 2"));
    }

    #[test]
    fn verified_proof_is_required() {
        let (mut project, task_id, _) = task();
        let goal = project
            .insert_node(ExplorationNode::new(task_id, NodeKind::Goal, "g", "b"))
            .unwrap();
        assert_eq!(
            project.prove_goal(goal, Uuid::new_v4()),
            Err(ModelError::MissingProof)
        );
    }

    #[test]
    fn budget_reserve_cannot_start_another_worker() {
        let budget = Budget {
            max_tokens: 100_000,
            max_turns: 20,
            used_tokens: 80_000,
            used_turns: 10,
        };
        assert!(budget.inside_wrap_up());
        assert!(!budget.can_start_worker(50_000, 10));
        assert!(!budget.can_start_planner(8_000, 50_000));
    }

    #[test]
    fn unconfigured_budget_is_not_an_implicit_limit() {
        let budget = Budget::default();
        assert!(!budget.limited());
        assert!(!budget.inside_wrap_up());
        assert!(budget.can_start_worker(50_000, 10));
        assert!(budget.can_start_planner(10_000, 50_000));
    }

    /// the posture counts the unfinished tasks only. a gate turned off by the
    /// operator is a part of the tasks without a gate, and turbo is counted
    /// on its own.
    #[test]
    fn the_target_gate_posture_counts_what_is_unfinished_and_nothing_else() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        fn add(
            workspace: &mut Workspace,
            company: Id,
            title: &str,
            scope: Vec<ScopeRule>,
            phase: TaskPhase,
            turbo: bool,
        ) -> Id {
            let mut task = Task::new(company, title, scope.clone());
            task.authorized = true;
            task.turbo = turbo;
            // a task needs a scope rule. only a draft can be without one,
            // and such a draft is a task that never had a gate.
            let id = if scope.is_empty() {
                workspace.create_draft(task)
            } else {
                workspace.create_task(task).unwrap()
            };
            workspace.tasks.get_mut(&id).unwrap().phase = phase;
            id
        }
        let rule = || vec![ScopeRule::allow("127.0.0.1")];
        let gated = add(
            &mut workspace,
            company,
            "gated",
            rule(),
            TaskPhase::Running,
            false,
        );
        // a task without a scope rule has no gate from the start.
        let never = add(
            &mut workspace,
            company,
            "never gated",
            vec![],
            TaskPhase::Ready,
            false,
        );
        // the operator turns the gate of two tasks off.
        let opted = add(
            &mut workspace,
            company,
            "opted out",
            rule(),
            TaskPhase::Running,
            true,
        );
        let paused = add(
            &mut workspace,
            company,
            "paused and opted out",
            rule(),
            TaskPhase::Paused,
            false,
        );
        for id in [opted, paused] {
            workspace.set_target_gate(id, false).unwrap();
            assert!(!workspace.tasks[&id].target_gate);
            assert!(workspace.tasks[&id].target_gate_opt_out);
        }
        // finished tasks are not counted, whatever their gate or mode is.
        let done = add(
            &mut workspace,
            company,
            "done and opted out",
            rule(),
            TaskPhase::Done,
            true,
        );
        let failed = add(
            &mut workspace,
            company,
            "failed",
            vec![],
            TaskPhase::Failed,
            true,
        );
        let timed_out = add(
            &mut workspace,
            company,
            "timed out",
            vec![],
            TaskPhase::Timeout,
            true,
        );
        let archived = add(
            &mut workspace,
            company,
            "archived",
            vec![],
            TaskPhase::Archived,
            true,
        );
        workspace.set_target_gate(done, false).unwrap();
        // a gated task may run in turbo: it is counted for turbo only.
        let turbo = add(
            &mut workspace,
            company,
            "turbo behind the gate",
            rule(),
            TaskPhase::Running,
            true,
        );
        let posture = workspace.target_gate_posture();
        assert_eq!(posture.ungated_unfinished_tasks, 3, "{posture:?}");
        assert_eq!(posture.explicit_opt_out_tasks, 2);
        assert_eq!(posture.turbo_unfinished_tasks, 2);
        assert!(posture.observed_at > 0);
        assert_eq!(
            posture.summary(),
            "3 unfinished tasks without a target gate, 2 of them by the operator's choice. 2 unfinished tasks run in turbo"
        );
        // turning a gate back on ends the opt-out: the choice is not kept as
        // a mark on the task.
        workspace.set_target_gate(paused, true).unwrap();
        let task = &workspace.tasks[&paused];
        assert!(task.target_gate && !task.target_gate_opt_out);
        let posture = workspace.target_gate_posture();
        assert_eq!(
            (
                posture.ungated_unfinished_tasks,
                posture.explicit_opt_out_tasks
            ),
            (2, 1)
        );
        // a task without a gate shows no choice while nobody made one.
        let never = &workspace.tasks[&never];
        assert!(!never.target_gate && !never.target_gate_opt_out);
        // an unknown task is refused.
        assert!(workspace.set_target_gate(Id::new_v4(), false).is_err());
        for id in [gated, turbo, failed, timed_out, archived] {
            let _ = id;
        }
    }

    /// turbo mode decides a pending request of a task in that mode, records
    /// who decided, and leaves every other request exactly as it was.
    #[test]
    fn turbo_decides_only_a_pending_request_of_its_task_that_is_not_marked_for_an_operator() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        let mut task = Task::new(company, "fixture", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        task.turbo = true;
        let task = workspace.create_task(task).unwrap();
        let request = Approval::pending(task, "bash", "printf hello", 10);
        // a request of a task outside the mode is not decided.
        workspace.set_turbo(task, false).unwrap();
        assert!(workspace.accept_for_turbo(request.clone()).is_none());
        assert!(workspace.approvals.is_empty());
        workspace.set_turbo(task, true).unwrap();
        // a request marked for an operator is not decided, even in the mode.
        assert!(
            workspace
                .accept_for_turbo(request.clone().marked_human_only())
                .is_none()
        );
        // the same holds for a stored request that carries the mark.
        let mut marked = request.clone().marked_human_only();
        marked.id = Id::new_v4();
        let marked_id = marked.id;
        workspace.approvals.insert(marked_id, marked);
        assert!(workspace.decide_for_turbo(marked_id).is_none());
        assert!(workspace.approvals[&marked_id].is_pending());
        workspace.approvals.remove(&marked_id);
        // so is one that belongs to no task.
        let mut loose = Approval::pending(Id::nil(), "bash", "printf hello", 10);
        loose.task_id = Id::nil();
        assert!(workspace.accept_for_turbo(loose).is_none());
        assert!(workspace.approvals.is_empty());
        assert!(
            !workspace
                .activities
                .iter()
                .any(|a| a.event == "turbo_approved")
        );
        // a request of the task in the mode is accepted and recorded.
        let id = request.id;
        assert_eq!(workspace.accept_for_turbo(request.clone()), Some(id));
        let decided = workspace.approvals[&id].clone();
        assert_eq!(decided.decision, ApprovalDecision::Allowed);
        assert_eq!(decided.decided_by.as_deref(), Some(TURBO_ACTOR));
        // no operator is recorded as the one who decided.
        assert_eq!(decided.actor_class, None);
        assert_eq!(decided.review_actor(), "turbo");
        assert!(decided.decided_at.is_some());
        assert!(workspace.activities.iter().any(|a| a.task_id == Some(task)
            && a.actor == TURBO_ACTOR
            && a.event == "turbo_approved"));
        // a request is decided once: neither a copy of it nor the stored
        // request itself is decided a second time.
        assert!(workspace.accept_for_turbo(request.clone()).is_none());
        assert!(workspace.decide_for_turbo(id).is_none());
        assert_eq!(workspace.approvals.len(), 1);
        assert_eq!(workspace.approvals[&id].decided_at, decided.decided_at);
        // a request raised while the mode was on is not decided once it is
        // off: the mode is read again at the decision.
        let later = Approval::pending(task, "bash", "printf again", 10);
        workspace.set_turbo(task, false).unwrap();
        assert!(workspace.accept_for_turbo(later.clone()).is_none());
        assert!(!workspace.approvals.contains_key(&later.id));
        // an operator still decides a request as before, and it is recorded
        // as theirs.
        let id = workspace.approvals.values().next().unwrap().id;
        let _ = id;
        let plain = Approval::pending(task, "bash", "printf plain", 10);
        let plain_id = plain.id;
        workspace.approvals.insert(plain_id, plain);
        assert!(
            workspace
                .approvals
                .get_mut(&plain_id)
                .unwrap()
                .decide(true, "operator")
        );
        assert_eq!(workspace.approvals[&plain_id].review_actor(), "operator");
        // an unknown task is refused for the switch.
        assert!(workspace.set_turbo(Id::new_v4(), true).is_err());
    }

    /// the scope of an allowed request is applied the same way for an
    /// operator and for turbo mode. with the target gate off, no target is
    /// granted to either.
    #[test]
    fn an_allowed_scope_is_applied_once_for_an_operator_and_for_turbo_alike() {
        let mut workspace = Workspace::default();
        let company = workspace.add_company("laboratory", vec![]);
        let mut task = Task::new(company, "fixture", vec![ScopeRule::allow("127.0.0.1")]);
        task.authorized = true;
        task.turbo = true;
        let task = workspace.create_task(task).unwrap();
        let rule = |host: &str| ScopeRule::allow(host);
        // turbo mode accepts a gated target and the host becomes a rule of the
        // task, in the same change.
        let target = workspace.request_scope(task, "target", "10.0.0.5", "fixture");
        assert_eq!(workspace.decide_for_turbo(target), Some(target));
        workspace.apply_approved_scope(target).unwrap();
        assert!(workspace.tasks[&task].scope.contains(&rule("10.0.0.5")));
        assert!(workspace.approvals[&target].scope_applied_at.is_some());
        assert!(
            workspace
                .activities
                .iter()
                .any(|a| a.event == "scope_approved"
                    && a.actor == TURBO_ACTOR
                    && a.detail == target.to_string())
        );
        // a scope is applied once.
        assert!(workspace.apply_approved_scope(target).is_err());
        assert_eq!(
            workspace
                .tasks
                .get(&task)
                .unwrap()
                .scope
                .iter()
                .filter(|r| **r == rule("10.0.0.5"))
                .count(),
            1
        );
        // a request that was not allowed has no scope to apply.
        let open = workspace.request_scope(task, "target", "10.0.0.6", "fixture");
        assert!(workspace.apply_approved_scope(open).is_err());
        assert!(workspace.approvals[&open].scope_applied_at.is_none());
        // with the target gate off, turbo mode accepts nothing for a target.
        // an operator is refused the same way.
        workspace.set_target_gate(task, false).unwrap();
        let gated = workspace.request_scope(task, "target", "10.0.0.7", "fixture");
        assert!(
            workspace
                .approvals
                .get_mut(&gated)
                .unwrap()
                .decide(true, "operator")
        );
        let refused = workspace
            .apply_approved_scope(gated)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("target gate of the task is off"),
            "{refused}"
        );
        assert!(!workspace.tasks[&task].scope.contains(&rule("10.0.0.7")));
        assert!(workspace.approvals[&gated].scope_applied_at.is_none());
        // a request that is only pending is not applied either.
        assert!(workspace.apply_approved_scope(open).is_err());
        // an operator question is never decided by turbo mode.
        let intent = workspace
            .insert_node(ExplorationNode::new(
                task,
                NodeKind::Intent,
                "a direction",
                "read",
            ))
            .unwrap();
        let question = workspace.ask_operator(intent, "which port");
        // the request is stored, so it is decided where it lies.
        assert!(workspace.decide_for_turbo(question).is_none());
        assert!(workspace.approvals[&question].is_pending());
        // an unknown request is refused.
        assert!(workspace.apply_approved_scope(Id::new_v4()).is_err());
    }
}
