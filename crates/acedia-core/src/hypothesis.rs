#![forbid(unsafe_code)]
//! hypothesis tree synchronized with sub-objective decomposition.
//!
//! a goal is decomposed into and/or sub-objectives; every sub-objective carries
//! testable hypotheses; intents test hypotheses and facts feed them evidence.
//! the design follows the typed hypothesis dag of solve-anything: belief lives
//! in log-odds with soft bayesian parent backpropagation, verbal updates are
//! damped, flat refinement is counted, counterexamples penalize and stall weak
//! branches, security barriers are audited against known obstructions, branches
//! are superseded rather than deleted, portfolio steps combine mc-nest softmax
//! nash weights with puct and reppo diversity repulsion, a blocked leaf splits
//! on demand into three tool-bound children whose solvability propagates
//! bottom-up, and high-voi human question tickets convert operator insight into
//! human-fork hypotheses.

use crate::model::{Id, now};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// unverified verbal updates keep this fraction of their log-odds delta.
pub const VERBAL_DAMPING: f64 = 0.55;
/// a damped update below this size is a flat refinement.
pub const FLAT_DELTA: f64 = 0.08;
/// this many flat refinements mark a hypothesis as cyclically stalled.
pub const FLAT_LIMIT: u32 = 2;
/// token jaccard overlap above this value marks near-duplicate hypotheses.
pub const DUPLICATE_JACCARD: f64 = 0.36;
/// a blocked leaf splits no deeper than this.
pub const DEPTH_LIMIT: usize = 3;
/// single evidence updates are clamped before damping so one observation cannot saturate belief.
pub const EVIDENCE_DELTA_BOUND: f64 = 4.0;
/// fraction of an evidence update backed up to active direct parents.
pub const PARENT_BACKPROP_FACTOR: f64 = 0.25;
/// log-odds penalty of a recorded counterexample.
pub const COUNTEREXAMPLE_PENALTY: f64 = 1.35;
/// parent backup penalty of a recorded counterexample.
pub const COUNTEREXAMPLE_PARENT_PENALTY: f64 = 0.25;
const LOG_ODDS_BOUND: f64 = 8.0;

pub fn log_odds(probability: f64) -> f64 {
    let p = probability.clamp(1e-6, 1.0 - 1e-6);
    (p / (1.0 - p)).ln()
}

pub fn probability(log_odds: f64) -> f64 {
    1.0 / (1.0 + (-log_odds).exp())
}

pub fn binary_entropy_bits(p: f64) -> f64 {
    let p = p.clamp(1e-6, 1.0 - 1e-6);
    (-(p * p.log2() + (1.0 - p) * (1.0 - p).log2())).clamp(0.0, 1.0)
}

/// approach islands keep the search from collapsing onto one kind of test.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Approach {
    Surface,
    Access,
    #[default]
    Injection,
    Logic,
    Crypto,
    Configuration,
    SupplyChain,
    HumanInsight,
}

impl Approach {
    pub const ALL: [Self; 8] = [
        Self::Surface,
        Self::Access,
        Self::Injection,
        Self::Logic,
        Self::Crypto,
        Self::Configuration,
        Self::SupplyChain,
        Self::HumanInsight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Surface => "surface",
            Self::Access => "access",
            Self::Injection => "injection",
            Self::Logic => "logic",
            Self::Crypto => "crypto",
            Self::Configuration => "configuration",
            Self::SupplyChain => "supply_chain",
            Self::HumanInsight => "human_insight",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|approach| approach.label() == value)
    }
}

/// how a hypothesis was derived from its parent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeOp {
    #[default]
    Root,
    Refine,
    Decompose,
    Merge,
    Analogy,
    Refute,
    MonsterBar,
    LemmaIncorporate,
    HumanFork,
    ResampleAnswer,
    SpecialistCascade,
}

impl EdgeOp {
    pub fn label(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Refine => "refine",
            Self::Decompose => "decompose",
            Self::Merge => "merge",
            Self::Analogy => "analogy",
            Self::Refute => "refute",
            Self::MonsterBar => "monster_bar",
            Self::LemmaIncorporate => "lemma_incorporate",
            Self::HumanFork => "human_fork",
            Self::ResampleAnswer => "resample_answer",
            Self::SpecialistCascade => "specialist_cascade",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Root,
            Self::Refine,
            Self::Decompose,
            Self::Merge,
            Self::Analogy,
            Self::Refute,
            Self::MonsterBar,
            Self::LemmaIncorporate,
            Self::HumanFork,
            Self::ResampleAnswer,
            Self::SpecialistCascade,
        ]
        .into_iter()
        .find(|op| op.label() == value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    #[default]
    Open,
    Testing,
    Supported,
    Refuted,
    Stalled,
    DeferredToHuman,
    Superseded,
}

impl HypothesisStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Testing => "testing",
            Self::Supported => "supported",
            Self::Refuted => "refuted",
            Self::Stalled => "stalled",
            Self::DeferredToHuman => "deferred_to_human",
            Self::Superseded => "superseded",
        }
    }

    pub fn active(self) -> bool {
        !matches!(self, Self::Refuted | Self::Superseded)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Author {
    Ai,
    #[default]
    Hybrid,
    Human,
}

impl Author {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ai => "ai",
            Self::Hybrid => "hybrid",
            Self::Human => "human",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Ai, Self::Hybrid, Self::Human]
            .into_iter()
            .find(|author| author.label() == value)
    }
}

/// a known obstruction rule audited against active hypotheses. a barrier fires
/// when any trigger keyword is present and no bypass keyword appears.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarrierSpec {
    pub id: String,
    pub name: String,
    pub trigger_keywords: Vec<String>,
    pub bypass_keywords: Vec<String>,
}

/// default security-assessment barriers for hypothesis auditing.
pub fn default_security_barriers() -> Vec<BarrierSpec> {
    vec![
        BarrierSpec {
            id: "waf_constant_gate".into(),
            name: "waf or constant filter gate".into(),
            trigger_keywords: vec![
                "waf".into(),
                "cloudflare".into(),
                "403 forbidden".into(),
                "rate limit".into(),
                "constant gate".into(),
                "blocked by filter".into(),
            ],
            bypass_keywords: vec![
                "origin ip".into(),
                "direct host".into(),
                "alternate parser".into(),
                "allowlist".into(),
                "cache key".into(),
            ],
        },
        BarrierSpec {
            id: "egress_scope_wall".into(),
            name: "egress or scope boundary".into(),
            trigger_keywords: vec![
                "out of scope".into(),
                "egress denied".into(),
                "proxy refused".into(),
                "outside scope".into(),
                "not approved".into(),
            ],
            bypass_keywords: vec![
                "operator approval".into(),
                "in-scope pivot".into(),
                "approved_now".into(),
                "scope rule".into(),
            ],
        },
        BarrierSpec {
            id: "auth_boundary_missing_cred".into(),
            name: "missing authenticated context".into(),
            trigger_keywords: vec![
                "401 unauthorized".into(),
                "login required".into(),
                "missing session".into(),
                "no credential".into(),
                "mfa required".into(),
            ],
            bypass_keywords: vec![
                "public endpoint".into(),
                "anonymous".into(),
                "pre-auth".into(),
                "sealed credential".into(),
                "token leak".into(),
            ],
        },
        BarrierSpec {
            id: "crypto_or_sandbox_wall".into(),
            name: "cryptographic or isolation boundary".into(),
            trigger_keywords: vec![
                "aes-256-gcm".into(),
                "hmac verified".into(),
                "signature verified".into(),
                "constant-time".into(),
                "sandboxed".into(),
            ],
            bypass_keywords: vec![
                "key reuse".into(),
                "nonce reuse".into(),
                "padding oracle".into(),
                "weak prng".into(),
                "downgrade".into(),
                "timing leak".into(),
            ],
        },
    ]
}

pub fn check_text_against_barriers(text: &str, barriers: &[BarrierSpec]) -> Vec<String> {
    let low = text.to_ascii_lowercase();
    let mut hits = Vec::new();
    for barrier in barriers {
        let triggered = barrier
            .trigger_keywords
            .iter()
            .any(|kw| low.contains(&kw.to_ascii_lowercase()));
        let bypassed = barrier
            .bypass_keywords
            .iter()
            .any(|kw| low.contains(&kw.to_ascii_lowercase()));
        if triggered && !bypassed {
            hits.push(barrier.id.clone());
        }
    }
    hits
}

/// one evidence item bound to a hypothesis. `verified` means the evidence line
/// was tied to recorded tool activity or to an operator statement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HypothesisEvidence {
    pub id: Id,
    pub fact_id: Option<Id>,
    pub summary: String,
    pub source: String,
    /// positive supports the claim, negative weakens it.
    pub delta_log_odds: f64,
    pub verified: bool,
    pub at: i64,
    /// optional freshness horizon in seconds; past it the evidence triggers `evidence_stale`.
    #[serde(default)]
    pub recheck_horizon_secs: Option<i64>,
}

impl HypothesisEvidence {
    pub fn is_stale(&self, clock: i64) -> bool {
        self.recheck_horizon_secs
            .is_some_and(|horizon| horizon > 0 && clock.saturating_sub(self.at) > horizon)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: Id,
    pub task_id: Id,
    pub goal_id: Id,
    pub parent_ids: Vec<Id>,
    pub title: String,
    pub claim: String,
    /// optional normalized direction/route fingerprint for closed-hypothesis matching.
    #[serde(default)]
    pub direction: String,
    pub approach: Approach,
    pub edge_op: EdgeOp,
    pub status: HypothesisStatus,
    pub author: Author,
    pub depth: usize,
    pub prior: f64,
    pub posterior: f64,
    pub log_odds: f64,
    pub flat_refinements: u32,
    pub falsification_test: String,
    pub decision_criterion: String,
    pub alternative_explanation: String,
    pub evidence: Vec<HypothesisEvidence>,
    pub counterexample_ids: Vec<Id>,
    #[serde(default)]
    pub counterexamples: Vec<String>,
    #[serde(default)]
    pub barrier_flags: Vec<String>,
    #[serde(default)]
    pub reward_sum: f64,
    #[serde(default)]
    pub nash_weight: f64,
    #[serde(default)]
    pub struggle_score: f64,
    pub visits: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Hypothesis {
    pub fn new(task_id: Id, goal_id: Id, title: &str, claim: &str, prior: f64) -> Self {
        let prior = prior.clamp(0.05, 0.95);
        let mut h = Self {
            id: Id::new_v4(),
            task_id,
            goal_id,
            parent_ids: Vec::new(),
            title: title.trim().to_owned(),
            claim: claim.trim().to_owned(),
            direction: String::new(),
            approach: Approach::default(),
            edge_op: EdgeOp::Root,
            status: HypothesisStatus::Open,
            author: Author::default(),
            depth: 0,
            prior,
            posterior: prior,
            log_odds: log_odds(prior),
            flat_refinements: 0,
            falsification_test: String::new(),
            decision_criterion: String::new(),
            alternative_explanation: String::new(),
            evidence: Vec::new(),
            counterexample_ids: Vec::new(),
            counterexamples: Vec::new(),
            barrier_flags: Vec::new(),
            reward_sum: prior,
            nash_weight: 0.0,
            struggle_score: 0.0,
            visits: 0,
            created_at: now(),
            updated_at: now(),
        };
        h.struggle_score = h.struggle();
        h
    }

    pub fn verified_evidence(&self) -> usize {
        self.evidence.iter().filter(|item| item.verified).count()
    }

    pub fn stale_evidence_count(&self, clock: i64) -> usize {
        self.evidence
            .iter()
            .filter(|item| item.is_stale(clock))
            .count()
    }

    pub fn binary_entropy(&self) -> f64 {
        binary_entropy_bits(self.posterior)
    }

    /// value of information: an uncertain claim is worth testing more than a
    /// settled one.
    pub fn value_of_information(&self) -> f64 {
        4.0 * self.posterior * (1.0 - self.posterior)
    }

    pub fn struggle(&self) -> f64 {
        if self.status == HypothesisStatus::Supported {
            return 0.05;
        }
        if !self.status.active() {
            return 0.0;
        }
        let barrier_pen = if self.barrier_flags.is_empty() {
            0.0
        } else {
            0.30
        };
        let stall_pen = (f64::from(self.flat_refinements) * 0.16).min(0.40);
        let status_pen = if matches!(
            self.status,
            HypothesisStatus::Stalled | HypothesisStatus::DeferredToHuman
        ) {
            0.22
        } else {
            0.0
        };
        (0.38 * self.binary_entropy() + barrier_pen + stall_pen + status_pen).clamp(0.0, 1.0)
    }

    /// applies one evidence item: verified evidence carries its full weight,
    /// verbal evidence is damped, deltas are clamped to [-4, 4], and flat
    /// verbal edits accumulate.
    pub fn apply_evidence(&mut self, mut evidence: HypothesisEvidence) -> EvidenceUpdate {
        evidence.delta_log_odds = evidence
            .delta_log_odds
            .clamp(-EVIDENCE_DELTA_BOUND, EVIDENCE_DELTA_BOUND);
        let effective = if evidence.verified {
            evidence.delta_log_odds
        } else {
            evidence.delta_log_odds * VERBAL_DAMPING
        };
        self.visits = self.visits.saturating_add(1);
        self.log_odds = (self.log_odds + effective).clamp(-LOG_ODDS_BOUND, LOG_ODDS_BOUND);
        self.posterior = probability(self.log_odds);
        self.reward_sum += self.posterior;
        let flat = !evidence.verified && effective.abs() < FLAT_DELTA;
        if evidence.verified {
            self.flat_refinements = 0;
        } else if flat {
            self.flat_refinements = self.flat_refinements.saturating_add(1);
        }
        let verified_count = self.verified_evidence() + usize::from(evidence.verified);
        self.status = if self.flat_refinements >= FLAT_LIMIT {
            HypothesisStatus::Stalled
        } else if self.posterior >= 0.95 && verified_count > 0 {
            HypothesisStatus::Supported
        } else if self.posterior <= 0.05 {
            HypothesisStatus::Refuted
        } else if self.status == HypothesisStatus::Stalled {
            HypothesisStatus::Open
        } else {
            self.status
        };
        self.evidence.push(evidence);
        self.struggle_score = self.struggle();
        self.updated_at = now();
        EvidenceUpdate {
            effective_delta: effective,
            flat,
            cyclic: self.flat_refinements >= FLAT_LIMIT,
        }
    }

    /// logs a counterexample, penalizes belief by -1.35 log-odds, and stalls
    /// the branch once posterior falls below 0.25.
    pub fn record_counterexample(&mut self, summary: &str) {
        let trimmed = summary.trim();
        if trimmed.is_empty() {
            return;
        }
        self.counterexamples.push(trimmed.to_owned());
        self.visits = self.visits.saturating_add(1);
        self.log_odds =
            (self.log_odds - COUNTEREXAMPLE_PENALTY).clamp(-LOG_ODDS_BOUND, LOG_ODDS_BOUND);
        self.posterior = probability(self.log_odds);
        self.reward_sum += self.posterior;
        if self.posterior <= 0.05 {
            self.status = HypothesisStatus::Refuted;
        } else if self.posterior < 0.25 && self.status.active() {
            self.status = HypothesisStatus::Stalled;
        }
        self.struggle_score = self.struggle();
        self.updated_at = now();
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EvidenceUpdate {
    pub effective_delta: f64,
    pub flat: bool,
    pub cyclic: bool,
}

/// log-odds delta derived from a recorded fact. only evidence tied to recorded
/// activity or to the operator is verified; everything else is verbal.
pub fn fact_evidence_delta(confidence: &str, provenance: &str, outcome: &str) -> (f64, bool) {
    let verified = matches!(provenance, "recorded_activity" | "operator_input");
    let magnitude = if confidence == "observed" { 1.0 } else { 0.6 };
    let delta = if outcome == "negative" {
        -magnitude
    } else {
        magnitude
    };
    (delta, verified)
}

fn tokens(text: &str) -> BTreeSet<String> {
    text.to_lowercase()
        .split(|character: char| !character.is_alphanumeric())
        .filter(|token| token.len() > 2)
        .map(str::to_owned)
        .collect()
}

pub fn jaccard(left: &str, right: &str) -> f64 {
    let (left, right) = (tokens(left), tokens(right));
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let shared = left.intersection(&right).count() as f64;
    shared / (left.union(&right).count() as f64)
}

/// every pair of active hypotheses whose claims overlap past the threshold.
pub fn near_duplicates(hypotheses: &[&Hypothesis]) -> Vec<(Id, Id, f64)> {
    let mut pairs = Vec::new();
    for (index, left) in hypotheses.iter().enumerate() {
        for right in &hypotheses[index + 1..] {
            let overlap = jaccard(&left.claim, &right.claim);
            if overlap > DUPLICATE_JACCARD {
                pairs.push((left.id, right.id, overlap));
            }
        }
    }
    pairs
}

/// ranks active hypotheses: uncertain claims first, then claims that look
/// strong but lack verification; near-duplicates and repeated approaches are
/// pushed down so one kind of test does not crowd out the rest.
pub fn selection_score(hypothesis: &Hypothesis, ranked_before: &[&Hypothesis]) -> f64 {
    let verification_gap =
        hypothesis.posterior * (1.0 - (hypothesis.verified_evidence() as f64 / 3.0).min(1.0));
    let mut score = 0.5 * hypothesis.value_of_information() + 0.3 * verification_gap + 0.2;
    let duplicated = ranked_before.iter().any(|other| {
        other.approach == hypothesis.approach
            && jaccard(&other.claim, &hypothesis.claim) > DUPLICATE_JACCARD
    });
    if duplicated {
        score *= 0.5;
    }
    let same_approach = ranked_before
        .iter()
        .filter(|other| other.approach == hypothesis.approach)
        .count() as f64;
    score -= 0.05 * same_approach;
    if hypothesis.status == HypothesisStatus::Stalled {
        score -= 0.3;
    }
    if !hypothesis.barrier_flags.is_empty() {
        score -= 0.15;
    }
    score
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    #[default]
    Leaf,
    And,
    Or,
}

impl Gate {
    pub fn label(self) -> &'static str {
        match self {
            Self::Leaf => "leaf",
            Self::And => "and",
            Self::Or => "or",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectiveStatus {
    #[default]
    Open,
    Active,
    Met,
    Blocked,
    Waived,
}

impl ObjectiveStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Active => "active",
            Self::Met => "met",
            Self::Blocked => "blocked",
            Self::Waived => "waived",
        }
    }
}

/// one sub-objective of a goal. and gates need every child, or gates need one.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Subobjective {
    pub id: Id,
    pub task_id: Id,
    pub goal_id: Id,
    pub parent_id: Option<Id>,
    pub title: String,
    pub statement: String,
    pub gate: Gate,
    pub status: ObjectiveStatus,
    pub depth: usize,
    pub solvability: f64,
    pub tactic_hint: String,
    pub tool_hint: String,
    pub verification_check: String,
    pub hypothesis_id: Option<Id>,
    pub created_at: i64,
}

impl Subobjective {
    pub fn root(task_id: Id, goal_id: Id, title: &str, statement: &str) -> Self {
        Self {
            id: Id::new_v4(),
            task_id,
            goal_id,
            parent_id: None,
            title: title.trim().to_owned(),
            statement: statement.trim().to_owned(),
            gate: Gate::Leaf,
            status: ObjectiveStatus::Open,
            depth: 0,
            solvability: 0.5,
            tactic_hint: String::new(),
            tool_hint: String::new(),
            verification_check: String::new(),
            hypothesis_id: None,
            created_at: now(),
        }
    }
}

/// bottom-up solvability: an and gate needs all children, an or gate needs
/// its best child, and a met or blocked leaf fixes its own value.
pub fn propagate_solvability(objectives: &mut BTreeMap<Id, Subobjective>) {
    fn solve(
        objectives: &BTreeMap<Id, Subobjective>,
        id: Id,
        visiting: &mut BTreeSet<Id>,
        solved: &mut BTreeMap<Id, f64>,
    ) -> f64 {
        if let Some(cached) = solved.get(&id) {
            return *cached;
        }
        if !visiting.insert(id) {
            return 0.0;
        }
        let Some(objective) = objectives.get(&id) else {
            return 0.0;
        };
        let children: Vec<Id> = objectives
            .values()
            .filter(|candidate| candidate.parent_id == Some(id))
            .map(|candidate| candidate.id)
            .collect();
        let value = match objective.gate {
            Gate::Leaf => match objective.status {
                ObjectiveStatus::Met | ObjectiveStatus::Waived => 1.0,
                ObjectiveStatus::Blocked => objective.solvability.min(0.18),
                _ => objective.solvability,
            },
            Gate::And if children.is_empty() => objective.solvability,
            Gate::And => children
                .iter()
                .map(|child| solve(objectives, *child, visiting, solved))
                .product::<f64>(),
            Gate::Or => children
                .iter()
                .map(|child| solve(objectives, *child, visiting, solved))
                .fold(0.0_f64, f64::max),
        };
        visiting.remove(&id);
        solved.insert(id, value);
        value
    }
    let roots: Vec<Id> = objectives
        .values()
        .filter(|objective| objective.parent_id.is_none())
        .map(|objective| objective.id)
        .collect();
    let mut solved = BTreeMap::new();
    for root in roots {
        solve(objectives, root, &mut BTreeSet::new(), &mut solved);
    }
    for (id, value) in solved {
        if let Some(objective) = objectives.get_mut(&id) {
            objective.solvability = value.clamp(0.0, 1.0);
        }
    }
}

/// the three children a blocked leaf splits into: a minimal read-only probe,
/// the core validation step and a false-positive check.
pub const SPLIT_KINDS: [(&str, &str, &str); 3] = [
    (
        "minimal probe",
        "run the lowest-risk read-only check that could confirm or weaken this direction",
        "no state change on the target; record the exact response",
    ),
    (
        "core validation",
        "perform the decisive test of this direction inside the approved scope",
        "a recorded response supports or refutes the claim",
    ),
    (
        "false-positive check",
        "try to disprove the reading with a control request or an alternative account",
        "a control result is recorded, not assumed",
    ),
];

/// splits a blocked leaf into an and gate with three tool-bound children.
pub fn adapt_split(
    objectives: &mut BTreeMap<Id, Subobjective>,
    objective_id: Id,
) -> Result<Vec<Id>, String> {
    let parent = objectives
        .get(&objective_id)
        .cloned()
        .ok_or("unknown sub-objective")?;
    if parent.depth >= DEPTH_LIMIT {
        return Err(format!(
            "depth limit {DEPTH_LIMIT} reached; ask the operator instead of splitting further"
        ));
    }
    if parent.status == ObjectiveStatus::Met {
        return Err("a met sub-objective is not split".into());
    }
    if let Some(objective) = objectives.get_mut(&objective_id) {
        objective.gate = Gate::And;
    }
    let mut ids = Vec::new();
    for (kind, tactic, check) in SPLIT_KINDS {
        let mut child = Subobjective::root(
            parent.task_id,
            parent.goal_id,
            &format!("{kind}: {}", parent.title),
            &format!("{tactic} for {}", parent.statement),
        );
        child.parent_id = Some(objective_id);
        child.depth = parent.depth + 1;
        child.status = ObjectiveStatus::Active;
        child.solvability = 0.5;
        child.tactic_hint = tactic.into();
        child.verification_check = check.into();
        child.hypothesis_id = parent.hypothesis_id;
        ids.push(child.id);
        objectives.insert(child.id, child);
    }
    propagate_solvability(objectives);
    Ok(ids)
}

/// high-voi question classes matching solve-anything's human-in-the-loop debugging workflow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionKind {
    #[default]
    StrategicFork,
    IntuitionProbe,
    AssumptionAudit,
    RepresentationShift,
    AnalogyInjection,
    BarrierEscape,
    DefinitionReframe,
    SocraticReverseDebug,
    CounterexampleCheck,
    AbstentionDecision,
}

impl QuestionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::StrategicFork => "strategic_fork",
            Self::IntuitionProbe => "intuition_probe",
            Self::AssumptionAudit => "assumption_audit",
            Self::RepresentationShift => "representation_shift",
            Self::AnalogyInjection => "analogy_injection",
            Self::BarrierEscape => "barrier_escape",
            Self::DefinitionReframe => "definition_reframe",
            Self::SocraticReverseDebug => "socratic_reverse_debug",
            Self::CounterexampleCheck => "counterexample_check",
            Self::AbstentionDecision => "abstention_decision",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::StrategicFork,
            Self::IntuitionProbe,
            Self::AssumptionAudit,
            Self::RepresentationShift,
            Self::AnalogyInjection,
            Self::BarrierEscape,
            Self::DefinitionReframe,
            Self::SocraticReverseDebug,
            Self::CounterexampleCheck,
            Self::AbstentionDecision,
        ]
        .into_iter()
        .find(|kind| kind.label() == value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketStatus {
    #[default]
    Pending,
    Answered,
    Dismissed,
}

impl TicketStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Answered => "answered",
            Self::Dismissed => "dismissed",
        }
    }
}

/// structured human-debugging question ticket carrying failure history, voi score
/// and cognitive-forcing flag (blind-first operator judgment before showing ai lean).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuestionTicket {
    pub id: Id,
    pub task_id: Id,
    pub hypothesis_id: Option<Id>,
    pub kind: QuestionKind,
    pub prompt: String,
    pub why_ai_struggles: String,
    pub what_failed: Vec<String>,
    pub voi_score: f64,
    pub urgency: f64,
    pub cognitive_forcing: bool,
    pub status: TicketStatus,
    pub answer: Option<String>,
    pub synergy_delta: Option<f64>,
    pub created_at: i64,
    pub answered_at: Option<i64>,
}

/// an operator insight recorded from answering a ticket or injecting an angle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanInsight {
    pub id: Id,
    pub task_id: Id,
    pub ticket_id: Option<Id>,
    pub hypothesis_id: Option<Id>,
    pub text: String,
    pub at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Act,
    Verify,
    AskHuman,
    Abstain,
}

impl Route {
    pub fn label(self) -> &'static str {
        match self {
            Self::Act => "act",
            Self::Verify => "verify",
            Self::AskHuman => "ask_human",
            Self::Abstain => "abstain",
        }
    }
}

/// what the next planning turn should do, decided in fixed precedence order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routing {
    pub impasse: &'static str,
    pub route: Route,
}

impl Routing {
    fn new(impasse: &'static str, route: Route) -> Self {
        Self { impasse, route }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RoutingSignals {
    /// share of the token or turn budget already spent, 0 when unbounded.
    pub budget_used: f64,
    pub pending_operator_requests: usize,
    pub stalled_hypotheses: usize,
    /// supported by belief but not by any verified evidence.
    pub unverified_strong_hypotheses: usize,
    pub near_duplicate_hypotheses: usize,
    pub supported_hypotheses: usize,
    pub open_intents: usize,
    /// the largest posterior among the active hypotheses, 0 when there are none.
    pub strongest_belief: f64,
    pub active_hypotheses: usize,
    /// how evenly belief is split between the active hypotheses, from 0 to 1.
    pub belief_entropy: f64,
    /// the gap between the two strongest beliefs, 0 when there are fewer than two.
    pub belief_margin: f64,
    /// supporting evidence records past their recheck horizon.
    pub stale_evidence: usize,
    /// active hypotheses flagged against a security barrier rule.
    pub barrier_hits: usize,
    /// distractor-competition context rot risk in [0, 1].
    pub context_rot_risk: f64,
    /// largest consecutive flat verbal refinement count across active hypotheses.
    pub max_flat_refinements: u32,
    /// active branches trapped in a low-posterior counterexample basin.
    pub bad_basin_hypotheses: usize,
    /// composite task struggle score in [0, 1].
    pub global_struggle_score: f64,
}

pub const ABSTAIN_BUDGET: f64 = 0.85;
pub const ABSTAIN_BELIEF: f64 = 0.75;
pub const STRONG_BELIEF: f64 = 0.75;
/// unverified strong beliefs that together suggest the model is rewarding itself.
pub const DRIFTING_BELIEFS: usize = 2;
pub const CONTEXT_POLLUTION_THRESHOLD: f64 = 0.55;
pub const TIED_ENTROPY: f64 = 0.88;
pub const TIED_MARGIN: f64 = 0.14;
pub const ASK_HUMAN_STRUGGLE: f64 = 0.72;

/// routes the next planning turn, in a fixed order of precedence:
/// budget exhaustion -> waiting operator -> stale evidence -> barrier hit ->
/// cyclic refinement -> unverified belief drift -> context pollution ->
/// near-duplicate branches -> high-entropy tie -> bad latent basin -> act.
pub fn route(signals: RoutingSignals) -> Routing {
    if signals.budget_used >= ABSTAIN_BUDGET && signals.strongest_belief < ABSTAIN_BELIEF {
        return Routing::new("budget_exhausted", Route::Abstain);
    }
    if signals.pending_operator_requests > 0 {
        return Routing::new("operator_wait", Route::AskHuman);
    }
    if signals.stale_evidence > 0 {
        return Routing::new("evidence_stale", Route::Verify);
    }
    if signals.barrier_hits > 0 && signals.stalled_hypotheses > 0 {
        return Routing::new("barrier_hit", Route::AskHuman);
    }
    if signals.stalled_hypotheses > 0 || signals.max_flat_refinements >= FLAT_LIMIT {
        return Routing::new("cyclic_refinement", Route::AskHuman);
    }
    if signals.unverified_strong_hypotheses >= DRIFTING_BELIEFS {
        return Routing::new("unverified_belief", Route::Verify);
    }
    if signals.context_rot_risk >= CONTEXT_POLLUTION_THRESHOLD {
        return Routing::new("context_pollution", Route::Verify);
    }
    if signals.near_duplicate_hypotheses > 0 {
        return Routing::new("duplicate_branches", Route::Verify);
    }
    if signals.active_hypotheses >= 2
        && signals.belief_entropy >= TIED_ENTROPY
        && signals.belief_margin < TIED_MARGIN
    {
        return Routing::new("high_entropy_tie", Route::AskHuman);
    }
    if signals.bad_basin_hypotheses > 0 || signals.global_struggle_score >= ASK_HUMAN_STRUGGLE {
        return Routing::new("bad_latent_basin", Route::AskHuman);
    }
    let _ = signals.open_intents;
    Routing::new("none", Route::Act)
}

/// aggregate solve-anything metrics for one task's hypothesis tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TreeMetrics {
    pub active_hypotheses: usize,
    pub stalled_hypotheses: usize,
    pub supported_hypotheses: usize,
    pub refuted_hypotheses: usize,
    pub superseded_hypotheses: usize,
    pub barrier_hits: usize,
    pub stale_evidence: usize,
    pub duplicate_pairs: usize,
    pub shannon_entropy: f64,
    pub belief_margin: f64,
    pub branch_diversity: f64,
    pub context_rot_risk: f64,
    pub conformal_abstain_risk: f64,
    pub global_struggle_score: f64,
    pub impasse: String,
    pub route: Route,
    pub should_ask_human: bool,
    pub pending_questions: usize,
}

/// portfolio step recommendation combining mc-nest nash weights, puct, and reppo
/// repulsive diversity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StepRecommendation {
    pub selected_id: Id,
    pub selected_title: String,
    pub strategy: String,
    pub puct_score: f64,
    pub nash_weight: f64,
    pub repulsion_penalty: f64,
    pub suggested_op: EdgeOp,
    pub suggested_approach: Approach,
    pub rationale: String,
    pub should_ask_human: bool,
    pub struggle_score: f64,
}

/// how evenly belief is spread: the shannon entropy of the normalised
/// posteriors, divided by its largest possible value for that many hypotheses.
pub fn belief_entropy(posteriors: &[f64]) -> f64 {
    if posteriors.len() < 2 {
        return 0.0;
    }
    let total: f64 = posteriors.iter().map(|value| value.max(0.0)).sum();
    if total <= 0.0 {
        return 1.0;
    }
    let entropy = posteriors
        .iter()
        .filter_map(|value| {
            let share = value.max(0.0) / total;
            (share > 0.0).then(|| -share * share.log2())
        })
        .sum::<f64>();
    (entropy / (posteriors.len() as f64).log2()).clamp(0.0, 1.0)
}

/// ranked active hypotheses of a task, best first.
pub fn rank_hypotheses<'a>(
    hypotheses: impl IntoIterator<Item = &'a Hypothesis>,
) -> Vec<&'a Hypothesis> {
    let mut active: Vec<&Hypothesis> = hypotheses
        .into_iter()
        .filter(|hypothesis| hypothesis.status.active())
        .collect();
    let mut ranked: Vec<&Hypothesis> = Vec::with_capacity(active.len());
    while !active.is_empty() {
        let (index, _) = active
            .iter()
            .enumerate()
            .map(|(index, hypothesis)| (index, selection_score(hypothesis, &ranked)))
            .max_by(|(_, left), (_, right)| left.total_cmp(right))
            .unwrap_or((0, 0.0));
        ranked.push(active.remove(index));
    }
    ranked
}

fn least_used_approach(counts: &BTreeMap<Approach, usize>) -> Approach {
    const POOL: [Approach; 7] = [
        Approach::Surface,
        Approach::Access,
        Approach::Injection,
        Approach::Logic,
        Approach::Crypto,
        Approach::Configuration,
        Approach::SupplyChain,
    ];
    *POOL
        .iter()
        .min_by_key(|approach| counts.get(approach).copied().unwrap_or(0))
        .unwrap_or(&Approach::Surface)
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

impl crate::model::Workspace {
    /// the root sub-objective of a goal, created on first use.
    pub fn objective_for_goal(&mut self, goal_id: Id) -> Id {
        if let Some(existing) = self
            .objectives
            .values()
            .find(|objective| objective.goal_id == goal_id && objective.parent_id.is_none())
        {
            return existing.id;
        }
        let node = self.nodes.get(&goal_id).cloned().unwrap_or_else(|| {
            crate::model::ExplorationNode::new(
                Id::nil(),
                crate::model::NodeKind::Goal,
                "objective",
                "objective",
            )
        });
        let mut root = Subobjective::root(node.task_id, goal_id, &node.title, &node.body);
        if let Some(hypothesis) = self
            .hypotheses
            .values()
            .find(|hypothesis| hypothesis.goal_id == goal_id && hypothesis.status.active())
        {
            root.hypothesis_id = Some(hypothesis.id);
        }
        let id = root.id;
        self.objectives.insert(id, root);
        id
    }

    /// audits every active hypothesis of a task against the security barrier rules.
    pub fn audit_hypothesis_barriers(&mut self, task_id: Id) -> Vec<(Id, Vec<String>)> {
        let barriers = default_security_barriers();
        let mut hits = Vec::new();
        for hypothesis in self
            .hypotheses
            .values_mut()
            .filter(|h| h.task_id == task_id && h.status.active())
        {
            let text = format!(
                "{} {} {} {}",
                hypothesis.title,
                hypothesis.claim,
                hypothesis.direction,
                hypothesis.alternative_explanation
            );
            let flags = check_text_against_barriers(&text, &barriers);
            hypothesis.barrier_flags = flags.clone();
            hypothesis.struggle_score = hypothesis.struggle();
            if !flags.is_empty() {
                hits.push((hypothesis.id, flags));
            }
        }
        hits
    }

    /// adds or refines a hypothesis under a goal. refining keeps the parent in
    /// place: branches are superseded, never deleted.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_hypothesis(
        &mut self,
        goal_id: Id,
        parent_ids: Vec<Id>,
        title: &str,
        claim: &str,
        approach: Approach,
        edge_op: EdgeOp,
        author: Author,
        prior: f64,
        falsification_test: &str,
    ) -> Result<Id, crate::model::ModelError> {
        if title.trim().is_empty() || claim.trim().is_empty() {
            return Err(crate::model::ModelError::EmptyFrontier);
        }
        let goal = self
            .nodes
            .get(&goal_id)
            .ok_or(crate::model::ModelError::UnknownNode(goal_id))?;
        if goal.kind != crate::model::NodeKind::Goal {
            return Err(crate::model::ModelError::TaskMismatch);
        }
        let task_id = goal.task_id;
        let mut parent_depth = 0;
        for parent in &parent_ids {
            let parent = self
                .hypotheses
                .get(parent)
                .ok_or(crate::model::ModelError::UnknownNode(*parent))?;
            if parent.task_id != task_id {
                return Err(crate::model::ModelError::TaskMismatch);
            }
            parent_depth = parent_depth.max(parent.depth + 1);
        }
        for parent_id in &parent_ids {
            if let Some(parent) = self.hypotheses.get_mut(parent_id) {
                parent.visits = parent.visits.saturating_add(1);
                if edge_op == EdgeOp::ResampleAnswer {
                    parent.flat_refinements = 0;
                }
            }
        }
        let mut hypothesis = Hypothesis::new(task_id, goal_id, title, claim, prior);
        hypothesis.parent_ids = parent_ids;
        hypothesis.approach = approach;
        hypothesis.edge_op = edge_op;
        hypothesis.author = author;
        hypothesis.depth = parent_depth;
        hypothesis.falsification_test = falsification_test.trim().to_owned();
        let barriers = default_security_barriers();
        hypothesis.barrier_flags =
            check_text_against_barriers(&format!("{title} {claim}"), &barriers);
        hypothesis.struggle_score = hypothesis.struggle();
        let id = hypothesis.id;
        self.hypotheses.insert(id, hypothesis);
        self.objective_for_goal(goal_id);
        self.activity(
            Some(task_id),
            match author {
                Author::Ai | Author::Hybrid => "planner",
                Author::Human => "operator",
            },
            "hypothesis_added",
            &format!("{} via {}", approach.label(), edge_op.label()),
        );
        Ok(id)
    }

    /// feeds one recorded fact into a hypothesis, performs soft bayesian
    /// backpropagation to direct active parents, and synchronizes linked
    /// sub-objectives.
    pub fn attach_hypothesis_evidence(
        &mut self,
        hypothesis_id: Id,
        evidence: HypothesisEvidence,
    ) -> Option<EvidenceUpdate> {
        let update = self
            .hypotheses
            .get_mut(&hypothesis_id)?
            .apply_evidence(evidence);
        let hypothesis = self.hypotheses[&hypothesis_id].clone();
        // soft bayesian backup to direct active non-supported parents.
        let backprop = update.effective_delta * PARENT_BACKPROP_FACTOR;
        if backprop.abs() > 1e-4 {
            for parent_id in &hypothesis.parent_ids {
                if let Some(parent) = self.hypotheses.get_mut(parent_id)
                    && parent.status.active()
                    && parent.status != HypothesisStatus::Supported
                {
                    parent.visits = parent.visits.saturating_add(1);
                    parent.log_odds =
                        (parent.log_odds + backprop).clamp(-LOG_ODDS_BOUND, LOG_ODDS_BOUND);
                    parent.posterior = probability(parent.log_odds);
                    parent.reward_sum += parent.posterior;
                    parent.struggle_score = parent.struggle();
                    parent.updated_at = now();
                }
            }
        }
        self.sync_objectives_for_hypothesis(hypothesis_id, &hypothesis);
        self.activity(
            Some(hypothesis.task_id),
            "worker",
            "hypothesis_updated",
            &format!(
                "{} posterior {:.2}{}",
                hypothesis.status.label(),
                hypothesis.posterior,
                if update.cyclic {
                    " (cyclic refinement)"
                } else {
                    ""
                }
            ),
        );
        Some(update)
    }

    /// records a lakatosian counterexample on a hypothesis, penalizes its
    /// posterior and active direct parents, and syncs linked sub-objectives.
    pub fn record_hypothesis_counterexample(
        &mut self,
        hypothesis_id: Id,
        summary: &str,
    ) -> Result<f64, crate::model::ModelError> {
        let trimmed = summary.trim();
        if trimmed.is_empty() {
            return Err(crate::model::ModelError::Refused(
                "counterexample summary must not be empty",
            ));
        }
        let (task_id, parent_ids, posterior) = {
            let hypothesis = self
                .hypotheses
                .get_mut(&hypothesis_id)
                .ok_or(crate::model::ModelError::UnknownNode(hypothesis_id))?;
            hypothesis.record_counterexample(trimmed);
            (
                hypothesis.task_id,
                hypothesis.parent_ids.clone(),
                hypothesis.posterior,
            )
        };
        for parent_id in &parent_ids {
            if let Some(parent) = self.hypotheses.get_mut(parent_id)
                && parent.status.active()
                && parent.status != HypothesisStatus::Supported
            {
                parent.visits = parent.visits.saturating_add(1);
                parent.log_odds = (parent.log_odds - COUNTEREXAMPLE_PARENT_PENALTY)
                    .clamp(-LOG_ODDS_BOUND, LOG_ODDS_BOUND);
                parent.posterior = probability(parent.log_odds);
                parent.reward_sum += parent.posterior;
                parent.struggle_score = parent.struggle();
                parent.updated_at = now();
            }
        }
        let snapshot = self.hypotheses[&hypothesis_id].clone();
        self.sync_objectives_for_hypothesis(hypothesis_id, &snapshot);
        self.activity(
            Some(task_id),
            "worker",
            "hypothesis_counterexample",
            &format!("posterior {:.2}: {}", posterior, trimmed),
        );
        Ok(posterior)
    }

    fn sync_objectives_for_hypothesis(&mut self, hypothesis_id: Id, hypothesis: &Hypothesis) {
        let linked: Vec<Id> = self
            .objectives
            .values()
            .filter(|objective| objective.hypothesis_id == Some(hypothesis_id))
            .map(|objective| objective.id)
            .collect();
        for id in linked {
            let Some(objective) = self.objectives.get_mut(&id) else {
                continue;
            };
            match hypothesis.status {
                HypothesisStatus::Supported => {
                    objective.status = ObjectiveStatus::Met;
                    objective.solvability = 1.0;
                }
                HypothesisStatus::Refuted | HypothesisStatus::Stalled => {
                    objective.status = ObjectiveStatus::Blocked;
                }
                _ => {
                    objective.status = ObjectiveStatus::Active;
                    objective.solvability = hypothesis.posterior;
                }
            }
        }
        propagate_solvability(&mut self.objectives);
    }

    pub fn hypotheses_of(&self, goal_id: Id) -> Vec<&Hypothesis> {
        self.hypotheses
            .values()
            .filter(|hypothesis| hypothesis.goal_id == goal_id)
            .collect()
    }

    pub fn objectives_of(&self, goal_id: Id) -> Vec<&Subobjective> {
        self.objectives
            .values()
            .filter(|objective| objective.goal_id == goal_id)
            .collect()
    }

    /// closes every hypothesis and sub-objective that served a superseded goal.
    pub fn retire_hypotheses_for(&mut self, goal_ids: &[Id]) {
        for hypothesis in self.hypotheses.values_mut() {
            if goal_ids.contains(&hypothesis.goal_id)
                && !matches!(hypothesis.status, HypothesisStatus::Refuted)
            {
                hypothesis.status = HypothesisStatus::Superseded;
                hypothesis.updated_at = now();
            }
        }
        for objective in self.objectives.values_mut() {
            if goal_ids.contains(&objective.goal_id)
                && !matches!(objective.status, ObjectiveStatus::Met)
            {
                objective.status = ObjectiveStatus::Waived;
            }
        }
    }

    /// replicator-style softmax nash weights over active hypotheses of a task.
    pub fn nash_weights(&self, task_id: Id) -> BTreeMap<Id, f64> {
        let active: Vec<&Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| h.task_id == task_id && h.status.active())
            .collect();
        if active.is_empty() {
            return BTreeMap::new();
        }
        let mut raw = Vec::with_capacity(active.len());
        let mut sum = 0.0_f64;
        for h in &active {
            let barrier_pen = if h.barrier_flags.is_empty() { 0.0 } else { 0.5 };
            let payoff = (h.posterior * 2.2 + h.binary_entropy() * 0.65 - barrier_pen).exp();
            raw.push((h.id, payoff));
            sum += payoff;
        }
        raw.into_iter()
            .map(|(id, w)| (id, if sum > 0.0 { w / sum } else { 0.0 }))
            .collect()
    }

    /// routing signals for one task's next planning turn.
    pub fn routing_signals(&self, task_id: Id) -> RoutingSignals {
        let clock = now();
        let all_task: Vec<&Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| h.task_id == task_id)
            .collect();
        let hypotheses: Vec<&Hypothesis> = all_task
            .iter()
            .copied()
            .filter(|hypothesis| hypothesis.status.active())
            .collect();
        let budget = self
            .tasks
            .get(&task_id)
            .map(|task| task.budget.clone())
            .unwrap_or_default();
        let budget_used = if budget.max_tokens > 0 {
            (budget.used_tokens as f64 / budget.max_tokens as f64).min(1.0)
        } else {
            0.0
        };
        let mut posteriors: Vec<f64> = hypotheses
            .iter()
            .map(|hypothesis| hypothesis.posterior)
            .collect();
        posteriors.sort_by(|left, right| right.total_cmp(left));
        let strongest_belief = posteriors.first().copied().unwrap_or(0.0);
        let belief_margin = posteriors
            .first()
            .zip(posteriors.get(1))
            .map_or(0.0, |(best, next)| (best - next).max(0.0));
        let shannon_entropy = belief_entropy(&posteriors);
        let dup_count = near_duplicates(&hypotheses).len();
        let superseded_count = all_task
            .iter()
            .filter(|h| h.status == HypothesisStatus::Superseded)
            .count();
        let context_rot_risk = ((dup_count as f64 * 0.16)
            + (hypotheses.len().saturating_sub(8) as f64 * 0.035)
            + (superseded_count as f64 * 0.01))
            .clamp(0.0, 1.0);
        let stale_evidence: usize = hypotheses
            .iter()
            .map(|h| h.stale_evidence_count(clock))
            .sum();
        let barrier_hits: usize = hypotheses.iter().map(|h| h.barrier_flags.len()).sum();
        let max_flat_refinements = hypotheses
            .iter()
            .map(|h| h.flat_refinements)
            .max()
            .unwrap_or(0);
        let stalled_hypotheses = hypotheses
            .iter()
            .filter(|h| {
                h.status == HypothesisStatus::Stalled
                    && (h.flat_refinements >= FLAT_LIMIT
                        || !h.barrier_flags.is_empty()
                        || h.counterexamples.is_empty())
            })
            .count();
        let bad_basin_hypotheses = hypotheses
            .iter()
            .filter(|h| {
                h.status == HypothesisStatus::Stalled
                    && h.flat_refinements < FLAT_LIMIT
                    && h.barrier_flags.is_empty()
                    && !h.counterexamples.is_empty()
            })
            .count();
        let pending_tickets = self
            .question_tickets
            .values()
            .filter(|t| t.task_id == task_id && t.status == TicketStatus::Pending)
            .count();
        let pending_approvals = self
            .approvals
            .values()
            .filter(|approval| {
                approval.task_id == task_id
                    && approval.decision == crate::model::ApprovalDecision::Pending
            })
            .count();
        let total_stalled = stalled_hypotheses + bad_basin_hypotheses;
        let global_struggle_score = if hypotheses.is_empty() {
            0.0
        } else {
            let stall_frac = total_stalled as f64 / hypotheses.len() as f64;
            let margin_gap = if hypotheses.len() >= 2 {
                1.0 - belief_margin
            } else {
                0.0
            };
            (0.30 * shannon_entropy
                + 0.26 * stall_frac
                + 0.18 * (barrier_hits as f64 * 0.35).min(1.0)
                + 0.14 * (f64::from(max_flat_refinements) * 0.25).min(1.0)
                + 0.12 * margin_gap)
                .clamp(0.0, 1.0)
        };
        RoutingSignals {
            strongest_belief,
            active_hypotheses: posteriors.len(),
            belief_entropy: shannon_entropy,
            belief_margin,
            budget_used,
            pending_operator_requests: pending_approvals + pending_tickets,
            stalled_hypotheses,
            unverified_strong_hypotheses: hypotheses
                .iter()
                .filter(|hypothesis| {
                    hypothesis.posterior >= STRONG_BELIEF && hypothesis.verified_evidence() == 0
                })
                .count(),
            near_duplicate_hypotheses: dup_count,
            supported_hypotheses: hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.status == HypothesisStatus::Supported)
                .count(),
            open_intents: self
                .nodes
                .values()
                .filter(|node| {
                    node.task_id == task_id
                        && node.kind == crate::model::NodeKind::Intent
                        && matches!(
                            node.status,
                            crate::model::NodeStatus::Open
                                | crate::model::NodeStatus::Queued
                                | crate::model::NodeStatus::Paused
                        )
                })
                .count(),
            stale_evidence,
            barrier_hits,
            context_rot_risk,
            max_flat_refinements,
            bad_basin_hypotheses,
            global_struggle_score,
        }
    }

    /// full solve-anything diagnostics and conformal abstention risk for a task.
    pub fn tree_metrics(&self, task_id: Id) -> TreeMetrics {
        let signals = self.routing_signals(task_id);
        let routing = route(signals);
        let all: Vec<&Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| h.task_id == task_id)
            .collect();
        let active: Vec<&Hypothesis> = all.iter().copied().filter(|h| h.status.active()).collect();
        let approaches: BTreeSet<Approach> = active.iter().map(|h| h.approach).collect();
        let branch_diversity = ((approaches.len() as f64 / 5.0).min(1.0)
            * (1.0 - (signals.near_duplicate_hypotheses as f64 * 0.12).min(0.5)))
        .clamp(0.0, 1.0);
        let verified_ratio = if active.is_empty() {
            0.0
        } else {
            active
                .iter()
                .filter(|h| h.status == HypothesisStatus::Supported || h.verified_evidence() > 0)
                .count() as f64
                / active.len() as f64
        };
        let conformal_abstain_risk =
            if signals.supported_hypotheses > 0 && signals.strongest_belief >= 0.95 {
                0.04
            } else {
                (0.42 * (1.0 - signals.belief_margin)
                    + 0.33 * (1.0 - verified_ratio)
                    + 0.25 * signals.budget_used)
                    .clamp(0.0, 1.0)
            };
        let pending_questions = self
            .question_tickets
            .values()
            .filter(|t| t.task_id == task_id && t.status == TicketStatus::Pending)
            .count();
        TreeMetrics {
            active_hypotheses: signals.active_hypotheses,
            stalled_hypotheses: signals.stalled_hypotheses + signals.bad_basin_hypotheses,
            supported_hypotheses: signals.supported_hypotheses,
            refuted_hypotheses: all
                .iter()
                .filter(|h| h.status == HypothesisStatus::Refuted)
                .count(),
            superseded_hypotheses: all
                .iter()
                .filter(|h| h.status == HypothesisStatus::Superseded)
                .count(),
            barrier_hits: signals.barrier_hits,
            stale_evidence: signals.stale_evidence,
            duplicate_pairs: signals.near_duplicate_hypotheses,
            shannon_entropy: round3(signals.belief_entropy),
            belief_margin: round3(signals.belief_margin),
            branch_diversity: round3(branch_diversity),
            context_rot_risk: round3(signals.context_rot_risk),
            conformal_abstain_risk: round3(conformal_abstain_risk),
            global_struggle_score: round3(signals.global_struggle_score),
            impasse: routing.impasse.to_owned(),
            route: routing.route,
            should_ask_human: routing.route == Route::AskHuman,
            pending_questions,
        }
    }

    /// mc-nest nash + puct + reppo repulsive diversity portfolio recommendation.
    pub fn recommend_step(&self, task_id: Id, strategy: &str) -> Option<StepRecommendation> {
        let candidates: Vec<&Hypothesis> = self
            .hypotheses
            .values()
            .filter(|h| {
                h.task_id == task_id && h.status.active() && h.status != HypothesisStatus::Supported
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let metrics = self.tree_metrics(task_id);
        let nash = self.nash_weights(task_id);
        let total_visits: f64 = candidates
            .iter()
            .map(|h| f64::from(h.visits.max(1)))
            .sum::<f64>()
            .max(1.0);
        let mut approach_counts: BTreeMap<Approach, usize> = BTreeMap::new();
        for h in &candidates {
            *approach_counts.entry(h.approach).or_insert(0) += 1;
        }
        let exploration_c = 1.25_f64;
        let diversity_repulsion = 0.28_f64;
        let mut best: Option<StepRecommendation> = None;
        let mut best_score = f64::NEG_INFINITY;
        for h in &candidates {
            let visits = f64::from(h.visits.max(1));
            let q_mean = (h.reward_sum / visits).clamp(0.0, 1.0);
            let nash_w = nash.get(&h.id).copied().unwrap_or(0.0);
            let ucb = exploration_c * (total_visits.ln().max(0.0) / visits).sqrt();
            let cluster =
                (*approach_counts.get(&h.approach).unwrap_or(&1)).saturating_sub(1) as f64;
            let repulsion = diversity_repulsion * (cluster / 3.0).min(1.0);
            let depth_pen = if h.depth >= DEPTH_LIMIT { 0.45 } else { 0.0 };
            let score = match strategy {
                "voi" | "epistemic" => {
                    h.value_of_information() * 0.65 + h.binary_entropy() * 0.35 - repulsion
                }
                "falsify" | "lakatos" => {
                    h.posterior * 0.50
                        + if h.verified_evidence() == 0 {
                            0.45
                        } else {
                            0.10
                        }
                        - repulsion
                }
                "evolve" | "map_elites" => {
                    (1.0 - (cluster / 4.0).min(1.0)) * 0.55 + h.posterior * 0.45
                        - repulsion * 1.4
                        - depth_pen
                }
                "resample" => h.struggle() * 0.60 + f64::from(h.flat_refinements) * 0.25,
                _ => q_mean * 0.45 + nash_w * 0.45 + ucb * 0.30 - repulsion - depth_pen,
            };
            if score > best_score {
                best_score = score;
                let (suggested_op, suggested_approach, rationale) = if !h.barrier_flags.is_empty() {
                    (
                        EdgeOp::Analogy,
                        least_used_approach(&approach_counts),
                        format!(
                            "barrier hit ({}) — shift representation via orthogonal approach",
                            h.barrier_flags.join(", ")
                        ),
                    )
                } else if h.flat_refinements >= FLAT_LIMIT || h.status == HypothesisStatus::Stalled
                {
                    (
                        EdgeOp::ResampleAnswer,
                        least_used_approach(&approach_counts),
                        "flat refinement basin — resample candidate direction instead of repeating verbal edits".into(),
                    )
                } else if !h.counterexamples.is_empty() {
                    (
                        EdgeOp::LemmaIncorporate,
                        h.approach,
                        "counterexample recorded — tighten precondition or narrow scope".into(),
                    )
                } else if h.verified_evidence() == 0 && h.posterior > 0.55 {
                    (
                        EdgeOp::Refute,
                        h.approach,
                        "high unverified confidence — run a falsification probe before trusting branch".into(),
                    )
                } else if h.depth == 0 {
                    (
                        EdgeOp::Decompose,
                        h.approach,
                        "expand orthogonal strategy island from root hypothesis".into(),
                    )
                } else {
                    (
                        EdgeOp::Refine,
                        h.approach,
                        "highest mc-nest nash + puct - reppo repulsion frontier score".into(),
                    )
                };
                best = Some(StepRecommendation {
                    selected_id: h.id,
                    selected_title: h.title.clone(),
                    strategy: if strategy.is_empty() {
                        "mc_nest".to_owned()
                    } else {
                        strategy.to_owned()
                    },
                    puct_score: round3(score),
                    nash_weight: round3(nash_w),
                    repulsion_penalty: round3(repulsion),
                    suggested_op,
                    suggested_approach,
                    rationale,
                    should_ask_human: metrics.should_ask_human,
                    struggle_score: metrics.global_struggle_score,
                });
            }
        }
        best
    }

    /// opens a high-voi human question ticket carrying failure history and
    /// blind-first cognitive-forcing metadata.
    pub fn open_question_ticket(
        &mut self,
        task_id: Id,
        hypothesis_id: Option<Id>,
        kind_override: Option<QuestionKind>,
        custom_prompt: Option<&str>,
        cognitive_forcing: bool,
    ) -> QuestionTicket {
        let metrics = self.tree_metrics(task_id);
        let recommended_kind = match metrics.impasse.as_str() {
            "budget_exhausted" => QuestionKind::AbstentionDecision,
            "barrier_hit" => QuestionKind::BarrierEscape,
            "cyclic_refinement" => QuestionKind::IntuitionProbe,
            "high_entropy_tie" => QuestionKind::StrategicFork,
            "bad_latent_basin" => QuestionKind::RepresentationShift,
            "unverified_belief" => QuestionKind::CounterexampleCheck,
            "evidence_stale" => QuestionKind::AssumptionAudit,
            "context_pollution" | "duplicate_branches" => QuestionKind::SocraticReverseDebug,
            _ => QuestionKind::AnalogyInjection,
        };
        let kind = kind_override.unwrap_or(recommended_kind);
        let target_id = hypothesis_id
            .filter(|id| {
                self.hypotheses
                    .get(id)
                    .is_some_and(|h| h.task_id == task_id)
            })
            .or_else(|| {
                self.hypotheses
                    .values()
                    .filter(|h| {
                        h.task_id == task_id
                            && h.status.active()
                            && h.status != HypothesisStatus::Supported
                    })
                    .max_by(|a, b| a.struggle().total_cmp(&b.struggle()))
                    .map(|h| h.id)
            });
        let target_label = target_id
            .and_then(|id| self.hypotheses.get(&id))
            .map(|h| h.title.clone())
            .unwrap_or_else(|| "active assessment direction".into());
        let mut what_failed = Vec::new();
        for h in self.hypotheses.values().filter(|h| h.task_id == task_id) {
            if h.status == HypothesisStatus::Refuted {
                what_failed.push(format!("refuted: {}", h.title));
            } else if !h.barrier_flags.is_empty() {
                what_failed.push(format!(
                    "barrier [{}] on {}",
                    h.barrier_flags.join(", "),
                    h.title
                ));
            } else if h.flat_refinements >= FLAT_LIMIT {
                what_failed.push(format!(
                    "stalled after {} flat edits: {}",
                    h.flat_refinements, h.title
                ));
            }
            if what_failed.len() >= 4 {
                break;
            }
        }
        if what_failed.is_empty() {
            what_failed.push("no branch refuted yet; competing hypotheses remain tied".into());
        }
        let prompt = custom_prompt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| match kind {
                QuestionKind::StrategicFork => format!(
                    "competing branches around {target_label} hold similar belief. which angle deserves focus first and why?"
                ),
                QuestionKind::BarrierEscape => format!(
                    "branch {target_label} collided with a known barrier. what target-specific path or context bypasses it?"
                ),
                QuestionKind::AssumptionAudit => format!(
                    "which assumption inside {target_label} is stale or unverified and needs checking first?"
                ),
                QuestionKind::RepresentationShift => format!(
                    "branch {target_label} is stuck in a local basin. what alternate protocol, identity or layer should be tested?"
                ),
                QuestionKind::CounterexampleCheck => format!(
                    "confidence on {target_label} rose without recorded proof. what control check would falsify it fastest?"
                ),
                QuestionKind::AbstentionDecision => format!(
                    "budget is nearly spent with abstention risk {:.2}. extend budget, pivot, or settle with partial findings?",
                    metrics.conformal_abstain_risk
                ),
                _ => format!(
                    "describe in your own terms how you would test or reframe {target_label} inside scope."
                ),
            });
        let voi_score = round3(
            (0.45 * metrics.shannon_entropy
                + 0.35 * metrics.global_struggle_score
                + 0.20 * metrics.conformal_abstain_risk)
                .clamp(0.05, 1.0),
        );
        let urgency = round3(
            (0.60 * metrics.global_struggle_score
                + 0.40 * if metrics.should_ask_human { 1.0 } else { 0.25 })
            .clamp(0.05, 1.0),
        );
        let ticket = QuestionTicket {
            id: Id::new_v4(),
            task_id,
            hypothesis_id: target_id,
            kind,
            prompt,
            why_ai_struggles: format!(
                "impasse {} (struggle {:.2}, entropy {:.2})",
                metrics.impasse, metrics.global_struggle_score, metrics.shannon_entropy
            ),
            what_failed,
            voi_score,
            urgency,
            cognitive_forcing,
            status: TicketStatus::Pending,
            answer: None,
            synergy_delta: None,
            created_at: now(),
            answered_at: None,
        };
        if let Some(hid) = target_id
            && let Some(h) = self.hypotheses.get_mut(&hid)
            && h.status == HypothesisStatus::Open
        {
            h.status = HypothesisStatus::DeferredToHuman;
            h.struggle_score = h.struggle();
            h.updated_at = now();
        }
        self.question_tickets.insert(ticket.id, ticket.clone());
        self.activity(
            Some(task_id),
            "planner",
            "question_ticket_opened",
            &format!("{} (voi {:.2})", kind.label(), ticket.voi_score),
        );
        ticket
    }

    /// records the operator's answer to a question ticket, stores a human
    /// insight, unsticks the target hypothesis, and optionally spawns a
    /// `HumanFork` hypothesis branch.
    pub fn answer_question_ticket(
        &mut self,
        ticket_id: Id,
        answer: &str,
        spawn_fork: bool,
    ) -> Result<(QuestionTicket, Option<Id>), crate::model::ModelError> {
        let answer = answer.trim();
        if answer.is_empty() {
            return Err(crate::model::ModelError::Refused(
                "operator answer must not be empty",
            ));
        }
        let existing = self
            .question_tickets
            .get(&ticket_id)
            .cloned()
            .ok_or(crate::model::ModelError::UnknownRequest(ticket_id))?;
        let before_struggle = self.tree_metrics(existing.task_id).global_struggle_score;
        let mut forked_id = None;
        if let Some(hid) = existing.hypothesis_id
            && let Some(target) = self.hypotheses.get_mut(&hid)
        {
            if matches!(
                target.status,
                HypothesisStatus::Stalled | HypothesisStatus::DeferredToHuman
            ) {
                target.status = HypothesisStatus::Open;
                target.flat_refinements = 0;
                target.struggle_score = target.struggle();
                target.updated_at = now();
            }
            if spawn_fork {
                let goal_id = target.goal_id;
                let title = format!(
                    "human insight: {}",
                    answer.chars().take(64).collect::<String>()
                );
                if let Ok(new_id) = self.upsert_hypothesis(
                    goal_id,
                    vec![hid],
                    &title,
                    answer,
                    Approach::HumanInsight,
                    EdgeOp::HumanFork,
                    Author::Human,
                    0.65,
                    "verify operator-directed hypothesis with recorded tool evidence",
                ) {
                    forked_id = Some(new_id);
                }
            }
        }
        let after_struggle = self.tree_metrics(existing.task_id).global_struggle_score;
        let synergy = round3((before_struggle - after_struggle).max(0.0));
        let updated = {
            let ticket = self
                .question_tickets
                .get_mut(&ticket_id)
                .expect("checked above");
            ticket.status = TicketStatus::Answered;
            ticket.answer = Some(answer.to_owned());
            ticket.synergy_delta = Some(synergy);
            ticket.answered_at = Some(now());
            ticket.clone()
        };
        self.human_insights.push(HumanInsight {
            id: Id::new_v4(),
            task_id: existing.task_id,
            ticket_id: Some(ticket_id),
            hypothesis_id: forked_id.or(existing.hypothesis_id),
            text: answer.to_owned(),
            at: now(),
        });
        self.activity(
            Some(existing.task_id),
            "operator",
            "question_ticket_answered",
            &format!("{} (synergy {:.2})", updated.kind.label(), synergy),
        );
        Ok((updated, forked_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hypothesis(prior: f64) -> Hypothesis {
        Hypothesis::new(
            Id::new_v4(),
            Id::new_v4(),
            "header leak",
            "the gateway forwards internal headers",
            prior,
        )
    }

    fn evidence(delta: f64, verified: bool) -> HypothesisEvidence {
        HypothesisEvidence {
            id: Id::new_v4(),
            fact_id: None,
            summary: "local fixture".into(),
            source: "target_response".into(),
            delta_log_odds: delta,
            verified,
            at: 0,
            recheck_horizon_secs: None,
        }
    }

    #[test]
    fn verified_evidence_carries_full_weight_and_verbal_evidence_is_damped() {
        let mut verified = hypothesis(0.5);
        let update = verified.apply_evidence(evidence(1.0, true));
        assert!((update.effective_delta - 1.0).abs() < 1e-9);
        let mut verbal = hypothesis(0.5);
        let update = verbal.apply_evidence(evidence(1.0, false));
        assert!((update.effective_delta - VERBAL_DAMPING).abs() < 1e-9);
        assert!(verbal.posterior < verified.posterior);
    }

    #[test]
    fn two_flat_verbal_edits_stall_a_branch_and_verified_evidence_clears_it() {
        let mut branch = hypothesis(0.5);
        let first = branch.apply_evidence(evidence(0.1, false));
        assert!(first.flat && !first.cyclic);
        let second = branch.apply_evidence(evidence(0.1, false));
        assert!(second.cyclic);
        assert_eq!(branch.status, HypothesisStatus::Stalled);
        branch.apply_evidence(evidence(2.0, true));
        assert_eq!(branch.flat_refinements, 0);
        assert_ne!(branch.status, HypothesisStatus::Stalled);
    }

    #[test]
    fn only_recorded_or_operator_facts_count_as_verified() {
        assert_eq!(
            fact_evidence_delta("observed", "recorded_activity", "positive"),
            (1.0, true)
        );
        assert_eq!(
            fact_evidence_delta("inferred", "unverified", "negative"),
            (-0.6, false)
        );
        assert_eq!(
            fact_evidence_delta("observed", "operator_input", "positive"),
            (1.0, true)
        );
    }

    #[test]
    fn duplicate_claims_are_detected_and_ranked_lower() {
        let base = hypothesis(0.5);
        let mut copy = hypothesis(0.5);
        copy.claim = "the gateway forwards internal headers!".into();
        copy.title = "copy".into();
        assert!(jaccard(&base.claim, &copy.claim) > DUPLICATE_JACCARD);
        assert_eq!(near_duplicates(&[&base, &copy]).len(), 1);
        assert!(selection_score(&copy, &[&base]) < selection_score(&copy, &[]));
        let mut settled = hypothesis(0.97);
        settled.apply_evidence(evidence(4.0, true));
        assert!(selection_score(&settled, &[]) < selection_score(&base, &[]));
    }

    fn tree() -> BTreeMap<Id, Subobjective> {
        let (task, goal) = (Id::new_v4(), Id::new_v4());
        let mut root = Subobjective::root(task, goal, "expose the gateway", "expose the gateway");
        root.gate = Gate::And;
        let mut left = Subobjective::root(task, goal, "left", "left");
        left.parent_id = Some(root.id);
        left.status = ObjectiveStatus::Met;
        let mut right = Subobjective::root(task, goal, "right", "right");
        right.parent_id = Some(root.id);
        right.solvability = 0.5;
        [(root.id, root), (left.id, left), (right.id, right)]
            .into_iter()
            .collect()
    }

    #[test]
    fn and_gates_need_every_child_and_or_gates_the_best_one() {
        let mut objectives = tree();
        propagate_solvability(&mut objectives);
        let root = objectives
            .values()
            .find(|o| o.parent_id.is_none())
            .unwrap()
            .id;
        assert!((objectives[&root].solvability - 0.5).abs() < 1e-9);
        objectives.get_mut(&root).unwrap().gate = Gate::Or;
        propagate_solvability(&mut objectives);
        assert!((objectives[&root].solvability - 1.0).abs() < 1e-9);
    }

    #[test]
    fn a_blocked_leaf_splits_into_three_tool_bound_children() {
        let mut objectives = BTreeMap::new();
        let root = Subobjective::root(
            Id::new_v4(),
            Id::new_v4(),
            "bypass the filter",
            "bypass the filter",
        );
        let root_id = root.id;
        objectives.insert(root_id, root);
        let children = adapt_split(&mut objectives, root_id).unwrap();
        assert_eq!(children.len(), 3);
        assert_eq!(objectives[&root_id].gate, Gate::And);
        let depths: Vec<usize> = children.iter().map(|id| objectives[id].depth).collect();
        assert!(depths.iter().all(|depth| *depth == 1));
        assert!(
            children
                .iter()
                .all(|id| objectives[id].hypothesis_id.is_none())
        );
        let nested = adapt_split(&mut objectives, children[0]).unwrap();
        let deep = adapt_split(&mut objectives, nested[0]).unwrap();
        assert!(adapt_split(&mut objectives, deep[0]).is_err());
    }

    #[test]
    fn routing_follows_fixed_precedence() {
        let base = RoutingSignals::default();
        assert_eq!(route(base).route, Route::Act);
        // a nearly spent budget abstains only while nothing is believed firmly.
        let signals = RoutingSignals {
            budget_used: 0.9,
            stalled_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).route, Route::Abstain);
        let signals = RoutingSignals {
            budget_used: 0.9,
            strongest_belief: 0.8,
            ..base
        };
        assert_eq!(route(signals).route, Route::Act);
        let signals = RoutingSignals {
            budget_used: 0.5,
            ..base
        };
        assert_eq!(route(signals).route, Route::Act);
        let signals = RoutingSignals {
            pending_operator_requests: 1,
            stalled_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).impasse, "operator_wait");
        assert_eq!(route(signals).route, Route::AskHuman);
        let signals = RoutingSignals {
            stale_evidence: 1,
            stalled_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).impasse, "evidence_stale");
        assert_eq!(route(signals).route, Route::Verify);
        let signals = RoutingSignals {
            barrier_hits: 1,
            stalled_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).impasse, "barrier_hit");
        assert_eq!(route(signals).route, Route::AskHuman);
        let signals = RoutingSignals {
            stalled_hypotheses: 1,
            unverified_strong_hypotheses: 2,
            ..base
        };
        assert_eq!(route(signals).impasse, "cyclic_refinement");
        // one strong belief without verified evidence is what a direction
        // tests. two together are a sign of drift and are verified first.
        let signals = RoutingSignals {
            unverified_strong_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).route, Route::Act);
        let signals = RoutingSignals {
            unverified_strong_hypotheses: 2,
            near_duplicate_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).impasse, "unverified_belief");
        assert_eq!(route(signals).route, Route::Verify);
        let signals = RoutingSignals {
            context_rot_risk: 0.6,
            ..base
        };
        assert_eq!(route(signals).impasse, "context_pollution");
        assert_eq!(route(signals).route, Route::Verify);
        let signals = RoutingSignals {
            near_duplicate_hypotheses: 1,
            ..base
        };
        assert_eq!(route(signals).impasse, "duplicate_branches");
        // belief split almost evenly asks a human to choose. a clear leader
        // does not.
        let tied = RoutingSignals {
            active_hypotheses: 3,
            belief_entropy: 0.9,
            belief_margin: 0.05,
            ..base
        };
        assert_eq!(route(tied).impasse, "high_entropy_tie");
        assert_eq!(route(tied).route, Route::AskHuman);
        let leading = RoutingSignals {
            belief_margin: 0.2,
            ..tied
        };
        assert_eq!(route(leading).route, Route::Act);
        let single = RoutingSignals {
            active_hypotheses: 1,
            ..tied
        };
        assert_eq!(route(single).route, Route::Act);
        let bad_basin = RoutingSignals {
            bad_basin_hypotheses: 1,
            ..base
        };
        assert_eq!(route(bad_basin).impasse, "bad_latent_basin");
        assert_eq!(route(bad_basin).route, Route::AskHuman);
        assert_eq!(route(RoutingSignals::default()).impasse, "none");
    }

    #[test]
    fn belief_entropy_measures_how_evenly_belief_is_split() {
        assert_eq!(belief_entropy(&[]), 0.0);
        assert_eq!(belief_entropy(&[0.7]), 0.0);
        assert!((belief_entropy(&[0.5, 0.5]) - 1.0).abs() < 1e-9);
        assert!((belief_entropy(&[0.9, 0.1]) - 0.469).abs() < 0.01);
        assert!((belief_entropy(&[1.0, 1.0, 1.0, 1.0]) - 1.0).abs() < 1e-9);
        assert_eq!(belief_entropy(&[0.0, 0.0]), 1.0);
    }

    #[test]
    fn signals_come_from_the_active_hypotheses_of_the_task() {
        let mut workspace = crate::model::Workspace::default();
        let company = workspace.add_company("local laboratory", vec![]);
        let task = workspace.create_draft(crate::model::Task::new(company, "fixture", vec![]));
        let goal = workspace
            .insert_node(crate::model::ExplorationNode::new(
                task,
                crate::model::NodeKind::Goal,
                "prove the chain",
                "",
            ))
            .unwrap();
        let add =
            |workspace: &mut crate::model::Workspace, title: &str, claim: &str, prior: f64| {
                workspace
                    .upsert_hypothesis(
                        goal,
                        vec![],
                        title,
                        claim,
                        Approach::Surface,
                        EdgeOp::Root,
                        Author::Ai,
                        prior,
                        "a recorded response settles it",
                    )
                    .unwrap()
            };
        let first = add(
            &mut workspace,
            "first claim",
            "the login form reflects unfiltered input",
            0.5,
        );
        let signals = workspace.routing_signals(task);
        assert_eq!(signals.active_hypotheses, 1);
        assert_eq!(signals.belief_entropy, 0.0);
        assert_eq!(route(signals).route, Route::Act);
        // two equal beliefs are split as evenly as they can be.
        // a claim far from the first one, so that no duplicate rule applies.
        add(
            &mut workspace,
            "second claim",
            "the api token never expires",
            0.5,
        );
        let signals = workspace.routing_signals(task);
        assert_eq!(signals.active_hypotheses, 2);
        assert!((signals.belief_entropy - 1.0).abs() < 1e-9);
        assert!(signals.belief_margin < 1e-9);
        assert_eq!(route(signals).impasse, "high_entropy_tie");
        // verified evidence on one of them makes it the leader.
        workspace
            .attach_hypothesis_evidence(
                first,
                HypothesisEvidence {
                    delta_log_odds: 2.0,
                    verified: true,
                    ..evidence(2.0, true)
                },
            )
            .unwrap();
        let signals = workspace.routing_signals(task);
        assert!(
            signals.strongest_belief > 0.8,
            "{}",
            signals.strongest_belief
        );
        assert!(signals.belief_margin > 0.3);
        assert_eq!(route(signals).route, Route::Act);
        // a nearly spent budget with a firm belief keeps working.
        let spent = RoutingSignals {
            budget_used: 0.95,
            strongest_belief: signals.strongest_belief,
            ..signals
        };
        assert_eq!(route(spent).route, Route::Act);
    }

    #[test]
    fn solve_anything_backprop_barriers_counterexamples_portfolio_and_tickets_work() {
        let mut ws = crate::model::Workspace::default();
        let company = ws.add_company("local lab", vec![]);
        let task = ws.create_draft(crate::model::Task::new(company, "audit", vec![]));
        let goal = ws
            .insert_node(crate::model::ExplorationNode::new(
                task,
                crate::model::NodeKind::Goal,
                "audit admin surface",
                "",
            ))
            .unwrap();
        let root = ws
            .upsert_hypothesis(
                goal,
                vec![],
                "admin exposure",
                "admin endpoints reachable via reverse proxy",
                Approach::Surface,
                EdgeOp::Root,
                Author::Ai,
                0.5,
                "non-404 admin response",
            )
            .unwrap();
        let child = ws
            .upsert_hypothesis(
                goal,
                vec![root],
                "waf blocks path",
                "cloudflare 403 forbidden blocks /admin probes",
                Approach::Injection,
                EdgeOp::Refine,
                Author::Ai,
                0.5,
                "origin bypass test",
            )
            .unwrap();
        // barrier rule flags waf_constant_gate automatically on upsert.
        assert!(
            ws.hypotheses[&child]
                .barrier_flags
                .contains(&"waf_constant_gate".to_owned())
        );
        // soft bayesian backprop lifts parent when verified child evidence arrives.
        let root_before = ws.hypotheses[&root].posterior;
        ws.attach_hypothesis_evidence(child, evidence(2.0, true))
            .unwrap();
        assert!(ws.hypotheses[&root].posterior > root_before);
        // stale evidence with expired horizon triggers evidence_stale -> Verify.
        let mut stale_ev = evidence(0.5, true);
        stale_ev.at = now() - 600;
        stale_ev.recheck_horizon_secs = Some(60);
        ws.attach_hypothesis_evidence(root, stale_ev).unwrap();
        let metrics = ws.tree_metrics(task);
        assert_eq!(metrics.stale_evidence, 1);
        assert_eq!(metrics.impasse, "evidence_stale");
        assert_eq!(metrics.route, Route::Verify);
        // portfolio recommendation suggests orthogonal analogy on barrier hit.
        let rec = ws.recommend_step(task, "mc_nest").unwrap();
        assert!(rec.nash_weight > 0.0);
        assert_eq!(rec.strategy, "mc_nest");
        // counterexample lowers child belief & stalls low-posterior branch.
        let post = ws
            .record_hypothesis_counterexample(child, "direct request also returned 403")
            .unwrap();
        assert!(post < 0.8);
        // question ticket workflow opens with failure history and spawns HumanFork on answer.
        let ticket = ws.open_question_ticket(task, Some(child), None, None, true);
        assert_eq!(ticket.status, TicketStatus::Pending);
        assert!(ticket.cognitive_forcing);
        assert!(!ticket.what_failed.is_empty());
        let (answered, forked) = ws
            .answer_question_ticket(ticket.id, "test origin ip on alternate host header", true)
            .unwrap();
        assert_eq!(answered.status, TicketStatus::Answered);
        let fork_id = forked.expect("human fork spawned");
        assert_eq!(ws.hypotheses[&fork_id].author, Author::Human);
        assert_eq!(ws.hypotheses[&fork_id].edge_op, EdgeOp::HumanFork);
        assert_eq!(ws.hypotheses[&fork_id].approach, Approach::HumanInsight);
        assert_eq!(ws.human_insights.len(), 1);
    }
}
