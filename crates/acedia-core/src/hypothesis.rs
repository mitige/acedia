#![forbid(unsafe_code)]
//! hypothesis tree synchronized with sub-objective decomposition.
//!
//! a goal is decomposed into and/or sub-objectives; every sub-objective carries
//! testable hypotheses; intents test hypotheses and facts feed them evidence.
//! the design follows the typed hypothesis dag of solve-anything: belief lives
//! in log-odds, verbal updates are damped, flat refinement is counted, branches
//! are superseded rather than deleted, and a blocked leaf splits on demand into
//! three tool-bound children whose solvability propagates bottom-up.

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
const LOG_ODDS_BOUND: f64 = 8.0;

pub fn log_odds(probability: f64) -> f64 {
    (probability.clamp(1e-6, 1.0 - 1e-6) / (1.0 - probability.clamp(1e-6, 1.0 - 1e-6))).ln()
}

pub fn probability(log_odds: f64) -> f64 {
    1.0 / (1.0 + (-log_odds).exp())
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
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: Id,
    pub task_id: Id,
    pub goal_id: Id,
    pub parent_ids: Vec<Id>,
    pub title: String,
    pub claim: String,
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
    pub visits: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Hypothesis {
    pub fn new(task_id: Id, goal_id: Id, title: &str, claim: &str, prior: f64) -> Self {
        let prior = prior.clamp(0.05, 0.95);
        Self {
            id: Id::new_v4(),
            task_id,
            goal_id,
            parent_ids: Vec::new(),
            title: title.trim().to_owned(),
            claim: claim.trim().to_owned(),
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
            visits: 0,
            created_at: now(),
            updated_at: now(),
        }
    }

    pub fn verified_evidence(&self) -> usize {
        self.evidence.iter().filter(|item| item.verified).count()
    }

    /// value of information: an uncertain claim is worth testing more than a
    /// settled one.
    pub fn value_of_information(&self) -> f64 {
        4.0 * self.posterior * (1.0 - self.posterior)
    }

    pub fn struggle(&self) -> f64 {
        (self.flat_refinements as f64 / FLAT_LIMIT as f64).min(1.0)
    }

    /// applies one evidence item: verified evidence carries its full weight,
    /// verbal evidence is damped, and flat verbal edits accumulate.
    pub fn apply_evidence(&mut self, evidence: HypothesisEvidence) -> EvidenceUpdate {
        let effective = if evidence.verified {
            evidence.delta_log_odds
        } else {
            evidence.delta_log_odds * VERBAL_DAMPING
        };
        self.log_odds = (self.log_odds + effective).clamp(-LOG_ODDS_BOUND, LOG_ODDS_BOUND);
        self.posterior = probability(self.log_odds);
        let flat = !evidence.verified && effective.abs() < FLAT_DELTA;
        if evidence.verified {
            self.flat_refinements = 0;
        } else if flat {
            self.flat_refinements = self.flat_refinements.saturating_add(1);
        }
        self.status = if self.flat_refinements >= FLAT_LIMIT {
            HypothesisStatus::Stalled
        } else if self.posterior >= 0.95 && self.verified_evidence() > 0 {
            HypothesisStatus::Supported
        } else if self.posterior <= 0.05 {
            HypothesisStatus::Refuted
        } else if self.status == HypothesisStatus::Stalled {
            HypothesisStatus::Open
        } else {
            self.status
        };
        self.evidence.push(evidence);
        self.updated_at = now();
        EvidenceUpdate {
            effective_delta: effective,
            flat,
            cyclic: self.flat_refinements >= FLAT_LIMIT,
        }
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
}

pub const ABSTAIN_BUDGET: f64 = 0.85;
pub const ABSTAIN_BELIEF: f64 = 0.75;
pub const STRONG_BELIEF: f64 = 0.75;
/// unverified strong beliefs that together suggest the model is rewarding itself.
pub const DRIFTING_BELIEFS: usize = 2;
pub const TIED_ENTROPY: f64 = 0.88;
pub const TIED_MARGIN: f64 = 0.14;

/// routes the next planning turn, in a fixed order of precedence. a nearly
/// spent budget abstains only while nothing is believed firmly. waiting
/// operator requests and stalled branches ask a human. two or more strong
/// beliefs without verified evidence, and duplicated branches, verify first.
/// belief split almost evenly between hypotheses asks a human to choose.
pub fn route(signals: RoutingSignals) -> Routing {
    if signals.budget_used >= ABSTAIN_BUDGET && signals.strongest_belief < ABSTAIN_BELIEF {
        return Routing::new("budget_exhausted", Route::Abstain);
    }
    if signals.pending_operator_requests > 0 {
        return Routing::new("operator_wait", Route::AskHuman);
    }
    if signals.stalled_hypotheses > 0 {
        return Routing::new("cyclic_refinement", Route::AskHuman);
    }
    if signals.unverified_strong_hypotheses >= DRIFTING_BELIEFS {
        return Routing::new("unverified_belief", Route::Verify);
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
    let _ = signals.open_intents;
    Routing::new("none", Route::Act)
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
        let mut hypothesis = Hypothesis::new(task_id, goal_id, title, claim, prior);
        hypothesis.parent_ids = parent_ids;
        hypothesis.approach = approach;
        hypothesis.edge_op = edge_op;
        hypothesis.author = author;
        hypothesis.depth = parent_depth;
        hypothesis.falsification_test = falsification_test.trim().to_owned();
        let id = hypothesis.id;
        self.hypotheses.insert(id, hypothesis);
        self.objective_for_goal(goal_id);
        self.activity(
            Some(task_id),
            match author {
                Author::Ai => "planner",
                Author::Hybrid => "planner",
                Author::Human => "operator",
            },
            "hypothesis_added",
            &format!("{} via {}", approach.label(), edge_op.label()),
        );
        Ok(id)
    }

    /// feeds one recorded fact into a hypothesis and synchronizes the linked
    /// sub-objective with the result.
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
                HypothesisStatus::Refuted => {
                    objective.status = ObjectiveStatus::Blocked;
                }
                HypothesisStatus::Stalled => {
                    objective.status = ObjectiveStatus::Blocked;
                }
                _ => {
                    objective.status = ObjectiveStatus::Active;
                    objective.solvability = hypothesis.posterior;
                }
            }
        }
        propagate_solvability(&mut self.objectives);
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

    /// routing signals for one task's next planning turn.
    pub fn routing_signals(&self, task_id: Id) -> RoutingSignals {
        let hypotheses: Vec<&Hypothesis> = self
            .hypotheses
            .values()
            .filter(|hypothesis| hypothesis.task_id == task_id && hypothesis.status.active())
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
        RoutingSignals {
            strongest_belief: posteriors.first().copied().unwrap_or(0.0),
            active_hypotheses: posteriors.len(),
            belief_entropy: belief_entropy(&posteriors),
            belief_margin: posteriors
                .first()
                .zip(posteriors.get(1))
                .map_or(0.0, |(best, next)| (best - next).max(0.0)),
            budget_used,
            pending_operator_requests: self
                .approvals
                .values()
                .filter(|approval| {
                    approval.task_id == task_id
                        && approval.decision == crate::model::ApprovalDecision::Pending
                })
                .count(),
            stalled_hypotheses: hypotheses
                .iter()
                .filter(|hypothesis| hypothesis.status == HypothesisStatus::Stalled)
                .count(),
            unverified_strong_hypotheses: hypotheses
                .iter()
                .filter(|hypothesis| {
                    hypothesis.posterior >= 0.75 && hypothesis.verified_evidence() == 0
                })
                .count(),
            near_duplicate_hypotheses: near_duplicates(&hypotheses).len(),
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
        }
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
}
