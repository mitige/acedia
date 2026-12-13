#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const DOMAIN_TOOL_NAMES: [&str; 84] = [
    "graph_overview",
    "task_brief",
    "get_intent_context",
    "node_detail",
    "list_facts",
    "list_findings",
    "expand_digest",
    "get_worker_output",
    "get_worker_trace",
    "search_all_worker_traces",
    "list_worker_traces",
    "list_goals",
    "list_planning_continuations",
    "report_planning_wait",
    "upsert_hypothesis",
    "record_capability",
    "steer_work",
    "kill_work",
    "add_intent",
    "prove_goal",
    "goal_met",
    "set_goals",
    "set_constraints",
    "add_hint",
    "record_fact",
    "record_coverage",
    "report_finding",
    "insert_assets",
    "add_company_scope",
    "add_task_scope",
    "list_untested_assets",
    "list_assets",
    "list_companies",
    "network_access",
    "save_task_credential",
    "list_task_credentials",
    "lease_status",
    "wait_for_lease",
    "knowledge_lookup",
    "ingest_bbot",
    "ingest_scan_output",
    "shell_open",
    "shell_send",
    "shell_read",
    "shell_close",
    "shell_list",
    "traffic_search",
    "traffic_get",
    "traffic_blob",
    "traffic_messages",
    "diff_identity",
    "ghidra_status",
    "ghidra_analyze",
    "ghidra_job",
    "ghidra_functions",
    "ghidra_decompile",
    "ghidra_strings",
    "ghidra_attack_surface",
    "list_tasks",
    "list_llm_profiles",
    "spawn_task",
    "pause_task",
    "get_task_graph",
    "list_task_findings",
    "add_task_hint",
    "get_task_worker_trace",
    "list_task_worker_traces",
    "search_task_worker_traces",
    "get_task_node_detail",
    "update_finding_report",
    "get_finding_traffic",
    "bind_finding_traffic",
    "get_finding_retest_context",
    "record_finding_retest_result",
    "mcp_status",
    "ask_operator",
    "create_skill",
    "update_skill_file",
    "create_custom_tool",
    "update_custom_tool",
    "create_mcp",
    "update_mcp",
    "delete_assets_by_host",
    "dnslog",
];

pub const CONDITIONAL_TOOL_NAMES: [&str; 20] = [
    "read",
    "write",
    "edit",
    "multiedit",
    "ls",
    "glob",
    "grep",
    "bash",
    "todowrite",
    "sleep",
    "monitor",
    "taskoutput",
    "taskstop",
    "tasklist",
    "webfetch",
    "web_search",
    "skill",
    "searchextratools",
    "executeextratool",
    "compress",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    Goals,
    Planner,
    Worker,
    MainAgent,
    Retester,
    Auto,
    Pentest,
    Custom,
}

impl AgentRole {
    /// the planner and the main agent run under the narrower guard. their
    /// calls pass through the built-in denials and the target gate alone: no
    /// rule of the operator and no judge is applied to them, and a call that
    /// passes leaves no entry in the ring of decisions.
    pub fn target_only(self) -> bool {
        matches!(self, Self::Planner | Self::MainAgent)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Goals => "goals",
            Self::Planner => "planner",
            Self::Worker => "worker",
            Self::MainAgent => "mainagent",
            Self::Retester => "retester",
            Self::Auto => "auto",
            Self::Pentest => "pentest",
            Self::Custom => "custom",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub schema: Value,
    pub roles: Vec<AgentRole>,
    pub read_only: bool,
    pub concurrency_safe: bool,
    pub enabled: bool,
}

impl Tool {
    pub fn built_in(name: &str, description: &str, roles: &[AgentRole], read_only: bool) -> Self {
        Self {
            name: name.to_owned(),
            description: description.to_owned(),
            schema: crate::schemas::parameters(name),
            roles: roles.to_vec(),
            read_only,
            concurrency_safe: read_only,
            enabled: true,
        }
    }

    pub fn spec(&self) -> acedia_llm::ToolSpec {
        acedia_llm::ToolSpec {
            name: self.name.clone(),
            description: self.description.clone(),
            parameters: self.schema.clone(),
            read_only: self.read_only,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolCatalog {
    tools: BTreeMap<String, Tool>,
}

impl Default for ToolCatalog {
    fn default() -> Self {
        Self::built_in()
    }
}

impl ToolCatalog {
    pub fn built_in() -> Self {
        use AgentRole::{Auto, Custom, Goals, MainAgent, Pentest, Planner, Worker};
        let definitions = [
            (
                "set_goals",
                "replace decomposed goals for the active task",
                &[Goals, MainAgent, Auto][..],
                false,
            ),
            (
                "set_constraints",
                "record operation constraints without widening scope",
                &[Goals, MainAgent, Auto][..],
                false,
            ),
            (
                "list_goals",
                "list open, met and waived goals",
                &[Planner, Worker, MainAgent, Auto, Pentest][..],
                true,
            ),
            (
                "add_intent",
                "add only an uncovered direction to the planning frontier",
                &[Planner, MainAgent, Auto][..],
                false,
            ),
            (
                "prove_goal",
                "mark one goal met with direct evidence",
                &[Planner, MainAgent][..],
                false,
            ),
            (
                "goal_met",
                "explicit operator opt-in only: terminate goal judgment",
                &[][..],
                false,
            ),
            (
                "record_fact",
                "write a source-bound observation and its provenance",
                &[Planner, Worker, MainAgent, Auto, Pentest][..],
                false,
            ),
            (
                "coverage_report",
                "read the coverage ledger of the task: every verdict on an asset, the open items, and whether the run was complete",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "close_task",
                "in a closing round, record a short summary of the work and the lessons it taught",
                &[Planner][..],
                false,
            ),
            (
                "record_coverage",
                "record justified asset test coverage",
                &[Worker, MainAgent, Auto, Pentest][..],
                false,
            ),
            (
                "list_findings",
                "query findings and verification states",
                &[Planner, Worker, MainAgent, Pentest][..],
                true,
            ),
            (
                "insert_assets",
                "submit raw observations for programmatic deduplication",
                &[Worker, MainAgent, Auto, Pentest][..],
                false,
            ),
            (
                "add_company_scope",
                "propose a scope row for the persistent approval gate",
                &[MainAgent, Auto][..],
                false,
            ),
            (
                "list_assets",
                "query the company's shared asset graph",
                &[Planner, Worker, MainAgent, Auto, Pentest][..],
                true,
            ),
            (
                "list_companies",
                "list available companies and scopes",
                &[Planner, Worker, MainAgent, Auto, Pentest][..],
                true,
            ),
            (
                "ask_operator",
                "hold the current intent until an operator answers",
                &[Worker, MainAgent][..],
                false,
            ),
            (
                "pause_intent",
                "pause one existing intent",
                &[MainAgent][..],
                false,
            ),
            (
                "cancel_intent",
                "cancel one existing intent and stop future execution",
                &[MainAgent][..],
                false,
            ),
            (
                "search_all_worker_traces",
                "search shared raw worker observations by task",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "list_worker_traces",
                "list execution workers and trace counts",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "get_worker_trace",
                "read chronological command and observation history",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "search_knowledge",
                "search scoped lessons and knowledge",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "save_task_credential",
                "seal a task credential without logging its contents",
                &[Worker, MainAgent, Pentest][..],
                false,
            ),
            (
                "list_task_credentials",
                "list configured credential labels only",
                &[Worker, MainAgent, Pentest][..],
                true,
            ),
            (
                "read",
                "read a bounded regular file within the run root",
                &[Planner, Worker, Custom][..],
                true,
            ),
            (
                "write",
                "write an approved file within the run root",
                &[Planner, Worker, Custom][..],
                false,
            ),
            (
                "edit",
                "replace exact text within a confined file",
                &[Planner, Worker, Custom][..],
                false,
            ),
            (
                "multiedit",
                "apply multiple exact changes within confined files",
                &[Planner, Worker, Custom][..],
                false,
            ),
            (
                "ls",
                "list directory entries in the run root",
                &[Planner, Worker, Custom][..],
                true,
            ),
            (
                "glob",
                "match files within the run root",
                &[Planner, Worker, Custom][..],
                true,
            ),
            (
                "grep",
                "search text within the run root",
                &[Planner, Worker, Custom][..],
                true,
            ),
            (
                "bash",
                "request one command through isolation and interception",
                &[Planner, Worker, Custom, Pentest][..],
                false,
            ),
            (
                "http",
                "request an authorized target with recorded evidence",
                &[Planner, Worker, Custom, Pentest][..],
                false,
            ),
            (
                "webfetch",
                "fetch and bound untrusted public web text",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "websearch",
                "use the explicitly selected search backend",
                &[Planner, Worker, MainAgent][..],
                true,
            ),
            (
                "dnslog",
                "create a scoped out-of-band validation token",
                &[Worker, Custom][..],
                false,
            ),
            (
                "scan_ingest",
                "ingest structured scanner output through scope validation",
                &[Worker, Custom][..],
                false,
            ),
            (
                "bbot_ingest",
                "ingest confined bbot output through validation and dedup",
                &[Worker, Custom][..],
                false,
            ),
            (
                "nuclei_scan",
                "scan in-scope targets once with the configured nuclei templates; matches are third-party intelligence",
                &[Worker, Custom][..],
                false,
            ),
            (
                "ghidra_status",
                "query the optional static analysis sidecar",
                &[Worker, Custom][..],
                true,
            ),
            (
                "ghidra_analyze",
                "submit a confined artifact for static analysis",
                &[Worker, Custom][..],
                false,
            ),
            (
                "ghidra_job",
                "poll a static analysis job",
                &[Worker, Custom][..],
                true,
            ),
            (
                "ghidra_functions",
                "query analyzed functions",
                &[Worker, Custom][..],
                true,
            ),
            (
                "ghidra_decompile",
                "retrieve c-like pseudocode for one function",
                &[Worker, Custom][..],
                true,
            ),
            (
                "ghidra_strings",
                "retrieve printable strings with a length floor",
                &[Worker, Custom][..],
                true,
            ),
            (
                "ghidra_attack_surface",
                "rank review priorities, not vulnerability verdicts",
                &[Worker, Custom][..],
                true,
            ),
            (
                "report_finding",
                "record a vulnerability with severity, class and bound proof evidence",
                &[Worker, MainAgent, Pentest][..],
                false,
            ),
            (
                "update_finding_report",
                "replace this task's detailed markdown using finding_node_id, not the standalone id. verification uses stored evidence only and does not change triage",
                &[Planner, Worker][..],
                false,
            ),
            (
                "add_task_scope",
                "propose a task scope row; only an operator approval grants it",
                &[Planner, Worker, MainAgent][..],
                false,
            ),
            (
                "add_company_scope",
                "propose a company scope row for the persistent approval gate",
                &[MainAgent, Auto][..],
                false,
            ),
            (
                "network_access",
                "declare a network need without any dns lookup or connection",
                &[Planner, Worker, MainAgent][..],
                false,
            ),
            (
                "upsert_hypothesis",
                "create, refine, close or reopen a testable hypothesis under a goal",
                &[Planner, MainAgent][..],
                false,
            ),
            (
                "record_capability",
                "record an exploitation capability as a structured, unverified-or-proven fact",
                &[Worker, MainAgent, Pentest][..],
                false,
            ),
            (
                "sleep",
                "wait a bounded number of seconds before the next step",
                &[Planner, Worker, Custom][..],
                false,
            ),
            (
                "hypothesis_tree",
                "rank the open hypotheses of the goals, their sub-objective solvability and the next-turn routing",
                &[Planner, MainAgent][..],
                true,
            ),
            (
                "decompose_goal",
                "split a blocked sub-objective into a minimal probe, the core validation and a false-positive check",
                &[Planner, MainAgent][..],
                false,
            ),
        ];
        let tools = definitions
            .into_iter()
            .map(|(name, description, roles, read_only)| {
                (
                    name.to_owned(),
                    Tool::built_in(name, description, roles, read_only),
                )
            })
            .collect();
        let mut catalog = Self { tools };
        for name in DOMAIN_TOOL_NAMES {
            if catalog.tools.contains_key(name) {
                continue;
            }
            let roles = if name == "goal_met" {
                Vec::new()
            } else {
                vec![AgentRole::Planner, AgentRole::Worker]
            };
            let description = format!(
                "{} within the active task's authorized scope",
                name.replace('_', " ")
            );
            catalog.tools.insert(
                name.to_owned(),
                Tool::built_in(name, &description, &roles, false),
            );
        }
        catalog
    }

    pub fn all(&self) -> impl Iterator<Item = &Tool> {
        self.tools.values()
    }

    pub fn get(&self, name: &str) -> Option<&Tool> {
        self.tools.get(name)
    }

    pub fn resolve(&self, role: AgentRole) -> Vec<Tool> {
        self.tools
            .values()
            .filter(|tool| tool.enabled && tool.roles.contains(&role))
            .cloned()
            .collect()
    }

    pub fn decorate(
        &mut self,
        name: &str,
        description: Option<&str>,
        schema: Option<Value>,
    ) -> bool {
        let Some(tool) = self.tools.get_mut(name) else {
            return false;
        };
        if let Some(description) = description.filter(|text| !text.is_empty()) {
            tool.description = description.to_owned();
        }
        if let Some(schema) = schema {
            let mut schema = schema;
            sanitize_schema(&mut schema);
            tool.schema = schema;
        }
        true
    }

    pub fn bind(&mut self, name: &str, role: AgentRole, enabled: bool) -> bool {
        if name == "goal_met" && enabled {
            return false;
        }
        let Some(tool) = self.tools.get_mut(name) else {
            return false;
        };
        if enabled && !tool.roles.contains(&role) {
            tool.roles.push(role);
        }
        if !enabled {
            tool.roles.retain(|candidate| *candidate != role);
        }
        true
    }

    pub fn inject_defaults(&self, name: &str, input: &Value) -> Value {
        let mut object = input.as_object().cloned().unwrap_or_default();
        for (key, value) in self
            .tools
            .get(name)
            .and_then(|tool| scalar_defaults(&tool.schema))
            .unwrap_or_default()
        {
            if object
                .get(&key)
                .is_none_or(|value| value.is_null() || value.as_str() == Some(""))
            {
                object.insert(key, value);
            }
        }
        Value::Object(object)
    }
}

fn scalar_defaults(schema: &Value) -> Option<BTreeMap<String, Value>> {
    let properties = schema.get("properties")?.as_object()?;
    Some(
        properties
            .iter()
            .filter_map(|(name, property)| {
                let value = property.get("default")?.clone();
                matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
                    .then(|| (name.clone(), value))
            })
            .collect(),
    )
}

fn sanitize_schema(schema: &mut Value) {
    let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    for property in properties.values_mut() {
        if let Some(object) = property.as_object_mut() {
            object.retain(|key, _| {
                matches!(
                    key.as_str(),
                    "type" | "description" | "default" | "enum" | "items" | "minimum" | "maximum"
                )
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn goal_met_is_present_but_unbound() {
        let catalog = ToolCatalog::built_in();
        assert!(catalog.get("goal_met").is_some());
        assert!(
            catalog
                .all()
                .all(|tool| tool.name != "goal_met" || tool.roles.is_empty())
        );
        assert!(
            catalog
                .resolve(AgentRole::Planner)
                .iter()
                .all(|tool| tool.name != "goal_met")
        );
    }

    #[test]
    fn scalar_defaults_are_applied_without_overwriting_input() {
        let mut catalog = ToolCatalog::built_in();
        catalog.decorate("list_goals", None, Some(json!({"type": "object", "properties": {"limit": {"type": "integer", "default": 50}, "task_id": {"type": "string"}}})));
        assert_eq!(
            catalog.inject_defaults("list_goals", &json!({"task_id": "local"})),
            json!({"task_id": "local", "limit": 50})
        );
    }

    #[test]
    fn every_upstream_domain_tool_name_is_registered() {
        let catalog = ToolCatalog::built_in();
        for name in DOMAIN_TOOL_NAMES {
            assert!(catalog.get(name).is_some(), "missing tool {name}");
        }
        assert_eq!(
            DOMAIN_TOOL_NAMES
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            84
        );
        assert_eq!(CONDITIONAL_TOOL_NAMES.len(), 20);
    }

    #[test]
    fn all_ghidra_tools_are_present() {
        let catalog = ToolCatalog::built_in();
        for name in [
            "ghidra_status",
            "ghidra_analyze",
            "ghidra_job",
            "ghidra_functions",
            "ghidra_decompile",
            "ghidra_strings",
            "ghidra_attack_surface",
        ] {
            assert!(catalog.get(name).is_some());
        }
    }
}
