#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub provider: ProviderKind,
    pub model: String,
    pub base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<SecretRef>,
    #[serde(default)]
    pub headers: BTreeMap<String, SecretRef>,
    #[serde(default)]
    pub pricing: Pricing,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// the operator's ordering hint. after the head of a chain, profiles with
    /// a higher priority are tried first. the head outranks every priority.
    #[serde(default)]
    pub priority: i32,
    /// the input context window of the model in tokens. a request that cannot fit
    /// is not sent to this profile. absent means the window is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    /// the maximum output tokens the model may produce in one completion. when
    /// set, requests without an explicit override use this limit and larger
    /// overrides are capped to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// reasoning effort requested from the provider when supported
    /// (`low`, `medium`, `high`, `extra-high`, `max`). absent leaves the
    /// provider default untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
}

fn default_timeout() -> u64 {
    120_000
}

impl Profile {
    pub fn openai(id: &str, model: &str, base_url: &str, api_key_env: &str) -> Self {
        Self {
            id: id.to_owned(),
            name: id.to_owned(),
            provider: ProviderKind::OpenAi,
            model: model.to_owned(),
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key_ref: Some(SecretRef::Environment(api_key_env.to_owned())),
            headers: BTreeMap::new(),
            pricing: Pricing::default(),
            timeout_ms: default_timeout(),
            priority: 0,
            context_window: None,
            max_output_tokens: None,
            reasoning_effort: None,
        }
    }

    pub fn ollama(id: &str, model: &str, base_url: &str) -> Self {
        Self {
            id: id.to_owned(),
            name: id.to_owned(),
            provider: ProviderKind::Ollama,
            model: model.to_owned(),
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key_ref: None,
            headers: BTreeMap::new(),
            pricing: Pricing::default(),
            timeout_ms: default_timeout(),
            priority: 0,
            context_window: None,
            max_output_tokens: None,
            reasoning_effort: None,
        }
    }

    /// resolves the output token limit for one completion call against this profile.
    pub fn effective_max_output_tokens(&self, request_max: Option<u32>) -> u32 {
        match (self.max_output_tokens, request_max) {
            (Some(cap), Some(requested)) => requested.min(cap).max(1),
            (Some(cap), None) => cap.max(1),
            (None, Some(requested)) => requested.max(1),
            (None, None) => 4096,
        }
    }

    /// resolves the reasoning effort for one completion call, preferring an
    /// explicit per-request override and falling back to this profile's default.
    pub fn effective_reasoning_effort(
        &self,
        request_effort: Option<ReasoningEffort>,
    ) -> Option<ReasoningEffort> {
        request_effort.or(self.reasoning_effort)
    }

    pub fn lore() -> Self {
        Self::openai(
            "lore",
            "deepseek-v4.1-flash-1017",
            "https://ru.mycode88.online/v1",
            "LORE_API_KEY",
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", content = "name", rename_all = "snake_case")]
pub enum SecretRef {
    Environment(String),
    Vault(String),
}

impl SecretRef {
    pub fn parse(reference: &str) -> Result<Self, LlmError> {
        if let Some(name) = reference.strip_prefix("env:") {
            if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                return Err(LlmError::Configuration(
                    "invalid environment key reference".into(),
                ));
            }
            return Ok(Self::Environment(name.to_owned()));
        }
        if let Some(name) = reference.strip_prefix("vault:") {
            if name.is_empty() {
                return Err(LlmError::Configuration("empty vault key reference".into()));
            }
            return Ok(Self::Vault(name.to_owned()));
        }
        Err(LlmError::Configuration(
            "credentials must use an env:name or vault:name reference, never an inline key".into(),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    OpenAiResponses,
    Anthropic,
    Ollama,
    BedrockGateway,
}

impl ProviderKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "openai compatible",
            Self::OpenAiResponses => "openai responses",
            Self::Anthropic => "anthropic",
            Self::Ollama => "ollama",
            Self::BedrockGateway => "bedrock gateway",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    #[serde(alias = "xhigh", alias = "extra_high")]
    ExtraHigh,
    Max,
}

impl ReasoningEffort {
    pub const ALL: [Self; 5] = [
        Self::Low,
        Self::Medium,
        Self::High,
        Self::ExtraHigh,
        Self::Max,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::ExtraHigh => "extra-high",
            Self::Max => "max",
        }
    }

    /// provider wire identifier (`xhigh` for `extra-high`, matching OpenAI,
    /// Anthropic `output_config.effort`, and Ollama `think` vocabularies).
    pub fn wire_value(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::ExtraHigh => "xhigh",
            Self::Max => "max",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, LlmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "extra-high" | "extra_high" | "xhigh" => Ok(Self::ExtraHigh),
            "max" => Ok(Self::Max),
            other => Err(LlmError::Configuration(format!(
                "unknown reasoning effort {other}; expected low, medium, high, extra-high, or max"
            ))),
        }
    }
}

impl std::fmt::Display for ReasoningEffort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

impl std::str::FromStr for ReasoningEffort {
    type Err = LlmError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pricing {
    pub input_per_million: f64,
    pub cached_input_per_million: f64,
    pub output_per_million: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl Message {
    pub fn new(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
        }
    }

    pub fn system(content: impl Into<String>) -> Self {
        Self::new(Role::System, content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::new(Role::User, content)
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new(Role::Assistant, content)
    }

    pub fn tool(
        call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: Role::Tool,
            content: content.into(),
            name: Some(name.into()),
            tool_call_id: Some(call_id.into()),
            tool_calls: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompletionRequest {
    pub model: Option<String>,
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_format: Option<serde_json::Value>,
    #[serde(default)]
    pub cache_affinity: Option<String>,
    /// the byte range of the task-specific part inside the system message.
    /// what lies before it and after it is the same for every task. the
    /// range is used to measure a request, and is never sent to a provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_span: Option<(usize, usize)>,
}

impl CompletionRequest {
    pub fn text(messages: Vec<Message>) -> Self {
        Self {
            model: None,
            messages,
            tools: Vec::new(),
            max_tokens: None,
            reasoning_effort: None,
            temperature: None,
            response_format: None,
            cache_affinity: None,
            dynamic_span: None,
        }
    }
}

/// the sizes of a request as it leaves for a provider. only sizes are
/// kept: no prompt, tool or message text is ever stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSizes {
    pub tool_count: u64,
    pub message_count: u64,
    /// the bytes of the system message that are the same for every task.
    pub system_static_bytes: u64,
    /// the bytes of the system message that name this task.
    pub system_dynamic_bytes: u64,
    /// the serialized size of the tool definitions.
    pub tools_bytes: u64,
    pub messages_user_bytes: u64,
    pub messages_assistant_bytes: u64,
    /// the serialized size of every message of another role.
    pub messages_other_bytes: u64,
    /// the serialized size of the tool results inside the messages.
    pub tool_result_bytes: u64,
    /// the serialized size of the last message.
    pub last_message_bytes: u64,
}

/// measures a request. a message is measured by its serialized size. the
/// system message is split into a static and a dynamic part when the request
/// says where the dynamic part lies, and counted as static otherwise.
pub fn measure_context(request: &CompletionRequest) -> ContextSizes {
    let mut sizes = ContextSizes {
        tool_count: request.tools.len() as u64,
        ..ContextSizes::default()
    };
    if !request.tools.is_empty() {
        sizes.tools_bytes =
            serde_json::to_string(&request.tools).map_or(0, |json| json.len() as u64);
    }
    sizes.message_count = request.messages.len() as u64;
    for (index, message) in request.messages.iter().enumerate() {
        let bytes = serde_json::to_string(message).map_or(0, |json| json.len() as u64);
        match message.role {
            Role::User => sizes.messages_user_bytes += bytes,
            Role::Assistant => sizes.messages_assistant_bytes += bytes,
            _ => sizes.messages_other_bytes += bytes,
        }
        if index + 1 == request.messages.len() {
            sizes.last_message_bytes = bytes;
        }
        if message.role == Role::Tool {
            sizes.tool_result_bytes += bytes;
        }
        if message.role == Role::System {
            let total = message.content.trim().len() as u64;
            sizes.system_dynamic_bytes = request
                .dynamic_span
                .and_then(|(start, end)| message.content.get(start..end))
                .map_or(0, |part| part.trim().len() as u64);
            sizes.system_static_bytes = total.saturating_sub(sizes.system_dynamic_bytes);
        }
    }
    sizes
}

/// one measurement of one call to a provider, with the usage the provider
/// reported. it is written for a failed call too, with no usage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSample {
    pub at: i64,
    pub chain_id: String,
    pub task_id: Option<uuid::Uuid>,
    pub role: String,
    pub profile_id: String,
    pub model: String,
    #[serde(flatten)]
    pub sizes: ContextSizes,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub success: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub turns: u64,
}

impl Usage {
    pub fn total(self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Completion {
    pub content: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    pub model: String,
    pub provider_response: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub chain_id: String,
    pub task_id: Option<Uuid>,
    pub intent_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub role: String,
    pub rotate: bool,
}

impl Assignment {
    pub fn for_intent(chain_id: &str, task_id: Uuid, intent_id: Uuid) -> Self {
        Self {
            chain_id: chain_id.to_owned(),
            task_id: Some(task_id),
            intent_id: Some(intent_id),
            session_id: None,
            role: "worker".into(),
            rotate: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CallRecord {
    pub id: Uuid,
    pub chain_id: String,
    pub task_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub intent_id: Option<Uuid>,
    pub role: String,
    pub profile_id: String,
    pub model: String,
    pub started_at: i64,
    pub duration_ms: u64,
    pub success: bool,
    pub attempt: u32,
    pub error: Option<String>,
    pub usage: Usage,
    pub cost: f64,
    #[serde(default)]
    pub raw_wire: Option<serde_json::Value>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LlmError {
    #[error("llm configuration error: {0}")]
    Configuration(String),
    #[error("credential reference could not be resolved: {0}")]
    Credential(String),
    #[error("provider transport failed: {0}")]
    Transport(String),
    #[error("provider returned http {status}: {message}")]
    Http { status: u16, message: String },
    #[error("provider response could not be decoded: {0}")]
    Decode(String),
    #[error("no configured llm profile is available")]
    PoolEmpty,
    #[error("all candidate profiles failed")]
    PoolExhausted,
}

/// the codes a provider returns when it declines a prompt on content or
/// safety grounds. a different model may accept the same prompt, so such a
/// refusal moves the request to the next profile. a request-shape error that
/// merely contains a word like `safety` fails everywhere and does not.
const CONTENT_POLICY_CODES: [&str; 4] = [
    "cyber_policy",
    "content_policy_violation",
    "invalid_prompt",
    "content_filter",
];

/// whether an error text is a provider's content or safety refusal.
pub fn is_content_policy_refusal(message: &str) -> bool {
    let lower = message.to_lowercase();
    CONTENT_POLICY_CODES.iter().any(|code| lower.contains(code))
}

impl LlmError {
    /// the http status a provider returned, when the failure is one.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// whether a content or safety refusal was returned.
    pub fn is_content_policy_refusal(&self) -> bool {
        match self {
            Self::Http {
                status: 400,
                message,
            } => is_content_policy_refusal(message),
            _ => false,
        }
    }

    /// whether the failure is deterministic: the profile keeps failing until
    /// an operator repairs it. such a failure opens the breaker at once.
    pub fn is_hard_failure(&self) -> bool {
        matches!(self.status(), Some(401..=404))
    }

    /// whether a failure justifies trying the next profile of a chain. a
    /// transport failure, a missing or revoked key, exhausted credit, a rate
    /// limit or a server error do. a request that is malformed fails the same
    /// way everywhere and is returned as it is, except for a content refusal.
    pub fn should_failover(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Http { status, .. } => match status {
                400 => self.is_content_policy_refusal(),
                401 | 402 | 403 | 404 | 408 | 429 => true,
                other => *other >= 500,
            },
            _ => false,
        }
    }

    pub fn retryable(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Http { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }
}
