#![forbid(unsafe_code)]

use crate::types::*;
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

pub trait CredentialResolver: Send + Sync {
    fn resolve(&self, reference: &SecretRef) -> Result<String, LlmError>;
}

#[derive(Clone, Debug, Default)]
pub struct EnvironmentCredentials;

impl CredentialResolver for EnvironmentCredentials {
    fn resolve(&self, reference: &SecretRef) -> Result<String, LlmError> {
        match reference {
            SecretRef::Environment(name) => std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| LlmError::Credential(format!("env:{name} is not set"))),
            SecretRef::Vault(name) => Err(LlmError::Credential(format!(
                "vault:{name} requires an application's vault resolver"
            ))),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CompositeCredentials {
    pub environment: EnvironmentCredentials,
    pub vault: HashMap<String, String>,
}

impl CompositeCredentials {
    pub fn with_vault(mut self, name: &str, value: &str) -> Self {
        self.vault.insert(name.to_owned(), value.to_owned());
        self
    }
}

impl CredentialResolver for CompositeCredentials {
    fn resolve(&self, reference: &SecretRef) -> Result<String, LlmError> {
        match reference {
            SecretRef::Vault(name) => self
                .vault
                .get(name)
                .cloned()
                .ok_or_else(|| LlmError::Credential(format!("vault:{name} is not configured"))),
            SecretRef::Environment(_) => self.environment.resolve(reference),
        }
    }
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn complete(
        &self,
        profile: &Profile,
        request: &CompletionRequest,
    ) -> Result<Completion, LlmError>;
}

#[derive(Clone)]
pub struct HttpTransport {
    credentials: Arc<dyn CredentialResolver>,
}

impl HttpTransport {
    pub fn new(credentials: Arc<dyn CredentialResolver>) -> Self {
        Self { credentials }
    }

    fn client(profile: &Profile) -> Result<reqwest::Client, LlmError> {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_millis(
                profile.timeout_ms.clamp(100, 600_000),
            ))
            .user_agent("acedia-llm/0.1")
            .build()
            .map_err(|error| LlmError::Configuration(error.to_string()))
    }

    async fn send(
        &self,
        profile: &Profile,
        path: &str,
        body: Value,
        anthropic: bool,
    ) -> Result<Value, LlmError> {
        let mut request = self::HttpTransport::client(profile)?
            .post(format!(
                "{}{}",
                profile.base_url.trim_end_matches('/'),
                path
            ))
            .json(&body);
        if let Some(reference) = &profile.api_key_ref {
            let key = self.credentials.resolve(reference)?;
            request = if anthropic {
                request
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
            } else {
                request.bearer_auth(key)
            };
        }
        for (header, reference) in &profile.headers {
            request = request.header(header, self.credentials.resolve(reference)?);
        }
        let response = request
            .send()
            .await
            .map_err(|error| LlmError::Transport(error.to_string()))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| LlmError::Transport(error.to_string()))?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes);
            return Err(LlmError::Http {
                status: status.as_u16(),
                message: text.chars().take(2048).collect(),
            });
        }
        serde_json::from_slice(&bytes).map_err(|error| LlmError::Decode(error.to_string()))
    }
}

fn tool_arguments(call: &ToolCall) -> String {
    call.arguments.to_string()
}

/// chat completions request body: assistant tool calls and tool results are
/// echoed back exactly as the provider delivered them.
pub(crate) fn openai_chat_body(model: &str, request: &CompletionRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|message| {
            if message.role == Role::Tool {
                return json!({
                    "role": "tool",
                    "content": message.content,
                    "tool_call_id": message.tool_call_id.clone().unwrap_or_default(),
                });
            }
            let mut value = json!({"role": message.role.as_str(), "content": message.content});
            if !message.tool_calls.is_empty() {
                value["tool_calls"] = json!(
                    message
                        .tool_calls
                        .iter()
                        .map(|call| json!({
                            "id": call.id,
                            "type": "function",
                            "function": {"name": call.name, "arguments": tool_arguments(call)},
                        }))
                        .collect::<Vec<_>>()
                );
            }
            value
        })
        .collect();
    let mut body = json!({
        "model": model,
        "messages": messages,
        "max_tokens": request.max_tokens.unwrap_or(4096),
        "stream": false,
    });
    if let Some(temperature) = request.temperature {
        body["temperature"] = json!(temperature);
    }
    if let Some(effort) = request.reasoning_effort {
        body["reasoning_effort"] = json!(effort.wire_value());
    }
    if !request.tools.is_empty() {
        body["tools"] = json!(request
            .tools
            .iter()
            .map(|tool| json!({
                "type": "function",
                "function": {
                    "name": tool.name, "description": tool.description, "parameters": tool.parameters,
                }
            }))
            .collect::<Vec<_>>());
        body["tool_choice"] = json!("auto");
    }
    if let Some(format) = &request.response_format {
        body["response_format"] = format.clone();
    }
    if let Some(affinity) = &request.cache_affinity {
        body["prompt_cache_key"] = json!(affinity);
        body["session_id"] = json!(affinity);
    }
    body
}

/// anthropic messages body: consecutive tool results share one user turn and
/// assistant tool uses become content blocks.
pub(crate) fn anthropic_body(model: &str, request: &CompletionRequest) -> Value {
    let mut system = String::new();
    let mut messages: Vec<Value> = Vec::new();
    let mut pending_results: Vec<Value> = Vec::new();
    for message in &request.messages {
        if message.role == Role::System {
            system.push_str(&message.content);
            system.push('\n');
            continue;
        }
        if message.role == Role::Tool {
            pending_results.push(json!({
                "type": "tool_result",
                "tool_use_id": message.tool_call_id.clone().unwrap_or_default(),
                "content": message.content,
            }));
            continue;
        }
        if !pending_results.is_empty() {
            messages.push(json!({"role": "user", "content": std::mem::take(&mut pending_results)}));
        }
        if message.role == Role::Assistant && !message.tool_calls.is_empty() {
            let mut blocks = Vec::new();
            if !message.content.is_empty() {
                blocks.push(json!({"type": "text", "text": message.content}));
            }
            blocks.extend(message.tool_calls.iter().map(|call| {
                json!({
                    "type": "tool_use",
                    "id": call.id,
                    "name": call.name,
                    "input": call.arguments,
                })
            }));
            messages.push(json!({"role": "assistant", "content": blocks}));
        } else {
            messages.push(json!({
                "role": if message.role == Role::Assistant { "assistant" } else { "user" },
                "content": message.content,
            }));
        }
    }
    if !pending_results.is_empty() {
        messages.push(json!({"role": "user", "content": pending_results}));
    }
    let mut body = json!({
        "model": model,
        "max_tokens": request.max_tokens.unwrap_or(4096),
        "messages": messages,
        "system": system.trim_end(),
    });
    if let Some(temperature) = request.temperature {
        body["temperature"] = json!(temperature);
    }
    if let Some(effort) = request.reasoning_effort {
        body["output_config"] = json!({"effort": effort.wire_value()});
    }
    if !request.tools.is_empty() {
        body["tools"] = json!(
            request
                .tools
                .iter()
                .map(|tool| json!({
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": tool.parameters,
                }))
                .collect::<Vec<_>>()
        );
    }
    body
}

/// openai responses body: tool calls and results are typed input/output items.
pub(crate) fn responses_body(model: &str, request: &CompletionRequest) -> Value {
    let mut input: Vec<Value> = Vec::new();
    for message in &request.messages {
        match message.role {
            Role::System => continue,
            Role::Tool => input.push(json!({
                "type": "function_call_output",
                "call_id": message.tool_call_id.clone().unwrap_or_default(),
                "output": message.content,
            })),
            Role::Assistant if !message.tool_calls.is_empty() => {
                if !message.content.is_empty() {
                    input.push(json!({"role": "assistant", "content": message.content}));
                }
                input.extend(message.tool_calls.iter().map(|call| {
                    json!({
                        "type": "function_call",
                        "call_id": call.id,
                        "name": call.name,
                        "arguments": tool_arguments(call),
                    })
                }));
            }
            role => input.push(json!({"role": role.as_str(), "content": message.content})),
        }
    }
    let mut body = json!({
        "model": model,
        "instructions": request.messages.iter().filter(|m| m.role == Role::System).map(|m| m.content.as_str()).collect::<Vec<_>>().join("\n"),
        "input": input,
        "max_output_tokens": request.max_tokens.unwrap_or(4096),
    });
    if let Some(effort) = request.reasoning_effort {
        body["reasoning"] = json!({"effort": effort.wire_value()});
    }
    if !request.tools.is_empty() {
        body["tools"] = json!(
            request
                .tools
                .iter()
                .map(|tool| json!({
                    "type": "function",
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                }))
                .collect::<Vec<_>>()
        );
    }
    body
}

/// ollama native chat body: tool calls ride on assistant messages and tool
/// results use the tool role.
pub(crate) fn ollama_body(model: &str, request: &CompletionRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|message| {
            let mut value = json!({"role": message.role.as_str(), "content": message.content});
            if !message.tool_calls.is_empty() {
                value["tool_calls"] = json!(message
                    .tool_calls
                    .iter()
                    .map(|call| json!({"function": {"name": call.name, "arguments": call.arguments}}))
                    .collect::<Vec<_>>());
            }
            value
        })
        .collect();
    let mut body = json!({
        "model": model,
        "messages": messages,
        "stream": false,
        "options": {"num_predict": request.max_tokens.unwrap_or(4096)},
    });
    if let Some(effort) = request.reasoning_effort {
        body["think"] = json!(effort.wire_value());
    }
    if !request.tools.is_empty() {
        body["tools"] = json!(request
            .tools
            .iter()
            .map(|tool| json!({
                "type": "function",
                "function": {"name": tool.name, "description": tool.description, "parameters": tool.parameters},
            }))
            .collect::<Vec<_>>());
    }
    body
}

#[async_trait]
impl Transport for HttpTransport {
    async fn complete(
        &self,
        profile: &Profile,
        request: &CompletionRequest,
    ) -> Result<Completion, LlmError> {
        let model = request.model.as_deref().unwrap_or(&profile.model);
        let mut effective = request.clone();
        effective.max_tokens = Some(profile.effective_max_output_tokens(request.max_tokens));
        effective.reasoning_effort = profile.effective_reasoning_effort(request.reasoning_effort);
        match profile.provider {
            ProviderKind::Anthropic => {
                let response = self
                    .send(
                        profile,
                        "/v1/messages",
                        anthropic_body(model, &effective),
                        true,
                    )
                    .await?;
                decode_anthropic(response, model)
            }
            ProviderKind::Ollama => {
                let response = self
                    .send(profile, "/api/chat", ollama_body(model, &effective), false)
                    .await?;
                decode_ollama(response, model)
            }
            ProviderKind::OpenAiResponses => {
                let response = self
                    .send(
                        profile,
                        "/responses",
                        responses_body(model, &effective),
                        false,
                    )
                    .await?;
                decode_responses(response, model)
            }
            ProviderKind::OpenAi | ProviderKind::BedrockGateway => {
                let response = self
                    .send(
                        profile,
                        "/chat/completions",
                        openai_chat_body(model, &effective),
                        false,
                    )
                    .await?;
                decode_openai(response, model)
            }
        }
    }
}

fn decode_openai(response: Value, model: &str) -> Result<Completion, LlmError> {
    let choice = response
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .ok_or_else(|| LlmError::Decode("missing choices".into()))?;
    let message = choice
        .get("message")
        .ok_or_else(|| LlmError::Decode("missing message".into()))?;
    let content = message
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let calls = decode_tool_calls(message.get("tool_calls"), |call| {
        call.get("function")
            .filter(|function| function.is_object())
            .cloned()
    });
    let usage = response.get("usage").cloned().unwrap_or_default();
    Ok(Completion {
        content,
        tool_calls: calls,
        model: response
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(model)
            .to_owned(),
        usage: Usage {
            input_tokens: usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_read_tokens: usage
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_tokens: 0,
            turns: 1,
        },
        provider_response: response,
    })
}

/// decodes tool calls from either the chat-completions shape
/// (`function: {name, arguments: "<json>"}`) or a flat `{id, name, arguments}`.
fn decode_tool_calls(
    raw: Option<&Value>,
    function: impl Fn(&Value) -> Option<Value>,
) -> Vec<ToolCall> {
    raw.and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|call| {
                    let function = function(call)?;
                    let name = function.get("name")?.as_str()?.to_owned();
                    let arguments = match function.get("arguments") {
                        Some(Value::String(raw)) => {
                            serde_json::from_str(raw).unwrap_or_else(|_| json!({}))
                        }
                        Some(value) => value.clone(),
                        None => json!({}),
                    };
                    Some(ToolCall {
                        id: call
                            .get("id")
                            .or_else(|| call.get("call_id"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        name,
                        arguments,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn decode_anthropic(response: Value, model: &str) -> Result<Completion, LlmError> {
    let blocks = response
        .get("content")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let content = blocks
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|block| block.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    let calls = blocks
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|block| {
            Some(ToolCall {
                id: block.get("id")?.as_str()?.to_owned(),
                name: block.get("name")?.as_str()?.to_owned(),
                arguments: block.get("input").cloned().unwrap_or(json!({})),
            })
        })
        .collect();
    let usage = response.get("usage").cloned().unwrap_or_default();
    Ok(Completion {
        content,
        tool_calls: calls,
        model: response
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(model)
            .to_owned(),
        usage: Usage {
            input_tokens: usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_read_tokens: usage
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_tokens: usage
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            turns: 1,
        },
        provider_response: response,
    })
}

fn decode_ollama(response: Value, model: &str) -> Result<Completion, LlmError> {
    let content = response
        .pointer("/message/content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let calls = decode_tool_calls(response.pointer("/message/tool_calls"), |call| {
        call.get("function")
            .filter(|function| function.is_object())
            .cloned()
    });
    Ok(Completion {
        content,
        tool_calls: calls,
        model: response
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(model)
            .to_owned(),
        usage: Usage {
            input_tokens: response
                .get("prompt_eval_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: response
                .get("eval_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            turns: 1,
        },
        provider_response: response,
    })
}

fn decode_responses(response: Value, model: &str) -> Result<Completion, LlmError> {
    let mut content = String::new();
    let mut calls = Vec::new();
    if let Some(blocks) = response.get("output").and_then(Value::as_array) {
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("message") => {
                    for part in block
                        .get("content")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                    {
                        if let Some(text) = part.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            if !content.is_empty() {
                                content.push('\n');
                            }
                            content.push_str(text);
                        }
                    }
                }
                Some("function_call") => {
                    calls.extend(decode_tool_calls(Some(&json!([block])), |call| {
                        Some(json!({
                            "name": call.get("name").cloned().unwrap_or(Value::Null),
                            "arguments": call.get("arguments").cloned().unwrap_or(Value::Null),
                        }))
                    }))
                }
                _ => {}
            }
        }
    }
    if content.is_empty() {
        content = response
            .get("output_text")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
    }
    let usage = response.get("usage").cloned().unwrap_or_default();
    Ok(Completion {
        content,
        tool_calls: calls,
        model: response
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(model)
            .to_owned(),
        usage: Usage {
            input_tokens: usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_read_tokens: usage
                .pointer("/input_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_tokens: 0,
            turns: 1,
        },
        provider_response: response,
    })
}

/// offline transport: a fixed response per profile, optionally preceded by a
/// scripted sequence that multi-turn tool loops consume in order.
#[derive(Clone, Default)]
pub struct MockTransport {
    inner: Arc<parking_lot::Mutex<MockState>>,
}

#[derive(Default)]
struct MockState {
    requests: BTreeMap<String, Vec<CompletionRequest>>,
    responses: HashMap<String, Result<Completion, LlmError>>,
    scripts: BTreeMap<String, VecDeque<Result<Completion, LlmError>>>,
}

impl MockTransport {
    pub fn succeed(&self, profile_id: &str, body: &str, usage: Usage) {
        self.inner.lock().responses.insert(
            profile_id.into(),
            Ok(Completion {
                content: body.into(),
                tool_calls: Vec::new(),
                model: "mock model".into(),
                usage,
                provider_response: json!({"mock": true}),
            }),
        );
    }

    pub fn fail(&self, profile_id: &str, error: LlmError) {
        self.inner
            .lock()
            .responses
            .insert(profile_id.into(), Err(error));
    }

    /// queues responses that are returned once each, in order, before the
    /// profile's fixed response applies.
    pub fn script(&self, profile_id: &str, responses: Vec<Result<Completion, LlmError>>) {
        self.inner
            .lock()
            .scripts
            .entry(profile_id.into())
            .or_default()
            .extend(responses);
    }

    pub fn requests(&self, profile_id: &str) -> Vec<CompletionRequest> {
        self.inner
            .lock()
            .requests
            .get(profile_id)
            .cloned()
            .unwrap_or_default()
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn complete(
        &self,
        profile: &Profile,
        request: &CompletionRequest,
    ) -> Result<Completion, LlmError> {
        let mut state = self.inner.lock();
        state
            .requests
            .entry(profile.id.clone())
            .or_default()
            .push(request.clone());
        if let Some(script) = state.scripts.get_mut(&profile.id)
            && let Some(next) = script.pop_front()
        {
            return next;
        }
        state
            .responses
            .get(&profile.id)
            .cloned()
            .unwrap_or_else(|| {
                Err(LlmError::Configuration(format!(
                    "no mock response for {}",
                    profile.id
                )))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pool;

    #[test]
    fn the_wire_never_carries_the_range_used_to_measure_a_request() {
        let mut request = CompletionRequest::text(vec![
            Message::system("fixed\n\ntask: one\n\nrule"),
            Message::user("hello"),
        ]);
        request.tools = vec![ToolSpec {
            name: "bash".into(),
            description: "run one command".into(),
            parameters: serde_json::json!({"properties": {"command": {}}}),
            read_only: false,
        }];
        request.dynamic_span = Some((7, 15));
        for body in [
            openai_chat_body("m", &request),
            anthropic_body("m", &request),
            responses_body("m", &request),
            ollama_body("m", &request),
        ] {
            let text = body.to_string();
            assert!(!text.contains("dynamic_span"), "{text}");
            // the system message itself is sent whole.
            assert!(text.contains("fixed"), "{text}");
            assert!(text.contains("task: one"), "{text}");
            assert!(text.contains("rule"), "{text}");
        }
    }

    #[test]
    fn openai_tool_calls_and_cache_usage_decode() {
        let completion = decode_openai(json!({
            "model": "m", "choices": [{"message": {"content": "done", "tool_calls": [{
                "id": "1", "function": {"name": "record_fact", "arguments": "{\"fact\":true}"}
            }]}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 5, "prompt_tokens_details": {"cached_tokens": 12}}
        }), "fallback").unwrap();
        assert_eq!(completion.usage.total(), 25);
        assert_eq!(completion.usage.cache_read_tokens, 12);
        assert_eq!(completion.tool_calls[0].arguments, json!({"fact": true}));
    }

    #[test]
    fn anthropic_tool_use_and_cache_usage_decode() {
        let completion = decode_anthropic(json!({
            "model": "m", "content": [
                {"type": "text", "text": "found"},
                {"type": "tool_use", "id": "a", "name": "add_intent", "input": {"title": "test"}}
            ],
            "usage": {"input_tokens": 4, "output_tokens": 2, "cache_read_input_tokens": 3, "cache_creation_input_tokens": 1}
        }), "fallback").unwrap();
        assert_eq!(completion.content, "found");
        assert_eq!(completion.usage.cache_read_tokens, 3);
        assert_eq!(completion.tool_calls[0].name, "add_intent");
    }

    fn loop_request() -> CompletionRequest {
        let call = ToolCall {
            id: "call-1".into(),
            name: "record_fact".into(),
            arguments: json!({"facts": [{"summary": "local"}]}),
        };
        let mut request = CompletionRequest::text(vec![
            Message::system("system rules"),
            Message::user("intent"),
            Message {
                tool_calls: vec![call.clone()],
                ..Message::assistant("")
            },
            Message::tool("call-1", "record_fact", "{\"ids\":[\"fact-1\"]}"),
        ]);
        request.tools.push(ToolSpec {
            name: "record_fact".into(),
            description: "record a fact".into(),
            parameters: json!({"type": "object"}),
            read_only: false,
        });
        request
    }

    #[test]
    fn chat_completions_echoes_tool_calls_and_results() {
        let body = openai_chat_body("model", &loop_request());
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["name"],
            "record_fact"
        );
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["arguments"],
            "{\"facts\":[{\"summary\":\"local\"}]}"
        );
        assert_eq!(body["messages"][3]["role"], "tool");
        assert_eq!(body["messages"][3]["tool_call_id"], "call-1");
        assert_eq!(body["tools"][0]["function"]["name"], "record_fact");
        assert_eq!(body["tool_choice"], "auto");
    }

    #[test]
    fn anthropic_merges_tool_results_into_one_user_turn() {
        let mut request = loop_request();
        request
            .messages
            .push(Message::tool("call-2", "list_goals", "{}"));
        let body = anthropic_body("model", &request);
        assert_eq!(body["system"], "system rules");
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(
            body["messages"][1]["content"][0]["input"]["facts"][0]["summary"],
            "local"
        );
        assert_eq!(body["messages"][2]["role"], "user");
        assert_eq!(body["messages"][2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
    }

    #[test]
    fn responses_items_round_trip_through_decode() {
        let body = responses_body("model", &loop_request());
        assert_eq!(body["input"][1]["type"], "function_call");
        assert_eq!(body["input"][1]["call_id"], "call-1");
        assert_eq!(body["input"][2]["type"], "function_call_output");
        assert_eq!(body["tools"][0]["type"], "function");
        let completion = decode_responses(json!({
            "model": "m",
            "output": [
                {"type": "reasoning", "summary": []},
                {"type": "function_call", "call_id": "call-9", "name": "add_intent", "arguments": "{\"summary\":\"look\"}"},
                {"type": "message", "content": [{"type": "output_text", "text": "done"}]}
            ],
            "usage": {"input_tokens": 7, "output_tokens": 3}
        }), "fallback").unwrap();
        assert_eq!(completion.content, "done");
        assert_eq!(completion.tool_calls.len(), 1);
        assert_eq!(completion.tool_calls[0].id, "call-9");
        assert_eq!(completion.tool_calls[0].arguments["summary"], "look");
    }

    #[test]
    fn ollama_tool_calls_decode_from_native_message() {
        let body = ollama_body("model", &loop_request());
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["name"],
            "record_fact"
        );
        assert_eq!(body["messages"][3]["role"], "tool");
        let completion = decode_ollama(
            json!({
                "model": "m",
                "message": {"role": "assistant", "content": "", "tool_calls": [
                    {"function": {"name": "list_goals", "arguments": {"task_id": "t"}}}
                ]},
                "prompt_eval_count": 3,
                "eval_count": 1
            }),
            "fallback",
        )
        .unwrap();
        assert_eq!(completion.tool_calls[0].name, "list_goals");
        assert_eq!(completion.tool_calls[0].arguments["task_id"], "t");
    }

    #[tokio::test]
    async fn scripted_responses_are_consumed_in_order_then_the_fixed_one() {
        let transport = Arc::new(MockTransport::default());
        let usage = Usage {
            input_tokens: 1,
            output_tokens: 1,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            turns: 1,
        };
        transport.succeed("p", "final", usage);
        transport.script(
            "p",
            vec![Ok(Completion {
                content: "first".into(),
                tool_calls: Vec::new(),
                model: "mock model".into(),
                usage,
                provider_response: json!({"mock": true}),
            })],
        );
        let pool = Pool::new(transport.clone());
        pool.upsert(Profile::openai(
            "p",
            "test",
            "http://localhost/v1",
            "TEST_UNUSED",
        ));
        pool.set_chain("c", vec!["p".into()], false);
        let assignment = |_| Assignment {
            chain_id: "c".into(),
            task_id: None,
            intent_id: None,
            session_id: None,
            role: "worker".into(),
            rotate: false,
        };
        let request = CompletionRequest::text(vec![Message::user("local test")]);
        assert_eq!(
            pool.complete(&assignment(0), &request)
                .await
                .unwrap()
                .content,
            "first"
        );
        assert_eq!(
            pool.complete(&assignment(0), &request)
                .await
                .unwrap()
                .content,
            "final"
        );
        assert_eq!(
            pool.complete(&assignment(0), &request)
                .await
                .unwrap()
                .content,
            "final"
        );
    }

    #[test]
    fn inline_credentials_are_rejected() {
        assert!(SecretRef::parse("123-not-an-env-reference").is_err());
        assert_eq!(
            SecretRef::parse("env:LOCAL_TEST_KEY").unwrap(),
            SecretRef::Environment("LOCAL_TEST_KEY".into())
        );
    }

    #[tokio::test]
    async fn profile_max_output_tokens_sets_and_caps_wire_output_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = json!({
                    "id": "resp-1",
                    "model": "glm-5.4",
                    "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}],
                    "usage": {"input_tokens": 5, "output_tokens": 2}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let creds =
            Arc::new(CompositeCredentials::default().with_vault("profile.glm", "vault-secret-123"));
        let transport = HttpTransport::new(creds);
        let mut profile = Profile::ollama("glm", "glm-5.4", &format!("http://{addr}/v1"));
        profile.provider = ProviderKind::OpenAiResponses;
        profile.api_key_ref = Some(SecretRef::Vault("profile.glm".into()));
        profile.context_window = Some(128_000);
        profile.max_output_tokens = Some(16_384);

        // request without explicit max_tokens uses profile.max_output_tokens (16384).
        let req1 = CompletionRequest::text(vec![Message::user("hi")]);
        assert_eq!(
            transport.complete(&profile, &req1).await.unwrap().content,
            "ok"
        );

        // request asking for more than profile.max_output_tokens is capped to 16384.
        let mut req2 = CompletionRequest::text(vec![Message::user("hi")]);
        req2.max_tokens = Some(32_000);
        assert_eq!(
            transport.complete(&profile, &req2).await.unwrap().content,
            "ok"
        );

        let wires = captured.lock().unwrap();
        assert_eq!(wires.len(), 2);
        for wire in wires.iter() {
            assert!(
                wire.contains("authorization: Bearer vault-secret-123")
                    || wire.contains("Authorization: Bearer vault-secret-123"),
                "{wire}"
            );
            assert!(wire.contains("\"max_output_tokens\":16384"), "{wire}");
        }
    }

    #[test]
    fn reasoning_effort_parses_and_serializes_for_all_providers_and_levels() {
        for (raw, expected, wire) in [
            ("low", ReasoningEffort::Low, "low"),
            ("medium", ReasoningEffort::Medium, "medium"),
            ("high", ReasoningEffort::High, "high"),
            ("extra-high", ReasoningEffort::ExtraHigh, "xhigh"),
            ("xhigh", ReasoningEffort::ExtraHigh, "xhigh"),
            ("EXTRA_HIGH", ReasoningEffort::ExtraHigh, "xhigh"),
            ("max", ReasoningEffort::Max, "max"),
        ] {
            let parsed = ReasoningEffort::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.wire_value(), wire);
            let mut req = CompletionRequest::text(vec![Message::user("think")]);
            req.reasoning_effort = Some(parsed);

            let chat = openai_chat_body("m", &req);
            assert_eq!(chat["reasoning_effort"], wire);

            let resp = responses_body("m", &req);
            assert_eq!(resp["reasoning"]["effort"], wire);

            let anth = anthropic_body("m", &req);
            assert_eq!(anth["output_config"]["effort"], wire);

            let ollama = ollama_body("m", &req);
            assert_eq!(ollama["think"], wire);
        }
        assert!(ReasoningEffort::parse("ultra").is_err());

        // when unset, no reasoning/effort/think field is emitted.
        let bare = CompletionRequest::text(vec![Message::user("plain")]);
        assert!(
            openai_chat_body("m", &bare)
                .get("reasoning_effort")
                .is_none()
        );
        assert!(responses_body("m", &bare).get("reasoning").is_none());
        assert!(anthropic_body("m", &bare).get("output_config").is_none());
        assert!(ollama_body("m", &bare).get("think").is_none());
    }

    #[tokio::test]
    async fn profile_reasoning_effort_applies_and_request_override_wins() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = json!({
                    "id": "resp-effort",
                    "model": "glm-5.4",
                    "output": [{"type": "message", "content": [{"type": "output_text", "text": "ok"}]}],
                    "usage": {"input_tokens": 5, "output_tokens": 2}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let transport = HttpTransport::new(Arc::new(EnvironmentCredentials));
        let mut profile = Profile::ollama("glm", "glm-5.4", &format!("http://{addr}/v1"));
        profile.provider = ProviderKind::OpenAiResponses;
        profile.reasoning_effort = Some(ReasoningEffort::ExtraHigh);

        let default_req = CompletionRequest::text(vec![Message::user("hi")]);
        assert_eq!(
            transport
                .complete(&profile, &default_req)
                .await
                .unwrap()
                .content,
            "ok"
        );

        let mut override_req = CompletionRequest::text(vec![Message::user("hi")]);
        override_req.reasoning_effort = Some(ReasoningEffort::Max);
        assert_eq!(
            transport
                .complete(&profile, &override_req)
                .await
                .unwrap()
                .content,
            "ok"
        );

        let wires = captured.lock().unwrap();
        assert_eq!(wires.len(), 2);
        assert!(
            wires[0].contains("\"reasoning\":{\"effort\":\"xhigh\"}"),
            "{}",
            wires[0]
        );
        assert!(
            wires[1].contains("\"reasoning\":{\"effort\":\"max\"}"),
            "{}",
            wires[1]
        );
    }
}
