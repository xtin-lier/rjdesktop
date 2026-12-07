use crate::types::{TokenUsage, WireProtocol};
use serde_json::Value;

/// Returns true if the upstream model string does not disclose the underlying model (01 §5, C1 §2).
pub fn is_upstream_model_undisclosed(model: Option<&str>) -> bool {
    match model.map(str::trim) {
        None | Some("") => true,
        Some(m) => m.eq_ignore_ascii_case("auto") || m.eq_ignore_ascii_case("default"),
    }
}

/// Extracts `model` and `usage` from a non-streaming JSON response.
pub fn extract_from_json_response(
    protocol: WireProtocol,
    body: &[u8],
) -> (Option<String>, Option<TokenUsage>) {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return (None, None);
    };
    let model = val
        .get("model")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let usage = extract_usage_from_value(protocol, &val);
    (model, usage)
}

/// Incrementally parses SSE lines/events to extract upstream `model` and `usage`.
#[derive(Debug, Default)]
pub struct SseStreamInspector {
    buffer: String,
    pub upstream_model: Option<String>,
    pub usage: Option<TokenUsage>,
    accumulated_input: u64,
    accumulated_output: u64,
    accumulated_cached: u64,
    saw_any_usage: bool,
}

impl SseStreamInspector {
    pub fn push_chunk(&mut self, protocol: WireProtocol, chunk: &[u8]) {
        let text = String::from_utf8_lossy(chunk);
        self.buffer.push_str(&text);

        while let Some(pos) = self.buffer.find('\n') {
            let line = self.buffer[..pos].trim_end_matches('\r').to_string();
            self.buffer.drain(..=pos);
            self.process_line(protocol, &line);
        }
    }

    pub fn finish(&mut self, protocol: WireProtocol) {
        if !self.buffer.is_empty() {
            let line = self.buffer.trim_end_matches('\r').to_string();
            self.buffer.clear();
            self.process_line(protocol, &line);
        }
    }

    fn process_line(&mut self, protocol: WireProtocol, line: &str) {
        let Some(data) = line.strip_prefix("data:") else {
            return;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };

        // Top-level or nested response/message model
        if self.upstream_model.is_none() {
            let model = val
                .get("model")
                .and_then(Value::as_str)
                .or_else(|| {
                    val.get("response")
                        .and_then(|r| r.get("model"))
                        .and_then(Value::as_str)
                })
                .or_else(|| {
                    val.get("message")
                        .and_then(|m| m.get("model"))
                        .and_then(Value::as_str)
                });
            if let Some(m) = model {
                self.upstream_model = Some(m.to_string());
            }
        }

        // Responses API puts usage under `response.usage` on `response.completed`.
        if let Some(u) = extract_usage_from_value(protocol, &val) {
            self.saw_any_usage = true;
            if protocol == WireProtocol::AnthropicMessages {
                // Anthropic emits message_start (input_tokens) and message_delta (output_tokens).
                self.accumulated_input = self.accumulated_input.max(u.input_tokens);
                self.accumulated_output = self.accumulated_output.max(u.output_tokens);
                self.accumulated_cached = self.accumulated_cached.max(u.cached_input_tokens);
                self.usage = Some(TokenUsage {
                    input_tokens: self.accumulated_input,
                    output_tokens: self.accumulated_output,
                    total_tokens: self.accumulated_input + self.accumulated_output,
                    cached_input_tokens: self.accumulated_cached,
                    is_estimated: false,
                    raw_usage: u.raw_usage,
                });
            } else {
                self.usage = Some(u);
            }
        } else if let Some(resp) = val.get("response") {
            if let Some(u) = extract_usage_from_value(protocol, resp) {
                self.saw_any_usage = true;
                self.usage = Some(u);
            }
        } else if let Some(msg) = val.get("message") {
            if let Some(u) = extract_usage_from_value(protocol, msg) {
                self.saw_any_usage = true;
                self.accumulated_input = self.accumulated_input.max(u.input_tokens);
                self.accumulated_output = self.accumulated_output.max(u.output_tokens);
                self.accumulated_cached = self.accumulated_cached.max(u.cached_input_tokens);
                self.usage = Some(TokenUsage {
                    input_tokens: self.accumulated_input,
                    output_tokens: self.accumulated_output,
                    total_tokens: self.accumulated_input + self.accumulated_output,
                    cached_input_tokens: self.accumulated_cached,
                    is_estimated: false,
                    raw_usage: u.raw_usage,
                });
            }
        }
    }
}

fn extract_usage_from_value(protocol: WireProtocol, val: &Value) -> Option<TokenUsage> {
    let usage = val.get("usage")?;
    if usage.is_null() {
        return None;
    }

    match protocol {
        WireProtocol::OpenAiChatCompletions => {
            let input = usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = usage
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let total = usage
                .get("total_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(input + output);
            let cached = usage
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(TokenUsage {
                input_tokens: input,
                output_tokens: output,
                total_tokens: total,
                cached_input_tokens: cached,
                is_estimated: false,
                raw_usage: Some(usage.clone()),
            })
        }
        WireProtocol::OpenAiResponses | WireProtocol::AnthropicMessages => {
            let input = usage
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let output = usage
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let total = usage
                .get("total_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(input + output);
            let cached = usage
                .get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
                .or_else(|| usage.get("cache_read_input_tokens").and_then(Value::as_u64))
                .unwrap_or(0);
            Some(TokenUsage {
                input_tokens: input,
                output_tokens: output,
                total_tokens: total,
                cached_input_tokens: cached,
                is_estimated: false,
                raw_usage: Some(usage.clone()),
            })
        }
        WireProtocol::GeminiV1Beta => None,
    }
}
