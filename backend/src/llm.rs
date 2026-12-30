//! One prompt to one language model: Claude through the Anthropic SDK, or any OpenAI-compatible
//! `/chat/completions` endpoint (OpenAI, DeepSeek, a local Ollama). It never tries a second provider.

use std::time::Duration;

use anthropic::types::beta::messages::{
    BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaMessageParam, BetaOutputConfig,
    BetaStopReason, MessageCreateParams,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::config::Secret;

pub const ANTHROPIC_URL: &str = "https://api.anthropic.com";
pub const OPENAI_URL: &str = "https://api.openai.com/v1";

/// Whole call including retries. Generous because a local model on a CPU is slow.
const CALL_TIMEOUT: Duration = Duration::from_secs(170);

/// Everything needed to call one model.
pub struct Target {
    /// None = the `.env` key, not a stored profile.
    pub profile_id: Option<Uuid>,
    pub name: String,
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub effort: Option<String>,
    pub key: Option<Secret>,
    pub instructions: Option<String>,
    /// When the profile was last edited, so a late result can't describe newer settings.
    pub version: Option<DateTime<Utc>>,
}

pub struct Answer {
    pub text: String,
    /// The model that answered, as the provider names it.
    pub model: String,
    /// The model hit its output limit, so the text ends early.
    pub truncated: bool,
}

/// Why a call failed, in words an admin can act on. Never holds a key or the provider's own text.
#[derive(Debug, PartialEq)]
pub struct Failure(pub String);

fn fail<T>(m: &str) -> Result<T, Failure> {
    Err(Failure(m.into()))
}

fn status_failure(code: u16) -> Failure {
    Failure(match code {
        300..=399 => "the provider answered with a redirect, which ARES does not follow".into(),
        401 | 403 => format!("the provider rejected the API key (HTTP {code})"),
        404 => "the model or base URL was not found (HTTP 404)".into(),
        400 | 422 => {
            format!(
                "the provider rejected the request (HTTP {code}); check the model, effort and API key"
            )
        }
        429 => "rate limited or out of quota (HTTP 429)".into(),
        _ => format!("the provider answered HTTP {code}"),
    })
}

/// Claude models that accept `fallbacks`: on a safety refusal Anthropic retries with another Claude
/// model. Only Anthropic's own API has it, so incident data still goes to one destination.
fn refusal_fallback(t: &Target) -> bool {
    t.base_url == ANTHROPIC_URL
        && [
            "claude-fable-5",
            "claude-opus-5",
            "claude-sonnet-5-5",
            "claude-sonnet-5-6",
        ]
        .iter()
        .any(|p| t.model.starts_with(p))
}

pub async fn ask(t: &Target, system: &str, prompt: String) -> Result<Answer, Failure> {
    let mut a = match t.provider.as_str() {
        "anthropic" => claude(t, system, prompt).await,
        _ => openai(t, system, prompt).await,
    }?;
    if a.text.is_empty() {
        return fail("the model returned no text");
    }
    // The provider writes this name and ARES stores it, so it is kept short and printable.
    a.model = a
        .model
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Ok(a)
}

async fn claude(t: &Target, system: &str, prompt: String) -> Result<Answer, Failure> {
    let Some(key) = &t.key else {
        return fail("no API key");
    };
    let client = anthropic::Client::builder()
        .api_key(key.expose())
        .base_url(&t.base_url)
        .max_redirects(0)
        .total_timeout(CALL_TIMEOUT)
        .build()
        .map_err(|_| Failure("the base URL or API key is not usable".into()))?;
    let mut params =
        MessageCreateParams::new(t.model.as_str(), [BetaMessageParam::user(prompt)], 16000)
            .system(system);
    if let Some(e) = &t.effort {
        let level = BetaEffortLevel::try_from(e.as_str())
            .map_err(|_| Failure("unknown effort level".into()))?;
        params = params.output_config(BetaOutputConfig::new().effort(level));
    }
    if refusal_fallback(t) {
        params = params
            .add_beta("server-side-fallback-2026-07-01")
            .fallbacks(BetaFallbacksParam::Default);
    }
    let message = client.beta().messages().create(params).await.map_err(|e| {
        tracing::warn!(error = %e, "AI request failed");
        match e.status() {
            Some(s) => status_failure(s.as_u16()),
            None if e.is_timeout() => Failure("the provider did not answer in time".into()),
            None => Failure("could not reach the provider or read its answer".into()),
        }
    })?;
    if matches!(message.stop_reason, Some(BetaStopReason::Refusal)) {
        return fail("the model declined this request");
    }
    // Blocks before a fallback marker came from the model that declined; keep only the answer after it.
    let start = message
        .content
        .iter()
        .rposition(|b| matches!(b, BetaContentBlock::Fallback(_)))
        .map_or(0, |i| i + 1);
    let text = message.content[start..]
        .iter()
        .filter_map(|b| match b {
            BetaContentBlock::Text(t) => Some(t.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Answer {
        text: text.trim().to_string(),
        model: message.model.to_string(),
        truncated: matches!(message.stop_reason, Some(BetaStopReason::MaxTokens)),
    })
}

#[derive(Deserialize)]
struct Completion {
    model: Option<String>,
    choices: Vec<Choice>,
}
#[derive(Deserialize)]
struct Choice {
    finish_reason: Option<String>,
    message: Reply,
}
#[derive(Deserialize)]
struct Reply {
    content: Option<String>,
    refusal: Option<String>,
}

async fn openai(t: &Target, system: &str, prompt: String) -> Result<Answer, Failure> {
    // No redirects: incident data goes to the address shown in ARES and nowhere else.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CALL_TIMEOUT)
        .user_agent("ares-soar")
        .build()
        .map_err(|_| Failure("could not start the HTTP client".into()))?;
    // No token limit: providers disagree on the field name (max_tokens or max_completion_tokens).
    let mut body = json!({
        "model": t.model,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": prompt },
        ],
        "stream": false,
    });
    if let Some(e) = &t.effort {
        body["reasoning_effort"] = json!(e);
    }
    let mut req = http
        .post(format!("{}/chat/completions", t.base_url))
        .json(&body);
    if let Some(k) = &t.key {
        req = req.bearer_auth(k.expose());
    }
    let net = |e: reqwest::Error| {
        tracing::warn!(error = %e, "AI request failed");
        Failure(
            if e.is_timeout() {
                "the provider did not answer in time"
            } else if e.is_decode() {
                "the answer was not in the OpenAI chat format"
            } else {
                "could not reach the provider"
            }
            .into(),
        )
    };
    let res = req.send().await.map_err(net)?;
    if !res.status().is_success() {
        tracing::warn!(status = %res.status(), "AI request failed");
        return Err(status_failure(res.status().as_u16()));
    }
    let done: Completion = res.json().await.map_err(net)?;
    let Some(c) = done.choices.into_iter().next() else {
        return fail("the model returned no text");
    };
    let stop = c.finish_reason.as_deref();
    if stop == Some("content_filter") || c.message.refusal.is_some_and(|r| !r.is_empty()) {
        return fail("the model declined this request");
    }
    Ok(Answer {
        text: c.message.content.unwrap_or_default().trim().to_string(),
        model: done.model.unwrap_or_else(|| t.model.clone()),
        truncated: stop == Some("length"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_fallback_only_on_supported_models_at_anthropic() {
        let t = |model: &str, url: &str| Target {
            profile_id: None,
            name: "t".into(),
            provider: "anthropic".into(),
            model: model.into(),
            base_url: url.into(),
            effort: None,
            key: None,
            instructions: None,
            version: None,
        };
        assert!(refusal_fallback(&t("claude-opus-5-6", ANTHROPIC_URL)));
        assert!(!refusal_fallback(&t("claude-haiku-5-5", ANTHROPIC_URL)));
        assert!(!refusal_fallback(&t(
            "claude-opus-5-6",
            "https://gw.example"
        )));
    }
}
