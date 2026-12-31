//! What each notification service expects. Addresses are fixed here, so no setting can point ARES
//! at another server. Errors are rebuilt from status codes: a URL can hold the secret.

use std::time::Duration;

use reqwest::RequestBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::Secret;

/// Start of every Slack webhook URL.
pub const SLACK: &str = "https://hooks.slack.com";

/// Outbound HTTP for notifications: never follows a redirect, because requests hold a secret.
#[derive(Clone)]
pub struct Notify {
    http: reqwest::Client,
    /// Only tests replace these addresses.
    pub telegram: String,
    pub slack: String,
    /// None: the site named in the settings.
    pub jira: Option<String>,
}

impl Notify {
    pub fn new() -> reqwest::Result<Notify> {
        Ok(Notify {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .user_agent("ares-soar")
                .build()?,
            telegram: "https://api.telegram.org".into(),
            slack: SLACK.into(),
            jira: None,
        })
    }
}

pub struct Failed {
    pub why: String,
    pub retry: bool,
    /// How long the service asked to wait.
    pub wait_secs: Option<i64>,
    /// The request may have been carried out all the same.
    pub uncertain: bool,
}

impl Failed {
    /// Trying again cannot help until an admin changes something.
    pub fn settings(why: impl Into<String>) -> Failed {
        Failed {
            why: why.into(),
            retry: false,
            wait_secs: None,
            uncertain: false,
        }
    }
}

struct Answer {
    status: u16,
    wait_secs: Option<i64>,
    body: Value,
}

async fn call(service: &str, req: RequestBuilder) -> Result<Answer, Failed> {
    let res = req.send().await.map_err(|e| Failed {
        why: if e.is_timeout() {
            format!("{service}: timeout")
        } else {
            format!("{service}: connection failed")
        },
        retry: true,
        wait_secs: None,
        uncertain: !e.is_connect(),
    })?;
    let header = res.headers().get("retry-after");
    Ok(Answer {
        status: res.status().as_u16(),
        wait_secs: header
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok()),
        body: res.json().await.unwrap_or(Value::Null),
    })
}

/// A refusal; `hint` says what to check for this status.
fn refused(service: &str, a: &Answer, hint: Option<&str>) -> Failed {
    let hint = hint.map(|h| format!(", {h}")).unwrap_or_default();
    Failed {
        why: format!("{service}: HTTP {}{hint}", a.status),
        retry: a.status == 429 || a.status >= 500,
        wait_secs: a.wait_secs,
        // 503 means "not now"; other server errors can come after the work was done.
        uncertain: a.status >= 500 && a.status != 503,
    }
}

/// Bot API `sendMessage`, without a parse mode: the text is shown as it is.
pub async fn telegram(n: &Notify, token: &Secret, chat: &str, text: &str) -> Result<(), Failed> {
    let url = format!("{}/bot{}/sendMessage", n.telegram, token.expose());
    let body =
        json!({ "chat_id": chat, "text": text, "link_preview_options": { "is_disabled": true } });
    let mut a = call("Telegram", n.http.post(url).json(&body)).await?;
    if a.status == 200 {
        return Ok(());
    }
    a.wait_secs = a.body["parameters"]["retry_after"].as_i64().or(a.wait_secs);
    let hint = match a.status {
        400 => Some("check the chat ID"),
        401 | 404 => Some("check the bot token"),
        403 => Some("the bot may not write to this chat; open the chat and press Start"),
        _ => None,
    };
    Err(refused("Telegram", &a, hint))
}

/// Incoming webhook. `&`, `<` and `>` are the characters Slack gives a meaning.
pub async fn slack(n: &Notify, webhook: &Secret, text: &str) -> Result<(), Failed> {
    let path = webhook
        .expose()
        .strip_prefix(SLACK)
        .ok_or_else(|| Failed::settings("Slack: check the webhook URL"))?;
    let text = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let req = n
        .http
        .post(format!("{}{path}", n.slack))
        .json(&json!({ "text": text }));
    let a = call("Slack", req).await?;
    let hint = match a.status {
        200 => return Ok(()),
        400 | 403 | 404 | 410 => Some("check the webhook URL and its channel"),
        _ => None,
    };
    Err(refused("Slack", &a, hint))
}

#[derive(Serialize, Deserialize, Default)]
pub struct Jira {
    /// `example` for https://example.atlassian.net.
    pub site: String,
    pub email: String,
    pub project: String,
    pub issue_type: String,
}

impl Jira {
    fn url(&self, n: &Notify, path: &str) -> String {
        match &n.jira {
            Some(base) => format!("{base}/rest/api/3/{path}"),
            None => format!("https://{}.atlassian.net/rest/api/3/{path}", self.site),
        }
    }

    async fn call(&self, token: &Secret, req: RequestBuilder) -> Result<Answer, Failed> {
        call(
            "Jira",
            req.basic_auth(&self.email, Some(token.expose()))
                .header("accept", "application/json"),
        )
        .await
    }

    fn refused(a: &Answer) -> Failed {
        let hint = match a.status {
            400 => Some("check the project, the issue type and its required fields"),
            401 => Some("check the email and API token"),
            403 => Some("this account may not do that in the project"),
            404 => Some("check the site, the project and the account's access"),
            _ => None,
        };
        refused("Jira", a, hint)
    }

    /// Creates an issue and returns its key.
    pub async fn create(&self, n: &Notify, token: &Secret, text: &str) -> Result<String, Failed> {
        let summary: Vec<&str> = text.lines().take(2).collect();
        let body = json!({ "fields": {
            "project": { "key": self.project },
            "issuetype": { "name": self.issue_type },
            "summary": summary.join(", "),
            "description": document(text),
        }});
        let req = n.http.post(self.url(n, "issue")).json(&body);
        let a = self.call(token, req).await?;
        match (a.status, a.body["key"].as_str()) {
            (201, Some(key)) if issue_key(key) => Ok(key.into()),
            (200..300, _) => Err(Failed {
                why: "Jira: unexpected response".into(),
                retry: true,
                wait_secs: None,
                uncertain: true,
            }),
            _ => Err(Self::refused(&a)),
        }
    }

    pub async fn comment(
        &self,
        n: &Notify,
        token: &Secret,
        key: &str,
        text: &str,
    ) -> Result<(), Failed> {
        let req = n
            .http
            .post(self.url(n, &format!("issue/{key}/comment")))
            .json(&json!({ "body": document(text) }));
        let a = self.call(token, req).await?;
        match a.status {
            201 => Ok(()),
            404 => Err(refused(
                "Jira",
                &a,
                Some("the issue was deleted or this account cannot see it"),
            )),
            _ => Err(Self::refused(&a)),
        }
    }

    /// Reads the project: proves the login, the project and the issue type without creating anything.
    pub async fn check(&self, n: &Notify, token: &Secret) -> Result<(), Failed> {
        let req = n
            .http
            .get(self.url(n, &format!("project/{}", self.project)));
        let a = self.call(token, req).await?;
        if a.status != 200 {
            return Err(Self::refused(&a));
        }
        let types = a.body["issueTypes"].as_array();
        let known = types.is_some_and(|t| {
            t.iter()
                .any(|t| t["name"] == self.issue_type.as_str() && t["subtask"] != true)
        });
        if known {
            Ok(())
        } else {
            Err(Failed::settings(
                "Jira: this project has no such issue type; use the exact name shown in Jira",
            ))
        }
    }
}

/// It becomes part of a later request's path.
fn issue_key(k: &str) -> bool {
    k.len() <= 64
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Atlassian Document Format, one paragraph per line; plain text nodes carry no markup.
fn document(text: &str) -> Value {
    let lines: Vec<Value> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| json!({ "type": "paragraph", "content": [{ "type": "text", "text": l }] }))
        .collect();
    json!({ "type": "doc", "version": 1, "content": lines })
}
