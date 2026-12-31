//! What each notification service expects. Addresses are fixed here, so no setting can point ARES
//! at another server. Errors are rebuilt from status codes: a URL can hold the token.

use std::time::Duration;

use serde_json::{Value, json};

use crate::config::Secret;

/// Outbound HTTP for notifications: never follows a redirect, because the URL holds a secret.
#[derive(Clone)]
pub struct Notify {
    http: reqwest::Client,
    /// Only tests replace this.
    pub telegram: String,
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
        })
    }
}

pub struct Failed {
    pub why: String,
    pub retry: bool,
    /// How long the service asked to wait.
    pub wait_secs: Option<i64>,
}

impl Failed {
    /// Trying again cannot help until an admin changes something.
    pub fn settings(why: impl Into<String>) -> Failed {
        Failed {
            why: why.into(),
            retry: false,
            wait_secs: None,
        }
    }
    fn later(why: impl Into<String>, wait_secs: Option<i64>) -> Failed {
        Failed {
            why: why.into(),
            retry: true,
            wait_secs,
        }
    }
}

/// Bot API `sendMessage`, without a parse mode: the text is shown as it is.
pub async fn telegram(n: &Notify, token: &Secret, chat: &str, text: &str) -> Result<(), Failed> {
    let url = format!("{}/bot{}/sendMessage", n.telegram, token.expose());
    let body =
        json!({ "chat_id": chat, "text": text, "link_preview_options": { "is_disabled": true } });
    let res = n.http.post(url).json(&body).send().await.map_err(|e| {
        let why = if e.is_timeout() {
            "Telegram: timeout"
        } else {
            "Telegram: connection failed"
        };
        Failed::later(why, None)
    })?;
    match res.status().as_u16() {
        200 => Ok(()),
        400 => Err(Failed::settings("Telegram: HTTP 400, check the chat ID")),
        s @ (401 | 404) => Err(Failed::settings(format!(
            "Telegram: HTTP {s}, check the bot token"
        ))),
        403 => Err(Failed::settings(
            "Telegram: HTTP 403, the bot may not write to this chat; open the chat and press Start",
        )),
        429 => {
            let b = res.json::<Value>().await.unwrap_or(Value::Null);
            let wait = b["parameters"]["retry_after"].as_i64();
            Err(Failed::later("Telegram: HTTP 429", wait))
        }
        s if s >= 500 => Err(Failed::later(format!("Telegram: HTTP {s}"), None)),
        s => Err(Failed::settings(format!("Telegram: HTTP {s}"))),
    }
}
