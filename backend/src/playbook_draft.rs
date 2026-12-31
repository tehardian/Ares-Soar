//! AI playbook drafts: the active model turns an admin's description into steps for the editor.
//! Nothing is saved or started here; the admin checks the draft and saves it like any other.

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{len_in, one_of};
use crate::llm;
use crate::llm_profiles::record_health;
use crate::playbooks::{Step, check_steps};
use crate::proposals::unfence;
use crate::summary::ready_target;
use crate::users::model::Role;

const SYSTEM: &str = r#"You turn an administrator's description into a playbook for ARES, a security incident tool. A playbook is a list of steps carried out in order on one incident. A person checks your draft before it is saved.

These are the only steps:
- {"type":"enrich"}: looks up the incident's public IP addresses with threat-intel providers.
- {"type":"condition","field":"severity","at_least":"low|medium|high|critical"}: ends the playbook unless the incident is at least this severe.
- {"type":"condition","field":"verdict","at_least":"suspicious|malicious"}: ends the playbook unless an IP address is rated at least this bad. It needs an "enrich" step before it.
- {"type":"ai_summary"}: writes a summary of the incident; sends incident data to the AI model.
- {"type":"shuffle"}: sends the incident to a Shuffle workflow.
- {"type":"block_ip","target":"chosen|ai"}: asks for a simulated block of one IP address and waits for a second administrator. "chosen": the person who starts the playbook picks the address. "ai": the AI proposes it. Use "chosen" unless the description asks for the AI to pick.

Rules: 1 to 10 steps, at most one "block_ip". Put conditions before steps that send data out, and "block_ip" last unless told otherwise. Add only what the description asks for. There are no loops, branches, timers, triggers or other actions.

Answer with one JSON object and no other text, with exactly these fields:
- "name": a short name, at most 60 characters.
- "description": one sentence, at most 200 characters.
- "steps": the list. Leave it empty when no step fits the description.
- "note": plain text, at most 500 characters: what was asked for that these steps cannot do, or "" when nothing is missing."#;

/// Its own router: a model call can outlast the app-wide 15 s request timeout.
pub fn router() -> Router<AppState> {
    Router::new().route("/api/playbooks/draft", post(draft))
}

#[derive(Deserialize)]
struct Ask {
    request: String,
    /// Language of the name, description and note.
    lang: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    name: String,
    description: String,
    steps: Vec<Step>,
    note: String,
}

/// Checks a model answer with the rules of a playbook made by hand. The error never quotes the answer.
fn judge(text: &str) -> Result<Draft, &'static str> {
    let mut d: Draft = serde_json::from_str(unfence(text))
        .map_err(|_| "the model's answer was not in the required format")?;
    for (s, max) in [
        (&mut d.name, 80),
        (&mut d.description, 500),
        (&mut d.note, 1000),
    ] {
        *s = s.trim().to_string();
        if s.chars().count() > max || s.chars().any(|c| c.is_control() && c != '\n') {
            return Err("the model's answer was not in the required format");
        }
    }
    if d.steps.is_empty() {
        if d.note.is_empty() {
            return Err("the model gave neither steps nor a reason");
        }
    } else if check_steps(&d.steps).is_err() {
        return Err("the model's steps break the playbook rules");
    }
    Ok(d)
}

async fn draft(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<Ask>,
) -> Result<Json<Draft>, AppError> {
    caller.require(&[Role::Admin])?;
    len_in("request", &r.request, 1, 1000)?;
    let lang = r.lang.as_deref().unwrap_or("en");
    one_of("lang", lang, &["en", "id"])?;
    let target = ready_target(&st).await?;
    let system = format!(
        "{SYSTEM}\n\nWrite \"name\", \"description\" and \"note\" in {}.",
        if lang == "id" {
            "Indonesian"
        } else {
            "English"
        }
    );
    let mut meta = json!({
        "profile": target.name,
        "provider": target.provider,
        "model": target.model,
        "destination": target.base_url,
        "request": r.request.trim(),
    });
    let entry = |action, outcome, details| AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action,
        target_type: Some("playbook"),
        target_id: None,
        outcome,
        source_ip: Some(ip),
        details,
    };
    // Recorded before anything is sent: closing the page drops this request, and with it all that follows.
    audit::record(
        &st.db,
        entry("ai_playbook_requested", Outcome::Success, meta.clone()),
    )
    .await?;
    let result = llm::ask(&target, &system, r.request.trim().to_string()).await;
    if let Ok(a) = &result {
        meta["model"] = json!(a.model);
    }
    let done = async {
        record_health(&st, &target, result.as_ref().err()).await?;
        let failed = |why: &str| AppError::BadGateway(format!("AI analyst failed: {why}"));
        let answer = result.map_err(|llm::Failure(why)| failed(&why))?;
        if answer.truncated {
            return Err(failed("the model's answer was cut off"));
        }
        judge(&answer.text).map_err(failed)
    }
    .await;
    let outcome = match &done {
        Ok(d) => {
            meta["draft"] = json!(d);
            Outcome::Success
        }
        Err(e) => {
            meta["error"] = json!(e.public());
            Outcome::Failure
        }
    };
    audit::record(&st.db, entry("ai_playbook_drafted", outcome, meta)).await?;
    done.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn run(steps: Value, note: &str) -> Result<Draft, &'static str> {
        let a = json!({ "name": " n ", "description": "d", "steps": steps, "note": note });
        judge(&format!("```json\n{a}\n```"))
    }

    #[test]
    fn accepts_valid_steps_or_a_reason_and_nothing_else() {
        let block = json!({ "type": "block_ip", "target": "chosen" });
        let d = run(json!([{ "type": "enrich" }, block]), "").unwrap();
        assert_eq!((d.name.as_str(), d.steps.len()), ("n", 2));
        assert!(run(json!([]), "ARES cannot shut down servers").is_ok());
        for (steps, note) in [
            (json!([]), ""),
            (json!([block, block]), ""),
            (json!([{ "type": "run_command", "cmd": "id" }]), ""),
            (json!([{ "type": "block_ip", "target": "203.0.113.1" }]), ""),
            (
                json!([{ "type": "condition", "field": "severity", "at_least": "huge" }]),
                "",
            ),
            (json!(vec![json!({ "type": "enrich" }); 11]), ""),
            (json!([block]), "a\u{0}b"),
        ] {
            assert!(run(steps.clone(), note).is_err(), "{steps}");
        }
        assert!(judge("Here is your playbook").is_err());
    }
}
