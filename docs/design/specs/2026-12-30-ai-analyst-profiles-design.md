# AI Analyst Profiles (LLM settings inside ARES): Design

Date: 2026-12-30. The owner picked approach B. The model is the "LLM" page in the owner's reference screenshots.

## Intent
Admins choose which language model writes incident summaries from the AI Security Analyst page, instead of editing `.env` and restarting. Because a summary sends incident data out of ARES, everyone can see where it goes.

## Approaches considered
- **A. Claude only.** Least code, but no local model, so incident data always leaves the lab.
- **B. Claude plus any OpenAI-compatible endpoint (chosen).** Covers OpenAI, DeepSeek and a local Ollama with one extra request format.
- **`.env` only (today).** One provider, and every change needs a restart.

## Decisions
- **Profile:** name, provider (`anthropic` or `openai`), model, optional base URL, optional effort, optional API key, optional extra instructions. Default base URLs are `https://api.anthropic.com` and `https://api.openai.com/v1`.
- **Active profile:** at most one, enforced by the database. A change applies to the next summary, with no restart. With no active profile, `ANTHROPIC_API_KEY` from `.env` is used as before. With neither, the analyst reports `not_configured`.
- **No failover between providers.** If the active profile fails or its key is unreadable, the summary fails with a reason. ARES never falls back to `.env` or another profile. Anthropic's own refusal fallback (another Claude model, same destination) stays on for models that support it.
- **Keys:** encrypted with `ENCRYPTION_KEY`, bound to the profile, never returned; only the last four characters are shown. Without `ENCRYPTION_KEY`, keys are refused (503), but a keyless profile such as Ollama still works. Changing the provider or base URL needs the key entered again, so a stored key cannot be redirected to another host.
- **Destination:** the base URL is shown on the page and stored in the summary's metadata and audit row. HTTP redirects are not followed.
- **Prompt:** the built-in safety prompt is fixed in code. Extra instructions (at most 2000 characters) are added after it.
- **Health:** result of the last summary or Test, cleared when the profile is edited. Test sends one fixed sentence, never incident data.
- **Access and audit:** settings are admin-only. Create, update, activate, delete, test and failed summaries are audited, without key values.

## Not in scope
Pools, retry settings, an agents page, streaming, and cost figures.
