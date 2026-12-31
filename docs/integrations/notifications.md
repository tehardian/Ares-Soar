# Notifications

**English** · [Bahasa Indonesia](notifications.id.md)

ARES can send a short message when something needs attention, for example a block that is waiting for approval. It can use **Telegram**, **Slack** and **Jira Cloud**, one or several at once.

Messages only go out. Replying to one, or closing a Jira issue, changes nothing in ARES: decisions are made there.

## What leaves ARES

By default: the incident number, its severity and what happened. The IP address and the incident title are sent only if an admin ticks **Include the IP address and incident title** for that channel. The service stores the messages, and everyone in the chat, channel or project can read them.

## Events you can choose

| Event | When it is sent |
|---|---|
| A block is waiting for approval | A new block request, from a person, the AI or a playbook |
| ARES opened an incident | A new automatic incident. Incidents people create are not sent |
| A playbook failed | A step failed or was cut off |
| Verification of a block failed | A block or its rollback did not pass the check |

## Set up Telegram

**1. Create a bot**
1. In Telegram, open a chat with [@BotFather](https://t.me/BotFather). Check the spelling: there are imitations.
2. Send `/newbot`, then choose a name and a username.
3. BotFather answers with a **token** such as `123456789:AAE...`. Treat it like a password: whoever has it controls the bot.

**2. Start the chat**

Open your new bot and press **Start**. A bot cannot write to you first. For a group, add the bot to the group instead and send `/start` there.

**3. Find the chat ID**

Open a terminal and run this. It asks for the token without showing it or saving it in the shell history:

```bash
read -rsp "Token: " T; echo; curl -s "https://api.telegram.org/bot$T/getUpdates" | grep -o '"chat":{"id":-\?[0-9]*'; unset T
```

The number after `"id":` is the chat ID. Group IDs start with a minus sign. If nothing appears, send the bot another message and run it again.

**4. Add it in ARES**
1. As an admin, open **Integrations** → **Outgoing notifications** → **Add channel**.
2. Fill in a name, the bot token and the chat ID, and choose the events.
3. Press **Save channel**, then **Test**. The message should arrive within a few seconds.

`ENCRYPTION_KEY` must be set in `.env`, because ARES stores the token encrypted.

## Set up Slack

1. Open [api.slack.com/apps](https://api.slack.com/apps) and choose **Create New App** → **From scratch**. Pick a name and your workspace. Some workspaces require an administrator's approval.
2. Open **Incoming Webhooks**, switch it on, and choose **Add New Webhook to Workspace**. Select the channel for the messages.
3. Copy the **webhook URL**, which starts with `https://hooks.slack.com/services/`. Treat it like a password: whoever has it can post to that channel.
4. In ARES: **Integrations** → **Outgoing notifications** → **Add channel**, service **Slack**. Paste the URL, choose the events, press **Save channel**, then **Test**.

A webhook always posts to the one Slack channel it was made for. For another, make another webhook and add it as a new channel in ARES.

## Set up Jira

ARES works with Jira **Cloud** (`<name>.atlassian.net`), not with a self-hosted Jira. It creates **one issue per incident**. Later events about the same incident become comments on that issue, and the issue number appears on the incident's timeline.

1. Choose the project and note its **key**, the short code before the issue numbers (`SOC` in `SOC-12`).
2. Use an account that can see the project, create issues and add comments. A separate account with access to this one project is safest, because the token can do everything the account can.
3. Signed in as that account, open [API tokens](https://id.atlassian.com/manage-profile/security/api-tokens), choose **Create API token** (the one without scopes) and copy it. Note its expiry date: ARES stops creating issues when it expires.
4. In ARES: **Integrations** → **Outgoing notifications** → **Add channel**, service **Jira**. Fill in the site, the account's email, the project key, the issue type and the token, then press **Save channel**.
5. Press **Test**. It checks the login, the project and the issue type **without creating an issue**.

The issue type must be written exactly as Jira shows it, in the language of the site, for example `Task`. If that type has required fields besides the summary, ARES cannot create the issue: choose another type or make the fields optional.

## How sending works

- A failed message is tried up to 5 times over about 30 minutes. Wrong settings are not tried again.
- Each channel sends at most 20 messages per hour unless you change it. After that, one message tells you how many were held back.
- An approval message is cancelled if the request was already decided. Messages older than 24 hours are not sent.
- After a crash in the middle of sending, a Telegram or Slack message may arrive twice. A Jira issue is never created twice: if Jira does not answer, the message is marked **Uncertain** and you check in Jira.
- A channel that does not work never stops incidents or playbooks. **Recent messages** shows what happened to each message.

## If it does not work

| Message | Cause |
|---|---|
| Telegram `HTTP 401` or `404` | The bot token is wrong or was revoked |
| Telegram `HTTP 400` | The chat ID is wrong, or nobody pressed **Start** yet |
| Telegram `HTTP 403` | The bot was blocked or removed from the group |
| Slack `HTTP 403`, `404` or `410` | The webhook was removed, posting is restricted, or the Slack channel was archived |
| Jira `HTTP 400` | The project or issue type is wrong, or the type has other required fields |
| Jira `HTTP 401` | The email or API token is wrong, or the token expired |
| Jira `HTTP 403` or `404` | The site or project is wrong, or the account has no access to it |
| `connection failed` or `timeout` | The ARES backend cannot reach the service: `api.telegram.org`, `hooks.slack.com` or your Jira site |

**Official documentation:** [Telegram Bot API](https://core.telegram.org/bots/api) · [Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/) · [Jira REST API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/)
