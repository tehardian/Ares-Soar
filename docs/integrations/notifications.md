# Notifications

ARES can send a short message when something needs attention, for example a block that is waiting for approval. Available now: **Telegram**. Slack and Jira are planned.

Messages only go out. Replying to one approves nothing: decisions are made in ARES.

## What leaves ARES

By default: the incident number, its severity and what happened. The IP address and the incident title are sent only if an admin ticks **Include the IP address and incident title** for that channel. Telegram stores the messages, and everyone in the chat can read them.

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

## How sending works

- A failed message is tried up to 5 times over about 30 minutes. A wrong token or chat ID is not tried again.
- Each channel sends at most 20 messages per hour unless you change it. After that, one message tells you how many were held back.
- An approval message is cancelled if the request was already decided. Messages older than 24 hours are not sent.
- After a crash in the middle of sending, a message may arrive twice.
- A channel that does not work never stops incidents or playbooks. **Recent messages** shows what happened to each message.

## If it does not work

| Message | Cause |
|---|---|
| `HTTP 401` or `404` | The bot token is wrong or was revoked |
| `HTTP 400` | The chat ID is wrong, or nobody pressed **Start** yet |
| `HTTP 403` | The bot was blocked or removed from the group |
| `connection failed` or `timeout` | The ARES backend cannot reach `api.telegram.org` |

**Official documentation:** [Telegram Bot API](https://core.telegram.org/bots/api)
