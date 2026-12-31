# Outgoing Notifications: Design

Date: 2026-12-31. Status: approved 2026-12-31. Managed like the AI model profiles: any number of named channels, several can be on at once.

## Intent
A block request can wait for hours because it is visible only inside ARES. ARES should tell people about it where they already look: Telegram, Slack or Jira. An admin chooses the channels and what each one receives, in the UI and not in `.env`.

## Goals and non-goals
- Goal: any combination of the three channels, set up, tested and switched off from the Integrations page.
- Goal: a channel that is down never delays or breaks an incident, a playbook or a decision.
- Not included: anything coming back in. Replies, buttons and closed tickets change nothing in ARES; decisions are made in ARES only.
- Not included: email, per-user preferences, quiet hours, custom message templates, self-hosted Jira.

## Approaches
| Option | Consequence |
|---|---|
| **A. ARES sends directly (recommended)** | One place to configure, keys encrypted like the others, works without other services. Each channel is code in ARES. |
| B. Through Shuffle | Many more apps, but Shuffle must always run and the flow is configured there, not in ARES. |
| C. One generic webhook | Least code, but Telegram and Jira need a translator in between. |

## Channels
| Channel | The admin enters | Sent to |
|---|---|---|
| Telegram | bot token, chat ID | `https://api.telegram.org`, method `sendMessage` |
| Slack | incoming webhook URL | `https://hooks.slack.com` only |
| Jira Cloud | site, account email, API token, project key, issue type | `https://<site>.atlassian.net`, REST API v3 |

- The token, webhook URL and API token are encrypted with `ENCRYPTION_KEY`, never shown again and never logged. The Telegram token and the Slack secret are part of the URL, so errors are rebuilt from status codes, as for Shuffle.
- Hosts are fixed as above, HTTPS only, redirects not followed. A setting cannot point ARES at another server.
- Without `ENCRYPTION_KEY` the cards say why nothing can be saved. A channel that is not set up reports `not_configured`.
- **Test** sends one clearly marked test message. For Jira it checks the login, the project and the issue type without creating an issue.

## What is sent where
Checkboxes on each channel. Defaults when adding one:

| Event | Telegram | Slack | Jira |
|---|:-:|:-:|:-:|
| A block is waiting for approval (requested by anyone) | on | on | off |
| ARES opened an incident | off | on | on |
| A playbook failed or was interrupted | on | on | off |
| Verification of a block or rollback failed | on | on | off |

**Jira:** one issue per incident. The first event creates it; later ticked events are added as comments. The issue key goes on the incident's timeline.

## Message
Short, in the language chosen on the page (English or Indonesian):

> ARES: waiting for approval
> INC-9, severity high
> Block an IP (simulation)
> Decide in ARES, Response Center.

- **Left out by default:** IP addresses and incident titles, because they leave the lab. "Include IP and title" is a switch per channel, off by default, with the destination named next to it.
- Titles can contain text written by an attacker. Messages are plain text: no Telegram parse mode, Slack control characters escaped, no mentions, length limited.
- A simulated block is always called a simulation.

## Delivery
1. The event and its queued messages are written **in the same transaction**, so none is lost or sent for something that was undone. Each event is queued once per channel.
2. One worker sends them. A failure affects only its own channel.
3. **Retry:** connection errors, HTTP 429 and 5xx are tried up to 5 times over about 30 minutes, respecting the service's requested wait. Other 4xx errors are not retried, because the settings are wrong.
4. **Uncertain result:** after a timeout or restart in the middle of a send, Telegram and Slack are tried again, so a duplicate message is possible. A Jira creation is not repeated and is shown as "unknown", because a duplicate ticket is worse.
5. **Out of date:** an approval message is dropped if the request was decided before it was sent. Anything older than 24 hours is dropped.
6. **Flood limit:** 20 messages per channel per hour (1 to 100). Messages over the limit are not sent; when the hour is over, one message says how many were held back.
7. Switching a channel off drops its queue.

## Access and records
- Only admins see and change the settings. Every change and test is audited, without secrets.
- Each card shows the last success and the last error. A list shows the last 50 messages with event, channel, status and time.
- Notifications can approve, run or change nothing. No HTTP route accepts messages from these services.

## Changes
- Migration: `notification_channels` (settings, encrypted secret, events, health) and `notifications` (queue and history, unique per event and channel).
- Backend: `notifications.rs` with settings routes, queueing and worker; `notify_senders.rs` with the three senders. One queueing call where an incident is opened automatically, a block is requested, a playbook ends and a verification fails.
- UI: a "Notifications" section on Integrations with three cards, the event table and the list of recent messages.
- Docs: `docs/integrations/notifications.md` (creating the bot and finding the chat ID, the Slack webhook, the Jira token) and the README.

## Tests
Against a local fake server: request format per channel; secrets absent from responses, logs, audit and errors; other hosts and plain HTTP refused; redirects not followed; one message per event; rollback of the event queues nothing; retry, 429, no retry on 4xx; restart during a send; Jira comment instead of a second issue; dropped approval message; hourly limit; IP and title absent by default; hostile titles; a channel that is down leaves the playbook working; roles; `not_configured`.

## Build order
1. Queue, worker, Telegram and its card. 2. Slack. 3. Jira. Each step is tested, shown and merged separately, and ends with a real message in the lab.
