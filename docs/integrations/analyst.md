# TheHive, Cortex and Shuffle for analysts

**English** · [Bahasa Indonesia](analyst.id.md)

This page is for people who use these tools from ARES with an **Analyst** account. Setting them up is an admin's job: [TheHive](thehive.md), [Cortex](cortex.md), [Shuffle](shuffle.md).

## What each role can do

| | Read-only | Analyst | Admin |
|---|:---:|:---:|:---:|
| See on the incident timeline what was sent | ✓ | ✓ | ✓ |
| See whether a tool is configured (*Integrations*) | | ✓ | ✓ |
| Export an incident to TheHive | | ✓ | ✓ |
| Run the Cortex analyzer on an incident's IP | | ✓ | ✓ |
| Send an incident to Shuffle | | ✓ | ✓ |
| Start a playbook that has a Shuffle step | | ✓ | ✓ |
| Set or change the address, API key, analyzer or webhook | | | ✓ |
| Test the connection, or switch a tool off | | | ✓ |

An analyst never sees the API keys or the webhook address.

## Before you start

1. Open an incident and find the **Connectors** card. All three tools are there.
2. A grey button means that the tool is not configured or is switched off. Hold the pointer over it for the reason, and ask an admin.
3. The buttons are also grey on a **closed** incident.

**These buttons send data out of ARES.** They do not block or change anything. ARES records who pressed the button, on the timeline and in the audit log.

## TheHive: hand over an incident as a case

**Use it when** the incident needs follow-up by a team that works in TheHive.

1. Check the title, description and severity first. They are copied as they are now, and later changes are not sent.
2. Select **Export to TheHive**.
3. The timeline shows the case number. In TheHive, search for the tag `INC-<number>`.

**Sent:** title, description, severity and incident number. Events, comments and evidence files are not sent.

Each incident can be exported **once**. A second try shows `this incident was already exported to TheHive`.

## Cortex: check an IP address

**Use it when** you want another opinion on an address in the incident.

1. Choose the address in the list. It holds only addresses from this incident's events.
2. Select **Run Cortex analyzer**. This takes up to about 10 seconds.
3. Read the result on the timeline.

| Result | Meaning |
|---|---|
| `Success`, with values such as `(safe)`, `(suspicious)` or `(malicious)` | The analyzer's opinion. Treat it as a clue, not as proof |
| `Success` without values | It ran but gave no short result. Open the job in Cortex |
| `Waiting` or `InProgress` | It is still running. Look in Cortex, or run it again later |
| `Failure` | The analyzer failed. Tell an admin |

**Sent:** the IP address only. An admin chooses which analyzer runs.

## Shuffle: start a workflow

**Use it when** your team has a Shuffle workflow for incidents, such as sending a chat message. Ask an admin what the workflow does before you use it for the first time.

1. Select **Send to Shuffle**.
2. The timeline shows that it was sent, usually with an execution number.

**Sent:** the incident's ID, number, title, description, severity and status, and your username.

Every click starts the workflow **again**, so do not press it twice. ARES knows that the workflow started, not whether it finished.

A playbook can also contain a Shuffle step. Read the playbook's steps before you start it.

## Looking inside the tools

An ARES account does not work in TheHive, Cortex or Shuffle. If you need to see the case, job or execution itself, ask the admin of that tool for your own account. Do not use the account or API key that ARES uses.

## If it does not work

| Message | What to do |
|---|---|
| `connection failed` | The tool is down or unreachable. Tell an admin |
| `check the API key` | The key is wrong or has expired. Tell an admin |
| `not an address of this incident's events` | Choose an address from the list |
