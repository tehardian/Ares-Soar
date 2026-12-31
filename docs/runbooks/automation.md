# Automatic incidents and playbooks

**English** · [Bahasa Indonesia](automation.id.md)

ARES can turn serious Wazuh alerts into incidents, start a playbook on them and tell you when it needs a decision, all without anyone watching the screen. **It never approves a block by itself.**

```mermaid
flowchart LR
    A[Wazuh alert] --> B[ARES opens<br/>an incident]
    B -- one minute later --> C[Your playbook runs]
    C -- block step --> D[Waits for approval]
    D --> E[Notification]
    E --> F[An admin decides in ARES]
```

Each part is optional. You can use automatic incidents without a playbook, and a playbook without notifications.

## Before you start

1. **Wazuh** delivers alerts to ARES: [Wazuh guide](wazuh.md).
2. For an automatic playbook: a playbook that is turned on, under **Playbooks**. Try it by hand on an incident first.
3. If it has a block step: the addresses it may block are on the **Target allowlist** in the **Response Center**. Otherwise the run stops there.
4. If it looks up IPs or asks the AI: the provider or model is set up.

## Turn it on

Only an admin can change these settings. Analysts can read them.

1. Open **Integrations** → **Automatic incidents**.
2. Choose the settings:

   | Setting | Start value | Meaning |
   |---|---|---|
   | Minimum severity | high | Less severe alerts stay in Live Monitoring only |
   | Group alerts within | 60 minutes | Alerts closer together than this join the same incident |
   | Most new incidents per hour | 20 | Protects you from a flood |

3. Read the line below them: how many incidents the last 24 hours would have given. If it is too many, raise the severity.
4. Optional: choose the **playbook** and the most automatic runs per day (30). The card lists its steps and which services will receive data without a click.
5. Press **Save and turn on**, or **Save** if it was already on. Wait for **Saved.** While it says *Not saved yet*, nothing has changed.

Only alerts that arrive after that are used.

## What ARES does with an alert

- **Same host and same source IP** as an open incident: the alert joins it. Without a source IP, the host and the Wazuh rule must match.
- **More severe** than the incident it joins: the incident's severity is raised, never lowered.
- **Incident marked false positive or benign, still open:** further alerts join it quietly. A more severe one opens a new incident.
- **Incident resolved or closed:** a new alert opens a new incident that names the earlier one.

## What the automatic playbook does

- It starts **one minute** after the incident opens, so the alerts that follow are included. At most once per incident.
- It runs only on incidents that ARES opened, not on those people create.
- If the block step uses a chosen IP, that is the source address of the alert that opened the incident. If the AI picks, it can only propose an address found in the incident.
- **Approval:** ARES is the requester, so any admin may approve, including the one who chose the playbook. The audit log records that case. If two people must always be involved, have a second admin approve.
- The block itself is still a **simulation**.

## Try it safely

1. Allow the source address of your test in the **Response Center**. Use a machine you own.
2. Fail an SSH login from it several times on a monitored host, until Wazuh reports a brute force.
3. Within seconds an incident appears with **ARES** as its creator. About a minute later the run appears under **Workflow Executions**.
4. When it is *waiting approval*, decide in the **Response Center**.
5. Check the incident's timeline and **Audit Logs**.

Private, lab and documentation addresses are never sent to the lookup providers, so with those the lookup step finishes without a result.

## If something does not happen

| What you see | Why |
|---|---|
| No incident | Automatic incidents are off, the alert is below the minimum severity, it joined an existing incident, or the hourly limit was reached (marked in Live Monitoring) |
| An incident, but no playbook | No playbook was saved, or it is less than a minute old. Otherwise the timeline gives the reason, for example that the daily limit was reached |
| The run is *stopped* | There was nothing to block: no source IP, not on the allowlist, already blocked, or the AI proposed nothing |
| The run *failed* | A step did not work, often a service that is not set up. An automatic run is not retried: fix the cause and start the playbook by hand |
| No notification | See the [notifications guide](../integrations/notifications.md) |

## Turn it off

- **Everything:** press **Turn off** on the card. New incidents stop at once and planned runs are skipped. Runs in progress continue; cancel them on the incident if needed.
- **Only the playbook:** choose *None: people start playbooks* and press **Save**.

Existing incidents and requests stay.
