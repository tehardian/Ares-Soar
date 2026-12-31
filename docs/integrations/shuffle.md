# Connect Shuffle

Shuffle is an automation tool in which you draw a workflow from blocks, for example "send a chat message, then open a ticket". ARES can start one of your workflows and hand it an incident.

**Result:** a *Send to Shuffle* button on every incident, and a Shuffle step for playbooks.

Already running Shuffle, or using its cloud version? Go to [step 3](#3-create-a-workflow-with-a-webhook).

**Only an ARES admin can set this up.** Analysts who just use it: see the [analyst guide](analyst.md).

## 1. Before you start

- **Memory.** At least 4 GB free.
- **Port 9200.** Shuffle's database and the Wazuh indexer both use it. If Wazuh runs on the same machine, change Shuffle's port in step 2.

## 2. Start Shuffle

Run this outside the ARES folder:

```sh
git clone https://github.com/Shuffle/Shuffle shuffle
cd shuffle
mkdir -p shuffle-database
sudo chown -R 1000:1000 shuffle-database
sudo sysctl -w vm.max_map_count=262144
```

Only if Wazuh runs on this machine, move Shuffle's database to another port:

```sh
sed -i 's/- 9200:9200/- 127.0.0.1:9201:9200/' docker-compose.yml
```

Then start it:

```sh
docker compose up -d
```

Shuffle's own guide also turns off swap with `sudo swapoff -a`. That affects the whole machine, so skip it if other programs depend on swap.

Open **http://localhost:3001**. On the first visit you create the admin account; there is no default password.

## 3. Create a workflow with a webhook

A webhook is a web address that starts the workflow when something is sent to it.

1. Open **Workflows** and create one, for example `ARES incident`.
2. Drag the **Webhook** trigger onto the canvas. It connects to the starting block.
3. Select the webhook and press **Start**. A stopped webhook refuses everything.
4. Copy the **Webhook URI**.
5. Leave its authentication field empty. ARES cannot send extra headers.
6. Save the workflow.

## 4. Enter it in ARES

As an ARES admin, open **Integrations → Security tools → Shuffle → Set up** and paste the URI as the **Webhook URL**. For Shuffle on the same machine it should look like this:

```
http://localhost:3001/api/v1/hooks/webhook_<id>
```

If it starts with `https://localhost:3443`, change that part to `http://localhost:3001`. ARES does not accept Shuffle's self-signed certificate.

**Treat this address like a password:** anyone who has it can start the workflow.

Save, then select **Test**. The test really starts the workflow once, with a test message and no incident data.

## 5. Use the data in your workflow

ARES sends this for an incident:

```json
{
  "source": "ares",
  "incident": {
    "id": "0193f2aa-…",
    "number": 24,
    "title": "Multiple failed logins followed by a success",
    "severity": "critical",
    "status": "investigating",
    "description": "…"
  },
  "sent_by": "analyst1"
}
```

In a Shuffle block, use `$exec` to read it, for example `$exec.incident.title` or `$exec.incident.severity`.

The test message is different: `{"source": "ares", "test": true, "message": "ARES connection test"}`. Add a condition on `$exec.test` if a test must not trigger the rest of the workflow.

## 6. Try it

Open an incident and select **Send to Shuffle** in the **Connectors** card. The timeline shows an execution number, and the run appears in Shuffle's workflow. To send incidents during a playbook, add the Shuffle step to it.

ARES records that the workflow was started, not whether it succeeded. **Do not use it to block or isolate machines:** that would bypass the approval and verification in ARES.

## If it does not work

| Message | Cause |
|---|---|
| `port is already allocated` when starting Shuffle | Another program uses 9200, often the Wazuh indexer. See step 2 |
| `connection failed` | Shuffle is still starting, or the address uses `https` with a self-signed certificate |
| `HTTP 400` | The webhook is stopped or not connected to a workflow |
| `HTTP 401` or `403` | The address is incomplete, or the webhook requires a header |

**Official documentation:** [installation](https://github.com/Shuffle/Shuffle/blob/main/.github/install-guide.md) · [triggers](https://shuffler.io/docs/triggers)
