# Connect Cortex

Cortex runs *analyzers*: small programs that look something up, such as whether an IP address was reported for attacks. ARES can run one analyzer on an IP address of an incident.

**Result:** a *Run Cortex analyzer* button on every incident. ARES sends the IP address only, and the answer goes on the timeline. Cortex is free and needs no license.

Already running Cortex? Go to [step 2](#2-create-an-account-for-ares).

**Only an ARES admin can set this up.** Analysts who just use it: see the [analyst guide](analyst.md).

## 1. Start Cortex

StrangeBee's test stack contains both TheHive and Cortex. Follow steps 1 and 2 of the [TheHive guide](thehive.md); there is nothing extra to install.

Open **http://localhost:9001/cortex** and sign in as `admin` with the password `secret`. Change the password: the stack listens on all network interfaces.

The setup script already created a `demo` organization, its administrator `demo_admin`, and enabled several analyzers that need no API key.

> **Cortex controls Docker.** It starts each analyzer as a container, so this stack gives it access to the Docker socket. Anyone who takes over Cortex can take over the machine. Keep it inside your lab.

## 2. Create an account for ARES

1. As `admin`, open **Organizations → demo → Users → Add user**.
2. Enter the login `ares`, the name `ARES`, and the roles **read** and **analyze**.
3. On the new user's row, create an API key and reveal it. Copy it.

If you installed Cortex yourself, first create an organization and an `orgAdmin` user, then sign in as that user and enable an analyzer. The built-in `cortex` organization cannot run analyzers.

## 3. Choose an analyzer and find its ID

The analyzer must accept IP addresses. `DShield_lookup` does, and needs no API key.

ARES needs the analyzer's **ID**, which is not its name. List them with the key from step 2:

```sh
read -rs CORTEX_KEY    # paste the key, then press Enter; nothing is shown
curl -s -H "Authorization: Bearer $CORTEX_KEY" "http://127.0.0.1:9001/cortex/api/analyzer?range=all" \
  | jq -r '.[] | select(.dataTypeList | index("ip")) | "\(.id)  \(.name)"'
```

Each line shows an ID, then a name. Copy the ID in front of the one you want.

An empty list means that no enabled analyzer accepts IP addresses. Enable one as the organization administrator under **Organization → Analyzers**.

## 4. Enter it in ARES

As an ARES admin, open **Integrations → Security tools → Cortex → Set up**:

| Field | Value |
|---|---|
| Base URL | `http://127.0.0.1:9001/cortex` |
| API key | the key from step 2 |
| Analyzer ID | the ID from step 3 |

**Keep `/cortex` at the end** for this stack. A Cortex installed another way usually has nothing after the port.

Save, then select **Test**. The test only reads the analyzer's details and runs nothing.

## 5. Try it

Open an incident that has a public IP address. In the **Connectors** card, choose the address and select **Run Cortex analyzer**.

The first run is slow, because Cortex downloads the analyzer first. ARES waits 8 seconds and then records the job as still running. Look at the result in Cortex, or run it again.

## If it does not work

| Message | Cause |
|---|---|
| `connection failed` | Cortex is still starting, or the address is wrong |
| `HTTP 401` or `403` | Wrong key, or the user lacks the **analyze** role |
| `HTTP 404` | Wrong analyzer ID, a disabled analyzer, or `/cortex` missing from the base URL |
| Status `Failure` on the timeline | The analyzer itself failed. Open the job in Cortex to see why |
| `not an address of this incident's events` | ARES sends only addresses that appear in the incident |

**Official documentation:** [first start](https://docs.strangebee.com/cortex/user-guides/first-start/) · [API guide](https://docs.strangebee.com/cortex/api/api-guide/)
