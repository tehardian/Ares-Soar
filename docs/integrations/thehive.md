# Connect TheHive

TheHive is a case-management tool for security teams. ARES can export an incident to it as a case.

**Result:** an *Export to TheHive* button on every incident. Each incident can be exported once, and nothing comes back from TheHive.

Already running TheHive 5? Go to [step 3](#3-create-an-account-for-ares).

**Only an ARES admin can set this up.** Analysts who just use it: see the [analyst guide](analyst.md).

## 1. Before you start

- **Memory.** StrangeBee's test stack runs TheHive, Cortex and several helper services. Its limits add up to about 12 GB. On a small machine, stop other stacks first.
- **Tools.** Docker Engine 23.0.15 or later, Compose 2.20.2 or later, `git` and `jq`.
- **License.** A new TheHive has a 14-day trial and then becomes read-only, which stops exports. The Community license is free for non-commercial use, but you have to [request it](https://docs.strangebee.com/thehive/installation/licenses/request-a-community-license/).
- **Lab only.** This stack is for testing. For production, follow [the official guide](https://docs.strangebee.com/thehive/installation/docker/).

## 2. Start TheHive

Run this outside the ARES folder:

```sh
git clone https://github.com/StrangeBeeCorp/docker.git strangebee
cd strangebee/testing
bash ./scripts/init.sh
docker compose up -d thehive cortex
```

`init.sh` asks for a server name; `localhost` is fine. It creates the settings, starts the databases and prints the default accounts at the end.

The last command leaves out the stack's Nginx, which uses port 443. The Wazuh dashboard often uses the same port, and ARES does not need Nginx.

Open **http://localhost:9000/thehive** and sign in as `admin@thehive.local` with the password `secret`. Change the password: the stack listens on all network interfaces.

## 3. Create an account for ARES

1. As the TheHive admin, open **Organizations**. Use the `demo` organization that `init.sh` created, or add your own. The built-in `admin` organization cannot hold cases.
2. Open the organization and add a user:

   | Field | Value |
   |---|---|
   | Type | **Service** (API only, and does not use up a license seat) |
   | Login | `ares@thehive.local` |
   | Name | `ARES` |
   | Profile | **analyst** |

3. Open the new user and select **Create** next to the API key. Copy the key.

## 4. Enter it in ARES

As an ARES admin, open **Integrations → Security tools → TheHive → Set up**:

| Field | Value |
|---|---|
| Base URL | `http://127.0.0.1:9000/thehive` |
| API key | the key from step 3 |

**Keep `/thehive` at the end** for this stack. A TheHive installed another way may not use it: copy what your browser shows before `/login`.

Save, then select **Test**. The test only reads the account's name.

## 5. Try it

Open an incident, find the **Connectors** card and select **Export to TheHive**. The timeline shows the case number, and the case appears in TheHive with the tags `ares` and `INC-<number>`.

## If it does not work

| Message | Cause |
|---|---|
| `connection failed` | TheHive is still starting, or the address is wrong. Check `docker compose ps`. An `https://` address with a self-signed certificate also fails: use port 9000 |
| `HTTP 401` or `403` | Wrong key, a locked user, a profile that cannot create cases, or an expired license |
| `HTTP 404` or `unexpected response` | `/thehive` is missing from the base URL, or should not be there |
| `this incident was already exported` | Each incident is exported once |

**Official documentation:** [test stack](https://docs.strangebee.com/resources/docker-demo/) · [user accounts](https://docs.strangebee.com/thehive/user-guides/organization/configure-organization/manage-user-accounts/create-a-user-account/) · [licenses](https://docs.strangebee.com/thehive/installation/licenses/about-licenses/)
