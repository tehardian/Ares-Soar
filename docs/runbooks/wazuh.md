# Runbook: connect Wazuh to ARES

Wazuh pushes each alert at or above a chosen rule level to ARES. ARES stores it as an event with `source = wazuh` and shows it in Live Monitoring. Nothing in this flow blocks, isolates or changes any host.

## 1. Token on the ARES side
**In the UI:** an admin opens Integrations → Wazuh → **Create token**. ARES shows the finished `ossec.conf` block once and keeps only a hash of the token. No restart is needed. A new token replaces the old one at once.

**Or in `.env`** (used only while no token was created in the UI):
```
openssl rand -hex 32
```
Put the value in ARES's `.env` as `WAZUH_WEBHOOK_TOKEN=...` and restart the backend. Overview → Integrations should now show Wazuh as **configured**. Keep the token out of Git, chat and screenshots.

## 2. Forwarder on the Wazuh manager
Run on the host that runs `wazuh-manager`, as root. Replace `/path/to/ares` with the folder that holds this repository.
```
install -o root -g wazuh -m 750 /path/to/ares/integrations/wazuh/custom-ares /var/ossec/integrations/custom-ares
```

Add this block inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:
```xml
<integration>
  <name>custom-ares</name>
  <hook_url>http://127.0.0.1:18080/api/integrations/wazuh/alerts</hook_url>
  <api_key>PASTE_THE_TOKEN</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

Notes on the block:
- **`hook_url`:** WSL2 distros share one network, so `127.0.0.1:18080` reaches the ARES backend. Use the backend's real address if Wazuh runs elsewhere, and use HTTPS once traffic leaves the local machine.
- **`level`:** only alerts at or above this level are sent. Level 7 skips routine noise. Lower it to see more.

Then restart the manager and make sure the token is not world-readable:
```
chmod 640 /var/ossec/etc/ossec.conf
systemctl restart wazuh-manager   # or: /var/ossec/bin/wazuh-control restart
```

## 3. Check it
- **Forwarder alone.** Use any alert JSON, for example `backend/tests/fixtures/wazuh_sshd_bruteforce.json` with a new `id`:
  ```
  /var/ossec/integrations/custom-ares alert.json "$TOKEN" http://127.0.0.1:18080/api/integrations/wazuh/alerts; echo $?
  ```
  `0` means ARES stored it.
- **Real alert.** On a monitored lab host, fail an SSH login several times against **your own** machine. The alert appears in Live Monitoring within seconds.
- **Failures.** Read `/var/ossec/logs/integrations.log`:
  - `HTTP 401`: the token is wrong.
  - `HTTP 503`: ARES has no token configured, or Wazuh is switched off on the Integrations page.
  - `unreachable`: the backend is down or the URL is wrong.

## 4. Automatic incidents (optional)
Integrations → **Automatic incidents**. The card shows how many incidents the alerts of the last 24 hours would have made with the chosen settings. Switch it on once that number looks reasonable. Alerts sorted into no incident because of the hourly limit are marked in Live Monitoring.

Switching it off stops new incidents at once; existing ones stay. The full guide, including how to test it: [Automatic incidents and playbooks](automation.md).

**Automatic playbook.** On the same card an admin can choose one playbook. ARES starts it one minute after it opens an incident, at most once per incident and up to the daily limit. The card lists which outside services then receive incident data without a click. A run that does not start leaves its reason on the incident's timeline. A block step only asks: ARES is the requester and any admin may approve, including the one who chose the playbook. Use a second admin account if two people must be involved.

## Field mapping
See `docs/design/specs/2026-12-07-phase3-wazuh-design.md`. The full alert is kept in the event's `raw` field.

## Rollback
Remove the `<integration>` block and restart the manager. Switch Wazuh off on the Integrations page, or remove the token there and in `.env`. Stored events stay, because they are append-only.
