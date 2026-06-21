# How the Auto-Response System Works

## Full Flow (Attack → Detection → Response)

```
1. ATTACK HAPPENS
   Alice gets 15 wrong password attempts
   Keycloak writes to: keycloak/logs/keycloak.log

2. LOG COLLECTION
   Filebeat (host) watches the log file
     ↓ ships raw lines to Logstash :5044
   Logstash parses each line, extracts fields:
     event_action = "LOGIN_ERROR"
     username     = "alice"
     source_ip    = "1.2.3.4"
     ↓ stores structured JSON document
   Elasticsearch index: keycloak-logs-2026.05.31

3. DETECTION
   Kibana rule runs every 1 minute, queries ES:
     "count LOGIN_ERROR events in last 5 minutes"
   Result: 15 > threshold 10 → ALERT fires
     ↓ triggers webhook action
   Kibana sends: POST http://172.23.0.1:9000/alert/brute-force

4. AUTO RESPONSE
   responder.py (Flask) receives the webhook on port 9000
     a) Queries Elasticsearch → finds alice was targeted from 1.2.3.4
     b) Calls: ansible-playbook pb_disable_user.yml -e username=alice

5. MITIGATION
   Ansible calls Keycloak Admin REST API
     → sets alice.enabled = false
   Alice can no longer log in to Keycloak, AWS, or OpenStack
```

---

## Component Roles

### Filebeat
- Runs on the host, watches log files like a persistent `tail -f`
- Ships raw log lines to Logstash over TCP port 5044
- Config: `/etc/filebeat/filebeat.yml`

### Logstash
- Receives raw lines from Filebeat
- Applies grok patterns to parse them into structured fields
- Writes JSON documents to Elasticsearch
- Config: `elk/logstash/pipeline/logstash.conf`

### Elasticsearch
- Stores all log documents in time-based indices
- Supports fast search and aggregation queries
- Both Kibana and responder.py read from here
- URL: `http://localhost:9200`

### Kibana Rules
- Runs a saved ES query on a fixed schedule
- Compares result count to a threshold
- When exceeded: fires the webhook action
- Does NOT do the response — it only sends an HTTP POST

### Webhook Connector
- Kibana's built-in way to call an external URL
- Sends a POST request to responder.py
- Uses IP `172.23.0.1` because Kibana runs inside Docker
  and that is the host machine's IP on the Docker bridge network

### auto_response.service (systemd)
- Keeps responder.py running as a background service
- Starts on boot, restarts automatically if it crashes
- Loads secrets from `.env` as environment variables
- Manages: `sudo systemctl start/stop/restart auto_response`

### responder.py (Flask)
- Web server listening on port 9000
- Receives webhook POST from Kibana
- Queries Elasticsearch to find context (which user, which IP)
- Decides which Ansible playbook to run
- Calls `ansible-playbook` as a subprocess
- Logs every action to `/var/log/auto_response.log`

### Ansible Playbooks
- Each playbook performs one specific remediation action
- Uses Keycloak Admin REST API (uri module) or AWS CLI (command module)
- Result (success/failure) is logged by responder.py

---

## Why responder.py exists (not just Kibana webhook)

Kibana's webhook connector can only send a fixed HTTP request with no logic.
It cannot:
- Query Elasticsearch to find which user or IP triggered the alert
- Decide which user to disable based on context
- Run CLI commands on the host

`responder.py` fills that gap: it has logic, queries ES for context,
and executes the right Ansible playbook with the right parameters.

---

## IP Address Reference

| IP            | What it is                        | Used by                              |
|---------------|-----------------------------------|--------------------------------------|
| `127.0.0.1`   | Loopback inside WSL               | responder.py → Elasticsearch/Keycloak|
| `10.0.92.249` | WSL2 network interface            | Windows browser → WSL services       |
| `172.23.0.1`  | Docker bridge gateway (host side) | Kibana (Docker) → responder.py (host)|
| `172.23.0.4`  | Kibana container IP               | Appears in responder.py logs         |

---

## Detection Rules Summary

| Rule                     | Index                  | Trigger                                  | Interval |
|--------------------------|------------------------|------------------------------------------|----------|
| Brute Force Login Attack | `keycloak-logs-*`      | >10 `LOGIN_ERROR` events in 5 min        | 1 min    |
| Impossible Travel        | `keycloak-logs-*`      | Any `LOGIN` event (cardinality check)    | 5 min    |
| Keycloak Admin Anomaly   | `keycloak-logs-*`      | >3 `CREATE/DELETE/UPDATE` in 5 min       | 5 min    |
| AWS High-Risk API Call   | `aws-cloudtrail-logs-*`| Any `DeleteRole/AttachPolicy/...` event  | 2 min    |

---

## Response Playbooks Summary

| Phase        | Playbook                   | Action                                  |
|--------------|----------------------------|-----------------------------------------|
| Containment  | `pb_disable_user.yml`      | Disable Keycloak user account           |
| Containment  | `pb_revoke_sessions.yml`   | Revoke all active SSO sessions          |
| Containment  | `pb_apply_aws_deny.yml`    | Attach EmergencyDeny policy to IAM role |
| Eradication  | `pb_disable_aws_saml.yml`  | Remove SAML trust from IAM role         |
| Eradication  | `pb_rotate_keycloak_keys.yml` | Generate new Keycloak signing keys   |
| Recovery     | `pb_restore_user.yml`      | Re-enable disabled user                 |
| Recovery     | `pb_restore_aws_access.yml`| Remove EmergencyDeny, restore SAML trust|

---

## Log Locations

| What                        | Where                            |
|-----------------------------|----------------------------------|
| Auto-response actions       | `/var/log/auto_response.log`     |
| Service status/errors       | `journalctl -u auto_response -f` |
| Keycloak events             | Elasticsearch `keycloak-logs-*`  |
| AWS CloudTrail events       | Elasticsearch `aws-cloudtrail-logs-*` |
