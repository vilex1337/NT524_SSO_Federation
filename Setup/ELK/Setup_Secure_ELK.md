# ELK — centralized security logging

Elasticsearch + Kibana + Logstash (v8.13.4) via Docker Compose. Every node ships logs
in with **Filebeat** to a single Logstash **beats input on :5044** (see
`Setup_Filebeat.md`). Kibana runs the detection rules that feed the incident-response
responder (`../../Incident_Response/`).

```
Keycloak node Filebeat  (keycloak, postgresql) ─┐
OpenStack node Filebeat (keystone, horizon) ─────┼─► Logstash :5044 (beats input)
                                                 ┘
AWS CloudTrail → S3 bucket ──────────────────────► Logstash (s3 input, polls directly)
              Logstash ─► Elasticsearch :9200 ─► Kibana :5601   (routes per source into indices)
```

> **AWS logs**: Logstash **pulls CloudTrail directly from the S3 bucket** via its
> bundled `s3` input (config in `Logstash_conf/logstash.conf`). Filebeat ships only host
> logs. See `Setup_Filebeat.md`.

> **Topology**: the SIEM / ELK stack runs on its own node (Keycloak+DB, OpenStack, and
> AWS are separate). The Keycloak and OpenStack nodes ship logs to this node's Logstash.

## 1. Prerequisites

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf
```

## 2. Start the stack

```bash
cd Setup/ELK
mkdir -p data/elasticsearch          # ES data volume (gitignored)
docker compose -f docker-compose.yaml up -d
docker compose ps                    # elasticsearch, kibana, logstash Up
```

Config files (mounted read-only) live in `Logstash_conf/`:
- `elasticsearch.yml`, `kibana.yml`, `logstash.yml`
- `logstash.conf` — the pipeline

| Service | Port | Exposed at (tunnel) | Purpose |
|---|---|---|---|
| Elasticsearch | 9200 | (internal only) | storage / search |
| Kibana | 5601 | `https://siem.nt524project.uk` | dashboards + detection rules |
| Logstash | 5044 | `logstash.nt524project.uk` (TCP) | Beats input (Filebeat → here) |
| Logstash | 9600 | (internal only) | monitoring API |

> Kibana and the Logstash beats input are published through **Tunnel A**
> (`siem.` / `logstash.`); Elasticsearch stays internal. See
> `../0_Cloudflared_Tunnel_TLS.md`.

## 3. Logstash routing

`Logstash_conf/logstash.conf` receives on 5044 and routes by the `service` /
`event_category` field (set by Filebeat) into indices:

| Index | Condition | Source |
|---|---|---|
| `federation-logs-*` | `event_category == federation` | federation events |
| `keycloak-logs-*` | `service == keycloak` | Keycloak |
| `database-logs-*` | `service == postgresql` | Keycloak's PostgreSQL |
| `openstack-logs-*` | `service == keystone or horizon` | OpenStack |
| `aws-cloudtrail-logs-*` | `service == aws` | AWS CloudTrail (via Keycloak-node Filebeat) |
| `misc-logs-*` | else | anything unmatched |

> The pipeline authenticates to Elasticsearch with `elastic` /
> `__ELASTIC_PASSWORD__` and Kibana with `kibana_system` / `__KIBANA_SYSTEM_PASSWORD__`
> (placeholders — set real values before deploying).

## 4. Kibana data views

Kibana → Stack Management → Data Views: add one per index pattern above so logs are
searchable and the detection rules can run against them.

## 5. Detection rules

The rules (impossible travel, AWS abuse, SAML replay, rogue OIDC client, …) and their
webhook connector to the responder are created by
`../../Incident_Response/Rules/setup_kibana_rules.py` — see `Incident_Response/`.

> Lab note: this compose runs ES with security disabled for simplicity. For anything
> exposed, enable xpack security + TLS in `elasticsearch.yml` and set credentials.
