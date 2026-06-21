# Filebeat — log shipping agents

Each node runs a **Filebeat 8.13.4** agent that tails its logs and ships them to the
central **Logstash :5044** (beats input). Logstash routes each source into its own index
by the `service` / `event_category` field set by Filebeat. Actual deployed configs are
in `Filebeat/`.

## Node topology

Topology — 4 nodes:

| Node | Runs | Filebeat ships |
|---|---|---|
| **Keycloak + Database** | Keycloak (IdP) + PostgreSQL | keycloak, postgresql |
| **SIEM / ELK** | Elasticsearch + Logstash + Kibana | receives beats; **pulls CloudTrail from S3** |
| **OpenStack** | Keystone + Horizon + services | keystone, horizon |
| **AWS** | IAM / EC2 (cloud account) | CloudTrail → S3 (Logstash pulls it) |

The Keycloak node and the OpenStack node each run a Filebeat agent that ships to the
SIEM node's Logstash; the SIEM node itself pulls AWS CloudTrail from S3.

## How AWS logs reach the stack

AWS does not run Filebeat, and (unlike the earlier design) **Filebeat no longer pulls
CloudTrail either**. **Logstash pulls CloudTrail directly from the S3 bucket** with its
bundled `s3` input — host logs come over Filebeat/beats, AWS comes over the s3 input.

```
Host logs   → Filebeat → Logstash :5044 (beats input) ─┐
CloudTrail  → S3 bucket → Logstash (s3 input, polls) ──┴─► Elasticsearch → aws-cloudtrail-logs-*
```

The s3 input config (bucket, region, prefix, keys, `codec => json`) lives in
`Logstash_conf/logstash.conf`; a filter `split`s the CloudTrail `Records` array into one
event per record. So Filebeat on the Keycloak node now ships **only host logs**.

## Install (per node)

```bash
curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.13.4-amd64.deb
sudo dpkg -i filebeat-8.13.4-amd64.deb
```

Copy the matching config from `Filebeat/` to `/etc/filebeat/filebeat.yml`:

| Config | Node | Inputs | Reaches Logstash via |
|---|---|---|---|
| `Filebeat/filebeat.keycloak-node.yml` | Keycloak + Database | keycloak, postgresql | `elk_ip_address:5044` |
| `Filebeat/filebeat.openstack-node.yml` | OpenStack | keystone, keystone-access, horizon | `elk_ip_address:5044` |

Both are remote from the SIEM node: point `output.logstash` at the SIEM node
(`elk_ip_address:5044`), **or** tunnel Logstash over Cloudflare —
`cloudflared access tcp --hostname logstash.nt524project.uk --url localhost:5044` on the
node, then ship to `localhost:5044` (see `../0_Cloudflared_Tunnel_TLS.md` §5).

Fill placeholders (log paths). The AWS keys are set in the **Logstash** s3 input, not in
Filebeat.

## Start and verify

```bash
sudo filebeat test output            # must reach Logstash:5044
sudo systemctl enable --now filebeat
sudo systemctl status filebeat
```

Confirm in Kibana that documents land in the expected index:

| Filebeat field | Logstash routes to |
|---|---|
| `service: keycloak` | `keycloak-logs-*` |
| `service: postgresql` | `database-logs-*` |
| `service: keystone` / `horizon` | `openstack-logs-*` |
| `service: aws` | `aws-cloudtrail-logs-*` |
| `event_category: federation` | `federation-logs-*` |

> The IAM user behind the Logstash `s3` input needs `s3:GetObject` + `s3:ListBucket` on
> the CloudTrail bucket — nothing more (least privilege).
