# Triển khai Federation & SSO an toàn (SAML / OAuth2 / OpenID Connect) trên môi trường Multi‑Cloud

> *Secure Federation & SSO (SAML / OAuth2 / OpenID Connect) on a Multi-Cloud environment* — NT524 capstone.

A single **Keycloak** identity provider federates authentication and authorization across
a multi-cloud estate — **OpenStack** (OpenID Connect), **AWS** (SAML 2.0), and the
on-cloud application **Rocket.Chat** (OAuth2 / OIDC) — with centralized fine-grained
access control, TLS-fronted endpoints, centralized security logging, and automated
incident response.

## Architecture

See [`Architecture/architecture.drawio.pdf`](Architecture/architecture.drawio.pdf). The design has an
**AAA module** (Identity Provider + secret/signing-key store) serving a **Multi-Cloud
Environment**, used by two classes of subject:

```
            ┌──────────────────── AAA Module ────────────────────┐
            │   Keycloak (Identity Provider)  ◄──►  Vault         │
            │   realm: multicloud                  (secrets/keys) │
            └───────▲───────────────▲───────────────▲────────────┘
        Login/token │   SAML        │ OIDC          │ OIDC
                    │               │               │
   ┌────────────────┴───┐   ┌───────┴────────┐  ┌───┴───────────────┐
   │  Cloud Operator    │   │  Cloud Provider│  │ Application user  │
   │  (manages infra)   │   │   1: AWS (SAML)│  │ (uses the app)    │
   └────────────────────┘   │   2: OpenStack │  └───────────────────┘
                            │      (OIDC)     │
                            │   Rocket.Chat   │
                            │      (OIDC)     │
                            └─────────────────┘
```

**Two federation use cases (as drawn):**

1. **Cloud Operator → infrastructure.** Operator authenticates once at Keycloak, then
   federates into each cloud's control plane: a **SAML assertion** to AWS (Cloud Provider 1)
   and an **OIDC code** to OpenStack (Cloud Provider 2). The cloud control host issues a
   session token and the operator manages cloud resources.
2. **Application user → application.** End user authenticates at Keycloak and federates
   via **OIDC** into the application running on the cloud (Rocket.Chat). The app issues a
   session and the user works inside it.

**Protocol per platform:**

| Platform | Protocol | Federation mechanism |
|---|---|---|
| OpenStack (Keystone) | OpenID Connect | `mod_auth_openidc` + Keystone federation mapping |
| AWS (IAM) | SAML 2.0 | IAM SAML identity provider + role assertions |
| Rocket.Chat | OAuth2 / OIDC | custom OAuth provider + `roles` claim |

All endpoints are exposed over **TLS via Cloudflare tunnels** (two tunnels, one per
serving node) — no inbound ports on the hosts:
`keycloak.` (Keycloak), `siem.` (Kibana), `logstash.` (Logstash TCP),
`openstack.` (Horizon/Keystone), `chat-os.` (Rocket.Chat). See
`Setup/0_Cloudflared_Tunnel_TLS.md`.

## Deployment topology — 4 nodes

| Node | Runs | Tunnel hostnames |
|---|---|---|
| Keycloak + Database | Keycloak (IdP) + PostgreSQL | `keycloak.` |
| SIEM / ELK | Elasticsearch + Logstash + Kibana | `siem.`, `logstash.` |
| OpenStack | Keystone + Horizon + services + the Rocket.Chat VM | `openstack.`, `chat-os.` |
| AWS | IAM / EC2 (cloud account; CloudTrail → S3) | — |

**Log flow:** the Keycloak and OpenStack nodes run a Filebeat agent that ships host logs
to the SIEM node's Logstash **beats input (:5044)**; **Logstash pulls AWS CloudTrail
directly from the S3 bucket** via its `s3` input. See `Setup/ELK/`.

## Repository layout

```
.
├── Architecture/                 Solution architecture diagram
├── Setup/                        All deployment guides + the code/configs they deploy
│   ├── 0_Cloudflared_Tunnel_TLS.md     TLS for every endpoint (cloudflared)
│   ├── 1_Setup_Keycloak_IdP.md         Keycloak + PostgreSQL (the AAA IdP)
│   ├── 2_Setup_Keycloak_with_Keystone.md   OpenStack ⇄ Keycloak (OIDC federation)
│   ├── 3_Setup_SSO_with_AWS_IAM_and_Keycloak.md  AWS ⇄ Keycloak (SAML federation)
│   ├── 4_Setup_RocketChat_SSO.md       Rocket.Chat ⇄ Keycloak (OAuth/OIDC + role sync)
│   ├── 5_Setup_OpenStack_FineGrained_Policy.md   Custom authorization (oslo.policy)
│   ├── scripts/                        Federation setup scripts + OpenStack policies
│   ├── keycloak/                       Keycloak compose
│   ├── rocketchat/                     Rocket.Chat SSO config scripts
│   └── ELK/
│       ├── Setup_Secure_ELK.md         Elasticsearch + Logstash + Kibana
│       ├── Setup_Filebeat.md           Filebeat agent on each monitored host
│       ├── docker-compose.yaml         ELK stack
│       ├── Logstash_conf/              Logstash pipeline + ES/Kibana configs
│       └── Filebeat/                   Filebeat config templates per source
└── Incident_Response/            Detection → automated containment
    ├── Setup_Auto_Response.md          Responder (systemd) + wiring
    ├── responder.py                    Flask webhook server (:9000)
    ├── Playbooks/                      Ansible playbooks (disable user, revoke, AWS deny)
    └── Rules/                          Kibana detection rules + attack simulator
```

## Recommended deployment order

1. **`Setup/0_Cloudflared_Tunnel_TLS.md`** — TLS for all endpoints.
2. **`Setup/1_Setup_Keycloak_IdP.md`** — the identity provider.
3. **`Setup/2_…Keystone.md`** — OpenStack OIDC federation.
4. **`Setup/3_…AWS_IAM…md`** — AWS SAML federation.
5. **`Setup/4_…RocketChat…md`** — application SSO + role sync.
6. **`Setup/5_…FineGrained_Policy.md`** — fine-grained authorization on OpenStack.
7. **`Setup/ELK/…`** — logging stack + Filebeat agents.
8. **`Incident_Response/…`** — automated response.

## ⚠️ Secrets

Every credential in this repo is a placeholder (`__KEYCLOAK_ADMIN_PASSWORD__`,
`__DEMO_USER_PASSWORD__`, …). Provide real values via environment variables / a local
`.env` (see `Incident_Response/.env.example`). `.gitignore` blocks `.env`, keys, and
`passwd` files. Never commit real secrets.
