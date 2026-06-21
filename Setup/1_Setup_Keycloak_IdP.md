# 1 · Keycloak — the Identity Provider (AAA module)

Keycloak is the single Identity Provider for the whole estate. It holds the realm,
users, groups, client definitions (OpenStack OIDC, AWS SAML, Rocket.Chat OIDC), and the
signing keys used to mint OIDC tokens and SAML assertions.

Deployed with Docker Compose (`keycloak/compose.yaml`): Keycloak + PostgreSQL.

## 1. Bring up Keycloak + PostgreSQL

Edit `keycloak/compose.yaml` and replace the placeholders
(`__POSTGRES_PASSWORD__`, `__KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD__`) with real secrets,
then:

```bash
cd Setup/keycloak
docker compose -f compose.yaml up -d
docker compose -f compose.yaml ps          # keycloak + postgres healthy
```

Keycloak listens on `:8080` locally (compose maps `8080:8080`); the cloudflared tunnel
exposes it at `https://keycloak.nt524project.uk` (see `0_Cloudflared_Tunnel_TLS.md`).

The compose already sets the tunnel-aware options so issuer URLs and redirect URIs come
out as `https://` even though the tunnel forwards plain HTTP to the origin:

```yaml
KC_HOSTNAME: keycloak.nt524project.uk
KC_HOSTNAME_STRICT: "false"
KC_HTTP_ENABLED: "true"
KC_PROXY_HEADERS: xforwarded
```

## 2. Create the realm

Log in to the admin console (`https://keycloak.nt524project.uk`) with the bootstrap
admin, then create the realm **`multicloud`**. All clients/users live here.

## 3. Create the clients (federation endpoints)

These are created automatically by `scripts/setup_keycloak_federation.py`, but
conceptually the realm contains:

| Client | Protocol | Used by |
|---|---|---|
| `openstack` | openid-connect (confidential) | OpenStack Keystone (OIDC) |
| `urn:amazon:webservices` | saml | AWS IAM (SAML 2.0) |
| `rocketchat` | openid-connect (confidential) | Rocket.Chat (OIDC) |

```bash
cd Setup/scripts
export KEYCLOAK_ADMIN_USER=__KEYCLOAK_ADMIN_USER__
export KEYCLOAK_ADMIN_PASS=__KEYCLOAK_ADMIN_PASSWORD__
python3 setup_keycloak_federation.py
```

This script also:
- creates the **groups** that drive authorization (see below),
- adds the protocol **mappers** each client needs (groups claim for OpenStack, role
  assertions for AWS, `roles` claim for Rocket.Chat),
- prints the **Rocket.Chat client secret** to use in guide 4.

## 4. Groups model (identity → authorization)

Authorization everywhere is driven by **group membership**, mapped per platform:

**Provider side — cloud operators (manage infrastructure):**
| Group | OpenStack | AWS |
|---|---|---|
| `openstack-admin` | admin | — |
| `openstack-instance-ops` | provision VMs | — |
| `openstack-network-ops` | manage networks | — |
| `aws-admin` | — | full console |
| `aws-instance-ops` / `aws-network-ops` | — | EC2 / network operator |

**Workforce side — application users:**
| Group | Effect |
|---|---|
| `cloud-developers` | OpenStack `developer` (operate own VM, deploy apps) |
| `rc-admin` | Rocket.Chat workspace admin |
| `rc-user` | Rocket.Chat chat-only (**realm default group** — every new user) |

> Cloud groups and application (Rocket.Chat) groups are independent by design: being a
> cloud admin grants no application privileges and vice-versa.

## 5. Signing keys / secrets (the "Vault" in the design)

Keycloak manages its own realm signing keys (used for OIDC token signing and SAML
assertion signing) under Realm Settings → Keys. In the solution architecture these —
together with client secrets — are the secrets the AAA module's vault protects.

## Next

- OpenStack OIDC federation → `2_Setup_Keycloak_with_Keystone.md`
- AWS SAML federation → `3_Setup_SSO_with_AWS_IAM_and_Keycloak.md`
- Rocket.Chat SSO → `4_Setup_RocketChat_SSO.md`
