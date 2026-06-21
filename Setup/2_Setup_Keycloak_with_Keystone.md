# 2 · OpenStack ⇄ Keycloak — OpenID Connect federation

OpenStack (Keystone) federates to Keycloak over **OpenID Connect**, using Apache
`mod_auth_openidc` in front of the Keystone WSGI app. A federated user authenticates at
Keycloak; Keystone maps the OIDC `groups` claim to a Keystone group, and the group's
role assignments grant access to projects.

```
Browser → Horizon → Keystone /v3 (mod_auth_openidc) → Keycloak (openid) → code
        → /v3/redirect_uri → OIDC session → Keystone token (scoped by mapping)
```

Deployment is Kolla-Ansible (this estate runs OpenStack 2025.2, all-in-one).

## 1. Keycloak side — the `openstack` OIDC client

Created by `scripts/setup_keycloak_federation.py` (guide 1). Key points:
- Confidential client `openstack`, standard flow, redirect URI
  `https://openstack.nt524project.uk/redirect_uri`.
- A **group-membership mapper** emitting a `groups` claim (id + access + userinfo
  token). Without this claim the mapping below matches nothing → Keystone 401.

```json
{ "name": "groups", "protocolMapper": "oidc-group-membership-mapper",
  "config": { "full.path": "false", "claim.name": "groups",
              "id.token.claim": "true", "access.token.claim": "true",
              "userinfo.token.claim": "true" } }
```

## 2. Keystone side — Apache mod_auth_openidc

In `wsgi-keystone.conf` (Kolla: `/etc/kolla/keystone/wsgi-keystone.conf`):

```apache
OIDCClaimPrefix "OIDC-"
OIDCScope "openid email profile"
OIDCProviderMetadataURL https://keycloak.nt524project.uk/realms/multicloud/.well-known/openid-configuration
OIDCClientID openstack
OIDCClientSecret __OPENSTACK_OIDC_CLIENT_SECRET__
OIDCRedirectURI https://openstack.nt524project.uk/redirect_uri
OIDCCryptoPassphrase <random>
OIDCClaimDelimiter ";"
OIDCCacheType memcache
OIDCMemCacheServers "<memcache-ip>:11211"
```

`globals.yml` enables the OIDC method and scopes:
```yaml
keystone_identity_providers:
  - name: keycloak-oidc
    openstack_domain: Default
    protocol: openid
keystone_federation_oidc_scopes: "openid email profile"
```

> The `OIDC-` prefix is why the mapping rules below reference `OIDC-groups` /
> `OIDC-preferred_username` — `mod_auth_openidc` prefixes every claim it puts in the
> request environment.

## 3. Keystone federation objects

`scripts/setup_openstack_infra.sh` creates the projects, groups and role assignments;
`scripts/setup_openstack_mapping.sh` creates the IdP, mapping and protocol.

```bash
# on the OpenStack host, as the deploy user with the admin env sourced
source ~/shell.sh
bash setup_openstack_infra.sh        # projects + groups + role bindings
bash setup_openstack_mapping.sh      # identity provider + mapping + protocol
```

Identity provider + protocol:
```bash
openstack identity provider create --remote-id \
  https://keycloak.nt524project.uk/realms/multicloud keycloak-oidc
openstack mapping create keycloak-oidc-mapping --rules /path/to/mapping.json
openstack federation protocol create openid \
  --identity-provider keycloak-oidc --mapping keycloak-oidc-mapping
```

## 4. The mapping (group → Keystone group)

Each rule: *if the OIDC `groups` claim contains group X → create the user and place them
in Keystone group Y.* (Keycloak group names may differ from Keystone group names — e.g.
`cloud-developers` → `openstack-developer`.)

```json
[
  { "local": [ { "user": { "name": "{0}" } },
               { "group": { "domain": { "name": "Default" }, "name": "openstack-admin" } } ],
    "remote": [ { "type": "OIDC-preferred_username" },
                { "type": "OIDC-groups", "any_one_of": ["openstack-admin"] } ] },
  { "local": [ { "user": { "name": "{0}" } },
               { "group": { "domain": { "name": "Default" }, "name": "openstack-instance-ops" } } ],
    "remote": [ { "type": "OIDC-preferred_username" },
                { "type": "OIDC-groups", "any_one_of": ["openstack-instance-ops"] } ] },
  { "local": [ { "user": { "name": "{0}" } },
               { "group": { "domain": { "name": "Default" }, "name": "openstack-network-ops" } } ],
    "remote": [ { "type": "OIDC-preferred_username" },
                { "type": "OIDC-groups", "any_one_of": ["openstack-network-ops"] } ] },
  { "local": [ { "user": { "name": "{0}" } },
               { "group": { "domain": { "name": "Default" }, "name": "openstack-developer" } } ],
    "remote": [ { "type": "OIDC-preferred_username" },
                { "type": "OIDC-groups", "any_one_of": ["cloud-developers"] } ] }
]
```

Role bindings (what each Keystone group can do) live in guide 5. To update the mapping
later:
```bash
openstack mapping set keycloak-oidc-mapping --rules mapping.json
# Kolla: also copy to /etc/kolla/config/keystone/federation/oidc/attribute_maps/keycloak-oidc-mapping.json
# so a `kolla-ansible reconfigure` does not revert it.
```

## 5. Verify

In Horizon, choose **"Login via Keycloak (OIDC)"**, authenticate as a Keycloak user in
`openstack-admin`. Keystone should issue a token scoped to the `admin` project. A user
in no mapped group gets **401** (correct — deny by default).

> Common failure: `Could not map any federated user properties` → the `groups` claim is
> missing. Confirm the Keycloak `openstack` client has the group-membership mapper and
> that `OIDCScope` does **not** include a non-existent `groups` scope (groups come from
> the mapper, not a scope).
