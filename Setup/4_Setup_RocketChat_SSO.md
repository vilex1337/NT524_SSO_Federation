# 4 · Rocket.Chat ⇄ Keycloak — OAuth2 / OIDC SSO + role sync

Rocket.Chat is the on-cloud **application** in the architecture (the "Application user"
flow). It federates to Keycloak over **OAuth2 / OpenID Connect**, and a `roles` claim
maps Keycloak groups to Rocket.Chat system roles (admin vs chat-only).

```
App user → Rocket.Chat "Login with Keycloak SSO" → Keycloak (rocketchat client, OIDC)
         → roles claim (rc-admin → admin / rc-user → user) → RC session
```

## A. Deploy Rocket.Chat

Rocket.Chat 7.5.0 + MongoDB 6 (replica set). Reference compose:
`scripts/rocketchat_cloudinit.yaml` (deployed at `/opt/rocketchat`).

```bash
cd /opt/rocketchat
docker compose up -d
# initialise the mongo replica set once:
docker compose exec mongodb mongosh --eval \
  'rs.initiate({_id:"rs0",members:[{_id:0,host:"mongodb:27017"}]})'
```

Set `ROOT_URL=https://chat-os.<domain>` and front it with the cloudflared tunnel
(guide 0). Complete the setup wizard and create the admin user.

## B. Configure the OIDC provider

Prereq: `scripts/setup_keycloak_federation.py` created the `rocketchat` OIDC client and
printed its **client secret**.

```bash
cd Setup/rocketchat
python3 configure_rocketchat.py \
  --rc-url   https://chat-os.<domain> \
  --rc-admin __RC_ADMIN_USER__ \
  --rc-pass  __RC_ADMIN_PASSWORD__ \
  --kc-url   https://keycloak.nt524project.uk \
  --kc-realm multicloud \
  --kc-secret __ROCKETCHAT_OIDC_CLIENT_SECRET__
```

This sets the custom OAuth provider (auth/token/userinfo endpoints, field mappings,
"Login with Keycloak SSO" button, popup login).

## C. Role sync (Keycloak group → Rocket.Chat role)

```bash
python3 setup_rc_role_sync.py        # KEYCLOAK_ADMIN_* from env
```

It creates client roles on the `rocketchat` client (`admin`, `user`), maps groups
`rc-admin → admin` and `rc-user → user`, and adds a `roles` claim mapper. Then enable
role sync in Rocket.Chat (run on the RC host):

```bash
docker compose exec mongodb mongosh rocketchat --eval '
  db.rocketchat_settings.updateOne({_id:"Accounts_OAuth_Custom-Keycloak-roles_claim"},
    {$set:{value:"roles", _updatedAt:new Date()}},{upsert:true});
  db.rocketchat_settings.updateOne({_id:"Accounts_OAuth_Custom-Keycloak-merge_roles"},
    {$set:{value:true, _updatedAt:new Date()}});'
```

## D. Restrict channel creation to admins

In Admin → Permissions, remove `user` from **Create Public/Private Channels** and
**Create Team** so only `rc-admin` can create channels/teams (chat-only users keep
direct messages). This was applied via the RC permissions API.

| Keycloak group | RC role | Can do |
|---|---|---|
| `rc-admin` | admin | manage channels, users, rooms |
| `rc-user` | user | chat only (realm **default group** — every user) |

## E. Verify

Open Rocket.Chat → "Login with Keycloak SSO". A user in `rc-admin` lands as workspace
admin; a `rc-user` is chat-only and cannot create channels. Because `rc-user` is the
realm default group, **every** federated user can chat without extra setup.

> Independence: cloud groups (`aws-admin`, `openstack-admin`) carry **no** Rocket.Chat
> role — being a cloud admin gives no application privileges.
