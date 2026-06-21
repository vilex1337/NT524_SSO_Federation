#!/usr/bin/env python3
"""
Configures Keycloak client roles for Rocket.Chat SSO role sync.

Role model (2-tier, application-only):
  rc-admin  →  RC role 'admin'  — full workspace: channels, users, rooms
  rc-user   →  RC role 'user'   — chat only

Cloud groups (aws-admin, openstack-admin) are NOT mapped here.
Cloud admin status has no bearing on RC privileges.

Usage:
  python3 setup_rc_role_sync.py
"""

import os, requests

KC_URL        = os.environ.get("KEYCLOAK_URL",        "https://keycloak.nt524project.uk")
KC_REALM      = os.environ.get("KEYCLOAK_REALM",      "multicloud")
KC_ADMIN_USER = os.environ.get("KEYCLOAK_ADMIN_USER", "__KEYCLOAK_ADMIN_USER__")
KC_ADMIN_PASS = os.environ.get("KEYCLOAK_ADMIN_PASS",
                    "__KEYCLOAK_ADMIN_PASSWORD__")


def get_token():
    r = requests.post(f"{KC_URL}/realms/master/protocol/openid-connect/token",
        data={"grant_type": "password", "client_id": "admin-cli",
              "username": KC_ADMIN_USER, "password": KC_ADMIN_PASS})
    r.raise_for_status()
    return r.json()["access_token"]

TOKEN = get_token()
H = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}
BASE = f"{KC_URL}/admin/realms/{KC_REALM}"


def get_client(client_id):
    r = requests.get(f"{BASE}/clients?clientId={client_id}&max=1", headers=H)
    r.raise_for_status()
    return r.json()[0] if r.json() else None


def get_or_create_client_role(cid, name, description=""):
    r = requests.get(f"{BASE}/clients/{cid}/roles/{name}", headers=H)
    if r.status_code == 200:
        print(f"  ↳ role '{name}' already exists")
        return r.json()
    requests.post(f"{BASE}/clients/{cid}/roles",
                  json={"name": name, "description": description, "clientRole": True},
                  headers=H).raise_for_status()
    return requests.get(f"{BASE}/clients/{cid}/roles/{name}", headers=H).json()


def get_group(name):
    groups = requests.get(f"{BASE}/groups", headers=H).json()
    return next((g for g in groups if g["name"] == name), None)


def get_or_create_group(name):
    g = get_group(name)
    if g:
        print(f"  ↳ group '{name}' already exists")
        return g["id"]
    requests.post(f"{BASE}/groups", json={"name": name}, headers=H).raise_for_status()
    return get_group(name)["id"]


def set_group_client_roles(group_id, cid, roles):
    url = f"{BASE}/groups/{group_id}/role-mappings/clients/{cid}"
    existing = requests.get(url, headers=H).json()
    if existing:
        requests.delete(url, json=existing, headers=H)
    if roles:
        r = requests.post(url, json=roles, headers=H)
        if r.status_code in (200, 204):
            print(f"    ↳ assigned: {[r['name'] for r in roles]}")
        else:
            print(f"    ↳ FAILED: {r.status_code} {r.text[:80]}")


def add_mapper_if_missing(cid, mapper):
    existing = requests.get(f"{BASE}/clients/{cid}/protocol-mappers/models", headers=H).json()
    if any(m["name"] == mapper["name"] for m in existing):
        print(f"  ↳ mapper '{mapper['name']}' already exists")
        return
    r = requests.post(f"{BASE}/clients/{cid}/protocol-mappers/models", json=mapper, headers=H)
    print(f"  ↳ mapper '{mapper['name']}': {r.status_code}")


# ── 1. Find rocketchat client ─────────────────────────────────────

print("\n[1] Looking up rocketchat client...")
rc_client = get_client("rocketchat")
if not rc_client:
    print("  ✘ 'rocketchat' client not found. Run setup_keycloak_federation.py first.")
    raise SystemExit(1)
cid = rc_client["id"]
print(f"  ✔ id={cid[:8]}")


# ── 2. Create RC groups ───────────────────────────────────────────

print("\n[2] Ensuring RC groups exist...")
rc_admin_id = get_or_create_group("rc-admin")
rc_user_id  = get_or_create_group("rc-user")


# ── 3. Create client roles ────────────────────────────────────────

print("\n[3] Creating client roles on rocketchat client...")
role_admin = get_or_create_client_role(cid, "admin", "Full RC workspace management")
role_user  = get_or_create_client_role(cid, "user",  "Chat only — no channel or user management")


# ── 4. Assign roles to RC groups only ────────────────────────────

print("\n[4] Assigning roles to RC groups...")
print(f"  rc-admin →")
set_group_client_roles(rc_admin_id, cid, [role_admin])
print(f"  rc-user →")
set_group_client_roles(rc_user_id, cid, [role_user])

# Explicitly clear any RC roles from cloud groups
print("\n[5] Clearing RC roles from cloud groups (safety check)...")
for gname in ["aws-admin", "openstack-admin", "cloud-developers", "app-users"]:
    g = get_group(gname)
    if g:
        url = f"{BASE}/groups/{g['id']}/role-mappings/clients/{cid}"
        existing = requests.get(url, headers=H).json()
        if existing:
            requests.delete(url, json=existing, headers=H)
            print(f"  ↳ cleared {gname}")


# ── 5. Add roles claim mapper ─────────────────────────────────────

print("\n[6] Adding roles claim mapper...")
add_mapper_if_missing(cid, {
    "name": "rc-client-roles",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-usermodel-client-role-mapper",
    "config": {
        "client_id": "rocketchat",
        "multivalued": "true",
        "userinfo.token.claim": "true",
        "id.token.claim": "true",
        "access.token.claim": "true",
        "claim.name": "roles",
        "jsonType.label": "String",
    }
})


# ── 6. MongoDB commands ───────────────────────────────────────────

print("\n" + "="*60)
print(" DONE — Run these on the OpenStack VM to activate role sync:")
print("="*60)
print("""
mongosh rocketchat --eval '
db.rocketchat_settings.updateOne(
  {_id: "Accounts_OAuth_Custom-Keycloak-roles_claim"},
  {$set: {value: "roles", _updatedAt: new Date()}},
  {upsert: true}
);
db.rocketchat_settings.updateOne(
  {_id: "Accounts_OAuth_Custom-Keycloak-merge_roles"},
  {$set: {value: true, _updatedAt: new Date()}}
);
print("Done.");
'
""")
print("""
RC Admin Panel → Administration → Permissions:
  rc-admin role:
    ✓ Create Public Channels   ✓ Create Private Channels
    ✓ Add User To Any Room     ✓ Remove User
    ✓ Delete Message           ✓ Manage Rooms
  rc-user role:
    ✓ Post in channels         ✗ Create channels
    ✗ Add/remove users         ✗ Delete others' messages
""")
