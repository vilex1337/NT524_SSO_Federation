#!/usr/bin/env python3
"""
Setup improved Federation IAM in Keycloak:
  - Groups: cloud-developers, app-users (in addition to existing aws-admin, openstack-admin)
  - Rocket.Chat OIDC client (UC2: same client, both cloud redirect URIs → single Keycloak session)
  - AWS SAML client: add session-tag mappers for ABAC (Department tag)
  - OpenStack OIDC client: verify groups claim is present (already set up)
  - Sample users assigned to appropriate groups

Usage:
  python3 setup_keycloak_federation.py
  python3 setup_keycloak_federation.py --rocketchat-aws-url http://<aws-ip>:3000
                                       --rocketchat-os-url  http://<os-ip>:3000
"""

import os, sys, json, requests

KC_URL         = os.environ.get("KEYCLOAK_URL",   "https://keycloak.nt524project.uk")
KC_REALM       = os.environ.get("KEYCLOAK_REALM", "multicloud")
KC_ADMIN_USER  = os.environ.get("KEYCLOAK_ADMIN_USER", "__KEYCLOAK_ADMIN_USER__")
KC_ADMIN_PASS  = os.environ.get("KEYCLOAK_ADMIN_PASS",
                    "__KEYCLOAK_ADMIN_PASSWORD__")
AWS_ACCOUNT_ID = "304359596438"
AWS_SAML_PROVIDER = f"arn:aws:iam::{AWS_ACCOUNT_ID}:saml-provider/KeycloakSAML"

# Parse CLI args for Rocket.Chat URLs
RC_AWS_URL = "http://rocketchat-aws.nt524project.uk:3000"
RC_OS_URL  = "http://rocketchat-os.nt524project.uk:3000"
for i, arg in enumerate(sys.argv):
    if arg == "--rocketchat-aws-url" and i+1 < len(sys.argv):
        RC_AWS_URL = sys.argv[i+1]
    if arg == "--rocketchat-os-url" and i+1 < len(sys.argv):
        RC_OS_URL = sys.argv[i+1]


# ── Auth ──────────────────────────────────────────────────────────

def get_token():
    r = requests.post(f"{KC_URL}/realms/master/protocol/openid-connect/token",
        data={"grant_type":"password","client_id":"admin-cli",
              "username":KC_ADMIN_USER,"password":KC_ADMIN_PASS})
    r.raise_for_status()
    return r.json()["access_token"]

TOKEN = get_token()
H = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"}


# ── Helpers ───────────────────────────────────────────────────────

def get_or_create_group(name, attributes=None):
    groups = requests.get(f"{KC_URL}/admin/realms/{KC_REALM}/groups", headers=H).json()
    existing = next((g for g in groups if g["name"] == name), None)
    if existing:
        # Update attributes if provided
        if attributes:
            existing["attributes"] = attributes
            requests.put(f"{KC_URL}/admin/realms/{KC_REALM}/groups/{existing['id']}",
                         json=existing, headers=H).raise_for_status()
        print(f"  ✔ Group '{name}' already exists — updated attributes")
        return existing["id"]
    body = {"name": name}
    if attributes:
        body["attributes"] = attributes
    r = requests.post(f"{KC_URL}/admin/realms/{KC_REALM}/groups", json=body, headers=H)
    r.raise_for_status()
    # Fetch the created group ID
    groups = requests.get(f"{KC_URL}/admin/realms/{KC_REALM}/groups", headers=H).json()
    gid = next(g["id"] for g in groups if g["name"] == name)
    print(f"  ✔ Created group '{name}' id={gid[:8]}")
    return gid


def get_client(client_id):
    clients = requests.get(f"{KC_URL}/admin/realms/{KC_REALM}/clients?clientId={client_id}&max=1",
                           headers=H).json()
    return clients[0] if clients else None


def add_mapper_if_missing(client_id_internal, mapper):
    mappers = requests.get(
        f"{KC_URL}/admin/realms/{KC_REALM}/clients/{client_id_internal}/protocol-mappers/models",
        headers=H).json()
    if any(m["name"] == mapper["name"] for m in mappers):
        print(f"    ↳ mapper '{mapper['name']}' already exists, skipping")
        return
    r = requests.post(
        f"{KC_URL}/admin/realms/{KC_REALM}/clients/{client_id_internal}/protocol-mappers/models",
        json=mapper, headers=H)
    if r.status_code in (200, 201):
        print(f"    ↳ mapper '{mapper['name']}' created")
    else:
        print(f"    ↳ mapper '{mapper['name']}' FAILED: {r.status_code} {r.text[:80]}")


def assign_user_to_group(username, group_id):
    users = requests.get(f"{KC_URL}/admin/realms/{KC_REALM}/users?username={username}", headers=H).json()
    if not users:
        print(f"    ↳ user '{username}' not found, skipping")
        return
    uid = users[0]["id"]
    r = requests.put(f"{KC_URL}/admin/realms/{KC_REALM}/users/{uid}/groups/{group_id}", headers=H)
    if r.status_code == 204:
        print(f"    ↳ {username} → group assigned")
    else:
        print(f"    ↳ {username} already in group or error: {r.status_code}")


# ── 1. Groups ─────────────────────────────────────────────────────
print("\n[1] Setting up groups...")

# Keep existing aws-admin with its aws_roles attribute, add department tag
aws_role_arn = f"arn:aws:iam::{AWS_ACCOUNT_ID}:role/KeycloakFederatedAccess,{AWS_SAML_PROVIDER}"
dev_role_arn  = f"arn:aws:iam::{AWS_ACCOUNT_ID}:role/KeycloakDeveloperRole,{AWS_SAML_PROVIDER}"

aws_admin_id = get_or_create_group("aws-admin", attributes={
    "aws_roles":   [aws_role_arn],
    "department":  ["admin"],
})
os_admin_id = get_or_create_group("openstack-admin", attributes={
    "department": ["admin"],
})
dev_id = get_or_create_group("cloud-developers", attributes={
    "aws_roles":  [dev_role_arn],
    "department": ["developer"],
})
app_id = get_or_create_group("app-users", attributes={
    "department": ["user"],
})

# Assign users: alice=admin, bob=openstack-admin, carlos=developer demo
print("  Assigning users to groups...")
assign_user_to_group("carlos", dev_id)   # carlos gets developer role for demo
assign_user_to_group("alice", app_id)    # alice also gets app-users for Rocket.Chat


# ── 2. AWS SAML client — add ABAC session-tag mappers ────────────
print("\n[2] Adding ABAC session-tag mappers to AWS SAML client...")
aws_client = get_client("urn:amazon:webservices")
if not aws_client:
    print("  ✘ AWS SAML client not found!")
else:
    cid = aws_client["id"]
    print(f"  Client id={cid[:8]}")

    # Department session tag (reads group attribute 'department')
    add_mapper_if_missing(cid, {
        "name": "aws-tag-department",
        "protocol": "saml",
        "protocolMapper": "saml-user-attribute-mapper",
        "config": {
            "attribute.name": "https://aws.amazon.com/SAML/Attributes/PrincipalTag:Department",
            "attribute.nameformat": "URI Reference",
            "user.attribute": "department",
            "aggregate.attrs": "true",
            "friendly.name": "",
        }
    })

    # TransitiveTagKeys — tells AWS which tags to forward to child sessions
    add_mapper_if_missing(cid, {
        "name": "aws-transitive-tags",
        "protocol": "saml",
        "protocolMapper": "saml-hardcode-attribute-mapper",
        "config": {
            "attribute.name": "https://aws.amazon.com/SAML/Attributes/TransitiveTagKeys",
            "attribute.nameformat": "URI Reference",
            "attribute.value": "Department",
        }
    })

    # Session duration — keep existing but verify
    add_mapper_if_missing(cid, {
        "name": "aws-session-duration",
        "protocol": "saml",
        "protocolMapper": "saml-hardcode-attribute-mapper",
        "config": {
            "attribute.name": "https://aws.amazon.com/SAML/Attributes/SessionDuration",
            "attribute.nameformat": "URI Reference",
            "attribute.value": "10800",
        }
    })


# ── 3. OpenStack OIDC client — verify groups claim ────────────────
print("\n[3] Verifying OpenStack OIDC client groups mapper...")
os_client = get_client("openstack")
if not os_client:
    print("  ✘ OpenStack client not found!")
else:
    cid = os_client["id"]
    add_mapper_if_missing(cid, {
        "name": "groups",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": {
            "full.path": "false",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "claim.name": "groups",
            "userinfo.token.claim": "true",
        }
    })
    add_mapper_if_missing(cid, {
        "name": "department",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": "department",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "claim.name": "department",
            "userinfo.token.claim": "true",
            "aggregate.attrs": "true",
        }
    })
    print("  ✔ OpenStack client verified")


# ── 4. Rocket.Chat OIDC client ────────────────────────────────────
print(f"\n[4] Creating Rocket.Chat OIDC client...")
print(f"  AWS instance URL : {RC_AWS_URL}")
print(f"  OpenStack instance URL: {RC_OS_URL}")

rc_client = get_client("rocketchat")
if rc_client:
    print(f"  Rocket.Chat client already exists id={rc_client['id'][:8]}")
    cid = rc_client["id"]
    # Update redirect URIs to include both clouds
    rc_client["redirectUris"] = [
        f"{RC_AWS_URL}/*",
        f"{RC_OS_URL}/*",
    ]
    rc_client["webOrigins"] = [RC_AWS_URL, RC_OS_URL]
    requests.put(f"{KC_URL}/admin/realms/{KC_REALM}/clients/{cid}",
                 json=rc_client, headers=H).raise_for_status()
    print("  Updated redirect URIs")
else:
    body = {
        "clientId": "rocketchat",
        "name": "Rocket.Chat",
        "description": "Rocket.Chat SSO — deployed on AWS and OpenStack (UC2)",
        "protocol": "openid-connect",
        "enabled": True,
        "publicClient": False,
        "standardFlowEnabled": True,
        "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False,
        # Both cloud instances share this SAME client → same Keycloak session → no re-login
        "redirectUris": [
            f"{RC_AWS_URL}/*",
            f"{RC_OS_URL}/*",
        ],
        "webOrigins": [RC_AWS_URL, RC_OS_URL],
        "attributes": {
            "access.token.lifespan": "3600",
            "pkce.code.challenge.method": "",
        }
    }
    r = requests.post(f"{KC_URL}/admin/realms/{KC_REALM}/clients", json=body, headers=H)
    r.raise_for_status()
    rc_client = get_client("rocketchat")
    cid = rc_client["id"]
    print(f"  ✔ Created Rocket.Chat client id={cid[:8]}")

# Get client secret
secret_r = requests.get(f"{KC_URL}/admin/realms/{KC_REALM}/clients/{cid}/client-secret", headers=H)
rc_secret = secret_r.json().get("value", "")

# Add mappers for Rocket.Chat
print("  Adding Rocket.Chat mappers...")
for mapper in [
    {
        "name": "rc-username",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": "username",
            "claim.name": "preferred_username",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "userinfo.token.claim": "true",
        }
    },
    {
        "name": "rc-email",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": "email",
            "claim.name": "email",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "userinfo.token.claim": "true",
        }
    },
    {
        "name": "rc-name",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-full-name-mapper",
        "config": {
            "id.token.claim": "true",
            "access.token.claim": "true",
            "userinfo.token.claim": "true",
        }
    },
    {
        "name": "rc-groups",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": {
            "full.path": "false",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "claim.name": "groups",
            "userinfo.token.claim": "true",
        }
    },
]:
    add_mapper_if_missing(cid, mapper)

print("\n" + "="*55)
print(" DONE — save these for Rocket.Chat OIDC config:")
print("="*55)
print(f"  Keycloak URL      : {KC_URL}")
print(f"  Realm             : {KC_REALM}")
print(f"  Client ID         : rocketchat")
print(f"  Client Secret     : {rc_secret}")
print(f"  Auth endpoint     : {KC_URL}/realms/{KC_REALM}/protocol/openid-connect/auth")
print(f"  Token endpoint    : {KC_URL}/realms/{KC_REALM}/protocol/openid-connect/token")
print(f"  Userinfo endpoint : {KC_URL}/realms/{KC_REALM}/protocol/openid-connect/userinfo")
print(f"  JWKS URI          : {KC_URL}/realms/{KC_REALM}/protocol/openid-connect/certs")
print(f"  AWS RC URL        : {RC_AWS_URL}")
print(f"  OpenStack RC URL  : {RC_OS_URL}")
print("="*55)
print("\nNext: run configure_rocketchat.py on each instance with these values.")
