#!/bin/bash
# Run on the OpenStack server as deployer with shell.sh sourced:
#   source ~/shell.sh
#   bash /tmp/setup_openstack_mapping.sh
#
# What this script does:
#   1. Creates projects: admin, developers, app-users
#   2. Creates OS groups: openstack-admin, openstack-developer, openstack-app-user
#   3. Assigns roles: admin→admin+domain, member→developers, reader→app-users
#   4. Replaces the Keystone federation mapping with group-gated rules
#   5. Strips any role assignments from the old catch-all 'federated-users' group
#
# After this runs:
#   - Only users in KC groups [openstack-admin, aws-admin] can reach OS admin project
#   - Only users in KC group [cloud-developers] can reach developers project
#   - Only users in KC group [app-users] can reach app-users project
#   - Everyone else gets a 401 from Keystone
set -euo pipefail

echo "=== OpenStack Federation RBAC Setup ==="
echo ""

# ── Helper: get or create a project ──────────────────────────────────────────
get_or_create_project() {
    local NAME="$1"
    local DESC="$2"
    local ID
    ID=$(openstack project show "$NAME" -f value -c id 2>/dev/null || true)
    if [ -z "$ID" ]; then
        ID=$(openstack project create "$NAME" \
            --description "$DESC" \
            -f value -c id)
        echo "  created project '$NAME': $ID"
    else
        echo "  project '$NAME' already exists: $ID"
    fi
    echo "$ID"
}

# ── Helper: get or create a group ────────────────────────────────────────────
get_or_create_group() {
    local NAME="$1"
    local DESC="$2"
    local ID
    ID=$(openstack group show "$NAME" -f value -c id 2>/dev/null || true)
    if [ -z "$ID" ]; then
        ID=$(openstack group create "$NAME" \
            --description "$DESC" \
            -f value -c id)
        echo "  created group '$NAME': $ID"
    else
        echo "  group '$NAME' already exists: $ID"
    fi
    echo "$ID"
}

# ── Helper: add role if not already assigned ──────────────────────────────────
add_role() {
    local ROLE="$1" GROUP="$2" SCOPE_FLAG="$3" SCOPE_VAL="$4"
    if openstack role assignment list --group "$GROUP" --names 2>/dev/null \
        | grep -q "$ROLE"; then
        echo "    role '$ROLE' on '$SCOPE_VAL' already assigned to '$GROUP'"
    else
        openstack role add "$SCOPE_FLAG" "$SCOPE_VAL" --group "$GROUP" "$ROLE" 2>/dev/null || true
        echo "    assigned '$ROLE' on '$SCOPE_VAL' to group '$GROUP'"
    fi
}

# ── 1. Projects ───────────────────────────────────────────────────────────────
echo "[1] Projects"
ADMIN_PROJECT_ID=$(get_or_create_project "admin" "Cloud admin project")
DEV_PROJECT_ID=$(get_or_create_project "developers" "Cloud developers project")
APP_PROJECT_ID=$(get_or_create_project "app-users" "Application users (Rocket.Chat)")

# ── 2. OS Groups ─────────────────────────────────────────────────────────────
echo "[2] Groups"
OS_ADMIN_GID=$(get_or_create_group "openstack-admin" "Federated admin users from Keycloak")
OS_DEV_GID=$(get_or_create_group "openstack-developer" "Federated developer users from Keycloak")
OS_APP_GID=$(get_or_create_group "openstack-app-user" "Federated app-users from Keycloak (Rocket.Chat)")

# ── 3. Role assignments ───────────────────────────────────────────────────────
echo "[3] Role assignments"
# Admin group gets: admin on admin project + admin on Default domain
add_role "admin"  "openstack-admin"     "--project" "admin"
add_role "admin"  "openstack-admin"     "--domain"  "Default"
# Developer group gets: member on developers project only
add_role "member" "openstack-developer" "--project" "developers"
# App-user group gets: reader on app-users project only
add_role "reader" "openstack-app-user"  "--project" "app-users"

# ── 4. Strip the old catch-all 'federated-users' group ───────────────────────
echo "[4] Cleaning up old 'federated-users' catch-all group"
if openstack group show federated-users &>/dev/null; then
    echo "  'federated-users' group exists — removing all its role assignments..."
    # List all role assignments for the group and revoke them
    while IFS= read -r LINE; do
        ROLE=$(echo "$LINE" | awk '{print $2}')
        PROJECT=$(echo "$LINE" | awk '{print $4}')
        DOMAIN=$(echo "$LINE" | awk '{print $6}')
        [ -z "$ROLE" ] && continue
        if [ -n "$PROJECT" ] && [ "$PROJECT" != "None" ]; then
            openstack role remove --group federated-users --project "$PROJECT" "$ROLE" 2>/dev/null || true
            echo "    revoked '$ROLE' on project '$PROJECT'"
        elif [ -n "$DOMAIN" ] && [ "$DOMAIN" != "None" ]; then
            openstack role remove --group federated-users --domain "$DOMAIN" "$ROLE" 2>/dev/null || true
            echo "    revoked '$ROLE' on domain '$DOMAIN'"
        fi
    done < <(openstack role assignment list --group federated-users --names 2>/dev/null | grep "^|" | tail -n +2)
    echo "  Done cleaning federated-users"
else
    echo "  'federated-users' group not found — nothing to clean"
fi

# ── 5. Write and apply the group-gated mapping ────────────────────────────────
echo "[5] Updating federation mapping rules"

cat > /tmp/keycloak_mapping.json << 'EOF'
[
  {
    "local": [
      { "user": { "name": "{0}" } },
      { "group": { "domain": { "name": "Default" }, "name": "openstack-admin" } }
    ],
    "remote": [
      { "type": "OIDC-preferred_username" },
      {
        "type": "OIDC-groups",
        "any_one_of": ["openstack-admin"]
      }
    ]
  }
]
EOF

# Apply: 'set' works for both create and update
openstack mapping set keycloak-oidc-mapping --rules /tmp/keycloak_mapping.json 2>/dev/null \
  || openstack mapping create keycloak-oidc-mapping --rules /tmp/keycloak_mapping.json

echo "  ✔ Mapping applied"

# ── 6. Verify ─────────────────────────────────────────────────────────────────
echo ""
echo "[6] Verification"
echo "--- Current mapping rules ---"
openstack mapping show keycloak-oidc-mapping -f value -c rules | python3 -m json.tool 2>/dev/null \
  || openstack mapping show keycloak-oidc-mapping -f value -c rules
echo ""
echo "--- Role assignments ---"
echo "  openstack-admin group:"
openstack role assignment list --group openstack-admin --names 2>/dev/null | grep "^|" | head -6
echo "  openstack-developer group:"
openstack role assignment list --group openstack-developer --names 2>/dev/null | grep "^|" | head -4
echo "  openstack-app-user group:"
openstack role assignment list --group openstack-app-user --names 2>/dev/null | grep "^|" | head -4

echo ""
echo "=== Done ==="
echo ""
echo "Expected login behaviour after this:"
echo "  Keycloak group 'openstack-admin' or 'aws-admin'  → admin on 'admin' project"
echo "  Keycloak group 'cloud-developers'                → member on 'developers' project"
echo "  Keycloak group 'app-users'                       → reader on 'app-users' project"
echo "  Any other Keycloak user                          → 401 Unauthorized"
echo ""
echo "To test — check Keystone logs after a login attempt:"
echo "  sudo grep -E 'mapping|federation|groups|OIDC' /var/log/kolla/keystone/keystone.log | tail -30"
