#!/bin/bash
# Deploys custom policy.yaml for nova_api and neutron_server.
# - Places policy.yaml in the live config dir (/etc/kolla/<svc>/)
# - Adds a copy entry to config.json so the container entrypoint installs it
# - Mirrors into /etc/kolla/config/<svc>/ so a future kolla-ansible reconfigure keeps it
# - Restarts the service container
set -e

deploy_one() {
  local SVC_DIR="$1"      # e.g. nova-api
  local CONF_NAME="$2"    # e.g. nova
  local SRC="$3"          # /tmp/nova_policy.yaml
  local CONTAINER="$4"    # nova_api
  local CFGDIR="$5"       # nova  (for /etc/kolla/config/<cfgdir>)

  echo "=== Deploying policy for $CONTAINER ==="

  # 1. live config dir
  sudo cp "$SRC" "/etc/kolla/$SVC_DIR/policy.yaml"
  sudo chmod 0644 "/etc/kolla/$SVC_DIR/policy.yaml"

  # 2. persistence dir for future reconfigure
  sudo mkdir -p "/etc/kolla/config/$CFGDIR"
  sudo cp "$SRC" "/etc/kolla/config/$CFGDIR/policy.yaml"

  # 3. add copy entry to config.json (idempotent) via python
  sudo python3 - "$SVC_DIR" "$CONF_NAME" <<'PYEOF'
import json, sys
svc_dir, conf_name = sys.argv[1], sys.argv[2]
path = f"/etc/kolla/{svc_dir}/config.json"
with open(path) as f:
    cfg = json.load(f)
dest = f"/etc/{conf_name}/policy.yaml"
entry = {
    "source": "/var/lib/kolla/config_files/policy.yaml",
    "dest": dest,
    "owner": conf_name,
    "perm": "0644",
}
files = cfg.get("config_files", [])
if not any(e.get("dest") == dest for e in files):
    files.append(entry)
    cfg["config_files"] = files
    with open(path, "w") as f:
        json.dump(cfg, f, indent=4)
    print(f"  added policy.yaml copy entry to {path}")
else:
    print(f"  copy entry already present in {path}")
PYEOF

  # 4. restart container to apply
  sudo docker restart "$CONTAINER" >/dev/null
  echo "  restarted $CONTAINER"
}

deploy_one nova-api        nova    /tmp/nova_policy.yaml    nova_api        nova
deploy_one neutron-server  neutron /tmp/neutron_policy.yaml neutron_server  neutron

echo ""
echo "=== Waiting for containers to come healthy ==="
sleep 15
for c in nova_api neutron_server; do
  status=$(sudo docker inspect --format '{{.State.Health.Status}}' "$c" 2>/dev/null || echo "no-healthcheck")
  running=$(sudo docker inspect --format '{{.State.Running}}' "$c" 2>/dev/null)
  echo "  $c: running=$running health=$status"
done

echo ""
echo "=== Verify policy.yaml landed inside containers ==="
sudo docker exec nova_api       head -1 /etc/nova/policy.yaml    2>/dev/null && echo "  nova: OK"     || echo "  nova: MISSING"
sudo docker exec neutron_server head -1 /etc/neutron/policy.yaml 2>/dev/null && echo "  neutron: OK"  || echo "  neutron: MISSING"
