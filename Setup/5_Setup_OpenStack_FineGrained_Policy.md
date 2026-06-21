# 5 · OpenStack — fine-grained authorization (oslo.policy)

Federation (guide 2) decides *who* a user is and *which Keystone group* they land in.
This guide defines *what each group can do* — the authorization half — using custom
**`oslo.policy`** rules, so roles are sliced finely instead of "admin or nothing".

Full authoring walkthrough (rule grammar, deploy mechanism, adding a new role):
**`scripts/openstack_policies/README.md`**.

## Persona model (provider vs workforce)

| Persona | Keystone role(s) | Scope | Can do |
|---|---|---|---|
| Cloud admin | `admin` | admin project + domain | everything |
| Cloud operator · compute | `reader` + `instance-operator` | developers | provision VMs, **not** resize, **not** networks |
| Cloud operator · network | `reader` + `network-operator` | developers | manage networks/SGs, **not** VMs |
| Developer (workforce) | `reader` + `developer` | developers | start/stop/reboot its VM, **not** provision |

Provisioning infrastructure is a **provider** job; the developer only **operates** the
VM it is handed (to deploy apps like Rocket.Chat).

## How the rule works (example)

`scripts/openstack_policies/nova_policy.yaml` — additive override:
```yaml
"instance_operator": "role:instance-operator and project_id:%(project_id)s"
"developer_operate": "role:developer and project_id:%(project_id)s"

"os_compute_api:servers:create": "rule:instance_operator or rule:project_member_or_admin"
"os_compute_api:servers:start":  "rule:instance_operator or rule:developer_operate or rule:project_member_or_admin"
# resize NOT granted to either → stays member/admin → "operate but not reconfigure"
```
`neutron_policy.yaml` does the same for `network-operator` on network/subnet/router/SG.

## Deploy

Two ways (both in `scripts/openstack_policies/`):

```bash
# Fast iteration — copy into the running containers + restart
bash deploy_policy.sh

# Proper / reproducible — via Kolla-Ansible (files already staged in node_custom_config)
source /home/deployer/kolla-venv/bin/activate
kolla-ansible reconfigure -i /etc/kolla/ansible/inventory/all-in-one --tags nova,neutron
```

Then create the roles + bind them to groups on the `developers` project:
```bash
openstack role create instance-operator
openstack role create network-operator
openstack role create developer
openstack role add --group openstack-instance-ops --project developers reader
openstack role add --group openstack-instance-ops --project developers instance-operator
# …same pattern for network-ops and developer
```

## Verify (live, with federated tokens)

`scripts/openstack_policies/show_role_effects.py` and `sod_test.py` log in as each
persona and probe the boundary. Observed:

| Action | instance-operator | network-operator | developer |
|---|---|---|---|
| list (read) | ✅ | ✅ | ✅ |
| create VM | ✅ | 🚫 403 | 🚫 403 |
| create network | 🚫 403 | ✅ | 🚫 403 |
| reboot VM | ✅ | 🚫 | ✅ |

Or inspect the merged policy directly:
```bash
sudo docker exec nova_api oslopolicy-policy-generator --namespace nova | grep servers:create
```
