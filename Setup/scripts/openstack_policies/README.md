# How to create a custom authorization rule on OpenStack

OpenStack authorization is `oslo.policy`. Every API action has a **target name**
(e.g. `os_compute_api:servers:create`) mapped to a **rule** — a boolean expression
over the token's roles/attributes. You change what a role can do by overriding the
rule for that target in a `policy.yaml` file that the service loads.

This is the exact procedure used to build the `instance-operator` and
`network-operator` roles.

---

## The rule grammar (oslo.policy)

A policy file is a set of `"target": "rule"` lines.

| Syntax | Meaning |
|---|---|
| `role:instance-operator` | true if the token carries that role (in its scoped project) |
| `project_id:%(project_id)s` | the token's project matches the target resource's project |
| `rule:some_name` | reference another named rule (an alias) |
| `and` / `or` / `( )` | boolean composition |
| `!` | always false (deny everyone) |
| `@` or `""` | always true (allow everyone) |

You typically define a **named alias** for your role check, then reference it in the
targets you want to grant:

```yaml
# alias: "is this an instance-operator acting in its own project?"
"instance_operator": "role:instance-operator and project_id:%(project_id)s"

# grant that alias the create action — ADDITIVE: keep the default (member/admin) too
"os_compute_api:servers:create": "rule:instance_operator or rule:project_member_or_admin"
```

**Why `or rule:project_member_or_admin`?** It is *additive* — you extend the
secure-RBAC default instead of replacing it, so members and admins keep their access
and you only ADD the new role. Omit it and you would lock everyone else out.

**How "create but not reconfigure" works:** you simply DON'T add your alias to the
actions you want to withhold. `servers:resize` is left at its default
(`rule:project_member_or_admin`), so an instance-operator (who is not a member) is
denied resize automatically — no explicit deny needed.

---

## Step 1 — Create the role in Keystone

```bash
openstack role create instance-operator
```

## Step 2 — Find the target name for the action

Each service can dump its full effective policy. Grep for the action you care about:

```bash
# inside the service container
sudo docker exec nova_api      oslopolicy-policy-generator --namespace nova    | grep servers
sudo docker exec neutron_server oslopolicy-policy-generator --namespace neutron | grep network
```
That tells you the exact target string (e.g. `os_compute_api:servers:create`) and its
current default rule — which you copy and extend.

## Step 3 — Write the policy.yaml

`nova_policy.yaml`:
```yaml
"instance_operator": "role:instance-operator and project_id:%(project_id)s"

"os_compute_api:servers:create": "rule:instance_operator or rule:project_member_or_admin"
"os_compute_api:servers:delete": "rule:instance_operator or rule:project_member_or_admin"
"os_compute_api:servers:start":  "rule:instance_operator or rule:project_member_or_admin"
"os_compute_api:servers:stop":   "rule:instance_operator or rule:project_member_or_admin"
"os_compute_api:servers:reboot": "rule:instance_operator or rule:project_member_or_admin"
# resize/migrate intentionally NOT listed → stay member/admin only
```

## Step 4 — Deploy the policy into the service (Kolla-Ansible)

oslo auto-loads `policy.yaml` from the service's config dir (`/etc/nova/`). In Kolla,
files reach that dir via `config.json`, which the container entrypoint copies on start.

```bash
# 1. drop the policy file in the live config dir + the persistence dir
sudo cp nova_policy.yaml /etc/kolla/nova-api/policy.yaml
sudo cp nova_policy.yaml /etc/kolla/config/nova/policy.yaml      # survives reconfigure

# 2. add a copy entry to /etc/kolla/nova-api/config.json:
#    { "source": "/var/lib/kolla/config_files/policy.yaml",
#      "dest": "/etc/nova/policy.yaml", "owner": "nova", "perm": "0644" }

# 3. restart so the entrypoint installs it
sudo docker restart nova_api
```
(`deploy_policy.sh` in this folder does steps 1–3 for both nova and neutron.)

Verify it loaded:
```bash
sudo docker exec nova_api oslopolicy-policy-generator --namespace nova | grep servers:create
# → "os_compute_api:servers:create": "rule:instance_operator or rule:project_member_or_admin"
```

## Step 5 — Bind the role to a group on a project

The policy says *what the role can do*; this says *who has the role, and where*:

```bash
openstack group create openstack-instance-ops
openstack role add --group openstack-instance-ops --project developers reader            # baseline read
openstack role add --group openstack-instance-ops --project developers instance-operator # the capability
```

Federation (the `keycloak-oidc-mapping`) then drops Keycloak users into that Keystone
group, so the chain is:

```
Keycloak group → mapping rule → Keystone group → role on project → policy.yaml decides the action
```

---

## To add a brand-new role (e.g. storage-operator)

1. `openstack role create storage-operator`
2. Find the Cinder targets: `oslopolicy-policy-generator --namespace cinder | grep volume`
3. Add to `cinder_policy.yaml`:
   ```yaml
   "storage_operator": "role:storage-operator and project_id:%(project_id)s"
   "volume:create": "rule:storage_operator or rule:..."
   ```
4. Deploy into `cinder-api` (same Kolla steps), restart.
5. `openstack role add --group <grp> --project <proj> storage-operator`

That is the entire pattern — every fine-grained role is these five steps.
