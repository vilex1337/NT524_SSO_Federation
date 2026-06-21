# Incident Response — detection → automated containment

A Flask webhook server (`responder.py`, port **9000**) receives alerts from Kibana
detection rules and runs **Ansible playbooks** to contain the incident: disable the
user, revoke Keycloak sessions, apply an AWS deny — with automatic restore after a
timeout. Runs as a **systemd service**.

```
Kibana detection rule ─webhook─► responder.py :9000 ─► ansible-playbook ─► Keycloak / AWS
```

## Layout

```
Incident_Response/
├── responder.py             Flask webhook server
├── auto_response.service    systemd unit
├── requirements.txt         flask, requests
├── .env.example             config template (copy → .env)
├── HOW_IT_WORKS.md          full attack→detection→response flow
├── PLAYBOOK_REFERENCE.md    playbook details
├── Playbooks/               Ansible playbooks + inventory + group_vars
│   ├── pb_disable_user.yml         pb_restore_user.yml
│   ├── pb_revoke_sessions.yml      pb_apply_aws_deny.yml
│   ├── pb_restore_aws_access.yml   pb_rotate_keycloak_keys.yml
│   ├── inventory.yml               group_vars/all.yml
└── Rules/                   Kibana detection rules + attack simulator
    ├── setup_kibana_rules.py       simulate_attack.py
```

## 1. Dependencies

```bash
cd Incident_Response
pip3 install -r requirements.txt          # flask, requests
pip3 install ansible
ansible-galaxy collection install community.general amazon.aws
```

## 2. Configure

```bash
cp .env.example .env
# Fill: KEYCLOAK_URL/ADMIN_USER/ADMIN_PASS/REALM, ES_URL/USER/PASS,
#       KIBANA_URL/USER/PASS, AWS_ACCOUNT_ID/ROLE_*, *_LOCKOUT_MIN
```
`Playbooks/group_vars/all.yml` reads `KEYCLOAK_ADMIN_PASS` from the environment; provide
AWS credentials on the host (instance profile or `aws configure`) for the AWS playbooks.

## 3. Install the systemd service

Edit `auto_response.service` so `User=` and the paths match this host, then:

```bash
sudo cp auto_response.service /etc/systemd/system/auto_response.service
sudo systemctl daemon-reload
sudo systemctl enable --now auto_response
curl http://localhost:9000/health        # → {"status":"ok"}
sudo journalctl -u auto_response -f
```

## 4. Create the Kibana detection rules + webhook connector

```bash
cd Rules
python3 setup_kibana_rules.py             # reads KIBANA_* from ../.env
# or: python3 setup_kibana_rules.py --no-auth
```

| Detection rule | Responder endpoint | Containment playbook |
|---|---|---|
| impossible travel | `/alert/impossible-travel` | revoke all sessions |
| AWS abuse | `/alert/aws-abuse` | per-user AWS deny |
| SAML replay | `/alert/saml-replay` | AWS deny + revoke KC sessions |
| rogue OIDC client created | `/alert/client-created` | revoke admin sessions |
| (manual) | `/restore/aws`, `/restore/user` | undo |

The Kibana connector must reach `http://<responder-host>:9000`.

## 5. Test end-to-end

```bash
cd Rules
python3 simulate_attack.py                # generates events that trip the rules
# watch journalctl -u auto_response -f → playbook runs, user contained
```

Locked accounts/AWS access auto-restore after `KEYCLOAK_LOCKOUT_MIN` / `AWS_LOCKOUT_MIN`
minutes. See `HOW_IT_WORKS.md` and `PLAYBOOK_REFERENCE.md` for the full flow.
