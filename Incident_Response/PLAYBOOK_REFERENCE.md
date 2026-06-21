# Auto-Response Playbook Reference

## Prerequisites

```bash
# Load environment variables before running any playbook
cd /home/viles/study/NT524/auto_response
set -a; source .env; set +a
```

---

## Playbooks

### CONTAINMENT

**Disable a user account** (brute force, compromised account)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_disable_user.yml -e username=alice
```

**Revoke all active sessions for a user** (impossible travel, session hijack)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_revoke_sessions.yml -e username=alice
```

**Block all AWS access on the federated role** (AWS API abuse)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_apply_aws_deny.yml
```

---

### ERADICATION

**Disable the SAML provider in AWS** (compromised IdP / SAML forgery)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_disable_aws_saml.yml
```

**Rotate Keycloak realm signing keys** (key compromise)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_rotate_keycloak_keys.yml
```

---

### RECOVERY

**Re-enable a disabled user** (after investigation is complete)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_restore_user.yml -e username=alice
```

**Restore AWS federated access** (remove EmergencyDeny + restore SAML trust)
```bash
ansible-playbook -i ansible/inventory.yml ansible/pb_restore_aws_access.yml
```

---

## Flask Server (responder.py)

**Start manually**
```bash
set -a; source .env; set +a
python3 responder.py
```

**Via systemd**
```bash
sudo systemctl start auto_response
sudo systemctl stop auto_response
sudo systemctl restart auto_response
sudo systemctl status auto_response
```

**Health check**
```bash
curl http://localhost:9000/health
```

**Trigger an alert endpoint manually** (for testing without Kibana)
```bash
curl -X POST http://localhost:9000/alert/brute-force       -H "Content-Type: application/json" -d '{}'
curl -X POST http://localhost:9000/alert/impossible-travel -H "Content-Type: application/json" -d '{}'
curl -X POST http://localhost:9000/alert/aws-abuse         -H "Content-Type: application/json" -d '{}'
curl -X POST http://localhost:9000/alert/admin-anomaly     -H "Content-Type: application/json" -d '{}'
```

**Restore manually after investigation**
```bash
curl -X POST http://localhost:9000/restore/user -H "Content-Type: application/json" -d '{"username": "alice"}'
curl -X POST http://localhost:9000/restore/aws  -H "Content-Type: application/json" -d '{}'
```

---

## View Response Logs

**Live log stream**
```bash
tail -f /var/log/auto_response.log
```

**Last 50 lines**
```bash
tail -50 /var/log/auto_response.log
```

**Search for a specific event**
```bash
grep "brute-force\|ANSIBLE\|ALERT" /var/log/auto_response.log
```

**Via systemd journal** (if running as service)
```bash
journalctl -u auto_response -f
journalctl -u auto_response --since "1 hour ago"
```
