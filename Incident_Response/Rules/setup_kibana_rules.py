#!/usr/bin/env python3
"""
Setup script — creates all 8 Security detection rules in Kibana.
Run once after Kibana is up. Safe to re-run (overwrites existing rules by name).

Usage:
  python3 setup_kibana_rules.py                  # reads KIBANA_USER/KIBANA_PASS from .env
  python3 setup_kibana_rules.py --no-auth        # for ES with security disabled
"""

import os, sys, json, requests

KIBANA_URL  = os.environ.get("KIBANA_URL",  "http://localhost:5601")
KIBANA_USER = os.environ.get("KIBANA_USER", "elastic")
KIBANA_PASS = os.environ.get("KIBANA_PASS", "")

NO_AUTH = "--no-auth" in sys.argv

SESSION = requests.Session()
SESSION.headers.update({"kbn-xsrf": "true", "Content-Type": "application/json"})
if not NO_AUTH and KIBANA_PASS:
    SESSION.auth = (KIBANA_USER, KIBANA_PASS)


# ──────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────

def get_or_create_connector(name, url):
    """Return existing connector ID or create a new webhook connector."""
    r = SESSION.get(f"{KIBANA_URL}/api/actions/connectors")
    r.raise_for_status()
    for c in r.json():
        if c.get("name") == name:
            return c["id"]

    r = SESSION.post(f"{KIBANA_URL}/api/actions/connector", json={
        "name": name,
        "connector_type_id": ".webhook",
        "config": {"method": "POST", "url": url, "hasAuth": False,
                   "headers": {"Content-Type": "application/json"}},
        "secrets": {}
    })
    r.raise_for_status()
    cid = r.json()["id"]
    print(f"  Created connector '{name}'  id={cid[:8]}")
    return cid


def delete_rule_by_name(name):
    r = SESSION.get(f"{KIBANA_URL}/api/detection_engine/rules/_find?filter=alert.attributes.name:{json.dumps(name)}")
    if r.ok:
        for rule in r.json().get("data", []):
            SESSION.delete(f"{KIBANA_URL}/api/detection_engine/rules?id={rule['id']}")


def create_rule(rule):
    delete_rule_by_name(rule["name"])
    r = SESSION.post(f"{KIBANA_URL}/api/detection_engine/rules", json=rule)
    if r.status_code in (200, 201):
        d = r.json()
        print(f"  ✔  [{d['severity'].upper():8}]  {d['name']}")
        return d
    else:
        print(f"  ✘  {rule['name']}  HTTP {r.status_code}: {r.text[:120]}")
        return None


def action(connector_id):
    return [{
        "group": "default",
        "action_type_id": ".webhook",
        "id": connector_id,
        "params": {"body": json.dumps({
            "rule":     "{{rule.name}}",
            "alert_id": "{{alert.id}}",
            "severity": "{{rule.severity}}"
        })},
        "frequency": {"summary": False, "throttle": None, "notifyWhen": "onActiveAlert"}
    }]


# ──────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────

def main():
    RESPONDER = "http://172.23.0.1:9000"

    # ── Check connectivity ──────────────────────────────────────
    try:
        r = SESSION.get(f"{KIBANA_URL}/api/status")
        r.raise_for_status()
        print(f"✔ Kibana reachable  (status: {r.json().get('status',{}).get('overall',{}).get('level','?')})")
    except Exception as e:
        print(f"✘ Cannot reach Kibana at {KIBANA_URL}: {e}")
        sys.exit(1)

    # ── Init detection engine ───────────────────────────────────
    r = SESSION.post(f"{KIBANA_URL}/api/detection_engine/index")
    if r.status_code in (200, 201):
        print("✔ Detection engine index ready")
    elif r.status_code == 409:
        print("✔ Detection engine index already exists")
    else:
        print(f"⚠ Detection engine init: HTTP {r.status_code} — {r.text[:80]}")

    # ── Connectors ──────────────────────────────────────────────
    print("\nConnectors:")
    C = {
        "travel":  get_or_create_connector("AutoResponse-ImpossibleTravel", f"{RESPONDER}/alert/impossible-travel"),
        "saml":    get_or_create_connector("AutoResponse-SAMLReplay",       f"{RESPONDER}/alert/saml-replay"),
        "aws":     get_or_create_connector("AutoResponse-AWSAbuse",         f"{RESPONDER}/alert/aws-abuse"),
        "client":  get_or_create_connector("AutoResponse-ClientCreated",    f"{RESPONDER}/alert/client-created"),
    }

    # ── Detection rules ─────────────────────────────────────────
    print("\nDetection rules:")
    rules = [
        {
            "name": "R1 - Impossible Travel / Multi-IP SSO Login",
            "description": "Same user authenticated from 2+ distinct IPs within 60 minutes. Indicates session hijacking or stolen credentials used concurrently.",
            "type": "threshold",
            "severity": "high", "risk_score": 73,
            "tags": ["Federation SSO", "R1", "T1550 - Use Alternate Authentication Material", "Keycloak"],
            "index": ["keycloak-logs-*"],
            "query": "event_action: LOGIN", "language": "kuery",
            "threshold": {"field": ["username"], "value": 1,
                          "cardinality": [{"field": "source_ip", "value": 1}]},
            "from": "now-5m", "interval": "1m",
            "alert_suppression": {"group_by": ["username"], "duration": {"value": 5, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["travel"]),
        },
        {
            "name": "R3 - SAML Assertion Replay",
            "description": "Same SAML assertion ID used more than once in 5 minutes. Indicates a captured assertion is being replayed to gain unauthorised AWS access.",
            "type": "threshold",
            "severity": "critical", "risk_score": 91,
            "tags": ["Federation SSO", "R3", "T1606.002 - SAML Tokens", "AWS"],
            "index": ["aws-cloudtrail-logs-*"],
            "query": "event_action: AssumeRoleWithSAML", "language": "kuery",
            "threshold": {"field": ["saml_assertion_id"], "value": 2, "cardinality": []},
            "from": "now-5m", "interval": "1m",
            "alert_suppression": {"group_by": ["username"], "duration": {"value": 5, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["saml"]),
        },
        {
            "name": "R4 - AssumeRole Volume Spike",
            "description": "More than 5 AssumeRoleWithSAML calls by the same user in 10 minutes. Indicates automated abuse of federated access.",
            "type": "threshold",
            "severity": "high", "risk_score": 73,
            "tags": ["Federation SSO", "R4", "T1078.004 - Cloud Accounts", "AWS"],
            "index": ["aws-cloudtrail-logs-*"],
            "query": "event_action: AssumeRoleWithSAML", "language": "kuery",
            "threshold": {"field": ["username"], "value": 5, "cardinality": []},
            "from": "now-10m", "interval": "2m",
            "alert_suppression": {"group_by": ["username"], "duration": {"value": 10, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["aws"]),
        },
        {
            "name": "R5 - New IdP Client Created",
            "description": "A new SAML or OIDC client was registered in Keycloak. An attacker with admin access could create a rogue service provider.",
            "type": "query",
            "severity": "high", "risk_score": 73,
            "tags": ["Federation SSO", "R5", "T1136 - Create Account", "Keycloak"],
            "index": ["keycloak-logs-*"],
            "query": "event_action: CREATE AND resource_type: CLIENT", "language": "kuery",
            "from": "now-5m", "interval": "2m",
            "alert_suppression": {"group_by": ["resource_type"], "duration": {"value": 5, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["client"]),
        },
        {
            "name": "AWS High-Risk API Call by Federated User",
            "description": "A federated user performed a high-risk IAM operation that could indicate privilege escalation or persistence.",
            "type": "query",
            "severity": "critical", "risk_score": 91,
            "tags": ["Federation SSO", "T1078.004 - Cloud Accounts", "T1098 - Account Manipulation", "AWS"],
            "index": ["aws-cloudtrail-logs-*"],
            "query": "event_action: (DeleteRole OR DeleteSAMLProvider OR UpdateSAMLProvider OR AttachRolePolicy OR PutRolePolicy OR UpdateAssumeRolePolicy OR CreateSAMLProvider OR AddUserToGroup OR CreateAccessKey)",
            "language": "kuery",
            "from": "now-10m", "interval": "2m",
            "alert_suppression": {"group_by": ["username"], "duration": {"value": 10, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["aws"]),
        },
        {
            "name": "R7 - Refresh Token Used from New IP",
            "description": "Same user's refresh token used from 2+ IPs within 5 minutes. Indicates a stolen refresh token used by an attacker on a different device.",
            "type": "threshold",
            "severity": "medium", "risk_score": 50,
            "tags": ["Federation SSO", "R7", "T1539 - Steal Web Session Cookie", "Keycloak"],
            "index": ["keycloak-logs-*"],
            "query": "event_action: REFRESH_TOKEN", "language": "kuery",
            "threshold": {"field": ["username"], "value": 1,
                          "cardinality": [{"field": "source_ip", "value": 1}]},
            "from": "now-5m", "interval": "1m",
            "alert_suppression": {"group_by": ["username"], "duration": {"value": 5, "unit": "m"}, "missing_fields_strategy": "suppress"},
            "actions": action(C["travel"]),
        },
    ]

    for rule in rules:
        create_rule(rule)

    print("\n✔ Done. Go to: Security → Rules → Detection rules (SIEM)")
    print(f"   Alerts view: {KIBANA_URL}/app/security/alerts")


if __name__ == "__main__":
    main()
