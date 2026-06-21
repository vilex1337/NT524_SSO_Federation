#!/usr/bin/env python3
"""
Federation SSO Auto-Response Server
Receives webhooks from Kibana alerts and triggers Ansible playbooks.

Endpoints:
  GET  /health                  - health check
  POST /alert/impossible-travel - revoke all sessions  (pb_revoke_sessions.yml)
  POST /alert/aws-abuse         - per-user AWS deny    (pb_apply_aws_deny.yml)
  POST /alert/saml-replay       - per-user AWS deny + revoke Keycloak sessions
  POST /alert/client-created    - revoke admin sessions (pb_revoke_sessions.yml)
  POST /restore/aws             - {"username":"alice"} remove user deny policy
  POST /restore/user            - {"username":"alice"} re-enable user account
"""

import os
import logging
import subprocess
import threading
import requests
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify

ANSIBLE_DIR = os.path.join(os.path.dirname(__file__), "ansible")

# ──────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    handlers=[
        logging.FileHandler("/var/log/auto_response.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger(__name__)

# Suppress Flask/Werkzeug request lines and ANSI color codes from the log file
logging.getLogger("werkzeug").setLevel(logging.ERROR)

app = Flask(__name__)

# ──────────────────────────────────────────────
# Config (loaded from environment / .env)
# ──────────────────────────────────────────────
KEYCLOAK_ADMIN_USER    = os.environ.get("KEYCLOAK_ADMIN_USER",    "__KEYCLOAK_ADMIN_USER__")
KEYCLOAK_ADMIN_PASS    = os.environ.get("KEYCLOAK_ADMIN_PASS",    "")
ES_URL                 = os.environ.get("ES_URL",                 "http://localhost:9200")
ES_AUTH                = (os.environ.get("ES_USER", ""), os.environ.get("ES_PASS", "")) \
                         if os.environ.get("ES_USER") else None
KEYCLOAK_LOCKOUT_MIN   = int(os.environ.get("KEYCLOAK_LOCKOUT_MIN", "30"))
AWS_LOCKOUT_MIN        = int(os.environ.get("AWS_LOCKOUT_MIN",       "2"))

# tracks pending auto-restore timers per username (Keycloak and AWS separately)
_restore_timers:     dict[str, threading.Timer] = {}
_aws_restore_timers: dict[str, threading.Timer] = {}


# ══════════════════════════════════════════════
# Elasticsearch event writer
# ══════════════════════════════════════════════

def es_log(event_type, details: dict):
    """
    Write an auto-response event to auto-response-logs-YYYY.MM.dd in ES.
    Non-blocking — failures are logged but do not abort the alert handler.
    """
    now = datetime.now(timezone.utc)
    index = f"auto-response-logs-{now.strftime('%Y.%m.%d')}"
    doc = {
        "@timestamp": now.isoformat(),
        "event_type":  event_type,
        "service":     "auto-response",
        **details
    }
    try:
        requests.post(
            f"{ES_URL}/{index}/_doc",
            json=doc,
            headers={"Content-Type": "application/json"},
            auth=ES_AUTH,
            timeout=5
        )
    except Exception as e:
        log.warning(f"[ES-LOG] Failed to index event: {e}")


# ══════════════════════════════════════════════
# Ansible runner
# ══════════════════════════════════════════════

def run_playbook(playbook_file, extra_vars=None):
    """Run an Ansible playbook and return (success, output)."""
    cmd = [
        "ansible-playbook",
        "-i", os.path.join(ANSIBLE_DIR, "inventory.yml"),
        os.path.join(ANSIBLE_DIR, playbook_file)
    ]
    if extra_vars:
        for k, v in extra_vars.items():
            cmd.extend(["-e", f"{k}={v}"])

    env = {**os.environ, "KEYCLOAK_ADMIN_PASS": KEYCLOAK_ADMIN_PASS}

    log.info(f"[ANSIBLE] Running: {playbook_file} extra_vars={extra_vars}")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
    success = result.returncode == 0

    if success:
        log.info(f"[ANSIBLE] ✔ {playbook_file} succeeded")
    else:
        log.error(f"[ANSIBLE] ✘ {playbook_file} failed:\n{result.stderr}")

    es_log("playbook_result", {
        "playbook":   playbook_file,
        "extra_vars": extra_vars or {},
        "success":    success,
        "outcome":    "success" if success else "failure",
    })

    return success, result.stdout


# ══════════════════════════════════════════════
# Auto-restore (temporary lockout)
# ══════════════════════════════════════════════

def _do_restore(username):
    """Called by the timer thread after KEYCLOAK_LOCKOUT_MIN minutes."""
    log.info(f"[AUTO-RESTORE] Lockout expired for '{username}' — re-enabling account")
    ok, _ = run_playbook("pb_restore_user.yml", {"username": username})
    if ok:
        log.info(f"[AUTO-RESTORE] ✔ '{username}' re-enabled after {KEYCLOAK_LOCKOUT_MIN} min lockout")
    else:
        log.error(f"[AUTO-RESTORE] ✘ Failed to re-enable '{username}' — manual restore needed")
    _restore_timers.pop(username, None)


def _do_aws_restore(username):
    log.info(f"[AWS-RESTORE] Lockout expired for '{username}' — removing EmergencyDeny policy")
    ok, _ = run_playbook("pb_restore_aws_access.yml", {"username": username})
    if ok:
        log.info(f"[AWS-RESTORE] ✔ '{username}' AWS access restored after {AWS_LOCKOUT_MIN} min")
    else:
        log.error(f"[AWS-RESTORE] ✘ Failed to restore '{username}' — run: POST /restore/aws {{\"username\":\"{username}\"}}")
    _aws_restore_timers.pop(username, None)


def schedule_aws_restore(username):
    existing = _aws_restore_timers.pop(username, None)
    if existing:
        existing.cancel()
        log.info(f"[AWS-RESTORE] Reset AWS lockout timer for '{username}' (re-triggered)")

    timer = threading.Timer(AWS_LOCKOUT_MIN * 60, _do_aws_restore, args=[username])
    timer.daemon = True
    timer.start()
    _aws_restore_timers[username] = timer
    log.info(f"[AWS-RESTORE] '{username}' AWS deny will be auto-removed in {AWS_LOCKOUT_MIN} min")


def schedule_auto_restore(username):
    """
    Disable is temporary: schedule a re-enable after KEYCLOAK_LOCKOUT_MIN minutes.
    If a timer already exists for this user (re-triggered attack), reset the clock.
    """
    existing = _restore_timers.pop(username, None)
    if existing:
        existing.cancel()
        log.info(f"[AUTO-RESTORE] Reset lockout timer for '{username}' (re-triggered attack)")

    timer = threading.Timer(KEYCLOAK_LOCKOUT_MIN * 60, _do_restore, args=[username])
    timer.daemon = True
    timer.start()
    _restore_timers[username] = timer
    log.info(f"[AUTO-RESTORE] '{username}' will be auto-restored in {KEYCLOAK_LOCKOUT_MIN} min")


# ══════════════════════════════════════════════
# Alert logger — structured block format
# ══════════════════════════════════════════════

def log_alert(rule, severity, fields: dict, response: list):
    """
    Emit a structured alert block to the log file and index it in ES.

    Example output:
    ┌─ ALERT ──────────────────────────────────────────────┐
    │  Rule       : Brute Force Login Attack
    │  Severity   : HIGH
    │  Username   : alice
    │  Attacker IP: 198.51.100.42
    │  Attempts   : 15 in last 10 min
    │  Response   : Account disabled 30 min | auto-restore scheduled
    └──────────────────────────────────────────────────────┘
    """
    width = 54
    lines = [
        f"  Rule      : {rule}",
        f"  Severity  : {severity}",
    ]
    for k, v in fields.items():
        lines.append(f"  {k:<10}: {v}")
    lines.append(f"  Response  : {' | '.join(response)}")

    border = "─" * width
    log.warning(f"\n┌─ ALERT {border}┐")
    for line in lines:
        log.warning(f"│{line}")
    log.warning(f"└{'─' * (width + 8)}┘")

    es_log("alert", {
        "rule": rule,
        "severity": severity,
        "response": response,
        **{k.lower().replace(" ", "_"): v for k, v in fields.items()}
    })


# ══════════════════════════════════════════════
# Elasticsearch context queries — return rich dicts
# ══════════════════════════════════════════════

def find_saml_replay_context():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(minutes=30)).isoformat()
    r = requests.post(
        f"{ES_URL}/aws-cloudtrail-logs-*/_search",
        json={
            "query": {"bool": {
                "must": [{"term": {"event_action": "AssumeRoleWithSAML"}}],
                "filter": [{"range": {"@timestamp": {"gte": since}}}]
            }},
            "size": 10,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "aggs": {"unique_ips": {"cardinality": {"field": "source_ip"}}}
        },
        headers={"Content-Type": "application/json"}, auth=ES_AUTH, timeout=10
    )
    r.raise_for_status()
    data  = r.json()
    hits  = data.get("hits", {}).get("hits", [])
    total = data.get("hits", {}).get("total", {}).get("value", 0)
    if not hits:
        return {"username": None, "saml_assertion_id": None, "replay_count": 0, "source_ips": []}
    src           = hits[0]["_source"]
    session_name  = src.get("aws_session_name") or src.get("username")
    assertion_ids = list({h["_source"].get("saml_assertion_id") for h in hits if h["_source"].get("saml_assertion_id")})
    source_ips    = list({h["_source"].get("source_ip") for h in hits if h["_source"].get("source_ip")})
    return {
        "username":         session_name,
        "saml_assertion_id": src.get("saml_assertion_id"),
        "replay_count":     total,
        "source_ips":       source_ips,
        "assertion_ids":    assertion_ids,
    }


def find_aws_abuse_context():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(minutes=30)).isoformat()
    high_risk = [
        "DeleteRole", "DeleteSAMLProvider", "UpdateSAMLProvider",
        "AttachRolePolicy", "PutRolePolicy", "UpdateAssumeRolePolicy",
        "CreateSAMLProvider", "AddUserToGroup", "CreateAccessKey"
    ]
    r = requests.post(
        f"{ES_URL}/aws-cloudtrail-logs-*/_search",
        json={
            "query": {"bool": {
                "must": [{"terms": {"event_action": high_risk}}],
                "filter": [{"range": {"@timestamp": {"gte": since}}}]
            }},
            "size": 20,
            "sort": [{"@timestamp": {"order": "desc"}}]
        },
        headers={"Content-Type": "application/json"}, auth=ES_AUTH, timeout=10
    )
    r.raise_for_status()
    hits = r.json().get("hits", {}).get("hits", [])
    if not hits:
        return {"username": None, "api_calls": [], "source_ip": None}
    src = hits[0]["_source"]
    return {
        "username":  src.get("aws_session_name") or src.get("username"),
        "source_ip": src.get("source_ip"),
        "api_calls": list({h["_source"].get("event_action") for h in hits if h["_source"].get("event_action")}),
        "event_count": len(hits),
    }


def find_new_client_context():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(minutes=30)).isoformat()
    r = requests.post(
        f"{ES_URL}/keycloak-logs-*/_search",
        json={
            "query": {"bool": {
                "must": [
                    {"term": {"event_action": "CREATE"}},
                    {"term": {"resource_type": "CLIENT"}}
                ],
                "filter": [{"range": {"@timestamp": {"gte": since}}}]
            }},
            "size": 5,
            "sort": [{"@timestamp": {"order": "desc"}}]
        },
        headers={"Content-Type": "application/json"}, auth=ES_AUTH, timeout=10
    )
    r.raise_for_status()
    hits = r.json().get("hits", {}).get("hits", [])
    if not hits:
        return {"client_path": None, "admin_user": KEYCLOAK_ADMIN_USER, "client_count": 0}
    src = hits[0]["_source"]
    return {
        "client_path":  src.get("resource_path", "unknown"),
        "admin_user":   src.get("username", KEYCLOAK_ADMIN_USER),
        "client_count": len(hits),
        "source_ip":    src.get("source_ip"),
    }


def find_impossible_travel_context():
    now = datetime.now(timezone.utc)
    since = (now - timedelta(minutes=30)).isoformat()
    r = requests.post(
        f"{ES_URL}/keycloak-logs-*/_search",
        json={
            "query": {"bool": {
                "must": [{"term": {"event_action": "LOGIN"}}],
                "filter": [{"range": {"@timestamp": {"gte": since}}}]
            }},
            "size": 0,
            "aggs": {
                "by_user": {
                    "terms": {"field": "username", "size": 20},
                    "aggs": {
                        "unique_ips": {"cardinality": {"field": "source_ip"}},
                        "ips":        {"terms":       {"field": "source_ip", "size": 10}}
                    }
                }
            }
        },
        headers={"Content-Type": "application/json"}, auth=ES_AUTH, timeout=10
    )
    r.raise_for_status()
    buckets = r.json().get("aggregations", {}).get("by_user", {}).get("buckets", [])
    results = []
    for b in buckets:
        ip_count = b.get("unique_ips", {}).get("value", 0)
        if ip_count >= 2:
            results.append({
                "username":  b["key"],
                "ip_count":  ip_count,
                "source_ips": [ip["key"] for ip in b.get("ips", {}).get("buckets", [])],
            })
    return results


# ══════════════════════════════════════════════
# Webhook endpoints
# ══════════════════════════════════════════════

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "keycloak_lockout_min": KEYCLOAK_LOCKOUT_MIN,
        "aws_lockout_min": AWS_LOCKOUT_MIN,
        "pending_keycloak_restores": list(_restore_timers.keys()),
        "pending_aws_restores": list(_aws_restore_timers.keys())
    }), 200


@app.route("/alert/impossible-travel", methods=["POST"])
def alert_impossible_travel():
    try:
        entries = find_impossible_travel_context()
        for ctx in entries:
            log_alert(
                rule     = "R1 — Impossible Travel",
                severity = "HIGH",
                fields   = {
                    "Username"  : ctx["username"],
                    "Source IPs": ", ".join(ctx["source_ips"]),
                    "IP Count"  : str(ctx["ip_count"]),
                },
                response = ["All Keycloak sessions revoked"]
            )
        actions = []
        for ctx in entries:
            ok, _ = run_playbook("pb_revoke_sessions.yml", {"username": ctx["username"]})
            actions.append({"playbook": "pb_revoke_sessions.yml", "username": ctx["username"], "success": ok})

    except Exception as e:
        log.error(f"[ERROR] impossible-travel: {e}")
        return jsonify({"status": "error", "detail": str(e)}), 500

    return jsonify({"status": "executed", "actions": actions}), 200


@app.route("/alert/aws-abuse", methods=["POST"])
def alert_aws_abuse():
    try:
        ctx      = find_aws_abuse_context()
        username = ctx["username"]
        log_alert(
            rule     = "AWS High-Risk API Call",
            severity = "CRITICAL",
            fields   = {
                "Username"  : username or "unknown",
                "Source IP" : ctx.get("source_ip") or "unknown",
                "API Calls" : ", ".join(ctx.get("api_calls", [])),
                "Event Count": str(ctx.get("event_count", 0)),
            },
            response = [f"EmergencyDeny applied to IAM role for {username}",
                        f"auto-restore in {AWS_LOCKOUT_MIN} min"]
        )
        ok = False
        if username:
            ok, _ = run_playbook("pb_apply_aws_deny.yml", {"username": username})
            if ok:
                schedule_aws_restore(username)
        else:
            log.error("[ALERT] AWS abuse — could not identify federated user; skipping deny (manual action required)")

    except Exception as e:
        log.error(f"[ERROR] aws-abuse: {e}")
        return jsonify({"status": "error", "detail": str(e)}), 500

    return jsonify({"status": "executed", "username": username,
                    "playbook": "pb_apply_aws_deny.yml", "success": ok}), 200


@app.route("/alert/saml-replay", methods=["POST"])
def alert_saml_replay():
    try:
        ctx          = find_saml_replay_context()
        username     = ctx["username"]
        assertion_id = ctx["saml_assertion_id"]
        log_alert(
            rule     = "R3 — SAML Assertion Replay",
            severity = "CRITICAL",
            fields   = {
                "Username"    : username or "unknown",
                "Assertion ID": assertion_id or "unknown",
                "Replay Count": str(ctx["replay_count"]),
                "Source IPs"  : ", ".join(ctx["source_ips"]),
            },
            response = [f"EmergencyDeny on IAM role for {username} ({AWS_LOCKOUT_MIN} min)",
                        "Keycloak sessions revoked",
                        "SAML provider NOT disabled (DoS risk — manual step)"]
        )
        actions = []
        if username:
            ok1, _ = run_playbook("pb_apply_aws_deny.yml", {"username": username})
            if ok1:
                schedule_aws_restore(username)
            ok2, _ = run_playbook("pb_revoke_sessions.yml", {"username": username})
            actions = [
                {"playbook": "pb_apply_aws_deny.yml",  "username": username, "success": ok1},
                {"playbook": "pb_revoke_sessions.yml", "username": username, "success": ok2},
            ]
        else:
            log.warning("[ALERT] SAML replay — no username found; skipping playbooks")

    except Exception as e:
        log.error(f"[ERROR] saml-replay: {e}")
        return jsonify({"status": "error", "detail": str(e)}), 500

    return jsonify({"status": "executed", "username": username,
                    "saml_assertion_id": assertion_id, "actions": actions}), 200


@app.route("/alert/client-created", methods=["POST"])
def alert_client_created():
    try:
        ctx = find_new_client_context()
        client_path = ctx["client_path"]
        admin_user  = ctx["admin_user"]
        log_alert(
            rule     = "R5 — Unauthorized IdP Client Created",
            severity = "HIGH",
            fields   = {
                "Admin User"  : admin_user,
                "Client Path" : client_path or "unknown",
                "Client Count": str(ctx.get("client_count", 1)),
                "Source IP"   : ctx.get("source_ip") or "unknown",
            },
            response = ["Admin sessions revoked (master realm)",
                        f"Review and delete client at {client_path} (manual)"]
        )
        ok, _ = run_playbook("pb_revoke_sessions.yml", {"username": admin_user, "realm": "master"})

    except Exception as e:
        log.error(f"[ERROR] client-created: {e}")
        return jsonify({"status": "error", "detail": str(e)}), 500

    return jsonify({
        "status": "executed",
        "playbook": "pb_revoke_sessions.yml",
        "admin_user": admin_user,
        "suspicious_client": client_path,
        "success": ok,
        "note": f"Review and manually delete client at {client_path}"
    }), 200


# ══════════════════════════════════════════════
# Restore endpoints (call manually after investigation)
# ══════════════════════════════════════════════

@app.route("/restore/aws", methods=["POST"])
def restore_aws():
    data = request.json or {}
    username = data.get("username")
    if not username:
        return jsonify({"error": "username is required — specify which user's deny policy to remove"}), 400
    try:
        ok, _ = run_playbook("pb_restore_aws_access.yml", {"username": username})
    except Exception as e:
        return jsonify({"status": "error", "detail": str(e)}), 500
    return jsonify({"status": "restored", "playbook": "pb_restore_aws_access.yml",
                    "user": username, "success": ok}), 200


@app.route("/restore/user", methods=["POST"])
def restore_user():
    data = request.json or {}
    username = data.get("username")
    if not username:
        return jsonify({"error": "username is required"}), 400
    try:
        ok, _ = run_playbook("pb_restore_user.yml", {"username": username})
    except Exception as e:
        return jsonify({"status": "error", "detail": str(e)}), 500
    return jsonify({"status": "restored", "playbook": "pb_restore_user.yml", "user": username, "success": ok}), 200


if __name__ == "__main__":
    log.info("Auto-Response Server starting on port 9000")
    app.run(host="0.0.0.0", port=9000, debug=False)
