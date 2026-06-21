#!/usr/bin/env python3
"""
Configures Rocket.Chat OIDC SSO via Admin REST API.
Run this AFTER Rocket.Chat is up and you've run setup_keycloak_federation.py.

Usage:
  python3 configure_rocketchat.py \
    --rc-url http://<ip>:3000 \
    --rc-admin admin \
    --rc-pass <password> \
    --kc-url https://keycloak.nt524project.uk \
    --kc-realm multicloud \
    --kc-secret <client-secret-from-keycloak>
"""

import sys, time, argparse, requests

def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--rc-url",    default="http://localhost:3000")
    p.add_argument("--rc-admin",  default="admin")
    p.add_argument("--rc-pass",   default="admin123")
    p.add_argument("--kc-url",    default="https://keycloak.nt524project.uk")
    p.add_argument("--kc-realm",  default="multicloud")
    p.add_argument("--kc-secret", required=True)
    return p.parse_args()

def wait_for_rocketchat(rc_url, timeout=120):
    print(f"Waiting for Rocket.Chat at {rc_url} ...")
    for _ in range(timeout // 5):
        try:
            r = requests.get(f"{rc_url}/api/info", timeout=5)
            if r.status_code == 200:
                print(f"  ✔ Rocket.Chat up — version {r.json().get('info',{}).get('version','?')}")
                return True
        except Exception:
            pass
        time.sleep(5)
    return False

def rc_login(rc_url, username, password):
    r = requests.post(f"{rc_url}/api/v1/login",
                      json={"username": username, "password": password})
    r.raise_for_status()
    d = r.json()
    if d.get("status") != "success":
        raise RuntimeError(f"Login failed: {d}")
    return d["data"]["userId"], d["data"]["authToken"]

def rc_set(rc_url, uid, token, settings):
    headers = {"X-Auth-Token": token, "X-User-Id": uid}
    failed = []
    for key, value in settings.items():
        r = requests.post(f"{rc_url}/api/v1/settings/{key}",
                          json={"value": value}, headers=headers)
        if r.status_code == 200:
            print(f"  ✔ {key}")
        else:
            print(f"  ✘ {key}: {r.status_code} {r.text[:60]}")
            failed.append(key)
    return failed

def main():
    args = parse_args()
    RC_URL   = args.rc_url.rstrip("/")
    KC_URL   = args.kc_url
    KC_REALM = args.kc_realm
    SECRET   = args.kc_secret

    BASE = f"{KC_URL}/realms/{KC_REALM}/protocol/openid-connect"

    if not wait_for_rocketchat(RC_URL):
        print("Rocket.Chat not reachable. Is it running?")
        sys.exit(1)

    print(f"\nLogging in as {args.rc_admin}...")
    uid, token = rc_login(RC_URL, args.rc_admin, args.rc_pass)
    print("  ✔ Authenticated")

    print("\nConfiguring Keycloak OIDC SSO...")
    settings = {
        # Enable custom OAuth
        "Accounts_OAuth_Custom-Keycloak":                     True,
        "Accounts_OAuth_Custom-Keycloak-url":                 f"{KC_URL}/realms/{KC_REALM}",
        "Accounts_OAuth_Custom-Keycloak-token_path":          f"{BASE}/token",
        "Accounts_OAuth_Custom-Keycloak-token_sent_via":      "header",
        "Accounts_OAuth_Custom-Keycloak-identity_path":       f"{BASE}/userinfo",
        "Accounts_OAuth_Custom-Keycloak-authorize_path":      f"{BASE}/auth",
        "Accounts_OAuth_Custom-Keycloak-scope":               "openid profile email",
        "Accounts_OAuth_Custom-Keycloak-id":                  "rocketchat",
        "Accounts_OAuth_Custom-Keycloak-secret":              SECRET,
        # Field mapping — what Keycloak userinfo fields map to RC fields
        "Accounts_OAuth_Custom-Keycloak-login_style":         "popup",
        "Accounts_OAuth_Custom-Keycloak-username_field":      "preferred_username",
        "Accounts_OAuth_Custom-Keycloak-email_field":         "email",
        "Accounts_OAuth_Custom-Keycloak-name_field":          "name",
        "Accounts_OAuth_Custom-Keycloak-merge_users":         True,
        "Accounts_OAuth_Custom-Keycloak-merge_roles":         False,
        # Show "Login with Keycloak" button
        "Accounts_OAuth_Custom-Keycloak-show_button":         True,
        "Accounts_OAuth_Custom-Keycloak-button_label_text":   "Login with Keycloak SSO",
        "Accounts_OAuth_Custom-Keycloak-button_label_color":  "#FFFFFF",
        "Accounts_OAuth_Custom-Keycloak-button_color":        "#0055AA",
    }
    rc_set(RC_URL, uid, token, settings)

    print("\n✔ OIDC configured. Test:")
    print(f"  Open {RC_URL} → click 'Login with Keycloak SSO'")
    print(f"  Login once here → open the OTHER Rocket.Chat instance")
    print(f"  → Should log in automatically (same Keycloak session, no password prompt)")

if __name__ == "__main__":
    main()
