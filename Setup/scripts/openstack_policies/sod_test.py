#!/usr/bin/env python3
"""SoD test v2 — valid server body so the request reaches policy enforcement."""
import requests, re, urllib3
urllib3.disable_warnings()

PUB = "https://openstack.nt524project.uk"
IDP, PROTO = "keycloak-oidc", "openid"
IMAGE  = "5170c613-7e22-4885-ac0a-055f09660a8f"
FLAVOR = "b445cf64-f5d6-430d-b6f7-b7cd956a3ac6"

def login(u, p):
    url = f"{PUB}/v3/auth/OS-FEDERATION/identity_providers/{IDP}/protocols/{PROTO}/websso?origin={PUB}/auth/websso/"
    s = requests.Session(); s.verify = False
    r1 = s.get(url, allow_redirects=False)
    r2 = s.get(r1.headers['Location'], allow_redirects=True)
    a = re.search(r'action="([^"]+)"', r2.text).group(1).replace('&amp;', '&')
    r3 = s.post(a, data={"username": u, "password": p}, allow_redirects=False)
    r4 = s.get(r3.headers['Location'], allow_redirects=False)
    r5 = s.get(r4.headers['Location'], allow_redirects=False)
    return re.search(r'value="([^"]+)"', r5.text).group(1)

def scope(uns):
    r = requests.post(f"{PUB}/v3/auth/tokens", verify=False, json={
        "auth": {"identity": {"methods": ["token"], "token": {"id": uns}},
                 "scope": {"project": {"name": "developers", "domain": {"name": "Default"}}}}})
    tok = r.headers["X-Subject-Token"]; body = r.json()["token"]
    roles = [x["name"] for x in body["roles"]]
    eps = {svc["type"]: next(e["url"].rstrip("/") for e in svc["endpoints"] if e["interface"] == "internal")
           for svc in body["catalog"] if any(e["interface"] == "internal" for e in svc["endpoints"])}
    return tok, eps, roles

def H(tok): return {"X-Auth-Token": tok, "Content-Type": "application/json"}
def v(s):
    if s == 403: return "DENIED(403)"
    if s in (200, 201, 202): return f"ALLOWED({s})"
    return f"other({s})"

print(f"{'User':<18}{'Roles':<36}{'create server':<16}{'detail'}")
print("-" * 92)
cleanup_servers = []
for u, p in [("demo_instance_op", "__DEMO_USER_PASSWORD__"), ("demo_network_op", "__DEMO_USER_PASSWORD__")]:
    tok, eps, roles = scope(login(u, p))
    cmp = eps["compute"]
    r = requests.post(f"{cmp}/servers", headers=H(tok), verify=False, timeout=30,
                      json={"server": {"name": f"sod-srv-{u}", "imageRef": IMAGE,
                                       "flavorRef": FLAVOR, "networks": [{"uuid": "edd8d32f-08ce-4731-901b-a6a117e12c4e"}]}})
    detail = ""
    if r.status_code == 202:
        cleanup_servers.append((tok, cmp, r.json()["server"]["id"]))
    else:
        try: detail = list(r.json().values())[0].get("message", "")[:55]
        except Exception: detail = r.text[:55]
    print(f"{u:<18}{str(roles):<36}{v(r.status_code):<16}{detail}")

import time
if cleanup_servers:
    time.sleep(3)
    for tok, cmp, sid in cleanup_servers:
        requests.delete(f"{cmp}/servers/{sid}", headers=H(tok), verify=False, timeout=20)
    print(f"\n(cleaned up {len(cleanup_servers)} test server(s))")

print("""
Expected: demo_instance_op ALLOWED(202) , demo_network_op DENIED(403)
""")
