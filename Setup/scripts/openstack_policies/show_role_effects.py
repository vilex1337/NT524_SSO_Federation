#!/usr/bin/env python3
"""Show what each federated persona can/cannot do on OpenStack. Run ON the host."""
import requests, re, urllib3, time
urllib3.disable_warnings()
PUB="https://openstack.nt524project.uk"; IDP,PROTO="keycloak-oidc","openid"
IMAGE="5170c613-7e22-4885-ac0a-055f09660a8f"; FLAVOR="b445cf64-f5d6-430d-b6f7-b7cd956a3ac6"
NET="5b59e9a8-fdcb-419a-be05-3352c1b7cdc3"; SRV="560dbfb6-0d30-4134-8d52-45fd7a3e7b61"

USERS=[("demo_instance_op","instance-operator (cloud ops · compute)"),
       ("demo_network_op","network-operator (cloud ops · network)"),
       ("demo_developer","developer (workforce)")]

def login(u,p="__DEMO_USER_PASSWORD__"):
    url=f"{PUB}/v3/auth/OS-FEDERATION/identity_providers/{IDP}/protocols/{PROTO}/websso?origin={PUB}/auth/websso/"
    s=requests.Session(); s.verify=False
    r1=s.get(url,allow_redirects=False); r2=s.get(r1.headers['Location'],allow_redirects=True)
    a=re.search(r'action="([^"]+)"',r2.text).group(1).replace('&amp;','&')
    r3=s.post(a,data={"username":u,"password":p},allow_redirects=False)
    r4=s.get(r3.headers['Location'],allow_redirects=False); r5=s.get(r4.headers['Location'],allow_redirects=False)
    return re.search(r'value="([^"]+)"',r5.text).group(1)

def scope(uns):
    r=requests.post(f"{PUB}/v3/auth/tokens",verify=False,json={"auth":{"identity":{"methods":["token"],
      "token":{"id":uns}},"scope":{"project":{"name":"developers","domain":{"name":"Default"}}}}})
    b=r.json()["token"]
    cmp=next(e["url"].rstrip("/") for s in b["catalog"] if s["type"]=="compute" for e in s["endpoints"] if e["interface"]=="internal")
    net=next(e["url"].rstrip("/") for s in b["catalog"] if s["type"]=="network" for e in s["endpoints"] if e["interface"]=="internal")
    return r.headers["X-Subject-Token"],cmp,net

def H(t): return {"X-Auth-Token":t,"Content-Type":"application/json"}
def mark(code):
    return "  ✅ allowed " if code in (200,201,202,204) else ("  🚫 DENIED  " if code==403 else f"  ⚠️ {code}    ")

ACTIONS=["list VMs","list networks","reboot a VM","CREATE a VM","CREATE a network"]
print(f"\n{'ACTION':<20}" + "".join(f"{u.split('_',1)[1]:<18}" for u,_ in USERS))
print("-"*74)

results={a:{} for a in ACTIONS}
created=[]
for uname,desc in USERS:
    tok,cmp,net=scope(login(uname))
    short=uname.split('_',1)[1]
    # read
    results["list VMs"][short]=requests.get(f"{cmp}/servers",headers=H(tok),verify=False).status_code
    results["list networks"][short]=requests.get(f"{net}/v2.0/networks",headers=H(tok),verify=False).status_code
    # reboot existing VM
    rb=requests.post(f"{cmp}/servers/{SRV}/action",headers=H(tok),verify=False,json={"reboot":{"type":"SOFT"}})
    results["reboot a VM"][short]=rb.status_code
    time.sleep(2)
    # create VM
    cv=requests.post(f"{cmp}/servers",headers=H(tok),verify=False,json={"server":{"name":f"x-{short}",
       "imageRef":IMAGE,"flavorRef":FLAVOR,"networks":[{"uuid":NET}]}})
    results["CREATE a VM"][short]=cv.status_code
    if cv.status_code==202: created.append((tok,cmp,cv.json()["server"]["id"]))
    # create network
    cn=requests.post(f"{net}/v2.0/networks",headers=H(tok),verify=False,json={"network":{"name":f"x-{short}"}})
    results["CREATE a network"][short]=cn.status_code
    if cn.status_code==201: created.append((tok,net+"/v2.0/networks",cn.json()["network"]["id"],"net"))

for a in ACTIONS:
    row=f"{a:<20}"
    for u,_ in USERS:
        row+=f"{mark(results[a][u.split('_',1)[1]]):<18}"
    print(row)

# cleanup created resources
time.sleep(2)
for item in created:
    if len(item)==4: requests.delete(f"{item[1]}/{item[2]}",headers=H(item[0]),verify=False)
    else: requests.delete(f"{item[1]}/servers/{item[2]}",headers=H(item[0]),verify=False)

print("\nLegend:  ✅ allowed   🚫 DENIED (403, policy blocked)   ⚠️ other status")
print("Read (list) works for everyone via the baseline 'reader' role.")
print("Each persona can only WRITE in its own domain — that is the role boundary.\n")
