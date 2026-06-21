# 0 · Cloudflared Tunnel — TLS for every endpoint

Every public endpoint is served over HTTPS through **Cloudflare Tunnels** (`cloudflared`).
Each tunnel makes an outbound connection to Cloudflare's edge (no inbound ports opened on
the host), and Cloudflare terminates TLS on a `*.nt524project.uk` hostname.

Each node that serves something runs its **own tunnel**, matching the node topology:

```
                              Cloudflare edge (TLS on *.nt524project.uk)
            ┌──────────────────────┬───────────────────────┬──────────────────────┐
   ┌────────┴─────────┐   ┌─────────┴──────────┐   ┌─────────┴────────────────┐
   │ Keycloak node     │   │ SIEM / ELK node     │   │ OpenStack node            │
   │ keycloak. → :8080 │   │ siem.     → :5601   │   │ openstack. → :8088        │
   └───────────────────┘   │ logstash. → tcp:5044│   │ chat-os.   → <RC-VM>:3000 │
                           └─────────────────────┘   └───────────────────────────┘
```

## Ingress map

| Hostname | Node | Local target | Service |
|---|---|---|---|
| `keycloak.nt524project.uk` | Keycloak + Database | `http://localhost:8080` | Keycloak (IdP) |
| `siem.nt524project.uk` | SIEM / ELK | `http://localhost:5601` | Kibana (SIEM dashboards) |
| `logstash.nt524project.uk` | SIEM / ELK | `tcp://localhost:5044` | Logstash beats input (TCP) |
| `openstack.nt524project.uk` | OpenStack | `http://localhost:8088` | Horizon + Keystone |
| `chat-os.nt524project.uk` | OpenStack | `http://<rocketchat-vm-ip>:3000` | Rocket.Chat (VM on OpenStack) |

## 1. Install cloudflared (on each node that exposes services)

```bash
curl -L -o cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
sudo dpkg -i cloudflared.deb
```

## 2. Create a tunnel per node

```bash
cloudflared tunnel login                          # authorize the nt524project.uk zone
cloudflared tunnel create nt524-<node>            # creates tunnel + ~/.cloudflared/<ID>.json
```

## 3. Config — `/etc/cloudflared/config.yml` (one per node)

**Keycloak + Database node:**
```yaml
tunnel: <KEYCLOAK_TUNNEL_ID>
credentials-file: /etc/cloudflared/<KEYCLOAK_TUNNEL_ID>.json
ingress:
  - hostname: keycloak.nt524project.uk
    service: http://localhost:8080
    originRequest:
      httpHostHeader: keycloak.nt524project.uk
  - service: http_status:404
```

**SIEM / ELK node:**
```yaml
tunnel: <SIEM_TUNNEL_ID>
credentials-file: /etc/cloudflared/<SIEM_TUNNEL_ID>.json
ingress:
  - hostname: siem.nt524project.uk          # Kibana
    service: http://localhost:5601
    originRequest:
      httpHostHeader: siem.nt524project.uk
  - hostname: logstash.nt524project.uk      # Logstash beats input over TCP
    service: tcp://localhost:5044
  - service: http_status:404
```

**OpenStack node:**
```yaml
tunnel: <OPENSTACK_TUNNEL_ID>
credentials-file: /etc/cloudflared/<OPENSTACK_TUNNEL_ID>.json
ingress:
  - hostname: openstack.nt524project.uk
    service: http://localhost:8088
    originRequest:
      httpHostHeader: openstack.nt524project.uk
  - hostname: chat-os.nt524project.uk
    service: http://<rocketchat-vm-ip>:3000   # Rocket.Chat VM (OpenStack tenant IP)
    originRequest:
      noTLSVerify: true
  - service: http_status:404
```

## 4. Route DNS and run as a service (per node)

```bash
cloudflared tunnel route dns nt524-<node> <hostname>   # repeat for each hostname
sudo cloudflared service install
sudo systemctl enable --now cloudflared
```

## 5. Shipping logs to Logstash across nodes

`logstash.nt524project.uk` is **TCP** ingress. The Keycloak and OpenStack nodes reach
the SIEM node's Logstash either directly at its address, or over the tunnel with
`cloudflared access`:

```bash
# On the Keycloak node and the OpenStack node:
cloudflared access tcp --hostname logstash.nt524project.uk --url localhost:5044
#   then Filebeat output.logstash: ["localhost:5044"]
# (Or point Filebeat straight at the SIEM node's address — see Setup/ELK/Filebeat/*.yml,
#  which use elk_ip_address:5044.)
```

## 6. Verify

```bash
curl -I https://keycloak.nt524project.uk
curl -I https://siem.nt524project.uk
curl -I https://openstack.nt524project.uk
curl -I https://chat-os.nt524project.uk
```

> For federation, Keycloak's hostname must be `https://keycloak.nt524project.uk` and each
> origin must trust `X-Forwarded-Proto: https` so OIDC/SAML redirect URIs are generated
> as `https://` (the tunnel forwards plain HTTP to the origin).
