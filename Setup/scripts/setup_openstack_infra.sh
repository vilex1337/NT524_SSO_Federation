#!/bin/bash
# Run this as: su - deployer then source ~/shell.sh then bash /tmp/setup_openstack_infra.sh
set -euo pipefail

PRIVATE_NET_ID="22fb16ff-a115-4c16-a39d-0ef850cc344f"
PUBLIC_NET_ID="e47207b9-3ff5-42ce-8e7c-15fc2ccf12f3"
PUBLIC_SUBNET_ID="bb1bed8d-98b4-4675-b450-22c8603bb4a4"

echo "======================================"
echo " OpenStack Rocket.Chat Infrastructure"
echo "======================================"

# ── 1. Subnet on private-net ───────────────────────────────────────
echo "[1/8] Creating subnet on private-net..."
SUBNET_ID=$(openstack subnet create private-subnet \
  --network "$PRIVATE_NET_ID" \
  --subnet-range 10.10.0.0/24 \
  --dns-nameserver 8.8.8.8 \
  --dns-nameserver 8.8.4.4 \
  -f value -c id)
echo "  subnet: $SUBNET_ID"

# ── 2. Router ─────────────────────────────────────────────────────
echo "[2/8] Creating router..."
ROUTER_ID=$(openstack router create main-router \
  --external-gateway "$PUBLIC_NET_ID" \
  -f value -c id)
openstack router add subnet "$ROUTER_ID" "$SUBNET_ID"
echo "  router: $ROUTER_ID"

# ── 3. Flavor ─────────────────────────────────────────────────────
echo "[3/8] Creating flavor..."
FLAVOR_ID=$(openstack flavor create m1.medium \
  --vcpus 2 --ram 4096 --disk 20 \
  -f value -c id)
echo "  flavor: $FLAVOR_ID"

# ── 4. Ubuntu 22.04 image ─────────────────────────────────────────
echo "[4/8] Downloading Ubuntu 22.04 cloud image (500MB, takes a few minutes)..."
IMAGE_FILE="/tmp/ubuntu-22.04-cloudimg.img"
if [ ! -f "$IMAGE_FILE" ]; then
  wget -q --show-progress -O "$IMAGE_FILE" \
    "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img"
fi
IMAGE_ID=$(openstack image create ubuntu-22.04 \
  --file "$IMAGE_FILE" \
  --disk-format qcow2 \
  --container-format bare \
  --public \
  -f value -c id)
echo "  image: $IMAGE_ID"

# ── 5. Keypair ────────────────────────────────────────────────────
echo "[5/8] Creating keypair..."
# Generate a key if not present
if [ ! -f /home/deployer/.ssh/rocketchat_key ]; then
  ssh-keygen -t ed25519 -f /home/deployer/.ssh/rocketchat_key -N "" -C "rocketchat-vm"
fi
openstack keypair create rocketchat-key \
  --public-key /home/deployer/.ssh/rocketchat_key.pub 2>/dev/null || \
  echo "  (keypair already exists)"
echo "  keypair: rocketchat-key"

# ── 6. Security group ─────────────────────────────────────────────
echo "[6/8] Creating security group..."
SG_ID=$(openstack security group create rocketchat-sg \
  --description "Rocket.Chat VM security group" \
  -f value -c id)
# SSH
openstack security group rule create "$SG_ID" \
  --protocol tcp --dst-port 22 --remote-ip 0.0.0.0/0 > /dev/null
# Rocket.Chat
openstack security group rule create "$SG_ID" \
  --protocol tcp --dst-port 3000 --remote-ip 0.0.0.0/0 > /dev/null
# HTTP/HTTPS
openstack security group rule create "$SG_ID" \
  --protocol tcp --dst-port 80 --remote-ip 0.0.0.0/0 > /dev/null
openstack security group rule create "$SG_ID" \
  --protocol tcp --dst-port 443 --remote-ip 0.0.0.0/0 > /dev/null
# ICMP
openstack security group rule create "$SG_ID" \
  --protocol icmp --remote-ip 0.0.0.0/0 > /dev/null
echo "  security group: $SG_ID"

# ── 7. Launch instance ────────────────────────────────────────────
echo "[7/8] Launching Rocket.Chat VM..."
SERVER_ID=$(openstack server create rocketchat-vm \
  --flavor m1.medium \
  --image ubuntu-22.04 \
  --network "$PRIVATE_NET_ID" \
  --key-name rocketchat-key \
  --security-group rocketchat-sg \
  --user-data /tmp/rocketchat_cloudinit.yaml \
  -f value -c id)
echo "  server: $SERVER_ID"
echo "  Waiting for ACTIVE status..."
for i in $(seq 1 30); do
  STATUS=$(openstack server show "$SERVER_ID" -f value -c status)
  echo "  ... $STATUS"
  [ "$STATUS" = "ACTIVE" ] && break
  sleep 10
done

# ── 8. Floating IP ────────────────────────────────────────────────
echo "[8/8] Allocating and associating floating IP..."
FLOATING_IP=$(openstack floating ip create public1 -f value -c floating_ip_address)
openstack server add floating ip "$SERVER_ID" "$FLOATING_IP"
echo ""
echo "======================================"
echo " DONE"
echo " Rocket.Chat VM floating IP: $FLOATING_IP"
echo " SSH: ssh -i /home/deployer/.ssh/rocketchat_key ubuntu@$FLOATING_IP"
echo " Rocket.Chat URL (after ~3 min boot): http://$FLOATING_IP:3000"
echo "======================================"

# Save the IP for later use
echo "$FLOATING_IP" > /tmp/rocketchat_vm_ip.txt
