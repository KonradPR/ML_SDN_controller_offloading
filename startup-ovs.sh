#!/bin/bash
# OVS initialisation — elephant/mice experiment
# Bridge ports:
#   eth1 → port 1 (sender)
#   eth2 → port 2 (elephant_rx)
#   eth3 → port 3 (mice_rx)
# Local controller (Ryu + XGBoost) runs inside this same container.
set -e

echo "[ovs] Installing packages..."
apt-get update -qq
apt-get install -y -qq openvswitch-switch iproute2 iputils-ping

echo "[ovs] Starting OVS daemons..."
mkdir -p /var/run/openvswitch /etc/openvswitch
rm -f /etc/openvswitch/conf.db

ovsdb-tool create /etc/openvswitch/conf.db \
    /usr/share/openvswitch/vswitch.ovsschema

ovsdb-server \
    --remote=punix:/var/run/openvswitch/db.sock \
    --remote=db:Open_vSwitch,Open_vSwitch,manager_options \
    --pidfile --detach

ovs-vsctl --no-wait init
ovs-vswitchd --pidfile --detach

echo "[ovs] Configuring bridge br0..."
ovs-vsctl add-br br0
ovs-vsctl set bridge br0 protocols=OpenFlow13

# Add data-plane ports with explicit OpenFlow port numbers
ovs-vsctl add-port br0 eth1 -- set Interface eth1 ofport_request=1
ovs-vsctl add-port br0 eth2 -- set Interface eth2 ofport_request=2
ovs-vsctl add-port br0 eth3 -- set Interface eth3 ofport_request=3

ip link set eth1 up
ip link set eth2 up
ip link set eth3 up
ip link set eth4 up
ip link set br0 up

# Management link to remote controller/collector node
ip addr add 192.168.100.1/24 dev eth4

# Start local Ryu controller that runs the XGBoost classifier.
mkdir -p /app/results /var/log
pkill -f ryu-manager 2>/dev/null || true
export REMOTE_NOTIFY_URL="http://192.168.100.2:8088/elephant_flow"
nohup ryu-manager --verbose /app/ryu_elephant.py --ofp-tcp-listen-port 6633 \
    >/var/log/ryu-local.log 2>&1 &

echo "[ovs] Connecting to local controller..."
echo "  Local:  tcp:127.0.0.1:6633  (MASTER - classification + ALL rule installation)"
echo ""
echo "  Remote service (HTTP-only decision service, no OpenFlow):"
echo "    HTTP API at http://192.168.100.2:8088/elephant_flow"
echo "    Makes routing decisions for elephant flows"
echo "    Local controller installs all rules"
ovs-vsctl set-controller br0 tcp:127.0.0.1:6633
ovs-vsctl set-fail-mode br0 secure

echo "[ovs] Done. Bridge state:"
ovs-vsctl show
ovs-ofctl -O OpenFlow13 dump-ports br0 2>/dev/null || true
