#!/usr/bin/env bash
# Elephant / Mice experiment — full deployment script
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OVS_IMAGE="my-elephant-ovs:latest"
REMOTE_IMAGE="my-ryu:latest"
TOPO_FILE="topo.yaml"
MODEL_FILE="elephant_model.json"
THRESHOLD_FILE="elephant_threshold.txt"

echo "=============================================="
echo " Elephant / Mice Flow Classification Experiment"
echo "=============================================="
echo ""
echo "Architecture:"
echo "  sender ─── ovs ─── elephant_rx  (port 2)"
echo "               └──── mice_rx      (port 3)"
echo ""
echo "  Local inference/proxy runs ON the OVS node"
echo "  (Ryu + XGBoost in the switch container)"
echo "  Remote controller node receives elephant flow notifications"
echo ""

# ── Step 1: ensure model is trained ──────────────────────────────────────────
if [[ ! -f "$MODEL_FILE" || ! -f "$THRESHOLD_FILE" ]]; then
    echo "[!] Model files not found."
    echo "    Train the classifier first:"
    echo ""
    echo "      python3 train_model.py --csv real_flows.csv --minutes 15"
    echo ""
    echo "    Then re-run this script."
    exit 1
fi
echo "[+] Model file     : $MODEL_FILE"
echo "[+] Threshold file : $THRESHOLD_FILE"
echo ""

# ── Step 2: ensure remote controller base image exists ──────────────────────
if ! docker image inspect "$REMOTE_IMAGE" >/dev/null 2>&1; then
    echo "[*] Base image $REMOTE_IMAGE not found — building from parent directory …"
    docker build -t "$REMOTE_IMAGE" ..
else
    echo "[+] Base image $REMOTE_IMAGE exists"
fi

# ── Step 3: build OVS image with local Ryu+XGBoost ──────────────────────────
echo "[*] Building OVS image $OVS_IMAGE (local controller inside switch) …"
docker build -f Dockerfile.ovs -t "$OVS_IMAGE" .
echo "[+] OVS image built"
echo ""

# ── Step 4: create results directory ─────────────────────────────────────────
mkdir -p results

# ── Step 5: deploy containerlab topology ─────────────────────────────────────
echo "[*] Deploying containerlab topology …"
sudo containerlab deploy -t "$TOPO_FILE" --reconfigure

echo ""
echo "[*] Waiting 25 s for containers and OVS to initialise …"
sleep 25

# ── Step 6: verify OVS state ──────────────────────────────────────────────────
echo "[*] Checking OVS bridge and controller connection …"
docker exec clab-elephant-exp-ovs ovs-vsctl show || true

echo "[*] Checking installed flows (expect table-miss + ARP-flood) …"
docker exec clab-elephant-exp-ovs \
    ovs-ofctl -O OpenFlow13 dump-flows br0 || true

echo ""
echo "=============================================="
echo " Deployment complete"
echo "=============================================="
echo ""
echo "Quick checks:"
echo "  docker exec clab-elephant-exp-ovs ovs-ofctl -O OpenFlow13 dump-flows br0"
echo "  docker exec clab-elephant-exp-ovs tail -n 80 /var/log/ryu-local.log"
echo "  docker logs --tail 80 clab-elephant-exp-remote_controller"
echo ""
echo "Run experiment:"
echo "  # Replay all flows from the manifest"
echo "  python3 generate_traffic.py"
echo ""
echo "  # Quick test — first 200 flows only"
echo "  python3 generate_traffic.py --max-flows 200"
echo ""
echo "Analyse results:"
echo "  python3 analyze_experiment.py"
echo ""
echo "Cleanup:"
echo "  sudo containerlab destroy -t topo.yaml"
echo ""
