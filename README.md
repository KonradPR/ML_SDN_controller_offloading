# Elephant/Mice Flow Classification in SDN

## Overview

This project implements an ML-based SDN architecture for elephant/mice flow classification using XGBoost (Rults for NN are on par with XGBoost, NN not included in this particular reposiotry as substitution of models is trivial in this case) and OpenFlow. The system automatically identifies large data transfers (elephants) and routes them differently from small flows (mice), enabling efficient network resource management annd offloading controller traffic.

**Key Features:**
- Real-time flow classification using XGBoost ML model
- HTTP-based remote decision service with 5ms processing delay
- First-packet latency measurement for performance analysis
- Queue-based request serialization in remote controller

---

## Architecture

![Network Topology](./topology_diagram.png)

**Components:**
- **Local Controller (Ryu)**: Handles all PacketIn events, performs XGBoost classification, installs OpenFlow rules
- **Remote Decision Service (HTTP)**: Makes routing decisions for elephant flows via REST API
- **OVS Switch**: Forwards packets according to installed rules (priority 10 for mice, priority 15 for elephants)
- **Sender**: Generates realistic traffic from CSV dataset
- **Receivers**: Separate endpoints for elephant and mice flows

**Port Mapping:**
- Port 1: Sender (traffic source)
- Port 2: Elephant receiver (large flows)
- Port 3: Mice receiver (small flows)

---

## How It Works

### Flow Processing

1. **First Packet**: Triggers table-miss → PacketIn to local controller
2. **Classification**: XGBoost model predicts flow size from 5-tuple (proto, src_ip, dst_ip, sport, dport)
3. **Routing Decision**:
   - **Mice flows** (prediction < threshold): Local controller installs rule immediately
   - **Elephant flows** (prediction ≥ threshold): HTTP POST to remote service, waits for decision
4. **Rule Installation**: OpenFlow rule installed, subsequent packets bypass controller
5. **Packet Forwarding**: First packet forwarded to appropriate receiver

### Metrics Measured

**Controller Processing Time**: PacketIn → PacketOut (from controller perspective)

**End-to-End Latency**:
- **First packet**: Sender → Receiver for first packet of each flow (shows controller impact)
- **All packets**: Average latency across all packets (includes fast rule hits)

**Expected Results**:
- Elephant first-packet latency: ~15-20ms (includes HTTP call + 5ms queue delay)
- Mice first-packet latency: ~5-10ms (local processing only)
- All-packets average: ~2-5ms (mostly fast dataplane forwarding)

---

## Results

![Analysis of cotroller offload](./results/traffic_split.png)


## Quick Start

### 1. Train the Model
```bash
python3 train_model.py --csv real_flows.csv
```

### 2. Deploy Topology
```bash
sudo containerlab deploy -t topo.yaml --reconfigure
sleep 20
```

### 3. Generate Traffic
```bash
# Replay first 60 seconds of CSV data
python3 generate_traffic.py --duration 60

# Or specify number of flows
python3 generate_traffic.py --max-flows 500
```

### 4. Analyze Results
```bash
python3 analyze_experiment.py
```
## Key Files

| File | Purpose |
|------|---------|
| `train_model.py` | Train XGBoost classifier from CSV dataset |
| `ryu_elephant.py` | Local SDN controller (classification + rule installation) |
| `remote_collector_http_only.py` | Remote HTTP decision service with queue |
| `generate_traffic.py` | Traffic generator with timestamp-based replay |
| `analyze_experiment.py` | Latency analysis and visualization |
| `topo.yaml` | ContainerLab topology definition |
| `elephant_model.json` | Trained XGBoost model |
| `elephant_threshold.txt` | Classification threshold |

---

## Technical Details

**Feature Encoding**: 104-bit vector (8 bits proto + 32+32 bits IPs + 16+16 bits ports)

**Classification**: XGBoost regression predicting normalized flow size, threshold at ~0.10 (top 10% of flows)

**Threading**: Each flow sent in parallel thread with self-correcting timing to compensate for startup delays

**Remote Processing**: Queue-based serialization with 5ms artificial delay per request

---

## Performance Considerations

- **Elephant flows**: More packets → lower all-packets average due to dataplane forwarding
- **Mice flows**: Fewer packets → first-packet latency has larger impact on average
- **First-packet metrics**: Use these to compare controller overhead
- **All-packets metrics**: Reflects real-world end-user experience

The counterintuitive result (elephants appearing faster) occurs because they have many fast packets diluting the slow first packet. Always analyze first-packet latency separately to assess controller performance.
