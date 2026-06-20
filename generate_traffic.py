#!/usr/bin/env python3
"""
Traffic generator — Elephant/Mice experiment

Reads real_flows.csv directly and replays flows based on timestamps.
Each flow is sent with the exact 5-tuple from the CSV, with packets
spaced 1ms apart within each flow.

Workflow
────────
  1. Load real_flows.csv and filter by timestamp duration.
  2. Calculate packet count from total_bytes (bytes / avg_pkt_size).
  3. Write a self-contained Scapy replay script into the sender container.
  4. Start tcpdump on elephant_rx and mice_rx.
  5. Execute the replay script inside the sender container.
  6. Stop tcpdump, pull pcaps to ./results/.
  7. Save experiment metadata to ./results/experiment_meta.json.

CSV Format (0-indexed, no header):
  0  = row_id      (placeholder, all zeros)
  1  = protocol    (int: 6=TCP, 17=UDP, 1=ICMP)
  7  = src_ip      (32-bit integer)
  11 = dst_ip      (32-bit integer)
  12 = src_port    (int)
  13 = dst_port    (int)
  16 = timestamp   (Unix timestamp, seconds) **REAL TIMESTAMP FIELD**
  19 = total_bytes (int)

Usage
─────
  # Replay first 60 seconds of traffic
  python3 generate_traffic.py --duration 60

  # Replay first 300 flows only
  python3 generate_traffic.py --max-flows 300

  # Use custom CSV file
  python3 generate_traffic.py --csv my_flows.csv --duration 30
"""

import argparse
import csv
import json
import os
import socket
import struct
import subprocess
import time
import textwrap

SENDER        = "clab-elephant-exp-sender"
ELEPHANT_RX   = "clab-elephant-exp-elephant_rx"
MICE_RX       = "clab-elephant-exp-mice_rx"
RESULTS       = "./results"

CSV_FILE       = "real_flows.csv"
META_OUT       = f"{RESULTS}/experiment_meta.json"

# Average packet size for calculating packet count from bytes
AVG_PKT_SIZE   = 1500

os.makedirs(RESULTS, exist_ok=True)


# ── CSV loading ───────────────────────────────────────────────────────────────

def int_to_ip(n):
    """Convert 32-bit integer to IP string."""
    return socket.inet_ntoa(struct.pack('!I', n))


def load_flows_from_csv(csv_file, duration_s=None, max_flows=None):
    """
    Load flows from real_flows.csv.
    
    Args:
        csv_file: Path to CSV file
        duration_s: If set, only include flows within first N seconds from start
        max_flows: If set, limit to first N flows
    
    Returns:
        List of flow dicts with keys: proto, src_ip, dst_ip, sport, dport, n_pkts, start_time_s
    """
    flows = []
    t_start = None
    
    with open(csv_file, 'r') as f:
        reader = csv.reader(f)
        for row in reader:
            try:
                timestamp = float(row[16])  # Column 16 has the real timestamp
                proto = int(row[1])
                src_ip = int(row[7])
                dst_ip = int(row[11])
                sport = int(row[12])
                dport = int(row[13])
                total_bytes = int(row[19])
                
                # Track start time for duration filtering
                if t_start is None:
                    t_start = timestamp
                
                # Filter by duration if specified
                if duration_s is not None:
                    if timestamp - t_start > duration_s:
                        break
                
                # Calculate packet count (at least 1 packet per flow)
                n_pkts = max(1, total_bytes // AVG_PKT_SIZE)
                
                # Calculate relative start time (seconds from first flow)
                start_time_s = timestamp - t_start
                
                flows.append({
                    'proto': proto,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'sport': sport,
                    'dport': dport,
                    'n_pkts': n_pkts,
                    'total_bytes': total_bytes,
                    'start_time_s': start_time_s,
                })
                
                # Limit number of flows if specified
                if max_flows and len(flows) >= max_flows:
                    break
                    
            except (ValueError, IndexError) as e:
                # Skip malformed rows
                continue
    
    return flows


# ── Docker helpers (mirrors jarschel generate_traffic.py) ────────────────────

def run(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def docker_exec(container, cmd, detach=False):
    flag = "-d" if detach else ""
    return run(f'docker exec {flag} {container} bash -c "{cmd}"')


def start_tcpdump(container, remote_path):
    """Start a background tcpdump capture on eth1, writing to remote_path."""
    docker_exec(container, f"rm -f {remote_path}")
    docker_exec(
        container,
        f"tcpdump -i eth1 -tt -n -U -w {remote_path} ip",
        detach=True,
    )


def stop_tcpdump(container):
    docker_exec(container, "pkill -f tcpdump 2>/dev/null || true")


def copy_pcap(container, remote, local):
    run(f"docker cp {container}:{remote} {local}")
    print(f"  [+] copied {remote} → {local}")


# ── Sender script builder ─────────────────────────────────────────────────────

# This Python script is written into the sender container and executed there.
# It uses Scapy to build L2 frames with the exact 5-tuple from each flow,
# so OVS sees the original src/dst IPs and ports.
#
# Scapy is run with conf.verb=0 (silent) and uses sendp() (Layer-2 send)
# on eth1 so we bypass the kernel routing table entirely.  The Ethernet
# destination is set to the broadcast address; OVS accepts it regardless
# because it processes all frames on its bridge ports.
#
# Packets within each flow are sent with 1ms interval.
# Flows are started in parallel based on their timestamps using threading.

_SENDER_SCRIPT_TEMPLATE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, socket, struct, time, sys, threading
    from scapy.all import Ether, IP, TCP, UDP, ICMP, sendp, conf
    conf.verb = 0

    IFACE      = 'eth1'
    INTERVAL_S = 0.001  # 1ms between packets within a flow
    FLOWS_JSON = '/tmp/flow_manifest.json'

    def int_to_ip(n):
        return socket.inet_ntoa(struct.pack('!I', n))

    # Thread-safe counters
    lock = threading.Lock()
    sent_flows = 0
    sent_pkts = 0

    def send_flow(fl, flow_idx, total_flows, total_pkts, experiment_start):
        global sent_flows, sent_pkts
        
        # Record when this flow actually starts (may be delayed from scheduled time)
        flow_actual_start = time.time()
        scheduled_start = experiment_start + fl['start_time_s']
        delay = flow_actual_start - scheduled_start
        
        src = int_to_ip(fl['src_ip'])
        dst = int_to_ip(fl['dst_ip'])
        proto  = fl['proto']
        sport  = fl['sport']
        dport  = fl['dport']
        n_pkts = fl['n_pkts']

        for pkt_num in range(n_pkts):
            # Calculate when this packet SHOULD be sent relative to flow start
            target_time = flow_actual_start + (pkt_num * INTERVAL_S)
            
            # Build and send packet
            eth = Ether(dst='ff:ff:ff:ff:ff:ff')
            ip  = IP(src=src, dst=dst)
            if proto == 6:
                pkt = eth / ip / TCP(sport=sport, dport=dport)
            elif proto == 17:
                pkt = eth / ip / UDP(sport=sport, dport=dport)
            else:
                pkt = eth / ip / ICMP()
            sendp(pkt, iface=IFACE)
            
            with lock:
                sent_pkts += 1
            
            # Sleep only for remaining time until next packet should be sent
            # This compensates for any processing delays
            now = time.time()
            next_target = flow_actual_start + ((pkt_num + 1) * INTERVAL_S)
            sleep_time = next_target - now
            if sleep_time > 0:
                time.sleep(sleep_time)

        with lock:
            sent_flows += 1
            if sent_flows % 100 == 0 or sent_flows == total_flows:
                print(f"  {sent_flows}/{total_flows} flows  "
                      f"{sent_pkts}/{total_pkts} packets", flush=True)

    with open(FLOWS_JSON) as f:
        flows = json.load(f)

    total_flows = len(flows)
    total_pkts = sum(fl['n_pkts'] for fl in flows)

    print(f"[sender] Replaying {total_flows} flows ({total_pkts} packets total) in parallel …")
    print(f"[sender] Flows will start based on CSV timestamps")
    print(f"[sender] Each thread tracks its own timing to compensate for startup delays")

    start_time = time.time()
    threads = []

    # Launch all threads immediately - they'll start sending right away
    # This avoids the thread creation bottleneck
    for idx, fl in enumerate(flows):
        def launch_flow(flow, flow_idx, exp_start):
            # Wait until scheduled start time if we're early
            scheduled_start = exp_start + flow['start_time_s']
            delay = scheduled_start - time.time()
            if delay > 0:
                time.sleep(delay)
            
            # Now send the flow, tracking our actual timing
            send_flow(flow, flow_idx, total_flows, total_pkts, exp_start)
        
        t = threading.Thread(target=launch_flow, args=(fl, idx, start_time))
        t.start()
        threads.append(t)

    # Wait for all flows to complete
    for t in threads:
        t.join()

    print(f"[sender] Done.  Sent {sent_flows} flows, {sent_pkts} packets.")
""")


def build_sender_script():
    """Build the sender script (interval is now hardcoded to 1ms)."""
    return _SENDER_SCRIPT_TEMPLATE


# ── Main experiment run ───────────────────────────────────────────────────────

def run_experiment(csv_file, duration_s, max_flows):
    print(f"\n{'='*60}")
    print(f"ELEPHANT/MICE FLOW REPLAY EXPERIMENT")
    print(f"{'='*60}")

    # ── Load flows from CSV ───────────────────────────────────────────────
    print(f"  Loading flows from {csv_file} ...")
    flows = load_flows_from_csv(csv_file, duration_s=duration_s, max_flows=max_flows)
    
    if not flows:
        print(f"  [!] No flows loaded from {csv_file}")
        return None

    total_pkts = sum(fl['n_pkts'] for fl in flows)
    total_bytes = sum(fl['total_bytes'] for fl in flows)
    
    print(f"  Flows to replay   : {len(flows)}")
    print(f"  Packets to send   : {total_pkts}")
    print(f"  Total bytes       : {total_bytes:,}")
    print(f"  Interval per pkt  : 1 ms")
    print(f"  Mode              : Parallel (timestamp-based)")
    if duration_s:
        print(f"  Duration filter   : {duration_s} seconds")
    
    # Calculate time span
    if flows:
        time_span = flows[-1]['start_time_s']
        print(f"  Time span         : {time_span:.2f} seconds")

    # ── Write manifest into sender container ──────────────────────────────
    # Write it as JSON to the host first, then docker cp it in.
    tmp_manifest = "/tmp/elephant_manifest_host.json"
    with open(tmp_manifest, 'w') as f:
        json.dump(flows, f)
    run(f"docker cp {tmp_manifest} {SENDER}:/tmp/flow_manifest.json")
    print(f"  [+] Flow manifest copied to sender container")

    # ── Write sender script into container ────────────────────────────────
    script_body = build_sender_script()
    tmp_script  = "/tmp/elephant_sender_script.py"
    with open(tmp_script, 'w') as f:
        f.write(script_body)
    run(f"docker cp {tmp_script} {SENDER}:/tmp/send_flows.py")
    docker_exec(SENDER, "chmod +x /tmp/send_flows.py")
    print(f"  [+] Sender script copied to sender container")

    # ── Start tcpdump on sender and both receivers ───────────────────────
    ts = int(time.time())
    remote_sender   = f"/tmp/sender_{ts}.pcap"
    remote_elephant = f"/tmp/elephant_rx_{ts}.pcap"
    remote_mice     = f"/tmp/mice_rx_{ts}.pcap"
    local_sender    = f"{RESULTS}/sender_{ts}.pcap"
    local_elephant  = f"{RESULTS}/elephant_rx_{ts}.pcap"
    local_mice      = f"{RESULTS}/mice_rx_{ts}.pcap"

    print("\n  Starting tcpdump on sender, elephant_rx, and mice_rx …")
    start_tcpdump(SENDER,      remote_sender)
    start_tcpdump(ELEPHANT_RX, remote_elephant)
    start_tcpdump(MICE_RX,     remote_mice)
    time.sleep(1.5)   # allow tcpdump to start

    # ── Run the sender ────────────────────────────────────────────────────
    print("\n  Executing flow replay …")
    t_start  = time.time()
    result   = docker_exec(SENDER, "python3 /tmp/send_flows.py")
    t_end    = time.time()
    duration = t_end - t_start

    if result.stdout:
        for line in result.stdout.strip().splitlines():
            print(f"    {line}")
    if result.returncode != 0 and result.stderr:
        print(f"  [!] stderr: {result.stderr[:300]}")

    # ── Wait for final packets to arrive ─────────────────────────────────
    drain_s = 2.0  # Fixed drain time since interval is now 1ms
    print(f"  Waiting {drain_s:.1f} s for in-flight packets …")
    time.sleep(drain_s)

    # ── Stop tcpdump ──────────────────────────────────────────────────────
    stop_tcpdump(SENDER)
    stop_tcpdump(ELEPHANT_RX)
    stop_tcpdump(MICE_RX)
    time.sleep(1.5)

    # ── Pull pcaps ────────────────────────────────────────────────────────
    copy_pcap(SENDER,      remote_sender,   local_sender)
    copy_pcap(ELEPHANT_RX, remote_elephant, local_elephant)
    copy_pcap(MICE_RX,     remote_mice,     local_mice)

    # ── Save metadata ─────────────────────────────────────────────────────
    meta = {
        'n_flows':           len(flows),
        'n_packets_sent':    total_pkts,
        'total_bytes':       total_bytes,
        'interval_ms':       1,
        'duration_s':        duration,
        'timestamp':         ts,
        'csv_file':          csv_file,
        'duration_filter':   duration_s,
        'sender_pcap':       local_sender,
        'elephant_rx_pcap':  local_elephant,
        'mice_rx_pcap':      local_mice,
    }
    with open(META_OUT, 'w') as f:
        json.dump(meta, f, indent=2)

    print(f"\n  [+] Experiment metadata → {META_OUT}")
    print(f"  Duration: {duration:.1f} s")
    print(f"\n  To analyse results:")
    print(f"    python3 analyze_experiment.py")
    return meta


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        '--csv', default=CSV_FILE,
        help=f'Flow CSV file (default: {CSV_FILE})')
    parser.add_argument(
        '--duration', type=float, default=None,
        help='Replay flows from first N seconds of traffic (default: no limit)')
    parser.add_argument(
        '--max-flows', type=int, default=None,
        help='Replay only the first N flows (default: all)')
    args = parser.parse_args()

    if not os.path.exists(args.csv):
        print(f"[!] CSV file not found: {args.csv}")
        print(f"    Place your flow CSV file at {args.csv}")
        return 1

    run_experiment(args.csv, args.duration, args.max_flows)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
