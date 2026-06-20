#!/usr/bin/env python3
"""
Analyse elephant/mice experiment results.

Reads
─────
  results/controller_stats.json   — sojourn times + classification counts
                                    (written live by ryu_elephant.py)
  results/sender_*.pcap           — traffic sent by sender (for latency matching)
  results/elephant_rx_*.pcap      — traffic received by elephant_rx
  results/mice_rx_*.pcap          — traffic received by mice_rx
  results/experiment_meta.json    — metadata from generate_traffic.py

Produces
────────
  results/analysis.json                      — all computed metrics
  results/controller_processing_hist.png     — histogram of controller processing time
  results/e2e_first_packet_hist.png          — first packet latency (controller impact)
  results/e2e_all_packets_hist.png           — all packets average latency
  results/elephant_first_packet_hist.png     — elephant flows, first packet only
  results/elephant_all_packets_hist.png      — elephant flows, all packets
  results/mice_first_packet_hist.png         — mice flows, first packet only
  results/mice_all_packets_hist.png          — mice flows, all packets
  results/traffic_split.png                  — bytes/packets split (elephant vs mice)

Metrics
───────
  • Controller processing time: PacketIn → PacketOut (from controller_stats.json)
  • First packet latency: sender → receiver for first packet of each flow
    (measures controller impact including HTTP call + 5ms sleep for elephants)
  • All packets average: sender → receiver for all packets
    (includes fast packets that hit installed OpenFlow rules)
    
Note: Elephant flows show LOWER all-packets average because they send more packets,
      and only the first packet is slow (through controller). Subsequent packets
      hit the installed OpenFlow rule and bypass the controller (fast).
      Use "first packet" metrics to compare controller overhead.

Usage
─────
  python3 analyze_experiment.py
  python3 analyze_experiment.py --stats  results/controller_stats.json \
                                --sender results/sender_*.pcap \
                                --elephant results/elephant_rx_*.pcap \
                                --mice     results/mice_rx_*.pcap
"""

import argparse
import glob
import json
import os
import statistics

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from scapy.all import rdpcap, IP, TCP, UDP


RESULTS = './results'


# ── pcap helpers ──────────────────────────────────────────────────────────────

def pcap_stats(path):
    """Return (n_packets, total_bytes, unique_flows) from a pcap."""
    if not os.path.exists(path):
        return None
    try:
        pkts = rdpcap(path)
    except Exception as e:
        print(f"  [!] Could not read {path}: {e}")
        return None

    n_pkts   = 0
    n_bytes  = 0
    flows    = set()

    for pkt in pkts:
        if IP not in pkt:
            continue
        n_pkts  += 1
        n_bytes += len(pkt)
        ip = pkt[IP]
        sport, dport = 0, 0
        if TCP in pkt:
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        flows.add((ip.proto, ip.src, ip.dst, sport, dport))

    return {'n_packets': n_pkts, 'total_bytes': n_bytes, 'unique_flows': len(flows)}


def build_packet_index(pkts):
    """Build index of packets by 5-tuple for matching. Returns dict: 5tuple -> [(timestamp, pkt_size), ...]."""
    index = {}
    for pkt in pkts:
        if IP not in pkt:
            continue
        ip = pkt[IP]
        sport, dport = 0, 0
        if TCP in pkt:
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        
        key = (ip.proto, ip.src, ip.dst, sport, dport)
        if key not in index:
            index[key] = []
        index[key].append((float(pkt.time), len(pkt)))
    
    return index


def match_latencies(sender_pcap, receiver_pcap, first_packet_only=False):
    """
    Match packets between sender and receiver pcaps by 5-tuple.
    
    Args:
        sender_pcap: Path to sender pcap file
        receiver_pcap: Path to receiver pcap file
        first_packet_only: If True, only measure first packet per flow (controller impact)
                          If False, measure all packets (average network latency)
    
    Returns:
        Tuple: (all_packet_latencies_ms, first_packet_latencies_ms)
    """
    if not os.path.exists(sender_pcap) or not os.path.exists(receiver_pcap):
        return [], []
    
    try:
        sender_pkts = rdpcap(sender_pcap)
        receiver_pkts = rdpcap(receiver_pcap)
    except Exception as e:
        print(f"  [!] Could not read pcaps: {e}")
        return [], []
    
    # Build sender index
    sender_index = build_packet_index(sender_pkts)
    
    # Match receiver packets
    all_latencies = []
    first_packet_latencies = []
    seen_flows = set()
    
    for pkt in receiver_pkts:
        if IP not in pkt:
            continue
        
        ip = pkt[IP]
        sport, dport = 0, 0
        if TCP in pkt:
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        
        key = (ip.proto, ip.src, ip.dst, sport, dport)
        
        if key in sender_index and sender_index[key]:
            # Match first unmatched packet from sender (FIFO order)
            sent_time, _ = sender_index[key].pop(0)
            recv_time = float(pkt.time)
            latency_ms = (recv_time - sent_time) * 1000
            
            if latency_ms >= 0:  # Sanity check
                all_latencies.append(latency_ms)
                
                # Track first packet of each flow separately
                if key not in seen_flows:
                    first_packet_latencies.append(latency_ms)
                    seen_flows.add(key)
    
    return all_latencies, first_packet_latencies


def latest_pcap(pattern):
    """Return the most recently modified file matching glob pattern."""
    matches = sorted(glob.glob(pattern), key=os.path.getmtime)
    return matches[-1] if matches else None


# ── sojourn time statistics ───────────────────────────────────────────────────

def sojourn_stats(times_ms):
    if not times_ms:
        return None
    s = sorted(times_ms)
    n = len(s)
    return {
        'n':      n,
        'min':    s[0],
        'mean':   statistics.mean(s),
        'median': statistics.median(s),
        'p95':    s[int(n * 0.95)],
        'p99':    s[int(n * 0.99)],
        'max':    s[-1],
        'stdev':  statistics.stdev(s) if n > 1 else 0.0,
    }


def print_sojourn_stats(st):
    if not st:
        print("  (no sojourn data)")
        return
    print(f"  n={st['n']}  "
          f"min={st['min']:.2f}  mean={st['mean']:.2f}  "
          f"median={st['median']:.2f}  p95={st['p95']:.2f}  "
          f"p99={st['p99']:.2f}  max={st['max']:.2f}  "
          f"stdev={st['stdev']:.2f}  [ms]")


# ── Plots ─────────────────────────────────────────────────────────────────────

def plot_sojourn_histogram(times_ms, out_path, title_suffix=''):
    if not times_ms:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.hist(times_ms, bins=50, color='steelblue', edgecolor='white', alpha=0.85)
    ax.axvline(statistics.mean(times_ms), color='red',    linestyle='--',
               linewidth=1.5, label=f"mean = {statistics.mean(times_ms):.2f} ms")
    ax.axvline(statistics.median(times_ms), color='orange', linestyle='-.',
               linewidth=1.5, label=f"median = {statistics.median(times_ms):.2f} ms")
    ax.set_xlabel('Latency (ms)', fontsize=11)
    ax.set_ylabel('Packet count',        fontsize=11)
    ax.set_title(f'End-to-End Latency Distribution{title_suffix}\n'
                 '(sender → receiver)', fontsize=12)
    ax.legend()
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print(f"[+] Latency histogram → {out_path}")


def plot_traffic_split(elephant_st, mice_st, out_path):
    """Bar chart comparing bytes and packets delivered to each receiver."""
    if not elephant_st or not mice_st:
        return

    fig, axes = plt.subplots(1, 2, figsize=(10, 5))
    fig.suptitle('Traffic split: elephant vs mice receivers', fontsize=13)

    # ── Bytes ────────────────────────────────────────────────────────────
    ax = axes[0]
    labels = ['Elephant', 'Mice']
    values = [elephant_st['total_bytes'], mice_st['total_bytes']]
    colors = ['#e74c3c', '#3498db']
    bars   = ax.bar(labels, values, color=colors, edgecolor='white')
    for bar, v in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() * 1.02,
                f'{v:,}', ha='center', va='bottom', fontsize=9)
    ax.set_ylabel('Total bytes received')
    ax.set_title('Bytes delivered per receiver')
    total_bytes = sum(values)
    if total_bytes > 0:
        pct = [100 * v / total_bytes for v in values]
        ax.set_xlabel(
            f'Elephant: {pct[0]:.1f}%    Mice: {pct[1]:.1f}%', fontsize=10)
    ax.grid(True, axis='y', alpha=0.3)

    # ── Flows (unique 5-tuples seen) ──────────────────────────────────────
    ax = axes[1]
    values2 = [elephant_st['unique_flows'], mice_st['unique_flows']]
    bars2   = ax.bar(labels, values2, color=colors, edgecolor='white')
    for bar, v in zip(bars2, values2):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() * 1.02,
                f'{v:,}', ha='center', va='bottom', fontsize=9)
    ax.set_ylabel('Unique flows (5-tuples)')
    ax.set_title('Flows delivered per receiver')
    total_flows = sum(values2)
    if total_flows > 0:
        pct2 = [100 * v / total_flows for v in values2]
        ax.set_xlabel(
            f'Elephant: {pct2[0]:.1f}%    Mice: {pct2[1]:.1f}%', fontsize=10)
    ax.grid(True, axis='y', alpha=0.3)

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print(f"[+] Traffic split chart → {out_path}")


# ── Main analysis ─────────────────────────────────────────────────────────────

def analyze(stats_file, elephant_pcap, mice_pcap, sender_pcap=None):
    print(f"\n{'='*60}")
    print("ELEPHANT / MICE EXPERIMENT ANALYSIS")
    print(f"{'='*60}\n")

    # ── Controller stats ──────────────────────────────────────────────────
    ctrl = {}
    if stats_file and os.path.exists(stats_file):
        with open(stats_file) as f:
            ctrl = json.load(f)
        print("[Controller stats]")
        print(f"  PacketIn count    : {ctrl.get('packet_in_count', '?')}")
        print(f"  Elephant flows    : {ctrl.get('elephant_flows', '?')}")
        print(f"  Mice flows        : {ctrl.get('mice_flows', '?')}")
        print(f"  Threshold used    : {ctrl.get('threshold', '?')}")
        times = ctrl.get('sojourn_times_ms', [])
        print(f"\n[Controller Processing Time (PacketIn → PacketOut)]")
        st = sojourn_stats(times)
        print_sojourn_stats(st)
    else:
        print(f"[!] Controller stats not found: {stats_file}")
        times = []
        st    = None

    # ── End-to-End Latency Analysis ───────────────────────────────────────
    elephant_latencies_all = []
    elephant_latencies_first = []
    mice_latencies_all = []
    mice_latencies_first = []
    
    if sender_pcap and os.path.exists(sender_pcap):
        print(f"\n[End-to-End Latency Analysis]")
        print(f"  Sender pcap: {sender_pcap}")
        
        if elephant_pcap and os.path.exists(elephant_pcap):
            print(f"  Matching sender → elephant_rx ...")
            elephant_latencies_all, elephant_latencies_first = match_latencies(sender_pcap, elephant_pcap)
            if elephant_latencies_first:
                print(f"  [Elephant flows - FIRST packet latency (controller impact)]")
                elephant_lat_stats_first = sojourn_stats(elephant_latencies_first)
                print_sojourn_stats(elephant_lat_stats_first)
                print(f"  [Elephant flows - ALL packets average]")
                elephant_lat_stats_all = sojourn_stats(elephant_latencies_all)
                print_sojourn_stats(elephant_lat_stats_all)
            else:
                print(f"    (no packets matched)")
                elephant_lat_stats_first = None
                elephant_lat_stats_all = None
        else:
            elephant_lat_stats_first = None
            elephant_lat_stats_all = None
        
        if mice_pcap and os.path.exists(mice_pcap):
            print(f"  Matching sender → mice_rx ...")
            mice_latencies_all, mice_latencies_first = match_latencies(sender_pcap, mice_pcap)
            if mice_latencies_first:
                print(f"  [Mice flows - FIRST packet latency (controller impact)]")
                mice_lat_stats_first = sojourn_stats(mice_latencies_first)
                print_sojourn_stats(mice_lat_stats_first)
                print(f"  [Mice flows - ALL packets average]")
                mice_lat_stats_all = sojourn_stats(mice_latencies_all)
                print_sojourn_stats(mice_lat_stats_all)
            else:
                print(f"    (no packets matched)")
                mice_lat_stats_first = None
                mice_lat_stats_all = None
        else:
            mice_lat_stats_first = None
            mice_lat_stats_all = None
        
        # Combined statistics
        all_latencies_all = elephant_latencies_all + mice_latencies_all
        all_latencies_first = elephant_latencies_first + mice_latencies_first
        
        if all_latencies_first:
            print(f"  [Combined - FIRST packet latency (controller impact)]")
            combined_lat_stats_first = sojourn_stats(all_latencies_first)
            print_sojourn_stats(combined_lat_stats_first)
            print(f"  [Combined - ALL packets average]")
            combined_lat_stats_all = sojourn_stats(all_latencies_all)
            print_sojourn_stats(combined_lat_stats_all)
        else:
            combined_lat_stats_first = None
            combined_lat_stats_all = None
    else:
        print(f"\n[!] Sender pcap not found or not specified: {sender_pcap}")
        print(f"    Cannot calculate end-to-end latency.")
        elephant_lat_stats_first = None
        elephant_lat_stats_all = None
        mice_lat_stats_first = None
        mice_lat_stats_all = None
        combined_lat_stats_first = None
        combined_lat_stats_all = None

    # ── Pcap analysis ─────────────────────────────────────────────────────
    print(f"\n[Elephant RX pcap]  {elephant_pcap}")
    elephant_st = pcap_stats(elephant_pcap) if elephant_pcap else None
    if elephant_st:
        print(f"  Packets     : {elephant_st['n_packets']:,}")
        print(f"  Bytes       : {elephant_st['total_bytes']:,}")
        print(f"  Unique flows: {elephant_st['unique_flows']:,}")
    else:
        print("  (no pcap found)")

    print(f"\n[Mice RX pcap]  {mice_pcap}")
    mice_st = pcap_stats(mice_pcap) if mice_pcap else None
    if mice_st:
        print(f"  Packets     : {mice_st['n_packets']:,}")
        print(f"  Bytes       : {mice_st['total_bytes']:,}")
        print(f"  Unique flows: {mice_st['unique_flows']:,}")
    else:
        print("  (no pcap found)")

    # ── Traffic coverage summary ──────────────────────────────────────────
    if elephant_st and mice_st:
        total_b = elephant_st['total_bytes'] + mice_st['total_bytes']
        total_f = elephant_st['unique_flows'] + mice_st['unique_flows']
        if total_b > 0:
            print(f"\n[Traffic coverage]")
            print(f"  Elephant bytes: {100*elephant_st['total_bytes']/total_b:.1f}% of total")
            print(f"  Mice bytes    : {100*mice_st['total_bytes']/total_b:.1f}% of total")
            print(f"  Elephant flows: {100*elephant_st['unique_flows']/total_f:.1f}% of unique flows")

    # ── Plots ─────────────────────────────────────────────────────────────
    os.makedirs(RESULTS, exist_ok=True)
    
    # Controller processing time histogram
    if times:
        plot_sojourn_histogram(times, f'{RESULTS}/controller_processing_hist.png', 
                             title_suffix=' (Controller)')
    
    # End-to-end latency histograms - FIRST PACKET (controller impact)
    if all_latencies_first:
        plot_sojourn_histogram(all_latencies_first, f'{RESULTS}/e2e_first_packet_hist.png',
                             title_suffix=' (First Packet - Controller Impact)')
    if elephant_latencies_first:
        plot_sojourn_histogram(elephant_latencies_first, f'{RESULTS}/elephant_first_packet_hist.png',
                             title_suffix=' (Elephant - First Packet)')
    if mice_latencies_first:
        plot_sojourn_histogram(mice_latencies_first, f'{RESULTS}/mice_first_packet_hist.png',
                             title_suffix=' (Mice - First Packet)')
    
    # End-to-end latency histograms - ALL PACKETS (average)
    if all_latencies_all:
        plot_sojourn_histogram(all_latencies_all, f'{RESULTS}/e2e_all_packets_hist.png',
                             title_suffix=' (All Packets - Average)')
    if elephant_latencies_all:
        plot_sojourn_histogram(elephant_latencies_all, f'{RESULTS}/elephant_all_packets_hist.png',
                             title_suffix=' (Elephant - All Packets)')
    if mice_latencies_all:
        plot_sojourn_histogram(mice_latencies_all, f'{RESULTS}/mice_all_packets_hist.png',
                             title_suffix=' (Mice - All Packets)')
    
    # Traffic split chart
    if elephant_st and mice_st:
        plot_traffic_split(elephant_st, mice_st, f'{RESULTS}/traffic_split.png')

    # ── Save full analysis JSON ───────────────────────────────────────────
    analysis = {
        'controller':                   ctrl,
        'controller_processing':        st,
        'e2e_first_packet_combined':    combined_lat_stats_first,
        'e2e_first_packet_elephant':    elephant_lat_stats_first,
        'e2e_first_packet_mice':        mice_lat_stats_first,
        'e2e_all_packets_combined':     combined_lat_stats_all,
        'e2e_all_packets_elephant':     elephant_lat_stats_all,
        'e2e_all_packets_mice':         mice_lat_stats_all,
        'elephant_rx':                  elephant_st,
        'mice_rx':                      mice_st,
    }
    out_json = f'{RESULTS}/analysis.json'
    with open(out_json, 'w') as f:
        json.dump(analysis, f, indent=2)
    print(f"\n[+] Full analysis → {out_json}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--stats',    default=None,
                        help='Controller stats JSON (default: auto-detect)')
    parser.add_argument('--sender',   default=None,
                        help='sender pcap (default: auto-detect latest)')
    parser.add_argument('--elephant', default=None,
                        help='elephant_rx pcap (default: auto-detect latest)')
    parser.add_argument('--mice',     default=None,
                        help='mice_rx pcap (default: auto-detect latest)')
    args = parser.parse_args()

    stats_file    = args.stats    or f'{RESULTS}/controller_stats.json'
    sender_pcap   = args.sender   or latest_pcap(f'{RESULTS}/sender_*.pcap')
    elephant_pcap = args.elephant or latest_pcap(f'{RESULTS}/elephant_rx_*.pcap')
    mice_pcap     = args.mice     or latest_pcap(f'{RESULTS}/mice_rx_*.pcap')

    if not sender_pcap:
        print(f"[!] No sender pcap found in {RESULTS}/")
    if not elephant_pcap:
        print(f"[!] No elephant_rx pcap found in {RESULTS}/")
    if not mice_pcap:
        print(f"[!] No mice_rx pcap found in {RESULTS}/")

    analyze(stats_file, elephant_pcap, mice_pcap, sender_pcap)


if __name__ == '__main__':
    main()
