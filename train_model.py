#!/usr/bin/env python3
"""
Train the XGBoost elephant/mice classifier and save it to elephant_model.json.

Run this BEFORE deploying the topology:

    python3 train_model.py --csv real_flows.csv
    python3 train_model.py --csv real_flows.csv --minutes 15  # first 15 min only

CSV column assumptions (0-indexed, no header row):
    0  = timestamp  (Unix float, seconds)
    1  = protocol   (int: 6=TCP, 17=UDP, 1=ICMP …)
    7  = src_ip     (32-bit integer representation)
    11 = dst_ip     (32-bit integer representation)
    12 = src_port   (int)
    13 = dst_port   (int)
    19 = total_bytes (int)

If your CSV has a header row set --skip-header.
If timestamps are absent or not numeric, pass --no-time-filter and all rows
are used for training.

The model is saved as:
    elephant_model.json       — XGBoost booster (loaded by the Ryu controller)
    elephant_threshold.txt    — single float threshold line (loaded at runtime)
"""

import argparse
import csv
import json
import os
import struct
import socket

import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split


# ── Feature helpers (identical to mode.py) ───────────────────────────────────

def int_to_bits(value, num_bits):
    return [(value >> i) & 1 for i in range(num_bits)]


def flow_to_features(proto, src_ip_int, dst_ip_int, sport, dport):
    """Return a 104-element bit-vector (same as mode.py)."""
    return (
        int_to_bits(int(proto),        8) +
        int_to_bits(int(src_ip_int),  32) +
        int_to_bits(int(dst_ip_int),  32) +
        int_to_bits(int(sport),       16) +
        int_to_bits(int(dport),       16)
    )


# ── Data loading ──────────────────────────────────────────────────────────────

def load_data(csv_file, max_minutes=None, skip_header=False):
    """
    Load flows from CSV.

    Returns
    -------
    X : np.ndarray (N, 104)  bit-encoded features
    y : np.ndarray (N,)      raw total_bytes per flow
    flows : list of dicts    full metadata needed for traffic replay
    """
    X, y, flows = [], [], []
    t0 = None

    with open(csv_file, 'r') as f:
        reader = csv.reader(f)
        if skip_header:
            next(reader, None)

        for row in reader:
            # ── timestamp filtering ──────────────────────────────────────
            if max_minutes is not None:
                try:
                    ts = float(row[0])
                except (ValueError, IndexError):
                    continue
                if t0 is None:
                    t0 = ts
                if (ts - t0) > max_minutes * 60:
                    break
            else:
                try:
                    ts = float(row[0])
                except (ValueError, IndexError):
                    ts = 0.0

            # ── feature extraction ───────────────────────────────────────
            try:
                proto      = int(row[1])
                src_ip_int = int(row[7])
                dst_ip_int = int(row[11])
                sport      = int(row[12])
                dport      = int(row[13])
                n_bytes    = int(row[19])
            except (ValueError, IndexError):
                continue

            features = flow_to_features(proto, src_ip_int, dst_ip_int, sport, dport)
            X.append(features)
            y.append(float(n_bytes))
            flows.append({
                'timestamp': ts,
                'proto':     proto,
                'src_ip':    src_ip_int,
                'dst_ip':    dst_ip_int,
                'sport':     sport,
                'dport':     dport,
                'total_bytes': n_bytes,
            })

    return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32), flows


# ── Label normalisation (identical to mode.py) ───────────────────────────────

def normalize_labels(y):
    y = y.astype(np.float64)
    y = (y ** 2) / 1_000_000_000
    return np.clip(y, 0, 1).astype(np.float32)


# ── Dataset balancing (identical to mode.py) ─────────────────────────────────

def balance_dataset(X, y, ratio=0.1):
    size = int(len(X) * ratio)
    idx  = np.argsort(-y)
    X_s, y_s = X[idx], y[idx]
    half = size // 2
    rand_idx = np.random.choice(len(X_s) - half, half, replace=False)
    X_bal = np.vstack([X_s[:half], X_s[half:][rand_idx]])
    y_bal = np.hstack([y_s[:half], y_s[half:][rand_idx]])
    return X_bal, y_bal


# ── Threshold selection ───────────────────────────────────────────────────────

def pick_threshold_for_top_pct(preds, top_pct=0.10):
    """
    Return the prediction score that separates the top `top_pct` flows
    (by predicted size) from the rest.  Useful to reproduce the
    paper's "top 10% of flows ≈ elephants" definition.
    """
    k = max(1, int(len(preds) * top_pct))
    sorted_preds = np.sort(preds)[::-1]
    return float(sorted_preds[k - 1])


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--csv',         default='real_flows.csv',
                        help='Flow CSV file')
    parser.add_argument('--minutes',     type=float, default=None,
                        help='Use only the first N minutes of data')
    parser.add_argument('--skip-header', action='store_true',
                        help='Skip the first (header) row of the CSV')
    parser.add_argument('--out',         default='elephant_model.json',
                        help='Output model path')
    parser.add_argument('--threshold-out', default='elephant_threshold.txt',
                        help='Output threshold path')
    parser.add_argument('--threshold',   type=float, default=None,
                        help='Fixed elephant threshold (0-1).  '
                             'If omitted, auto-selected at top-10%% of flows.')
    parser.add_argument('--replay-out',  default='results/flow_manifest.json',
                        help='Save flow manifest for traffic replay')
    parser.add_argument('--max-pkts',    type=int, default=50,
                        help='Max packets to generate per flow during replay')
    args = parser.parse_args()

    print(f"[*] Loading {args.csv} (first {args.minutes} min) …")
    X, y, flows = load_data(args.csv,
                            max_minutes=args.minutes,
                            skip_header=args.skip_header)
    print(f"    Loaded {len(X)} flows")

    # ── Train ────────────────────────────────────────────────────────────
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=42)
    X_tr_b, y_tr_b = balance_dataset(X_tr, y_tr, ratio=0.1)
    y_tr_norm = normalize_labels(y_tr_b)

    model = xgb.XGBRegressor(
        n_estimators=300,
        learning_rate=0.05,
        max_depth=8,
        objective='reg:absoluteerror',
        n_jobs=-1,
        random_state=42,
    )
    print("[*] Training XGBoost model …")
    model.fit(X_tr_b, y_tr_norm)

    model.save_model(args.out)
    print(f"[+] Model saved → {args.out}")

    # ── Threshold ────────────────────────────────────────────────────────
    preds = np.clip(model.predict(X_te), 0, 1)
    if args.threshold is not None:
        threshold = args.threshold
    else:
        threshold = pick_threshold_for_top_pct(preds, top_pct=0.10)

    with open(args.threshold_out, 'w') as f:
        f.write(f"{threshold}\n")
    print(f"[+] Threshold {threshold:.6f} saved → {args.threshold_out}")

    # ── Quick eval ───────────────────────────────────────────────────────
    n_elephant    = int(np.sum(preds >= threshold))
    n_mice        = len(preds) - n_elephant
    eleph_bytes   = float(np.sum(y_te[preds >= threshold]))
    total_bytes   = float(np.sum(y_te))

    print(f"\n[TEST-SET EVALUATION]")
    print(f"  Threshold               : {threshold:.6f}")
    print(f"  Elephant flows          : {n_elephant:5d}  ({100*n_elephant/len(preds):.1f}%)")
    print(f"  Mice flows              : {n_mice:5d}  ({100*n_mice/len(preds):.1f}%)")
    print(f"  Elephant byte coverage  : {100*eleph_bytes/total_bytes:.1f}% of total traffic\n")

    # ── Flow manifest for replay ─────────────────────────────────────────
    os.makedirs(os.path.dirname(args.replay_out) or '.', exist_ok=True)

    def _n_pkts(total_bytes):
        """Packets to generate per flow (proportional, capped)."""
        return min(args.max_pkts, max(1, total_bytes // 10_000))

    manifest = []
    for fl in flows:
        manifest.append({
            'proto':       fl['proto'],
            'src_ip':      fl['src_ip'],
            'dst_ip':      fl['dst_ip'],
            'sport':       fl['sport'],
            'dport':       fl['dport'],
            'total_bytes': fl['total_bytes'],
            'n_pkts':      _n_pkts(fl['total_bytes']),
        })

    with open(args.replay_out, 'w') as f:
        json.dump(manifest, f, indent=2)
    print(f"[+] Flow manifest ({len(manifest)} flows) → {args.replay_out}")


if __name__ == '__main__':
    main()
