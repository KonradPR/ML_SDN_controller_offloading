# -*- coding: utf-8 -*-
"""
Ryu Controller — Elephant / Mice flow classification experiment

Architecture
────────────
OVS bridge br0 has three data-plane ports:
  port 1  — sender      (originator of replayed CSV flows)
  port 2  — elephant_rx (destination for flows predicted as elephant)
  port 3  — mice_rx     (destination for flows predicted as mice)

The controller is reachable via a separate management link (OVS eth4).

Per-flow classification
───────────────────────
A table-miss rule (priority 0) forwards the FIRST packet of every unknown
flow to this controller via PacketIn.  The controller:

  1. Parses the 5-tuple: (proto, src_ip, dst_ip, sport, dport).
  2. Encodes it as a 104-bit feature vector (identical to train_model.py).
  3. Calls the loaded XGBoost model → scalar prediction in [0, 1].
  4. Compares against the threshold loaded from elephant_threshold.txt.
  5a. MICE flows: Installs OpenFlow rule locally, forwards packet immediately.
  5b. ELEPHANT flows: HTTP POST to remote controller (async), waits for routing decision,
      forwards packet to port specified by remote, local installs OpenFlow rule.
  6. Subsequent packets bypass controller (handled by installed OpenFlow rules).

Remote controller control
──────────────────────────
For elephant flows, the LOCAL controller delegates routing decisions to the
REMOTE controller via HTTP API. The remote controller:
  • Receives flow metadata (5-tuple, prediction score)
  • Decides output port (can override local suggestion)
  • Installs OpenFlow rule with priority=15
  • Returns routing decision in HTTP response
  • Local controller forwards first packet per remote's decision

Metrics tracked
───────────────
  • per-flow sojourn time (PacketIn arrival → PacketOut sent, ms)
  • total elephant flows / mice flows classified
  • remote notify success/failure counts
  • periodic stats dump to /app/results/controller_stats.json
"""

import json
import os
import socket
import struct
import time
from urllib import request

import numpy as np
import xgboost as xgb

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp
from ryu.lib import hub

# ── OVS port numbers (must match startup-ovs.sh ofport_request values) ───────
SENDER_PORT   = 1
ELEPHANT_PORT = 2
MICE_PORT     = 3

# ── Model / threshold paths ───────────────────────────────────────────────────
MODEL_PATH     = '/app/elephant_model.json'
THRESHOLD_PATH = '/app/elephant_threshold.txt'
STATS_PATH     = '/app/results/controller_stats.json'
REMOTE_NOTIFY_URL = os.environ.get(
    'REMOTE_NOTIFY_URL', 'http://192.168.100.2:8088/elephant_flow')

# ── Default threshold if file is missing ─────────────────────────────────────
DEFAULT_THRESHOLD = 0.10


# ── Feature encoding (must match train_model.py exactly) ─────────────────────

def _int_to_bits(value, num_bits):
    return [(int(value) >> i) & 1 for i in range(num_bits)]


def _ip_str_to_int(ip_str):
    return struct.unpack('!I', socket.inet_aton(ip_str))[0]


def flow_to_features(proto, src_ip_str, dst_ip_str, sport, dport):
    src_int = _ip_str_to_int(src_ip_str)
    dst_int = _ip_str_to_int(dst_ip_str)
    bits = (
        _int_to_bits(proto,    8) +
        _int_to_bits(src_int, 32) +
        _int_to_bits(dst_int, 32) +
        _int_to_bits(sport,   16) +
        _int_to_bits(dport,   16)
    )
    return np.array([bits], dtype=np.float32)   # shape (1, 104)


# ── Controller ────────────────────────────────────────────────────────────────

class ElephantController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # ── Load XGBoost model ────────────────────────────────────────────
        self.model = xgb.XGBRegressor()
        self.model.load_model(MODEL_PATH)
        self.logger.info("XGBoost model loaded from %s", MODEL_PATH)

        # ── Load classification threshold ─────────────────────────────────
        try:
            with open(THRESHOLD_PATH) as f:
                self.threshold = float(f.read().strip())
        except (FileNotFoundError, ValueError):
            self.threshold = DEFAULT_THRESHOLD
        self.logger.info(
            "Elephant threshold: %.6f  (elephant if prediction >= threshold)",
            self.threshold,
        )
        self.logger.info("Remote elephant notify URL: %s", REMOTE_NOTIFY_URL)

        # ── Stats counters ────────────────────────────────────────────────
        self.packet_in_count  = 0
        self.elephant_flows   = 0
        self.mice_flows       = 0
        self.sojourn_times_ms = []   # Cleared periodically to prevent memory leaks
        self.remote_notify_ok = 0
        self.remote_notify_err = 0

        self._stats_thread = hub.spawn(self._stats_loop)

    # ── Periodic stats ────────────────────────────────────────────────────────

    def _stats_loop(self):
        while True:
            hub.sleep(10)
            self._dump_stats()

    def _dump_stats(self):
        n = len(self.sojourn_times_ms)
        if n == 0:
            self.logger.info("stats | no flows classified in this window")
            return
        avg_ms = sum(self.sojourn_times_ms) / n
        self.logger.info(
            "stats | packet_in=%d  elephant=%d  mice=%d  "
            "notify_ok=%d notify_err=%d  avg_sojourn=%.3f ms  (n=%d)",
            self.packet_in_count,
            self.elephant_flows,
            self.mice_flows,
            self.remote_notify_ok,
            self.remote_notify_err,
            avg_ms,
            n,
        )
        try:
            os.makedirs(os.path.dirname(STATS_PATH), exist_ok=True)
            with open(STATS_PATH, 'w') as f:
                json.dump({
                    'packet_in_count':  self.packet_in_count,
                    'elephant_flows':   self.elephant_flows,
                    'mice_flows':       self.mice_flows,
                    'remote_notify_ok': self.remote_notify_ok,
                    'remote_notify_err': self.remote_notify_err,
                    'sojourn_times_ms': self.sojourn_times_ms,
                    'threshold':        self.threshold,
                }, f, indent=2)
            
            # Clear individual times to prevent memory from growing infinitely
            self.sojourn_times_ms.clear()
            
        except Exception as exc:
            self.logger.warning("Could not write stats: %s", exc)

    # ── Switch features handler ───────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp     = ev.msg.datapath
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        self.logger.info("Switch connected: dpid=%016x", dp.id)

        # Priority 0: table-miss — send ALL unmatched packets to controller.
        self._add_flow(
            dp, priority=0,
            match=parser.OFPMatch(),
            actions=[parser.OFPActionOutput(
                ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
        )

        # Priority 1: ARP — flood to all data-plane ports so hosts can resolve addresses
        self._add_flow(
            dp, priority=1,
            match=parser.OFPMatch(eth_type=0x0806),
            actions=[parser.OFPActionOutput(ofp.OFPP_FLOOD)],
        )

        self.logger.info(
            "Table-miss and ARP-flood rules installed.  "
            "Ports: sender=%d  elephant=%d  mice=%d",
            SENDER_PORT, ELEPHANT_PORT, MICE_PORT,
        )

    # ── PacketIn handler ──────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        t_arrival = time.time()

        msg     = ev.msg
        dp      = msg.datapath
        ofp     = dp.ofproto
        parser  = dp.ofproto_parser
        in_port = msg.match['in_port']

        pkt     = packet.Packet(msg.data)
        ip_pkt  = pkt.get_protocol(ipv4.ipv4)

        # ── Non-IP Packets ────────────────────────────────────────────────
        if not ip_pkt:
            actions = [parser.OFPActionOutput(ofp.OFPP_FLOOD)]
            self._packet_out(dp, msg, in_port, actions)
            return

        # ── Extract 5-tuple ───────────────────────────────────────────────
        proto  = ip_pkt.proto
        src_ip = ip_pkt.src
        dst_ip = ip_pkt.dst
        sport, dport = 0, 0

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        if tcp_pkt:
            sport, dport = tcp_pkt.src_port, tcp_pkt.dst_port
        elif udp_pkt:
            sport, dport = udp_pkt.src_port, udp_pkt.dst_port

        # ── Build common OpenFlow match arguments ─────────────────────────
        match_kwargs = dict(
            eth_type=0x0800,
            ip_proto=proto,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
            in_port=in_port,
        )
        if tcp_pkt:
            match_kwargs['tcp_src'] = sport
            match_kwargs['tcp_dst'] = dport
        elif udp_pkt:
            match_kwargs['udp_src'] = sport
            match_kwargs['udp_dst'] = dport

        # ── Return Traffic Processing (Ports 2 & 3 -> Port 1) ─────────────
        if in_port in (ELEPHANT_PORT, MICE_PORT):
            out_port = SENDER_PORT
            match = parser.OFPMatch(**match_kwargs)
            actions = [parser.OFPActionOutput(out_port)]
            
            # Install flow rule so future return packets bypass controller
            self._add_flow(
                dp, priority=10,
                match=match,
                actions=actions,
                idle_timeout=30,
                hard_timeout=0,
            )
            self._packet_out(dp, msg, in_port, actions)
            
            # Return early so return traffic isn't classified by XGBoost
            return

        # ── XGBoost classification (Only for traffic from SENDER_PORT) ────
        features   = flow_to_features(proto, src_ip, dst_ip, sport, dport)
        prediction = float(np.clip(self.model.predict(features)[0], 0, 1))
        is_elephant = prediction >= self.threshold

        # ── Elephant flow processing (Asynchronous) ───────────────────────
        if is_elephant:
            # Delegate blocking REST work to a background thread to prevent controller freeze
            hub.spawn(
                self._process_elephant_async,
                dp, msg, in_port, match_kwargs, proto, src_ip, dst_ip, sport, dport, prediction, t_arrival
            )
            return

        # ── Mice flow processing (Synchronous) ────────────────────────────
        out_port = MICE_PORT
        match = parser.OFPMatch(**match_kwargs)
        actions = [parser.OFPActionOutput(out_port)]
        
        # Installed with idle_timeout=30 to prevent permanent flow table bloat
        self._add_flow(
            dp, priority=10,
            match=match,
            actions=actions,
            idle_timeout=30,
            hard_timeout=0,
        )
        
        self._packet_out(dp, msg, in_port, actions)

        # Record metrics
        sojourn_ms = (time.time() - t_arrival) * 1000
        self.sojourn_times_ms.append(sojourn_ms)
        self.packet_in_count += 1
        self.mice_flows += 1

        self.logger.debug(
            "[mice] %s:%d → %s:%d proto=%d  pred=%.4f  sojourn=%.2f ms  → port %d",
            src_ip, sport, dst_ip, dport, proto, prediction, sojourn_ms, out_port,
        )

    # ── Asynchronous Elephant Handler ─────────────────────────────────────────

    def _process_elephant_async(self, dp, msg, in_port, match_kwargs, proto, src_ip, dst_ip, sport, dport, prediction, t_arrival):
        """
        Runs inside a Ryu background green thread. Handles the blocking network call, 
        determines routing, and safely pushes rules/packets without stalling other connections.
        """
        parser = dp.ofproto_parser

        # Make HTTP request (eventlet safely yields context during network I/O here)
        remote_out_port = self._notify_remote_elephant({
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'proto': proto,
            'sport': sport,
            'dport': dport,
            'prediction': prediction,
            'threshold': self.threshold,
            'in_port': in_port,
            'out_port': ELEPHANT_PORT,
        })
        
        if remote_out_port is not None:
            out_port = remote_out_port
            self.logger.debug("[ELEPHANT] Remote controller decided: port %d", out_port)
        else:
            out_port = ELEPHANT_PORT
            self.logger.warning("[ELEPHANT] Remote failed, using local fallback: port %d", out_port)

        match = parser.OFPMatch(**match_kwargs)
        actions = [parser.OFPActionOutput(out_port)]
        
        # Installed with idle_timeout=30 to clean up after data transfer concludes
        self._add_flow(
            dp, priority=15,
            match=match,
            actions=actions,
            idle_timeout=30,
            hard_timeout=0,
        )
        
        self._packet_out(dp, msg, in_port, actions)

        # Record metrics
        sojourn_ms = (time.time() - t_arrival) * 1000
        self.sojourn_times_ms.append(sojourn_ms)
        self.packet_in_count += 1
        self.elephant_flows += 1

        self.logger.debug(
            "[elephant] %s:%d → %s:%d proto=%d  pred=%.4f  sojourn=%.2f ms  → port %d",
            src_ip, sport, dst_ip, dport, proto, prediction, sojourn_ms, out_port,
        )

    # ── Remote Notification Handler ───────────────────────────────────────────

    def _notify_remote_elephant(self, payload):
        """
        Notify remote controller of elephant flow and get routing decision.
        """
        data = json.dumps(payload).encode('utf-8')
        req = request.Request(
            REMOTE_NOTIFY_URL,
            data=data,
            headers={'Content-Type': 'application/json'},
            method='POST',
        )
        try:
            with request.urlopen(req, timeout=0.5) as resp:
                if 200 <= resp.status < 300:
                    self.remote_notify_ok += 1
                    response_data = json.loads(resp.read().decode('utf-8'))
                    remote_out_port = response_data.get('out_port')
                    if remote_out_port is not None:
                        return int(remote_out_port)
                    else:
                        self.logger.warning("Remote response missing out_port")
                        return None
                else:
                    self.remote_notify_err += 1
                    return None
        except Exception as e:
            self.remote_notify_err += 1
            self.logger.warning("Remote notify failed: %s", e)
            return None

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _packet_out(self, dp, msg, in_port, actions):
        parser = dp.ofproto_parser
        data   = msg.data if msg.buffer_id == dp.ofproto.OFP_NO_BUFFER else None
        out    = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        dp.send_msg(out)

    def _add_flow(self, dp, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        ofp    = dp.ofproto
        parser = dp.ofproto_parser
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            instructions=[parser.OFPInstructionActions(
                ofp.OFPIT_APPLY_ACTIONS, actions)],
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        ))