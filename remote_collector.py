#!/usr/bin/env python3
"""
Remote Elephant Flow Controller (Approach 1: REST Proxy + OpenFlow SLAVE)

This controller receives elephant flow notifications via HTTP from the local
controller and installs OpenFlow rules directly on the OVS switch.

Architecture:
  1. OVS connects to TWO controllers:
     - Local (127.0.0.1:6633): MASTER role, handles PacketIn, classifies all flows
     - Remote (192.168.100.2:6634): SLAVE role, NO PacketIn, installs elephant rules

  2. OpenFlow Role Mechanism:
     - MASTER controllers receive PacketIn events from OVS
     - SLAVE controllers do NOT receive PacketIn (but can send FlowMod)
     - This prevents remote from seeing all flows via PacketIn

  3. Workflow:
     - All new flows → PacketIn → LOCAL controller only
     - Local classifies: MICE (install locally) or ELEPHANT (HTTP notify remote)
     - For ELEPHANT: HTTP POST to remote → remote installs FlowMod (priority=15)
     - For MICE: Local installs FlowMod (priority=10)

  4. Result:
     - Remote controller only learns about elephant flows via HTTP
     - No PacketIn traffic to remote controller
     - Clean separation: local handles classification, remote handles elephant rules
"""

import json
import os
import time
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub

# ── Configuration ─────────────────────────────────────────────────────────────
HTTP_HOST = os.environ.get('REMOTE_COLLECTOR_HOST', '0.0.0.0')
HTTP_PORT = int(os.environ.get('REMOTE_COLLECTOR_PORT', '8088'))
OUT_FILE = os.environ.get('REMOTE_COLLECTOR_OUT', '/app/results/remote_elephants.json')

# ── HTTP Server (receives elephant flow notifications) ───────────────────────

class RemoteElephantController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapath = None   # Will be set when OVS connects
        self.elephant_rules_installed = 0
        self.http_requests_received = 0
        self.http_requests_failed = 0
        
        # Start HTTP server in background thread
        self.http_thread = threading.Thread(target=self._run_http_server, daemon=True)
        self.http_thread.start()
        
        self.logger.info("=== Remote Elephant Controller Started ===")
        self.logger.info("HTTP API listening on %s:%d", HTTP_HOST, HTTP_PORT)
        self.logger.info("OpenFlow port: 6634")

    def _run_http_server(self):
        """Run HTTP server to receive elephant flow notifications."""
        handler_class = self._make_handler_class()
        httpd = HTTPServer((HTTP_HOST, HTTP_PORT), handler_class)
        self.logger.info("[HTTP] Server ready at %s:%d", HTTP_HOST, HTTP_PORT)
        httpd.serve_forever()

    def _make_handler_class(self):
        """Create HTTP handler class with access to controller instance."""
        controller = self
        
        class Handler(BaseHTTPRequestHandler):
            def _send(self, code, body):
                data = json.dumps(body).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                if self.path != '/elephant_flow':
                    self._send(404, {'error': 'not found'})
                    return

                content_len = int(self.headers.get('Content-Length', '0'))
                body = self.rfile.read(content_len)
                try:
                    payload = json.loads(body.decode('utf-8'))
                except Exception:
                    self._send(400, {'error': 'invalid json'})
                    return

                controller.http_requests_received += 1
                
                # Log the notification
                os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
                record = {
                    'ts': time.time(),
                    'payload': payload,
                }
                with open(OUT_FILE, 'a') as f:
                    f.write(json.dumps(record) + '\n')

                # Install OpenFlow rule for this elephant flow
                success, out_port = controller._install_elephant_rule(payload)
                
                if success:
                    # Return routing decision to local controller
                    # Local controller will use this to forward the first packet
                    self._send(200, {
                        'status': 'ok',
                        'rule_installed': True,
                        'out_port': out_port,
                        'message': 'Elephant flow rule installed, forward packet to port {}'.format(out_port)
                    })
                else:
                    controller.http_requests_failed += 1
                    self._send(500, {
                        'status': 'error',
                        'message': 'datapath not ready',
                        'out_port': None
                    })

            def log_message(self, fmt, *args):
                # Keep logs concise
                return
        
        return Handler

    # ── OpenFlow handlers ─────────────────────────────────────────────────────

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Called when OVS connects to this controller."""
        self.datapath = ev.msg.datapath
        dp_id = self.datapath.id
        self.logger.info("OVS switch connected: dpid=%016x", dp_id)
        
        # Set this controller as SLAVE role to prevent receiving PacketIn events.
        # Only MASTER controllers receive PacketIn. This controller only needs
        # to send FlowMod commands when notified via HTTP.
        self._set_role_slave()
        
        self.logger.info("Controller role set to SLAVE (no PacketIn events)")
        self.logger.info("Ready to install elephant flow rules via HTTP→FlowMod")
    
    def _set_role_slave(self):
        """Request SLAVE role to avoid receiving PacketIn events from OVS."""
        if not self.datapath:
            return
        
        ofp = self.datapath.ofproto
        parser = self.datapath.ofproto_parser
        
        # OpenFlow 1.3 role request: set this controller as SLAVE
        # SLAVE controllers can send FlowMod but don't receive PacketIn
        role_request = parser.OFPRoleRequest(
            self.datapath,
            role=ofp.OFPCR_ROLE_SLAVE,
            generation_id=0
        )
        self.datapath.send_msg(role_request)
        self.logger.info("Sent OFPCR_ROLE_SLAVE request to switch")
    
    @set_ev_cls(ofp_event.EventOFPRoleReply, MAIN_DISPATCHER)
    def role_reply_handler(self, ev):
        """Handle role change confirmation from OVS."""
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        
        role_name = {
            ofp.OFPCR_ROLE_NOCHANGE: 'NOCHANGE',
            ofp.OFPCR_ROLE_EQUAL: 'EQUAL',
            ofp.OFPCR_ROLE_MASTER: 'MASTER',
            ofp.OFPCR_ROLE_SLAVE: 'SLAVE',
        }.get(msg.role, 'UNKNOWN')
        
        self.logger.info("Role confirmed: %s (PacketIn will %s to this controller)",
                        role_name,
                        "NOT be sent" if msg.role == ofp.OFPCR_ROLE_SLAVE else "be sent")

    def _install_elephant_rule(self, payload):
        """
        Install OpenFlow rule for an elephant flow.
        
        Payload contains:
          - src_ip, dst_ip, proto, sport, dport
          - in_port, out_port
          - prediction, threshold (for logging)
          
        Returns:
          (success, out_port) tuple
        """
        if not self.datapath:
            self.logger.warning("Cannot install rule: datapath not connected")
            return (False, None)

        dp = self.datapath
        parser = dp.ofproto_parser
        ofp = dp.ofproto

        # Extract flow details
        proto = payload['proto']
        src_ip = payload['src_ip']
        dst_ip = payload['dst_ip']
        sport = payload['sport']
        dport = payload['dport']
        in_port = payload['in_port']
        out_port = payload['out_port']

        # Build OpenFlow match (same logic as local controller)
        match_kwargs = dict(
            eth_type=0x0800,
            ip_proto=proto,
            ipv4_src=src_ip,
            ipv4_dst=dst_ip,
            in_port=in_port,
        )
        
        # Add TCP/UDP port matching if present
        if proto == 6 and (sport or dport):  # TCP
            if sport:
                match_kwargs['tcp_src'] = sport
            if dport:
                match_kwargs['tcp_dst'] = dport
        elif proto == 17 and (sport or dport):  # UDP
            if sport:
                match_kwargs['udp_src'] = sport
            if dport:
                match_kwargs['udp_dst'] = dport

        match = parser.OFPMatch(**match_kwargs)
        actions = [parser.OFPActionOutput(out_port)]

        # Install rule with HIGHER priority than local controller's mice rules
        # This ensures elephant rules take precedence
        self._add_flow(
            dp, priority=15,  # Higher than local controller's priority=10
            match=match,
            actions=actions,
            idle_timeout=0,
            hard_timeout=0,
        )

        self.elephant_rules_installed += 1
        
        self.logger.info(
            "[ELEPHANT RULE] %s:%d → %s:%d proto=%d  pred=%.4f  "
            "→ port %d (priority=15, rule #%d)",
            src_ip, sport, dst_ip, dport, proto,
            payload.get('prediction', 0),
            out_port,
            self.elephant_rules_installed,
        )
        
        return (True, out_port)

    def _add_flow(self, dp, priority, match, actions,
                  idle_timeout=0, hard_timeout=0):
        """Install OpenFlow rule on the switch."""
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            instructions=inst,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        dp.send_msg(mod)


if __name__ == '__main__':
    # Entry point for Ryu to load this controller
    pass
