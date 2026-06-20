#!/usr/bin/env python3
"""
Remote Elephant Flow Decision Service (HTTP-only, no OpenFlow)

This service receives elephant flow notifications via HTTP from the local
controller and returns routing decisions. The local controller installs all rules.

Architecture:
  1. Single OpenFlow controller:
     - Local (127.0.0.1:6633): MASTER role, handles PacketIn, classifies ALL flows,
       installs ALL rules (both mice and elephant)

  2. Remote Decision Service (HTTP only):
     - Receives elephant flow metadata via HTTP POST
     - Makes routing decisions (which output port to use)
     - Returns decision in HTTP response
     - NO OpenFlow connection to switch

  3. Workflow:
     - All new flows → PacketIn → LOCAL controller
     - Local classifies: MICE or ELEPHANT
     - For MICE: Local decides routing, installs rule (priority=10)
     - For ELEPHANT: HTTP POST to remote → remote decides routing → local installs rule (priority=15)

  4. Result:
     - Remote only learns about elephant flows via HTTP
     - Local handles all switch interaction (PacketIn, FlowMod, PacketOut)
     - Clean separation: local=classification+rules, remote=elephant routing decisions
"""

import json
import os
import time
import logging
import queue
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

# ── Configuration ─────────────────────────────────────────────────────────────
HTTP_HOST = os.environ.get('REMOTE_COLLECTOR_HOST', '0.0.0.0')
HTTP_PORT = int(os.environ.get('REMOTE_COLLECTOR_PORT', '8088'))
OUT_FILE = os.environ.get('REMOTE_COLLECTOR_OUT', '/app/results/remote_elephants.json')

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger(__name__)

# ── Decision Service ──────────────────────────────────────────────────────────

class RemoteElephantDecisionService:
    """Pure HTTP service that makes routing decisions for elephant flows."""
    
    def __init__(self):
        self.elephant_decisions = 0
        self.http_requests_received = 0
        self.http_requests_failed = 0
        self.decisions_log = []
        
        # Request queue for serialization
        self.request_queue = queue.Queue()
        self.running = True
        
        # Start worker thread for processing requests sequentially
        self.worker_thread = threading.Thread(target=self._process_queue, daemon=True)
        self.worker_thread.start()
        
        logger.info("=== Remote Elephant Decision Service Started ===")
        logger.info("HTTP API listening on %s:%d", HTTP_HOST, HTTP_PORT)
        logger.info("Mode: HTTP-only (no OpenFlow connection)")
        logger.info("Request serialization: ENABLED (queue-based processing)")
        logger.info("Response delay: 5ms per request")
        logger.info("Request serialization: ENABLED (queue-based processing)")
        logger.info("Response delay: 5ms per request")
    
    def _process_queue(self):
        """Worker thread that processes requests sequentially from the queue."""
        while self.running:
            try:
                # Get request from queue (blocking with timeout)
                request_data = self.request_queue.get(timeout=1.0)
                if request_data is None:
                    break
                
                payload, result_queue = request_data
                
                # Process the request
                result = self._make_routing_decision_internal(payload)
                
                # Add 5ms sleep after processing each response
                time.sleep(0.005)  # 5 milliseconds
                
                # Send result back to handler
                result_queue.put(result)
                
                # Mark task as done
                self.request_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error("Error in queue worker: %s", e)
    
    def make_routing_decision(self, payload):
        """
        Submit routing decision request to queue and wait for result.
        This ensures all requests are processed sequentially.
        """
        # Create a queue for receiving the result
        result_queue = queue.Queue()
        
        # Put request in the processing queue
        self.request_queue.put((payload, result_queue))
        
        # Wait for result (blocking)
        result = result_queue.get()
        
        return result
    
    def _make_routing_decision_internal(self, payload):
        """
        Make routing decision for an elephant flow.
        
        Payload contains:
          - src_ip, dst_ip, proto, sport, dport
          - in_port (where packet came from)
          - prediction, threshold (classification info)
          - out_port (suggested by local controller)
        
        Returns:
          (success, out_port, message) tuple
        
        Decision logic (can be customized):
          - For now, we trust the local controller's suggested out_port
          - In production, this could implement complex routing policies:
            * Load balancing across multiple elephant_rx nodes
            * QoS policies based on flow characteristics
            * Rate limiting decisions
            * Geographic routing
        """
        self.http_requests_received += 1
        
        try:
            # Extract flow information
            src_ip = payload['src_ip']
            dst_ip = payload['dst_ip']
            proto = payload['proto']
            sport = payload.get('sport', 0)
            dport = payload.get('dport', 0)
            in_port = payload['in_port']
            suggested_out_port = payload.get('out_port', 2)  # Default: port 2 (elephant_rx)
            prediction = payload.get('prediction', 0)
            
            # ── Decision Logic ────────────────────────────────────────────
            # Currently: trust local controller's suggestion (port 2)
            # You can customize this logic for advanced routing policies
            decided_out_port = suggested_out_port
            
            # Alternative example: load balance between port 2 and port 4
            # if hasattr(self, 'round_robin_counter'):
            #     self.round_robin_counter += 1
            # else:
            #     self.round_robin_counter = 0
            # decided_out_port = 2 if self.round_robin_counter % 2 == 0 else 4
            # ──────────────────────────────────────────────────────────────
            
            # Log decision
            self.elephant_decisions += 1
            decision = {
                'ts': time.time(),
                'decision_num': self.elephant_decisions,
                'flow': {
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'proto': proto,
                    'sport': sport,
                    'dport': dport,
                },
                'in_port': in_port,
                'decided_out_port': decided_out_port,
                'suggested_out_port': suggested_out_port,
                'prediction': prediction,
            }
            self.decisions_log.append(decision)
            
            # Save to file
            os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
            with open(OUT_FILE, 'a') as f:
                f.write(json.dumps(decision) + '\n')
            
            logger.info(
                "[ELEPHANT DECISION #%d] %s:%d → %s:%d proto=%d  pred=%.4f  → port %d",
                self.elephant_decisions,
                src_ip, sport, dst_ip, dport, proto,
                prediction,
                decided_out_port,
            )
            
            return (True, decided_out_port, 'Routing decision made')
            
        except KeyError as e:
            self.http_requests_failed += 1
            logger.error("Missing required field in payload: %s", e)
            return (False, None, f'Missing required field: {e}')
        except Exception as e:
            self.http_requests_failed += 1
            logger.error("Error making routing decision: %s", e)
            return (False, None, str(e))
    
    def shutdown(self):
        """Gracefully shutdown the worker thread."""
        self.running = False
        self.request_queue.put(None)  # Signal worker to stop
        self.worker_thread.join(timeout=5.0)


# ── HTTP Server ───────────────────────────────────────────────────────────────

def make_handler_class(service):
    """Create HTTP handler class with access to decision service instance."""
    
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

            # Make routing decision
            success, out_port, message = service.make_routing_decision(payload)
            
            if success:
                self._send(200, {
                    'status': 'ok',
                    'out_port': out_port,
                    'message': message,
                    'note': 'Local controller will install rule and forward packet'
                })
            else:
                self._send(500, {
                    'status': 'error',
                    'message': message,
                    'out_port': None
                })

        def do_GET(self):
            """Health check endpoint."""
            if self.path == '/health':
                self._send(200, {
                    'status': 'healthy',
                    'elephant_decisions': service.elephant_decisions,
                    'requests_received': service.http_requests_received,
                    'requests_failed': service.http_requests_failed,
                })
            elif self.path == '/stats':
                self._send(200, {
                    'elephant_decisions': service.elephant_decisions,
                    'http_requests_received': service.http_requests_received,
                    'http_requests_failed': service.http_requests_failed,
                    'recent_decisions': service.decisions_log[-10:],  # Last 10
                })
            else:
                self._send(404, {'error': 'not found'})

        def log_message(self, fmt, *args):
            # Keep logs concise
            return
    
    return Handler


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    # Create decision service
    service = RemoteElephantDecisionService()
    
    # Create HTTP server
    handler_class = make_handler_class(service)
    httpd = HTTPServer((HTTP_HOST, HTTP_PORT), handler_class)
    
    logger.info("[HTTP] Server ready at http://%s:%d", HTTP_HOST, HTTP_PORT)
    logger.info("[HTTP] Endpoints:")
    logger.info("  POST /elephant_flow  - Make routing decision")
    logger.info("  GET  /health         - Health check")
    logger.info("  GET  /stats          - View statistics")
    logger.info("")
    logger.info("Waiting for elephant flow notifications from local controller...")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        httpd.shutdown()


if __name__ == '__main__':
    main()
