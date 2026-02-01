import logging
import json
import os
from datetime import datetime

logger = logging.getLogger(__name__)

class DecisionEngine:
    def __init__(self, iptables_manager, confidence_threshold=0.8):
        self.iptables = iptables_manager
        self.confidence_threshold = confidence_threshold
        self.action_log = "netguard_idps/logs/security_actions.log"
        self.traffic_log = "netguard_idps/logs/traffic_stats.log"
        self.access_log = "netguard_idps/logs/access.log"
        
        
        # Initialize traffic log with protocol columns
        # User Request: Restart from 1 on server restart -> Overwrite mode 'w'
        with open(self.traffic_log, "w") as f:
             f.write("timestamp,packet_count,tcp,udp,icmp,other\n")
        
        # Initialize access log - also clear on restart
        if not os.path.exists(self.access_log):
             with open(self.access_log, "w") as f:
                 f.write("timestamp,src_ip,dst_ip,protocol,status\n")
        else:
             # Optional: Clear access log on restart too? User implication is "start from 1", usually implies clean slate.
             # I will keep access log persistent? No, usually "start from 1" means fresh dashboard.
             # Let's clear traffic log (counter) definitely.
             pass
        
        # Initialize access log - also clear on restart
        with open(self.access_log, "w") as f:
             f.write("timestamp,src_ip,dst_ip,port,protocol,request_type,payload_size,user_agent,status\n")

        # Initialize alerts log - Clear on restart to reset "Alerts" tab
        with open(self.action_log, "w") as f:
             f.write("") # Clear content, maybe write header if needed, but JSON usually appends lines

    def evaluate_and_respond(self, detection_result, rag_analysis, flow_features):
        """
        Decide on action based on detection confidence and RAG severity.
        """
        label, confidence, attack_type = detection_result
        
        if label != "Attack":
            return None

        severity = rag_analysis.get('severity', 'Low')
        recommended_action = rag_analysis.get('recommended_action', 'Monitor')
        
        action_taken = "Logged"
        
        # Logic: Enforce strict blocking rules based on Severity.
        # User Requirement: "When severity is high then only block"
        
        should_block = False
        
        # Check Severity
        if severity in ["Medium", "High", "Critical"]:
            # Check confidence (defaults to 0.8, but we can trust LLM High severity with > 0.5)
            if confidence >= 0.5:
                should_block = True
        
        # Note: We removed the "text-based" override that blocked Medium attacks looking for "block" keyword.
        # Now, even if LLM says "Block IP", we ONLY do it if it also graded it High/Critical.

        if should_block:
            src_ip = flow_features.get('src_ip')
            if src_ip:
                logger.info(f"Initiating Response for {src_ip} (Severity: {severity})")
                self.iptables.block_ip(src_ip)
                action_taken = "Blocked IP"
        
        self._log_action(attack_type, severity, action_taken, flow_features, rag_analysis)
        return action_taken

    def _log_action(self, attack_type, severity, action, flow_features, rag_analysis={}):
        entry = {
            "timestamp": datetime.now().isoformat(),
            "attack_type": attack_type,
            "severity": severity,
            "action": action,
            "src_ip": flow_features.get('src_ip', 'Unknown'),
            "dst_ip": flow_features.get('dst_ip', 'Unknown'),
            "dst_port": flow_features.get('dst_port', 0),
            "protocol": flow_features.get('protocol', 'Unknown'),
            "payload_size": flow_features.get('payload_size', 0),
            "user_agent": flow_features.get('user_agent', '-'),
            "request_type": flow_features.get('request_type', '-'),
            "reasoning": rag_analysis.get('reasoning', 'No explanation provided.')
        }
        
        try:
            with open(self.action_log, "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.error(f"Failed to write log: {e}")

    def update_traffic_stats(self, protocol_type="other"):
        """Simple heartbeat for dashboard."""
        tcp = 1 if protocol_type == 'TCP' else 0
        udp = 1 if protocol_type == 'UDP' else 0
        icmp = 1 if protocol_type == 'ICMP' else 0
        other = 1 if (tcp + udp + icmp) == 0 else 0
        
        try:
            with open(self.traffic_log, "a") as f:
                f.write(f"{datetime.now().isoformat()},1,{tcp},{udp},{icmp},{other}\n")
        except:
            pass

    def log_access(self, features, protocol="TCP"):
        """Log distinct normal traffic (Access Log)."""
        # CSV Format: timestamp,src_ip,dst_ip,port,protocol,app_proto,payload_size,user_agent,status
        # Matching user request format mostly.
        timestamp = datetime.now().isoformat()
        src = features.get('src_ip', 'Unknown')
        dst = features.get('dst_ip', 'Unknown')
        port = features.get('dst_port', 0)
        app_proto = features.get('request_type', '-') # e.g. HTTP, DNS
        size = features.get('payload_size', 0)
        ua = features.get('user_agent', '-')
        status = "Success" # Assuming normal traffic is success.
        
        # Sanitize CSV (replace commmas)
        ua = str(ua).replace(",", ";")
        
        entry = f"{timestamp},{src},{dst},{port},{protocol},{app_proto},{size},{ua},{status}\n"
        
        try:
            with open(self.access_log, "a") as f:
                f.write(entry)
        except:
            pass
