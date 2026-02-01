import threading
import time
import logging
import os
import queue
import json
from netguard_idps.capture.live_capture import TrafficCapture
from netguard_idps.features.flow_features import FlowFeatureExtractor
from netguard_idps.detection.ml_detector import MLDetector
from netguard_idps.rag.llm_agent import RAGAgent
from netguard_idps.response.iptables_manager import IPTablesManager
from netguard_idps.response.decision_engine import DecisionEngine

# Configure Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("NetGuard-Main")

# Global Queue for Asynchronous Processing
analysis_queue = queue.Queue(maxsize=2000)

def analysis_worker(detector, rag_agent, decision_engine):
    """
    Background worker thread to process ML/RAG analysis without blocking capture.
    """
    logger.info("Analysis worker started.")
    while True:
        try:
            # Block until an item is available
            features, protocol_type = analysis_queue.get()
            
            # 1. Run ML Prediction
            label, confidence, attack_type = detector.predict(features)
            
            # 2. Case: Attack Detected
            if label == "Attack":
                logger.warning(f"Attack Detected! {attack_type} (Conf: {confidence:.2f}) from {features['src_ip']}")
                
                # Heavy RAG Analysis (Synchronous call to Ollama/LLM)
                analysis = rag_agent.analyze_attack(attack_type, confidence, features)
                
                # Active Response and Logging
                action = decision_engine.evaluate_and_respond((label, confidence, attack_type), analysis, features)
            
                # Push Event to Dashboard UI Queue
                event = {
                    "timestamp": time.time(),
                    "src_ip": features['src_ip'],
                    "attack_type": attack_type,
                    "confidence": confidence,
                    "severity": analysis.get('severity', 'Unknown'),
                    "action": action,
                    "analysis": analysis
                }
                if not event_queue.full():
                    event_queue.put(event)
            
            analysis_queue.task_done()
            
        except Exception as e:
            logger.error(f"Worker Error: {e}")
            time.sleep(0.1)

def map_protocol(raw_proto):
    """Utility to map raw protocol id/name to category."""
    try:
        if isinstance(raw_proto, str):
            rp_upper = raw_proto.upper()
            if 'TCP' in rp_upper: return 'TCP'
            if 'UDP' in rp_upper: return 'UDP'
            if 'ICMP' in rp_upper: return 'ICMP'
            if rp_upper == '6': return 'TCP'
            if rp_upper == '17': return 'UDP'
            if rp_upper == '1': return 'ICMP'
        elif isinstance(raw_proto, int):
            if raw_proto == 6: return 'TCP'
            if raw_proto == 17: return 'UDP'
            if raw_proto == 1: return 'ICMP'
    except: pass
    return "other"

def load_control_config():
    """Reads capture_control.json to check for start/stop commands."""
    try:
        if os.path.exists("netguard_idps/capture_control.json"):
            with open("netguard_idps/capture_control.json", "r") as f:
                return json.load(f)
    except:
        pass
    return {"active": False, "interface": "Wi-Fi"}

def main():
    logger.info("Starting NetGuard-Lite IDPS Backend...")
    
    if not os.path.exists("netguard_idps/logs"):
        os.makedirs("netguard_idps/logs")

    # Initialize Analysis Components
    feature_extractor = FlowFeatureExtractor()
    detector = MLDetector()
    rag_agent = RAGAgent(model_name="mistral")
    iptables = IPTablesManager(dry_run=True)
    decision_engine = DecisionEngine(iptables)

    # Start Analysis Worker Thread
    worker_thread = threading.Thread(
        target=analysis_worker, 
        args=(detector, rag_agent, decision_engine),
        daemon=True
    )
    worker_thread.start()
    
    # Capture Callback (High-Speed Producer)
    def packet_callback(pkt):
        try:
            features = feature_extractor.extract_features(pkt)
            if features:
                # Add a simple count to class for logging frequency if needed
                if not hasattr(packet_callback, "count"): packet_callback.count = 0
                packet_callback.count += 1
                
                # Map protocol
                protocol_type = map_protocol(features.get('protocol', 'other'))

                # FAST UPDATES (Main Thread): Do these immediately for real-time dashboard
                decision_engine.update_traffic_stats(protocol_type)
                decision_engine.log_access(features, protocol_type)
                
                # HEAVY ANALYSIS (Worker Thread): Queue for ML/AI analysis
                if not analysis_queue.full():
                    analysis_queue.put((features, protocol_type))
                else:
                    logger.debug("Analysis queue full! Dropping analysis task (not packet).")
        except Exception as e:
            logger.error(f"Callback Error: {e}")

    # State tracking
    current_capture = None
    last_interface = None
    
    logger.info("Waiting for START command from Dashboard...")
    
    try:
        while True:
            config = load_control_config()
            target_active = config.get("active", False)
            target_interface = config.get("interface", "Wi-Fi")
            
            if target_active:
                if current_capture is None or not current_capture.running or target_interface != last_interface:
                    if current_capture and current_capture.running:
                        logger.info("Switching interface...")
                        current_capture.stop_capture()
                        time.sleep(1)
                    
                    logger.info(f"Received START command for interface: {target_interface}")
                    current_capture = TrafficCapture(interface=target_interface)
                    current_capture.set_callback(packet_callback)
                    
                    capture_thread = threading.Thread(target=current_capture.start_capture)
                    capture_thread.daemon = True
                    capture_thread.start()
                    
                    last_interface = target_interface
            else:
                if current_capture and current_capture.running:
                    logger.info("Received STOP command. Stopping capture...")
                    current_capture.stop_capture()
                    current_capture = None 
            
            time.sleep(1) 
            
    except KeyboardInterrupt:
        logger.info("Stopping...")
        if current_capture:
            current_capture.stop_capture()

if __name__ == "__main__":
    main()
