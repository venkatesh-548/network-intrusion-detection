import logging
from collections import defaultdict
import time

logger = logging.getLogger(__name__)

class FlowFeatureExtractor:
    def __init__(self):
        # Key: (src_ip, src_port, dst_ip, dst_port, protocol)
        # Value: Stats dict
        self.active_flows = defaultdict(lambda: {
            'start_time': 0,
            'last_seen': 0,
            'packet_count': 0,
            'byte_count': 0,
            'sport': 0, 
            'dport': 0
        })
    
    def extract_features(self, packet):
        """
        Extract features from a single packet and update flow stats.
        Returns a feature vector (dict) if valid, else None.
        """
        try:
            if 'IP' in packet:
                src_ip = packet.ip.src
                dst_ip = packet.ip.dst
                proto = packet.transport_layer if hasattr(packet, 'transport_layer') else packet.ip.proto
            elif 'IPv6' in packet:
                src_ip = packet.ipv6.src
                dst_ip = packet.ipv6.dst
                proto = packet.transport_layer if hasattr(packet, 'transport_layer') else packet.ipv6.nxt
            else:
                return None # Non-IP packet

            # Ports
            src_port = 0
            dst_port = 0
            if hasattr(packet, 'tcp'):
                src_port = int(packet.tcp.srcport)
                dst_port = int(packet.tcp.dstport)
            elif hasattr(packet, 'udp'):
                src_port = int(packet.udp.srcport)
                dst_port = int(packet.udp.dstport)
            
            # Flow Key
            flow_key = (src_ip, src_port, dst_ip, dst_port, proto)
            # Application Layer Features
            user_agent = "Unknown"
            request_type = proto
            
            # Check for HTTP
            if hasattr(packet, 'http'):
                if hasattr(packet.http, 'user_agent'):
                    user_agent = packet.http.user_agent
                if hasattr(packet.http, 'request_method'):
                    request_type = packet.http.request_method # GET, POST
                elif hasattr(packet.http, 'response_code'):
                    request_type = f"HTTP {packet.http.response_code}"
            
            # Check for DNS
            elif hasattr(packet, 'dns'):
                request_type = "DNS Query"
            
            # Payload Size
            payload_size = int(packet.length) if hasattr(packet, 'length') else 0
            
            current_time = float(packet.sniff_timestamp)
            pkt_len = int(packet.length)

            flow = self.active_flows[flow_key]
            
            if flow['start_time'] == 0:
                flow['start_time'] = current_time
            flow['last_seen'] = current_time
            flow['packet_count'] += 1
            flow['byte_count'] += payload_size # Appx size
            flow['sport'] = src_port
            flow['dport'] = dst_port
            
            # Store metadata (last seen)
            flow['user_agent'] = user_agent
            flow['request_type'] = request_type
            
            # Feature Vector
            features = {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'src_port': src_port,
                'dst_port': dst_port,
                'protocol': proto,
                'packet_count': flow['packet_count'],
                'byte_count': flow['byte_count'],
                'duration': current_time - flow['start_time'],
                'packet_rate': flow['packet_count'] / (current_time - flow['start_time'] + 1e-6),
                'byte_rate': flow['byte_count'] / (current_time - flow['start_time'] + 1e-6),
                'payload_size': payload_size,
                'user_agent': user_agent,
                'request_type': request_type
            }
            
            return features

        except AttributeError:
            # Packet might be malformed or missing layers
            return None
        except Exception as e:
            logger.error(f"Feature extraction error: {e}")
            return None
