import pyshark
import asyncio
import logging
import os
from collections import defaultdict
from datetime import datetime

logger = logging.getLogger(__name__)

class TrafficCapture:
    def __init__(self, interface='eth0'):
        self.interface = interface
        self.running = False
        self.packet_callback = None
    
    def set_callback(self, callback):
        """Set a callback function to process captured packets/flows."""
        self.packet_callback = callback

    def start_capture(self):
        """Start capturing packets on the specified interface."""
        # Fix for RuntimeError: There is no current event loop in thread
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        self.running = True
        logger.info(f"Starting capture on {self.interface}...")
        
        # LiveCapture can be blocking or async. We'll use a simple loop here.
        # varying displays filters can be added for optimization (e.g. 'tcp or udp')
        
        # Attempt to locate tshark automatically on Windows if not in PATH
        tshark_path = None
        if os.name == 'nt':
            possible_paths = [
                r"C:\Program Files\Wireshark\tshark.exe",
                r"C:\Program Files (x86)\Wireshark\tshark.exe"
            ]
            for path in possible_paths:
                if os.path.exists(path):
                    tshark_path = path
                    logger.info(f"Using TShark at: {path}")
                    break
        
        capture_args = {'interface': self.interface}
        if tshark_path:
            capture_args['tshark_path'] = tshark_path

        try:
            capture = pyshark.LiveCapture(**capture_args)
        except Exception as e:
            logger.error(f"Failed to initialize LiveCapture: {e}")
            logger.error("Please ensure Wireshark/TShark is installed.")
            return

        try:
            for packet in capture.sniff_continuously():
                if not self.running:
                    break
                if self.packet_callback:
                    self.packet_callback(packet)
        except Exception as e:
            logger.error(f"Error during capture: {e}")
        finally:
            try:
                capture.close()
            except:
                pass

    def stop_capture(self):
        self.running = False

    @staticmethod
    def list_interfaces():
        """List available network interfaces."""
        # Need to know tshark path to list interfaces reliably if not in PATH
        tshark_path = None
        if os.name == 'nt':
             if os.path.exists(r"C:\Program Files\Wireshark\tshark.exe"):
                tshark_path = r"C:\Program Files\Wireshark\tshark.exe"
        
        return pyshark.tshark.tshark.get_all_tshark_interfaces_names(tshark_path=tshark_path)

if __name__ == "__main__":
    # Test
    def simple_cb(pkt):
        print(f"Packet: {pkt}")

    logging.basicConfig(level=logging.INFO)
    tc = TrafficCapture(interface='Wi-Fi') # Adjust for test
    # tc.start_capture() # Commented out to prevent blocking in auto-run
