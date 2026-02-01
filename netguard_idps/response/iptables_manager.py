import subprocess
import logging
import platform

logger = logging.getLogger(__name__)

class IPTablesManager:
    def __init__(self, dry_run=True):
        self.dry_run = dry_run
        self.os_type = platform.system()

    def block_ip(self, ip_address):
        """
        Block an IP address using iptables (Linux) or log warning (Windows).
        """
        cmd = ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"]
        
        if self.os_type != "Linux":
            logger.warning(f"[Windows/Other] Simulation: Would block IP {ip_address}")
            return True

        if self.dry_run:
            logger.info(f"[Dry Run] Would execute: {' '.join(cmd)}")
            return True
        
        try:
            subprocess.run(cmd, check=True)
            logger.info(f"Blocked IP {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to block IP: {e}")
            return False

    def remove_block(self, ip_address):
        cmd = ["iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"]
        
        if self.os_type != "Linux":
            logger.info(f"[Windows/Other] Simulation: Would unblock IP {ip_address}")
            return True

        if self.dry_run:
            logger.info(f"[Dry Run] Would execute: {' '.join(cmd)}")
            return True

        try:
            subprocess.run(cmd, check=True)
            logger.info(f"Unblocked IP {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to unblock IP: {e}")
            return False
