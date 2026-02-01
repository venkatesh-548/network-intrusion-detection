import pyshark
import os
import sys
import asyncio

def check_tshark():
    print("[-] Checking for TShark...")
    # Basic check - pyshark usually errors if tshark isn't found during init
    try:
        # Pyshark doesn't expose a clean "is tshark installed" method, 
        # but creating a capture object usually checks paths.
        print("    TShark path typically used by pyshark:", pyshark.tshark.tshark.get_tshark_path())
        print("    [+] TShark seems plausible.")
    except Exception as e:
        print(f"    [!] Error finding TShark: {e}")
        print("    [!] Please ensure Wireshark/TShark is installed and in your PATH.")

def list_interfaces():
    print("\n[-] Attempting to list interfaces via TShark...")
    try:
        # This often works better to debug interface names
        process = asyncio.run(_list_interfaces_async())
    except Exception as e:
        print(f"    [!] Error listing interfaces: {e}")

async def _list_interfaces_async():
    # Attempt to list interfaces using pyshark's internal tshark wrapper or just direct shell
    cmd = f'"{pyshark.tshark.tshark.get_tshark_path()}" -D'
    print(f"    Running command: {cmd}")
    proc = await asyncio.create_subprocess_shell(
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await proc.communicate()
    if stdout:
        print("    [+] Interfaces found:")
        print(stdout.decode())
    if stderr:
        print("    [!] Stderr output:", stderr.decode())

def test_capture(interface):
    print(f"\n[-] Testing capture on '{interface}' (Ctrl+C to stop)...")
    try:
        # Use a short timeout
        capture = pyshark.LiveCapture(interface=interface)
        print("    [+] Capture object created. Sniffing...")
        for packet in capture.sniff_continuously(packet_count=5):
            print(f"    [+] Packet captured: {packet.transport_layer} | {packet.length} bytes")
        print("    [+] Test capture finished successfully.")
    except Exception as e:
        print(f"    [!] Capture failed: {e}")

if __name__ == "__main__":
    print("=== NetGuard-Lite Diagnostic Tool ===")
    check_tshark()
    list_interfaces()
    
    if len(sys.argv) > 1:
        test_capture(sys.argv[1])
    else:
        print("\n[?] Usage: python diagnose.py [interface_name] to test specific capture.")
        print("    Defaulting to 'Wi-Fi' for test...")
        test_capture('Wi-Fi')
