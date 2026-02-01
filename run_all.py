import subprocess
import time
import sys
import os
import signal

def run_services():
    print("🚀 Starting NetGuard-Lite System...")
    
    # 1. Start Backend (Capture & Detection)
    print("[-] Launching Backend Engine...")
    backend_cmd = [sys.executable, "-m", "netguard_idps.main"]
    backend_process = subprocess.Popen(backend_cmd)
    
    # Wait a moment for backend to initialize logs
    time.sleep(2)
    
    # 2. Start Dashboard (Streamlit)
    print("[-] Launching Dashboard...")
    # Use -m streamlit to ensure valid path resolution
    dashboard_cmd = [sys.executable, "-m", "streamlit", "run", "netguard_idps/dashboard/app.py"]
    dashboard_process = subprocess.Popen(dashboard_cmd)
    
    print("\n✅ System Running!")
    print("   - Backend PID:", backend_process.pid)
    print("   - Dashboard PID:", dashboard_process.pid)
    print("\nPress Ctrl+C to stop both services.\n")
    
    try:
        # Keep main script alive
        while True:
            time.sleep(1)
            # Check if processes are still alive
            if backend_process.poll() is not None:
                print("backend process exited unexpectedy")
                break
            if dashboard_process.poll() is not None:
                print("dashboard process exited unexpectedy")
                break
    except KeyboardInterrupt:
        print("\n🛑 Stopping services...")
    finally:
        # Terminate processes
        backend_process.terminate()
        dashboard_process.terminate()
        try:
            backend_process.wait(timeout=5)
            dashboard_process.wait(timeout=5)
        except:
             # Force kill if needed
             backend_process.kill()
             dashboard_process.kill()
        print("Shutdown complete.")

if __name__ == "__main__":
    run_services()
