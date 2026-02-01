import requests
import sys

print("Starting connectivity check...", flush=True)
try:
    r = requests.get("http://127.0.0.1:11434/api/tags", timeout=2)
    print(f"Status: {r.status_code}", flush=True)
    print(f"Content: {r.text}", flush=True)
except Exception as e:
    print(f"Exception: {e}", flush=True)
print("Done.", flush=True)
