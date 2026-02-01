import requests
import json

def check_ollama():
    base_url = "http://localhost:11434"
    print(f"Testing connectivity to {base_url}...")

    # 1. Check Root
    try:
        r = requests.get(base_url)
        print(f"[+] Root endpoint status: {r.status_code}")
        print(f"    Content: {r.text}")
    except Exception as e:
        print(f"[!] Could not connect to root: {e}")
        return

    # 2. List Tags (Models)
    try:
        r = requests.get(f"{base_url}/api/tags")
        if r.status_code == 200:
            models = r.json().get('models', [])
            print(f"[+] Found {len(models)} models:")
            for m in models:
                print(f"    - {m['name']}")
        else:
            print(f"[!] /api/tags returned {r.status_code}")
    except Exception as e:
        print(f"[!] Error checking tags: {e}")

    # 3. Test Generate Endpoint
    try:
        # We'll try a model that hopefully exists, or catch the specific 404
        # If 'mistral' isn't there, we'll try to find one from the list above
        target_model = "mistral" 
        
        # Check if we found models previously
        if 'models' in locals() and models:
            # Use the first one available if mistral isn't there
            model_names = [m['name'] for m in models]
            if "mistral" not in model_names and "mistral:latest" not in model_names:
                target_model = model_names[0]
                print(f"[*] 'mistral' not found. Will test with '{target_model}'")

        print(f"[*] Testing /api/generate with model '{target_model}'...")
        payload = {
            "model": target_model,
            "prompt": "Hello",
            "stream": False
        }
        r = requests.post(f"{base_url}/api/generate", json=payload)
        print(f"    Status Code: {r.status_code}")
        if r.status_code != 200:
             print(f"    Error Response: {r.text}")
        else:
             print("    [+] Generation successful.")

    except Exception as e:
        print(f"[!] Error testing generate: {e}")

if __name__ == "__main__":
    check_ollama()
