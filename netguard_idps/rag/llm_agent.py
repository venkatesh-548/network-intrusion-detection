import requests
import json
import logging
from .vector_store import SecurityVectorStore

logger = logging.getLogger(__name__)

class RAGAgent:
    def __init__(self, model_name="mistral", ollama_base_url="http://127.0.0.1:11434"):
        self.vector_store = SecurityVectorStore()
        self.base_url = ollama_base_url
        self.generate_url = f"{self.base_url}/api/generate"
        try:
            self.model_name = self._validate_model(model_name)
        except:
            logger.warning("Failed to validate Ollama model. Defaulting to 'mistral' and hoping for the best.")
            self.model_name = model_name

    def _validate_model(self, requested_model):
        """Check if model exists, else pick first available."""
        try:
            r = requests.get(f"{self.base_url}/api/tags", timeout=2)
            if r.status_code == 200:
                models = [m['name'] for m in r.json().get('models', [])]
                if not models:
                    logger.warning("Ollama Running but no models found! Please run 'ollama pull mistral'")
                    return requested_model
                
                # Check for exact match or match with tag
                if requested_model in models or f"{requested_model}:latest" in models:
                    return requested_model
                
                # Check fuzzy match
                for m in models:
                    if requested_model in m:
                        logger.info(f"Model '{requested_model}' not exact, using '{m}'")
                        return m
                
                # Fallback
                fallback = models[0]
                logger.warning(f"Model '{requested_model}' not found. Falling back to '{fallback}'")
                return fallback
        except Exception as e:
            logger.warning(f"Could not validate models: {e}. using default.")
        
        return requested_model

    def analyze_attack(self, attack_type, confidence, flow_details):
        """
        Analyze the detected attack using RAG and LLM.
        """
        # 1. Retrieve Context
        query = f"Attack type: {attack_type}. Mitigation and explanation?"
        retrieved_docs = self.vector_store.query(query)
        context = "\n".join(retrieved_docs)

        # 2. Construct Prompt
        prompt = f"""
You are a cybersecurity expert. Analyze the following network intrusion alert and provide a JSON response.

CONTEXT:
{context}

ALERT DETAILS:
Attack Type: {attack_type}
Confidence: {confidence}
Flow Details: {flow_details}

INSTRUCTIONS:
- Assess the severity (Low/Medium/High/Critical).
- Explain the threat briefly.
- Recommend PRECAUTIONS and immediate mitigation actions.
- Provide a specific command (iptables for Linux, or general firewall rule description).
- OUTPUT JSON ONLY. No markdown.

JSON FORMAT:
{{
  "attack_type": "{attack_type}",
  "severity": "...",
  "reasoning": "...",
  "recommended_action": "...",
  "command": "...",
  "risk_level": "..."
}}
"""

        # 3. Call Ollama
        try:
            payload = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json" # Ensure Ollama outputs JSON mode if supported, or just prompt engineering
            }
            
            response = requests.post(self.generate_url, json=payload, timeout=30)
            try:
                # Handle 404 specifically for clearer logging
                if response.status_code == 404:
                    logger.error("Ollama API 404 Not Found. Model missing or wrong URL.")
                    raise requests.exceptions.RequestException("404 Model Not Found")
                response.raise_for_status()
                result = response.json()
                llm_output = result.get('response', '{}')
            except Exception as e:
                # Safe Fallback to standard response
                logger.error(f"LLM Generation Failed ({e}). Using rule-based fallback.")
                return {
                    "attack_type": attack_type,
                    "severity": "Medium",
                    "reasoning": "AI Agent unavailable. Detected suspicious activity.",
                    "recommended_action": "Block Source IP (Fallback)",
                    "command": f"iptables -A INPUT -s {flow_details.get('src_ip')} -j DROP",
                    "risk_level": "Medium"
                }
            
            # cleaner
            llm_output = llm_output.strip()
            if llm_output.startswith("```json"):
                llm_output = llm_output.replace("```json", "").replace("```", "")
            
            try:
                analysis = json.loads(llm_output)
            except json.JSONDecodeError:
                logger.warning(f"LLM did not return valid JSON. Raw: {llm_output}")
                analysis = {
                    "attack_type": attack_type,
                    "severity": "Unknown",
                    "reasoning": llm_output[:100] + "...",
                    "recommended_action": "Manual Investigation",
                    "command": "N/A",
                    "risk_level": "Unknown"
                }

            return analysis

        except requests.exceptions.ConnectionError:
            logger.error("Could not connect to Ollama. Is it running?")
            return {
                "error": "Ollama Unreachable",
                "severity": "High",
                "recommended_action": "Check Local LLM",
                "command": ""
            }
        except Exception as e:
            logger.error(f"LLM Agent Error: {e}")
            return {}

if __name__ == "__main__":
    # Test
    logging.basicConfig(level=logging.INFO)
    agent = RAGAgent()
    print(agent.analyze_attack("Port Scan", 0.95, {"src_ip": "192.168.1.100"}))
