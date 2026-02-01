import chromadb
import uuid
import logging

logger = logging.getLogger(__name__)

class SecurityVectorStore:
    def __init__(self, collection_name="netguard_knowledge_base"):
        self.client = chromadb.Client() # In-memory for now. Use PersistentClient for disk.
        self.collection = self.client.get_or_create_collection(name=collection_name)
        self._populate_defaults()

    def _populate_defaults(self):
        """Populate the vector store with some default security knowledge."""
        if self.collection.count() > 0:
            return

        documents = [
            "Port Scan: A technique used to identify open ports and services available on a network host. Mitigation: Block source IP, implement rate limiting.",
            "DoS (Denial of Service): An attack meant to shut down a machine or network, making it inaccessible to its intended users. Mitigation: Rate limit, filter traffic, use CDN.",
            "Brute Force: An attempt to crack a password or username by trying many combinations. Mitigation: Account lockout policies, MFA, fail2ban.",
            "Syn Flood: A form of DoS attack where valid users cannot access the server because the server is overwhelmed by half-open connections. Mitigation: SYN cookies, RST cookies.",
            "MITRE ID T1046: Network Service Discovery. Adversaries may attempt to get a listing of services running on remote hosts. Mitigation: Firewall rules, IDS.",
            "MITRE ID T1498: Network Denial of Service. Adversaries may perform Network Denial of Service attacks. Mitigation: Traffic filtering."
        ]
        
        ids = [str(uuid.uuid4()) for _ in range(len(documents))]
        metadatas = [{"type": "attack_description"}] * len(documents)

        self.collection.add(
            documents=documents,
            metadatas=metadatas,
            ids=ids
        )
        logger.info(f"Populated vector store with {len(documents)} documents.")

    def query(self, query_text, n_results=2):
        results = self.collection.query(
            query_texts=[query_text],
            n_results=n_results
        )
        # results['documents'] is a list of lists
        return results['documents'][0] if results['documents'] else []
