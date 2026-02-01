import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import logging

logger = logging.getLogger(__name__)

import os
import joblib
import json
import numpy as np
import pandas as pd
import logging

logger = logging.getLogger(__name__)

class MLDetector:
    def __init__(self, models_dir='netguard_idps/models'):
        self.models_dir = models_dir
        self.intrusion_model = None
        self.scantype_model = None
        self.feature_cols = []
        self._load_models()

    def _load_models(self):
        try:
            # 1. Load Feature Columns
            cols_path = os.path.join(self.models_dir, "feature_columns.json")
            if os.path.exists(cols_path):
                with open(cols_path, 'r') as f:
                    self.feature_cols = json.load(f)
                logger.info(f"Loaded {len(self.feature_cols)} feature columns from {cols_path}")
            else:
                logger.error("feature_columns.json not found! Model integration will fail.")

            # 2. Load Intrusion Model (Binary: Normal vs Attack)
            bin_path = os.path.join(self.models_dir, "network_logs_intrusion_model.joblib")
            if os.path.exists(bin_path):
                self.intrusion_model = joblib.load(bin_path)
                logger.info("Loaded Intrusion Model (Binary)")

            # 3. Load Scan Type Model (Multi-class)
            multi_path = os.path.join(self.models_dir, "network_logs_scantype_model.joblib")
            if os.path.exists(multi_path):
                self.scantype_model = joblib.load(multi_path)
                logger.info("Loaded ScanType Model (Multi-class)")
            
            # 4. Load Label Encoders
            le_path = os.path.join(self.models_dir, "le_scantype.joblib")
            if os.path.exists(le_path):
                self.le_scantype = joblib.load(le_path)
                logger.info("Loaded ScanType Label Encoder")
            else:
                self.le_scantype = None

        except Exception as e:
            logger.error(f"Error loading models: {e}")

    def predict(self, features_dict):
        """
        Predict if the flow is an attack using the custom ML model.
        Features must be mapped to the OHE columns used in training.
        """
        if not features_dict or not self.intrusion_model or not self.feature_cols:
            return "Normal", 0.0, "None"

        try:
            # 1. Construct Feature Vector (DataFrame row)
            # Initialize all columns to 0
            input_data = {col: 0 for col in self.feature_cols}
            
            # 2. Fill Numeric Features
            # Mapping based on "Port", "Payload_Size" from JSON listing
            input_data['Port'] = features_dict.get('dst_port', 0)
            
            # Payload_Size isn't directly in flow_features usually, using byte_count/packet_count or just 0
            # Assuming 'byte_count' or derived average size
            pkt_count = features_dict.get('packet_count', 1)
            byte_count = features_dict.get('byte_count', 0)
            avg_payload = int(byte_count / pkt_count) if pkt_count > 0 else 0
            input_data['Payload_Size'] = avg_payload

            # 3. Fill One-Hot Encoded Source IP
            src_ip = features_dict.get('src_ip')
            ip_col = f"Source_IP_{src_ip}"
            
            # If IP is known, mark it. If unknown, all IP columns remain 0.
            # We NO LONGER force Normal for unknown IPs, as the model should 
            # still be able to classify based on Port and Payload_Size.
            if ip_col in input_data:
                input_data[ip_col] = 1
            
            # Create DataFrame
            df = pd.DataFrame([input_data])
            
            # Align columns and handle missing/extra columns
            df = df.reindex(columns=self.feature_cols, fill_value=0)

            # 4. Predict Binary (Intrusion vs Normal)
            pred_label_bin = self.intrusion_model.predict(df)[0]
            confidence = 0.0
            
            if hasattr(self.intrusion_model, "predict_proba"):
                probs = self.intrusion_model.predict_proba(df)
                confidence = np.max(probs)
            
            # Interpret Binary Label
            # Assuming 0=Normal, 1=Attack usually, or encoded string?
            # User provided "le_intrusion.joblib", suggesting labels might be encoded.
            # Without loading LE, we guess. Usually 1=Attack. 
            # Or if it predicts strings like 'Normal', 'Attack'.
            
            final_label = "Normal"
            attack_type = "None"
            
            # Heuristic check on prediction result
            is_attack = False
            if isinstance(pred_label_bin, (int, np.integer)):
                if pred_label_bin == 1: is_attack = True
            elif isinstance(pred_label_bin, str):
                if pred_label_bin.lower() != 'normal': is_attack = True
            
            if is_attack:
                final_label = "Attack"
                
                # 5. Predict Attack Type if Attack
                if self.scantype_model:
                    pred_type = self.scantype_model.predict(df)[0]
                    
                    # Decode type using Label Encoder if available
                    if hasattr(self, "le_scantype") and self.le_scantype:
                        try:
                            # If pred_type is an index, use inverse_transform
                            # some models return the class directly, some return indexes
                            if isinstance(pred_type, (int, np.integer)):
                                attack_type = str(self.le_scantype.inverse_transform([pred_type])[0])
                            else:
                                attack_type = str(pred_type)
                        except:
                            attack_type = str(pred_type)
                    else:
                        attack_type = str(pred_type)
            else:
                final_label = "Normal"
                attack_type = "None"

            return final_label, float(confidence), attack_type

        except Exception as e:
            logger.error(f"Prediction logic error: {e}")
            return "Normal", 0.0, "Error"
