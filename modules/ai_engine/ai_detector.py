import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import logging
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger("AI-Engine")

class AnomalyDetector:
    def __init__(self, csv_path):
        self.csv_path = csv_path
        self.model = IsolationForest(contamination=0.1, random_state=42) # 0.1 means we expect 10% of traffic to be "weird"
        self.features = ['protocol_val', 'src_port', 'dst_port', 'payload_size', 'entropy', 'flags_val']

    def preprocess_data(self):
        """Converts raw CSV data (text) into numeric features for the AI."""
        if not os.path.exists(self.csv_path):
            logger.error("No traffic data found! Run the sniffer first.")
            return None

        df = pd.read_csv(self.csv_path)
        if df.empty:
            return None

        # 1. Convert Protocols to numbers
        proto_map = {'TCP': 6, 'UDP': 17, 'OTHER': 0}
        df['protocol_val'] = df['protocol'].map(proto_map).fillna(0)

        # 2. Convert TCP Flags to numbers (Simple Weighting)
        # We give "rarer" flags higher values
        flag_weights = {'SYN': 2, 'ACK': 1, 'FIN': 3, 'RST': 5, 'PSH': 2, 'N/A': 0}
        df['flags_val'] = df['tcp_flags'].apply(lambda x: sum([flag_weights.get(f, 0) for f in str(x).split('-')]))

        return df

    def train_and_predict(self):
        """Trains the model and identifies anomalies."""
        df = self.preprocess_data()
        if df is None or len(df) < 5:
            logger.warning("Not enough data to train AI yet. Keep sniffing...")
            return

        # Select only numeric features for the AI
        X = df[self.features]

        # Train the model and predict
        # -1 = Anomaly (Hacker/Weird), 1 = Normal
        df['anomaly_score'] = self.model.fit_predict(X)
        
        # Filter for only the anomalies
        anomalies = df[df['anomaly_score'] == -1]
        
        if not anomalies.empty:
            logger.warning(f"AI DETECTED {len(anomalies)} ANOMALOUS PACKETS!")
            print(anomalies[['src_ip', 'dst_ip', 'protocol', 'entropy', 'tcp_flags']].tail(5))
        else:
            logger.info("All traffic appears normal.")

        return anomalies

if __name__ == "__main__":
    CSV_FILE = "/home/bot/Desktop/redteam-ai/captured_traffic.csv"
    detector = AnomalyDetector(CSV_FILE)
    detector.train_and_predict()
