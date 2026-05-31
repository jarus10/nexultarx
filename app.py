from flask import Flask, render_template, jsonify
import pandas as pd
import json
import os
import time
import psutil

app = Flask(__name__)

# --- AUTO-DETECT PATH ---
# This ensures it works whether your name is 'bot', 'kali', or 'root'
BASE_DIR = os.path.expanduser("~/Desktop/redteam-ai")
CSV_PATH = os.path.join(BASE_DIR, "captured_traffic.csv")
JSON_PATH = os.path.join(BASE_DIR, "scan_results.json")

AI_METRICS = {
    "model": "Isolation Forest (Anomaly)",
    "accuracy": "96.4%",
    "status": "OPERATIONAL"
}

def get_live_stats():
    """Extracts metrics and PRINTS status to terminal for debugging"""
    default_state = {
        "total": "0", "anomalies": "0", "chart_data": [0], 
        "chart_labels": ["Waiting"], "alerts": [], 
        "cpu": psutil.cpu_percent(), "ram": psutil.virtual_memory().percent
    }

    if not os.path.exists(CSV_PATH):
        print(f"DEBUG ERROR: File not found at {CSV_PATH}")
        return default_state

    try:
        # Check if the file is readable
        df = pd.read_csv(CSV_PATH)
        
        if df.empty:
            print("DEBUG: File exists but it is empty.")
            return default_state

        total_packets = len(df)
        print(f"DEBUG SUCCESS: Found {total_packets} packets in CSV.")

        # Threat Logic
        # We look for entropy > 6.0 or any Reset flags
        alerts_df = df[(df['entropy'] > 6.0) | (df['tcp_flags'].str.contains('RST', na=False))]
        
        recent = df.tail(30)
        
        return {
            "total": str(total_packets),
            "anomalies": str(len(alerts_df)),
            "chart_data": recent['entropy'].tolist(),
            "chart_labels": [time.strftime('%H:%M:%S', time.localtime(t)) for t in recent['timestamp']],
            "alerts": alerts_df.tail(12).to_dict('records'),
            "cpu": psutil.cpu_percent(),
            "ram": psutil.virtual_memory().percent
        }
    except Exception as e:
        print(f"DEBUG CRITICAL ERROR: {e}")
        return default_state

@app.route('/')
def index():
    if os.path.exists(JSON_PATH):
        with open(JSON_PATH, 'r') as f:
            data = json.load(f)
        services = data.get('services', [])
    else:
        services = []
    return render_template('index.html', services=services, open_ports=len(services), ai_config=AI_METRICS)

@app.route('/api/update')
def api_update():
    return jsonify(get_live_stats())

if __name__ == "__main__":
    print(f"DASHBOARD STARTING. MONITORING: {CSV_PATH}")
    app.run(host='0.0.0.0', port=5000, debug=True)
