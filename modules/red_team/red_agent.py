import json
import os
import subprocess
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger("Red-Team-Agent")

class RedTeamAgent:
    def __init__(self, scan_json_path):
        self.scan_json_path = scan_json_path
        self.target_ip = "192.168.56.101"

    def load_scan_results(self):
        if not os.path.exists(self.scan_json_path):
            logger.error("No scan results found! Run the scanner first.")
            return None
        with open(self.scan_json_path, 'r') as f:
            return json.load(f)

    def launch_attack(self, service_name, port):
        """Simulates an attack based on the detected service."""
        logger.info(f"PLANNING ATTACK: Service {service_name} on Port {port}")
        
        if service_name == "ftp":
            logger.warning(f"ACTION: Launching FTP Brute Force simulation on port {port}")
            # In a real project, you would call a tool like Hydra here. 
            # For this demo, we use a simple Nmap script.
            cmd = f"nmap --script ftp-anon -p {port} {self.target_ip}"
            
        elif service_name == "http":
            logger.warning(f"ACTION: Launching Vulnerability Scan on web server port {port}")
            cmd = f"nmap --script http-enum -p {port} {self.target_ip}"
            
        elif service_name == "ssh":
            logger.warning(f"ACTION: Checking for weak SSH configurations on port {port}")
            cmd = f"nmap --script ssh-auth-methods -p {port} {self.target_ip}"
            
        else:
            logger.info(f"SKIP: No specific exploit module for {service_name}")
            return

        # Execute the attack
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        print(f"\n--- ATTACK OUTPUT FOR {service_name.upper()} ---\n")
        print(result.stdout)

    def run_automation(self):
        data = self.load_scan_results()
        if not data: return

        logger.info(f"Targeting VM: {data['target']} ({data['os']})")
        
        for service in data['services']:
            if service['state'] == 'open':
                self.launch_attack(service['name'], service['port'])

if __name__ == "__main__":
    SCAN_DATA = "/home/bot/Desktop/redteam-ai/scan_results.json"
    agent = RedTeamAgent(SCAN_DATA)
    agent.run_automation()
