import nmap
import json
import os
import logging

# Setup Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger("Scanner")

class NetworkScanner:
    def __init__(self, target_ip):
        self.target_ip = target_ip
        self.nm = nmap.PortScanner()

    def run_scan(self):
        logger.info(f"Starting OS and Service scan on {self.target_ip}...")
        
        # -sV: Service version detection
        # -O: OS detection
        try:
            self.nm.scan(self.target_ip, arguments='-sV -O')
            
            scan_data = {
                "target": self.target_ip,
                "status": self.nm[self.target_ip].state(),
                "os": self.nm[self.target_ip].get('osmatch', [{}])[0].get('name', 'Unknown'),
                "services": []
            }

            for proto in self.nm[self.target_ip].all_protocols():
                ports = self.nm[self.target_ip][proto].keys()
                for port in ports:
                    service_info = {
                        "port": port,
                        "protocol": proto,
                        "name": self.nm[self.target_ip][proto][port]['name'],
                        "version": self.nm[self.target_ip][proto][port]['version'],
                        "state": self.nm[self.target_ip][proto][port]['state']
                    }
                    scan_data["services"].append(service_info)
                    logger.info(f"Found Port {port}: {service_info['name']} ({service_info['version']})")

            # Save to JSON
            output_path = "/home/bot/Desktop/redteam-ai/scan_results.json"
            with open(output_path, "w") as f:
                json.dump(scan_data, f, indent=4)
            
            logger.info(f"Scan complete! Results saved to {os.path.abspath(output_path)}")
            return scan_data

        except Exception as e:
            logger.error(f"Scan failed: {e}")

if __name__ == "__main__":
    TARGET_IP = "192.168.56.101" # Your Metasploitable IP
    scanner = NetworkScanner(TARGET_IP)
    scanner.run_scan()
