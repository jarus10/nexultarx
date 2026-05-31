import os
import sys
import time
import csv
import math
import logging
from collections import Counter, deque
from scapy.all import sniff, IP, TCP, UDP, Raw

# Configure Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("Sniffer")

class EnhancedPacketSniffer:
    """
    A high-performance packet sniffer for cybersecurity research.
    Captures traffic, calculates payload entropy, decodes TCP flags, 
    and monitors packet rates for anomaly detection.
    """

    def __init__(self, interface, target_ip="192.168.56.101", output_file="captured_traffic.csv"):
        self.interface = interface
        self.target_ip = target_ip
        # Ensure we use the absolute path to avoid file location confusion
        self.output_file = os.path.abspath(output_file)
        self.csv_columns = [
            'timestamp', 'src_ip', 'dst_ip', 'protocol', 
            'src_port', 'dst_port', 'payload_size', 'entropy', 'tcp_flags'
        ]
        
        # Statistics & Rate Monitoring
        self.start_time = None
        self.packet_count = 0
        self.pps_window = deque()  # Stores timestamps of packets in the last 5 seconds
        self.pps_threshold = 100
        
        # Initialize CSV file
        self._prepare_csv()

    def _prepare_csv(self):
        """Creates the CSV file and writes headers if it doesn't exist."""
        if not os.path.exists(self.output_file):
            with open(self.output_file, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=self.csv_columns)
                writer.writeheader()
                f.flush()
                os.fsync(f.fileno())
            # Set permissions so dashboard can read it immediately
            os.chmod(self.output_file, 0o666)

    @staticmethod
    def calculate_entropy(payload):
        """
        Calculates Shannon Entropy for a given payload to detect encrypted or compressed data.
        Returns a float between 0.0 (predictable) and 8.0 (random/encrypted).
        """
        if not payload:
            return 0.0
        
        counter = Counter(payload)
        length = len(payload)
        entropy = -sum((count/length) * math.log2(count/length) for count in counter.values())
        return round(entropy, 4)

    @staticmethod
    def decode_tcp_flags(packet):
        """Decodes TCP flags into a human-readable string format."""
        if not packet.haslayer(TCP):
            return "N/A"
        
        # Mapping Scapy's internal flag representation
        flag_map = {
            'F': 'FIN', 'S': 'SYN', 'R': 'RST', 'P': 'PSH',
            'A': 'ACK', 'U': 'URG', 'E': 'ECE', 'C': 'CWR'
        }
        decoded = [flag_map.get(f, f) for f in str(packet[TCP].flags)]
        return "-".join(decoded) if decoded else "NONE"

    def monitor_packet_rate(self):
        """Tracks Packets Per Second (PPS) and warns if threshold is exceeded."""
        current_time = time.time()
        self.pps_window.append(current_time)
        
        # Remove timestamps older than 5 seconds
        while self.pps_window and self.pps_window[0] < current_time - 5:
            self.pps_window.popleft()
            
        current_pps = len(self.pps_window) / 5
        if current_pps > self.pps_threshold:
            logger.warning(f"HIGH TRAFFIC DETECTED: {current_pps:.2f} PPS (Threshold: {self.pps_threshold})")

    def packet_callback(self, packet):
        """Processes each captured packet, extracts features, and saves to CSV."""
        if not packet.haslayer(IP):
            return

        try:
            # Basic IP Layer info
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto_num = packet[IP].proto
            protocol = "TCP" if proto_num == 6 else "UDP" if proto_num == 17 else "OTHER"
            
            # Port and Flag extraction
            src_port = dst_port = 0
            tcp_flags = "N/A"
            if packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                tcp_flags = self.decode_tcp_flags(packet)
            elif packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            # Payload & Entropy
            payload = bytes(packet[Raw]) if packet.haslayer(Raw) else b""
            payload_size = len(payload)
            entropy = self.calculate_entropy(payload)

            # Prepare data row
            packet_info = {
                "timestamp": time.time(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "src_port": src_port,
                "dst_port": dst_port,
                "payload_size": payload_size,
                "entropy": entropy,
                "tcp_flags": tcp_flags
            }

            self._write_to_csv(packet_info)
            self.packet_count += 1
            self.monitor_packet_rate()

        except Exception as e:
            logger.error(f"Error processing packet: {e}")

    def _write_to_csv(self, data):
        """Appends a single packet's data and FORCES disk write for real-time dashboard updates."""
        file_exists = os.path.isfile(self.output_file)
        with open(self.output_file, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=self.csv_columns)
            if not file_exists:
                writer.writeheader()
            writer.writerow(data)
            
            # FORCE disk write so Dashboard sees data immediately
            f.flush()
            os.fsync(f.fileno())

    def start(self, filter_bpf=None):
        """Starts the sniffer with an optional BPF filter."""
        # Default filter: capture traffic involving the target VM
        if filter_bpf is None:
            filter_bpf = f"host {self.target_ip}"
            
        self.start_time = time.time()
        logger.info(f"Starting Enhanced Sniffer on {self.interface}...")
        logger.info(f"Filter: {filter_bpf}")
        logger.info(f"Output File: {self.output_file}")
        
        try:
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                filter=filter_bpf,
                store=False
            )
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """Handles graceful shutdown and prints session summary."""
        duration = time.time() - self.start_time
        avg_pps = self.packet_count / duration if duration > 0 else 0
        
        print("\n" + "="*50)
        print("SNIFFER SESSION SUMMARY")
        print("="*50)
        print(f"Total Packets Captured: {self.packet_count}")
        print(f"Session Duration:       {duration:.2f} seconds")
        print(f"Average Rate:           {avg_pps:.2f} PPS")
        print(f"Output File:            {self.output_file}")
        print("="*50)
        sys.exit(0)

if __name__ == "__main__":
    # Ensure script is run with sudo
    if os.geteuid() != 0:
        print("ERROR: Sniffer must be run with sudo (root) privileges.")
        sys.exit(1)

    # Configuration (Change 'vboxnet0' to your actual VM interface)
    INTERFACE = "vboxnet0" 
    TARGET = "192.168.56.101"
    OUTPUT = "/home/bot/Desktop/redteam-ai/captured_traffic.csv"
    
    sniffer = EnhancedPacketSniffer(interface=INTERFACE, target_ip=TARGET, output_file=OUTPUT)
    sniffer.start()
