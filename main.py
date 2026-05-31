import subprocess
import os
import time
import sys
import signal

# --- NEXULTARX CONFIGURATION ---
BASE_DIR = "/home/bot/Desktop/redteam-ai"
VENV_PYTHON = os.path.join(BASE_DIR, "venv/bin/python")

SNIFFER_SCRIPT = os.path.join(BASE_DIR, "modules/sniffer/sniffer.py")
SCANNER_SCRIPT = os.path.join(BASE_DIR, "modules/scanner/scanner.py")
AI_SCRIPT = os.path.join(BASE_DIR, "modules/ai_engine/ai_detector.py")
RED_TEAM_SCRIPT = os.path.join(BASE_DIR, "modules/red_team/red_agent.py")
DASHBOARD_SCRIPT = os.path.join(BASE_DIR, "app.py")

processes = []

def cleanup(sig, frame):
    print("\n[!] Powering down NEXULTARX System Core...")
    for p in processes:
        try: p.terminate()
        except: pass
    sys.exit(0)

signal.signal(signal.SIGINT, cleanup)

def nex_header():
    os.system('clear') # Clear the screen so the logs go away
    print("=" * 60)
    print("                     NEXULTARX SECURITY v1.0")
    print("=" * 60)
    print("[*] MONITORING: 192.168.56.101 | DASHBOARD: http://127.0.0.1:5000")
    print("-" * 60)

def main():
    nex_header()

    # 1. Start Sniffer in its own window
    print("[+] Launching NEXULTARX Packet Sensor (External Window)...")
    sniffer_proc = subprocess.Popen(["gnome-terminal", "--", "bash", "-c", f"sudo {VENV_PYTHON} {SNIFFER_SCRIPT}; exec bash"])
    processes.append(sniffer_proc)
    
    # 2. Start Dashboard SILENTLY
    print("[+] Launching NEXULTARX Dashboard (Background Mode)...")
    # Redirecting stdout/stderr to DEVNULL hides those annoying GET logs
    dashboard_proc = subprocess.Popen(
        [VENV_PYTHON, DASHBOARD_SCRIPT],
        stdout=subprocess.DEVNULL, 
        stderr=subprocess.DEVNULL
    )
    processes.append(dashboard_proc)
    
    time.sleep(3)
    print("[✔] Background Modules Loaded Successfully.")

    while True:
        print("\nNEXULTARX OPERATIONS MENU:")
        print(" [1] Target Reconnaissance (Nmap)")
        print(" [2] AI Anomaly Diagnostic (ML Analysis)")
        print(" [3] Execute Offensive Operations (Red Team)")
        print(" [4] Data Purge (Reset Logs)")
        print(" [5] ⏩ RUN FULL AUTO-PILOT PIPELINE")
        print(" [q] Terminate NexultarX System")
        
        try:
            choice = input("\nNEX@CORE_PROMPT: ").lower()

            if choice == '1': 
                subprocess.run([VENV_PYTHON, SCANNER_SCRIPT])
                input("\nScan finished. Press Enter to clear screen...")
            elif choice == '2': 
                subprocess.run([VENV_PYTHON, AI_SCRIPT])
                input("\nAI analysis finished. Press Enter to clear screen...")
            elif choice == '3': 
                subprocess.run([VENV_PYTHON, RED_TEAM_SCRIPT])
                input("\nAttack finished. Press Enter to clear screen...")
            elif choice == '4':
                os.system(f"rm {os.path.join(BASE_DIR, 'captured_traffic.csv')}")
                print("[*] Logs Purged.")
                time.sleep(1)
            elif choice == '5': 
                # Run Recon
                subprocess.run([VENV_PYTHON, SCANNER_SCRIPT])
                # Run Attack
                subprocess.run([VENV_PYTHON, RED_TEAM_SCRIPT])
                # Run AI
                subprocess.run([VENV_PYTHON, AI_SCRIPT])
                input("\nFull Pipeline complete. Press Enter...")
            elif choice == 'q': 
                cleanup(None, None)
            
            nex_header() # Refresh the header and clear the logs

        except EOFError:
            break

if __name__ == "__main__":
    main()
