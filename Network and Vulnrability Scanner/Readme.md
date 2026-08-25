# Network & Vulnerability Scanner (Python)

**Objective**  
A lightweight Python tool designed to identify active hosts, open ports, and basic service vulnerabilities on a local network. Built for educational purposes and practical, authorized security testing.  

*(Reference: [Build a Network & Vulnerability Scanner in Python | Aleksa Tamburkovski](https://youtu.be/h-8wbSCWAds?si=vjROgKfAamyR4d8l))*

---

### Key Features
- **Host Discovery:** Detects live devices on a specified subnet.
- **Port Scanning:** Identifies open ports and the services running on them.
- **Vulnerability Flagging:** Applies basic logic to highlight potentially outdated or high-risk services.

### Requirements
- Python 3.x
- Dependencies: `scapy`, `python-nmap`

### Usage
1. Install the required libraries:
   ```bash
   pip install scapy python-nmap
   ```
2. Execute the script with elevated privileges (required for low-level network operations):
   ```bash
   sudo python3 scanner.py
   ```
3. Follow the terminal prompts to enter your target IP or network range (e.g., `192.168.1.1/24`).

### Disclaimer
This tool is strictly for educational use and authorized security assessments. Only scan networks and devices you own or have explicit, written permission to test. Unauthorized scanning is illegal.