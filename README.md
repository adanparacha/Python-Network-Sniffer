# Python Network Sniffer

A lightweight, command-line packet analyzer built with **Python** and **Scapy** for capturing, inspecting, and logging live network traffic in authorized lab environments.

---

## 📌 Overview
This tool listens on a network interface (`eth0`), parses packet headers in real time, identifies core protocols (**DNS**, **TCP**, **UDP**, **ICMP**), prints clean summaries to the terminal, and exports structured logs to `packet_results.csv`.

---

## ✨ Key Features
* **Controlled Capture:** Captures a limited batch of 15 packets to keep logs readable and avoid flooding memory.
* **Protocol Detection:** Automatically identifies **DNS**, **TCP**, **UDP**, and **ICMP** traffic.
* **Header Extraction:** Reads Source/Destination IP addresses, Source/Destination ports (when available), and total packet size in bytes.
* **Automated Logging:** Exports every captured packet with a timestamp to `packet_results.csv`.
* **Low Memory Footprint:** Uses `store=False` in Scapy so packets are processed on the fly instead of piling up in RAM.

---

## 🛠️ Tech Stack
* **Language:** Python 3
* **Library:** Scapy
* **OS / Lab Environment:** Kali Linux (VirtualBox)
* **Output Format:** CSV

---

## 🚀 How to Run (Commands Explained)

### 1. Check / Install Scapy
python3 -c "import scapy; print('Scapy installed successfully')"

If not installed yet, run:
pip install scapy

What this does: Verifies or installs the Scapy library used for packet capture.

### 2. Run the Sniffer
sudo python3 network_sniffer.py

What this does: Starts listening on eth0 for 15 packets. sudo is required on Linux because reading raw network packets needs administrator privileges.

### 3. Generate Ordinary Test Traffic (in a second terminal tab)
ping -c 4 8.8.8.8
nslookup google.com

What these do:
* ping -c 4 8.8.8.8 — Sends 4 ICMP echo packets to Google's DNS server.
* nslookup google.com — Triggers a DNS query (usually UDP port 53) to resolve google.com.

### 4. View the Saved Results
cat packet_results.csv

What this does: Prints the contents of the generated CSV file directly in the terminal so you can verify all captured timestamps, IPs, protocols, ports, and sizes.

---

## 🌍 Real-World Use Cases & Benefits
* **Network Troubleshooting:** Diagnose slow connections, dropped packets, or misconfigured DNS queries.
* **Threat Detection (Defensive):** Spot suspicious beacons, unusual port activity, or unencrypted data leaks.
* **Security Awareness:** Shows why encryption (HTTPS/TLS, VPNs) matters—plain-text traffic on shared networks can be read by anyone on the link.

Note on VirtualBox NAT: In NAT mode, the VM sits behind a private virtual network, so the sniffer only captures traffic belonging to the VM itself—not other devices on the host LAN.

---

## ⚠️ Disclaimer
Built strictly for **educational use and authorized network analysis**. Never sniff traffic on networks you do not own or have explicit permission to monitor.
