import csv
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS

CSV_FILE = "packet_results.csv"

# Create/reset CSV file with headers
with open(CSV_FILE, mode="w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["Timestamp", "Source IP", "Destination IP", "Protocol", "Source Port", "Destination Port", "Packet Size (bytes)"])

def analyze_packet(packet):
    if IP in packet:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        size = len(packet)
        protocol = "OTHER"
        src_port = "N/A"
        dst_port = "N/A"

        if packet.haslayer(DNS):
            protocol = "DNS"
            if packet.haslayer(UDP):
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
        elif packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        # Print to terminal
        print(f"Source IP: {src_ip} | Destination IP: {dst_ip} | Protocol: {protocol} | Src Port: {src_port} | Dst Port: {dst_port} | Size: {size} bytes")

        # Save to CSV
        with open(CSV_FILE, mode="a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([timestamp, src_ip, dst_ip, protocol, src_port, dst_port, size])

print("Starting packet capture on eth0 (15 packets)...")
sniff(iface="eth0", prn=analyze_packet, count=15, store=False)
print(f"\nCapture complete. Results saved to {CSV_FILE}")
