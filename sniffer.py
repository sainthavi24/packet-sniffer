from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
from collections import defaultdict
import time

LOG_FILE = "sniffer_log.txt"
PORT_THRESHOLD = 10     # number of DIFFERENT ports
TIME_WINDOW = 5         # seconds

# tracks (timestamp, port) pairs per source IP
port_activity = defaultdict(list)

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if packet.haslayer(TCP):
            proto = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            line = f"[{timestamp}] [{proto}] {src_ip}:{sport} -> {dst_ip}:{dport}"
        elif packet.haslayer(UDP):
            proto = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport
            line = f"[{timestamp}] [{proto}] {src_ip}:{sport} -> {dst_ip}:{dport}"
        else:
            dport = None
            line = f"[{timestamp}] [OTHER] {src_ip} -> {dst_ip}"

        print(line)

        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")

        # ---- detection logic: unique destination ports per source IP ----
        if dport is not None:
            now = time.time()
            port_activity[src_ip].append((now, dport))
            # keep only entries within the time window
            port_activity[src_ip] = [(t, p) for t, p in port_activity[src_ip] if now - t <= TIME_WINDOW]

            unique_ports = set(p for t, p in port_activity[src_ip])

            if len(unique_ports) > PORT_THRESHOLD:
                alert = f"[ALERT] {src_ip} hit {len(unique_ports)} DIFFERENT ports in {TIME_WINDOW}s — possible port scan!"
                print(alert)
                with open(LOG_FILE, "a") as f:
                    f.write(alert + "\n")

print("Sniffing started... Press Ctrl+C to stop.")
sniff(prn=process_packet, filter="ip", count=0)