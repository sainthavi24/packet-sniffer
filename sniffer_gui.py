import tkinter as tk
from tkinter import scrolledtext
from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
from collections import defaultdict
import threading
import time

LOG_FILE = "sniffer_log.txt"
PORT_THRESHOLD = 10
TIME_WINDOW = 5

port_activity = defaultdict(list)
sniffing = False

def process_packet(packet):
    if not sniffing:
        return
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if packet.haslayer(TCP):
            proto, sport, dport = "TCP", packet[TCP].sport, packet[TCP].dport
            line = f"[{timestamp}] [{proto}] {src_ip}:{sport} -> {dst_ip}:{dport}"
        elif packet.haslayer(UDP):
            proto, sport, dport = "UDP", packet[UDP].sport, packet[UDP].dport
            line = f"[{timestamp}] [{proto}] {src_ip}:{sport} -> {dst_ip}:{dport}"
        else:
            dport = None
            line = f"[{timestamp}] [OTHER] {src_ip} -> {dst_ip}"

        output_box.insert(tk.END, line + "\n")
        output_box.see(tk.END)

        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")

        if dport is not None:
            now = time.time()
            port_activity[src_ip].append((now, dport))
            port_activity[src_ip] = [(t, p) for t, p in port_activity[src_ip] if now - t <= TIME_WINDOW]
            unique_ports = set(p for t, p in port_activity[src_ip])

            if len(unique_ports) > PORT_THRESHOLD:
                alert = f"[ALERT] {src_ip} hit {len(unique_ports)} DIFFERENT ports in {TIME_WINDOW}s — possible port scan!"
                output_box.insert(tk.END, alert + "\n")
                output_box.see(tk.END)
                with open(LOG_FILE, "a") as f:
                    f.write(alert + "\n")

def sniff_thread():
    sniff(prn=process_packet, filter="ip", count=0, stop_filter=lambda p: not sniffing)

def start_sniffing():
    global sniffing
    sniffing = True
    output_box.insert(tk.END, "Sniffing started...\n")
    threading.Thread(target=sniff_thread, daemon=True).start()
    start_btn.config(state="disabled")
    stop_btn.config(state="normal")

def stop_sniffing():
    global sniffing
    sniffing = False
    output_box.insert(tk.END, "Sniffing stopped.\n")
    start_btn.config(state="normal")
    stop_btn.config(state="disabled")

# ---- GUI layout ----
root = tk.Tk()
root.title("Python Packet Sniffer")
root.geometry("800x500")

button_frame = tk.Frame(root)
button_frame.pack(pady=10)

start_btn = tk.Button(button_frame, text="Start Sniffing", command=start_sniffing, bg="#4CAF50", fg="white", width=15)
start_btn.pack(side=tk.LEFT, padx=5)

stop_btn = tk.Button(button_frame, text="Stop Sniffing", command=stop_sniffing, bg="#f44336", fg="white", width=15, state="disabled")
stop_btn.pack(side=tk.LEFT, padx=5)

output_box = scrolledtext.ScrolledText(root, width=95, height=25, bg="black", fg="lime", font=("Consolas", 9))
output_box.pack(padx=10, pady=10)

root.mainloop()