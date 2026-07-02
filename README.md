# Python Packet Sniffer with Port-Scan Detection

A lightweight network packet sniffer built with Python and Scapy that captures live traffic on a local device, logs it with timestamps, and flags potential port-scanning behavior using a unique-port-per-source-IP heuristic.

## What it does

- Captures live IP traffic (TCP/UDP) on the local machine's network interface
- Extracts and displays source IP, destination IP, protocol, and ports for each packet
- Runs continuously until manually stopped (Ctrl+C)
- Logs every captured packet to `sniffer_log.txt` with a timestamp, building a persistent record across sessions
- Includes a basic intrusion-detection feature: flags any source IP that contacts more than N unique destination ports within a short time window — a common signature of port scanning

## Why I built it

This project was built to understand, hands-on, how tools like Wireshark and basic IDS systems work under the hood — not just how to use them, but how packet capture, parsing, and simple anomaly detection are actually implemented in code.

## Tech stack

- **Python 3** — core logic
- **Scapy** — packet capture and parsing library
- **Npcap** — Windows driver enabling raw packet access (required since Windows blocks this by default; Linux/Mac have equivalent access built in via libpcap)

## How it works

1. Npcap grants raw access to the network interface
2. Scapy captures live packets and parses out IP/TCP/UDP layer fields
3. Each packet is timestamped, printed to console, and appended to `sniffer_log.txt`
4. A rolling time-window tracker records which destination ports each source IP has contacted recently
5. If a single IP contacts more unique ports than the threshold within the time window, an `[ALERT]` is printed and logged

## Sample output

```
[2026-07-02 12:15:41] [UDP] 192.168.29.201:60123 -> 8.8.8.8:53
[2026-07-02 12:15:42] [TCP] 192.168.29.201:56714 -> 142.250.183.14:443
[ALERT] 127.0.0.1 hit 14 DIFFERENT ports in 5s — possible port scan!
```

## A real finding during testing

While testing, I noticed repeated traffic on port 22 (SSH) despite not manually initiating any SSH session. I investigated using `netstat -ano | findstr :22` to identify the responsible process ID, then cross-referenced it in Task Manager. It traced back to a core Windows system process (`services.exe`), confirming this was benign background activity rather than an actual remote session — a good example of investigating an unexpected finding and ruling it out as a false positive, rather than assuming the worst.

## Detection logic design note

An earlier version flagged any IP exceeding a raw packet-count threshold, but this produced frequent false positives during normal browsing — modern webpages load dozens of resources in parallel from the same IP/CDN, which isn't scanning behavior. The detection was redesigned to track **unique destination ports per source IP** instead, since real port scanning is characterized by one source hitting *many different ports* rapidly, while normal browsing repeatedly hits the *same* port (443) many times. This significantly reduced false positives while preserving detection of actual scan-like patterns.

## Scope and legal note

This tool only captures traffic to/from the device it's run on. On modern switched networks, a device cannot see other devices' traffic without their explicit access — this project does not, and is not intended to, monitor any device other than the one it runs on. Sniffing traffic on networks/devices without explicit ownership or authorization is illegal; this project was tested exclusively on my own machine.

## How to run it

```bash
pip install scapy
# Install Npcap first if on Windows: https://npcap.com
python sniffer.py
```
Run from an Administrator/root terminal (required for raw packet access). Press Ctrl+C to stop.

## Possible future improvements

- Add a GUI or dashboard view instead of raw console output
- Export logs to CSV for easier analysis in Excel/pandas
- Add email/notification alerts instead of just console/log output
- Test detection against a real `nmap` scan of localhost for validated proof-of-function
