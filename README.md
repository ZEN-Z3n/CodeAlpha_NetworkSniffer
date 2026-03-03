# 🛰 Basic Network Sniffer — Task 1

## 📁 Project Files
```
network_sniffer.py              ← Main Python sniffer script
network_sniffer_dashboard.html  ← Live visual dashboard (open in browser)
```

---

## 🚀 Setup & Run

### Step 1 — Install scapy
```bash
pip install scapy
```

### Step 2 — Run the sniffer (root required)
```bash
# Capture all traffic
sudo python3 network_sniffer.py

# Capture only 50 packets
sudo python3 network_sniffer.py -c 50

# Filter: TCP only
sudo python3 network_sniffer.py -f "tcp"

# Filter: HTTP traffic
sudo python3 network_sniffer.py -f "port 80"

# Filter: ICMP (ping)
sudo python3 network_sniffer.py -f "icmp"

# Specific interface
sudo python3 network_sniffer.py -i eth0

# Save output to JSON
sudo python3 network_sniffer.py --save

# Hide payloads
sudo python3 network_sniffer.py --no-payload
```

---

## 📊 Dashboard
Open `network_sniffer_dashboard.html` in any browser for a live simulation UI with:
- Real-time packet table
- Protocol distribution chart
- Packet detail inspector (click any row)
- Hex dump viewer
- CSV export
- Filter / pause / clear controls

---

## 🔬 What the Sniffer Shows

| Field        | Description                        |
|--------------|------------------------------------|
| Source IP    | Where the packet came from         |
| Dest IP      | Where the packet is going          |
| Protocol     | TCP / UDP / ICMP / DNS etc.        |
| Src Port     | Sending port (with service name)   |
| Dst Port     | Receiving port (e.g. 80=HTTP)      |
| Flags        | SYN, ACK, FIN, RST, PSH, URG      |
| Payload      | Hex + ASCII dump (first 64 bytes)  |
| DNS queries  | Domain names being resolved        |

---

## 📚 Libraries Used
- **scapy** — packet capture & dissection
- **socket** — fallback raw socket mode (Linux)
- **struct** — binary header parsing
- **json** — packet log export

---

## ⚠️ Notes
- Requires **root/sudo** (raw packet access needs elevated privileges)
- Works on **Linux & macOS** (Windows needs Npcap + scapy)
- Raw socket fallback works on **Linux only**
