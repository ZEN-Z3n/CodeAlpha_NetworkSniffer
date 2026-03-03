#!/usr/bin/env python3
"""
=============================================================
  BASIC NETWORK SNIFFER - Task 1
  Author  : CyberSec Student
  Library : scapy / socket (fallback)
  Run     : sudo python3 network_sniffer.py
=============================================================
"""

import socket
import struct
import textwrap
import datetime
import json
import os
import sys
from collections import defaultdict

# ── Try scapy first, fall back to raw socket ────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ── Colour helpers (ANSI) ────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"

# ── Protocol map ─────────────────────────────────────────────
PROTO_MAP = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    89: "OSPF",
}

WELL_KNOWN_PORTS = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

# ── Stats tracker ────────────────────────────────────────────
stats = defaultdict(int)
packet_log = []

# ════════════════════════════════════════════════════════════
#  BANNER
# ════════════════════════════════════════════════════════════
def print_banner():
    banner = f"""
{C.CYAN}{C.BOLD}
  ███╗   ██╗███████╗████████╗    ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ 
  ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
  ██╔██╗ ██║█████╗     ██║       ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝
  ██║╚██╗██║██╔══╝     ██║       ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
  ██║ ╚████║███████╗   ██║       ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝
{C.RESET}
{C.YELLOW}  [ Basic Network Sniffer — Task 1 ]   {C.DIM}Use: sudo python3 network_sniffer.py{C.RESET}
{C.DIM}  ─────────────────────────────────────────────────────────────────────────────{C.RESET}
"""
    print(banner)

# ════════════════════════════════════════════════════════════
#  DISPLAY HELPERS
# ════════════════════════════════════════════════════════════
def format_payload(data: bytes, limit: int = 64) -> str:
    """Show hex + ASCII side-by-side (like Wireshark)."""
    data = data[:limit]
    result = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part  = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        result.append(f"    {i:04x}  {hex_part:<48}  |{ascii_part}|")
    return "\n".join(result)

def port_label(port: int) -> str:
    svc = WELL_KNOWN_PORTS.get(port, "")
    return f"{port}{C.DIM}({svc}){C.RESET}" if svc else str(port)

def proto_color(proto: str) -> str:
    colors = {"TCP": C.GREEN, "UDP": C.BLUE, "ICMP": C.YELLOW, "DNS": C.MAGENTA}
    return colors.get(proto, C.WHITE) + proto + C.RESET

# ════════════════════════════════════════════════════════════
#  PACKET PRINTERS
# ════════════════════════════════════════════════════════════
def print_header(count: int, proto: str, src: str, dst: str, length: int):
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"\n{C.DIM}[{ts}]{C.RESET} {C.BOLD}#{count:<5}{C.RESET} "
          f"{proto_color(proto):<25} "
          f"{C.CYAN}{src}{C.RESET}  →  {C.RED}{dst}{C.RESET}  "
          f"{C.DIM}{length} bytes{C.RESET}")
    print(f"  {C.DIM}{'─'*70}{C.RESET}")

def print_tcp_info(src_port, dst_port, seq, ack, flags):
    flag_str = []
    if flags & 0x02: flag_str.append(f"{C.GREEN}SYN{C.RESET}")
    if flags & 0x10: flag_str.append(f"{C.BLUE}ACK{C.RESET}")
    if flags & 0x01: flag_str.append(f"{C.RED}FIN{C.RESET}")
    if flags & 0x04: flag_str.append(f"{C.RED}RST{C.RESET}")
    if flags & 0x08: flag_str.append(f"{C.YELLOW}PSH{C.RESET}")
    if flags & 0x20: flag_str.append(f"{C.MAGENTA}URG{C.RESET}")
    flags_display = " ".join(flag_str) or "—"
    print(f"  {C.BOLD}TCP{C.RESET}  src_port={C.CYAN}{port_label(src_port)}{C.RESET}  "
          f"dst_port={C.RED}{port_label(dst_port)}{C.RESET}")
    print(f"       seq={C.DIM}{seq}{C.RESET}  ack={C.DIM}{ack}{C.RESET}  "
          f"flags=[{flags_display}]")

def print_udp_info(src_port, dst_port, length):
    print(f"  {C.BOLD}UDP{C.RESET}  src_port={C.CYAN}{port_label(src_port)}{C.RESET}  "
          f"dst_port={C.RED}{port_label(dst_port)}{C.RESET}  "
          f"length={C.DIM}{length}{C.RESET}")

def print_icmp_info(icmp_type, code):
    types = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request",
             11: "Time Exceeded", 5: "Redirect"}
    label = types.get(icmp_type, f"Type-{icmp_type}")
    print(f"  {C.BOLD}ICMP{C.RESET} type={C.YELLOW}{label}{C.RESET}  code={code}")

def print_payload(data: bytes):
    if not data:
        return
    print(f"  {C.DIM}Payload ({len(data)} bytes):{C.RESET}")
    print(format_payload(data))

# ════════════════════════════════════════════════════════════
#  SCAPY CALLBACK
# ════════════════════════════════════════════════════════════
packet_count = 0

def scapy_callback(pkt):
    global packet_count
    packet_count += 1

    if not pkt.haslayer(IP):
        return

    ip    = pkt[IP]
    proto = PROTO_MAP.get(ip.proto, f"PROTO-{ip.proto}")
    src   = ip.src
    dst   = ip.dst
    size  = len(pkt)

    stats["total"]  += 1
    stats[proto]    += 1

    print_header(packet_count, proto, src, dst, size)

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        print_tcp_info(tcp.sport, tcp.dport, tcp.seq, tcp.ack, tcp.flags)
        payload = bytes(tcp.payload) if tcp.payload else b""
        print_payload(payload)

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        print_udp_info(udp.sport, udp.dport, udp.len)
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qd:
                qname = dns.qd.qname.decode(errors="replace")
                print(f"  {C.MAGENTA}DNS{C.RESET} query  → {C.BOLD}{qname}{C.RESET}")
            if dns.an:
                print(f"  {C.MAGENTA}DNS{C.RESET} answer → {dns.an.rdata}")
        else:
            payload = bytes(udp.payload) if udp.payload else b""
            print_payload(payload)

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        print_icmp_info(icmp.type, icmp.code)

    # Log for JSON export
    packet_log.append({
        "id":       packet_count,
        "time":     datetime.datetime.now().isoformat(),
        "protocol": proto,
        "src":      src,
        "dst":      dst,
        "size":     size,
    })

# ════════════════════════════════════════════════════════════
#  RAW SOCKET SNIFFER  (fallback — Linux only, no scapy)
# ════════════════════════════════════════════════════════════
def raw_socket_sniffer(packet_limit: int = 50):
    """Pure-socket sniffer (Linux). Requires root."""
    print(f"{C.YELLOW}[!] scapy not found — using raw socket mode (Linux only){C.RESET}\n")

    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print(f"{C.RED}[✗] Root privileges required. Run: sudo python3 network_sniffer.py{C.RESET}")
        sys.exit(1)
    except OSError:
        print(f"{C.RED}[✗] AF_PACKET not supported (try on Linux or install scapy).{C.RESET}")
        sys.exit(1)

    count = 0
    while count < packet_limit:
        raw_data, _ = conn.recvfrom(65536)
        count += 1

        # ── Ethernet header (14 bytes) ───────────────────────
        eth_dest, eth_src, eth_proto = struct.unpack("! 6s 6s H", raw_data[:14])
        data = raw_data[14:]

        if eth_proto != 0x0800:   # Only IPv4
            continue

        # ── IP header ────────────────────────────────────────
        ver_ihl = data[0]
        ihl     = (ver_ihl & 0x0F) * 4
        ttl, proto_num, src, dst = struct.unpack("! 8x B B 2x 4s 4s", data[:20])
        src_ip  = socket.inet_ntoa(src)
        dst_ip  = socket.inet_ntoa(dst)
        proto   = PROTO_MAP.get(proto_num, f"PROTO-{proto_num}")
        stats["total"] += 1
        stats[proto]   += 1

        print_header(count, proto, src_ip, dst_ip, len(raw_data))

        segment = data[ihl:]

        if proto_num == 6 and len(segment) >= 20:   # TCP
            src_port, dst_port, seq, ack = struct.unpack("! H H L L", segment[:12])
            offset_flags = struct.unpack("! H", segment[12:14])[0]
            flags = offset_flags & 0x3F
            print_tcp_info(src_port, dst_port, seq, ack, flags)
            payload_offset = ((offset_flags >> 12) & 0xF) * 4
            print_payload(segment[payload_offset:])

        elif proto_num == 17 and len(segment) >= 8:  # UDP
            src_port, dst_port, length = struct.unpack("! H H H", segment[:6])
            print_udp_info(src_port, dst_port, length)
            print_payload(segment[8:])

        elif proto_num == 1 and len(segment) >= 4:   # ICMP
            icmp_type, code = struct.unpack("! B B", segment[:2])
            print_icmp_info(icmp_type, code)

        packet_log.append({
            "id": count, "time": datetime.datetime.now().isoformat(),
            "protocol": proto, "src": src_ip, "dst": dst_ip, "size": len(raw_data),
        })

# ════════════════════════════════════════════════════════════
#  STATS SUMMARY
# ════════════════════════════════════════════════════════════
def print_stats():
    print(f"\n\n{C.BOLD}{C.CYAN}{'═'*60}{C.RESET}")
    print(f"{C.BOLD}  📊  CAPTURE SUMMARY{C.RESET}")
    print(f"{C.CYAN}{'═'*60}{C.RESET}")
    print(f"  Total packets : {C.BOLD}{stats['total']}{C.RESET}")
    for proto in ["TCP", "UDP", "ICMP"]:
        count = stats.get(proto, 0)
        bar = "█" * min(count, 30)
        print(f"  {proto:<8}      : {C.GREEN}{count:>4}{C.RESET}  {C.DIM}{bar}{C.RESET}")
    print(f"{C.CYAN}{'═'*60}{C.RESET}\n")

def save_log():
    outfile = f"capture_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(outfile, "w") as f:
        json.dump(packet_log, f, indent=2)
    print(f"{C.GREEN}[✔] Log saved → {outfile}{C.RESET}")

# ════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════
def main():
    print_banner()

    # ── CLI args ──────────────────────────────────────────
    import argparse
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer — Task 1",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-c", "--count",    type=int,   default=0,
                        help="Number of packets to capture (0 = unlimited)")
    parser.add_argument("-f", "--filter",   type=str,   default="",
                        help='BPF filter string (scapy only)\nExamples:\n'
                             '  "tcp"          → TCP only\n'
                             '  "port 80"      → HTTP only\n'
                             '  "icmp"         → Ping only\n'
                             '  "src 192.168.1.1" → From specific IP')
    parser.add_argument("-i", "--iface",    type=str,   default=None,
                        help="Network interface (e.g. eth0, wlan0)")
    parser.add_argument("--save",           action="store_true",
                        help="Save captured packets to JSON file")
    parser.add_argument("--no-payload",     action="store_true",
                        help="Hide packet payloads")
    args = parser.parse_args()

    # Suppress payload if requested
    if args.no_payload:
        global print_payload
        print_payload = lambda *_: None

    print(f"{C.GREEN}[✔] Sniffer started — press {C.BOLD}Ctrl+C{C.RESET}{C.GREEN} to stop{C.RESET}")
    if args.filter:
        print(f"{C.YELLOW}[*] BPF Filter : {args.filter}{C.RESET}")
    if args.count:
        print(f"{C.YELLOW}[*] Capturing  : {args.count} packets{C.RESET}")
    if args.iface:
        print(f"{C.YELLOW}[*] Interface  : {args.iface}{C.RESET}")
    print()

    try:
        if SCAPY_AVAILABLE:
            sniff(
                filter   = args.filter or None,
                iface    = args.iface,
                count    = args.count,
                prn      = scapy_callback,
                store    = False,
            )
        else:
            raw_socket_sniffer(packet_limit=args.count or 100)

    except KeyboardInterrupt:
        pass
    except PermissionError:
        print(f"\n{C.RED}[✗] Permission denied — run with: sudo python3 network_sniffer.py{C.RESET}")
        sys.exit(1)

    print_stats()
    if args.save:
        save_log()


if __name__ == "__main__":
    main()
