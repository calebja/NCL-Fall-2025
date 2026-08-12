#!/usr/bin/env python3
"""
pcap_triage.py

Scripted version of the "first look" checklist I use in Wireshark before
doing any manual packet-by-packet review:

  1. Protocol hierarchy -- what protocols are present, and in what volume?
  2. Top conversations -- which IP/port pairs are most active?
  3. HTTP object extraction -- pull transferred files out of HTTP streams
     directly instead of reconstructing them by hand.

This intentionally does NOT try to replace Wireshark for deep inspection
(stream follow, protocol dissection, etc.) -- it's meant to answer "where
should I actually start looking" in a few seconds instead of scrolling.

Requires: scapy (pip install scapy)

Usage:
    python pcap_triage.py capture.pcap --protocols
    python pcap_triage.py capture.pcap --conversations
    python pcap_triage.py capture.pcap --export-http-objects out/
    python pcap_triage.py capture.pcap --protocols --conversations
"""

import argparse
import os
import sys
from collections import Counter, defaultdict

try:
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
except ImportError:
    print("This script requires scapy: pip install scapy", file=sys.stderr)
    sys.exit(1)


def load_packets(path):
    print(f"Loading {path} ...")
    packets = rdpcap(path)
    print(f"Loaded {len(packets)} packets.\n")
    return packets


def show_protocol_hierarchy(packets):
    print("=== Protocol hierarchy (by packet count) ===")
    counts = Counter()
    for pkt in packets:
        if pkt.haslayer(TCP):
            proto = f"TCP/{pkt[TCP].dport}" if pkt[TCP].dport < 1024 else "TCP"
        elif pkt.haslayer(UDP):
            proto = f"UDP/{pkt[UDP].dport}" if pkt[UDP].dport < 1024 else "UDP"
        elif pkt.haslayer(IP):
            proto = f"IP proto {pkt[IP].proto}"
        else:
            proto = pkt.lastlayer().name if pkt.layers() else "Unknown"
        counts[proto] += 1

    total = sum(counts.values())
    for proto, count in counts.most_common():
        pct = 100 * count / total
        print(f"  {count:>7}  ({pct:5.1f}%)  {proto}")
    print()


def show_conversations(packets, top_n=15):
    print(f"=== Top {top_n} conversations (by packet count) ===")
    convos = Counter()
    bytes_by_convo = Counter()

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        src, dst = pkt[IP].src, pkt[IP].dst
        sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
        dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
        # Normalize direction so A->B and B->A count as one conversation
        key = tuple(sorted([f"{src}:{sport}", f"{dst}:{dport}"]))
        convos[key] += 1
        bytes_by_convo[key] += len(pkt)

    for key, count in convos.most_common(top_n):
        a, b = key
        size = bytes_by_convo[key]
        print(f"  {count:>6} pkts  {size:>9} bytes   {a:<22} <-> {b}")
    print()


def export_http_objects(packets, out_dir):
    """Reassemble simple, unencrypted HTTP responses and dump any body that
    looks like a transferred file. This is a lightweight stand-in for
    Wireshark's File > Export Objects > HTTP -- it won't handle chunked
    transfer-encoding or TLS, but catches the common plaintext-HTTP case
    quickly."""
    os.makedirs(out_dir, exist_ok=True)
    streams = defaultdict(bytes)

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            src, dst = pkt[IP].src, pkt[IP].dst
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            key = (src, sport, dst, dport)
            streams[key] += bytes(pkt[Raw].load)

    extracted = 0
    for key, data in streams.items():
        if b"HTTP/1." not in data[:20] and b"HTTP/1." not in data[:200]:
            continue
        header_end = data.find(b"\r\n\r\n")
        if header_end == -1:
            continue
        headers = data[:header_end].decode(errors="replace")
        body = data[header_end + 4:]
        if not body:
            continue

        filename = f"stream_{key[0]}_{key[1]}_to_{key[2]}_{key[3]}.bin"
        out_path = os.path.join(out_dir, filename)
        with open(out_path, "wb") as f:
            f.write(body)
        extracted += 1
        first_header_line = headers.splitlines()[0] if headers else "?"
        print(f"  extracted {len(body):>8} bytes  ({first_header_line})  -> {out_path}")

    print(f"\nExtracted {extracted} object(s) to {out_dir}/")
    print()


def main():
    parser = argparse.ArgumentParser(description="Quick-look PCAP triage.")
    parser.add_argument("pcap_file")
    parser.add_argument("--protocols", action="store_true", help="Show protocol hierarchy")
    parser.add_argument("--conversations", action="store_true", help="Show top conversations")
    parser.add_argument("--top-n", type=int, default=15, help="How many conversations to show")
    parser.add_argument("--export-http-objects", metavar="OUT_DIR",
                         help="Extract plaintext HTTP response bodies to OUT_DIR")

    args = parser.parse_args()
    packets = load_packets(args.pcap_file)

    ran_any = False
    if args.protocols:
        show_protocol_hierarchy(packets)
        ran_any = True
    if args.conversations:
        show_conversations(packets, args.top_n)
        ran_any = True
    if args.export_http_objects:
        export_http_objects(packets, args.export_http_objects)
        ran_any = True

    if not ran_any:
        print("No view selected -- running full checklist by default.\n")
        show_protocol_hierarchy(packets)
        show_conversations(packets, args.top_n)


if __name__ == "__main__":
    main()
