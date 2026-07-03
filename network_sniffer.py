#!/usr/bin/env python3
from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, Raw
from scapy.layers.l2 import Ether
import argparse
import datetime

captured_packets = []

def format_payload(packet, max_len=80):
    if packet.haslayer(Raw):
        try:
            data = packet[Raw].load
            text = data.decode(errors="replace")
            text = text.replace("\n", " ").replace("\r", "")
            return text[:max_len] + ("..." if len(text) > max_len else "")
        except Exception:
            return "<binary data>"
    return ""

def process_packet(packet):
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            proto_name = "TCP"
            info = f"{src_ip}:{packet[TCP].sport} -> {dst_ip}:{packet[TCP].dport}"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
            info = f"{src_ip}:{packet[UDP].sport} -> {dst_ip}:{packet[UDP].dport}"
        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
            info = f"{src_ip} -> {dst_ip} (type={packet[ICMP].type})"
        else:
            proto_name = "IP"
            info = f"{src_ip} -> {dst_ip}"

        payload = format_payload(packet)
        line = f"[{timestamp}] {proto_name:<6} {info}"
        if payload:
            line += f"  | Payload: {payload}"
        print(line)

    elif packet.haslayer(Ether):
        print(f"[{timestamp}] Non-IP frame: {packet.summary()}")

    captured_packets.append(packet)

def main():
    parser = argparse.ArgumentParser(description="Simple Scapy-based network sniffer")
    parser.add_argument("-i", "--interface", help="Network interface")
    parser.add_argument("-c", "--count", type=int, default=0, help="Packets to capture (0=infinite)")
    parser.add_argument("-f", "--filter", default="", help="BPF filter")
    parser.add_argument("-o", "--output", help="Save to .pcap file")
    args = parser.parse_args()

    print("=" * 50)
    print(" Network Sniffer - CodeAlpha Task 2")
    print("=" * 50)
    print("Press Ctrl+C to stop.\n")

    try:
        sniff(
            iface=args.interface if args.interface else None,
            filter=args.filter if args.filter else None,
            prn=process_packet,
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    except PermissionError:
        print("\n[ERROR] Run with sudo!")
        return
    except KeyboardInterrupt:
        print("\n[INFO] Stopped by user.")

    print(f"\nTotal packets: {len(captured_packets)}")

    if args.output and captured_packets:
        wrpcap(args.output, captured_packets)
        print(f"Saved to: {args.output}")

if __name__ == "__main__":
    main()
