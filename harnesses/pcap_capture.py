#!/usr/bin/env python3
"""Minimal, zero-dependency libpcap capture for T450 -> Pi traffic.

Captures raw Ethernet frames on a Linux interface via AF_PACKET, filters IPv4
TCP packets matching a target IP and TCP port, and writes a standard libpcap
file (magic 0xa1b2c3d4, DLT_EN10MB=1, microsecond UTC timestamps) readable by
tcpdump, tshark, Wireshark, and Python parsers.

Usage:
  sudo python3 pcap_capture.py --iface wlan0 --host 192.168.100.236 \
      --port 8080 --out /path/to/run.pcap
"""
import argparse
import os
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

_stop = False


def _handle(_signum, _frame):
    global _stop
    _stop = True


def matches_ipv4_tcp(frame: bytes, target_ip_bytes: bytes, target_port: int) -> bool:
    # Ethernet header (14 bytes) + minimum IPv4 header (20 bytes) + TCP ports (4 bytes)
    if len(frame) < 38:
        return False
    ethertype = (frame[12] << 8) | frame[13]
    offset = 14
    if ethertype == 0x8100:  # 802.1Q VLAN tag
        if len(frame) < 42:
            return False
        ethertype = (frame[16] << 8) | frame[17]
        offset = 18
    if ethertype != 0x0800:  # IPv4
        return False
    ver_ihl = frame[offset]
    if (ver_ihl >> 4) != 4:
        return False
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < offset + ihl + 4:
        return False
    if frame[offset + 9] != 6:  # TCP
        return False
    src_ip = frame[offset + 12 : offset + 16]
    dst_ip = frame[offset + 16 : offset + 20]
    if src_ip != target_ip_bytes and dst_ip != target_ip_bytes:
        return False
    tcp_off = offset + ihl
    src_port = (frame[tcp_off] << 8) | frame[tcp_off + 1]
    dst_port = (frame[tcp_off + 2] << 8) | frame[tcp_off + 3]
    return src_port == target_port or dst_port == target_port


def main() -> int:
    ap = argparse.ArgumentParser(description="Capture IPv4/TCP traffic to libpcap")
    ap.add_argument("--iface", default="wlan0")
    ap.add_argument("--host", default="192.168.100.236")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--out", required=True)
    ap.add_argument("--pidfile", default="")
    args = ap.parse_args()

    target_ip_bytes = socket.inet_aton(args.host)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    sock.bind((args.iface, 0))
    sock.settimeout(0.25)

    if args.pidfile:
        with open(args.pidfile, "w", encoding="utf-8") as pf:
            pf.write(f"{os.getpid()}\n")

    packets = 0
    total_bytes = 0
    with open(args.out, "wb") as fh:
        fh.write(PCAP_GLOBAL_HDR)
        fh.flush()
        print(
            f"pcap_start={time.time():.3f} iface={args.iface} "
            f"host={args.host} port={args.port} out={args.out}",
            flush=True,
        )
        while not _stop:
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if not matches_ipv4_tcp(frame, target_ip_bytes, args.port):
                continue
            now_ns = time.time_ns()
            ts_sec = now_ns // 1_000_000_000
            ts_usec = (now_ns % 1_000_000_000) // 1_000
            cap_len = min(len(frame), 65535)
            fh.write(struct.pack("<IIII", ts_sec, ts_usec, cap_len, len(frame)))
            fh.write(frame[:cap_len])
            packets += 1
            total_bytes += cap_len
        fh.flush()
        os.fsync(fh.fileno())

    sock.close()
    if args.pidfile and os.path.exists(args.pidfile):
        try:
            os.remove(args.pidfile)
        except OSError:
            pass
    print(
        f"pcap_stop={time.time():.3f} packets={packets} bytes={total_bytes} out={args.out}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
