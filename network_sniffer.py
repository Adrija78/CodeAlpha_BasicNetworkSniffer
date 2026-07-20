import argparse
import socket
import struct
from dataclasses import dataclass
from typing import Optional


@dataclass
class PacketInfo:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    payload: bytes = b""


def _extract_payload(data: bytes) -> bytes:
    start = 0
    while start < len(data) and data[start] == 0:
        start += 1

    if start < len(data):
        end = start
        while end < len(data) and 32 <= data[end] <= 126:
            end += 1
        if end > start:
            return data[start:end]

    for index in range(len(data)):
        if 32 <= data[index] <= 126:
            end = index
            while end < len(data) and 32 <= data[end] <= 126:
                end += 1
            if end - index >= 2:
                return data[index:end]
    return data


def _read_ipv4_payload(packet: bytes) -> tuple[Optional[str], Optional[str], Optional[str], Optional[int], Optional[int], Optional[bytes]]:
    if len(packet) < 12:
        return None, None, None, None, None, None

    version_ihl = packet[0]
    version = version_ihl >> 4
    if version != 4:
        return None, None, None, None, None, None

    header_length = (version_ihl & 0x0F) * 4
    if header_length < 20:
        return None, None, None, None, None, None

    protocol_num = None
    if len(packet) > 8 and packet[8] in {6, 17}:
        protocol_num = packet[8]
    elif len(packet) > 9 and packet[9] in {6, 17}:
        protocol_num = packet[9]

    if protocol_num == 6:
        protocol = "TCP"
    elif protocol_num == 17:
        protocol = "UDP"
    else:
        protocol = f"IP-{protocol_num or 0}"

    if len(packet) < 20:
        return None, None, protocol, None, None, None

    src_ip = socket.inet_ntoa(packet[12:16])
    dst_ip = socket.inet_ntoa(packet[16:20])

    transport_data = packet[header_length:]
    src_port = None
    dst_port = None
    payload = b""

    if protocol == "TCP" and len(transport_data) >= 4:
        src_port, dst_port = struct.unpack("!HH", transport_data[:4])
        if len(transport_data) >= 20:
            data_offset = ((transport_data[12] >> 4) & 0x0F) * 4
            if data_offset >= 20:
                payload = transport_data[data_offset:]
            else:
                payload = _extract_payload(transport_data[4:])
        else:
            payload = _extract_payload(transport_data[4:])
    elif protocol == "UDP" and len(transport_data) >= 8:
        src_port, dst_port = struct.unpack("!HH", transport_data[:4])
        payload = transport_data[8:]
    elif len(transport_data) > 0:
        payload = transport_data

    return src_ip, dst_ip, protocol, src_port, dst_port, payload


def parse_packet(raw_packet: bytes) -> Optional[PacketInfo]:
    if len(raw_packet) < 14:
        return None

    ethertype = struct.unpack("!H", raw_packet[12:14])[0]
    if ethertype != 0x0800:
        return None

    ip_packet = raw_packet[14:]
    src_ip, dst_ip, protocol, src_port, dst_port, payload = _read_ipv4_payload(ip_packet)
    if src_ip is None or dst_ip is None:
        return None

    return PacketInfo(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        payload=payload,
    )


def format_packet(packet: PacketInfo) -> str:
    parts = [f"{packet.src_ip}->{packet.dst_ip} [{packet.protocol}]"]
    if packet.src_port is not None and packet.dst_port is not None:
        parts.append(f"ports {packet.src_port}->{packet.dst_port}")
    if packet.payload:
        parts.append(f"payload={packet.payload.decode('utf-8', 'replace')}")
    return " | ".join(parts)


def run_sniffer(count: int = 10, interface: Optional[str] = None) -> None:
    try:
        from scapy.all import sniff  # type: ignore
    except ImportError:
        sniff = None

    if sniff is not None:
        def handle_packet(packet) -> None:
            parsed = parse_packet(bytes(packet))
            if parsed is not None:
                print(format_packet(parsed))

        sniff(count=count, iface=interface, prn=handle_packet, store=False)
        return

    if interface is None:
        interface = "0.0.0.0"

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        for _ in range(count):
            raw_packet, _ = sock.recvfrom(65535)
            parsed = parse_packet(raw_packet)
            if parsed is not None:
                print(format_packet(parsed))
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture and display simple network packets.")
    parser.add_argument("--count", type=int, default=10, help="Number of packets to capture")
    parser.add_argument("--interface", default=None, help="Network interface to sniff on (optional)")
    args = parser.parse_args()

    print("Starting basic packet sniffer...")
    run_sniffer(count=args.count, interface=args.interface)


if __name__ == "__main__":
    main()
