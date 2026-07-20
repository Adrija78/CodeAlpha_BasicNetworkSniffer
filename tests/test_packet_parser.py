import unittest

from network_sniffer import parse_packet


class PacketParserTests(unittest.TestCase):
    def test_parse_ipv4_tcp_packet(self):
        ethernet_header = b"\x00" * 12 + b"\x08\x00"
        ip_header = (
            b"\x45" +
            b"\x00" +
            b"\x00\x00" +
            b"\x00\x00" +
            b"\x00\x00" +
            b"\x06" +
            b"\x00" +
            b"\x00\x00"
        )
        src_ip = bytes([192, 168, 1, 10])
        dst_ip = bytes([192, 168, 1, 20])
        tcp_header = b"\x04\xd2\x00\x50\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"
        payload = b"HELLO"
        raw_packet = ethernet_header + ip_header + src_ip + dst_ip + tcp_header + payload

        parsed = parse_packet(raw_packet)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.src_ip, "192.168.1.10")
        self.assertEqual(parsed.dst_ip, "192.168.1.20")
        self.assertEqual(parsed.protocol, "TCP")
        self.assertEqual(parsed.src_port, 1234)
        self.assertEqual(parsed.dst_port, 80)
        self.assertEqual(parsed.payload, payload)

    def test_parse_udp_packet(self):
        ethernet_header = b"\x00" * 12 + b"\x08\x00"
        ip_header = (
            b"\x45" +
            b"\x00" +
            b"\x00\x00" +
            b"\x00\x00" +
            b"\x00\x00" +
            b"\x11" +
            b"\x00" +
            b"\x00\x00"
        )
        src_ip = bytes([10, 0, 0, 1])
        dst_ip = bytes([10, 0, 0, 2])
        udp_header = b"\x00\x01\x00\x02\x00\x00\x00\x00"
        payload = b"payload"
        raw_packet = ethernet_header + ip_header + src_ip + dst_ip + udp_header + payload

        parsed = parse_packet(raw_packet)

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.protocol, "UDP")
        self.assertEqual(parsed.src_port, 1)
        self.assertEqual(parsed.dst_port, 2)
        self.assertEqual(parsed.payload, payload)


if __name__ == "__main__":
    unittest.main()
