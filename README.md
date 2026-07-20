# Basic Network Sniffer

This project demonstrates how to inspect network packets in Python.

## Features
- Parses Ethernet and IPv4 headers
- Identifies TCP and UDP traffic
- Displays source/destination IPs, ports, and payload data
- Can be extended with Scapy for richer packet capture

## Run the parser
```bash
python network_sniffer.py --count 5
```

## Run tests
```bash
python -m unittest discover -s tests -v
```

## Notes
Capturing packets typically requires elevated privileges on Windows or Linux.
