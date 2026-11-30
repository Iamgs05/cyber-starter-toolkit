"""Simple TCP Port Scanner (learning project).
Made by Iamgs (github.com/Iamgs05)

LEGAL NOTE: only scan your own computer (127.0.0.1) or machines
you have written permission to test. Scanning others is illegal.
"""
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
                80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
                443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
                5432: "PostgreSQL", 8080: "HTTP-alt"}


def is_open(host, port, timeout=0.5):
    """Try to connect. Connection works = port is open."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def scan(host, ports):
    with ThreadPoolExecutor(max_workers=50) as pool:
        results = pool.map(lambda p: (p, is_open(host, p)), ports)
    return [p for p, ok in results if ok]


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    print(f"Scanning {host} (common ports)... only scan what you own!")
    open_ports = scan(host, sorted(COMMON_PORTS))
    if not open_ports:
        print("No common ports open.")
    for p in open_ports:
        print(f"  {p}/tcp OPEN  ({COMMON_PORTS[p]})")
