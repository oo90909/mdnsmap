"""
Mock mDNS responder for testing mdnsmap.
Registers fake QNAP NAS services on the local interface.
Run alongside `mdnsmap --cidr <your-subnet>` to see a positive result.
"""
import socket
import time
import sys
from zeroconf import Zeroconf, ServiceInfo, IPVersion


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else get_local_ip()
    print(f"[+] Advertising on {ip}")

    zc = Zeroconf(ip_version=IPVersion.V4Only)
    addr = socket.inet_aton(ip)
    host = "fake-qnap.local."

    services = [
        ServiceInfo(
            "_qdiscover._tcp.local.",
            "fake-qnap._qdiscover._tcp.local.",
            addresses=[addr], port=5000, server=host,
            properties={
                "model": "TS-X64",
                "displayModel": "TS-464C",
                "fwVer": "5.2.9",
                "fwBuildNum": "20260214",
                "vendor": "QNAP",
            },
        ),
        ServiceInfo(
            "_http._tcp.local.",
            "fake-qnap._http._tcp.local.",
            addresses=[addr], port=8080, server=host,
            properties={"path": "/", "vendor": "QNAP"},
        ),
        ServiceInfo(
            "_smb._tcp.local.",
            "fake-qnap._smb._tcp.local.",
            addresses=[addr], port=445, server=host,
            properties={},
        ),
        ServiceInfo(
            "_workstation._tcp.local.",
            "fake-qnap [00:11:22:33:44:55]._workstation._tcp.local.",
            addresses=[addr], port=9, server=host,
            properties={},
        ),
    ]

    for svc in services:
        zc.register_service(svc)
        print(f"[+] Registered {svc.type} on port {svc.port}")

    print("[*] Responder running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for svc in services:
            zc.unregister_service(svc)
        zc.close()
        print("[*] Stopped.")


if __name__ == "__main__":
    main()
