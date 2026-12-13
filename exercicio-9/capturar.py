"""Captura HTTP com scapy e executa o gerador de trafego."""
import argparse
import subprocess
import sys
import time
from pathlib import Path

from scapy.all import AsyncSniffer, wrpcap


def main() -> int:
    ap = argparse.ArgumentParser(description="Captura HTTP com scapy.")
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--port", type=int, default=9009)
    ap.add_argument("--pcap", default="evidencias/http.pcap")
    ap.add_argument("--gerador", default="gerar_trafego.py")
    args = ap.parse_args()

    Path("evidencias").mkdir(exist_ok=True)
    filtro = f"tcp port {args.port}"
    sniffer = AsyncSniffer(iface=args.iface, filter=filtro, store=True)
    print(f"CAPTURA HTTP iface={args.iface} filtro='{filtro}'", flush=True)
    sniffer.start()
    time.sleep(1.0)

    proc = subprocess.run([sys.executable, args.gerador], capture_output=True, text=True, timeout=60)
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    time.sleep(1.0)
    pacotes = sniffer.stop() or []
    wrpcap(args.pcap, pacotes)
    print(f"CAPTURA finalizada: {len(pacotes)} pacotes em {args.pcap}")
    return 0 if proc.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
