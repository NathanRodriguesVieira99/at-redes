"""Captura o trafego do servidor/cliente com scapy e grava um pcap."""
import argparse
import subprocess
import sys
import time
from pathlib import Path

from scapy.all import AsyncSniffer, wrpcap


def main() -> int:
    ap = argparse.ArgumentParser(description="Captura TCP da aplicacao com scapy.")
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--port", type=int, default=9007)
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--pcap", default="evidencias/trafego.pcap")
    ap.add_argument("--cliente", default="cliente.py")
    args = ap.parse_args()

    Path("evidencias").mkdir(exist_ok=True)
    filtro = f"tcp port {args.port}"
    sniffer = AsyncSniffer(iface=args.iface, filter=filtro, store=True)
    print(f"CAPTURA iniciando iface={args.iface} filtro='{filtro}' timeout={args.timeout}s", flush=True)
    sniffer.start()
    time.sleep(1.0)  # garante que o sniffer esteja ativo antes do cliente

    proc = subprocess.run(
        [sys.executable, args.cliente],
        capture_output=True,
        text=True,
        timeout=args.timeout + 10,
    )
    print("SAIDA_CLIENTE_BEGIN")
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="")
    print("SAIDA_CLIENTE_END")

    time.sleep(1.0)
    pacotes = sniffer.stop() or []
    wrpcap(args.pcap, pacotes)
    print(f"CAPTURA finalizada: {len(pacotes)} pacotes gravados em {args.pcap}")
    return 0 if proc.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
