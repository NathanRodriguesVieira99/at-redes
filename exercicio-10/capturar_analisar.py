"""Captura limitada com filtro e analise de pares, padroes e anomalia (Exercicio 10)."""
import argparse
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import AsyncSniffer, DNS, DNSQR, IP, TCP, UDP, wrpcap


def deduplicar(pacotes) -> list:
    """Remove duplicatas exatas observadas no loopback (mesmo pacote em dois pontos)."""
    unicos = []
    vistos = set()
    for p in pacotes:
        if IP in p and UDP in p:
            chave = ("udp", p[IP].src, p[IP].dst, p[IP].id,
                     p[UDP].sport, p[UDP].dport, bytes(p[UDP].payload),
                     round(float(p.time), 3))
        elif IP in p and TCP in p:
            chave = ("tcp", p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport,
                     p[TCP].seq, len(bytes(p[TCP].payload)), round(float(p.time), 3))
        else:
            chave = ("outro", bytes(p), round(float(p.time), 3))
        if chave in vistos:
            continue
        vistos.add(chave)
        unicos.append(p)
    return unicos



def gerar_trafego(host_http: str, porta_http: int) -> None:
    print("Gerando 8 consultas DNS para exemplo.com e 2 para httpbin.org...", flush=True)
    for _ in range(8):
        subprocess.run(["dig", "+short", "@127.0.0.1", "example.com"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(2):
        subprocess.run(["dig", "+short", "@127.0.0.1", "httpbin.org"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("Gerando 5 requisicoes HTTP locais...", flush=True)
    for _ in range(5):
        subprocess.run(["curl", "-s", "-o", "/dev/null",
                        f"http://{host_http}:{porta_http}/"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def analisar(pacotes, pcap: str, timeout: float, pacotes_brutos: int | None = None) -> dict:
    if not pacotes:
        return {"erro": "nenhum pacote capturado"}

    inicio = min(float(p.time) for p in pacotes)
    fim = max(float(p.time) for p in pacotes)
    protocolos = Counter()
    pares = Counter()
    dns_consultas = defaultdict(list)
    http_requests = Counter()
    bytes_total = sum(len(p) for p in pacotes)

    for p in pacotes:
        if IP not in p:
            continue
        proto = "outro"
        porta_destino = 0
        if TCP in p:
            proto = "TCP"
            porta_destino = p[TCP].dport
        elif UDP in p:
            proto = "UDP"
            porta_destino = p[UDP].dport
        protocolos[proto] += 1
        pares[(p[IP].src, p[IP].dst, proto, porta_destino)] += 1

        if p.haslayer(DNS) and p[DNS].qr == 0 and p.haslayer(DNSQR):
            nome = p[DNSQR].qname.decode(errors="replace").rstrip(".")
            dns_consultas[(p[IP].src, nome)].append(float(p.time))

        if TCP in p and bytes(p[TCP].payload).startswith(b"GET "):
            payload = bytes(p[TCP].payload).decode("iso-8859-1", errors="replace")
            primeira = payload.split("\r\n", 1)[0].split(" ")
            caminho = primeira[1] if len(primeira) > 1 else "-"
            http_requests[caminho] += 1

    top_pares = [
        {"src": k[0], "dst": k[1], "proto": k[2], "porta_destino": k[3], "pacotes": v}
        for k, v in pares.most_common(10)
    ]

    repetitivos = {}
    for (origem, nome), marcas in dns_consultas.items():
        if len(marcas) > 1:
            repetitivos.setdefault("dns", []).append({
                "src": origem, "nome": nome, "consultas": len(marcas),
                "primeira": round(min(marcas) - inicio, 3),
                "ultima": round(max(marcas) - inicio, 3),
            })
    for caminho, qtd in http_requests.items():
        if qtd > 1:
            repetitivos.setdefault("http", []).append({"caminho": caminho, "requisicoes": qtd})

    anomalias = []
    for (origem, nome), marcas in dns_consultas.items():
        if len(marcas) >= 5:
            anomalias.append({
                "criterio": ">=5 consultas DNS do mesmo IP ao mesmo nome dentro da captura",
                "src": origem,
                "nome": nome,
                "consultas": len(marcas),
                "janela_s": round(max(marcas) - min(marcas), 3),
            })

    return {
        "pcap": pcap,
        "duracao_configurada_s": timeout,
        "primeiro_pacote_s": 0.0,
        "ultimo_pacote_s": round(fim - inicio, 3),
        "pacotes_brutos": pacotes_brutos,
        "total_pacotes": len(pacotes),
        "bytes_total": bytes_total,
        "protocolos": dict(protocolos),
        "top_pares": top_pares,
        "padroes_repetitivos": repetitivos,
        "criterio_anomalia": ">=5 consultas DNS do mesmo IP ao mesmo nome dentro da captura",
        "anomalias": anomalias,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Captura e analise controlada com scapy.")
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--filtro", default="udp port 53 or tcp port 9010")
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--pcap", default="evidencias/captura.pcap")
    ap.add_argument("--json", default="evidencias/analise.json")
    ap.add_argument("--host-http", default="127.0.0.1")
    ap.add_argument("--porta-http", type=int, default=9010)
    args = ap.parse_args()

    Path("evidencias").mkdir(exist_ok=True)
    sniffer = AsyncSniffer(iface=args.iface, filter=args.filtro, store=True)
    print(f"CAPTURA iface={args.iface} filtro='{args.filtro}' timeout={args.timeout}s", flush=True)
    inicio = time.monotonic()
    sniffer.start()
    time.sleep(1.0)
    gerar_trafego(args.host_http, args.porta_http)
    restante = args.timeout - (time.monotonic() - inicio)
    if restante > 0:
        time.sleep(restante)
    pacotes = sniffer.stop() or []
    unicos = deduplicar(pacotes)
    wrpcap("evidencias/captura_bruta.pcap", pacotes)
    wrpcap(args.pcap, unicos)
    print(f"Captura encerrada: {len(pacotes)} pacotes brutos; "
          f"{len(unicos)} unicos apos deduplicacao; pcap={args.pcap}")

    resultado = analisar(unicos, args.pcap, args.timeout, len(pacotes))
    Path(args.json).write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\nResumo da captura:")
    print(f"  pacotes_brutos={resultado.get('pacotes_brutos')} "
          f"pacotes_unicos={resultado.get('total_pacotes')} bytes={resultado.get('bytes_total')} "
          f"janela={resultado.get('ultimo_pacote_s')}s")
    print("  protocolos:", resultado.get("protocolos"))
    print("  pares principais:")
    for par in resultado.get("top_pares", []):
        print(f"    {par['src']} -> {par['dst']} [{par['proto']} dport={par['porta_destino']}] "
              f"{par['pacotes']} pacotes")
    print("  padroes repetitivos:", json.dumps(resultado.get("padroes_repetitivos"), ensure_ascii=False))
    print("  anomalias:", json.dumps(resultado.get("anomalias"), indent=2, ensure_ascii=False))
    print(f"\nJSON salvo em {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
