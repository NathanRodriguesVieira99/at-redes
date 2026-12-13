"""Analisa o pcap HTTP: requisicoes, respostas e contagens."""
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from scapy.all import IP, TCP, rdpcap

PORT = 9009
REQ_RE = re.compile(r"^(\S+)\s+(\S+)\s+HTTP/1\.[01]")
STATUS_RE = re.compile(r"^HTTP/1\.[01]\s+(\d{3})")


def main() -> None:
    pacotes = rdpcap("evidencias/http.pcap")
    vistos = set()
    fluxos = defaultdict(lambda: {"c2s": [], "s2c": [], "inicio": None})

    for pkt in pacotes:
        if IP not in pkt or TCP not in pkt:
            continue
        tcp = pkt[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            continue
        chave_pacote = (pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport,
                        tcp.seq, len(payload))
        if chave_pacote in vistos:
            continue
        vistos.add(chave_pacote)

        if tcp.sport == PORT:
            chave = (pkt[IP].dst, tcp.dport)
            fluxos[chave]["s2c"].append((float(pkt.time), payload))
        elif tcp.dport == PORT:
            chave = (pkt[IP].src, tcp.sport)
            fluxos[chave]["c2s"].append((float(pkt.time), payload))
        else:
            continue
        if fluxos[chave]["inicio"] is None:
            fluxos[chave]["inicio"] = float(pkt.time)

    requisicoes = []
    for (ip, porta), dados in fluxos.items():
        c2s = b"".join(p for _, p in sorted(dados["c2s"]))
        s2c = b"".join(p for _, p in sorted(dados["s2c"]))
        if not c2s:
            continue
        linha_req = c2s.decode("iso-8859-1", errors="replace").split("\r\n", 1)[0]
        m_req = REQ_RE.match(linha_req)
        if not m_req:
            continue
        linha_resp = s2c.decode("iso-8859-1", errors="replace").split("\r\n", 1)[0]
        m_resp = STATUS_RE.match(linha_resp)
        requisicoes.append({
            "ordem_tempo": dados["inicio"],
            "client_ip": ip,
            "client_port": porta,
            "method": m_req.group(1),
            "path": m_req.group(2),
            "status": int(m_resp.group(1)) if m_resp else None,
        })

    requisicoes.sort(key=lambda r: r["ordem_tempo"])
    metodos = Counter(r["method"] for r in requisicoes)
    endpoints = Counter(r["path"] for r in requisicoes)
    status = Counter(str(r["status"]) for r in requisicoes)
    resultado = {
        "total_requisicoes": len(requisicoes),
        "method_counts": dict(metodos),
        "endpoint_counts": dict(endpoints),
        "status_counts": dict(status),
        "requests": [
            {k: v for k, v in r.items() if k != "ordem_tempo"} for r in requisicoes
        ],
    }
    Path("evidencias/trafego_analisado.json").write_text(
        json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print(f"Requisicoes HTTP no pcap: {len(requisicoes)}")
    for r in requisicoes:
        print(f"  {r['method']:7} {r['path']:14} -> {r['status']}  (porta {r['client_port']})")
    print("Metodos:", dict(metodos))
    print("Endpoints:", dict(endpoints))
    print("Status:", dict(status))
    print("JSON salvo em evidencias/trafego_analisado.json")


if __name__ == "__main__":
    main()
