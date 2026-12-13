"""Analisa o pcap do Exercicio 7: framing, tamanhos declarados/recebidos e inconsistencias."""
import argparse
import json
import struct
from collections import defaultdict
from pathlib import Path

from scapy.all import IP, TCP, rdpcap

PORT = 9007


def parsear_stream(dados: bytes, rotulo: str) -> list[dict]:
    frames = []
    offset = 0
    n = 0
    while offset + 4 <= len(dados):
        n += 1
        declarado = struct.unpack("!I", dados[offset:offset + 4])[0]
        disponivel = len(dados) - offset - 4
        if disponivel < declarado:
            frames.append({
                "frame": n,
                "rotulo": rotulo,
                "tamanho_declarado": declarado,
                "tamanho_recebido": disponivel,
                "status": "INCONSISTENTE",
                "detalhe": "fluxo terminou antes dos bytes declarados",
            })
            break
        corpo = dados[offset + 4:offset + 4 + declarado]
        frame = {
            "frame": n,
            "rotulo": rotulo,
            "tamanho_declarado": declarado,
            "tamanho_recebido": len(corpo),
            "status": "OK",
        }
        try:
            frame["json"] = json.loads(corpo.decode("utf-8"))
        except Exception:
            frame["json_invalido"] = True
        frames.append(frame)
        offset += 4 + declarado
    if offset < len(dados) and len(dados) - offset < 4:
        frames.append({
            "frame": n + 1,
            "rotulo": rotulo,
            "status": "RESTO_INCOMPLETO",
            "resto_bytes": len(dados) - offset,
        })
    return frames


def main() -> int:
    ap = argparse.ArgumentParser(description="Analisa framing TCP capturado.")
    ap.add_argument("--pcap", default="evidencias/trafego.pcap")
    ap.add_argument("--json", default="evidencias/analise.json")
    ap.add_argument("--log", default="evidencias/servidor.log")
    args = ap.parse_args()

    pacotes = rdpcap(args.pcap)
    fluxos = defaultdict(lambda: {"c2s": [], "s2c": [], "pacotes": 0})
    total_tcp = 0
    vistos = set()

    for pkt in pacotes:
        if IP not in pkt or TCP not in pkt:
            continue
        tcp = pkt[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            continue
        # Em loopback o scapy pode observar o mesmo segmento mais de uma vez.
        # A chave inclui o numero de sequencia para eliminar duplicatas exatas.
        chave_pacote = (pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport,
                        tcp.seq, len(payload))
        if chave_pacote in vistos:
            continue
        vistos.add(chave_pacote)
        total_tcp += 1
        if tcp.sport == PORT:
            porta_cliente = tcp.dport
            cliente = pkt[IP].dst
            chave = (cliente, porta_cliente)
            fluxos[chave]["s2c"].append((float(pkt.time), payload))
        elif tcp.dport == PORT:
            porta_cliente = tcp.sport
            cliente = pkt[IP].src
            chave = (cliente, porta_cliente)
            fluxos[chave]["c2s"].append((float(pkt.time), payload))
        else:
            continue
        fluxos[chave]["pacotes"] += 1

    conexoes = []
    for (cliente, porta), dados in sorted(fluxos.items(), key=lambda item: item[0][1]):
        c2s = b"".join(parte for _, parte in sorted(dados["c2s"]))
        s2c = b"".join(parte for _, parte in sorted(dados["s2c"]))
        frames_cliente = parsear_stream(c2s, "cliente->servidor")
        frames_servidor = parsear_stream(s2c, "servidor->cliente")
        inconsistencias = [f for f in frames_cliente + frames_servidor
                           if f["status"] != "OK"]
        conexoes.append({
            "cliente": cliente,
            "porta_cliente": porta,
            "pacotes_com_payload": dados["pacotes"],
            "bytes_cliente_para_servidor": len(c2s),
            "bytes_servidor_para_cliente": len(s2c),
            "frames_cliente": frames_cliente,
            "frames_servidor": frames_servidor,
            "inconsistencias": inconsistencias,
        })

    eventos_servidor = []
    log_path = Path(args.log)
    if log_path.exists():
        for linha in log_path.read_text(encoding="utf-8").splitlines():
            try:
                eventos_servidor.append(json.loads(linha))
            except json.JSONDecodeError:
                pass

    validos_servidor = [e for e in eventos_servidor if e.get("evento") == "frame_valido"]
    erros_servidor = [e for e in eventos_servidor if e.get("evento") == "erro_tamanho_inconsistente"]
    frames_cliente_validos = sum(1 for c in conexoes for f in c["frames_cliente"] if f["status"] == "OK")
    inconsistencias_cliente = [f for c in conexoes for f in c["frames_cliente"] if f["status"] == "INCONSISTENTE"]

    correlacao = {
        "frames_validos_no_servidor": len(validos_servidor),
        "frames_validos_no_pcap": frames_cliente_validos,
        "contagem_valida_coincide": len(validos_servidor) == frames_cliente_validos,
        "erros_de_tamanho_no_servidor": len(erros_servidor),
        "inconsistencias_no_pcap": len(inconsistencias_cliente),
        "detalhe_erros_servidor": [
            {"declarado": e.get("declarado"), "recebido": e.get("recebido")}
            for e in erros_servidor
        ],
        "detalhe_inconsistencias_pcap": [
            {"declarado": f.get("tamanho_declarado"), "recebido": f.get("tamanho_recebido")}
            for f in inconsistencias_cliente
        ],
    }

    resultado = {
        "pcap": args.pcap,
        "pacotes_tcp_com_payload": total_tcp,
        "conexoes": conexoes,
        "eventos_servidor": eventos_servidor,
        "correlacao": correlacao,
    }
    Path(args.json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json).write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Pacotes TCP com payload: {total_tcp}")
    print(f"Conexoes analisadas: {len(conexoes)}")
    for c in conexoes:
        print(f"\nConexao cliente=127.0.0.1:{c['porta_cliente']} pacotes={c['pacotes_com_payload']}")
        for f in c["frames_cliente"]:
            print(f"  cliente->servidor frame={f['frame']} declarado={f.get('tamanho_declarado')} "
                  f"recebido={f.get('tamanho_recebido')} status={f['status']}")
        for f in c["frames_servidor"]:
            resumo = f.get("json", {})
            print(f"  servidor->cliente frame={f['frame']} declarado={f.get('tamanho_declarado')} "
                  f"recebido={f.get('tamanho_recebido')} status={f['status']} json={resumo}")
    print("\nCorrelacao com o log do servidor:")
    print(json.dumps(correlacao, indent=2, ensure_ascii=False))
    print(f"\nJSON salvo em {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
