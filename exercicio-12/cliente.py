"""Cliente do agente de diagnostico: envia JSON, recebe relatorio e grava em arquivo."""
import argparse
import json
import socket
import sys
from pathlib import Path

MAX_RESP = 2_000_000


def main() -> int:
    ap = argparse.ArgumentParser(description="Cliente do agente de diagnostico.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9012)
    ap.add_argument("--request", default=json.dumps({
        "action": "diagnose",
        "dns_name": "example.com",
        "scan_target": "127.0.0.1",
        "scan_ports": [22, 9012],
        "capture_seconds": 3,
    }))
    ap.add_argument("--out", default="evidencias/relatorio_cliente.json")
    ap.add_argument("--timeout", type=float, default=45.0)
    args = ap.parse_args()

    try:
        req = json.loads(args.request)
    except json.JSONDecodeError as exc:
        print(f"ERRO: --request nao e JSON valido: {exc}", file=sys.stderr)
        return 1

    resposta = None
    try:
        with socket.create_connection((args.host, args.port), timeout=10) as s:
            s.settimeout(args.timeout)
            s.sendall(json.dumps(req, ensure_ascii=False).encode("utf-8") + b"\n")
            dados = b""
            while b"\n" not in dados:
                parte = s.recv(65536)
                if not parte:
                    break
                dados += parte
                if len(dados) > MAX_RESP:
                    raise RuntimeError("resposta excede o limite")
        linha, _, _ = dados.partition(b"\n")
        resposta = json.loads(linha.decode("utf-8"))
    except socket.timeout:
        resposta = {"status": "erro_lado_cliente", "codigo": "timeout",
                    "mensagem": "timeout aguardando o agente"}
    except Exception as exc:  # noqa: BLE001
        resposta = {"status": "erro_lado_cliente", "codigo": type(exc).__name__,
                    "mensagem": str(exc)}

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(resposta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Resposta gravada em {args.out}")

    if resposta.get("status") == "ok":
        rel = resposta["report"]
        print(f"hostname={rel.get('hostname')}")
        print(f"ipv4={[(a['interface'], a['address']) for a in rel['addresses']['ipv4']]}")
        print(f"ipv6={[(a['interface'], a['address']) for a in rel['addresses']['ipv6']]}")
        print(f"default={rel['default_routes']}")
        print(f"dns A={rel['dns'].get('A')} AAAA={rel['dns'].get('AAAA')}")
        print(f"scan={rel['scan']}")
        print(f"capture={rel['capture']}")
        return 0
    print(f"status={resposta.get('status')} codigo={resposta.get('codigo')} "
          f"mensagem={resposta.get('mensagem')}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
