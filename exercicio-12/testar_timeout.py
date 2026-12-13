"""Demonstra o timeout do agente: envia requisicao incompleta (sem newline) e aguarda a resposta."""
import argparse
import json
import socket
import sys
import time
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description="Testa o timeout de leitura do agente.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9013)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--out", default="evidencias/resposta_timeout.json")
    args = ap.parse_args()

    inicio = time.monotonic()
    with socket.create_connection((args.host, args.port), timeout=5) as s:
        s.settimeout(args.timeout)
        # Envia JSON parcial, sem o newline que delimita a requisicao.
        s.sendall(b'{"action":"diagnose"')
        dados = b""
        while b"\n" not in dados:
            parte = s.recv(65536)
            if not parte:
                break
            dados += parte
    decorrido = round(time.monotonic() - inicio, 3)

    linha, _, _ = dados.partition(b"\n")
    try:
        resposta = json.loads(linha.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        resposta = {"status": "erro_lado_cliente", "codigo": "resposta_invalida",
                    "mensagem": f"{type(exc).__name__}: {exc}"}

    resultado = {
        "evento": "teste_timeout",
        "requisicao_enviada": '{"action":"diagnose" (sem newline)',
        "timeout_configurado_agente_s": None,
        "decorrido_s": decorrido,
        "resposta": resposta,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps(resultado, indent=2, ensure_ascii=False))
    print(f"JSON salvo em {args.out}")
    return 0 if resposta.get("codigo") == "timeout" else 1


if __name__ == "__main__":
    sys.exit(main())
