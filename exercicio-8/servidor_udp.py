"""Servidor UDP com ACK explicito e descarte controlado para demonstrar retransmissao."""
import argparse
import json
import socket
from collections import defaultdict
from datetime import datetime

LOG = "evidencias/servidor.log"


def registrar(evento: str, **campos) -> None:
    registro = {"timestamp": datetime.now().isoformat(timespec="milliseconds"),
                "evento": evento}
    registro.update(campos)
    linha = json.dumps(registro, ensure_ascii=False)
    print(linha, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(linha + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="Servidor UDP com ACK.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9008)
    ap.add_argument("--drop-first", default="msg-2",
                    help="ID cuja primeira recepcao sera descartada (vazio desabilita)")
    args = ap.parse_args()

    open(LOG, "w", encoding="utf-8").close()
    tentativas = defaultdict(int)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
        srv.bind((args.host, args.port))
        registrar("servidor_iniciado", endereco=f"{args.host}:{args.port}",
                  drop_first=args.drop_first or "<desabilitado>")
        while True:
            dados, addr = srv.recvfrom(65535)
            try:
                msg = json.loads(dados.decode("utf-8"))
                msg_id = msg["id"]
                seq = msg["seq"]
            except Exception as exc:  # noqa: BLE001
                registrar("mensagem_invalida", cliente=f"{addr[0]}:{addr[1]}",
                          erro=str(exc), bytes=len(dados))
                continue

            tentativas[msg_id] += 1
            n = tentativas[msg_id]
            registrar("recebido", id=msg_id, seq=seq, tentativa=n,
                      cliente=f"{addr[0]}:{addr[1]}", bytes=len(dados))

            if args.drop_first and msg_id == args.drop_first and n == 1:
                registrar("drop_simulado", id=msg_id, seq=seq, tentativa=n,
                          motivo="primeira copia descartada de proposito")
                continue

            ack = {
                "id": msg_id,
                "ack": True,
                "seq": seq,
                "tentativa": n,
                "timestamp": datetime.now().isoformat(timespec="milliseconds"),
            }
            srv.sendto(json.dumps(ack, ensure_ascii=False).encode("utf-8"), addr)
            registrar("ack_enviado", id=msg_id, seq=seq, tentativa=n,
                      destino=f"{addr[0]}:{addr[1]}")


if __name__ == "__main__":
    main()
