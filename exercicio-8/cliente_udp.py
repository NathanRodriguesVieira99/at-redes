"""Cliente UDP com identificacao, ACK explicito, timeout e retransmissao limitada."""
import argparse
import json
import socket
import time
from datetime import datetime

LOG = "evidencias/cliente.log"


def registrar(evento: str, **campos) -> None:
    registro = {"timestamp": datetime.now().isoformat(timespec="milliseconds"),
                "evento": evento}
    registro.update(campos)
    linha = json.dumps(registro, ensure_ascii=False)
    print(linha, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(linha + "\n")


def enviar_com_ack(sock: socket.socket, msg: dict, timeout: float,
                   max_retries: int) -> bool:
    msg_id = msg["id"]
    for tentativa in range(1, max_retries + 2):  # 1 envio original + N retransmissoes
        inicio = time.monotonic()
        payload = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        sock.sendto(payload, (sock.getpeername()[0], sock.getpeername()[1]))
        registrar("envio", id=msg_id, seq=msg["seq"], tentativa=tentativa,
                  bytes=len(payload), timeout_s=timeout)
        sock.settimeout(timeout)
        try:
            dados, _ = sock.recvfrom(65535)
            decorrido = round(time.monotonic() - inicio, 3)
            ack = json.loads(dados.decode("utf-8"))
            if ack.get("ack") is True and ack.get("id") == msg_id and ack.get("seq") == msg["seq"]:
                registrar("ack_recebido", id=msg_id, seq=msg["seq"],
                          tentativa=tentativa, tentativa_servidor=ack.get("tentativa"),
                          decorrido_s=decorrido)
                return True
            registrar("ack_invalido", id=msg_id, recebido=ack)
        except socket.timeout:
            decorrido = round(time.monotonic() - inicio, 3)
            registrar("timeout", id=msg_id, seq=msg["seq"], tentativa=tentativa,
                      decorrido_s=decorrido)
            if tentativa > max_retries:
                registrar("falha_sem_ack", id=msg_id, tentativa=tentativa)
                return False
            registrar("retransmissao", id=msg_id, seq=msg["seq"],
                      proxima_tentativa=tentativa + 1)
    return False


def main() -> None:
    ap = argparse.ArgumentParser(description="Cliente UDP com ACK e retransmissao.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9008)
    ap.add_argument("--timeout", type=float, default=1.0, help="Timeout por tentativa (s)")
    ap.add_argument("--max-retries", type=int, default=3,
                    help="Numero maximo de retransmissoes por mensagem")
    args = ap.parse_args()

    open(LOG, "w", encoding="utf-8").close()
    mensagens = [
        {"id": "msg-1", "seq": 1, "payload": "entrega normal"},
        {"id": "msg-2", "seq": 2, "payload": "primeira copia sera descartada"},
        {"id": "msg-3", "seq": 3, "payload": "entrega normal apos retransmissao"},
    ]
    resultados = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((args.host, args.port))  # apenas para fixar destino e usar getpeername
        for msg in mensagens:
            ok = enviar_com_ack(sock, msg, args.timeout, args.max_retries)
            resultados.append({"id": msg["id"], "confirmado": ok})
    print(json.dumps({"resumo": resultados}, ensure_ascii=False))


if __name__ == "__main__":
    main()
