"""Cliente TCP que envia frames validos e um frame com tamanho inconsistente."""
import json
import socket
import struct
import sys
import time

HOST = "127.0.0.1"
PORT = 9007


def frame(obj: dict) -> bytes:
    corpo = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack("!I", len(corpo)) + corpo


def receber_frame(sock: socket.socket) -> dict:
    header = sock.recv(4)
    if len(header) < 4:
        raise RuntimeError("resposta sem header completo")
    tamanho = struct.unpack("!I", header)[0]
    corpo = b""
    while len(corpo) < tamanho:
        parte = sock.recv(tamanho - len(corpo))
        if not parte:
            raise RuntimeError("resposta truncada")
        corpo += parte
    return json.loads(corpo.decode("utf-8"))


def conectar() -> socket.socket:
    return socket.create_connection((HOST, PORT), timeout=5)


def main() -> int:
    with conectar() as s:
        for i, texto in enumerate(["primeira mensagem", "segunda mensagem"], 1):
            msg = {"id": f"msg-{i}", "texto": texto}
            bruto = frame(msg)
            s.sendall(bruto)
            resp = receber_frame(s)
            print(json.dumps({
                "evento": "envio_valido",
                "id": msg["id"],
                "bytes_enviados": len(bruto),
                "tamanho_declarado": len(bruto) - 4,
                "resposta": resp,
            }, ensure_ascii=False))
        s.shutdown(socket.SHUT_WR)
        # Le a resposta final do servidor, se houver.
        try:
            s.settimeout(2)
            while True:
                resp = receber_frame(s)
                print(json.dumps({"evento": "resposta_final", "resposta": resp}, ensure_ascii=False))
        except (TimeoutError, RuntimeError, OSError):
            pass

    # Segunda conexao: frame invalido (declara 20 bytes, envia 8).
    with conectar() as s:
        declarado = 20
        corpo = b"CURTO!!"
        s.sendall(struct.pack("!I", declarado) + corpo)
        s.shutdown(socket.SHUT_WR)
        print(json.dumps({
            "evento": "envio_invalido",
            "tamanho_declarado": declarado,
            "bytes_reais_enviados": len(corpo),
        }, ensure_ascii=False))
        try:
            s.settimeout(3)
            resp = receber_frame(s)
            print(json.dumps({"evento": "resposta_erro", "resposta": resp}, ensure_ascii=False))
        except (TimeoutError, RuntimeError, OSError) as exc:
            print(json.dumps({"evento": "sem_resposta", "detalhe": str(exc)}, ensure_ascii=False))
    time.sleep(0.3)
    return 0


if __name__ == "__main__":
    sys.exit(main())
