"""Servidor TCP com framing por prefixo de tamanho (4 bytes, big-endian)."""
import json
import socket
import struct
import threading
from datetime import datetime

HOST = "127.0.0.1"
PORT = 9007
MAX_BYTES = 1_048_576
LOG = "evidencias/servidor.log"
lock = threading.Lock()
contador = 0


def registrar(evento: str, **campos) -> None:
    global contador
    with lock:
        contador += 1
        registro = {
            "seq_log": contador,
            "timestamp": datetime.now().isoformat(timespec="milliseconds"),
            "evento": evento,
        }
        registro.update(campos)
        linha = json.dumps(registro, ensure_ascii=False)
        print(linha, flush=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(linha + "\n")


def recv_exato(conn: socket.socket, n: int) -> tuple[bytes, bool]:
    """Le exatamente n bytes. Retorna (bytes_lidos, completou)."""
    dados = b""
    while len(dados) < n:
        parte = conn.recv(n - len(dados))
        if not parte:
            return dados, False
        dados += parte
    return dados, True


def enviar_frame(conn: socket.socket, obj: dict) -> int:
    corpo = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    conn.sendall(struct.pack("!I", len(corpo)) + corpo)
    return len(corpo)


def atender(conn: socket.socket, addr, cid: int) -> None:
    registrar("conexao_aceita", conexao=cid, cliente=f"{addr[0]}:{addr[1]}")
    with conn:
        while True:
            header, ok = recv_exato(conn, 4)
            if not ok:
                if header:
                    registrar("erro_header_incompleto", conexao=cid, recebido=len(header))
                else:
                    registrar("conexao_encerrada", conexao=cid)
                break

            declarado = struct.unpack("!I", header)[0]
            if declarado > MAX_BYTES:
                registrar("erro_tamanho_excessivo", conexao=cid, declarado=declarado)
                enviar_frame(conn, {
                    "status": "erro",
                    "erro": "tamanho declarado excede o limite",
                    "declarado": declarado,
                    "limite": MAX_BYTES,
                })
                break

            corpo, completo = recv_exato(conn, declarado)
            recebido = len(corpo)
            if not completo:
                registrar("erro_tamanho_inconsistente", conexao=cid,
                          declarado=declarado, recebido=recebido)
                enviar_frame(conn, {
                    "status": "erro",
                    "erro": "tamanho declarado nao corresponde aos bytes recebidos",
                    "declarado": declarado,
                    "recebido": recebido,
                    "conexao": cid,
                })
                break

            try:
                mensagem = json.loads(corpo.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                registrar("erro_json", conexao=cid, declarado=declarado,
                          recebido=recebido, detalhe=str(exc))
                enviar_frame(conn, {
                    "status": "erro",
                    "erro": "JSON invalido",
                    "declarado": declarado,
                    "recebido": recebido,
                })
                continue

            msg_id = mensagem.get("id") if isinstance(mensagem, dict) else None
            registrar("frame_valido", conexao=cid, id=msg_id,
                      declarado=declarado, recebido=recebido)
            enviar_frame(conn, {
                "status": "ok",
                "id": msg_id,
                "declarado": declarado,
                "recebido": recebido,
                "conexao": cid,
            })


def main() -> None:
    open(LOG, "w", encoding="utf-8").close()
    cid = 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(10)
        registrar("servidor_iniciado", endereco=f"{HOST}:{PORT}")
        while True:
            conn, addr = srv.accept()
            cid += 1
            threading.Thread(target=atender, args=(conn, addr, cid), daemon=True).start()


if __name__ == "__main__":
    main()
