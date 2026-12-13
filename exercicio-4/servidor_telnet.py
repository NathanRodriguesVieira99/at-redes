"""Servidor TCP de laboratorio para o Exercicio 4 (porta 9004, somente loopback)."""
import socket
import threading
import time
from datetime import datetime

HOST = "127.0.0.1"
PORT = 9004
LOG = "evidencias/servidor.log"
lock = threading.Lock()


def registrar(msg: str) -> None:
    linha = f"{datetime.now().isoformat(timespec='seconds')} {msg}"
    with lock:
        print(linha, flush=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(linha + "\n")


def atender(conn: socket.socket, addr) -> None:
    registrar(f"ACEITA conexao de {addr[0]}:{addr[1]} socket_local={conn.getsockname()}")
    conn.sendall(b"BEM-VINDO AO SERVICO TCP 9004\r\n")
    with conn, conn.makefile("rwb", buffering=0) as arq:
        while True:
            bruto = arq.readline()
            if not bruto:
                registrar("EOF: cliente encerrou a conexao")
                break
            texto = bruto.decode("utf-8", errors="replace").replace("\x00", "").strip()
            # Ignora bytes de negociacao do telnet (IAC) sem texto util.
            if not texto or not any(ch.isalnum() for ch in texto):
                registrar(f"IGNORADO negociacao telnet ({len(bruto)} bytes)")
                continue
            registrar(f"RECEBIDO {texto!r}")
            if texto.upper() in {"SAIR", "QUIT", "EXIT"}:
                arq.write(b"ATE LOGO\r\n")
                registrar("ENVIADO 'ATE LOGO' e encerrando")
                time.sleep(0.5)
                break
            resposta = f"ECO: {texto}\r\n".encode("utf-8")
            arq.write(resposta)
            registrar(f"ENVIADO {resposta.decode().strip()!r}")


def main() -> None:
    open(LOG, "w", encoding="utf-8").close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(5)
        registrar(f"LISTEN em {HOST}:{PORT}")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=atender, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
