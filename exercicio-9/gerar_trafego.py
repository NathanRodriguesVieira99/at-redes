"""Gera trafego controlado contra o servidor HTTP do Exercicio 9."""
import json
import socket
import sys

HOST = "127.0.0.1"
PORT = 9009


def requisicao(metodo: str, path: str, corpo: bytes = b"", incluir_host: bool = True) -> str:
    linhas = [f"{metodo} {path} HTTP/1.1"]
    if incluir_host:
        linhas.append(f"Host: {HOST}:{PORT}")
    linhas.append("User-Agent: gerador-exercicio-9/1.0")
    linhas.append("Connection: close")
    if corpo or metodo in {"POST", "PUT"}:
        linhas.append(f"Content-Length: {len(corpo)}")
    bruto = ("\r\n".join(linhas) + "\r\n\r\n").encode() + corpo
    with socket.create_connection((HOST, PORT), timeout=5) as s:
        s.sendall(bruto)
        dados = b""
        while True:
            parte = s.recv(4096)
            if not parte:
                break
            dados += parte
    status = dados.split(b"\r\n", 1)[0].decode(errors="replace")
    print(f"{metodo:7} {path:14} -> {status}")
    return status


def main() -> int:
    # Burst no /health: base do padrao anomalo (>=3 em 5 s).
    for _ in range(6):
        requisicao("GET", "/health")

    requisicao("GET", "/")
    requisicao("GET", "/")
    requisicao("GET", "/items")
    requisicao("GET", "/items/1")

    requisicao("POST", "/echo", json.dumps({"msg": "ola"}).encode())
    requisicao("PUT", "/items/1", json.dumps({"nome": "item-atualizado"}).encode())
    requisicao("DELETE", "/items/1")

    requisicao("PATCH", "/health")                 # metodo invalido -> 405
    requisicao("FOO", "/health")                   # metodo invalido -> 405
    requisicao("GET", "/nao-existe")               # endpoint invalido -> 404
    requisicao("GET", "/health", incluir_host=False)  # HTTP/1.1 sem Host -> 400
    return 0


if __name__ == "__main__":
    sys.exit(main())
