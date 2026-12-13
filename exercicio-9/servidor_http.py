"""Servidor HTTP em socket puro, com validacao, respostas coerentes e logs JSONL."""
import json
import socket
import threading
from datetime import datetime, timezone

HOST = "127.0.0.1"
PORT = 9009
LOG = "evidencias/http_access.jsonl"
MAX_HEADER = 8192
MAX_BODY = 65536
lock = threading.Lock()
ALLOWED = {
    "/": {"GET"},
    "/health": {"GET"},
    "/items": {"GET"},
    "/items/1": {"GET", "PUT", "DELETE"},
    "/echo": {"POST"},
}


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def log_json(evento: dict) -> None:
    with lock:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(evento, ensure_ascii=False) + "\n")


def responder(conn: socket.socket, status: int, reason: str, corpo: bytes = b"",
              content_type: str = "application/json", extra: dict | None = None) -> bytes:
    headers = {
        "Date": datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT"),
        "Server": "AulaHTTP/1.0",
        "Content-Type": content_type,
        "Content-Length": str(len(corpo)),
        "Connection": "close",
    }
    if extra:
        headers.update(extra)
    cabecalho = f"HTTP/1.1 {status} {reason}\r\n"
    cabecalho += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    resposta = cabecalho.encode("iso-8859-1") + b"\r\n" + corpo
    conn.sendall(resposta)
    return corpo


def ler_requisicao(conn: socket.socket) -> tuple[bytes, bool]:
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        parte = conn.recv(4096)
        if not parte:
            return buffer, False
        buffer += parte
        if len(buffer) > MAX_HEADER:
            return buffer, False
    return buffer, True


def atender(conn: socket.socket, addr) -> None:
    metodo = "-"
    endpoint = "-"
    user_agent = ""
    status = 400
    corpo_resposta = b""
    try:
        conn.settimeout(5)
        bruto, completo = ler_requisicao(conn)
        if not completo:
            status = 400
            corpo_resposta = responder(conn, 400, "Bad Request",
                                       json.dumps({"erro": "cabecalho invalido ou muito grande"}).encode())
            return

        cabecalho, _, resto = bruto.partition(b"\r\n\r\n")
        linhas = cabecalho.decode("iso-8859-1", errors="replace").split("\r\n")
        partes = linhas[0].split(" ")
        if len(partes) != 3:
            status = 400
            corpo_resposta = responder(conn, 400, "Bad Request",
                                       json.dumps({"erro": "linha de requisicao invalida"}).encode())
            return

        metodo, endpoint, versao = partes[0], partes[1], partes[2]
        if versao not in {"HTTP/1.0", "HTTP/1.1"}:
            status = 400
            corpo_resposta = responder(conn, 400, "Bad Request",
                                       json.dumps({"erro": "versao HTTP nao suportada"}).encode())
            return

        headers = {}
        for linha in linhas[1:]:
            if ":" in linha:
                k, v = linha.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        user_agent = headers.get("user-agent", "")

        if versao == "HTTP/1.1" and "host" not in headers:
            status = 400
            corpo_resposta = responder(conn, 400, "Bad Request",
                                       json.dumps({"erro": "header Host obrigatorio em HTTP/1.1"}).encode())
            return

        tamanho_corpo = 0
        if "content-length" in headers:
            try:
                tamanho_corpo = int(headers["content-length"])
            except ValueError:
                status = 400
                corpo_resposta = responder(conn, 400, "Bad Request",
                                           json.dumps({"erro": "Content-Length invalido"}).encode())
                return
            if tamanho_corpo < 0 or tamanho_corpo > MAX_BODY:
                status = 413
                corpo_resposta = responder(conn, 413, "Payload Too Large",
                                           json.dumps({"erro": "corpo excede o limite"}).encode())
                return

        corpo = resto
        while len(corpo) < tamanho_corpo:
            parte = conn.recv(tamanho_corpo - len(corpo))
            if not parte:
                break
            corpo += parte
        if len(corpo) != tamanho_corpo:
            status = 400
            corpo_resposta = responder(conn, 400, "Bad Request",
                                       json.dumps({"erro": "corpo menor que Content-Length"}).encode())
            return

        if endpoint not in ALLOWED:
            status = 404
            corpo_resposta = responder(conn, 404, "Not Found",
                                       json.dumps({"erro": "endpoint inexistente"}).encode())
            return
        if metodo not in ALLOWED[endpoint]:
            status = 405
            permitidos = ", ".join(sorted(ALLOWED[endpoint]))
            corpo_resposta = responder(conn, 405, "Method Not Allowed",
                                       json.dumps({"erro": "metodo nao permitido",
                                                   "permitidos": sorted(ALLOWED[endpoint])}).encode(),
                                       extra={"Allow": permitidos})
            return

        if metodo == "GET" and endpoint == "/":
            status = 200
            corpo_resposta = responder(conn, 200, "OK", b"OK\n", "text/plain; charset=utf-8")
        elif metodo == "GET" and endpoint == "/health":
            status = 200
            corpo_resposta = responder(conn, 200, "OK",
                                       json.dumps({"status": "ok", "ts": agora()}).encode())
        elif metodo == "GET" and endpoint == "/items":
            status = 200
            corpo_resposta = responder(conn, 200, "OK",
                                       json.dumps({"items": [{"id": 1, "nome": "item-1"}]}).encode())
        elif metodo == "GET" and endpoint == "/items/1":
            status = 200
            corpo_resposta = responder(conn, 200, "OK",
                                       json.dumps({"id": 1, "nome": "item-1"}).encode())
        elif metodo == "POST" and endpoint == "/echo":
            try:
                obj = json.loads(corpo.decode("utf-8")) if corpo else None
            except Exception:
                status = 400
                corpo_resposta = responder(conn, 400, "Bad Request",
                                           json.dumps({"erro": "JSON invalido"}).encode())
                return
            status = 201
            corpo_resposta = responder(conn, 201, "Created",
                                       json.dumps({"echo": obj}).encode())
        elif metodo == "PUT" and endpoint == "/items/1":
            try:
                obj = json.loads(corpo.decode("utf-8")) if corpo else None
            except Exception:
                status = 400
                corpo_resposta = responder(conn, 400, "Bad Request",
                                           json.dumps({"erro": "JSON invalido"}).encode())
                return
            status = 200
            corpo_resposta = responder(conn, 200, "OK",
                                       json.dumps({"updated": obj}).encode())
        elif metodo == "DELETE" and endpoint == "/items/1":
            status = 204
            corpo_resposta = responder(conn, 204, "No Content", b"")
        else:
            status = 404
            corpo_resposta = responder(conn, 404, "Not Found",
                                       json.dumps({"erro": "endpoint inexistente"}).encode())
    except Exception as exc:  # noqa: BLE001
        status = 500
        try:
            corpo_resposta = responder(conn, 500, "Internal Server Error",
                                       json.dumps({"erro": str(exc)}).encode())
        except OSError:
            pass
    finally:
        log_json({
            "timestamp": agora(),
            "client_ip": addr[0],
            "client_port": addr[1],
            "method": metodo,
            "endpoint": endpoint,
            "status": status,
            "response_bytes": len(corpo_resposta),
            "user_agent": user_agent,
        })
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    open(LOG, "w", encoding="utf-8").close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(50)
        print(f"HTTP server em http://{HOST}:{PORT}", flush=True)
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=atender, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
