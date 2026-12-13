"""Agente TCP de diagnostico local com relatorio JSON, scapy, dnspython e escopo limitado."""
import argparse
import json
import os
import re
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.exception
import dns.resolver
from scapy.all import AsyncSniffer, IP, TCP, wrpcap

LOG = "evidencias/agente.log"
REQUEST_TIMEOUT = 40.0
MAX_REQ = 16384
MAX_RESP = 2_000_000


class ErroValidacao(Exception):
    def __init__(self, codigo: str, mensagem: str):
        super().__init__(mensagem)
        self.codigo = codigo
        self.mensagem = mensagem


def agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def registrar(evento: dict) -> None:
    Path("evidencias").mkdir(exist_ok=True)
    linha = json.dumps({"timestamp": agora(), **evento}, ensure_ascii=False)
    print(linha, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(linha + "\n")


def rodar(cmd: list[str], timeout: float = 8.0) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception as exc:  # noqa: BLE001
        return f"<erro ao executar {' '.join(cmd)}: {exc}>"


def validar(req: dict) -> dict:
    if not isinstance(req, dict):
        raise ErroValidacao("invalid_request", "o corpo deve ser um objeto JSON")
    if req.get("action") != "diagnose":
        raise ErroValidacao("invalid_action", "action deve ser 'diagnose'")

    dns_name = req.get("dns_name", "example.com")
    if not isinstance(dns_name, str) or not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", dns_name):
        raise ErroValidacao("invalid_dns_name", "dns_name invalido")
    if ".." in dns_name:
        raise ErroValidacao("invalid_dns_name", "dns_name nao pode conter pontos consecutivos")

    scan_target = req.get("scan_target", "127.0.0.1")
    if not isinstance(scan_target, str) or not scan_target:
        raise ErroValidacao("invalid_target", "scan_target invalido")
    try:
        target_ip = socket.gethostbyname(scan_target)
    except OSError:
        raise ErroValidacao("invalid_target", "scan_target nao resolve")
    proprio_ip = socket.gethostbyname(socket.gethostname())
    permitidos = {"127.0.0.1", proprio_ip}
    if target_ip not in permitidos:
        raise ErroValidacao(
            "scope_denied",
            f"alvo {target_ip} fora do escopo permitido ({', '.join(sorted(permitidos))})",
        )

    portas = req.get("scan_ports", [22, 9012])
    if not isinstance(portas, list) or not (1 <= len(portas) <= 20):
        raise ErroValidacao("invalid_ports", "scan_ports deve ser lista com 1 a 20 portas")
    portas_normalizadas = []
    for p in portas:
        if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
            raise ErroValidacao("invalid_ports", "cada porta deve ser inteiro entre 1 e 65535")
        if p not in portas_normalizadas:
            portas_normalizadas.append(p)

    segundos = req.get("capture_seconds", 3)
    if isinstance(segundos, bool) or not isinstance(segundos, int) or not (1 <= segundos <= 10):
        raise ErroValidacao("invalid_capture_seconds", "capture_seconds deve ser inteiro entre 1 e 10")

    return {
        "dns_name": dns_name,
        "scan_target": scan_target,
        "scan_target_ip": target_ip,
        "scan_ports": portas_normalizadas,
        "capture_seconds": segundos,
    }


def deduplicar(pacotes) -> list:
    """Remove duplicatas exatas observadas no loopback."""
    unicos = []
    vistos = set()
    for p in pacotes:
        if IP in p and TCP in p:
            chave = (p[IP].src, p[TCP].sport, p[IP].dst, p[TCP].dport,
                     p[TCP].seq, len(bytes(p[TCP].payload)))
        else:
            chave = bytes(p)
        if chave in vistos:
            continue
        vistos.add(chave)
        unicos.append(p)
    return unicos


def coletar(req: dict) -> dict:
    captura = {
        "iface": "lo",
        "filter": "tcp",
        "seconds": req["capture_seconds"],
        "raw_packets": 0,
        "packets": 0,
        "top_pairs": [],
        "pcap": None,
    }
    inicio_captura = time.monotonic()
    sniffer = None
    try:
        sniffer = AsyncSniffer(iface="lo", filter="tcp", store=True)
        sniffer.start()
        time.sleep(0.2)
    except Exception as exc:  # noqa: BLE001
        captura["erro"] = str(exc)
        sniffer = None

    hostname = socket.gethostname()
    ipv4_bruto = rodar(["ip", "-4", "-brief", "address", "show"])
    ipv6_bruto = rodar(["ip", "-6", "-brief", "address", "show"])
    rotas_ipv4 = rodar(["ip", "-4", "route", "show"]).splitlines()
    rotas_ipv6 = rodar(["ip", "-6", "route", "show"]).splitlines()
    rotas_default = {
        "ipv4": [r for r in rotas_ipv4 if r.startswith("default")],
        "ipv6": [r for r in rotas_ipv6 if r.startswith("default")],
    }

    def addresses(texto: str) -> list[dict]:
        itens = []
        for linha in texto.splitlines():
            partes = linha.split()
            if not partes:
                continue
            iface = partes[0]
            for token in partes[2:]:
                if "/" in token:
                    itens.append({"interface": iface, "address": token})
        return itens

    portas_escuta = []
    ss_texto = rodar(["ss", "-ltnp"])
    for linha in ss_texto.splitlines():
        if "LISTEN" not in linha:
            continue
        m = re.search(r"\s(\S+):(\d+)\s+\S+\s+", linha)
        if not m:
            continue
        endereco = m.group(1)
        porta = int(m.group(2))
        processos = [{"process": nome, "pid": int(pid)}
                     for nome, pid in re.findall(r'\("([^"]+)",pid=(\d+)', linha)]
        portas_escuta.append({
            "local_address": endereco,
            "port": porta,
            "family": "IPv6" if ":" in endereco else "IPv4",
            "processes": processos,
        })

    def testar_tcp(host: str, porta: int, familia: int) -> dict:
        s = socket.socket(familia, socket.SOCK_STREAM)
        s.settimeout(0.7)
        inicio = time.monotonic()
        try:
            rc = s.connect_ex((host, porta))
            status = "open" if rc == 0 else "closed"
            detalhe = "" if rc == 0 else os.strerror(rc)
        except socket.timeout:
            status, detalhe = "timeout", "tempo esgotado"
        except OSError as exc:
            status, detalhe = "error", str(exc)
        finally:
            s.close()
        return {"host": host, "port": porta, "status": status,
                "detalhe": detalhe, "decorrido_ms": round((time.monotonic() - inicio) * 1000, 1)}

    testes_tcp = [
        testar_tcp("127.0.0.1", 22, socket.AF_INET),
        testar_tcp("127.0.0.1", 9012, socket.AF_INET),
        testar_tcp("::1", 22, socket.AF_INET6),
        testar_tcp("::1", 9012, socket.AF_INET6),
    ]

    dns_resultado = {"domain": req["dns_name"], "nameserver": "1.1.1.1", "A": [], "AAAA": []}
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1"]
    resolver.timeout = 4
    resolver.lifetime = 6
    for tipo in ("A", "AAAA"):
        try:
            resposta = resolver.resolve(req["dns_name"], tipo)
            dns_resultado[tipo] = [r.to_text() for r in resposta]
        except dns.resolver.NoAnswer:
            dns_resultado[f"{tipo}_erro"] = "NoAnswer"
        except dns.exception.Timeout:
            dns_resultado[f"{tipo}_erro"] = "Timeout"
        except Exception as exc:  # noqa: BLE001
            dns_resultado[f"{tipo}_erro"] = f"{type(exc).__name__}: {exc}"

    varredura = []
    for porta in req["scan_ports"]:
        varredura.append(testar_tcp(req["scan_target_ip"], porta, socket.AF_INET))

    # Encerra a captura apos a janela configurada; a coleta acima ja gerou trafego real.
    if sniffer is not None:
        restante = req["capture_seconds"] - (time.monotonic() - inicio_captura)
        if restante > 0:
            time.sleep(restante)
        pacotes = sniffer.stop() or []
        unicos = deduplicar(pacotes)
        nome_pcap = f"evidencias/agente_captura_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        wrpcap(nome_pcap, pacotes)
        pares = {}
        for p in unicos:
            if IP in p and TCP in p:
                chave = f"{p[IP].src}->{p[IP].dst}:{p[TCP].dport}"
                pares[chave] = pares.get(chave, 0) + 1
        captura.update({
            "raw_packets": len(pacotes),
            "packets": len(unicos),
            "top_pairs": sorted(
                [{"pair": k, "packets": v} for k, v in pares.items()],
                key=lambda x: x["packets"], reverse=True,
            )[:5],
            "pcap": nome_pcap,
        })

    return {
        "generated_at": agora(),
        "hostname": hostname,
        "addresses": {"ipv4": addresses(ipv4_bruto), "ipv6": addresses(ipv6_bruto)},
        "default_routes": rotas_default,
        "listening_ports": portas_escuta,
        "tcp_tests": testes_tcp,
        "dns": dns_resultado,
        "scan": {
            "target": req["scan_target"],
            "target_ip": req["scan_target_ip"],
            "ports": req["scan_ports"],
            "results": varredura,
            "limited_to": "127.0.0.1 ou IP do proprio host; no maximo 20 portas",
        },
        "capture": captura,
    }


def ler_requisicao(conn: socket.socket) -> bytes:
    dados = b""
    while b"\n" not in dados:
        parte = conn.recv(4096)
        if not parte:
            break
        dados += parte
        if len(dados) > MAX_REQ:
            raise ErroValidacao("request_too_large", f"requisicao excede {MAX_REQ} bytes")
    linha, _, _ = dados.partition(b"\n")
    return linha


def tratar(conn: socket.socket, addr) -> None:
    cliente = f"{addr[0]}:{addr[1]}"
    resposta = None
    status_log = "erro"
    try:
        conn.settimeout(REQUEST_TIMEOUT)
        linha = ler_requisicao(conn)
        if not linha.strip():
            registrar({"evento": "conexao_sem_dados", "cliente": cliente,
                       "detalhe": "conexao aberta e encerrada sem requisicao (sonda TCP)"})
            return
        try:
            req = json.loads(linha.decode("utf-8"))
        except Exception:
            raise ErroValidacao("invalid_json", "JSON malformado")
        normalizado = validar(req)
        registrar({"evento": "requisicao_valida", "cliente": cliente,
                   "request": normalizado})
        relatorio = coletar(normalizado)
        resposta = {"status": "ok", "report": relatorio}
        status_log = "ok"
    except ErroValidacao as exc:
        resposta = {"status": "erro", "codigo": exc.codigo, "mensagem": exc.mensagem}
        registrar({"evento": "requisicao_rejeitada", "cliente": cliente,
                   "codigo": exc.codigo, "mensagem": exc.mensagem})
    except socket.timeout:
        resposta = {"status": "erro", "codigo": "timeout",
                    "mensagem": "tempo esgotado ao ler a requisicao"}
        registrar({"evento": "timeout", "cliente": cliente})
    except Exception as exc:  # noqa: BLE001
        resposta = {"status": "erro", "codigo": "internal_error", "mensagem": str(exc)}
        registrar({"evento": "falha_interna", "cliente": cliente, "erro": str(exc)})
    finally:
        try:
            if resposta is None:
                return
            bruto = json.dumps(resposta, ensure_ascii=False).encode("utf-8") + b"\n"
            if len(bruto) > MAX_RESP:
                bruto = json.dumps({"status": "erro", "codigo": "response_too_large"}
                                   ).encode() + b"\n"
            conn.sendall(bruto)
            registrar({"evento": "resposta_enviada", "cliente": cliente,
                       "status": status_log, "bytes": len(bruto)})
        except OSError as exc:
            registrar({"evento": "falha_envio", "cliente": cliente, "erro": str(exc)})
        finally:
            conn.close()


def main() -> None:
    global LOG, REQUEST_TIMEOUT
    ap = argparse.ArgumentParser(description="Agente local de diagnostico TCP.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9012)
    ap.add_argument("--request-timeout", type=float, default=40.0,
                    help="Timeout (s) para receber a requisicao completa")
    ap.add_argument("--log", default="evidencias/agente.log")
    args = ap.parse_args()

    LOG = args.log
    REQUEST_TIMEOUT = args.request_timeout
    Path(LOG).parent.mkdir(parents=True, exist_ok=True)
    open(LOG, "w", encoding="utf-8").close()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((args.host, args.port))
        srv.listen(10)
        registrar({"evento": "agente_iniciado", "endereco": f"{args.host}:{args.port}"})
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=tratar, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
