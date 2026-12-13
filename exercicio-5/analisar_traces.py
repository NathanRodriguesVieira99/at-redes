"""Le traces gerados por curl --trace-ascii e extrai transacoes HTTP."""
import argparse
import json
import re
import sys

DATA_RE = re.compile(r"^[0-9a-f]{4}: (.*)$")
CONNECT_RE = re.compile(r"== Info: Connected to (\S+) \(([^)]+)\) port (\d+)")
STATUS_RE = re.compile(r"HTTP/\S+\s+(\d{3})(?:\s+(.*))?$")
REQUEST_RE = re.compile(r"^(\S+)\s+(\S+)\s+HTTP/(\S+)$")

MAIN_HEADERS = [
    "content-type",
    "content-length",
    "location",
    "server",
    "date",
    "strict-transport-security",
    "access-control-allow-origin",
    "via",
]


def limpar_linha(linha: str) -> str:
    """Remove o prefixo opcional de --trace-time."""
    return re.sub(r"^\d{2}:\d{2}:\d{2}\.\d+\s+", "", linha.rstrip("\r\n"))


def parse_headers(blocos: list[str]) -> dict:
    linhas = []
    for bloco in blocos:
        linhas.extend(bloco.splitlines())
    linhas = [linha for linha in linhas if linha.strip()]
    if not linhas:
        return {}

    primeira = linhas[0].strip()
    resultado = {"start_line": primeira, "headers": {}, "main_headers": {}}
    if primeira.startswith("HTTP/"):
        m = STATUS_RE.match(primeira)
        if m:
            resultado["status"] = int(m.group(1))
            resultado["reason"] = (m.group(2) or "").strip()
    else:
        m = REQUEST_RE.match(primeira)
        if m:
            resultado["method"] = m.group(1)
            resultado["target"] = m.group(2)
            resultado["http_version"] = m.group(3)

    ultima_chave = None
    for linha in linhas[1:]:
        if ":" in linha:
            chave, valor = linha.split(":", 1)
            chave = chave.strip().lower()
            resultado["headers"][chave] = valor.strip()
            ultima_chave = chave
        elif ultima_chave is not None:
            # Continuacao de um valor de header quebrado em varias linhas pelo trace.
            resultado["headers"][ultima_chave] += " " + linha.strip()

    resultado["main_headers"] = {
        k: resultado["headers"][k] for k in MAIN_HEADERS if k in resultado["headers"]
    }
    return resultado


def ler_trace(caminho: str) -> dict:
    with open(caminho, "r", encoding="utf-8", errors="replace") as f:
        linhas = f.readlines()

    transacoes = []
    modo = None            # "send" ou "recv"
    bloco = []
    req_blocos = []
    resp_blocos = []
    pendente = None
    ip_atual = None
    porta_atual = None
    host_conexao = None

    def adicionar_bloco() -> None:
        nonlocal bloco
        if modo is not None and bloco:
            texto = "\r\n".join(bloco)
            (req_blocos if modo == "send" else resp_blocos).append(texto)
        bloco = []

    def finalizar_secao() -> None:
        nonlocal pendente
        adicionar_bloco()
        if modo == "send" and req_blocos:
            req = parse_headers(req_blocos)
            req["remote_ip"] = ip_atual
            req["remote_port"] = porta_atual
            req["connected_host"] = host_conexao
            req_blocos.clear()
            pendente = req
        elif modo == "recv" and resp_blocos:
            resp = parse_headers(resp_blocos)
            resp_blocos.clear()
            if pendente is not None:
                transacao = dict(pendente)
                transacao["status"] = resp.get("status")
                transacao["reason"] = resp.get("reason", "")
                transacao["response_headers"] = resp.get("headers", {})
                transacao["main_headers"] = resp.get("main_headers", {})
                transacoes.append(transacao)
                pendente = None

    for bruta in linhas:
        linha = limpar_linha(bruta)

        m = CONNECT_RE.search(linha)
        if m:
            host_conexao, ip_atual, porta_atual = m.group(1), m.group(2), int(m.group(3))
            continue

        if linha.startswith("=> Send header") or linha.startswith("<= Recv header"):
            adicionar_bloco()
            modo = "send" if linha.startswith("=>") else "recv"
            continue

        m = DATA_RE.match(linha)
        if m and modo is not None:
            conteudo = m.group(1)
            if conteudo.strip():
                bloco.append(conteudo)
            else:
                # Linha em branco: fim da secao de headers.
                finalizar_secao()
                modo = None
            continue

        # Qualquer outra linha encerra o bloco de headers corrente.
        if modo is not None:
            adicionar_bloco()
            modo = None

    adicionar_bloco()
    return {"trace": caminho, "transactions": transacoes}


def main() -> int:
    ap = argparse.ArgumentParser(description="Analisa traces ASCII do curl.")
    ap.add_argument("traces", nargs="+", help="Arquivos de trace do curl")
    ap.add_argument("--json", default="evidencias/traces_analisados.json")
    args = ap.parse_args()

    resultados = [ler_trace(c) for c in args.traces]
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(resultados, f, indent=2, ensure_ascii=False)

    for resultado in resultados:
        print(f"\n== {resultado['trace']}")
        for i, t in enumerate(resultado["transactions"], 1):
            print(f"[{i}] {t.get('method')} {t.get('target')} -> {t.get('status')} {t.get('reason','')}")
            print(f"    host={t.get('headers',{}).get('host') or t.get('connected_host')} "
                  f"ip={t.get('remote_ip')}:{t.get('remote_port')}")
            for k, v in t.get("main_headers", {}).items():
                print(f"    {k}: {v}")
    print(f"\nJSON salvo em {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
