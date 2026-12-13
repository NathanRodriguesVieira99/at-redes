"""Inventario local com python-nmap + correlacao com ss/lsof."""
import json
import re
import subprocess
from pathlib import Path

import nmap

ALVO = "127.0.0.1"
PORTAS = "1-10000"
SAIDA = Path("evidencias/inventario.json")


def executar(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout


def parse_ss(texto: str) -> dict:
    mapa = {}
    for linha in texto.splitlines():
        if "LISTEN" not in linha or "users:" not in linha:
            continue
        m = re.search(r"\s(\S+):(\d+)\s+\S+\s+users:\(\(\"([^\"]+)\",pid=(\d+)", linha)
        if not m:
            continue
        endereco, porta, processo, pid = m.group(1), int(m.group(2)), m.group(3), int(m.group(4))
        mapa.setdefault(str(porta), []).append({
            "local_address": endereco,
            "process": processo,
            "pid": pid,
            "linha_ss": linha.strip(),
        })
    return mapa


def main() -> None:
    Path("evidencias").mkdir(exist_ok=True)
    ss_texto = executar(["ss", "-ltnp"])
    Path("evidencias/ss_listen.txt").write_text(ss_texto, encoding="utf-8")
    mapa_ss = parse_ss(ss_texto)

    scanner = nmap.PortScanner()
    scanner.scan(hosts=ALVO, ports=PORTAS, arguments="-sT -sV --version-light -T4")
    xml = scanner.get_nmap_last_output()
    if isinstance(xml, bytes):
        xml = xml.decode("utf-8", errors="replace")
    Path("evidencias/nmap.xml").write_text(xml, encoding="utf-8")
    Path("evidencias/nmap.csv").write_text(scanner.csv(), encoding="utf-8")
    Path("evidencias/nmap_comando.txt").write_text(scanner.command_line(), encoding="utf-8")

    portas = []
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for porta, info in sorted(scanner[host][proto].items()):
                if info.get("state") != "open":
                    continue
                correl = mapa_ss.get(str(porta), [])
                portas.append({
                    "host": host,
                    "protocol": proto,
                    "port": porta,
                    "state": info.get("state"),
                    "service": info.get("name"),
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                    "extrainfo": info.get("extrainfo", ""),
                    "reason": info.get("reason", ""),
                    "ss_correlation": correl,
                    "correlacionado": bool(correl),
                })

    lsof_alvos = [str(p["port"]) for p in portas if p["protocol"] == "tcp"]
    lsof_cmd = ["lsof", "-nP"] + [arg for p in lsof_alvos for arg in ("-iTCP:" + p,)] + ["-sTCP:LISTEN"]
    lsof_texto = executar(lsof_cmd)
    Path("evidencias/lsof_listen.txt").write_text(lsof_texto, encoding="utf-8")

    exposicoes = []
    for p in portas:
        for c in p["ss_correlation"]:
            if c["local_address"] in {"0.0.0.0", "[::]"} and p["port"] == 9011:
                exposicoes.append({
                    "port": p["port"],
                    "local_address": c["local_address"],
                    "process": c["process"],
                    "pid": c["pid"],
                    "service": p["service"],
                    "risco": "HTTP de arquivos acessivel em todas as interfaces, sem autenticacao/TLS e com listagem de diretorio",
                })

    resultado = {
        "target": ALVO,
        "ports_scanned": PORTAS,
        "nmap_command": scanner.command_line(),
        "hosts": scanner.all_hosts(),
        "open_ports": portas,
        "correlated_ports": sum(1 for p in portas if p["correlacionado"]),
        "exposures": exposicoes,
        "mitigation": {
            "immediate": "restringir o bind do servico HTTP para 127.0.0.1",
            "command": "python3 -m http.server 9011 --bind 127.0.0.1",
            "network_control": "bloquear a porta 9011 fora do loopback com firewall do host/rede",
            "if_remote_needed": "publicar atras de proxy reverso com autenticacao e TLS, sem listagem de diretorio",
        },
    }
    SAIDA.write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Alvo: {ALVO}  portas: {PORTAS}")
    print(f"Hosts ativos: {scanner.all_hosts()}")
    print("\nPortas abertas:")
    for p in portas:
        proc = "; ".join(f"{c['process']} pid={c['pid']} endereco={c['local_address']}"
                         for c in p["ss_correlation"]) or "<sem correlacao>"
        print(f"  {p['port']}/tcp {p['state']:6} {p['service']:12} "
              f"{p['product']} {p['version']} | ss: {proc}")

    print(f"\nPortas correlacionadas com ss: {resultado['correlated_ports']}")
    print("\nEvidencia interna (ss):")
    print(ss_texto)
    print("Evidencia interna (lsof):")
    print(lsof_texto)
    print("Exposicoes identificadas:")
    for e in exposicoes:
        print(json.dumps(e, indent=2, ensure_ascii=False))
    print("Mitigacao proposta:")
    print(json.dumps(resultado["mitigation"], indent=2, ensure_ascii=False))
    print(f"\nJSON salvo em {SAIDA}")


if __name__ == "__main__":
    main()
