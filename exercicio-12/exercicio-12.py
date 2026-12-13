import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
E = Path("evidencias")
E.mkdir(exist_ok=True)
PY = sys.executable
agente = agente_timeout = None


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode


def esperar_porta(porta, segundos=8.0):
    limite = time.monotonic() + segundos
    while time.monotonic() < limite:
        if subprocess.run(["ss", "-H", "-ltn", f"sport = :{porta}"],
                          text=True, capture_output=True).stdout.strip():
            return True
        time.sleep(0.1)
    return False


def solicitar(requisicao, arquivo):
    return executar(PY, "cliente.py", "--host", "127.0.0.1", "--port", "9012",
                    "--request", json.dumps(requisicao), "--out", f"evidencias/{arquivo}",
                    "--timeout", "45")


def ler_json(nome):
    return json.loads((E / nome).read_text(encoding="utf-8"))


try:
    print(f"EXERCICIO 12 - AGENTE DE DIAGNOSTICO - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Agente em 127.0.0.1:9012 ==")
    agente = subprocess.Popen(
        [PY, "agente.py", "--host", "127.0.0.1", "--port", "9012"],
        stdout=(E / "agente_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9012):
        raise SystemExit("O agente nao abriu a porta 9012.")
    executar("ss", "-ltnp", "sport = :9012")

    print("\n== 2. Requisicao valida ==")
    solicitar({"action": "diagnose", "dns_name": "example.com",
               "scan_target": "127.0.0.1", "scan_ports": [22, 9012],
               "capture_seconds": 3}, "relatorio_valido.json")

    print("\n== 3. Requisicoes invalidas ==")
    solicitar({"action": "diagnose", "dns_name": "example.com",
               "scan_target": "8.8.8.8", "scan_ports": [53],
               "capture_seconds": 1}, "resposta_invalida_escopo.json")
    solicitar({"action": "executar_comando", "dns_name": "example.com"},
              "resposta_invalida_action.json")
    solicitar({"action": "diagnose", "dns_name": "example.com",
               "scan_target": "127.0.0.1", "scan_ports": [22],
               "capture_seconds": 99}, "resposta_invalida_tempo.json")

    print("\n== 4. Timeout com requisicao incompleta ==")
    agente_timeout = subprocess.Popen(
        [PY, "agente.py", "--host", "127.0.0.1", "--port", "9013",
         "--request-timeout", "3", "--log", "evidencias/agente_timeout.log"],
        stdout=(E / "agente_timeout_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9013):
        raise SystemExit("O agente de timeout nao abriu a porta 9013.")
    executar(PY, "testar_timeout.py", "--host", "127.0.0.1", "--port", "9013",
             "--timeout", "10", "--out", "evidencias/resposta_timeout.json")

    print("\n== 5. Resumo do relatorio valido ==")
    relatorio = ler_json("relatorio_valido.json")
    rel = relatorio.get("report", {})
    print(f"hostname: {rel.get('hostname')}")
    print(f"IPv4: {json.dumps(rel.get('addresses', {}).get('ipv4', []), ensure_ascii=False)}")
    print(f"IPv6: {json.dumps(rel.get('addresses', {}).get('ipv6', []), ensure_ascii=False)}")
    print(f"Rotas default: {json.dumps(rel.get('default_routes', {}), ensure_ascii=False)}")
    portas = [{"porta": p.get("port"), "processos": p.get("processes")}
              for p in rel.get("listening_ports", [])]
    print(f"Portas em escuta: {json.dumps(portas, ensure_ascii=False)}")
    print(f"Testes TCP: {json.dumps(rel.get('tcp_tests', []), ensure_ascii=False)}")
    print(f"DNS: {json.dumps(rel.get('dns', {}), ensure_ascii=False)}")
    print(f"Varredura: {json.dumps(rel.get('scan', {}), ensure_ascii=False)}")
    captura = rel.get("capture", {})
    print(f"Captura: {json.dumps({k: captura.get(k) for k in
          ('iface', 'filter', 'seconds', 'raw_packets', 'packets', 'top_pairs', 'pcap')},
          ensure_ascii=False)}")

    print("\n== 6. Respostas de erro ==")
    for nome in ("resposta_invalida_escopo", "resposta_invalida_action",
                 "resposta_invalida_tempo", "resposta_timeout"):
        resposta = ler_json(f"{nome}.json")
        if nome == "resposta_timeout":
            resumo = {"status": resposta.get("resposta", {}).get("status"),
                      "codigo": resposta.get("resposta", {}).get("codigo"),
                      "decorrido_s": resposta.get("decorrido_s")}
        else:
            resumo = {k: resposta.get(k) for k in ("status", "codigo", "mensagem")}
        print(f"{nome}: {json.dumps(resumo, ensure_ascii=False)}")

    print("\n== 7. Ultimos eventos do agente ==")
    for nome in ("agente.log", "agente_timeout.log"):
        print(f"-- {nome}")
        for linha in (E / nome).read_text(encoding="utf-8").splitlines()[-5:]:
            print(linha)

    print("\n== 8. Verificacoes ==")
    ips = rel.get("addresses", {}).get("ipv4", [])
    ips6 = rel.get("addresses", {}).get("ipv6", [])
    portas_ok = bool(rel.get("listening_ports")) and any(
        p.get("processes") for p in rel.get("listening_ports", []))
    captura_ok = captura.get("packets", 0) > 0 and captura.get("pcap")
    completo = (relatorio.get("status") == "ok" and rel.get("hostname") and ips and ips6
                and rel.get("default_routes", {}).get("ipv4") and portas_ok
                and len(rel.get("tcp_tests", [])) == 4
                and rel.get("dns", {}).get("A") and rel.get("dns", {}).get("AAAA")
                and len(rel.get("scan", {}).get("results", [])) == 2 and captura_ok)
    print("[PASS] Relatorio valido contem todas as secoes exigidas." if completo
          else "[FAIL] Relatorio valido incompleto.")

    esperados = {
        "resposta_invalida_escopo": "scope_denied",
        "resposta_invalida_action": "invalid_action",
        "resposta_invalida_tempo": "invalid_capture_seconds",
    }
    for nome, codigo in esperados.items():
        if ler_json(f"{nome}.json").get("codigo") == codigo:
            print(f"[PASS] {nome}: codigo {codigo}.")
        else:
            print(f"[FAIL] {nome}: codigo esperado {codigo}.")

    timeout_json = ler_json("resposta_timeout.json")
    if (timeout_json.get("resposta", {}).get("codigo") == "timeout"
            and timeout_json.get("decorrido_s", 0) >= 2.5):
        print(f"[PASS] Timeout demonstrado em {timeout_json.get('decorrido_s')} s.")
    else:
        print("[FAIL] Timeout nao demonstrado corretamente.")

    estabelecidas = subprocess.run(
        ["ss", "-H", "-tn", "state", "established", "( sport = :9012 or sport = :9013 )"],
        text=True, capture_output=True,
    ).stdout.strip()
    print("[PASS] Nenhuma conexao permanece estabelecida." if not estabelecidas
          else f"[FAIL] Conexao ainda estabelecida:\n{estabelecidas}")
finally:
    for proc in (agente_timeout, agente):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
