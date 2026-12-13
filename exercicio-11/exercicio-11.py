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
(E / "http_root").mkdir(parents=True, exist_ok=True)
(E / "http_root" / "index.html").write_text("servidor HTTP de laboratorio\n", encoding="utf-8")
(E / "http_root" / "arquivo.txt").write_text("arquivo de exemplo\n", encoding="utf-8")
PY = sys.executable
httpd = None


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode


def esperar_porta(porta, segundos=6.0):
    limite = time.monotonic() + segundos
    while time.monotonic() < limite:
        if subprocess.run(["ss", "-H", "-ltn", f"sport = :{porta}"],
                          text=True, capture_output=True).stdout.strip():
            return True
        time.sleep(0.1)
    return False


try:
    print(f"EXERCICIO 11 - INVENTARIO DE PORTAS - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servicos de laboratorio ==")
    print("SSH ja escuta na porta 22; HTTP sera iniciado em 0.0.0.0:9011.")
    httpd = subprocess.Popen(
        [PY, "-m", "http.server", "9011", "--bind", "0.0.0.0",
         "--directory", "evidencias/http_root"],
        stdout=(E / "http_server.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9011):
        raise SystemExit("O HTTP de laboratorio nao abriu a porta 9011.")
    executar("ss", "-ltnp", "sport = :22 or sport = :9011")

    print("\n== 2. Varredura com python-nmap (127.0.0.1, portas 1-10000) ==")
    executar(PY, "inventario.py")

    inventario = json.loads((E / "inventario.json").read_text(encoding="utf-8"))
    print("\n== 3. Verificacoes ==")
    if inventario.get("correlated_ports", 0) >= 2:
        print("[PASS] Pelo menos duas portas foram correlacionadas com ss.")
    else:
        print("[WARN] Poucas portas correlacionadas.")
    if any(item.get("port") == 9011 for item in inventario.get("exposures", [])):
        print("[PASS] A exposicao inadequada na porta 9011 foi registrada.")
    else:
        print("[FAIL] A exposicao na porta 9011 nao foi registrada.")
finally:
    if httpd is not None and httpd.poll() is None:
        httpd.terminate()
        try:
            httpd.wait(timeout=5)
        except subprocess.TimeoutExpired:
            httpd.kill()
