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


servidor = None
try:
    print(f"EXERCICIO 9 - HTTP INSTRUMENTADO - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servidor HTTP em 127.0.0.1:9009 ==")
    servidor = subprocess.Popen(
        [PY, "servidor_http.py"],
        stdout=(E / "servidor_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9009):
        raise SystemExit("O servidor HTTP nao abriu a porta 9009.")
    executar("ss", "-ltnp", "sport = :9009")

    print("\n== 2. Captura e geracao de trafego ==")
    executar(PY, "capturar.py", "--iface", "lo", "--port", "9009",
             "--pcap", "evidencias/http.pcap", "--gerador", "gerar_trafego.py")

    print("\n== 3. Analise dos logs ==")
    executar(PY, "analisar_logs.py")

    print("\n== 4. Analise do trafego ==")
    executar(PY, "analisar_trafego.py")

    print("\n== 5. Correlacao logs x respostas x trafego ==")
    executar(PY, "correlacionar.py")

    print("\n== 6. Amostra do log JSONL ==")
    linhas = (E / "http_access.jsonl").read_text(encoding="utf-8").splitlines()
    for linha in linhas[:3]:
        print(linha)
    print(f"... total de {len(linhas)} linhas")

    correlacao = json.loads((E / "correlacao_final.json").read_text(encoding="utf-8"))
    if correlacao.get("coerente"):
        print("[PASS] Logs, respostas e trafego capturado estao coerentes.")
    else:
        print("[FAIL] Divergencia entre logs, respostas e trafego.")
finally:
    if servidor is not None and servidor.poll() is None:
        servidor.terminate()
        try:
            servidor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            servidor.kill()
