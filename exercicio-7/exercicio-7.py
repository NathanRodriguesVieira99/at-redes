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
    print(f"EXERCICIO 7 - FRAMING TCP + SCAPY - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servidor TCP com framing em 127.0.0.1:9007 ==")
    servidor = subprocess.Popen(
        [PY, "servidor.py"],
        stdout=(E / "servidor_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9007):
        raise SystemExit("O servidor nao abriu a porta 9007.")
    executar("ss", "-ltnp", "sport = :9007")

    print("\n== 2. Captura com scapy e execucao do cliente ==")
    executar(PY, "capturar.py", "--iface", "lo", "--port", "9007", "--timeout", "12",
             "--pcap", "evidencias/trafego.pcap", "--cliente", "cliente.py")

    print("\n== 3. Analise do pcap e correlacao com o log ==")
    executar(PY, "analisar.py", "--pcap", "evidencias/trafego.pcap",
             "--json", "evidencias/analise.json", "--log", "evidencias/servidor.log")

    print("\n== 4. Log do servidor ==")
    print((E / "servidor.log").read_text(encoding="utf-8"))
finally:
    if servidor is not None and servidor.poll() is None:
        servidor.terminate()
        try:
            servidor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            servidor.kill()
