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


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode, saida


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
    print(f"EXERCICIO 4 - SESSAO TCP COM TELNET - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servico TCP em 127.0.0.1:9004 ==")
    servidor = subprocess.Popen(
        [sys.executable, "servidor_telnet.py"],
        stdout=(E / "servidor_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9004):
        raise SystemExit("O servico nao abriu a porta 9004.")
    executar("ss", "-ltnp", "sport = :9004")
    executar("lsof", "-nP", "-iTCP:9004", "-sTCP:LISTEN")

    print("\n== 2. Sessao telnet ==")
    with (E / "telnet_sessao.txt").open("w", encoding="utf-8") as saida:
        cliente = subprocess.Popen(
            ["telnet", "127.0.0.1", "9004"],
            stdin=subprocess.PIPE, stdout=saida, stderr=subprocess.STDOUT, text=True,
        )
        time.sleep(2)
        cliente.stdin.write("PING-EXERCICIO-4\r\n")
        cliente.stdin.flush()

        time.sleep(2)
        print("\n== 3. Sockets durante a sessao ==")
        executar("ss", "-tnp", "state", "established", "( sport = :9004 or dport = :9004 )")
        executar("lsof", "-nP", "-iTCP:9004")

        cliente.stdin.write("SAIR\r\n")
        cliente.stdin.flush()
        time.sleep(2)
        cliente.stdin.close()
        try:
            cliente.wait(timeout=10)
        except subprocess.TimeoutExpired:
            cliente.kill()

    print("\n== 4. Saida da sessao telnet ==")
    print((E / "telnet_sessao.txt").read_text(encoding="utf-8", errors="replace"))

    print("== 5. Sockets apos o encerramento ==")
    executar("ss", "-tnp", "state", "established", "( sport = :9004 or dport = :9004 )")
    executar("ss", "-tn", "state", "time-wait", "( sport = :9004 or dport = :9004 )")

    print("== 6. Log do servidor ==")
    print((E / "servidor.log").read_text(encoding="utf-8"))
finally:
    if servidor is not None and servidor.poll() is None:
        servidor.terminate()
        try:
            servidor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            servidor.kill()
