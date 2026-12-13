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


def eventos(caminho):
    itens = []
    for linha in caminho.read_text(encoding="utf-8").splitlines():
        try:
            itens.append(json.loads(linha))
        except json.JSONDecodeError:
            pass
    return itens


servidor = None
try:
    print(f"EXERCICIO 8 - UDP COM ACK E RETRANSMISSAO - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servidor UDP em 127.0.0.1:9008 ==")
    print("A primeira copia de msg-2 sera descartada para provocar timeout.")
    servidor = subprocess.Popen(
        [PY, "servidor_udp.py", "--host", "127.0.0.1", "--port", "9008",
         "--drop-first", "msg-2"],
        stdout=(E / "servidor_console.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    time.sleep(1)

    print("\n== 2. Cliente com timeout de 1 s e ate 3 retransmissoes ==")
    executar(PY, "cliente_udp.py", "--host", "127.0.0.1", "--port", "9008",
             "--timeout", "1.0", "--max-retries", "3")
    time.sleep(0.5)

    print("\n== 3. Log do cliente ==")
    print((E / "cliente.log").read_text(encoding="utf-8"))
    print("== 4. Log do servidor ==")
    print((E / "servidor.log").read_text(encoding="utf-8"))

    cli = eventos(E / "cliente.log")
    srv = eventos(E / "servidor.log")
    houve_timeout = any(e.get("id") == "msg-2" and e.get("evento") == "timeout" for e in cli)
    houve_retransmissao = any(e.get("id") == "msg-2" and e.get("evento") == "retransmissao" for e in cli)
    houve_drop = any(e.get("id") == "msg-2" and e.get("evento") == "drop_simulado" for e in srv)
    ack_cliente = any(e.get("id") == "msg-2" and e.get("evento") == "ack_recebido"
                      and e.get("tentativa") == 2 for e in cli)
    ack_servidor = any(e.get("id") == "msg-2" and e.get("evento") == "ack_enviado"
                       and e.get("tentativa") == 2 for e in srv)

    print("\n== 5. Verificacoes ==")
    if houve_timeout and houve_retransmissao and houve_drop:
        print("[PASS] Ocorreram timeout, retransmissao e descarte da primeira copia.")
    else:
        print("[FAIL] O cenario de perda nao foi observado por completo.")
    if ack_cliente and ack_servidor:
        print("[PASS] msg-2 foi confirmada na segunda tentativa nos dois lados.")
    else:
        print("[FAIL] A confirmacao de msg-2 na segunda tentativa nao foi comprovada.")
finally:
    if servidor is not None and servidor.poll() is None:
        servidor.terminate()
        try:
            servidor.wait(timeout=5)
        except subprocess.TimeoutExpired:
            servidor.kill()
