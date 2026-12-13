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
(E / "http_root" / "index.html").write_text("ok\n", encoding="utf-8")
PY = sys.executable
dnsmasq = httpd = None


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode


def esperar_porta(porta, tcp=True, segundos=6.0):
    limite = time.monotonic() + segundos
    opcao = "-ltn" if tcp else "-lun"
    while time.monotonic() < limite:
        if subprocess.run(["ss", "-H", opcao, f"sport = :{porta}"],
                          text=True, capture_output=True).stdout.strip():
            return True
        time.sleep(0.1)
    return False


try:
    print(f"EXERCICIO 10 - CAPTURA CONTROLADA - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. DNS local e HTTP local para gerar trafego ==")
    if esperar_porta(53, tcp=False, segundos=0.3):
        raise SystemExit("A porta 53 ja esta em uso.")

    conf = (E / "dnsmasq.conf").resolve()
    log = (E / "dnsmasq.log").resolve()
    log.unlink(missing_ok=True)
    conf.write_text(
        "listen-address=127.0.0.1\n"
        "bind-interfaces\n"
        "port=53\n"
        "no-resolv\n"
        "server=1.1.1.1\n"
        "cache-size=0\n"
        f"log-facility={log}\n",
        encoding="utf-8",
    )
    dnsmasq = subprocess.Popen(["dnsmasq", f"--conf-file={conf}", "--keep-in-foreground"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if not esperar_porta(53, tcp=False):
        raise SystemExit("dnsmasq nao abriu a porta 53.")

    httpd = subprocess.Popen(
        [PY, "-m", "http.server", "9010", "--bind", "127.0.0.1",
         "--directory", "evidencias/http_root"],
        stdout=(E / "http_server.log").open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT, text=True,
    )
    if not esperar_porta(9010):
        raise SystemExit("Servidor HTTP local nao abriu a porta 9010.")

    print("\n== 2. Captura e geracao de trafego ==")
    executar(PY, "capturar_analisar.py", "--iface", "lo",
             "--filtro", "udp port 53 or tcp port 9010", "--timeout", "12",
             "--pcap", "evidencias/captura.pcap", "--json", "evidencias/analise.json",
             "--host-http", "127.0.0.1", "--porta-http", "9010")

    print("\n== 3. Log do DNS local ==")
    for linha in log.read_text(encoding="utf-8").splitlines()[-8:]:
        print(linha)

    analise = json.loads((E / "analise.json").read_text(encoding="utf-8"))
    anomalias = analise.get("anomalias", [])
    print("\n== 4. Verificacao da anomalia ==")
    if any(item.get("consultas", 0) >= 5 for item in anomalias):
        print("[PASS] Houve >=5 consultas DNS do mesmo IP ao mesmo nome.")
    else:
        print("[FAIL] O criterio de anomalia nao foi atingido.")
finally:
    for proc in (httpd, dnsmasq):
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
