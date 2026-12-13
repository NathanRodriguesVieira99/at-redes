import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
E = Path("evidencias")
E.mkdir(exist_ok=True)
URL = "https://httpbin.org/redirect/1"
PY = sys.executable


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode


print(f"EXERCICIO 5 - TRACES HTTP E DNS - {datetime.now():%Y-%m-%d %H:%M:%S}")
print(f"URL: {URL}")

print("\n== 1. Trace sem seguir redirecionamento ==")
executar("curl", "-sS", "--http1.1", "--trace-ascii", "evidencias/trace_sem_redirect.txt",
         "-o", "/dev/null", "--max-time", "25", "--max-redirs", "0", URL)

print("\n== 2. Trace seguindo redirecionamento ==")
executar("curl", "-sS", "--http1.1", "-L", "--trace-ascii", "evidencias/trace_com_redirect.txt",
         "-o", "/dev/null", "--max-time", "25", URL)

print("\n== 3. Analise dos traces ==")
executar(PY, "analisar_traces.py", "evidencias/trace_sem_redirect.txt",
         "evidencias/trace_com_redirect.txt", "--json", "evidencias/traces_analisados.json")

print("\n== 4. Resolucao DNS (A e AAAA) ==")
executar(PY, "resolver_dns.py", "httpbin.org", "--server", "1.1.1.1",
         "--json", "evidencias/dns_httpbin.json")

print("\n== 5. Comparacao DNS x IPs dos traces ==")
executar(PY, "comparar.py")
