import difflib
import subprocess
from datetime import datetime

REDE = "203.0.113.0/24"
METRICA = "4242"


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode, saida


def rota_existe():
    return bool(executar("ip", "route", "show", REDE)[1].strip())


print(f"EXERCICIO 2 - ROTAS - {datetime.now():%Y-%m-%d %H:%M:%S}")

if rota_existe():
    raise SystemExit(f"A rota {REDE} ja existe; nada foi alterado.")

_, antes = executar("ip", "route", "show")
default = next((linha for linha in antes.splitlines() if linha.startswith("default")), "")
partes = default.split()
iface = partes[partes.index("dev") + 1] if "dev" in partes else "<nao encontrada>"
gateway = partes[partes.index("via") + 1] if "via" in partes else "<nao encontrado>"

print("\n== Elementos da tabela ==")
print(f"Rota default: {default}")
print(f"Interface: {iface}")
print(f"Gateway: {gateway}")
print("Rotas especificas:")
for linha in antes.splitlines():
    if linha and not linha.startswith("default"):
        print(linha)

print("\n== Selecao de rota antes da alteracao ==")
executar("ip", "route", "get", "203.0.113.10")

adicionada = False
try:
    print("\n== Adicionando rota restrita ==")
    executar("ip", "route", "add", REDE, "dev", "lo", "metric", METRICA)
    adicionada = True

    print("\n== Estado depois da alteracao ==")
    _, depois = executar("ip", "route", "show")
    executar("ip", "route", "show", REDE)
    executar("ip", "route", "get", "203.0.113.10")
finally:
    if adicionada:
        print("\n== Rollback ==")
        executar("ip", "route", "del", REDE)
        adicionada = False

_, final = executar("ip", "route", "show")
diff = list(difflib.unified_diff(
    antes.splitlines(keepends=True),
    final.splitlines(keepends=True),
    fromfile="antes",
    tofile="final",
))
if diff:
    print("[FAIL] A tabela final difere da inicial:")
    print("".join(diff))
else:
    print("[PASS] Tabela final identica ao estado inicial; rollback comprovado.")

print("\nSelecao de rota apos o rollback:")
executar("ip", "route", "get", "203.0.113.10")
