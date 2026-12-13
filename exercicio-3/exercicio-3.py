import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
HOSTS = Path("/etc/hosts")
BACKUP = Path("/tmp/hosts-exercicio-3.bak")
ORIGINAL = socket.gethostname()
NOVO = "lab-temporario"


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode, saida


def restaurar():
    subprocess.run(["hostname", ORIGINAL], capture_output=True)
    if BACKUP.exists():
        shutil.copyfile(BACKUP, HOSTS)


shutil.copyfile(HOSTS, BACKUP)

print(f"EXERCICIO 3 - IDENTIDADE DO HOST - {datetime.now():%Y-%m-%d %H:%M:%S}")
print(f"Hostname original: {ORIGINAL}")

try:
    print("\n== 1. Hostname antes da alteracao ==")
    executar("hostname")
    executar("hostname", "-f")
    executar("cat", "/etc/hostname")
    executar("getent", "hosts", ORIGINAL)

    print("\n== 2. Alteracao temporaria ==")
    executar("hostname", NOVO)
    executar("hostname")
    executar("hostname", "-f")
    print("\n/etc/hostname nao muda; a alteracao vale apenas em runtime.")

    print("\n== 3. Reversao do hostname ==")
    executar("hostname", ORIGINAL)
    executar("hostname")
    executar("hostname", "-f")

    print("\n== 4. Override em /etc/hosts ==")
    with HOSTS.open("a", encoding="utf-8") as arquivo:
        arquivo.write("203.0.113.77 exercicio3.local # override temporario\n")
    executar("tail", "-n", "2", "/etc/hosts")
    executar("getent", "hosts", "exercicio3.local")

    print("\n== 5. Remocao do override ==")
    shutil.copyfile(BACKUP, HOSTS)
    if BACKUP.read_bytes() == HOSTS.read_bytes():
        print("[PASS] /etc/hosts restaurado ao estado original.")
    else:
        print("[FAIL] /etc/hosts diverge do backup.")
    rc, _ = executar("getent", "hosts", "exercicio3.local")
    if rc != 0:
        print("[PASS] Nome deixou de resolver; override removido.")
    else:
        print("[FAIL] O nome ainda resolve apos a remocao.")

    print("\n== 6. Configuracao de rede do host ==")
    executar("ip", "-4", "-brief", "address", "show", "dev", "eth0")
    executar("ip", "route", "show", "default")
    print("\nResolv.conf:")
    for linha in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
        if linha and not linha.startswith("#"):
            print(linha)

    print("\nLeases DHCP no host principal:")
    arquivos = sorted(Path("/var/lib/dhcp").glob("*")) if Path("/var/lib/dhcp").exists() else []
    print("\n".join(str(item) for item in arquivos) if arquivos else
          "Nenhum lease: a interface eth0 usa configuracao estatica do Docker.")
    proc = subprocess.run(["pgrep", "-a", "dhclient"], text=True, capture_output=True)
    print(proc.stdout.strip() or "Nenhum processo dhclient ativo.")

    print("\n== 7. Lease DHCP real em network namespace ==")
    lab = subprocess.run([sys.executable, "dhcp_lab.py"], text=True, capture_output=True)
    print(lab.stdout, end="")
    print(lab.stderr, end="")
    if lab.returncode == 0:
        print("[PASS] Coleta DHCP de laboratorio concluida.")
    else:
        print("[FAIL] Falha na coleta DHCP de laboratorio.")
finally:
    restaurar()
