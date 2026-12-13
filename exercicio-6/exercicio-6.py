import difflib
import os
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
E = Path("evidencias")
E.mkdir(exist_ok=True)
CONFIG = Path("/etc/ssh/sshd_config")
BACKUP = E / "sshd_config.bak"
alterado = False


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode, saida


def configuracao_efetiva():
    proc = subprocess.run(["sshd", "-T"], text=True, capture_output=True)
    chaves = {"maxauthtries", "logingracetime", "permitrootlogin", "port"}
    return "\n".join(linha for linha in proc.stdout.splitlines()
                     if linha.split(" ", 1)[0] in chaves)


def ssh_remoto(comando):
    return executar(
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", "root@172.17.0.2", comando,
    )


def restaurar():
    if alterado and BACKUP.exists():
        shutil.copyfile(BACKUP, CONFIG)
        subprocess.run(["sshd", "-t"], capture_output=True)
        subprocess.run(["service", "ssh", "reload"], capture_output=True)


try:
    print(f"EXERCICIO 6 - SSH - {datetime.now():%Y-%m-%d %H:%M:%S}")

    print("\n== 1. Servico SSH ==")
    executar("service", "ssh", "status")
    rc, saida = executar("ss", "-ltnp", "sport = :22")
    pid = re.search(r"pid=(\d+)", saida)
    if pid:
        executar("ps", "-o", "pid,ppid,user,cmd", "-p", pid.group(1))
    executar("pgrep", "-a", "sshd")

    print("\n== 2. Conexao remota controlada ==")
    ssh_remoto("hostname; id -un; date -Is; ss -ltn 'sport = :22'")

    print("\n== 3. Configuracao efetiva antes ==")
    print(configuracao_efetiva())

    print("\n== 4. Backup e alteracao ==")
    shutil.copyfile(CONFIG, BACKUP)
    original = CONFIG.read_text(encoding="utf-8")
    novo = original.replace("#LoginGraceTime 2m", "LoginGraceTime 30")
    novo = novo.replace("#MaxAuthTries 6", "MaxAuthTries 3")
    CONFIG.write_text(novo, encoding="utf-8")
    alterado = True
    diff = difflib.unified_diff(original.splitlines(keepends=True),
                                novo.splitlines(keepends=True),
                                fromfile="antes", tofile="depois")
    print("".join(diff))

    if executar("sshd", "-t")[0] != 0:
        raise SystemExit("Configuracao invalida; rollback sera executado.")
    print("[PASS] Configuracao valida.")
    executar("service", "ssh", "reload")
    time.sleep(1)

    print("\n== 5. Configuracao efetiva depois ==")
    print(configuracao_efetiva())
    ssh_remoto("echo SSH_OK_APOS_RELOAD; hostname")

    print("\n== 6. Rollback ==")
    shutil.copyfile(BACKUP, CONFIG)
    alterado = False
    if executar("sshd", "-t")[0] == 0:
        print("[PASS] Configuracao restaurada e valida.")
    else:
        print("[FAIL] Configuracao restaurada invalida.")
    executar("service", "ssh", "reload")
    time.sleep(1)

    print("\n== 7. Configuracao efetiva apos o rollback ==")
    print(configuracao_efetiva())
    if BACKUP.read_bytes() == CONFIG.read_bytes():
        print("[PASS] Arquivo atual identico ao backup.")
    else:
        print("[FAIL] Arquivo atual difere do backup.")

    print("\n== 8. Servico apos o rollback ==")
    executar("service", "ssh", "status")
    executar("ss", "-ltnp", "sport = :22")
    ssh_remoto("echo SSH_OK_APOS_ROLLBACK; hostname")
finally:
    restaurar()
