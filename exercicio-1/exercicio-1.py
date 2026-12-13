import ipaddress
import socket
import subprocess
from datetime import datetime

PASS = FAIL = WARN = 0


def executar(*cmd):
    print(f"\n$ {' '.join(cmd)}")
    proc = subprocess.run(cmd, text=True, capture_output=True)
    saida = (proc.stdout or "") + (proc.stderr or "")
    if saida.strip():
        print(saida.rstrip())
    return proc.returncode, saida


def resultado(condicao, mensagem, aviso=False):
    global PASS, FAIL, WARN
    if condicao:
        PASS += 1
        print(f"[PASS] {mensagem}")
    elif aviso:
        WARN += 1
        print(f"[WARN] {mensagem}")
    else:
        FAIL += 1
        print(f"[FAIL] {mensagem}")


def tem_ipv6_global(texto):
    for linha in texto.splitlines():
        for token in linha.split():
            if ":" not in token or "/" not in token:
                continue
            try:
                endereco = ipaddress.ip_address(token.split("/")[0])
            except ValueError:
                continue
            if endereco.version == 6 and not endereco.is_loopback:
                return True
    return False


print(f"RUNBOOK DE CONECTIVIDADE - {socket.gethostname()} - {datetime.now():%Y-%m-%d %H:%M:%S}")

print("\n== 1. Enderecamento IPv4 ==")
rc, saida = executar("ip", "-4", "-brief", "address", "show", "scope", "global")
resultado(rc == 0 and any("UP" in linha and "/" in linha for linha in saida.splitlines()),
          "Interface ativa com endereco IPv4 global.")

print("\n== 2. Enderecamento IPv6 ==")
rc, saida = executar("ip", "-6", "-brief", "address", "show")
resultado("::1/128" in saida, "Pilha IPv6 ativa (loopback ::1 presente).")
if tem_ipv6_global(saida):
    resultado(True, "Endereco IPv6 global/ULA configurado.")
else:
    resultado(False, "Sem IPv6 global/ULA; somente loopback.", aviso=True)

print("\n== 3. Conectividade IPv4 ==")
rc, _ = executar("ping", "-4", "-c", "3", "-W", "2", "1.1.1.1")
resultado(rc == 0, "Destino IPv4 externo alcancavel.")

print("\n== 4. Conectividade IPv6 ==")
rc, _ = executar("ping", "-6", "-c", "2", "-W", "2", "::1")
resultado(rc == 0, "Loopback IPv6 responde.")
rc, _ = executar("ping", "-6", "-c", "2", "-W", "2", "2606:4700:4700::1111")
if rc == 0:
    resultado(True, "Destino IPv6 publico alcancavel.")
else:
    resultado(False, "Sem rota IPv6 global: destino publico inalcancavel.", aviso=True)

print("\n== 5. Rota default ==")
rc, saida = executar("ip", "-4", "route", "show", "default")
resultado(rc == 0 and saida.strip().startswith("default"), "Rota default IPv4 presente.")
rc, saida = executar("ip", "-6", "route", "show", "default")
if rc == 0 and saida.strip().startswith("default"):
    resultado(True, "Rota default IPv6 presente.")
else:
    resultado(False, "Rota default IPv6 ausente.", aviso=True)

print("\n== 6. Resolucao DNS ==")
rc, saida = executar("getent", "ahostsv4", "example.com")
resultado(rc == 0 and bool(saida.strip()), "Nome example.com resolveu para IPv4.")
rc, saida = executar("dig", "+short", "@1.1.1.1", "AAAA", "example.com")
if rc == 0 and saida.strip():
    resultado(True, "Registro AAAA de example.com obtido.")
else:
    resultado(False, "Sem registro AAAA para example.com.", aviso=True)

print("\n== 7. Hostname ==")
nome = socket.gethostname()
rc, _ = executar("hostname")
executar("hostname", "-f")
rc_hosts, _ = executar("getent", "hosts", nome)
resultado(bool(nome) and rc_hosts == 0, "Hostname definido e resolvido localmente.")

print("\n== 8. Portas TCP em escuta (IPv4) ==")
rc, saida = executar("ss", "-4", "-ltnp")
resultado("LISTEN" in saida, "Existem portas TCP em escuta em IPv4.")

print("\n== 9. Portas TCP em escuta (IPv6) ==")
rc, saida = executar("ss", "-6", "-ltnp")
if "LISTEN" in saida:
    resultado(True, "Existem portas TCP em escuta em IPv6.")
else:
    resultado(False, "Nenhuma porta TCP em escuta em IPv6.", aviso=True)

print(f"\nRESUMO: PASS={PASS} FAIL={FAIL} WARN={WARN}")
