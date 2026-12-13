import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NS = "lab-dhcp"
VETH = "veth-dhcp"
VCLIENT = "veth-cli"
SRV_IP = "10.250.0.1"

HELPER = '''#!/usr/bin/env python3
import os, subprocess, sys, time

evento = sys.argv[1] if len(sys.argv) > 1 else ""
env = os.environ
if evento in ("bound", "renew"):
    interface, ip = env.get("interface", ""), env.get("ip", "")
    if interface and ip:
        subprocess.run(["ip", "addr", "flush", "dev", interface])
        subprocess.run(["ip", "addr", "add", f"{ip}/24", "dev", interface])
        router = env.get("router", "")
        if router:
            subprocess.run(["ip", "route", "replace", "default", "via", router, "dev", interface])
        with open("__PARAMS__", "w", encoding="utf-8") as arquivo:
            for chave in ("interface", "ip", "subnet", "router", "dns", "lease", "serverid", "domain"):
                arquivo.write(f"{chave}={env.get(chave, '<ausente>')}\\n")
elif evento == "deconfig":
    interface = env.get("interface", "")
    if interface:
        subprocess.run(["ip", "addr", "flush", "dev", interface])
'''


def limpar():
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    subprocess.run(["ip", "link", "del", VETH], capture_output=True)


def criar_veth():
    comandos = [
        ["ip", "netns", "add", NS],
        ["ip", "link", "add", VETH, "type", "veth", "peer", "name", VCLIENT],
        ["ip", "link", "set", VCLIENT, "netns", NS],
        ["ip", "addr", "add", f"{SRV_IP}/24", "dev", VETH],
        ["ip", "link", "set", VETH, "up"],
        ["ip", "netns", "exec", NS, "ip", "link", "set", "lo", "up"],
        ["ip", "netns", "exec", NS, "ip", "link", "set", VCLIENT, "up"],
    ]
    for comando in comandos:
        proc = subprocess.run(comando, text=True, capture_output=True)
        if proc.returncode != 0:
            print(f"Falha: {' '.join(comando)}\n{proc.stderr}")
            return False
    return True


def main():
    limpar()
    tmp = Path(tempfile.mkdtemp(prefix="dhcp-lab-"))
    conf = tmp / "dnsmasq.conf"
    params = tmp / "parametros.txt"
    helper = tmp / "helper.py"
    lease = tmp / "dnsmasq.leases"
    log = tmp / "dnsmasq.log"

    conf.write_text(
        f"interface={VETH}\n"
        "bind-interfaces\n"
        "port=0\n"
        "user=root\n"
        "dhcp-authoritative\n"
        "dhcp-range=10.250.0.100,10.250.0.110,255.255.255.0,2h\n"
        f"dhcp-option=option:router,{SRV_IP}\n"
        "dhcp-option=option:dns-server,1.1.1.1\n"
        "dhcp-option=option:domain-name,lab.local\n"
        f"dhcp-leasefile={lease}\n"
        "log-dhcp\n"
        f"log-facility={log}\n",
        encoding="utf-8",
    )
    helper.write_text(HELPER.replace("__PARAMS__", str(params)), encoding="utf-8")
    os.chmod(helper, 0o755)

    dnsmasq = None
    try:
        print(f"Criando veth e namespace {NS}...")
        if not criar_veth():
            return 1

        print("Iniciando dnsmasq (somente DHCP)...")
        dnsmasq = subprocess.Popen(
            ["dnsmasq", f"--conf-file={conf}", "--keep-in-foreground"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        time.sleep(1)
        if dnsmasq.poll() is not None:
            print("dnsmasq nao iniciou:", dnsmasq.stdout.read() if dnsmasq.stdout else "")
            return 1

        print("Solicitando lease com udhcpc...")
        proc = subprocess.run(
            ["ip", "netns", "exec", NS, "udhcpc", "-i", VCLIENT, "-f", "-q", "-n",
             "-t", "5", "-T", "2", "-s", str(helper)],
            text=True, capture_output=True,
        )
        print(proc.stdout, end="")
        print(proc.stderr, end="")
        if proc.returncode != 0:
            print(f"udhcpc terminou com codigo {proc.returncode}")
            return 1
        time.sleep(1)

        print("\nEndereco configurado no cliente:")
        print(subprocess.run(["ip", "netns", "exec", NS, "ip", "-4", "-brief",
                              "address", "show", VCLIENT],
                             text=True, capture_output=True).stdout, end="")
        print("Rota do cliente:")
        print(subprocess.run(["ip", "netns", "exec", NS, "ip", "route", "show"],
                             text=True, capture_output=True).stdout, end="")
        print("Lease gravado pelo servidor:")
        print(lease.read_text(encoding="utf-8"), end="")
        print("Parametros entregues ao cliente:")
        print(params.read_text(encoding="utf-8"), end="")
        return 0
    finally:
        if dnsmasq is not None and dnsmasq.poll() is None:
            dnsmasq.terminate()
            try:
                dnsmasq.wait(timeout=5)
            except subprocess.TimeoutExpired:
                dnsmasq.kill()
        limpar()


if __name__ == "__main__":
    sys.exit(main())
