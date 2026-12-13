"""Compara IPs observados nos traces do curl com os registros A/AAAA do DNS."""
import json
import sys

TRACES = "evidencias/traces_analisados.json"
DNS = "evidencias/dns_httpbin.json"
SAIDA = "evidencias/comparacao.json"


def main() -> int:
    with open(TRACES, encoding="utf-8") as f:
        traces = json.load(f)
    with open(DNS, encoding="utf-8") as f:
        dns = json.load(f)

    ip_trace = []
    for trace in traces:
        for t in trace["transactions"]:
            ip = t.get("remote_ip")
            if ip and ip not in ip_trace:
                ip_trace.append(ip)

    a = dns.get("A", [])
    aaaa = dns.get("AAAA", [])
    todos_dns = set(a) | set(aaaa)
    correspondentes = [ip for ip in ip_trace if ip in todos_dns]
    em_a = [ip for ip in ip_trace if ip in a]
    em_aaaa = [ip for ip in ip_trace if ip in aaaa]

    resultado = {
        "domain": dns.get("domain"),
        "trace_ips": ip_trace,
        "dns_A": a,
        "dns_AAAA": aaaa,
        "trace_ip_in_dns": correspondentes,
        "trace_ip_in_A": em_a,
        "trace_ip_in_AAAA": em_aaaa,
        "all_trace_ips_resolved": len(ip_trace) > 0 and len(correspondentes) == len(ip_trace),
    }
    with open(SAIDA, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)

    print("Dominio:", resultado["domain"])
    print("IPs usados pelo curl:", ", ".join(ip_trace) or "<nenhum>")
    print("A do DNS:", ", ".join(a) or "<nenhum>")
    print("AAAA do DNS:", ", ".join(aaaa) or "<nenhum>")
    print("IP(s) do trace presentes no DNS:", ", ".join(correspondentes) or "<nenhum>")
    print("  em A:", ", ".join(em_a) or "<nenhum>")
    print("  em AAAA:", ", ".join(em_aaaa) or "<nenhum>")
    print("Todos os IPs do trace foram resolvidos:", resultado["all_trace_ips_resolved"])
    print(f"\nJSON salvo em {SAIDA}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
