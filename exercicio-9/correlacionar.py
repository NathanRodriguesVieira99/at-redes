"""Compara logs do servidor com as requisicoes/respostas observadas no pcap."""
import json
from pathlib import Path

logs = json.loads(Path("evidencias/logs_analise.json").read_text(encoding="utf-8"))
trafego = json.loads(Path("evidencias/trafego_analisado.json").read_text(encoding="utf-8"))

# Reconstroi contagens method+path a partir dos requests do pcap.
pares_pcap = {}
for r in trafego["requests"]:
    chave = f"{r['method']} {r['path']}"
    pares_pcap[chave] = pares_pcap.get(chave, 0) + 1

# O log nao guarda method+path agregado; reconstruimos a partir do JSONL.
pares_log = {}
for linha in Path("evidencias/http_access.jsonl").read_text(encoding="utf-8").splitlines():
    r = json.loads(linha)
    chave = f"{r['method']} {r['endpoint']}"
    pares_log[chave] = pares_log.get(chave, 0) + 1

total_ok = logs["total_requisicoes"] == trafego["total_requisicoes"]
status_ok = logs["status_counts"] == trafego["status_counts"]
pares_ok = pares_log == pares_pcap

resultado = {
    "log_total": logs["total_requisicoes"],
    "pcap_total": trafego["total_requisicoes"],
    "total_coincide": total_ok,
    "log_status_counts": logs["status_counts"],
    "pcap_status_counts": trafego["status_counts"],
    "status_coincide": status_ok,
    "log_method_path_counts": pares_log,
    "pcap_method_path_counts": pares_pcap,
    "method_path_coincide": pares_ok,
    "coerente": total_ok and status_ok and pares_ok,
}
Path("evidencias/correlacao_final.json").write_text(
    json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8"
)
print(json.dumps(resultado, indent=2, ensure_ascii=False))
print("\nCOERENTE:", resultado["coerente"])
