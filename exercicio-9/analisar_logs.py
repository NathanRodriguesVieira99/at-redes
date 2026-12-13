"""Le os logs JSONL do servidor HTTP e identifica acessos, metodos invalidos e anomalia."""
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

LOG = "evidencias/http_access.jsonl"
SAIDA = "evidencias/logs_analise.json"
METODOS_VALIDOS = {"GET", "POST", "PUT", "DELETE"}


def main() -> None:
    registros = []
    for linha in Path(LOG).read_text(encoding="utf-8").splitlines():
        try:
            registros.append(json.loads(linha))
        except json.JSONDecodeError:
            continue

    endpoints = Counter(r["endpoint"] for r in registros)
    metodos = Counter(r["method"] for r in registros)
    status = Counter(str(r["status"]) for r in registros)
    mais_acessado, mais_qtd = endpoints.most_common(1)[0] if endpoints else ("-", 0)

    invalidos = defaultdict(lambda: {"count": 0, "status": Counter()})
    for r in registros:
        if r["method"] not in METODOS_VALIDOS or r["status"] == 405:
            invalidos[r["method"]]["count"] += 1
            invalidos[r["method"]]["status"][r["status"]] += 1

    grupos = defaultdict(list)
    for r in registros:
        grupos[(r["client_ip"], r["endpoint"])].append(r["timestamp"])
    anomalias = []
    for (ip, endpoint), marcas in grupos.items():
        tempos = sorted(datetime.fromisoformat(t) for t in marcas)
        melhor = []
        for i, inicio in enumerate(tempos):
            janela = [t for t in tempos[i:] if (t - inicio).total_seconds() <= 5.0]
            if len(janela) > len(melhor):
                melhor = janela
        if len(melhor) >= 3:
            anomalias.append({
                "client_ip": ip,
                "endpoint": endpoint,
                "requisicoes_na_janela": len(melhor),
                "janela_s": 5.0,
                "primeira": melhor[0].isoformat(),
                "ultima": melhor[-1].isoformat(),
            })

    resultado = {
        "total_requisicoes": len(registros),
        "endpoint_counts": dict(endpoints),
        "endpoint_mais_acessado": {"endpoint": mais_acessado, "count": mais_qtd},
        "method_counts": dict(metodos),
        "status_counts": dict(status),
        "invalid_methods": {
            m: {"count": d["count"], "status": dict(d["status"])}
            for m, d in invalidos.items()
        },
        "anomaly_criterion": ">=3 requisicoes do mesmo IP ao mesmo endpoint em janela de 5 s",
        "anomalies": anomalias,
    }
    Path(SAIDA).write_text(json.dumps(resultado, indent=2, ensure_ascii=False), encoding="utf-8")

    print("Total de requisicoes:", len(registros))
    print("Endpoint mais acessado:", mais_acessado, f"({mais_qtd})")
    print("Contagem por endpoint:", dict(endpoints))
    print("Contagem por metodo:", dict(metodos))
    print("Contagem por status:", dict(status))
    print("Metodos invalidos:", json.dumps(resultado["invalid_methods"], ensure_ascii=False))
    print("Criterio de anomalia:", resultado["anomaly_criterion"])
    print("Anomalias detectadas:", json.dumps(anomalias, indent=2, ensure_ascii=False))
    print(f"JSON salvo em {SAIDA}")


if __name__ == "__main__":
    main()
