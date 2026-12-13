# Exercício 9 — Servidor HTTP instrumentado

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker.

## Evidência

Foram registradas 17 requisições.

- Endpoint mais acessado: `/health`, 9 acessos;
- Métodos inválidos: `PATCH` e `FOO`, ambos com status `405`;
- Status observados: `200` (11), `201` (1), `204` (1), `405` (2), `404` (1) e `400` (1).

Critério de anomalia definido: pelo menos 3 requisições do mesmo IP ao mesmo endpoint em uma janela de 5 segundos.

Anomalias encontradas:

- `127.0.0.1` fez 9 acessos a `/health` em 5 segundos;
- `127.0.0.1` fez 3 acessos a `/items/1` em 5 segundos.

## Coerência

Os logs e o PCAP mostraram ambos 17 requisições. Os contadores de status foram iguais e os pares método/caminho foram iguais.

Artefatos:

- [análise dos logs](./evidencias/logs_analise.json);
- [análise do tráfego](./evidencias/trafego_analisado.json);
- [correlação](./evidencias/correlacao_final.json);
- [PCAP HTTP](./evidencias/http.pcap).
