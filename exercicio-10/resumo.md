# Exercício 10 — Captura e análise de pacotes

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Captura

O programa usou Scapy na interface `lo`, com filtro `udp port 53 or tcp port 9010` e duração configurada de 12 segundos.

Resultados:

- 160 pacotes brutos;
- 75 pacotes únicos após deduplicação;
- 7198 bytes;
- 22 pacotes UDP;
- 53 pacotes TCP;
- janela útil observada: 0,302 s.

Artefatos:

- [captura bruta](./evidencias/captura_bruta.pcap);
- [captura deduplicada](./evidencias/captura.pcap);
- [resultado da análise](./evidencias/analise.json).

## Pares e padrões

O principal par foi `127.0.0.1 -> 127.0.0.1`, TCP porta 9010, com 28 pacotes.

Consultas repetidas observadas:

- `example.com`: 9 consultas em 0,183 s;
- `httpbin.org`: 3 consultas em 0,037 s;
- `/`: 5 requisições HTTP.

Anomalia definida pelo exercício: pelo menos 5 consultas DNS do mesmo IP para o mesmo nome dentro da captura. O resultado marcou `127.0.0.1 -> example.com` com 9 consultas como anômalo.
