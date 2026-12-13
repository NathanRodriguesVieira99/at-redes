# Exercício 12 — Agente local de diagnóstico

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Serviço

O agente ficou disponível em `127.0.0.1:9012` e recebeu requisições JSON por TCP.

## Requisição válida

A consulta solicitou o diagnóstico de `example.com`, varredura limitada das portas 22 e 9012 em `127.0.0.1` e captura de 3 segundos.

Relatório recebido:

- hostname: `4840909ebcae`;
- IPv4: `127.0.0.1/8` em `lo` e `172.17.0.3/16` em `eth0@if14`;
- IPv6: `::1/128` em `lo`;
- rota default IPv4: `default via 172.17.0.1 dev eth0`;
- porta 22: `sshd`, PID 6092;
- porta 9012: `python3`, PID 6210;
- testes TCP: porta 22 aberta em IPv4/IPv6 e porta 9012 aberta somente em IPv4;
- DNS A: `172.66.147.243` e `104.20.23.154`;
- DNS AAAA: `2606:4700:10::6814:179a` e `2606:4700:10::ac42:93f3`;
- varredura: porta 22 aberta e porta 9012 aberta;
- captura Scapy: 66 pacotes brutos, 29 únicos, PCAP salvo.

Artefato: [relatorio_valido.json](./evidencias/relatorio_valido.json).

## Entradas inválidas

- Alvo `8.8.8.8`: `scope_denied`;
- ação `executar_comando`: `invalid_action`;
- `capture_seconds: 99`: `invalid_capture_seconds`.

Artefatos:

- [resposta inválida de escopo](./evidencias/resposta_invalida_escopo.json);
- [resposta inválida de ação](./evidencias/resposta_invalida_action.json);
- [resposta inválida de tempo](./evidencias/resposta_invalida_tempo.json).

## Timeout

Foi enviada uma requisição JSON incompleta, sem newline, ao agente na porta 9013. A resposta chegou em `3,007 s` com:

```json
{"status":"erro","codigo":"timeout","mensagem":"tempo esgotado ao ler a requisicao"}
```

Artefato: [resposta_timeout.json](./evidencias/resposta_timeout.json).

Nenhuma conexão TCP permaneceu estabelecida após o encerramento dos testes.
