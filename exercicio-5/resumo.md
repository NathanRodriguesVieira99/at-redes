# Exercício 5 — Trace HTTP e resolução DNS

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker.

## Traces HTTP

O domínio utilizado foi `httpbin.org`.

- Trace sem seguir redirecionamento: primeira resposta `302 Found`, com `Location: /get`.
- Trace seguindo redirecionamento: resposta intermediária `302 Found` e resposta final `200 OK` para `/get`.
- Método extraído: `GET`.
- IP remoto observado nos dois traces: `44.209.237.184:443`.

Artefatos:

- [trace sem redirect](./evidencias/trace_sem_redirect.txt);
- [trace com redirect](./evidencias/trace_com_redirect.txt);
- [traces analisados](./evidencias/traces_analisados.json);
- [comparação DNS x curl](./evidencias/comparacao.json).

## DNS

Registros obtidos com `dnspython` no servidor `1.1.1.1`:

- A: `44.209.237.184`, `3.221.253.123`, `54.172.45.38`;
- AAAA: `2600:1f18:2da1:d402:54c2:29a8:4a48:2547`, `2600:1f18:2da1:d401:3bc4:1b7d:6e3d:8acb`, `2600:1f18:2da1:d400:5c03:f07e:e0be:7edd`.

O IP efetivamente utilizado pelo `curl`, `44.209.237.184`, está presente nos registros A. Os registros AAAA não foram utilizados na conexão HTTP observada.
