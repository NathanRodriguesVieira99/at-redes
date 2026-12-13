# Exercício 4 — Inspeção manual de serviço TCP

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker.

## Serviço testado

O script iniciou um serviço TCP em `127.0.0.1:9004`.

Artefatos:

- saída da sessão Telnet: [telnet_sessao.txt](./evidencias/telnet_sessao.txt);
- log do servidor: [servidor.log](./evidencias/servidor.log).

## Sessão Telnet

A conexão foi estabelecida. Foram enviados:

```text
PING-EXERCICIO-4
SAIR
```

As respostas observadas foram:

```text
ECO: PING-EXERCICIO-4
ATE LOGO
```

## Correlacionamento

O log registrou a aceitação da conexão do cliente `127.0.0.1:41590`, o recebimento de `PING-EXERCICIO-4`, a resposta `ECO: PING-EXERCICIO-4`, o recebimento de `SAIR` e o encerramento da conexão. O estado observado corresponde à porta 9004 utilizada pelo serviço local.
