# Exercício 8 — UDP com confirmação

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker.

## Cenário de retransmissão

O servidor descartou deliberadamente a primeira cópia de `msg-2`.

- `msg-1`: enviada na tentativa 1, confirmada pelo ACK na tentativa 1;
- `msg-2`: primeira cópia recebida e descartada pelo servidor;
- cliente aguardou 1,003 s e registrou timeout;
- cliente retransmitiu `msg-2` na tentativa 2;
- servidor enviou ACK na tentativa 2;
- cliente recebeu ACK válido na tentativa 2 em 0,002 s;
- `msg-3`: enviada e confirmada na tentativa 1.

Artefatos:

- [log do cliente](./evidencias/cliente.log);
- [log do servidor](./evidencias/servidor.log).
