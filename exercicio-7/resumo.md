# Exercício 7 — TCP com framing e análise de tráfego

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Implementação

Cliente e servidor usaram `socket` com prefixo de tamanho de 4 bytes em formato big-endian. O servidor aceitou duas mensagens na primeira conexão e um frame inconsistente na segunda.

## Evidência no servidor e no PCAP

Na primeira conexão:

- `msg-1`: declarado 42, recebido 42;
- `msg-2`: declarado 41, recebido 41;
- servidor registrou dois frames válidos.

Na segunda conexão:

- tamanho declarado: 20;
- bytes realmente recebidos: 7;
- servidor respondeu com erro estruturado;
- o PCAP confirmou declarado 20 e recebido 7.

Artefato: [análise do tráfego](./evidencias/analise.json).

A correlação informou 2 frames válidos no servidor e 2 no PCAP, além de 1 erro de tamanho no servidor e 1 inconsistência correspondente no PCAP.
