# Exercício 1 — Runbook de conectividade

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Evidências executadas

| Verificação | Comando Linux | Evidência observada | Resultado |
|---|---|---|---|
| IPv4 | `ip -4 -brief address show scope global` | `eth0@if14 UP 172.17.0.3/16` | Passou |
| IPv6 | `ip -6 -brief address show` | `lo UNKNOWN ::1/128`; nenhum endereço IPv6 global | Passou no loopback; sem IPv6 global |
| IPv4 externo | `ping -4 -c 3 -W 2 1.1.1.1` | 3 transmitidos, 3 recebidos, 0% de perda | Passou |
| IPv6 loopback | `ping -6 -c 2 -W 2 ::1` | 2 transmitidos, 2 recebidos | Passou |
| IPv6 externo | `ping -6 -c 2 -W 2 2606:4700:4700::1111` | `Network is unreachable` | Falhou por ausência de rota no ambiente |
| Rota default IPv4 | `ip -4 route show default` | `default via 172.17.0.1 dev eth0` | Passou |
| Rota default IPv6 | `ip -6 route show default` | Nenhuma rota | Falhou por ausência de rota |
| DNS IPv4 | `getent ahostsv4 example.com` | `172.66.147.243` e `104.20.23.154` | Passou |
| DNS IPv6 | `dig +short @1.1.1.1 AAAA example.com` | `2606:4700:10::ac42:93f3` e `2606:4700:10::6814:179a` | Passou |
| Hostname | `hostname`; `hostname -f`; `getent hosts 4840909ebcae` | Hostname `4840909ebcae` resolvido para `172.17.0.3` | Passou |
| Portas IPv4 | `ss -4 -ltnp` | SSH em `0.0.0.0:22`, processo `sshd`, PID 6092 | Passou |
| Portas IPv6 | `ss -6 -ltnp` | SSH em `[::]:22`, processo `sshd`, PID 6092 | Passou |

Resumo do runbook: 10 verificações passaram, 3 receberam aviso por ausência de IPv6 externo/global.

## Interpretação

O contêiner tem conectividade IPv4, rota default IPv4, resolução DNS e hostname local. O IPv6 existe somente no loopback; não há endereço global nem rota default externa. O serviço SSH está exposto em IPv4 e IPv6 pela porta 22.
