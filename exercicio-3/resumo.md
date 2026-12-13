# Exercício 3 — Identidade operacional do host

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Hostname

Hostname antes: `4840909ebcae`.

O hostname foi alterado temporariamente para `lab-temporario`. Neste estado, `hostname -f` falhou porque o novo nome ainda não estava definido em `/etc/hosts`. A alteração foi revertida para `4840909ebcae`, e `hostname -f` voltou a responder.

## `/etc/hosts`

Foi inserido temporariamente o override:

```text
203.0.113.77 exercicio3.local
```

O comando `getent hosts exercicio3.local` resolveu o nome para `203.0.113.77`. O arquivo foi restaurado ao estado original e o nome deixou de resolver.

## DHCP

O host principal não possui lease DHCP: `eth0` recebeu `172.17.0.3/16` pela configuração estática do Docker e não havia processo `dhclient`. O `resolv.conf` continha `nameserver 192.168.65.7`.

Em um network namespace criado pelo laboratório:

- IP recebido: `10.250.0.106/24`;
- máscara: `255.255.255.0`;
- gateway: `10.250.0.1`;
- DNS: `1.1.1.1`;
- lease: `7200` segundos;
- servidor DHCP: `10.250.0.1`;
- domínio: `lab.local`.

Sem gateway, o host não alcança redes externas. Sem DNS, a resolução por nome fica indisponível mesmo que a conectividade IP continue.
