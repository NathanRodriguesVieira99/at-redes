# Exercício 2 — Alteração controlada de rotas

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Estado inicial

O script registrou a tabela por meio de `ip route`:

- Rota default: `default via 172.17.0.1 dev eth0`;
- Interface: `eth0`;
- Gateway: `172.17.0.1`;
- Rota específica: `172.17.0.0/16 dev eth0 proto kernel scope link src 172.17.0.3`.

Antes da alteração, `ip route get 203.0.113.10` mostrou encaminhamento por `172.17.0.1 dev eth0`.

## Alteração

Foi adicionada apenas a rota documentada e restrita:

```text
203.0.113.0/24 dev lo scope link metric 4242
```

Comando executado:

```text
ip route add 203.0.113.0/24 dev lo metric 4242
```

Depois da alteração, `ip route get 203.0.113.10` passou a usar `dev lo` com destino local.

## Rollback

A rota foi removida com `ip route del 203.0.113.0/24`. A tabela final ficou igual ao estado inicial, contendo a rota default e a rede `172.17.0.0/16`, e o encaminhamento de `203.0.113.10` voltou ao gateway `172.17.0.1`.

A restrição ao prefixo `203.0.113.0/24`, a métrica alta e a interface de loopback limitaram o efeito da alteração. O rollback removeu integralmente a rota adicionada e foi comprovado por comparação da tabela final.
