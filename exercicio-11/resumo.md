# Exercício 11 — Inventário de portas e serviços

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Varredura

Foi executado `python-nmap` contra somente `127.0.0.1`, nas portas `1-10000`.

Comando:

```text
nmap -oX - -p 1-10000 -sT -sV --version-light -T4 127.0.0.1
```

Portas abertas:

| Porta | Estado | Serviço |
|---|---|---|
| 22/tcp | open | OpenSSH 9.6p1 |
| 9011/tcp | open | SimpleHTTPServer 0.6 |

## Correlação interna

- Porta 22: `ss` mostrou `0.0.0.0:22` e `[::]:22`, processo `sshd`, PID 6162;
- Porta 9011: `ss` mostrou `0.0.0.0:9011`, processo `python3`, PID 6418.

Artefatos:

- [inventário JSON](./evidencias/inventario.json);
- [saída interna ss](./evidencias/ss_listen.txt);
- [saída interna lsof](./evidencias/lsof_listen.txt);
- [resultado Nmap XML](./evidencias/nmap.xml);
- [resultado Nmap CSV](./evidencias/nmap.csv).

## Exposição inadequada

A porta 9011 foi exposta em todas as interfaces pelo servidor HTTP Python, sem autenticação ou TLS e com possível listagem de diretório.

Mitigação registrada:

1. restringir o bind a `127.0.0.1`;
2. bloquear a porta 9011 para origens não autorizadas;
3. usar proxy reverso com TLS e autenticação somente se acesso remoto for necessário.
