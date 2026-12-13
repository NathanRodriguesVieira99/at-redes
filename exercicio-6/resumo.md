# Exercício 6 — Serviço SSH

> Ambiente de execução: Ubuntu 24.04 em contêiner Docker privilegiado.

## Estado e conexão

O serviço SSH estava ativo. `ss` mostrou a porta 22 em `0.0.0.0:22` e `[::]:22`, associada ao processo `sshd`, PID 3080.

Uma conexão controlada por chave foi executada em `root@172.17.0.2` e retornou:

```text
e22585895b8a
root
2026-12-12T14:13:48+00:00
portas 22 em escuta em IPv4 e IPv6
```

## Alteração segura

O arquivo `/etc/ssh/sshd_config` teve backup em [sshd_config.bak](./evidencias/sshd_config.bak).

Alterações aplicadas:

- `LoginGraceTime 2m` → `30`;
- `MaxAuthTries 6` → `3`.

Antes da alteração:

```text
logingracetime 120
maxauthtries 6
permitrootlogin without-password
```

Depois da alteração:

```text
logingracetime 30
maxauthtries 3
permitrootlogin without-password
```

`sshd -t` validou a configuração antes e depois do reload. Uma nova conexão confirmou `SSH_OK_APOS_RELOAD`.

## Rollback

O arquivo foi restaurado a partir do backup, validado novamente com `sshd -t` e recarregado. Os valores efetivos voltaram para `120` e `6`. Uma nova conexão confirmou `SSH_OK_APOS_ROLLBACK`, e o serviço permaneceu ativo na porta 22.
