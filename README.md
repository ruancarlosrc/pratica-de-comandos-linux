# Linux Fundamentals Lab

## Sobre este lab

Este repositório documenta minha prática contínua de fundamentos Linux aplicados ao contexto de SOC/Blue Team: comandos essenciais, análise de logs em `/var/log`, permissões de arquivos e gerenciamento de serviços via `systemctl`.

Diferente dos labs anteriores deste portfólio (foco em ferramenta específica — Wireshark, Splunk, pfSense), este é um lab de **base**: o tipo de comando que um analista usa todos os dias, antes de qualquer SIEM ou dashboard estar disponível. A motivação foi simples — terminal aberto, IOCs plantados manualmente, e a pergunta "o que eu consigo enxergar só com os comandos nativos do sistema?"

O estudo combina três fontes: prática direta na minha VM (Linux Mint), trilha estruturada no [Linux Journey](https://linuxjourney.com/) para preencher lacunas conceituais, e os labs anteriores deste portfólio que já usavam Linux como base (SSH Hardening, pfSense, Splunk).

**Importante sobre o tom deste README:** registrei os erros junto com os acertos. Alguns comandos não funcionaram de primeira — por incompatibilidade de log binário, erro de digitação, ou contexto de permissão errado. Documentei a causa e a correção porque isso reflete o processo real de aprendizado, e porque debugar o próprio comando é, na prática, a mesma habilidade que debugar um IOC.

---

## Ambiente

- **VM:** Linux Mint (kernel 6.14.0-37-generic), VirtualBox
- **Tipo de exercício:** reconhecimento manual de sistema, sem ferramentas de SIEM — apenas comandos nativos
- **IOCs plantados intencionalmente** para fins de prática de detecção:
  - Listener `nc` na porta 4444 (`0.0.0.0:4444`, LISTEN)
  - Cópia de `/bin/bash` em `/tmp/rootbash` com bit SUID
  - Crontab do `root` executando `/tmp/beacon.sh` a cada minuto

---

## Fase 1 — Reconhecimento do sistema

**Objetivo:** levantar identidade da máquina, usuários e histórico de boot/login antes de procurar qualquer coisa suspeita.

```bash
uname -a
hostname
uptime
who
last -n 20
cat /etc/passwd | grep -v nologin | grep -v false
cat /etc/group | grep sudo
awk -F: '($3 == 0)' /etc/passwd
```

### Resultado

Sistema identificado: `mint-VirtualBox`, kernel `6.14.0-37-generic`. O histórico de boot (`last -n 20`) mostrou múltiplos reboots, incluindo dois marcados como `crash` — isso por si só não é IOC (mais provável instabilidade da VM), mas é o tipo de linha que, em ambiente de produção real, eu cruzaria com horário de incidentes reportados.

A verificação de contas com UID 0 (`awk -F: '($3 == 0)' /etc/passwd`) retornou apenas `root` — resultado limpo. Esse comando é importante porque uma conta extra com UID 0 (não chamada "root") é uma das formas mais clássicas de esconder uma backdoor com privilégio total.

**Status: limpo.** Nenhuma conta anômala, nenhum UID 0 duplicado.

---

## Fase 2 — Rede e processos

**Objetivo:** identificar portas abertas, conexões ativas e processos anômalos (CPU/memória ou caminho de execução suspeito).

```bash
ss -tulpn
ss -tupn state established
ps aux --sort=-%cpu | head -15
ps aux --sort=-%mem | head -15
```

### Resultado — IOC confirmado

```
tcp   LISTEN   0   1   0.0.0.0:4444   0.0.0.0:*   users:(("nc",pid=2913,fd=3))
```

Esta linha sozinha tem os três elementos de um IOC de rede clássico:

- **Estado `LISTEN`** — processo esperando conexão entrante, não é tráfego em andamento
- **`0.0.0.0:4444`** — escuta em todas as interfaces, não só localhost; qualquer host na rede alcançaria essa porta
- **Processo `nc` (netcat)** — porta 4444 é a porta "padrão de exemplo" usada em praticamente todo tutorial de reverse/bind shell, o que a torna um sinal de alerta imediato mesmo sem outro contexto

Validação adicional que rodei para confirmar o achado:

```bash
ls -la /proc/2913/exe       # binário real por trás do PID
cat /proc/2913/cmdline      # linha de comando completa usada para iniciar
```

Os comandos `ps aux --sort=-%cpu` e `--sort=-%mem` não revelaram processos anômalos de consumo — só processos padrão de kernel (`kworker`, `rcu_tasks`, etc). Isso reforça que o ataque simulado aqui foi de **persistência e acesso**, não de **consumo de recursos** (ex: cryptominer) — duas categorias diferentes de IOC que valem comandos diferentes.

**Status: IOC confirmado — listener não autorizado na porta 4444.**

---

## Fase 3 — Análise de logs

**Objetivo:** buscar tentativas de força bruta, logins bem-sucedidos, e escalada de privilégio nos logs de autenticação e sistema.

```bash
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn | head -10
grep "Accepted" /var/log/auth.log | tail -20
grep -E "sudo|su\[" /var/log/auth.log | tail -20
grep CRON /var/log/syslog | tail -20
```

### O que deu errado (e por quê)

O primeiro comando retornou:

```
grep: /var/log/auth.log: arquivo binário coincide com o padrão
```

Isso aconteceu porque o Linux Mint moderno usa `journald` como backend principal de log, e o `/var/log/auth.log` tradicional pode existir em formato que o `grep` interpreta como binário (ou estar vazio/rotacionado de forma diferente do Ubuntu Server clássico que eu usei em labs anteriores). A correção é forçar o `grep` a tratar como texto, ou ir direto na fonte correta:

```bash
grep -a "Failed password" /var/log/auth.log    # força leitura como texto
journalctl _COMM=sshd | grep "Failed password" # alternativa via journald
```

No segundo comando de escalada de privilégio, colei o comando de um lugar externo e ele veio com um caractere de escape residual (`^[[200~`), que o bash não reconheceu, gerando erro de sintaxe. Correção: digitar o comando diretamente no terminal em vez de colar, ou usar `bracketed-paste` desabilitado.

```bash
# Versão com erro (resíduo de paste):
^[[200~grep -E "sudo|su\[" /var/log/auth.log | tail -20~

# Versão corrigida:
grep -E "sudo|su\[" /var/log/auth.log | tail -20
```

**Lição registrada:** comandos de IR muitas vezes assumem um layout de log que pode não bater 1:1 entre distribuições (Ubuntu Server vs. Linux Mint Desktop, por exemplo). Parte da habilidade de análise é diagnosticar *por que* o comando não retornou o esperado, antes de assumir que o sistema está limpo.

### Resultado — IOC confirmado via `/var/log/syslog`

```
2026-06-16T23:09:01 mint-VirtualBox CRON[4606]: (root) CMD (/tmp/beacon.sh)
2026-06-16T23:10:02 mint-VirtualBox CRON[4637]: (root) CMD (/tmp/beacon.sh)
2026-06-16T23:11:02 mint-VirtualBox CRON[4693]: (root) CMD (/tmp/beacon.sh)
```

Execução repetida a cada minuto, como `root`, de um script em `/tmp` — exatamente o padrão de **persistência via cron** (MITRE ATT&CK T1053.003). O nome genérico `beacon.sh` também é um sinal de alerta: scripts legítimos de sistema raramente têm nomes que descrevem comportamento de C2 (beacon = comunicação periódica com servidor de comando e controle).

**Status: IOC confirmado — persistência via cron em `/tmp/beacon.sh`.**

---

## Fase 4 — Persistência e integridade

**Objetivo:** localizar binários com SUID fora do padrão, arquivos executáveis em diretórios temporários, crontabs de todos os usuários, e serviços systemd criados ou modificados recentemente.

```bash
find / -perm -4000 -type f 2>/dev/null
find /tmp /var/tmp -type f -perm /111 2>/dev/null
crontab -l 2>/dev/null
cat /etc/cron.d/* 2>/dev/null
cat /etc/crontab
systemctl list-unit-files --type=service | grep enabled
systemctl list-units --failed
find /etc/systemd/system -newer /etc/systemd/system/ssh.service -type f 2>/dev/null
```

### Resultado — IOC confirmado: SUID em `/tmp`

```
/tmp/rootbash
```

Esse achado apareceu em **dois comandos diferentes**, o que reforça a confiança no resultado:

1. `find / -perm -4000` (busca por SUID) → listou `/tmp/rootbash` junto com os binários SUID legítimos do sistema (`/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/passwd`, etc.)
2. `find /tmp /var/tmp -perm /111` (busca por executáveis em diretórios temporários) → também listou `/tmp/rootbash`

Um binário com SUID criado em `/tmp` é um dos IOCs de escalada de privilégio mais diretos que existem: se for uma cópia do `bash` (como neste caso, plantado intencionalmente), qualquer usuário que o execute ganha um shell com o UID do dono do arquivo — se for `root`, é escalada completa e imediata.

```bash
ls -la /tmp/rootbash
# -rwsr-xr-x 1 root root ... /tmp/rootbash
#     ^ o 's' no lugar do 'x' do dono é o bit SUID
```

### Serviços — sem unit files suspeitos, mas com observações

```bash
find /etc/systemd/system -newer /etc/systemd/system/ssh.service -type f 2>/dev/null
```

Retornou vazio — nenhum unit file criado após o `ssh.service`, ou seja, sem indício de persistência via `systemd` neste sistema (diferente do cenário hipotético que discutimos antes, de um `sysupdate.service` malicioso).

A verificação de `systemctl list-units --failed` mostrou apenas `casper-md5check.service` com falha. Isso **não é um IOC** — é um serviço relacionado à verificação de integridade de ISO live do Linux Mint, que naturalmente falha em uma instalação já feita em disco (não está rodando a partir de mídia live). Vale registrar esse tipo de falso positivo: parte do trabalho de triagem é também saber descartar ruído de sistema sem perder tempo investigando o que já é esperado.

**Status: IOC confirmado — `/tmp/rootbash` com SUID. Sem persistência via systemd neste sistema.**

---

## Resumo dos achados

| Fase | IOC encontrado | MITRE ATT&CK | Status |
|---|---|---|---|
| 1 — Reconhecimento | Nenhum (contas e UID 0 limpos) | — | Limpo |
| 2 — Rede e processos | Listener `nc` em `0.0.0.0:4444` | T1571 (Non-Standard Port) | Confirmado |
| 3 — Logs | Cron executando `/tmp/beacon.sh` a cada minuto como root | T1053.003 (Cron) | Confirmado |
| 4 — Persistência | `/tmp/rootbash` com bit SUID | T1548.001 (Setuid/Setgid) | Confirmado |
| 4 — systemd | Nenhum unit file recente/suspeito | T1543.002 | Limpo |

---

## O que eu aprenderia de diferente numa próxima rodada

- Definir um **baseline** do sistema limpo antes de plantar os IOCs (ex: `systemctl list-unit-files | sort > baseline.txt`), para poder usar `diff` em vez de inspeção visual manual
- Testar os comandos de log primeiro num sistema limpo, pra já saber de antemão se o ambiente usa `journald` puro ou mantém `/var/log/auth.log` em texto — evita perder tempo durante a "fase de incidente" descobrindo isso
- Praticar digitação direta dos comandos no terminal da VM em vez de copiar/colar de fora, para evitar resíduos de caracteres de escape

---

## Referências de estudo

- [Linux Journey](https://linuxjourney.com/) — trilha de fundamentos (permissões, processos, gerenciamento de pacotes)
- MITRE ATT&CK — [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1548.001](https://attack.mitre.org/techniques/T1548/001/), [T1543.002](https://attack.mitre.org/techniques/T1543/002/)
- Labs anteriores deste portfólio que usam Linux como base: [SSH Hardening Lab](https://github.com/ruancarlosrc/ssh-hardening-lab)
