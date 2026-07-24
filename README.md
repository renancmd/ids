# IDS Básico (Intrusion Detection System)

Sistema de detecção de intrusão que captura tráfego de rede em tempo real
e gera alertas ao identificar padrões associados a port scans, SYN flood
(DDoS) e ICMP flood (ping flood).

## O que é um IDS (e o que NÃO é)

Um **IDS** monitora tráfego e **alerta** sobre atividade suspeita — ele não
bloqueia nada. Isso é papel de um **IPS** (Intrusion *Prevention* System) ou
de um firewall configurado para agir sobre os alertas. Ferramentas reais de
mercado nessa categoria: **Snort**, **Suricata**, **Zeek**.

## Como este IDS detecta ataques

A técnica usada aqui é **detecção baseada em taxa dentro de uma janela de
tempo deslizante (sliding window)** — o mesmo princípio usado por soluções
comerciais de rate-limiting e anti-DDoS.

| Detecção | Como funciona | Sinal de quê |
|---|---|---|
| **Port Scan** | Conta quantas portas *distintas* um mesmo IP tentou acessar dentro da janela de tempo | Reconhecimento (recon) com Nmap, nosso `port_scanner.py`, etc. |
| **SYN Flood** | Conta pacotes TCP com flag `SYN` (sem `ACK`) por IP de origem | Tentativa de esgotar a tabela de conexões do alvo (DoS) |
| **ICMP Flood** | Conta pacotes ICMP echo request (ping) por IP de origem | Ping flood, uma forma simples de DoS volumétrico |

## Requisitos

```bash
pip install scapy
```

Captura de pacotes brutos exige privilégios elevados:
- **Linux/macOS**: rode com `sudo`
- **Windows**: instale o [Npcap](https://npcap.com) e rode o terminal como Administrador

## Como usar

```bash
# Uso básico (usa a interface de rede padrão)
sudo python3 ids.py

# Especificando a interface e afrouxando os limites para testar mais fácil
sudo python3 ids.py -i eth0 --limite-portas 5 --limite-syn 10

# Ignorando IPs confiáveis (ex: seu próprio roteador)
sudo python3 ids.py --whitelist 192.168.1.1,192.168.1.254
```

### Argumentos

| Argumento | Descrição | Padrão |
|---|---|---|
| `-i`, `--interface` | Interface de rede a monitorar | automática |
| `--janela` | Janela de tempo (segundos) para contagem de eventos | `10` |
| `--limite-portas` | Portas distintas por IP para alertar port scan | `15` |
| `--limite-syn` | Pacotes SYN por IP para alertar SYN flood | `50` |
| `--limite-icmp` | Pings por IP para alertar ICMP flood | `50` |
| `--cooldown` | Segundos até repetir o mesmo alerta | `30` |
| `--whitelist` | IPs a ignorar (separados por vírgula) | nenhum |
| `--log-file` | Arquivo de log dos alertas | `ids_alerts.log` |

## Como testar

O jeito mais fácil de ver o IDS funcionando é combinar com o projeto do
**port scanner**:

```bash
# Terminal 1: inicie o IDS monitorando localhost
sudo python3 ids.py -i lo --limite-portas 5 --janela 5

# Terminal 2: rode o port scanner contra a mesma máquina
python3 port_scanner.py 127.0.0.1 -p 1-100
```

## Limitações

- **Detecção por limiar fixo**: um atacante que vai devagar (scan lento,
  "low and slow") passa despercebido. IDS reais usam janelas adaptativas
  e machine learning para isso.
- **Sem correlação de eventos**: cada alerta é isolado; não agrupa uma
  cadeia de ataque (recon -> exploração -> exfiltração).
- **Sem deep packet inspection**: não analisa o conteúdo/payload dos
  pacotes, só metadados (IP, porta, flags).
- **Falsos positivos**: uma rede com muitos clientes atrás de NAT (mesmo
  IP público) pode gerar alertas de port scan legítimos por engano.

## ⚠️ Aviso legal e ético

Só monitore redes e tráfego que você tem autorização explícita para
observar (sua própria rede doméstica, um laboratório virtual, ou um
ambiente de trabalho com permissão). Capturar tráfego de terceiros sem
autorização pode configurar crime, dependendo da legislação local.
