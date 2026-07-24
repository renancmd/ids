#!/usr/bin/env python3
import argparse
import sys
import time
import logging
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, ICMP
except ImportError:
    print("[ERRO] Scapy não está instalado. Instale com: pip install scapy")
    sys.exit(1)

def configurar_logger(arquivo_log):
    logger = logging.getLogger("IDS")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formato = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s",
                                 datefmt="%Y-%m-%d %H:%M:%S")

    handler_arquivo = logging.FileHandler(arquivo_log)
    handler_arquivo.setFormatter(formato)
    logger.addHandler(handler_arquivo)

    handler_console = logging.StreamHandler(sys.stdout)
    handler_console.setFormatter(formato)
    logger.addHandler(handler_console)

    return logger


class JanelaDeslizante:
    def __init__(self, janela_segundos):
        self.janela_segundos = janela_segundos
        self.eventos = defaultdict(deque)  # chave -> timestamps

    def registrar(self, chave, timestamp=None):
        timestamp = timestamp or time.time()
        fila = self.eventos[chave]
        fila.append(timestamp)
        self._limpar(chave, timestamp)
        return len(fila)

    def _limpar(self, chave, agora):
        fila = self.eventos[chave]
        limite = agora - self.janela_segundos
        while fila and fila[0] < limite:
            fila.popleft()

    def contagem(self, chave):
        return len(self.eventos.get(chave, []))


class ConjuntoDeslizante:
    def __init__(self, janela_segundos):
        self.janela_segundos = janela_segundos
        self.eventos = defaultdict(deque)  # chave -> deque[(timestamp, valor)]

    def registrar(self, chave, valor, timestamp=None):
        timestamp = timestamp or time.time()
        fila = self.eventos[chave]
        fila.append((timestamp, valor))
        self._limpar(chave, timestamp)
        return {v for _, v in fila}

    def _limpar(self, chave, agora):
        fila = self.eventos[chave]
        limite = agora - self.janela_segundos
        while fila and fila[0][0] < limite:
            fila.popleft()


class IDS:
    def __init__(self, args, logger):
        self.args = args
        self.logger = logger
        self.whitelist = set(args.whitelist.split(",")) if args.whitelist else set()

        # Estruturas de detecção
        self.portas_por_origem = ConjuntoDeslizante(args.janela)
        self.syn_por_origem = JanelaDeslizante(args.janela)
        self.icmp_por_origem = JanelaDeslizante(args.janela)

        # Cooldown de alertas: evita spammar o mesmo alerta repetidamente
        self.ultimo_alerta = {}
        self.cooldown = args.cooldown

        # Estatísticas gerais para o resumo final
        self.total_pacotes = 0
        self.total_alertas = 0

    def na_whitelist(self, ip):
        return ip in self.whitelist

    def pode_alertar(self, chave):
        agora = time.time()
        ultima_vez = self.ultimo_alerta.get(chave, 0)
        if agora - ultima_vez >= self.cooldown:
            self.ultimo_alerta[chave] = agora
            return True
        return False

    def alertar(self, categoria, ip_origem, detalhes):
        chave = f"{categoria}:{ip_origem}"
        if not self.pode_alertar(chave):
            return
        self.total_alertas += 1
        self.logger.warning(f"[{categoria}] Origem: {ip_origem} | {detalhes}")

    def processar_pacote(self, pacote):
        if IP not in pacote:
            return

        self.total_pacotes += 1
        ip_origem = pacote[IP].src
        ip_destino = pacote[IP].dst

        if self.na_whitelist(ip_origem):
            return

        if TCP in pacote:
            self._checar_port_scan(pacote, ip_origem)
            self._checar_syn_flood(pacote, ip_origem)

        if ICMP in pacote:
            self._checar_icmp_flood(pacote, ip_origem)

    def _checar_port_scan(self, pacote, ip_origem):
        porta_destino = pacote[TCP].dport
        portas_vistas = self.portas_por_origem.registrar(ip_origem, porta_destino)

        if len(portas_vistas) >= self.args.limite_portas:
            self.alertar(
                "PORT SCAN",
                ip_origem,
                f"{len(portas_vistas)} portas distintas tentadas em {self.args.janela}s "
                f"(limite: {self.args.limite_portas})"
            )

    def _checar_syn_flood(self, pacote, ip_origem):
        flags = pacote[TCP].flags
        # 'S' = SYN ligado e 'A' (ACK) desligado -> tentativa de nova conexão
        if flags == "S":
            contagem = self.syn_por_origem.registrar(ip_origem)
            if contagem >= self.args.limite_syn:
                self.alertar(
                    "SYN FLOOD",
                    ip_origem,
                    f"{contagem} pacotes SYN em {self.args.janela}s "
                    f"(limite: {self.args.limite_syn})"
                )

    def _checar_icmp_flood(self, pacote, ip_origem):
        # tipo 8 = echo request (ping)
        if pacote[ICMP].type == 8:
            contagem = self.icmp_por_origem.registrar(ip_origem)
            if contagem >= self.args.limite_icmp:
                self.alertar(
                    "ICMP FLOOD",
                    ip_origem,
                    f"{contagem} pings em {self.args.janela}s "
                    f"(limite: {self.args.limite_icmp})"
                )

    def resumo(self):
        self.logger.info(
            f"Resumo: {self.total_pacotes} pacotes analisados, "
            f"{self.total_alertas} alerta(s) gerado(s)."
        )


def main():
    parser = argparse.ArgumentParser(
        description="IDS Básico - detecção de port scan, SYN flood e ICMP flood"
    )
    parser.add_argument("-i", "--interface", default=None,
                         help="Interface de rede a monitorar (ex: eth0, wlan0). "
                              "Se omitido, o scapy escolhe automaticamente.")
    parser.add_argument("--janela", type=int, default=10,
                         help="Janela de tempo em segundos para contagem de eventos (padrão: 10)")
    parser.add_argument("--limite-portas", type=int, default=15,
                         help="Nº de portas distintas por IP para disparar alerta de port scan (padrão: 15)")
    parser.add_argument("--limite-syn", type=int, default=50,
                         help="Nº de pacotes SYN por IP para disparar alerta de SYN flood (padrão: 50)")
    parser.add_argument("--limite-icmp", type=int, default=50,
                         help="Nº de pings por IP para disparar alerta de ICMP flood (padrão: 50)")
    parser.add_argument("--cooldown", type=int, default=30,
                         help="Segundos de espera antes de repetir o mesmo alerta (padrão: 30)")
    parser.add_argument("--whitelist", default="",
                         help="IPs a ignorar, separados por vírgula (ex: 192.168.1.1,8.8.8.8)")
    parser.add_argument("--log-file", default="ids_alerts.log",
                         help="Arquivo onde os alertas serão salvos (padrão: ids_alerts.log)")

    args = parser.parse_args()
    logger = configurar_logger(args.log_file)

    ids = IDS(args, logger)

    logger.info("=" * 60)
    logger.info("IDS iniciado. Monitorando tráfego...")
    logger.info(f"Interface: {args.interface or 'automática'} | Janela: {args.janela}s | "
                f"Limites -> portas: {args.limite_portas}, SYN: {args.limite_syn}, ICMP: {args.limite_icmp}")
    logger.info("Pressione Ctrl+C para parar.")
    logger.info("=" * 60)

    try:
        sniff(
            iface=args.interface,
            prn=ids.processar_pacote,
            store=False,
            filter="tcp or icmp",  # filtro BPF: só nos interessa TCP e ICMP
        )
    except PermissionError:
        logger.error("Permissão negada. Rode este script como root/administrador.")
        sys.exit(1)
    except KeyboardInterrupt:
        pass
    finally:
        ids.resumo()
        logger.info("IDS finalizado.")


if __name__ == "__main__":
    main()
