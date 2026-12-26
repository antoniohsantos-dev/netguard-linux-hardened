#!/usr/bin/env python3
import os
import time
import json
import socket
import subprocess

def detectar_interface():
    for iface in os.listdir('/sys/class/net'):
        if iface != 'lo':
            try:
                with open(f'/sys/class/net/{iface}/operstate') as f:
                    if f.read().strip() == 'up':
                        return iface
            except Exception:
                continue
    return None

def ler_metricas_interface(iface):
    base = f'/sys/class/net/{iface}/statistics'
    dados = {}
    metricas = ['rx_bytes', 'tx_bytes', 'rx_dropped', 'tx_dropped', 'rx_errors', 'tx_errors']
    for m in metricas:
        try:
            with open(f'{base}/{m}') as f:
                dados[m] = int(f.read().strip())
        except Exception:
            dados[m] = 0
    return dados

def verificar_dnscrypt():
    try:
        # Testa se o resolver local (127.0.0.1:53) esta aceitando conexoes
        with socket.create_connection(("127.0.0.1", 53), timeout=0.5):
            return "ATIVO (127.0.0.1:53 - Blindado)"
    except Exception:
        return "INATIVO OU PORTA ALTERADA"

def ler_conexoes_ativas():
    try:
        # Usa 'ss' (iproute2) que le via Netlink de forma segura
        res = subprocess.run(['ss', '-tun', 'state', 'established'], capture_output=True, text=True)
        linhas = res.stdout.strip().split('\n')[1:] # Ignora cabecalho
        remotos = []
        for l in linhas:
            partes = l.split()
            if len(partes) >= 5:
                remotos.append(partes[4]) # Endereco remoto (Peer Address:Port)
        return remotos
    except Exception:
        return []

def ler_contadores_nftables():
    try:
        resultado = subprocess.run(
            ['nft', '-j', 'list', 'counters'],
            capture_output=True, text=True, check=True
        )
        dados_json = json.loads(resultado.stdout)
        contadores = []
        for item in dados_json.get('nftables', []):
            if 'counter' in item:
                c = item['counter']
                contadores.append((c.get('name'), c.get('packets'), c.get('bytes')))
        return contadores
    except Exception:
        return None

def formatar_bytes(b):
    for unidade in ['B', 'KB', 'MB', 'GB']:
        if b < 1024:
            return f"{b:.2f} {unidade}"
        b /= 1024
    return f"{b:.2f} TB"

def monitorar():
    iface = detectar_interface()
    if not iface:
        print("[!] Nenhuma interface de rede ativa encontrada.")
        return

    anterior = ler_metricas_interface(iface)

    try:
        while True:
            time.sleep(1)
            atual = ler_metricas_interface(iface)

            rx_vel = atual['rx_bytes'] - anterior['rx_bytes']
            tx_vel = atual['tx_bytes'] - anterior['tx_bytes']
            erros_totais = atual['rx_errors'] + atual['tx_errors']
            drops_totais = atual['rx_dropped'] + atual['tx_dropped']

            print("\033[2J\033[H", end="", flush=True)

            print("=" * 68)
            print(f" NETGUARD v2.0 - ARCH HARDENED | Interface: {iface.upper()}")
            print("=" * 68)
            
            print(f"\n[ 1. DESEMPENHO E TRÁFEGO ]")
            print(f"  Download (RX): {formatar_bytes(rx_vel)}/s  (Sessão: {formatar_bytes(atual['rx_bytes'])})")
            print(f"  Upload   (TX): {formatar_bytes(tx_vel)}/s  (Sessão: {formatar_bytes(atual['tx_bytes'])})")

            print(f"\n[ 2. INTEGRIDADE E DNS ]")
            status_link = "SAUDÁVEL" if erros_totais == 0 else "ERRO DE HARDWARE"
            print(f"  Link Físico : {status_link} (Drops: {drops_totais} | Erros: {erros_totais})")
            print(f"  DNS Local   : {verificar_dnscrypt()}")

            print(f"\n[ 3. CONEXÕES ATIVAS (ESTABLISHED) ]")
            conexoes = ler_conexoes_ativas()
            print(f"  Total de Sockets Ativos: {len(conexoes)}")
            for peer in conexoes[:5]: # Mostra os 5 primeiros IPs remotos
                print(f"   -> Conectado a: {peer}")
            if len(conexoes) > 5:
                print(f"   ... e mais {len(conexoes) - 5} conexões.")

            print(f"\n[ 4. FIREWALL NFTABLES ]")
            contadores = ler_contadores_nftables()
            if contadores is None:
                print("  (Rode com 'sudo ./netguard.py' para ler contadores do firewall)")
            elif not contadores:
                print("  Firewall ativo, mas sem contadores nomeados no /etc/nftables.conf")
            else:
                for nome, pkts, bts in contadores:
                    print(f"  -> {nome}: {pkts} pacotes ({formatar_bytes(bts)})")

            print("\n" + "=" * 68)
            print(" Pressione Ctrl+C para encerrar.")
            anterior = atual

    except KeyboardInterrupt:
        print("\n[+] Monitoramento encerrado com segurança.")

if __name__ == '__main__':
    monitorar()
