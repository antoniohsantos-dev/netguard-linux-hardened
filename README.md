# 🛡️ NetGuard — Monitor de Integridade e Tráfego para Linux Hardened

Ferramenta leve em Python desenvolvida para monitoramento em tempo real de integridade de link, conexões ativas, resolução DNS local (`dnscrypt-proxy`) e métricas do firewall (`nftables`) em ambientes Linux com foco em segurança (**Hardened Kernel**).

## 🎯 Objetivo do Projeto
Soluções tradicionais de monitoramento frequentemente dependem de `eBPF` não privilegiado ou captura em modo promíscuo (`libpcap`), recursos bloqueados por padrão em kernels endurecidos (`linux-hardened`). O **NetGuard** resolve esse desafio utilizando leituras passivas seguras via `/sys/class/net/`, Netlink (`ss`) e saída JSON nativa do `nftables`.

## ⚙️ Funcionalidades
- **Desempenho em Tempo Real:** Taxa de download/upload (RX/TX) por segundo e acumulado da sessão.
- **Integridade Física do Link:** Detecção imediata de pacotes descartados (*drops*) e erros de hardware/driver.
- **Verificação de DNS Blindado:** *Health-check* ativo garantindo que o túnel `dnscrypt-proxy` (`127.0.0.1:53`) está operacional.
- **Auditoria de Sockets:** Listagem de conexões TCP/UDP estabelecidas (`ESTABLISHED`).
- **Telemetria de Firewall:** Leitura direta dos contadores nomeados do `nftables` (pacotes permitidos vs. bloqueados em *blackhole*).
- **Confinamento:** Acompanha perfil restritivo de **AppArmor** seguindo o princípio do privilégio mínimo.

## 🚀 Como Usar

1. Clone o repositório:
   ```bash
   git clone https://github.com
   cd netguard-linux-hardened
   ```

2. Dê permissão de execução e inicie:
   ```bash
   chmod +x netguard.py
   sudo ./netguard.py
   ```

## 🔒 Configuração de Contadores no `nftables`
Para exibir os bloqueios no painel, declare contadores nomeados na sua tabela principal em `/etc/nftables.conf`:
```nft
counter trafego_entrada_ok { comment "Pacotes permitidos"; }
counter ataques_bloqueados { comment "Pacotes descartados pelo firewall"; }
```

## 👨‍💻 Autor
Desenvolvido como projeto prático de **Blue Team & Linux Hardening** durante transição de carreira de Eletroeletrônica e Equipamentos Médicos para Cibersegurança.
