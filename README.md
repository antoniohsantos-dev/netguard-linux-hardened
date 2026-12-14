# 🛡️ NetGuard Linux Hardened

Ferramenta de segurança e *hardening* para ambientes Linux (Arch Linux), projetada para gerenciar regras restritivas de firewall com **nftables** e isolamento de processos via **AppArmor**.

## 🚀 Recursos Principais
* **Integração com `nftables`:** Bloqueio e controle rigoroso de tráfego de rede.
* **Perfil `AppArmor`:** Confinamento e controle de acesso obrigatório (MAC) para reduzir a superfície de ataque.
* **Foco em Hardening:** Arquitetura pensada para sistemas com políticas de segurança restritivas.

## 📋 Pré-requisitos
* Distribuição Linux (testado em Arch Linux)
* `python` (Python 3)
* `nftables` ativo
* `apparmor` configurado no kernel

## ⚙️ Como usar

1. **Clone o repositório:**
   ```bash
   git clone https://github.com
   cd netguard-linux-hardened
   ```

2. **Carregue o perfil do AppArmor (se aplicável):**
   ```bash
   sudo apparmor_parser -r apparmor/*
   ```

3. **Execute o NetGuard:**
   ```bash
   sudo python3 netguard.py
   ```

## 👤 Autor
Desenvolvido por **Antonio H. Santos** — [@antoniohsantos-dev](https://github.com)
