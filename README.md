# Network Discover (nmap-lite advanced)

Ferramenta em **Bash + Python 3 (stdlib)** para descoberta de hosts, varredura de portas **TCP e UDP**, e detecção de **serviços/versões/banners** em IPv4 e IPv6, sem depender do `nmap`.

## Recursos

- **IPv4 e IPv6**: IP único, base `/24` (`10.200.171`), CIDR (`10.200.171.0/24`, `2001:db8::/120`), intervalo (`10.200.171.1-50`) e hostnames.
- **Descoberta robusta de hosts**:
  - ARP/NDP local (`ip neigh` / `/proc/net/arp`)
  - ICMPv4 e ICMPv6 (`ping`)
  - Sondas TCP amplas (considera `open` e `RST/ECONNREFUSED` como host vivo)
  - Sondas UDP (resposta ou ICMP port unreachable)
  - Opção `-Pn / --all-targets` para escanear todos os IPs diretamente
- **Scan TCP completo** (`1–65535` por padrão, ou `top`/customizado via `-p`).
- **Scan UDP** com sondas específicas por protocolo (DNS, SNMP, NTP, NetBIOS, SSDP, mDNS, ISAKMP, TFTP, SIP, Memcached) e detecção de `closed` via `ECONNREFUSED`/ICMP.
- **Detecção de serviço/versão/banner**:
  - HTTP/HTTPS (status, `Server`, `X-Powered-By`, `WWW-Authenticate`, `<title>`)
  - TLS (versão, cipher, CN do certificado, emissor)
  - SSH, FTP, SMTP, POP3, IMAP
  - LDAP/LDAPS (bind anônimo + RootDSE: `dnsHostName`, `defaultNamingContext`, `rootDomainNamingContext`)
  - SMB2/SMB3 (dialeto negociado), RDP (protocolo selecionado), DNS TCP, MySQL, PostgreSQL, Redis, Memcached, VNC, Rsync, WinRM, CUPS, MongoDB, Docker, Elasticsearch
- **Scan do próprio IP local sem falsos positivos**: lê listeners reais via `ss -tulpn` (com fallback para `/proc/net/tcp*` e `udp*`), evitando portas efêmeras do scanner.
- **Controles anti-IPS / rate limit**: `--rate`, `--shuffle`, `--batch`, `--timeout`, `--udp-timeout`, `--retries`, `--source-ip`.

## Requisitos

- Linux
- Bash
- `python3` (biblioteca padrão apenas)
- `iproute2` (`ip`, `ss`)
- `iputils-ping` (`ping`)

Não requer root para TCP connect scan nem para a detecção de UDP `closed` via ICMP/ECONNREFUSED em sockets UDP conectados.

## Uso

```bash
chmod +x discover.sh
./discover.sh <ALVO> [opções]




Exemplos

# Varredura completa TCP da /24 (UDP top)
./discover.sh 10.200.171.0/24

# Varredura rápida (top TCP + top UDP)
./discover.sh 10.200.171.0/24 -p top

# Apenas portas específicas
./discover.sh 10.200.171.122 -p 53,88,389,445,636,3389 --udp-ports 53,88,389

# UDP completo
./discover.sh 10.200.171.122 --udp-all

# Alvo IPv6
./discover.sh 2001:db8::/120 -p top

# Evasão / controle de taxa
./discover.sh 10.200.171.0/24 --rate 100 --shuffle --batch 500 --retries 1

# Forçar scan de todos os IPs sem descoberta
./discover.sh 10.200.171.0/24 -Pn -p top

# Salvar saída
./discover.sh 10.200.171.0/24 -p top | tee scan.txt
