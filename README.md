# Network Discover (nmap-lite)

Ferramenta leve em **Bash + Python 3 (stdlib)** para descoberta de hosts e varredura TCP de portas em uma faixa de IP informada manualmente, sem depender do `nmap`.

## Recursos

- Faixa de IP informada manualmente (IP único, base `/24`, CIDR ou intervalo).
- Ping sweep paralelo nos IPs da faixa.
- Fallback TCP para hosts que bloqueiam ICMP (ex.: Windows com firewall).
- Coleta de vizinhos via tabela ARP (`ip neigh`), com filtro correto de entradas `FAILED`/`INCOMPLETE`.
- Varredura TCP completa (1–65535) com sockets não-bloqueantes (`selectors`).
- Confirmação de portas abertas para evitar falsos positivos/portas efêmeras.
- Ignora o próprio IP local durante o scan de portas (evita auto-conexão).
- Saída no estilo Nmap: `PORT`, `STATE`, `SERVICE`, `REASON`.
- Mapeamento de portas comuns para nomes de serviço (`ssh`, `domain`, `kerberos`, `ldap`, `ldaps`, `ms-wbt-server`, `wsman`, etc.).
- Resolução de PTR para exibir hostname quando disponível.

## Requisitos

- Linux
- Bash
- `python3` (apenas biblioteca padrão)
- `iproute2` (`ip`)
- `iputils-ping` (`ping`)
- `timeout` (coreutils)

Não é necessário root para o scan TCP (`connect scan`).

## Uso

```bash
chmod +x discover.sh

./discover.sh <ALVO> [TIMEOUT_PORTAS] [BATCH]



Exemplos
# Escanear a /24 inteira (base de 3 octetos)
./discover.sh 10.200.171

# Escanear em notação CIDR
./discover.sh 10.200.171.0/24

# Escanear um intervalo específico
./discover.sh 10.200.171.1-100

# Escanear um único IP
./discover.sh 10.200.171.101

# Ajustar timeout e lote para redes com maior latência (Windows/cloud)
./discover.sh 10.200.171.0/24 0.5 500

# Salvar a saída em arquivo
./discover.sh 10.200.171.0/24 0.5 500 | tee scan.txt
