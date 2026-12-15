#!/bin/bash
# discover.sh — descobre hosts + portas + serviços sem nmap (faixa manual)
# Uso: ./discover.sh <ALVO> [TIMEOUT_PORTAS] [BATCH]
# Exemplos de ALVO:
#   10.200.171            (equivale a 10.200.171.0/24)
#   10.200.171.0/24       (CIDR)
#   10.200.171.1-50       (intervalo)
#   10.200.171.101        (IP único)

set -u

if [ $# -lt 1 ]; then
    echo "Uso: $0 <ALVO> [TIMEOUT_PORTAS] [BATCH]" >&2
    echo "Ex.: $0 10.200.171.0/24 0.5 500" >&2
    echo "     $0 10.200.171 0.5 500" >&2
    echo "     $0 10.200.171.1-100 0.3 500" >&2
    exit 1
fi

TARGET="$1"
P_TIMEOUT="${2:-0.3}"
BATCH="${3:-500}"

command -v python3 >/dev/null 2>&1 || { echo "[-] python3 não encontrado" >&2; exit 1; }

LIVE_DIR=$(mktemp -d)
LIVE_FILE=$(mktemp)
trap 'rm -rf "$LIVE_DIR" "$LIVE_FILE"' EXIT

# ---------- Expansão da faixa de IP via Python ----------
python3 - "$TARGET" > "$LIVE_FILE" <<'PY'
import sys, ipaddress

arg = sys.argv[1].strip()

def expand(arg):
    # Base 3 octetos: 10.200.171 -> 10.200.171.0/24
    parts = arg.split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        arg = arg + ".0/24"

    # Intervalo: 10.200.171.1-50
    if "-" in arg and "/" not in arg:
        base, rng = arg.rsplit(".", 1)
        if "-" in rng:
            start, end = rng.split("-", 1)
            if start.isdigit() and end.isdigit():
                for i in range(int(start), int(end) + 1):
                    yield f"{base}.{i}"
                return

    # CIDR ou IP único
    net = ipaddress.ip_network(arg, strict=False)
    if net.num_addresses <= 2:
        for ip in net:
            yield str(ip)
    else:
        for ip in net.hosts():
            yield str(ip)

for ip in expand(arg):
    print(ip)
PY

TOTAL_IPS=$(wc -l < "$LIVE_FILE")
if [ "$TOTAL_IPS" -eq 0 ]; then
    echo "[-] Nenhum IP válido na faixa informada: $TARGET" >&2
    exit 1
fi

echo "[*] Alvo: $TARGET ($TOTAL_IPS IP(s))"

# ---------- FASE 1: Ping sweep paralelo ----------
echo "[*] Fase 1: ping sweep..."
while read -r ip; do
    (
        if ping -c 1 -W 1 "$ip" >/dev/null 2>&1; then
            echo "$ip" >> "${LIVE_DIR}/alive.list"
        fi
    ) &
done < "$LIVE_FILE"
wait

touch "${LIVE_DIR}/alive.list"

# ---------- FASE 1b: fallback TCP para hosts que bloqueiam ICMP ----------
COMMON_TCP=(22 80 443 445 53 88 389 636 3389 5985 8080 8443)
echo "[*] Fase 1b: fallback TCP (hosts que bloqueiam ICMP)..."
while read -r ip; do
    if grep -Fxq "$ip" "${LIVE_DIR}/alive.list" 2>/dev/null; then
        continue
    fi
    (
        for p in "${COMMON_TCP[@]}"; do
            if timeout 0.3 bash -c "echo > /dev/tcp/${ip}/${p}" 2>/dev/null; then
                echo "$ip" >> "${LIVE_DIR}/alive.list"
                break
            fi
        done
    ) &
done < "$LIVE_FILE"
wait

# ---------- FASE 1c: ARP (corrigido) ----------
IFACE=$(ip -br a | awk '/UP/ && !/lo/ {print $1; exit}')
if [ -n "${IFACE:-}" ] && command -v ip >/dev/null; then
    ip neigh show dev "$IFACE" 2>/dev/null \
      | awk '$NF !~ /(FAILED|INCOMPLETE)/ && $1 ~ /^[0-9]+\./ {print $1}' \
      | while read -r ip; do
            if grep -Fxq "$ip" "$LIVE_FILE" 2>/dev/null; then
                echo "$ip" >> "${LIVE_DIR}/alive.list"
            fi
        done
fi

sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n "${LIVE_DIR}/alive.list" > "${LIVE_DIR}/alive.sorted"

COUNT=$(wc -l < "${LIVE_DIR}/alive.sorted")
echo "[+] $COUNT host(s) ativo(s):"
cat "${LIVE_DIR}/alive.sorted"
echo

if [ "$COUNT" -eq 0 ]; then
    echo "[!] Nenhum host ativo encontrado na faixa informada."
    exit 0
fi

# ---------- FASE 2: scan de portas + serviços ----------
echo "[*] Fase 2: portas TCP abertas e serviços..."
python3 - "${LIVE_DIR}/alive.sorted" "$P_TIMEOUT" "$BATCH" <<'PY'
import sys, socket, selectors, time, errno, resource, subprocess

hosts_file = sys.argv[1]
timeout    = float(sys.argv[2])
batch      = int(sys.argv[3])

try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (10000, 10000))
except Exception:
    pass

SERVICE_MAP = {
    21:"ftp", 22:"ssh", 23:"telnet", 25:"smtp", 53:"domain",
    80:"http", 88:"kerberos", 110:"pop3", 111:"rpcbind",
    135:"msrpc", 139:"netbios-ssn", 143:"imap",
    389:"ldap", 443:"https", 445:"microsoft-ds", 464:"kpasswd5",
    587:"submission", 636:"ldaps", 1433:"ms-sql-s", 1521:"oracle",
    3268:"globalcatLDAP", 3269:"globalcatLDAPssl", 3306:"mysql",
    3389:"ms-wbt-server", 5432:"postgresql", 5985:"wsman",
    5986:"wsmans", 6379:"redis", 8080:"http-proxy", 8443:"https-alt",
    9200:"http", 9389:"adws", 27017:"mongod",
}

# Coleta IPs locais para evitar auto-scan / portas efêmeras
local_ips = set()
try:
    out = subprocess.check_output(["ip", "-o", "-4", "addr", "show"], text=True)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            local_ips.add(parts[3].split("/")[0])
except Exception:
    pass
local_ips.add("127.0.0.1")

def confirm_port(ip, port, t=0.25):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(t)
    try:
        return s.connect_ex((ip, port)) == 0
    except Exception:
        return False
    finally:
        s.close()

def scan_host(ip):
    if ip in local_ips:
        return []
    open_ports = []
    for start in range(1, 65536, batch):
        sel = selectors.DefaultSelector()
        pending = set()
        for p in range(start, min(start + batch, 65536)):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            err = s.connect_ex((ip, p))
            if err == 0:
                open_ports.append(p); s.close()
            elif err in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
                try:
                    sel.register(s, selectors.EVENT_WRITE, p); pending.add(s)
                except Exception:
                    s.close()
            else:
                s.close()
        end = time.time() + timeout
        while pending and time.time() < end:
            events = sel.select(timeout=max(0, end - time.time()))
            if not events:
                break
            for key, _ in events:
                s = key.fileobj; p = key.data
                pending.discard(s)
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    open_ports.append(p)
                try: sel.unregister(s)
                except Exception: pass
                s.close()
        for s in pending:
            try: sel.unregister(s)
            except Exception: pass
            s.close()
        sel.close()
    # Remove duplicatas e confirma cada porta aberta para evitar falso positivo
    confirmed = []
    for p in sorted(set(open_ports)):
        if confirm_port(ip, p):
            confirmed.append(p)
    return confirmed

def host_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        return ip

def print_report(ip, ports):
    rows = [(f"{p}/tcp", "open", SERVICE_MAP.get(p, "unknown"), "syn-ack") for p in ports]
    w1 = max([len("PORT")]    + [len(r[0]) for r in rows])
    w2 = max([len("STATE")]   + [len(r[1]) for r in rows])
    w3 = max([len("SERVICE")] + [len(r[2]) for r in rows])
    print(f"Nmap scan report for {host_name(ip)} ({ip})")
    print(f"{'PORT':<{w1}} {'STATE':<{w2}} {'SERVICE':<{w3}} REASON")
    for r in rows:
        print(f"{r[0]:<{w1}} {r[1]:<{w2}} {r[2]:<{w3}} {r[3]}")
    print()

with open(hosts_file) as f:
    hosts = [l.strip() for l in f if l.strip()]

for ip in hosts:
    if ip in local_ips:
        continue
    ports = scan_host(ip)
    if ports:
        print_report(ip, ports)
PY
