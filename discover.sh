#!/bin/bash
# discover.sh — descobre hosts + portas + serviços sem nmap
# Uso: ./discover.sh [SUBNET_BASE] [TIMEOUT_PORTAS] [BATCH]
# Ex.: ./discover.sh 10.200.171 0.3 500

set -u

# --- Detecta subnet automaticamente ---
if [ $# -ge 1 ]; then
    SUBNET="$1"
else
    SUBNET=$(ip route | awk '/proto kernel/ && /scope link/ && !/default/ {print $1; exit}' \
             | cut -d/ -f1 | cut -d. -f1-3)
    if [ -z "$SUBNET" ]; then
        echo "[-] Não consegui detectar a subnet. Informe como argumento: ./discover.sh 10.200.171" >&2
        exit 1
    fi
fi

P_TIMEOUT="${2:-0.3}"
BATCH="${3:-500}"

command -v python3 >/dev/null 2>&1 || { echo "[-] python3 não encontrado" >&2; exit 1; }

echo "[*] Subnet alvo: ${SUBNET}.0/24"

LIVE_DIR=$(mktemp -d)
LIVE_FILE=$(mktemp)
trap 'rm -rf "$LIVE_DIR" "$LIVE_FILE"' EXIT

# ---------- FASE 1: Ping sweep paralelo ----------
echo "[*] Fase 1: ping sweep..."
for i in $(seq 1 254); do
    (
        if ping -c 1 -W 1 "${SUBNET}.${i}" >/dev/null 2>&1; then
            touch "${LIVE_DIR}/$(printf '%03d' "$i")"
        fi
    ) &
done
wait

# ---------- FASE 1b: fallback TCP para hosts que bloqueiam ICMP ----------
COMMON_TCP=(22 80 443 445 53 88 389 636 3389 5985 8080 8443)
echo "[*] Fase 1b: fallback TCP (hosts que bloqueiam ICMP)..."
for i in $(seq 1 254); do
    [ -f "${LIVE_DIR}/$(printf '%03d' "$i")" ] && continue
    (
        for p in "${COMMON_TCP[@]}"; do
            if timeout 0.3 bash -c "echo > /dev/tcp/${SUBNET}.${i}/${p}" 2>/dev/null; then
                touch "${LIVE_DIR}/$(printf '%03d' "$i")"
                break
            fi
        done
    ) &
done
wait

# ---------- FASE 1c: ARP (vizinhos L2) ----------
IFACE=$(ip -br a | awk '/UP/ && !/lo/ {print $1; exit}')
if [ -n "${IFACE:-}" ] && command -v ip >/dev/null; then
    ip neigh show dev "$IFACE" 2>/dev/null \
      | awk '$3 != "FAILED" && $3 != "INCOMPLETE" {print $1}' \
      | awk -F. -v s="$SUBNET" '$1"."$2"."$3 == s {print $0}' \
      | while read -r ip; do
            last="${ip##*.}"
            touch "${LIVE_DIR}/$(printf '%03d' "$last")"
        done
fi

# Agrega lista de hosts vivos
for f in "$LIVE_DIR"/[0-9]*; do
    [ -f "$f" ] || continue
    n=$(basename "$f")
    echo "${SUBNET}.$((10#$n))"
done | sort -t. -k4 -n > "$LIVE_FILE"

COUNT=$(wc -l < "$LIVE_FILE")
echo "[+] $COUNT host(s) ativo(s):"
cat "$LIVE_FILE"
echo

# ---------- FASE 2: scan de portas + serviços ----------
echo "[*] Fase 2: portas TCP abertas e serviços..."
python3 - "$LIVE_FILE" "$P_TIMEOUT" "$BATCH" <<'PY'
import sys, socket, selectors, time, errno, resource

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

def scan_host(ip):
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
    return sorted(set(open_ports))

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
    ports = scan_host(ip)
    if ports:
        print_report(ip, ports)
    else:
        print(f"Nmap scan report for {host_name(ip)} ({ip})")
        print("(nenhuma porta TCP aberta nas 65535)")
        print()
PY