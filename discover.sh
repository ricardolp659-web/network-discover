#!/bin/bash
# discover.sh — descoberta avançada de hosts, portas TCP/UDP e serviços sem nmap
# Suporte a IPv4/IPv6, TCP/UDP, banner/versão, scan local sem portas efêmeras e controle anti-IPS.
# Uso: ./discover.sh <ALVO> [opções]

set -u

if [ $# -lt 1 ]; then
    echo "Uso: $0 <ALVO> [opções]" >&2
    echo "Ex.: $0 10.200.171.0/24" >&2
    echo "     $0 10.200.171 -p 22,80,443,3389 --udp-ports top" >&2
    echo "     $0 2001:db8::1" >&2
    echo "     $0 10.200.171.1-50 --rate 150 --shuffle" >&2
    echo "     $0 10.200.171.0/24 --udp-all --show-filtered" >&2
    echo
    echo "Execute com --help para ver todas as opções."
    exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "[-] python3 não encontrado" >&2; exit 1; }

python3 - "$@" <<'PY'
import argparse
import concurrent.futures
import errno
import ipaddress
import os
import random
import re
import resource
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

# ----------------------------- Listas de portas -----------------------------

TOP_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
    464, 587, 631, 636, 873, 993, 995, 1433, 1521, 2049, 2375, 2376,
    3000, 3268, 3269, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000,
    8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9389, 11211, 27017
]

TOP_UDP_PORTS = [
    53, 67, 68, 69, 88, 111, 123, 137, 138, 161, 162, 389, 500, 514,
    520, 623, 1900, 4500, 5060, 5353, 11211
]

DISCOVERY_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445,
    464, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 3000, 3268, 3269,
    3306, 3389, 5432, 5985, 5986, 6379, 8000, 8080, 8443, 9200, 9389,
    11211, 27017
]

DISCOVERY_UDP_PORTS = [53, 161, 123, 137, 500, 1900, 5353, 11211]

SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    67: "dhcps", 68: "dhcpc", 69: "tftp", 80: "http", 88: "kerberos-sec",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 162: "snmptrap", 389: "ldap",
    443: "https", 445: "microsoft-ds", 464: "kpasswd5",
    500: "isakmp", 514: "syslog", 520: "route", 587: "submission",
    623: "asf-rmcp", 631: "ipp", 636: "ldaps", 873: "rsync",
    993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    1900: "ssdp", 2049: "nfs", 2375: "docker", 2376: "docker-s",
    3000: "http", 3268: "globalcatLDAP", 3269: "globalcatLDAPssl",
    3306: "mysql", 3389: "ms-wbt-server", 4500: "ipsec-nat-t",
    5060: "sip", 5353: "mdns", 5432: "postgresql", 5900: "vnc",
    5985: "wsman", 5986: "wsmans", 6379: "redis", 8000: "http",
    8080: "http-proxy", 8443: "https-alt", 8888: "http",
    9000: "http", 9090: "http", 9200: "http", 9389: "adws",
    11211: "memcache", 27017: "mongod"
}

TLS_PORTS = {443, 636, 993, 995, 465, 5986, 8443, 9443, 6443, 2376}

# ----------------------------- Utilidades -----------------------------

class RateLimiter:
    def __init__(self, rate):
        self.interval = 0.0 if not rate or rate <= 0 else 1.0 / float(rate)
        self.lock = threading.Lock()
        self.next_time = 0.0

    def wait(self):
        if self.interval <= 0:
            return
        with self.lock:
            now = time.monotonic()
            if now < self.next_time:
                delay = self.next_time - now
                self.next_time += self.interval
            else:
                delay = 0.0
                self.next_time = now + self.interval
        if delay > 0:
            time.sleep(delay + random.uniform(0, self.interval * 0.05))

def raise_nofile(limit=65536):
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(limit, hard) if hard != resource.RLIM_INFINITY else limit
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (10000, 10000))
        except Exception:
            pass

def split_ip_scope(ip):
    if "%" in ip:
        addr, iface = ip.split("%", 1)
        try:
            scope = socket.if_nametoindex(iface)
        except OSError:
            scope = 0
        return addr, scope
    return ip, 0

def socket_target(ip, port, scope_id=0):
    addr, sc = split_ip_scope(ip)
    if sc == 0:
        sc = scope_id
    if ":" in addr:
        return socket.AF_INET6, (addr, port, 0, sc)
    return socket.AF_INET, (addr, port)

def parse_port_spec(spec, top_list):
    spec = str(spec).strip().lower()
    if not spec or spec == "all":
        return list(range(1, 65536))
    if spec == "top":
        return sorted(set(top_list))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            ports.update(range(max(1, a), min(65535, b) + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)

def expand_targets(spec):
    spec = spec.strip()
    m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})$", spec)
    if m:
        spec = spec + ".0/24"

    m = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$", spec)
    if m:
        base, a, b = m.group(1), int(m.group(2)), int(m.group(3))
        if a > b:
            a, b = b, a
        return [f"{base}{i}" for i in range(a, b + 1)]

    if "-" in spec and "/" not in spec:
        left, right = spec.split("-", 1)
        try:
            a = int(ipaddress.IPv4Address(left))
            b = int(ipaddress.IPv4Address(right))
            if a > b:
                a, b = b, a
            return [str(ipaddress.IPv4Address(i)) for i in range(a, b + 1)]
        except Exception:
            pass

    if "%" in spec:
        return [spec]

    try:
        net = ipaddress.ip_network(spec, strict=False)
        if net.num_addresses == 1:
            return [str(net.network_address)]
        return [str(ip) for ip in net.hosts()]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(spec, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = []
        for fam, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if ip not in ips:
                ips.append(ip)
        if ips:
            return ips
    except Exception:
        pass
    raise ValueError(f"Alvo inválido ou não resolvido: {spec}")

def get_local_ips():
    ips = {"127.0.0.1", "::1"}
    try:
        out = subprocess.check_output(["ip", "-o", "addr", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            m = re.search(r"inet6?\s+([0-9a-fA-F:.]+)(?:%\S+)?/(\d+)", line)
            if m:
                ips.add(m.group(1))
    except Exception:
        pass
    return ips

def host_name(ip):
    addr, _ = split_ip_scope(ip)
    try:
        return socket.gethostbyaddr(addr)[0].split(".")[0]
    except Exception:
        return ip

# ----------------------------- Leitores locais (ss / proc) -----------------------------

def parse_proc_net_listeners():
    listeners = []
    files = [
        ("tcp", "/proc/net/tcp", False),
        ("tcp", "/proc/net/tcp6", True),
        ("udp", "/proc/net/udp", False),
        ("udp", "/proc/net/udp6", True),
    ]
    for proto, path, is6 in files:
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local_hex = parts[1]
                    state_hex = parts[3]
                    if proto == "tcp" and state_hex != "0A":
                        continue
                    addr_hex, port_hex = local_hex.split(":")
                    port = int(port_hex, 16)
                    if is6:
                        raw = bytes.fromhex(addr_hex)
                        addr_bytes = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                        bind = socket.inet_ntop(socket.AF_INET6, addr_bytes)
                    else:
                        raw = bytes.fromhex(addr_hex)
                        bind = socket.inet_ntop(socket.AF_INET, raw[::-1])
                    listeners.append({
                        "proto": proto, "port": port, "bind": bind,
                        "state": "LISTEN" if proto == "tcp" else "UNCONN",
                        "proc": "", "pid": ""
                    })
        except Exception:
            continue
    return listeners

def get_local_listeners():
    listeners = []
    try:
        out = subprocess.check_output(["ss", "-H", "-tulpn"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            netid, state, local = parts[0], parts[1], parts[4]
            if netid not in ("tcp", "udp"):
                continue
            if netid == "tcp" and state.upper() != "LISTEN":
                continue
            if netid == "udp" and state.upper() not in ("UNCONN", "ESTAB", "LISTEN"):
                continue
            if ":" not in local:
                continue
            host_part, port_part = local.rsplit(":", 1)
            host_part = host_part.strip("[]").split("%")[0]
            try:
                port = int(port_part)
            except ValueError:
                continue
            proc_name, proc_pid = "", ""
            m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', " ".join(parts[5:]))
            if m:
                proc_name, proc_pid = m.group(1), m.group(2)
            listeners.append({
                "proto": netid, "port": port, "bind": host_part,
                "state": state, "proc": proc_name, "pid": proc_pid
            })
    except Exception:
        pass
    if not listeners:
        listeners = parse_proc_net_listeners()
    return listeners

# ----------------------------- Descoberta de hosts -----------------------------

def ping_host(ip):
    addr, _ = split_ip_scope(ip)
    cmd = ["ping", "-c", "1", "-W", "1"]
    if ":" in addr:
        cmd.append("-6")
    cmd.append(ip)
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3).returncode == 0
    except Exception:
        return False

def read_neighbor_ips():
    found = set()
    try:
        out = subprocess.check_output(["ip", "neigh", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            ip = parts[0]
            if any(x in line for x in ("FAILED", "INCOMPLETE")):
                continue
            found.add(ip)
    except Exception:
        pass
    try:
        with open("/proc/net/arp") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and (int(parts[2], 16) & 0x2):
                    found.add(parts[0])
    except Exception:
        pass
    return found

def trigger_arp_and_neighbor(targets):
    for ip in targets:
        addr, sc = split_ip_scope(ip)
        if ":" in addr:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(b"\x00", (addr, 33434))
        except Exception:
            pass
        finally:
            s.close()
    time.sleep(0.25)
    return read_neighbor_ips()

def tcp_probe_alive(ip, ports, timeout=0.4):
    fam, _ = socket_target(ip, 1)
    for p in ports:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            _, sa = socket_target(ip, p)
            err = s.connect_ex(sa)
            if err == 0 or err in (errno.ECONNREFUSED, errno.ECONNRESET):
                return True
        except Exception:
            pass
        finally:
            s.close()
    return False

def udp_probe_alive(ip, ports, timeout=0.4):
    for p in ports:
        payload = get_udp_payload(p, 0)
        fam, sa = socket_target(ip, p)
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.connect(sa)
            s.send(payload)
            s.recvfrom(512)
            return True
        except ConnectionRefusedError:
            return True
        except socket.timeout:
            continue
        except OSError as e:
            if e.errno == errno.ECONNREFUSED:
                return True
        finally:
            s.close()
    return False

def discover_hosts(targets, local_ips, args):
    alive = {}
    for ip in targets:
        addr, _ = split_ip_scope(ip)
        if addr in local_ips:
            alive[ip] = "local"
    if args.all_targets:
        for ip in targets:
            alive.setdefault(ip, "forced (-Pn)")
        return alive

    remaining = [ip for ip in targets if ip not in alive]
    if not remaining:
        return alive

    neighbors = trigger_arp_and_neighbor(remaining)
    for ip in list(remaining):
        addr, _ = split_ip_scope(ip)
        if addr in neighbors:
            alive[ip] = "arp/neigh"
            remaining.remove(ip)

    if not remaining:
        return alive

    workers = min(128, max(1, len(remaining)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(ping_host, ip): ip for ip in remaining}
        for f in concurrent.futures.as_completed(futs):
            ip = futs[f]
            try:
                if f.result():
                    alive[ip] = "echo-reply"
                    if ip in remaining:
                        remaining.remove(ip)
            except Exception:
                pass

    if not remaining:
        return alive

    workers = min(128, max(1, len(remaining)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(tcp_probe_alive, ip, DISCOVERY_TCP_PORTS): ip for ip in remaining}
        for f in concurrent.futures.as_completed(futs):
            ip = futs[f]
            try:
                if f.result():
                    alive[ip] = "tcp-response"
                    if ip in remaining:
                        remaining.remove(ip)
            except Exception:
                pass

    if not remaining:
        return alive

    workers = min(128, max(1, len(remaining)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(udp_probe_alive, ip, DISCOVERY_UDP_PORTS): ip for ip in remaining}
        for f in concurrent.futures.as_completed(futs):
            ip = futs[f]
            try:
                if f.result():
                    alive[ip] = "udp-response"
                    if ip in remaining:
                        remaining.remove(ip)
            except Exception:
                pass

    return alive

# ----------------------------- Sondas UDP -----------------------------

def ber_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def ber_tlv(tag, val):
    return bytes([tag]) + ber_len(len(val)) + val

def ber_int(v):
    if v == 0:
        return ber_tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return ber_tlv(0x02, b)

def build_snmp_sysdescr(version=1, community=b"public"):
    oid = bytes.fromhex("2b06010201010100")
    varbind = ber_tlv(0x30, ber_tlv(0x06, oid) + ber_tlv(0x05, b""))
    varbinds = ber_tlv(0x30, varbind)
    pdu = ber_tlv(0xA0, ber_int(1) + ber_int(0) + ber_int(0) + varbinds)
    return ber_tlv(0x30, ber_int(version) + ber_tlv(0x04, community) + pdu)

def build_dns_query(qname, qtype=16, qclass=3):
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(x)]) + x.encode() for x in qname.split(".")) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, qclass)

def build_nbstat_query():
    header = struct.pack("!HHHHHH", 0x1337, 0x0000, 1, 0, 0, 0)
    q = b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00" + struct.pack("!HH", 0x0021, 0x0001)
    return header + q

def build_ssdp_probe():
    return (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b"MAN: \"ssdp:discover\"\r\n"
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )

def build_isakmp_probe():
    cookie = os.urandom(8)
    return cookie + (b"\x00" * 8) + b"\x01\x10\x02\x00\x00\x00\x00\x00\x00\x00\x00\x1c"

def build_sip_options():
    return (
        b"OPTIONS sip:localhost SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP scanner.local:5060;branch=z9hG4bK1234\r\n"
        b"Max-Forwards: 70\r\n"
        b"To: <sip:localhost>\r\n"
        b"From: <sip:scanner@scanner.local>;tag=1234\r\n"
        b"Call-ID: 1234@scanner.local\r\n"
        b"CSeq: 1 OPTIONS\r\n"
        b"Contact: <sip:scanner@scanner.local>\r\n"
        b"Content-Length: 0\r\n\r\n"
    )

UDP_PROBES = {
    53: [build_dns_query("version.bind", 16, 3), build_dns_query("localhost", 1, 1)],
    161: [build_snmp_sysdescr(0, b"public"), build_snmp_sysdescr(1, b"public"), build_snmp_sysdescr(0, b"private")],
    123: [b"\x1b" + b"\x00" * 47],
    137: [build_nbstat_query()],
    1900: [build_ssdp_probe()],
    5353: [build_dns_query("_services._dns-sd._udp.local", 12, 1)],
    11211: [b"version\r\n", b"stats\r\n"],
    500: [build_isakmp_probe()],
    4500: [b"\x00\x00\x00\x00" + build_isakmp_probe()],
    69: [b"\x00\x01test\x00octet\x00"],
    5060: [build_sip_options()],
}

def get_udp_payload(port, probe_idx=0):
    probes = UDP_PROBES.get(port)
    if probes:
        if probe_idx < len(probes):
            return probes[probe_idx]
        return probes[-1]
    return b"\r\n\x00"

def parse_udp_response(port, data):
    if not data:
        return ""
    if port == 53:
        try:
            txt = re.findall(rb"[\x20-\x7e]{4,}", data)
            for s in txt:
                if b"version" not in s.lower() and b"bind" not in s.lower():
                    return s.decode(errors="ignore")[:120]
            return "DNS response"
        except Exception:
            return "DNS response"
    if port == 161:
        strings = re.findall(rb"[\x20-\x7e]{6,}", data)
        for s in strings:
            ss = s.decode(errors="ignore")
            if any(k in ss.lower() for k in ("linux", "windows", "cisco", "software", "hardware", "sysdescr", "ubuntu", "debian")):
                return ss[:140]
        if strings:
            return strings[-1].decode(errors="ignore")[:120]
        return "SNMP response"
    if port == 123 and len(data) >= 48:
        b0 = data[0]
        ver = (b0 >> 3) & 7
        mode = b0 & 7
        stratum = data[1]
        return f"NTP v{ver} mode={mode} stratum={stratum}"
    if port == 137:
        strings = re.findall(rb"[\x20-\x7e]{2,}", data)
        return ("NetBIOS: " + " | ".join(s.decode(errors="ignore") for s in strings[:6]))[:140]
    if port == 1900:
        text = data.decode(errors="ignore")
        m = re.search(r"(?i)^SERVER:\s*(.+)$", text, re.M)
        if m:
            return "SSDP " + m.group(1).strip()[:120]
        return "SSDP response"
    if port == 11211:
        return data.decode(errors="ignore").strip().splitlines()[0][:120]
    printable = re.findall(rb"[\x20-\x7e]{4,}", data)
    if printable:
        return printable[0].decode(errors="ignore")[:120]
    return f"UDP response ({len(data)} bytes)"

# ----------------------------- Sondas TCP / Banner / Versão -----------------------------

LDAP_BIND = bytes.fromhex("300c020101600702010304008000")
LDAP_ROOTDSE = bytes.fromhex(
    "3025020102632004000a01000a0100020100020100010100870b6f626a656374436c6173733000"
)

def open_tcp_socket(ip, port, timeout, source_ip=None):
    fam, sa = socket_target(ip, port)
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source_ip:
            _, ssa = socket_target(source_ip, 0, split_ip_scope(ip)[1])
            s.bind(ssa[:2] if fam == socket.AF_INET else (ssa[0], 0))
    except Exception:
        pass
    s.connect(sa)
    return s

def recv_some(s, max_bytes=4096, timeout=1.2):
    s.settimeout(timeout)
    chunks = []
    total = 0
    while total < max_bytes:
        try:
            chunk = s.recv(min(1024, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        except socket.timeout:
            break
        except Exception:
            break
    return b"".join(chunks)

def wrap_tls(sock, host, timeout=1.5):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass
    sock.settimeout(timeout)
    return ctx.wrap_socket(sock, server_hostname=host if ":" not in host else None)

def cert_summary(tls_sock):
    try:
        der = tls_sock.getpeercert(binary_form=True)
        if not der:
            return ""
        pem = ssl.DER_cert_to_PEM_cert(der)
        subject = issuer = ""
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                tf.write(pem)
                tmp = tf.name
            cert = ssl._ssl._test_decode_cert(tmp)
            os.unlink(tmp)
            def cn_of(x):
                for rdn in x.get("subject", []):
                    for k, v in rdn:
                        if k == "commonName":
                            return v
                for rdn in x.get("issuer", []):
                    for k, v in rdn:
                        if k == "commonName":
                            return v
                return ""
            subject = cn_of(cert)
            for rdn in cert.get("issuer", []):
                for k, v in rdn:
                    if k == "commonName":
                        issuer = v
        except Exception:
            m = re.search(r"CN=([^,\n/]+)", pem)
            if m:
                subject = m.group(1)
        ver = tls_sock.version() or ""
        cipher = tls_sock.cipher()[0] if tls_sock.cipher() else ""
        parts = []
        if ver:
            parts.append(ver)
        if subject:
            parts.append("CN=" + subject)
        if issuer and issuer != subject:
            parts.append("issuer=" + issuer)
        if cipher:
            parts.append(cipher)
        return " ".join(parts)
    except Exception:
        return ""

def grab_http(ip, port, use_tls=False, path="/", timeout=1.5):
    try:
        raw = open_tcp_socket(ip, port, timeout)
        if use_tls:
            s = wrap_tls(raw, split_ip_scope(ip)[0], timeout)
        else:
            s = raw
    except Exception:
        return ""
    try:
        host_hdr = split_ip_scope(ip)[0]
        if ":" in host_hdr:
            host_hdr = f"[{host_hdr}]"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "User-Agent: Mozilla/5.0 (NetworkDiscover)\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        s.sendall(req)
        data = recv_some(s, 8192, timeout)
        text = data.decode("latin1", errors="ignore")
        first = text.splitlines()[0].strip() if text else ""
        headers = {}
        for line in text.splitlines()[1:40]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        title = ""
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:60]
        parts = []
        if headers.get("server"):
            parts.append(headers["server"])
        if headers.get("x-powered-by"):
            parts.append("X-Powered-By: " + headers["x-powered-by"])
        if headers.get("x-jenkins"):
            parts.append("Jenkins " + headers["x-jenkins"])
        if headers.get("www-authenticate"):
            parts.append("Auth: " + headers["www-authenticate"])
        if title:
            parts.append("title=" + title)
        if use_tls:
            cs = cert_summary(s)
            if cs:
                parts.append(cs)
        if not parts and first:
            parts.append(first[:100])
        return " | ".join(parts)[:220]
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_ssh(ip, port, timeout=1.2):
    try:
        s = open_tcp_socket(ip, port, timeout)
        try:
            data = recv_some(s, 256, timeout)
            return data.decode("latin1", errors="ignore").strip().splitlines()[0][:120]
        finally:
            s.close()
    except Exception:
        return ""

def grab_smtp(ip, port, timeout=1.2, use_tls=False):
    try:
        raw = open_tcp_socket(ip, port, timeout)
        s = wrap_tls(raw, split_ip_scope(ip)[0], timeout) if use_tls else raw
        try:
            data = recv_some(s, 512, timeout)
            first = data.decode("latin1", errors="ignore").splitlines()[0] if data else ""
            s.sendall(b"EHLO scan.local\r\n")
            data2 = recv_some(s, 1024, timeout)
            lines = [l for l in data2.decode("latin1", errors="ignore").splitlines() if l.strip()]
            extra = [l.strip() for l in lines[1:5] if l.strip()]
            return (first + (" | " + " ; ".join(extra) if extra else ""))[:160]
        finally:
            s.close()
    except Exception:
        return ""

def grab_ftp(ip, port, timeout=1.2):
    try:
        s = open_tcp_socket(ip, port, timeout)
        try:
            data = recv_some(s, 512, timeout)
            first = data.decode("latin1", errors="ignore").strip().splitlines()[0] if data else ""
            try:
                s.sendall(b"FEAT\r\n")
                data2 = recv_some(s, 1024, timeout)
                feats = [l.strip() for l in data2.decode("latin1", errors="ignore").splitlines()[1:4] if l.strip()]
                if feats:
                    first += " | " + " ".join(feats)
            except Exception:
                pass
            return first[:160]
        finally:
            s.close()
    except Exception:
        return ""

def grab_imap_pop3(ip, port, timeout=1.2, use_tls=False):
    try:
        raw = open_tcp_socket(ip, port, timeout)
        s = wrap_tls(raw, split_ip_scope(ip)[0], timeout) if use_tls else raw
        try:
            data = recv_some(s, 512, timeout)
            first = data.decode("latin1", errors="ignore").strip().splitlines()[0] if data else ""
            if port in (143, 993):
                try:
                    s.sendall(b"a1 CAPABILITY\r\n")
                    data2 = recv_some(s, 1024, timeout)
                    caps = [l.strip() for l in data2.decode("latin1", errors="ignore").splitlines()[1:4] if l.strip()]
                    if caps:
                        first += " | " + " ".join(caps)
                except Exception:
                    pass
            return first[:160]
        finally:
            s.close()
    except Exception:
        return ""

def ber_read_tlv(data, off):
    if off >= len(data):
        return None, None, off
    tag = data[off]
    off += 1
    if off >= len(data):
        return None, None, off
    l = data[off]
    off += 1
    if l & 0x80:
        n = l & 0x7f
        if n == 0 or off + n > len(data):
            return None, None, off
        l = int.from_bytes(data[off:off + n], "big")
        off += n
    if off + l > len(data):
        return None, None, off
    return tag, data[off:off + l], off + l

def parse_ldap_rootdse(data):
    res = {}
    def parse_attrs(buf):
        o = 0
        while o < len(buf):
            t, v, o2 = ber_read_tlv(buf, o)
            if t is None:
                break
            if t == 0x30:
                o3 = 0
                attr_name = None
                attr_vals = []
                while o3 < len(v):
                    t3, v3, o4 = ber_read_tlv(v, o3)
                    if t3 is None:
                        break
                    if t3 == 0x04:
                        attr_name = v3.decode("latin1", errors="ignore")
                    elif t3 == 0x31:
                        o5 = 0
                        while o5 < len(v3):
                            t5, v5, o6 = ber_read_tlv(v3, o5)
                            if t5 is None:
                                break
                            if t5 == 0x04:
                                attr_vals.append(v5.decode("latin1", errors="ignore"))
                            o5 = o6
                    o3 = o4
                if attr_name:
                    res[attr_name] = attr_vals
            o = o2

    def walk(buf):
        o = 0
        while o < len(buf):
            t, v, nxt = ber_read_tlv(buf, o)
            if t is None:
                break
            if t == 0x30:
                walk(v)
            elif t == 0x64:  # SearchResultEntry
                o2 = 0
                attrs_buf = None
                while o2 < len(v):
                    t2, v2, o3 = ber_read_tlv(v, o2)
                    if t2 is None:
                        break
                    if t2 == 0x30:
                        attrs_buf = v2
                    o2 = o3
                if attrs_buf is not None:
                    parse_attrs(attrs_buf)
            o = nxt

    walk(data)
    return res

def grab_ldap(ip, port, timeout=1.5, use_tls=False):
    try:
        raw = open_tcp_socket(ip, port, timeout)
        s = wrap_tls(raw, split_ip_scope(ip)[0], timeout) if use_tls else raw
    except Exception:
        return ""
    try:
        try:
            s.sendall(LDAP_BIND)
            recv_some(s, 512, 0.6)
        except Exception:
            pass
        s.sendall(LDAP_ROOTDSE)
        data = recv_some(s, 8192, timeout)
        parts = []
        if use_tls:
            cs = cert_summary(s)
            if cs:
                parts.append(cs)
        if data:
            attrs = parse_ldap_rootdse(data)
            if attrs:
                for key, label in (
                    ("dnsHostName", "dnsHostName"),
                    ("defaultNamingContext", "defaultNamingContext"),
                    ("rootDomainNamingContext", "rootDomainNamingContext"),
                    ("namingContexts", "namingContexts"),
                    ("vendorName", "vendorName"),
                    ("vendorVersion", "vendorVersion"),
                ):
                    vals = attrs.get(key)
                    if vals:
                        parts.append(f"{label}=" + ",".join(vals))
            else:
                # fallback: extrai strings limpas com DC= ou FQDN
                strings = [x.decode("latin1", errors="ignore") for x in re.findall(rb"[\x20-\x7e]{4,}", data)]
                for st in strings:
                    clean = re.sub(r"[^A-Za-z0-9._=\-,:/ ]+", "", st).strip()
                    if "DC=" in clean:
                        parts.append(clean[:120])
                    elif ".loc" in clean and "." in clean:
                        parts.append("dnsHostName=" + clean[:120])
        return " | ".join(dict.fromkeys(x for x in parts if x))[:260]
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_smb(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        hdr = bytearray(64)
        hdr[0:4] = b"\xfeSMB"
        struct.pack_into("<H", hdr, 4, 64)   # StructureSize
        struct.pack_into("<H", hdr, 6, 1)    # CreditCharge
        struct.pack_into("<H", hdr, 12, 0)   # Command = Negotiate
        struct.pack_into("<H", hdr, 14, 1)   # CreditRequest
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        body = bytearray(36 + 2 * len(dialects))
        struct.pack_into("<H", body, 0, 36)              # StructureSize
        struct.pack_into("<H", body, 2, len(dialects))   # DialectCount
        struct.pack_into("<H", body, 4, 1)               # SecurityMode (signing)
        struct.pack_into("<H", body, 6, 0)               # Reserved
        struct.pack_into("<I", body, 8, 0)               # Capabilities
        body[12:28] = os.urandom(16)                     # ClientGuid
        for idx, d in enumerate(dialects):
            struct.pack_into("<H", body, 36 + idx * 2, d)
        smb = bytes(hdr) + bytes(body)
        s.sendall(struct.pack(">I", len(smb)) + smb)
        resp = recv_some(s, 2048, timeout)
        idx = resp.find(b"\xfeSMB")
        if idx != -1 and len(resp) >= idx + 74:
            status = struct.unpack_from("<I", resp, idx + 8)[0]
            struct_size = struct.unpack_from("<H", resp, idx + 64)[0]
            if status != 0:
                return f"SMB2 error 0x{status:08x}"
            if struct_size == 65:
                dialect = struct.unpack_from("<H", resp, idx + 68)[0]
                dname = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}.get(dialect, hex(dialect))
                return f"SMB {dname} (SMB2/SMB3 negotiate)"
        if resp.startswith(b"\xffSMB") or b"\xffSMB" in resp:
            return "SMB1 negotiate response"
        return ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_rdp(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        cookie = b"Cookie: mstshash=scan\r\n"
        neg_req = bytes.fromhex("0100080003000000")
        x224 = bytes([6 + len(cookie) + len(neg_req), 0xE0]) + b"\x00\x00\x00\x00\x00" + cookie + neg_req
        tpkt_len = 4 + len(x224)
        pkt = struct.pack(">BBH", 3, 0, tpkt_len) + x224
        s.sendall(pkt)
        resp = recv_some(s, 1024, timeout)
        if resp.startswith(b"\x03\x00"):
            proto = None
            idx = resp.find(b"\x02\x00\x08\x00")
            if idx != -1 and len(resp) >= idx + 8:
                proto_val = struct.unpack_from("<I", resp, idx + 4)[0]
                proto = {0: "RDP", 1: "TLS", 2: "CredSSP/NLA", 3: "CredSSP/HYBRID"}.get(proto_val, f"proto={proto_val}")
            return f"RDP {('(' + proto + ')') if proto else ''}".strip()
        return "ms-wbt-server (non-standard response)"
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_mysql(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        data = recv_some(s, 256, timeout)
        if len(data) > 5 and data[4] == 0x0A:
            ver = data[5:].split(b"\x00", 1)[0].decode("latin1", errors="ignore")
            return f"MySQL {ver}"
        return ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_dns_tcp(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        q = build_dns_query("version.bind", 16, 3)
        s.sendall(struct.pack("!H", len(q)) + q)
        data = recv_some(s, 1024, timeout)
        if len(data) > 2:
            strings = re.findall(rb"[\x20-\x7e]{4,}", data[2:])
            for st in strings:
                ss = st.decode(errors="ignore")
                if "version" not in ss.lower():
                    return f"DNS TCP: {ss[:100]}"
            return "DNS TCP response"
        return ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_redis(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        s.sendall(b"PING\r\n")
        data = recv_some(s, 256, timeout).decode("latin1", errors="ignore")
        if "-NOAUTH" in data:
            return "Redis (auth required)"
        if "+PONG" in data:
            s.sendall(b"INFO server\r\n")
            info = recv_some(s, 2048, timeout).decode("latin1", errors="ignore")
            m = re.search(r"redis_version:([^\r\n]+)", info)
            return "Redis " + (m.group(1) if m else "")
        return ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_memcached(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        s.sendall(b"version\r\n")
        data = recv_some(s, 256, timeout).decode("latin1", errors="ignore")
        m = re.search(r"VERSION\s+(\S+)", data)
        return "Memcached " + (m.group(1) if m else "")
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_postgres(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        s.sendall(bytes.fromhex("0000000804d2162f"))
        data = recv_some(s, 64, timeout)
        if data.startswith(b"S"):
            return "PostgreSQL (SSL supported)"
        if data.startswith(b"N"):
            return "PostgreSQL (no SSL)"
        if data.startswith(b"E"):
            return "PostgreSQL (error/startup required)"
        return "PostgreSQL"
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_vnc(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
    except Exception:
        return ""
    try:
        data = recv_some(s, 256, timeout)
        if data.startswith(b"RFB "):
            banner = data.decode("latin1", errors="ignore").strip().splitlines()[0]
            try:
                s.sendall(data.splitlines()[0] + b"\n")
                sec = recv_some(s, 256, timeout)
                if sec:
                    return f"{banner} security_types={list(sec[1:]) if len(sec) > 1 else sec[0]}"
            except Exception:
                pass
            return banner
        return ""
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass

def grab_rsync(ip, port, timeout=1.5):
    try:
        s = open_tcp_socket(ip, port, timeout)
        try:
            data = recv_some(s, 256, timeout)
            return data.decode("latin1", errors="ignore").strip().splitlines()[0][:120]
        finally:
            s.close()
    except Exception:
        return ""

def grab_generic(ip, port, timeout=1.0):
    try:
        s = open_tcp_socket(ip, port, timeout)
        try:
            data = recv_some(s, 256, timeout)
            if not data:
                try:
                    s.sendall(b"\r\n")
                    data = recv_some(s, 256, timeout)
                except Exception:
                    pass
            printable = re.findall(rb"[\x20-\x7e]{4,}", data)
            if printable:
                return printable[0].decode("latin1", errors="ignore")[:100]
            return ""
        finally:
            s.close()
    except Exception:
        return ""

def grab_tcp_banner(ip, port, timeout=1.5):
    if port in TLS_PORTS:
        if port in (443, 5986, 8443, 9443, 6443):
            info = grab_http(ip, port, use_tls=True, path="/wsman" if port == 5986 else "/", timeout=timeout)
            if info:
                return info
        if port == 636:
            info = grab_ldap(ip, port, timeout=timeout, use_tls=True)
            if info:
                return info
        if port == 993:
            info = grab_imap_pop3(ip, port, timeout=timeout, use_tls=True)
            if info:
                return info
        if port == 995:
            info = grab_imap_pop3(ip, port, timeout=timeout, use_tls=True)
            if info:
                return info
        if port == 465:
            info = grab_smtp(ip, port, timeout=timeout, use_tls=True)
            if info:
                return info
        try:
            raw = open_tcp_socket(ip, port, timeout)
            s = wrap_tls(raw, split_ip_scope(ip)[0], timeout)
            try:
                cs = cert_summary(s)
                if cs:
                    return cs
            finally:
                s.close()
        except Exception:
            pass

    if port in (80, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 631, 2375):
        info = grab_http(ip, port, use_tls=False, path="/version" if port == 2375 else "/", timeout=timeout)
        if info:
            return info
    if port == 22:
        return grab_ssh(ip, port, timeout)
    if port == 21:
        return grab_ftp(ip, port, timeout)
    if port in (25, 587):
        return grab_smtp(ip, port, timeout)
    if port in (110, 143):
        return grab_imap_pop3(ip, port, timeout)
    if port == 389:
        return grab_ldap(ip, port, timeout)
    if port in (445, 139):
        return grab_smb(ip, port, timeout)
    if port == 3389:
        return grab_rdp(ip, port, timeout)
    if port == 53:
        return grab_dns_tcp(ip, port, timeout)
    if port == 3306:
        return grab_mysql(ip, port, timeout)
    if port == 6379:
        return grab_redis(ip, port, timeout)
    if port == 11211:
        return grab_memcached(ip, port, timeout)
    if port == 5432:
        return grab_postgres(ip, port, timeout)
    if port in (5900, 5901, 5902):
        return grab_vnc(ip, port, timeout)
    if port == 873:
        return grab_rsync(ip, port, timeout)
    if port == 5985:
        return grab_http(ip, port, use_tls=False, path="/wsman", timeout=timeout)
    if port == 27017:
        info = grab_http(ip, port, use_tls=False, path="/", timeout=timeout)
        if "mongo" in info.lower():
            return "MongoDB (HTTP on native port)"

    return grab_generic(ip, port, timeout)

# ----------------------------- Scans TCP / UDP -----------------------------

def tcp_connect_check(ip, port, timeout, source_ip=None, limiter=None):
    if limiter:
        limiter.wait()
    fam, sa = socket_target(ip, port)
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source_ip:
            s.bind((split_ip_scope(source_ip)[0], 0))
    except Exception:
        pass
    try:
        err = s.connect_ex(sa)
        if err == 0:
            return ("open", "syn-ack")
        if err == errno.ECONNREFUSED:
            return ("closed", "conn-refused")
        return ("filtered", "no-response")
    except socket.timeout:
        return ("filtered", "no-response")
    except OSError as e:
        if e.errno == errno.ECONNREFUSED:
            return ("closed", "conn-refused")
        return ("filtered", "no-response")
    finally:
        s.close()

def scan_tcp_ports(ip, ports, args, limiter):
    open_ports = []
    if args.rate > 0:
        def worker(p):
            for attempt in range(args.retries + 1):
                st, reason = tcp_connect_check(ip, p, args.timeout, args.source_ip, limiter)
                if st == "open":
                    return (p, st, reason)
                if st == "filtered" and attempt < args.retries:
                    continue
                return None
        chunk_size = max(1, min(len(ports), 5000))
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(args.batch, 500)) as ex:
            for i in range(0, len(ports), chunk_size):
                chunk = ports[i:i + chunk_size]
                futs = {ex.submit(worker, p): p for p in chunk}
                for f in concurrent.futures.as_completed(futs):
                    res = f.result()
                    if res:
                        open_ports.append(res)
        return open_ports

    for start in range(0, len(ports), args.batch):
        batch_ports = ports[start:start + args.batch]
        sel = selectors.DefaultSelector()
        pending = {}
        retry_ports = []
        for p in batch_ports:
            fam, sa = socket_target(ip, p)
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                if args.source_ip:
                    s.bind((split_ip_scope(args.source_ip)[0], 0))
            except Exception:
                pass
            err = s.connect_ex(sa)
            if err == 0:
                open_ports.append((p, "open", "syn-ack"))
                s.close()
            elif err in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN):
                try:
                    sel.register(s, selectors.EVENT_WRITE, p)
                    pending[s] = p
                except Exception:
                    s.close()
            elif err == errno.ECONNREFUSED:
                s.close()
            else:
                s.close()

        end = time.time() + args.timeout
        while pending and time.time() < end:
            events = sel.select(timeout=max(0, end - time.time()))
            if not events:
                break
            for key, _ in events:
                s = key.fileobj
                p = key.data
                pending.pop(s, None)
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    open_ports.append((p, "open", "syn-ack"))
                elif err == errno.ECONNREFUSED:
                    pass
                else:
                    if args.retries > 0:
                        retry_ports.append(p)
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                s.close()

        # CORREÇÃO CRÍTICA: sockets que ainda estão em pending expiraram (timeout).
        # Eles NÃO completaram o handshake TCP, portanto são filtered (ou retry), nunca open.
        for s, p in list(pending.items()):
            if args.retries > 0:
                retry_ports.append(p)
            try:
                sel.unregister(s)
            except Exception:
                pass
            s.close()
        sel.close()

        if retry_ports:
            for p in set(retry_ports):
                for _ in range(args.retries):
                    st, reason = tcp_connect_check(ip, p, args.timeout, args.source_ip, limiter)
                    if st == "open":
                        open_ports.append((p, st, reason))
                        break

    return open_ports

def scan_udp_ports(ip, ports, args, limiter):
    open_ports = []
    open_filtered = []

    for start in range(0, len(ports), args.batch):
        batch_ports = ports[start:start + args.batch]
        sel = selectors.DefaultSelector()
        pending = {}
        for p in batch_ports:
            if limiter:
                limiter.wait()
            fam, sa = socket_target(ip, p)
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.setblocking(False)
            try:
                s.connect(sa)
                payload = get_udp_payload(p, 0)
                s.send(payload)
                sel.register(s, selectors.EVENT_READ, p)
                pending[s] = p
            except ConnectionRefusedError:
                s.close()
            except OSError as e:
                if e.errno == errno.ECONNREFUSED:
                    pass
                else:
                    pass
                s.close()

        end = time.time() + args.udp_timeout
        while pending and time.time() < end:
            events = sel.select(timeout=max(0, end - time.time()))
            if not events:
                break
            for key, _ in events:
                s = key.fileobj
                p = key.data
                pending.pop(s, None)
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    try:
                        data, _ = s.recvfrom(4096)
                        open_ports.append((p, "open", data, "udp-response"))
                    except ConnectionRefusedError:
                        pass
                    except Exception:
                        open_filtered.append(p)
                elif err == errno.ECONNREFUSED:
                    pass
                else:
                    open_filtered.append(p)
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                s.close()

        for s, p in list(pending.items()):
            err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err == 0:
                open_filtered.append(p)
            elif err == errno.ECONNREFUSED:
                pass
            else:
                open_filtered.append(p)
            try:
                sel.unregister(s)
            except Exception:
                pass
            s.close()
        sel.close()

        still = []
        for p in set(open_filtered):
            probes = UDP_PROBES.get(p, [])
            if len(probes) > 1:
                still.append(p)
        if still:
            for p in still:
                fam, sa = socket_target(ip, p)
                for idx in range(1, len(UDP_PROBES[p])):
                    if limiter:
                        limiter.wait()
                    s = socket.socket(fam, socket.SOCK_DGRAM)
                    s.settimeout(args.udp_timeout)
                    try:
                        s.connect(sa)
                        s.send(get_udp_payload(p, idx))
                        data, _ = s.recvfrom(4096)
                        open_ports.append((p, "open", data, "udp-response"))
                        break
                    except ConnectionRefusedError:
                        break
                    except socket.timeout:
                        continue
                    except OSError as e:
                        if e.errno == errno.ECONNREFUSED:
                            break
                        continue
                    finally:
                        s.close()

    return open_ports, open_filtered

# ----------------------------- Scan local -----------------------------

def scan_local_listeners(ip, args, tcp_ports_set, udp_ports_set, limiter):
    listeners = get_local_listeners()
    rows = []
    seen = set()
    for item in listeners:
        proto = item["proto"]
        port = item["port"]
        if proto == "tcp" and args.no_tcp:
            continue
        if proto == "udp" and args.no_udp:
            continue
        if proto == "tcp" and tcp_ports_set is not None and port not in tcp_ports_set:
            continue
        if proto == "udp" and udp_ports_set is not None and port not in udp_ports_set:
            continue
        key = (proto, port, item["bind"])
        if key in seen:
            continue
        seen.add(key)
        svc = SERVICE_MAP.get(port, "unknown")
        version_parts = []
        if item["bind"]:
            version_parts.append(f"bind={item['bind']}")
        if item["proc"]:
            version_parts.append(f"proc={item['proc']}" + (f"(pid={item['pid']})" if item["pid"] else ""))
        if args.banners:
            bind = item["bind"]
            if bind in ("*", "0.0.0.0", "::"):
                target_ip = "::1" if ":" in ip else "127.0.0.1"
            elif bind.startswith("127."):
                target_ip = "127.0.0.1"
            elif bind == "::1":
                target_ip = "::1"
            else:
                target_ip = bind
            if proto == "tcp":
                banner = grab_tcp_banner(target_ip, port, timeout=max(1.0, args.timeout))
                if banner:
                    version_parts.append(banner)
            else:
                version_parts.append("local UDP listener")
        version = " | ".join(x for x in version_parts if x)
        rows.append({
            "port": f"{port}/{proto}",
            "state": "open",
            "service": svc,
            "version": version,
            "reason": "local-listener"
        })
    return rows

# ----------------------------- Impressão -----------------------------

def print_host_report(ip, alive_reason, rows, hostname=None):
    hname = hostname or host_name(ip)
    print(f"Nmap scan report for {hname} ({ip})")
    print(f"Host is up ({alive_reason}).")
    if not rows:
        print("(nenhuma porta aberta encontrada na faixa escaneada)")
        print()
        return

    headers = ("PORT", "STATE", "SERVICE", "VERSION", "REASON")
    w1 = max([len(headers[0])] + [len(r["port"]) for r in rows])
    w2 = max([len(headers[1])] + [len(r["state"]) for r in rows])
    w3 = max([len(headers[2])] + [len(r["service"]) for r in rows])
    w4 = max([len(headers[3])] + [len(r["version"]) for r in rows])
    print(f"{headers[0]:<{w1}} {headers[1]:<{w2}} {headers[2]:<{w3}} {headers[3]:<{w4}} {headers[4]}")
    for r in rows:
        print(f"{r['port']:<{w1}} {r['state']:<{w2}} {r['service']:<{w3}} {r['version']:<{w4}} {r['reason']}")
    print()

# ----------------------------- Main -----------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="discover.sh",
        description="Descoberta avançada de hosts, portas TCP/UDP e serviços (IPv4/IPv6) sem nmap."
    )
    parser.add_argument("target", help="IP, CIDR, base /24 (ex.: 10.200.171), intervalo (10.200.171.1-50) ou hostname")
    parser.add_argument("-p", "--tcp-ports", default="1-65535",
                        help="Portas TCP: 'all', 'top' ou lista/intervalo (ex.: 22,80,8000-8100). Padrão: 1-65535")
    parser.add_argument("--udp-ports", default="top",
                        help="Portas UDP: 'top', 'all' ou lista/intervalo. Padrão: top")
    parser.add_argument("--udp-all", action="store_true", help="Atalho para --udp-ports all (1-65535)")
    parser.add_argument("--no-tcp", action="store_true", help="Não escanear TCP")
    parser.add_argument("--no-udp", action="store_true", help="Não escanear UDP")
    parser.add_argument("-Pn", "--all-targets", action="store_true",
                        help="Trata todos os IPs da faixa como ativos e escaneia diretamente (dispensa descoberta)")
    parser.add_argument("--timeout", type=float, default=0.6, help="Timeout TCP por lote/porta em segundos (padrão: 0.6)")
    parser.add_argument("--udp-timeout", type=float, default=1.2, help="Timeout UDP em segundos (padrão: 1.2)")
    parser.add_argument("--batch", type=int, default=2000, help="Tamanho do lote de sockets simultâneos (padrão: 2000)")
    parser.add_argument("--rate", type=float, default=0, help="Limite de sondas por segundo (0 = sem limite)")
    parser.add_argument("--retries", type=int, default=0, help="Número de retentativas para portas filtered (padrão: 0)")
    parser.add_argument("--shuffle", action="store_true", help="Randomiza a ordem das portas (útil contra IPS)")
    parser.add_argument("--source-ip", default=None, help="IP de origem local para bind")
    parser.add_argument("--no-banners", action="store_true", help="Desabilita coleta de banner/versão")
    parser.add_argument("--show-filtered", action="store_true",
                        help="Exibe também portas UDP open|filtered (sem resposta)")
    parser.add_argument("--show-all", action="store_true",
                        help="Imprime relatório mesmo para hosts sem portas abertas")
    args = parser.parse_args()

    args.banners = not args.no_banners
    if args.udp_all:
        args.udp_ports = "all"

    raise_nofile(65536)

    try:
        targets = expand_targets(args.target)
    except Exception as e:
        print(f"[-] {e}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Alvo: {args.target} ({len(targets)} endereço(s))", file=sys.stderr)

    tcp_ports = [] if args.no_tcp else parse_port_spec(args.tcp_ports, TOP_TCP_PORTS)
    udp_ports = [] if args.no_udp else parse_port_spec(args.udp_ports, TOP_UDP_PORTS)

    if args.shuffle:
        random.shuffle(tcp_ports)
        random.shuffle(udp_ports)

    local_ips = get_local_ips()
    limiter = RateLimiter(args.rate)

    alive_map = discover_hosts(targets, local_ips, args)
    alive_ips = [ip for ip in targets if ip in alive_map]
    print(f"[+] {len(alive_ips)} host(s) ativo(s): " + ", ".join(alive_ips), file=sys.stderr)

    tcp_set = set(tcp_ports) if tcp_ports else None
    udp_set = set(udp_ports) if udp_ports else None

    for ip in alive_ips:
        addr, _ = split_ip_scope(ip)
        rows = []
        if addr in local_ips:
            rows = scan_local_listeners(ip, args, tcp_set, udp_set, limiter)
        else:
            tcp_open = []
            if tcp_ports:
                tcp_open = scan_tcp_ports(ip, tcp_ports, args, limiter)
            udp_open = []
            udp_open_filtered = []
            if udp_ports:
                udp_open, udp_open_filtered = scan_udp_ports(ip, udp_ports, args, limiter)

            if args.banners and tcp_open:
                workers = min(64, max(1, len(tcp_open)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                    futs = {ex.submit(grab_tcp_banner, ip, p, max(1.2, args.timeout * 2)): p for p, _, _ in tcp_open}
                    banners = {}
                    for f in concurrent.futures.as_completed(futs):
                        p = futs[f]
                        try:
                            banners[p] = f.result()
                        except Exception:
                            banners[p] = ""
            else:
                banners = {}

            for p, st, reason in sorted(tcp_open):
                svc = SERVICE_MAP.get(p, "unknown")
                version = banners.get(p, "")
                rows.append({
                    "port": f"{p}/tcp",
                    "state": st,
                    "service": svc,
                    "version": version,
                    "reason": reason
                })

            for p, st, data, reason in sorted(udp_open):
                svc = SERVICE_MAP.get(p, "unknown")
                version = parse_udp_response(p, data)
                rows.append({
                    "port": f"{p}/udp",
                    "state": st,
                    "service": svc,
                    "version": version,
                    "reason": reason
                })

            if args.show_filtered:
                for p in sorted(set(udp_open_filtered)):
                    if any(r["port"] == f"{p}/udp" for r in rows):
                        continue
                    rows.append({
                        "port": f"{p}/udp",
                        "state": "open|filtered",
                        "service": SERVICE_MAP.get(p, "unknown"),
                        "version": "",
                        "reason": "no-response"
                    })

        if rows or args.show_all:
            print_host_report(ip, alive_map[ip], rows)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Interrompido pelo usuário.", file=sys.stderr)
        sys.exit(130)
PY
