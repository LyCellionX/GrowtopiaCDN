from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict, deque
import os
import time
import logging
import ipaddress
from threading import Thread

# Logging
logging.basicConfig(
    filename="var/ddos_protect.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# Konfigurasi
BLOCK_THRESHOLD = 80
SYN_THRESHOLD = 50
TCP_THRESHOLD = 70
UDP_THRESHOLD = 50
ICMP_THRESHOLD = 40
MONITOR_DURATION = 5
TTL_SPOOF_THRESHOLD = 32
MAX_SYN_ONLY_COUNT = 40
RATE_LIMIT = 100
RATE_WINDOW = 10
WHITELIST_IPS = {"127.0.0.1", "::1"}

# Statistik per-IP
ip_hits = defaultdict(lambda: {
    'icmp': 0, 'syn': 0, 'tcp': 0, 'udp': 0,
    'ttl_low': 0, 'syn_only': 0,
    'timestamps': deque(maxlen=RATE_LIMIT+10),
    'sizes': deque(maxlen=30),
    'spike_window': deque(maxlen=100),
    'suspicious_port': 0
})

# IP yang diblok
blocked_ips = {}

def block_ip(ip):
    if ip in WHITELIST_IPS:
        logging.info(f"🛡️ IP {ip} dalam whitelist, dilewati.")
        return
    if ip not in blocked_ips:
        logging.warning(f"🔒 Memblokir IP: {ip}")
        blocked_ips[ip] = time.time()

        rules = [
            f"iptables -A INPUT -s {ip} -m conntrack --ctstate NEW -j DROP",
            f"iptables -A INPUT -s {ip} -m recent --set --name ddosblocklist",
            f"iptables -A INPUT -s {ip} -m recent --update --seconds 60 --hitcount 1 --name ddosblocklist -j DROP",
            f"iptables -A INPUT -s {ip} -p tcp --syn -j DROP",
            f"iptables -A INPUT -s {ip} -p tcp -j DROP",
            f"iptables -A INPUT -s {ip} -p udp -j DROP",
            f"iptables -A INPUT -s {ip} -p icmp -j DROP",
            f"iptables -A INPUT -s {ip} -j DROP"
        ]
        for cmd in rules:
            os.system(f"{cmd} 2>/dev/null")

def is_valid_ip(ip):
    try:
        return ip != "0.0.0.0" and ipaddress.ip_address(ip)
    except ValueError:
        return False

def monitor_packet(pkt):
    if IP not in pkt:
        return
    ip_src = pkt[IP].src
    if not is_valid_ip(ip_src) or ip_src in WHITELIST_IPS:
        return

    ttl = pkt[IP].ttl
    now = time.time()

    data = ip_hits[ip_src]
    data['last_seen'] = now
    data.setdefault('first_seen', now)

    if ttl < TTL_SPOOF_THRESHOLD:
        data['ttl_low'] += 1

    if TCP in pkt:
        flags = pkt[TCP].flags
        if flags == "S":
            data['syn'] += 1
            data['syn_only'] += 1
        elif flags == "A":
            data['syn_only'] = 0
        data['tcp'] += 1
        if pkt[TCP].dport in [2053, 3199]:
            data['suspicious_port'] += 1

    elif UDP in pkt:
        data['udp'] += 1
        if pkt[UDP].dport in [2053, 3199]:
            data['suspicious_port'] += 1

    elif ICMP in pkt:
        data['icmp'] += 1

    data['sizes'].append(len(pkt))
    data['timestamps'].append(now)
    data['spike_window'].append(now)

    # Rate limit
    recent = [t for t in data['timestamps'] if now - t < RATE_WINDOW]
    if len(recent) > RATE_LIMIT:
        block_ip(ip_src)

def evaluate_hits():
    now = time.time()
    for ip, data in list(ip_hits.items()):
        if ip in WHITELIST_IPS:
            continue

        total = data['icmp'] + data['syn'] + data['tcp'] + data['udp']
        spoofed = data['ttl_low'] > 3 or data['syn_only'] > MAX_SYN_ONLY_COUNT
        socks_attack = data['suspicious_port'] > 2
        aggressive_start = (now - data.get('first_seen', now)) < 60 and total > 50
        spike = len([ts for ts in data['spike_window'] if now - ts < 1]) > 60

        if (total > BLOCK_THRESHOLD or spoofed or socks_attack or
            data['syn'] > SYN_THRESHOLD or data['tcp'] > TCP_THRESHOLD or
            data['udp'] > UDP_THRESHOLD or data['icmp'] > ICMP_THRESHOLD or
            aggressive_start or spike):
            block_ip(ip)

        # Cleanup IP spoof / socks5 IP auto destroy
        if now - data.get('last_seen', now) > 60:
            ip_hits.pop(ip, None)

def background_evaluator():
    while True:
        time.sleep(MONITOR_DURATION)
        evaluate_hits()

def main():
    print("🔥 Lyy")

    Thread(target=background_evaluator, daemon=True).start()

    try:
        sniff(
            filter="tcp or udp or icmp",
            prn=monitor_packet,
            store=0
        )
    except KeyboardInterrupt:
        print("\n[!] Monitoring dihentikan.")

if __name__ == "__main__":
    main()
