import os
import random
from scapy.all import wrpcap, Ether, IP, TCP, UDP, DNS, DNSQR, Raw

SAMPLE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "data", "sample_pcaps"))
os.makedirs(SAMPLE_DIR, exist_ok=True)

def generate_sample_pcaps():
    print(f"Generating realistic sample PCAP files in: {SAMPLE_DIR}")

    # 1. Normal Corporate Traffic
    corp_path = os.path.join(SAMPLE_DIR, "corporate_normal_traffic.pcap")
    corp_packets = []
    internal_ips = [f"192.168.10.{i}" for i in range(10, 35)]
    web_servers = ["142.250.190.46", "104.244.42.1", "151.101.1.69", "13.107.42.14"]
    dns_servers = ["8.8.8.8", "1.1.1.1"]

    for _ in range(150):
        src = random.choice(internal_ips)
        dst = random.choice(web_servers)
        sport = random.randint(30000, 60000)
        
        # DNS Query
        domain = random.choice(["portal.office.com", "slack.com", "github.com", "internal.corp.local", "api.stripe.com"])
        corp_packets.append(Ether()/IP(src=src, dst=random.choice(dns_servers))/UDP(sport=sport, dport=53)/DNS(rd=1, qd=DNSQR(qname=domain)))
        
        # HTTP / TLS Session
        corp_packets.append(Ether()/IP(src=src, dst=dst)/TCP(sport=sport, dport=443, flags="S"))
        corp_packets.append(Ether()/IP(src=dst, dst=src)/TCP(sport=443, dport=sport, flags="SA"))
        corp_packets.append(Ether()/IP(src=src, dst=dst)/TCP(sport=sport, dport=443, flags="A"))
        corp_packets.append(Ether()/IP(src=src, dst=dst)/TCP(sport=sport, dport=443, flags="PA")/Raw(b"\x16\x03\x01\x00\x90\x01\x00\x00\x8c\x03\x03" + b"A"*100))

    wrpcap(corp_path, corp_packets)
    print(f"-> Created {corp_path} ({len(corp_packets)} packets)")

    # 2. Security Incident Traffic (Attacks & Heuristic Indicators)
    sec_path = os.path.join(SAMPLE_DIR, "security_incident_threats.pcap")
    sec_packets = []
    attacker_ip = "192.168.10.199"
    target_ip = "192.168.10.5"

    # A. Port Scanning (Horizontal & Vertical Probe)
    print("   Adding horizontal/vertical port scan...")
    for target_port in [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 8080, 8443]:
        sec_packets.append(Ether()/IP(src=attacker_ip, dst=target_ip)/TCP(sport=random.randint(40000, 50000), dport=target_port, flags="S"))
        # Target RST response (closed port)
        if target_port not in (80, 443, 22):
            sec_packets.append(Ether()/IP(src=target_ip, dst=attacker_ip)/TCP(sport=target_port, dport=40000, flags="R"))

    # B. C2 Beaconing to Watchlist Threat Feed IP (198.51.100.23)
    print("   Adding C2 beaconing communication...")
    for _ in range(10):
        sec_packets.append(Ether()/IP(src=target_ip, dst="198.51.100.23")/TCP(sport=random.randint(50000, 60000), dport=443, flags="PA")/Raw(b"POST /api/v1/beacon HTTP/1.1\r\nHost: c2-controller.threat.net\r\n\r\n"))

    # C. Metasploit Shell Reverse Connection on Port 4444
    print("   Adding backdoor listener on port 4444...")
    sec_packets.append(Ether()/IP(src="192.168.10.42", dst="172.16.0.99")/TCP(sport=49152, dport=4444, flags="PA")/Raw(b"sh-4.4$ whoami\nroot\n"))

    # D. DNS Exfiltration / Tunneling Anomaly (Excessively long domain names)
    print("   Adding DNS exfiltration tunneling query...")
    tunnel_domain = "a3f89b7c129e80234dfa01238491823901928301928301928301928301.exfil.data-leak.org"
    sec_packets.append(Ether()/IP(src="192.168.10.42", dst="8.8.8.8")/UDP(sport=51234, dport=53)/DNS(rd=1, qd=DNSQR(qname=tunnel_domain)))

    # E. ICMP Oversized Payload Anomaly
    print("   Adding oversized ICMP tunneling packet...")
    sec_packets.append(Ether()/IP(src=attacker_ip, dst=target_ip)/Ether()/IP(src=attacker_ip, dst=target_ip)/Raw(b"X"*1200))

    wrpcap(sec_path, sec_packets)
    print(f"-> Created {sec_path} ({len(sec_packets)} packets)")
    print("Sample generation complete!")

if __name__ == "__main__":
    generate_sample_pcaps()
