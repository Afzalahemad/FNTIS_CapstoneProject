import logging
import uuid
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.core.config import settings
from app.models.entities import AlertSeverity, AlertStatus

logger = logging.getLogger(__name__)

# Known test suspicious IP addresses / C2 list for demonstration
SUSPICIOUS_IP_WATCHLIST = {
    "198.51.100.23": "Known C2 Command Server (Simulated Threat Feed)",
    "203.0.113.88": "Known Botnet Controller (Simulated Threat Feed)",
    "185.220.101.5": "Known Malicious Scanner Node",
    "45.154.255.99": "Suspicious Scanning Infrastructure"
}

class SecurityDetectionEngine:
    def __init__(self):
        self.port_scan_threshold = settings.PORT_SCAN_THRESHOLD
        self.syn_flood_threshold = settings.SYN_FLOOD_THRESHOLD
        self.suspicious_ports = set(settings.SUSPICIOUS_PORTS)

    def analyze_traffic(
        self, 
        packets: List[Dict[str, Any]], 
        flows: List[Dict[str, Any]],
        pcap_file_id: Optional[int] = None,
        capture_session_id: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        alerts = []
        if not packets:
            return alerts

        # Aggregation structures
        src_port_scan_map: Dict[str, set] = {}
        src_syn_count: Dict[str, int] = {}
        src_rst_count: Dict[str, int] = {}
        dns_query_counts: Dict[str, int] = {}
        icmp_packet_counts: Dict[str, int] = {}

        for p in packets:
            src_ip = p.get("src_ip")
            dst_ip = p.get("dst_ip")
            dst_port = p.get("dst_port")
            protocol = p.get("protocol", "").upper()
            tcp_flags = p.get("tcp_flags") or ""
            length = p.get("packet_length", 0)
            dns_query = p.get("dns_query")
            ts = p.get("datetime_iso") or datetime.now(timezone.utc).isoformat()

            if not src_ip:
                continue

            # 1. Suspicious Port Check
            if dst_port and dst_port in self.suspicious_ports:
                alerts.append({
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "pcap_file_id": pcap_file_id,
                    "capture_session_id": capture_session_id,
                    "detection_type": "SUSPICIOUS_PORT_ACTIVITY",
                    "severity": AlertSeverity.HIGH,
                    "title": f"Traffic Directed to High-Risk Port {dst_port}",
                    "description": f"Source {src_ip} initiated {protocol} communication targeting port {dst_port}, which is flagged on the security watchlist.",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": p.get("src_port"),
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "timestamp": ts,
                    "evidence": {
                        "port": dst_port,
                        "packet_id": p.get("packet_id"),
                        "protocol": protocol,
                        "length": length
                    },
                    "status": AlertStatus.NEW
                })

            # 2. Suspicious IP Watchlist Check
            for check_ip in (src_ip, dst_ip):
                if check_ip in SUSPICIOUS_IP_WATCHLIST:
                    feed_desc = SUSPICIOUS_IP_WATCHLIST[check_ip]
                    alerts.append({
                        "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                        "pcap_file_id": pcap_file_id,
                        "capture_session_id": capture_session_id,
                        "detection_type": "SUSPICIOUS_IP_ACTIVITY",
                        "severity": AlertSeverity.CRITICAL if check_ip == dst_ip else AlertSeverity.HIGH,
                        "title": f"Communication with Threat Feed IP: {check_ip}",
                        "description": f"Packet exchanged with IP {check_ip} classified as: {feed_desc}.",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": p.get("src_port"),
                        "dst_port": dst_port,
                        "protocol": protocol,
                        "timestamp": ts,
                        "evidence": {
                            "matched_ip": check_ip,
                            "classification": feed_desc,
                            "packet_id": p.get("packet_id")
                        },
                        "status": AlertStatus.NEW
                    })

            # 3. DNS Anomalies Check
            if protocol == "DNS" and dns_query:
                dns_query_counts[src_ip] = dns_query_counts.get(src_ip, 0) + 1
                # Abnormally long domain query (potential DGA or DNS Exfiltration / Tunneling)
                if len(dns_query) > settings.SUSPICIOUS_DOMAIN_LENGTH:
                    alerts.append({
                        "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                        "pcap_file_id": pcap_file_id,
                        "capture_session_id": capture_session_id,
                        "detection_type": "DNS_ANOMALY",
                        "severity": AlertSeverity.HIGH,
                        "title": "DNS Tunneling / DGA Query Indicator Detected",
                        "description": f"Host {src_ip} queried abnormally long domain '{dns_query}' ({len(dns_query)} chars), indicative of DNS data tunneling or DGA malware activity.",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": p.get("src_port"),
                        "dst_port": dst_port,
                        "protocol": "DNS",
                        "timestamp": ts,
                        "evidence": {
                            "query": dns_query,
                            "query_length": len(dns_query),
                            "packet_id": p.get("packet_id")
                        },
                        "status": AlertStatus.NEW
                    })

            # 4. Port Scanning Tracker
            if dst_port:
                if src_ip not in src_port_scan_map:
                    src_port_scan_map[src_ip] = set()
                src_port_scan_map[src_ip].add(dst_port)

            # 5. SYN Flood Tracker
            if "SYN" in tcp_flags and "ACK" not in tcp_flags:
                src_syn_count[src_ip] = src_syn_count.get(src_ip, 0) + 1

            # 6. Connection Failure / RST Tracker
            if "RST" in tcp_flags:
                src_rst_count[src_ip] = src_rst_count.get(src_ip, 0) + 1

            # 7. ICMP Anomaly Tracker
            if protocol == "ICMP":
                icmp_packet_counts[src_ip] = icmp_packet_counts.get(src_ip, 0) + 1
                if length > 1000:
                    alerts.append({
                        "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                        "pcap_file_id": pcap_file_id,
                        "capture_session_id": capture_session_id,
                        "detection_type": "ICMP_ANOMALY",
                        "severity": AlertSeverity.MEDIUM,
                        "title": f"Oversized ICMP Packet Detected ({length} bytes)",
                        "description": f"Host {src_ip} sent oversized ICMP packet ({length} bytes) to {dst_ip}. Potential ICMP tunneling or covert channel payload.",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "protocol": "ICMP",
                        "timestamp": ts,
                        "evidence": {"packet_length": length, "packet_id": p.get("packet_id")},
                        "status": AlertStatus.NEW
                    })

        # Evaluate Port Scans
        for s_ip, ports in src_port_scan_map.items():
            if len(ports) >= self.port_scan_threshold:
                sample_ports = sorted(list(ports))[:10]
                alerts.append({
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "pcap_file_id": pcap_file_id,
                    "capture_session_id": capture_session_id,
                    "detection_type": "PORT_SCAN",
                    "severity": AlertSeverity.HIGH,
                    "title": f"Horizontal/Vertical Port Scan from {s_ip}",
                    "description": f"Source {s_ip} scanned {len(ports)} unique destination ports in this capture window. Sample ports: {sample_ports}.",
                    "src_ip": s_ip,
                    "dst_ip": None,
                    "protocol": "TCP/UDP",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evidence": {
                        "scanned_port_count": len(ports),
                        "sample_ports": sample_ports
                    },
                    "status": AlertStatus.NEW
                })

        # Evaluate SYN Floods
        for s_ip, count in src_syn_count.items():
            if count >= self.syn_flood_threshold:
                alerts.append({
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "pcap_file_id": pcap_file_id,
                    "capture_session_id": capture_session_id,
                    "detection_type": "SYN_FLOOD",
                    "severity": AlertSeverity.CRITICAL,
                    "title": f"Possible TCP SYN Flood / DoS Indicator from {s_ip}",
                    "description": f"Source {s_ip} emitted {count} TCP SYN packets with no completion handshakes, characteristic of SYN flood denial-of-service attempts.",
                    "src_ip": s_ip,
                    "dst_ip": None,
                    "protocol": "TCP",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evidence": {"syn_packet_count": count},
                    "status": AlertStatus.NEW
                })

        # Evaluate Connection Failures / RST Bursts
        for s_ip, count in src_rst_count.items():
            if count >= 30:
                alerts.append({
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "pcap_file_id": pcap_file_id,
                    "capture_session_id": capture_session_id,
                    "detection_type": "CONNECTION_FAILURE_BURST",
                    "severity": AlertSeverity.MEDIUM,
                    "title": f"Repeated Connection Failures / RST Spikes ({count} RSTs)",
                    "description": f"Host {s_ip} generated {count} TCP connection resets. May indicate aggressive probing or host termination.",
                    "src_ip": s_ip,
                    "protocol": "TCP",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evidence": {"rst_packet_count": count},
                    "status": AlertStatus.NEW
                })

        # Evaluate ICMP Ping Sweeps
        for s_ip, count in icmp_packet_counts.items():
            if count >= 25:
                alerts.append({
                    "alert_id": f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    "pcap_file_id": pcap_file_id,
                    "capture_session_id": capture_session_id,
                    "detection_type": "ICMP_ANOMALY",
                    "severity": AlertSeverity.LOW,
                    "title": f"ICMP Echo Request Sweep Detected ({count} packets)",
                    "description": f"Host {s_ip} conducted repeated ICMP echo queries, indicative of subnet discovery or host ping sweeps.",
                    "src_ip": s_ip,
                    "protocol": "ICMP",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evidence": {"icmp_count": count},
                    "status": AlertStatus.NEW
                })

        # Deduplicate alerts based on (detection_type, src_ip, dst_port)
        unique_alerts = []
        seen = set()
        for a in alerts:
            key = (a["detection_type"], a.get("src_ip"), a.get("dst_port"))
            if key not in seen:
                seen.add(key)
                unique_alerts.append(a)

        return unique_alerts

detection_engine = SecurityDetectionEngine()
