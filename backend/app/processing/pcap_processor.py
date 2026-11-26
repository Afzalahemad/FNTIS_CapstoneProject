import os
import hashlib
import logging
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from scapy.all import (
    PcapReader, IP, IPv6, TCP, UDP, ICMP, Ether, DNS, DNSQR, Raw
)
from app.core.config import settings
from app.indexing.opensearch_client import opensearch_service
from app.indexing.fallback_storage import fallback_store
from app.detection.detection_engine import detection_engine
from app.models.entities import (
    PcapFile, ProcessingJob, NetworkFlow, SecurityAlert, ProcessingStatus
)
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

class PcapProcessor:
    @staticmethod
    def calculate_file_hash(file_path: str) -> str:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
        return sha256.hexdigest()

    @staticmethod
    def parse_tcp_flags(tcp_layer) -> str:
        flags = []
        if tcp_layer.flags.S:
            flags.append("SYN")
        if tcp_layer.flags.A:
            flags.append("ACK")
        if tcp_layer.flags.F:
            flags.append("FIN")
        if tcp_layer.flags.R:
            flags.append("RST")
        if tcp_layer.flags.P:
            flags.append("PSH")
        if tcp_layer.flags.U:
            flags.append("URG")
        return " ".join(flags) if flags else "NONE"

    @staticmethod
    def extract_http_metadata(payload_bytes: bytes) -> Dict[str, Optional[str]]:
        res = {"http_method": None, "http_host": None, "http_path": None}
        try:
            if not payload_bytes:
                return res
            # Check for common HTTP methods
            methods = [b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS "]
            for m in methods:
                if payload_bytes.startswith(m):
                    lines = payload_bytes.split(b"\r\n")
                    first_line = lines[0].decode("utf-8", errors="ignore")
                    parts = first_line.split()
                    if len(parts) >= 2:
                        res["http_method"] = parts[0]
                        res["http_path"] = parts[1][:256]
                    for line in lines[1:]:
                        line_str = line.decode("utf-8", errors="ignore")
                        if line_str.lower().startswith("host:"):
                            res["http_host"] = line_str.split(":", 1)[1].strip()[:128]
                    break
        except Exception:
            pass
        return res

    @staticmethod
    def extract_tls_sni(payload_bytes: bytes) -> Optional[str]:
        try:
            # Simple TLS Client Hello SNI parser
            # TLS record type 22 (handshake), version 0x0301/0x0303, handshake type 1 (ClientHello)
            if len(payload_bytes) > 43 and payload_bytes[0] == 0x16 and payload_bytes[5] == 0x01:
                # Search for SNI extension marker
                # In ClientHello, server_name extension type is 0x00 0x00
                pos = 43  # Skip record header, client version, random
                if pos < len(payload_bytes):
                    session_id_len = payload_bytes[pos]
                    pos += 1 + session_id_len
                    if pos + 2 < len(payload_bytes):
                        cipher_suites_len = int.from_bytes(payload_bytes[pos:pos+2], "big")
                        pos += 2 + cipher_suites_len
                        if pos + 1 < len(payload_bytes):
                            comp_methods_len = payload_bytes[pos]
                            pos += 1 + comp_methods_len
                            if pos + 2 < len(payload_bytes):
                                ext_len = int.from_bytes(payload_bytes[pos:pos+2], "big")
                                pos += 2
                                ext_end = pos + ext_len
                                while pos + 4 <= ext_end and pos + 4 <= len(payload_bytes):
                                    ext_type = int.from_bytes(payload_bytes[pos:pos+2], "big")
                                    ext_data_len = int.from_bytes(payload_bytes[pos+2:pos+4], "big")
                                    pos += 4
                                    if ext_type == 0 and pos + ext_data_len <= len(payload_bytes):
                                        # SNI list
                                        if pos + 5 <= len(payload_bytes):
                                            name_len = int.from_bytes(payload_bytes[pos+3:pos+5], "big")
                                            sni_bytes = payload_bytes[pos+5:pos+5+name_len]
                                            return sni_bytes.decode("utf-8", errors="ignore")
                                    pos += ext_data_len
        except Exception:
            pass
        return None

    def process_pcap_file(
        self, 
        pcap_file_id: int, 
        file_path: str, 
        db: Session,
        job_id: Optional[int] = None
    ) -> Dict[str, Any]:
        pcap_rec = db.query(PcapFile).filter(PcapFile.id == pcap_file_id).first()
        job = db.query(ProcessingJob).filter(ProcessingJob.id == job_id).first() if job_id else None

        if not pcap_rec:
            logger.error(f"PcapFile id {pcap_file_id} not found.")
            return {"error": "PcapFile not found"}

        try:
            if job:
                job.status = ProcessingStatus.PROCESSING
                db.commit()

            pcap_rec.status = ProcessingStatus.PROCESSING
            db.commit()

            packet_count = 0
            byte_count = 0
            extracted_packets = []
            flows_map: Dict[str, Dict[str, Any]] = {}

            # Stream packets using PcapReader to keep memory footprint bounded
            with PcapReader(file_path) as reader:
                for pkt in reader:
                    packet_count += 1
                    pkt_len = len(pkt)
                    byte_count += pkt_len
                    pkt_time = float(pkt.time)
                    dt_iso = datetime.fromtimestamp(pkt_time, tz=timezone.utc).isoformat()

                    src_ip = None
                    dst_ip = None
                    src_port = None
                    dst_port = None
                    protocol = "OTHER"
                    ttl = None
                    tcp_flags = None
                    tcp_seq = None
                    tcp_ack = None
                    ip_version = 4
                    src_mac = None
                    dst_mac = None
                    dns_query = None
                    dns_qtype = None
                    http_meta = {"http_method": None, "http_host": None, "http_path": None}
                    tls_sni = None
                    info = ""

                    # Ethernet Layer
                    if pkt.haslayer(Ether):
                        src_mac = pkt[Ether].src
                        dst_mac = pkt[Ether].dst

                    # IP Layer
                    if pkt.haslayer(IP):
                        ip_layer = pkt[IP]
                        src_ip = ip_layer.src
                        dst_ip = ip_layer.dst
                        ttl = ip_layer.ttl
                        ip_version = 4
                    elif pkt.haslayer(IPv6):
                        ipv6_layer = pkt[IPv6]
                        src_ip = ipv6_layer.src
                        dst_ip = ipv6_layer.dst
                        ttl = ipv6_layer.hlim
                        ip_version = 6

                    # Transport Layer
                    raw_payload = b""
                    if pkt.haslayer(TCP):
                        tcp_layer = pkt[TCP]
                        src_port = tcp_layer.sport
                        dst_port = tcp_layer.dport
                        protocol = "TCP"
                        tcp_flags = self.parse_tcp_flags(tcp_layer)
                        tcp_seq = tcp_layer.seq
                        tcp_ack = tcp_layer.ack
                        info = f"{src_port} -> {dst_port} [{tcp_flags}] Seq={tcp_seq} Ack={tcp_ack}"
                        if pkt.haslayer(Raw):
                            raw_payload = pkt[Raw].load
                            http_meta = self.extract_http_metadata(raw_payload)
                            tls_sni = self.extract_tls_sni(raw_payload)
                            if http_meta["http_method"]:
                                protocol = "HTTP"
                                info = f"{http_meta['http_method']} {http_meta['http_host'] or ''}{http_meta['http_path'] or ''}"
                            elif tls_sni:
                                protocol = "TLS"
                                info = f"TLS ClientHello SNI={tls_sni}"
                    elif pkt.haslayer(UDP):
                        udp_layer = pkt[UDP]
                        src_port = udp_layer.sport
                        dst_port = udp_layer.dport
                        protocol = "UDP"
                        info = f"{src_port} -> {dst_port} Len={pkt_len}"
                        if pkt.haslayer(DNS):
                            protocol = "DNS"
                            dns_layer = pkt[DNS]
                            if dns_layer.haslayer(DNSQR):
                                qr = dns_layer[DNSQR]
                                qname = qr.qname.decode("utf-8", errors="ignore").rstrip(".")
                                dns_query = qname
                                dns_qtype = str(qr.qtype)
                                info = f"Standard query {dns_qtype} {qname}"
                    elif pkt.haslayer(ICMP):
                        protocol = "ICMP"
                        icmp_layer = pkt[ICMP]
                        info = f"ICMP Type={icmp_layer.type} Code={icmp_layer.code}"

                    packet_meta = {
                        "packet_id": packet_count,
                        "pcap_file_id": pcap_file_id,
                        "capture_session_id": None,
                        "timestamp": pkt_time,
                        "datetime_iso": dt_iso,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": protocol,
                        "packet_length": pkt_len,
                        "ttl": ttl,
                        "tcp_flags": tcp_flags,
                        "src_mac": src_mac,
                        "dst_mac": dst_mac,
                        "ip_version": ip_version,
                        "tcp_seq": tcp_seq,
                        "tcp_ack": tcp_ack,
                        "dns_query": dns_query,
                        "dns_qtype": dns_qtype,
                        "http_method": http_meta["http_method"],
                        "http_host": http_meta["http_host"],
                        "http_path": http_meta["http_path"],
                        "tls_sni": tls_sni,
                        "info": info
                    }
                    extracted_packets.append(packet_meta)

                    # Flow aggregation (bidirectional canonical key)
                    if src_ip and dst_ip:
                        endpoint1 = (src_ip, src_port or 0)
                        endpoint2 = (dst_ip, dst_port or 0)
                        if endpoint1 < endpoint2:
                            flow_key = f"{src_ip}:{src_port or 0}_{dst_ip}:{dst_port or 0}_{protocol}"
                        else:
                            flow_key = f"{dst_ip}:{dst_port or 0}_{src_ip}:{src_port or 0}_{protocol}"

                        if flow_key not in flows_map:
                            flows_map[flow_key] = {
                                "flow_id": flow_key,
                                "pcap_file_id": pcap_file_id,
                                "capture_session_id": None,
                                "src_ip": src_ip,
                                "dst_ip": dst_ip,
                                "src_port": src_port,
                                "dst_port": dst_port,
                                "protocol": protocol,
                                "packet_count": 0,
                                "byte_count": 0,
                                "start_time": dt_iso,
                                "end_time": dt_iso,
                                "tcp_flags": set()
                            }
                        f_entry = flows_map[flow_key]
                        f_entry["packet_count"] += 1
                        f_entry["byte_count"] += pkt_len
                        f_entry["end_time"] = dt_iso
                        if tcp_flags:
                            f_entry["tcp_flags"].update(tcp_flags.split())

            # 1. Index packet metadata
            opensearch_service.index_packets(extracted_packets)
            fallback_store.store_packets(extracted_packets)

            # 2. Build flow database models
            created_flows = []
            for f_key, f_val in flows_map.items():
                start_dt = datetime.fromisoformat(f_val["start_time"])
                end_dt = datetime.fromisoformat(f_val["end_time"])
                dur = max(0.001, (end_dt - start_dt).total_seconds())
                pkt_cnt = f_val["packet_count"]
                b_cnt = f_val["byte_count"]
                
                flow_obj = NetworkFlow(
                    flow_id=f_val["flow_id"],
                    pcap_file_id=pcap_file_id,
                    capture_session_id=None,
                    src_ip=f_val["src_ip"],
                    dst_ip=f_val["dst_ip"],
                    src_port=f_val["src_port"],
                    dst_port=f_val["dst_port"],
                    protocol=f_val["protocol"],
                    packet_count=pkt_cnt,
                    byte_count=b_cnt,
                    start_time=start_dt,
                    end_time=end_dt,
                    duration_sec=round(dur, 3),
                    avg_packet_size=round(b_cnt / pkt_cnt, 2) if pkt_cnt else 0,
                    packets_per_sec=round(pkt_cnt / dur, 2),
                    bytes_per_sec=round(b_cnt / dur, 2),
                    tcp_flags_summary=" ".join(sorted(f_val["tcp_flags"]))
                )
                db.add(flow_obj)
                created_flows.append(f_val)

            # 3. Run Security Threat Detection
            detected_alerts = detection_engine.analyze_traffic(
                packets=extracted_packets,
                flows=created_flows,
                pcap_file_id=pcap_file_id
            )
            for a_data in detected_alerts:
                alert_obj = SecurityAlert(
                    alert_id=a_data["alert_id"],
                    pcap_file_id=pcap_file_id,
                    capture_session_id=None,
                    detection_type=a_data["detection_type"],
                    severity=a_data["severity"],
                    title=a_data["title"],
                    description=a_data["description"],
                    src_ip=a_data.get("src_ip"),
                    dst_ip=a_data.get("dst_ip"),
                    src_port=a_data.get("src_port"),
                    dst_port=a_data.get("dst_port"),
                    protocol=a_data.get("protocol"),
                    timestamp=datetime.fromisoformat(a_data["timestamp"]),
                    evidence=a_data.get("evidence"),
                    status=a_data["status"]
                )
                db.add(alert_obj)

            # Update records
            pcap_rec.packet_count = packet_count
            pcap_rec.byte_count = byte_count
            pcap_rec.status = ProcessingStatus.COMPLETED
            
            if job:
                job.status = ProcessingStatus.COMPLETED
                job.progress_percent = 100.0
                job.packets_processed = packet_count
                job.flows_created = len(created_flows)
                job.alerts_generated = len(detected_alerts)
                job.completion_time = datetime.now(timezone.utc)

            db.commit()
            logger.info(f"PCAP {file_path} processed: {packet_count} packets, {len(created_flows)} flows, {len(detected_alerts)} alerts.")

            return {
                "packet_count": packet_count,
                "byte_count": byte_count,
                "flows_count": len(created_flows),
                "alerts_count": len(detected_alerts)
            }

        except Exception as e:
            logger.error(f"Error processing PCAP {file_path}: {e}", exc_info=True)
            pcap_rec.status = ProcessingStatus.FAILED
            pcap_rec.error_message = str(e)
            if job:
                job.status = ProcessingStatus.FAILED
                job.error_details = str(e)
            db.commit()
            return {"error": str(e)}

pcap_processor = PcapProcessor()
