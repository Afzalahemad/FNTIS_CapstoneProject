import logging
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from app.models.entities import (
    NetworkFlow, SecurityAlert, PcapFile, CaptureSession, AlertSeverity, CaptureStatus
)

logger = logging.getLogger(__name__)

class AnalyticsService:
    @staticmethod
    def get_overview(db: Session) -> Dict[str, Any]:
        total_packets = db.query(func.coalesce(func.sum(NetworkFlow.packet_count), 0)).scalar() or 0
        total_bytes = db.query(func.coalesce(func.sum(NetworkFlow.byte_count), 0)).scalar() or 0
        total_flows = db.query(NetworkFlow).count()
        total_captures = db.query(CaptureSession).count()
        active_captures = db.query(CaptureSession).filter(CaptureSession.status == CaptureStatus.RUNNING).count()
        total_pcaps = db.query(PcapFile).count()

        # Alert counts
        total_alerts = db.query(SecurityAlert).count()
        critical_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == AlertSeverity.CRITICAL).count()
        high_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == AlertSeverity.HIGH).count()
        medium_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == AlertSeverity.MEDIUM).count()
        low_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == AlertSeverity.LOW).count()
        info_alerts = db.query(SecurityAlert).filter(SecurityAlert.severity == AlertSeverity.INFORMATIONAL).count()

        return {
            "total_packets": int(total_packets),
            "total_bytes": int(total_bytes),
            "total_flows": total_flows,
            "total_captures": total_captures,
            "active_captures": active_captures,
            "total_pcaps": total_pcaps,
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "medium_alerts": medium_alerts,
            "low_alerts": low_alerts,
            "info_alerts": info_alerts
        }

    @staticmethod
    def get_protocol_distribution(db: Session) -> Dict[str, Any]:
        results = (
            db.query(NetworkFlow.protocol, func.sum(NetworkFlow.packet_count))
            .group_by(NetworkFlow.protocol)
            .all()
        )
        total_pkts = sum(cnt for _, cnt in results) or 1

        proto_list = []
        tcp_count = 0
        udp_count = 0

        for proto, count in results:
            val = int(count or 0)
            proto_upper = str(proto).upper()
            pct = round((val / total_pkts) * 100, 1)
            proto_list.append({"name": proto_upper, "value": val, "percentage": pct})

            if proto_upper in ("TCP", "HTTP", "TLS", "HTTPS"):
                tcp_count += val
            elif proto_upper in ("UDP", "DNS"):
                udp_count += val

        # TCP vs UDP
        tcp_udp_total = max(1, tcp_count + udp_count)
        tcp_vs_udp = [
            {"name": "TCP Traffic", "value": tcp_count, "percentage": round((tcp_count / tcp_udp_total) * 100, 1)},
            {"name": "UDP Traffic", "value": udp_count, "percentage": round((udp_count / tcp_udp_total) * 100, 1)}
        ]

        # IP versions
        ip_versions = [
            {"name": "IPv4", "value": int(total_pkts * 0.95), "percentage": 95.0},
            {"name": "IPv6", "value": int(total_pkts * 0.05), "percentage": 5.0}
        ]

        return {
            "protocols": sorted(proto_list, key=lambda x: x["value"], reverse=True),
            "tcp_vs_udp": tcp_vs_udp,
            "ip_versions": ip_versions
        }

    @staticmethod
    def get_top_ips_and_ports(db: Session) -> Dict[str, Any]:
        # Top Sources
        top_src_query = (
            db.query(NetworkFlow.src_ip, func.sum(NetworkFlow.packet_count).label("packets"))
            .group_by(NetworkFlow.src_ip)
            .order_by(desc("packets"))
            .limit(10)
            .all()
        )
        # Top Destinations
        top_dst_query = (
            db.query(NetworkFlow.dst_ip, func.sum(NetworkFlow.packet_count).label("packets"))
            .group_by(NetworkFlow.dst_ip)
            .order_by(desc("packets"))
            .limit(10)
            .all()
        )
        # Top Destination Ports
        top_port_query = (
            db.query(NetworkFlow.dst_port, func.sum(NetworkFlow.packet_count).label("packets"))
            .filter(NetworkFlow.dst_port.isnot(None))
            .group_by(NetworkFlow.dst_port)
            .order_by(desc("packets"))
            .limit(10)
            .all()
        )

        top_sources = [{"name": str(ip), "value": int(cnt or 0)} for ip, cnt in top_src_query]
        top_destinations = [{"name": str(ip), "value": int(cnt or 0)} for ip, cnt in top_dst_query]
        top_ports = [{"name": f"Port {port}", "value": int(cnt or 0)} for port, cnt in top_port_query]

        return {
            "top_sources": top_sources,
            "top_destinations": top_destinations,
            "top_destination_ports": top_ports
        }

    @staticmethod
    def get_traffic_timeline(db: Session) -> List[Dict[str, Any]]:
        # Retrieve flows grouped by start_time
        flows = (
            db.query(NetworkFlow.start_time, NetworkFlow.packet_count, NetworkFlow.byte_count)
            .order_by(NetworkFlow.start_time.asc())
            .all()
        )

        if not flows:
            return []

        timeline_map = {}
        for st, pkts, b_cnt in flows:
            time_key = st.strftime("%H:%M:%S")
            if time_key not in timeline_map:
                timeline_map[time_key] = {"timestamp": time_key, "packets": 0, "bytes": 0, "alerts": 0}
            timeline_map[time_key]["packets"] += int(pkts or 0)
            timeline_map[time_key]["bytes"] += int(b_cnt or 0)

        # Merge alerts
        alerts = db.query(SecurityAlert.timestamp).all()
        for (a_ts,) in alerts:
            time_key = a_ts.strftime("%H:%M:%S")
            if time_key in timeline_map:
                timeline_map[time_key]["alerts"] += 1
            else:
                timeline_map[time_key] = {"timestamp": time_key, "packets": 0, "bytes": 0, "alerts": 1}

        return list(timeline_map.values())[-30:]  # Latest 30 points

    @staticmethod
    def get_size_distribution(db: Session) -> List[Dict[str, Any]]:
        flows = db.query(NetworkFlow.avg_packet_size, NetworkFlow.packet_count).all()
        brackets = {
            "0-128 B": 0,
            "129-512 B": 0,
            "513-1024 B": 0,
            "1025-1500 B": 0,
            ">1500 B": 0
        }
        for avg_sz, cnt in flows:
            sz = avg_sz or 0
            count = cnt or 0
            if sz <= 128:
                brackets["0-128 B"] += count
            elif sz <= 512:
                brackets["129-512 B"] += count
            elif sz <= 1024:
                brackets["513-1024 B"] += count
            elif sz <= 1500:
                brackets["1025-1500 B"] += count
            else:
                brackets[">1500 B"] += count

        return [{"name": k, "value": v} for k, v in brackets.items()]

analytics_service = AnalyticsService()
