import sqlite3
import os
import json
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
from app.core.config import settings

logger = logging.getLogger(__name__)

class FallbackPacketStore:
    def __init__(self):
        self.db_path = os.path.join(settings.BASE_DIR, "data", "packets_fallback.db")
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS indexed_packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                packet_id INTEGER,
                pcap_file_id INTEGER,
                capture_session_id INTEGER,
                timestamp REAL,
                datetime_iso TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                packet_length INTEGER,
                ttl INTEGER,
                tcp_flags TEXT,
                src_mac TEXT,
                dst_mac TEXT,
                ip_version INTEGER,
                tcp_seq INTEGER,
                tcp_ack INTEGER,
                dns_query TEXT,
                dns_qtype TEXT,
                http_method TEXT,
                http_host TEXT,
                http_path TEXT,
                tls_sni TEXT,
                info TEXT
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON indexed_packets(src_ip)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON indexed_packets(dst_ip)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst_port ON indexed_packets(dst_port)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_proto ON indexed_packets(protocol)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_pcap ON indexed_packets(pcap_file_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_packets_ts ON indexed_packets(timestamp)")
        conn.commit()
        conn.close()

    def store_packets(self, packets: List[Dict[str, Any]]) -> int:
        if not packets:
            return 0
        conn = self._get_connection()
        cursor = conn.cursor()
        query = """
            INSERT INTO indexed_packets (
                packet_id, pcap_file_id, capture_session_id, timestamp, datetime_iso,
                src_ip, dst_ip, src_port, dst_port, protocol, packet_length, ttl,
                tcp_flags, src_mac, dst_mac, ip_version, tcp_seq, tcp_ack,
                dns_query, dns_qtype, http_method, http_host, http_path, tls_sni, info
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = []
        for p in packets:
            rows.append((
                p.get("packet_id"),
                p.get("pcap_file_id"),
                p.get("capture_session_id"),
                p.get("timestamp"),
                p.get("datetime_iso"),
                p.get("src_ip"),
                p.get("dst_ip"),
                p.get("src_port"),
                p.get("dst_port"),
                p.get("protocol"),
                p.get("packet_length"),
                p.get("ttl"),
                p.get("tcp_flags"),
                p.get("src_mac"),
                p.get("dst_mac"),
                p.get("ip_version", 4),
                p.get("tcp_seq"),
                p.get("tcp_ack"),
                p.get("dns_query"),
                p.get("dns_qtype"),
                p.get("http_method"),
                p.get("http_host"),
                p.get("http_path"),
                p.get("tls_sni"),
                p.get("info")
            ))
        cursor.executemany(query, rows)
        conn.commit()
        conn.close()
        return len(packets)

    def search_packets(
        self,
        query_str: Optional[str] = None,
        filters: Optional[Dict[str, Any]] = None,
        page: int = 1,
        page_size: int = 50,
        sort_by: str = "timestamp",
        sort_dir: str = "desc"
    ) -> Dict[str, Any]:
        filters = filters or {}
        conn = self._get_connection()
        cursor = conn.cursor()

        where_clauses = ["1=1"]
        params = []

        # Parse query string if provided (e.g., "source_ip:192.168.1.10 AND protocol:TCP")
        if query_str and query_str.strip():
            raw = query_str.strip()
            # Support field:value tokens
            tokens = raw.replace(" AND ", " ").replace(" and ", " ").split()
            for token in tokens:
                if ":" in token:
                    field, val = token.split(":", 1)
                    field = field.strip().lower()
                    val = val.strip().strip('"').strip("'")
                    if field in ("source_ip", "src_ip"):
                        where_clauses.append("src_ip LIKE ?")
                        params.append(f"%{val}%")
                    elif field in ("destination_ip", "dst_ip"):
                        where_clauses.append("dst_ip LIKE ?")
                        params.append(f"%{val}%")
                    elif field in ("source_port", "src_port"):
                        where_clauses.append("src_port = ?")
                        params.append(int(val) if val.isdigit() else 0)
                    elif field in ("destination_port", "dst_port"):
                        where_clauses.append("dst_port = ?")
                        params.append(int(val) if val.isdigit() else 0)
                    elif field == "protocol":
                        where_clauses.append("UPPER(protocol) = ?")
                        params.append(val.upper())
                    elif field == "packet_length":
                        if val.startswith(">") or val.startswith("greater_than_"):
                            num = val.replace("greater_than_", "").replace(">", "").strip()
                            where_clauses.append("packet_length > ?")
                            params.append(int(num) if num.isdigit() else 0)
                        elif val.startswith("<") or val.startswith("less_than_"):
                            num = val.replace("less_than_", "").replace("<", "").strip()
                            where_clauses.append("packet_length < ?")
                            params.append(int(num) if num.isdigit() else 0)
                        else:
                            where_clauses.append("packet_length = ?")
                            params.append(int(val) if val.isdigit() else 0)
                else:
                    where_clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR info LIKE ? OR dns_query LIKE ?)")
                    wild = f"%{token}%"
                    params.extend([wild, wild, wild, wild, wild])

        # Apply specific filters
        if filters.get("source_ip"):
            where_clauses.append("src_ip = ?")
            params.append(filters["source_ip"])
        if filters.get("destination_ip"):
            where_clauses.append("dst_ip = ?")
            params.append(filters["destination_ip"])
        if filters.get("source_port"):
            where_clauses.append("src_port = ?")
            params.append(filters["source_port"])
        if filters.get("destination_port"):
            where_clauses.append("dst_port = ?")
            params.append(filters["destination_port"])
        if filters.get("protocol"):
            where_clauses.append("UPPER(protocol) = ?")
            params.append(filters["protocol"].upper())
        if filters.get("tcp_flag"):
            where_clauses.append("tcp_flags LIKE ?")
            params.append(f"%{filters['tcp_flag'].upper()}%")
        if filters.get("dns_query"):
            where_clauses.append("dns_query LIKE ?")
            params.append(f"%{filters['dns_query']}%")
        if filters.get("pcap_file_id"):
            where_clauses.append("pcap_file_id = ?")
            params.append(filters["pcap_file_id"])
        if filters.get("capture_session_id"):
            where_clauses.append("capture_session_id = ?")
            params.append(filters["capture_session_id"])
        if filters.get("min_length") is not None:
            where_clauses.append("packet_length >= ?")
            params.append(filters["min_length"])
        if filters.get("max_length") is not None:
            where_clauses.append("packet_length <= ?")
            params.append(filters["max_length"])
        if filters.get("time_start"):
            where_clauses.append("datetime_iso >= ?")
            params.append(str(filters["time_start"]))
        if filters.get("time_end"):
            where_clauses.append("datetime_iso <= ?")
            params.append(str(filters["time_end"]))

        where_sql = " AND ".join(where_clauses)

        # Count total
        count_sql = f"SELECT COUNT(*) FROM indexed_packets WHERE {where_sql}"
        cursor.execute(count_sql, params)
        total = cursor.fetchone()[0]

        # Valid sort columns
        valid_cols = ["timestamp", "packet_id", "packet_length", "src_ip", "dst_ip", "protocol"]
        col = sort_by if sort_by in valid_cols else "timestamp"
        direction = "DESC" if str(sort_dir).lower() == "desc" else "ASC"

        offset = (page - 1) * page_size
        data_sql = f"""
            SELECT * FROM indexed_packets 
            WHERE {where_sql} 
            ORDER BY {col} {direction} 
            LIMIT ? OFFSET ?
        """
        cursor.execute(data_sql, params + [page_size, offset])
        rows = cursor.fetchall()

        results = []
        for r in rows:
            results.append({
                "packet_id": r["packet_id"],
                "pcap_file_id": r["pcap_file_id"],
                "capture_session_id": r["capture_session_id"],
                "timestamp": r["timestamp"],
                "datetime_iso": r["datetime_iso"],
                "src_ip": r["src_ip"],
                "dst_ip": r["dst_ip"],
                "src_port": r["src_port"],
                "dst_port": r["dst_port"],
                "protocol": r["protocol"],
                "packet_length": r["packet_length"],
                "ttl": r["ttl"],
                "tcp_flags": r["tcp_flags"],
                "src_mac": r["src_mac"],
                "dst_mac": r["dst_mac"],
                "ip_version": r["ip_version"],
                "tcp_seq": r["tcp_seq"],
                "tcp_ack": r["tcp_ack"],
                "dns_query": r["dns_query"],
                "dns_qtype": r["dns_qtype"],
                "http_method": r["http_method"],
                "http_host": r["http_host"],
                "http_path": r["http_path"],
                "tls_sni": r["tls_sni"],
                "info": r["info"]
            })

        conn.close()
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "results": results
        }

    def delete_pcap_packets(self, pcap_file_id: int):
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM indexed_packets WHERE pcap_file_id = ?", (pcap_file_id,))
        conn.commit()
        conn.close()

fallback_store = FallbackPacketStore()
