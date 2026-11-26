import logging
import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from opensearchpy import OpenSearch, RequestsHttpConnection
from opensearchpy.helpers import bulk
from app.core.config import settings

logger = logging.getLogger(__name__)

PACKETS_INDEX = "netpulse-packets"
FLOWS_INDEX = "netpulse-flows"
ALERTS_INDEX = "netpulse-alerts"

class OpenSearchService:
    def __init__(self):
        self.client: Optional[OpenSearch] = None
        self.is_connected: bool = False
        self._init_connection()

    def _init_connection(self):
        try:
            auth = (settings.OPENSEARCH_USER, settings.OPENSEARCH_PASSWORD)
            self.client = OpenSearch(
                hosts=[{'host': settings.OPENSEARCH_HOST, 'port': settings.OPENSEARCH_PORT}],
                http_compress=True,
                http_auth=auth,
                use_ssl=settings.OPENSEARCH_USE_SSL,
                verify_certs=settings.OPENSEARCH_VERIFY_CERTS,
                ssl_assert_hostname=False,
                ssl_show_warn=False,
                connection_class=RequestsHttpConnection,
                timeout=5
            )
            if self.client.ping():
                self.is_connected = True
                logger.info("Successfully connected to OpenSearch cluster.")
                self.create_indices()
            else:
                self.is_connected = False
                logger.warning("OpenSearch ping failed. Fallback search mode active.")
        except Exception as e:
            self.is_connected = False
            logger.warning(f"OpenSearch unavailable ({e}). Fallback search mode active.")

    def create_indices(self):
        if not self.is_connected or not self.client:
            return

        packet_mapping = {
            "mappings": {
                "properties": {
                    "packet_id": {"type": "integer"},
                    "pcap_file_id": {"type": "integer"},
                    "capture_session_id": {"type": "integer"},
                    "timestamp": {"type": "double"},
                    "datetime_iso": {"type": "date"},
                    "src_ip": {"type": "ip"},
                    "dst_ip": {"type": "ip"},
                    "src_port": {"type": "integer"},
                    "dst_port": {"type": "integer"},
                    "protocol": {"type": "keyword"},
                    "packet_length": {"type": "integer"},
                    "ttl": {"type": "integer"},
                    "tcp_flags": {"type": "keyword"},
                    "src_mac": {"type": "keyword"},
                    "dst_mac": {"type": "keyword"},
                    "ip_version": {"type": "integer"},
                    "tcp_seq": {"type": "long"},
                    "tcp_ack": {"type": "long"},
                    "dns_query": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "dns_qtype": {"type": "keyword"},
                    "http_method": {"type": "keyword"},
                    "http_host": {"type": "keyword"},
                    "http_path": {"type": "text"},
                    "tls_sni": {"type": "keyword"},
                    "info": {"type": "text"}
                }
            }
        }

        flow_mapping = {
            "mappings": {
                "properties": {
                    "flow_id": {"type": "keyword"},
                    "pcap_file_id": {"type": "integer"},
                    "capture_session_id": {"type": "integer"},
                    "src_ip": {"type": "ip"},
                    "dst_ip": {"type": "ip"},
                    "src_port": {"type": "integer"},
                    "dst_port": {"type": "integer"},
                    "protocol": {"type": "keyword"},
                    "packet_count": {"type": "integer"},
                    "byte_count": {"type": "integer"},
                    "start_time": {"type": "date"},
                    "end_time": {"type": "date"},
                    "duration_sec": {"type": "float"},
                    "avg_packet_size": {"type": "float"},
                    "packets_per_sec": {"type": "float"},
                    "bytes_per_sec": {"type": "float"},
                    "tcp_flags_summary": {"type": "keyword"}
                }
            }
        }

        for idx_name, mapping in [(PACKETS_INDEX, packet_mapping), (FLOWS_INDEX, flow_mapping)]:
            try:
                if not self.client.indices.exists(index=idx_name):
                    self.client.indices.create(index=idx_name, body=mapping)
                    logger.info(f"Created OpenSearch index: {idx_name}")
            except Exception as e:
                logger.error(f"Error creating index {idx_name}: {e}")

    def index_packets(self, packets: List[Dict[str, Any]]) -> int:
        if not packets:
            return 0
        if self.is_connected and self.client:
            try:
                actions = [
                    {
                        "_index": PACKETS_INDEX,
                        "_id": f"{p.get('pcap_file_id', 0)}_{p.get('packet_id')}",
                        "_source": p
                    }
                    for p in packets
                ]
                success, _ = bulk(self.client, actions, raise_on_error=False)
                return success
            except Exception as e:
                logger.error(f"Failed to bulk index packets into OpenSearch: {e}")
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
        
        # If OpenSearch is connected, query it
        if self.is_connected and self.client:
            try:
                must_clauses = []
                
                # Query string parsing
                if query_str and query_str.strip():
                    must_clauses.append({
                        "query_string": {
                            "query": query_str.strip(),
                            "default_operator": "AND"
                        }
                    })
                
                # Filters
                if filters.get("source_ip"):
                    must_clauses.append({"term": {"src_ip": filters["source_ip"]}})
                if filters.get("destination_ip"):
                    must_clauses.append({"term": {"dst_ip": filters["destination_ip"]}})
                if filters.get("source_port"):
                    must_clauses.append({"term": {"src_port": filters["source_port"]}})
                if filters.get("destination_port"):
                    must_clauses.append({"term": {"dst_port": filters["destination_port"]}})
                if filters.get("protocol"):
                    must_clauses.append({"term": {"protocol": filters["protocol"].upper()}})
                if filters.get("tcp_flag"):
                    must_clauses.append({"wildcard": {"tcp_flags": f"*{filters['tcp_flag'].upper()}*"}})
                if filters.get("dns_query"):
                    must_clauses.append({"wildcard": {"dns_query.keyword": f"*{filters['dns_query']}*"}})
                if filters.get("pcap_file_id"):
                    must_clauses.append({"term": {"pcap_file_id": filters["pcap_file_id"]}})
                if filters.get("capture_session_id"):
                    must_clauses.append({"term": {"capture_session_id": filters["capture_session_id"]}})

                # Range filters
                range_conditions = {}
                if filters.get("min_length") is not None:
                    range_conditions["gte"] = filters["min_length"]
                if filters.get("max_length") is not None:
                    range_conditions["lte"] = filters["max_length"]
                if range_conditions:
                    must_clauses.append({"range": {"packet_length": range_conditions}})

                time_range = {}
                if filters.get("time_start"):
                    time_range["gte"] = filters["time_start"]
                if filters.get("time_end"):
                    time_range["lte"] = filters["time_end"]
                if time_range:
                    must_clauses.append({"range": {"datetime_iso": time_range}})

                query_body = {
                    "query": {"bool": {"must": must_clauses if must_clauses else [{"match_all": {}}]}},
                    "from": (page - 1) * page_size,
                    "size": page_size,
                    "sort": [{sort_by: {"order": sort_dir}}]
                }

                response = self.client.search(index=PACKETS_INDEX, body=query_body)
                total = response["hits"]["total"]["value"]
                hits = [h["_source"] for h in response["hits"]["hits"]]
                return {
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                    "results": hits
                }
            except Exception as e:
                logger.error(f"OpenSearch search error: {e}")

        # Fallback database / storage search
        from app.indexing.fallback_storage import fallback_store
        return fallback_store.search_packets(
            query_str=query_str,
            filters=filters,
            page=page,
            page_size=page_size,
            sort_by=sort_by,
            sort_dir=sort_dir
        )

# Global OpenSearch instance
opensearch_service = OpenSearchService()
