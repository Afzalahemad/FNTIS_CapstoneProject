from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.entities import User, PcapFile
from app.schemas.dtos import SearchResponse, PacketDetailOut
from app.api.v1.deps import get_current_user
from app.indexing.opensearch_client import opensearch_service
from scapy.all import PcapReader

router = APIRouter(prefix="/packets", tags=["Packets"])

@router.get("", response_model=SearchResponse)
def list_packets(
    query: Optional[str] = Query(None),
    pcap_file_id: Optional[int] = Query(None),
    capture_session_id: Optional[int] = Query(None),
    protocol: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    src_port: Optional[int] = Query(None),
    dst_port: Optional[int] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    sort_by: str = Query("timestamp"),
    sort_dir: str = Query("desc"),
    current_user: User = Depends(get_current_user)
):
    filters = {
        "pcap_file_id": pcap_file_id,
        "capture_session_id": capture_session_id,
        "protocol": protocol,
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port
    }
    # Clean None values
    filters = {k: v for k, v in filters.items() if v is not None}

    results = opensearch_service.search_packets(
        query_str=query,
        filters=filters,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_dir=sort_dir
    )
    return results

@router.get("/{pcap_file_id}/{packet_id}", response_model=PacketDetailOut)
def get_packet_detail(
    pcap_file_id: int,
    packet_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    pcap = db.query(PcapFile).filter(PcapFile.id == pcap_file_id).first()
    if not pcap:
        raise HTTPException(status_code=404, detail="Associated PCAP file not found.")

    # Search for metadata
    meta_res = opensearch_service.search_packets(
        filters={"pcap_file_id": pcap_file_id},
        page=1,
        page_size=1
    )
    # Target search
    matched_meta = None
    res = opensearch_service.search_packets(
        query_str=f"packet_id:{packet_id}",
        filters={"pcap_file_id": pcap_file_id},
        page=1,
        page_size=1
    )
    if res["results"]:
        matched_meta = res["results"][0]

    # Open raw PCAP and extract specific packet layers
    layers = []
    hex_preview = None
    try:
        cur_id = 0
        with PcapReader(pcap.file_path) as reader:
            for pkt in reader:
                cur_id += 1
                if cur_id == packet_id:
                    # Extract layer names
                    cur_layer = pkt
                    while cur_layer:
                        layers.append(cur_layer.name)
                        cur_layer = cur_layer.payload
                        if not cur_layer or cur_layer.name == "NoPayload":
                            break
                    raw_bytes = bytes(pkt)
                    hex_preview = " ".join(f"{b:02x}" for b in raw_bytes[:256])
                    if len(raw_bytes) > 256:
                        hex_preview += " ... [truncated]"
                    break
    except Exception:
        layers = ["Ethernet", matched_meta.get("protocol", "IP")] if matched_meta else ["Ethernet"]

    if not matched_meta:
        raise HTTPException(status_code=404, detail=f"Packet #{packet_id} not found in PCAP {pcap_file_id}.")

    detail = dict(matched_meta)
    detail["layers"] = layers
    detail["payload_hex_preview"] = hex_preview
    return detail
