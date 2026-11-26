from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.entities import NetworkFlow, User
from app.schemas.dtos import NetworkFlowOut
from app.api.v1.deps import get_current_user

router = APIRouter(prefix="/flows", tags=["Network Flows"])

@router.get("", response_model=List[NetworkFlowOut])
def list_flows(
    pcap_file_id: Optional[int] = Query(None),
    capture_session_id: Optional[int] = Query(None),
    protocol: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    port: Optional[int] = Query(None),
    min_packets: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = db.query(NetworkFlow)
    if pcap_file_id:
        query = query.filter(NetworkFlow.pcap_file_id == pcap_file_id)
    if capture_session_id:
        query = query.filter(NetworkFlow.capture_session_id == capture_session_id)
    if protocol:
        query = query.filter(NetworkFlow.protocol.ilike(f"%{protocol}%"))
    if src_ip:
        query = query.filter(NetworkFlow.src_ip == src_ip)
    if dst_ip:
        query = query.filter(NetworkFlow.dst_ip == dst_ip)
    if port:
        query = query.filter((NetworkFlow.src_port == port) | (NetworkFlow.dst_port == port))
    if min_packets:
        query = query.filter(NetworkFlow.packet_count >= min_packets)

    return query.order_by(NetworkFlow.packet_count.desc()).offset(offset).limit(limit).all()

@router.get("/{id}", response_model=NetworkFlowOut)
def get_flow(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    flow = db.query(NetworkFlow).filter(NetworkFlow.id == id).first()
    if not flow:
        raise HTTPException(status_code=404, detail="Network flow record not found.")
    return flow
