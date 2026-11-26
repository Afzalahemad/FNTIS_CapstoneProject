from typing import List, Dict, Any
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.entities import SearchHistory, User
from app.schemas.dtos import SearchRequest, SearchResponse
from app.api.v1.deps import get_current_user
from app.indexing.opensearch_client import opensearch_service

router = APIRouter(prefix="/search", tags=["Traffic Search"])

@router.post("/packets", response_model=SearchResponse)
def search_packets(
    req: SearchRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    filters = {
        "source_ip": req.source_ip,
        "destination_ip": req.destination_ip,
        "source_port": req.source_port,
        "destination_port": req.destination_port,
        "protocol": req.protocol,
        "min_length": req.min_length,
        "max_length": req.max_length,
        "tcp_flag": req.tcp_flag,
        "dns_query": req.dns_query,
        "time_start": req.time_start.isoformat() if req.time_start else None,
        "time_end": req.time_end.isoformat() if req.time_end else None,
        "pcap_file_id": req.pcap_file_id,
        "capture_session_id": req.capture_session_id
    }
    # Clean None
    filters = {k: v for k, v in filters.items() if v is not None}

    results = opensearch_service.search_packets(
        query_str=req.query,
        filters=filters,
        page=req.page,
        page_size=req.page_size,
        sort_by=req.sort_by,
        sort_dir=req.sort_dir
    )

    # Log search history
    query_repr = req.query or " | ".join(f"{k}={v}" for k, v in filters.items()) or "All Packets"
    history = SearchHistory(
        user_id=current_user.id,
        query_string=query_repr[:512],
        filter_params=filters,
        result_count=results.get("total", 0)
    )
    db.add(history)
    db.commit()

    return results

@router.get("/history")
def get_search_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    history_records = (
        db.query(SearchHistory)
        .filter(SearchHistory.user_id == current_user.id)
        .order_by(SearchHistory.created_at.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": h.id,
            "query": h.query_string,
            "result_count": h.result_count,
            "created_at": h.created_at
        }
        for h in history_records
    ]
