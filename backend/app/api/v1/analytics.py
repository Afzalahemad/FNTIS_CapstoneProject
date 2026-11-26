from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.schemas.dtos import (
    AnalyticsOverviewOut, ProtocolDistributionOut, TopIpOut, TrafficTimelineOut
)
from app.analytics.analytics_service import analytics_service
from app.api.v1.deps import get_current_user
from app.models.entities import User

router = APIRouter(prefix="/analytics", tags=["Analytics"])

@router.get("/overview", response_model=AnalyticsOverviewOut)
def get_overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return analytics_service.get_overview(db)

@router.get("/protocols", response_model=ProtocolDistributionOut)
def get_protocols(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return analytics_service.get_protocol_distribution(db)

@router.get("/top-ips", response_model=TopIpOut)
def get_top_ips(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return analytics_service.get_top_ips_and_ports(db)

@router.get("/traffic-timeline", response_model=TrafficTimelineOut)
def get_traffic_timeline(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    timeline = analytics_service.get_traffic_timeline(db)
    return {"timeline": timeline}

@router.get("/size-distribution")
def get_size_distribution(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return analytics_service.get_size_distribution(db)
