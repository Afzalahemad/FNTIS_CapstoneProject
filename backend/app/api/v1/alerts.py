from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.entities import (
    SecurityAlert, AlertNote, User, UserRole, AlertSeverity, AlertStatus
)
from app.schemas.dtos import (
    SecurityAlertOut, AlertUpdateStatus, AlertNoteCreate, AlertNoteOut
)
from app.api.v1.deps import get_current_user, require_roles

router = APIRouter(prefix="/alerts", tags=["Security Alerts"])

@router.get("", response_model=List[SecurityAlertOut])
def list_alerts(
    severity: Optional[str] = Query(None),
    detection_type: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    pcap_file_id: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    query = db.query(SecurityAlert)
    if severity:
        query = query.filter(SecurityAlert.severity == severity.upper())
    if detection_type:
        query = query.filter(SecurityAlert.detection_type == detection_type)
    if status:
        query = query.filter(SecurityAlert.status == status.upper())
    if src_ip:
        query = query.filter(SecurityAlert.src_ip == src_ip)
    if pcap_file_id:
        query = query.filter(SecurityAlert.pcap_file_id == pcap_file_id)

    return query.order_by(SecurityAlert.timestamp.desc()).offset(offset).limit(limit).all()

@router.get("/{id}", response_model=SecurityAlertOut)
def get_alert(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found")
    return alert

@router.patch("/{id}", response_model=SecurityAlertOut)
def update_alert(
    id: int,
    update_data: AlertUpdateStatus,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found")

    alert.status = update_data.status
    if update_data.resolution_notes:
        alert.resolution_notes = update_data.resolution_notes
    alert.resolved_by = current_user.username
    db.commit()
    db.refresh(alert)
    return alert

@router.post("/{id}/notes", response_model=AlertNoteOut)
def add_alert_note(
    id: int,
    note_in: AlertNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Security alert not found")

    note_obj = AlertNote(
        alert_id=alert.id,
        user_id=current_user.id,
        author_name=current_user.full_name or current_user.username,
        note=note_in.note
    )
    db.add(note_obj)
    db.commit()
    db.refresh(note_obj)
    return note_obj

@router.get("/{id}/notes", response_model=List[AlertNoteOut])
def list_alert_notes(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return (
        db.query(AlertNote)
        .filter(AlertNote.alert_id == id)
        .order_by(AlertNote.created_at.asc())
        .all()
    )
