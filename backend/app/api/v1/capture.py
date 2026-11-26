import uuid
import os
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.config import settings
from app.schemas.dtos import (
    CaptureStartRequest, CaptureSessionOut, CaptureStatusOut
)
from app.capture.packet_capture import capture_manager
from app.models.entities import CaptureSession, CaptureStatus, User, UserRole
from app.api.v1.deps import get_current_user, require_roles

router = APIRouter(prefix="/capture", tags=["Packet Capture"])

@router.post("/start", response_model=CaptureSessionOut)
def start_capture(
    req: CaptureStartRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    status_info = capture_manager.get_status()
    if status_info["is_capturing"]:
        raise HTTPException(status_code=400, detail="A capture session is already in progress.")

    session_id = f"cap_{uuid.uuid4().hex[:10]}"
    name = req.name or f"Capture on {req.interface}"
    
    session_rec = CaptureSession(
        session_id=session_id,
        name=name,
        interface=req.interface,
        status=CaptureStatus.RUNNING,
        created_by=current_user.id
    )
    db.add(session_rec)
    db.commit()
    db.refresh(session_rec)

    success = capture_manager.start_capture(
        interface=req.interface,
        session_id=session_id,
        name=name,
        user_id=current_user.id
    )
    if not success:
        session_rec.status = CaptureStatus.FAILED
        db.commit()
        raise HTTPException(status_code=500, detail="Failed to initialize capture driver.")

    return session_rec

@router.post("/stop")
def stop_capture(
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    stats = capture_manager.stop_capture()
    return {"message": "Capture stopped", "stats": stats}

@router.post("/pause")
def pause_capture(
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    paused = capture_manager.pause_capture()
    if not paused:
        raise HTTPException(status_code=400, detail="Cannot pause capture (either not running or already paused).")
    return {"message": "Capture paused"}

@router.post("/resume")
def resume_capture(
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    resumed = capture_manager.resume_capture()
    if not resumed:
        raise HTTPException(status_code=400, detail="Cannot resume capture (either not running or not paused).")
    return {"message": "Capture resumed"}

@router.get("/status", response_model=CaptureStatusOut)
def get_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    stats = capture_manager.get_status()
    cur_session = None
    if capture_manager.active_session_id:
        cur_session = db.query(CaptureSession).filter(
            CaptureSession.session_id == capture_manager.active_session_id
        ).first()

    return {
        "is_capturing": stats["is_capturing"],
        "current_session": cur_session,
        "packet_count": stats["packet_count"],
        "byte_count": stats["byte_count"],
        "duration_seconds": round(stats["duration"], 2)
    }

@router.get("/sessions", response_model=List[CaptureSessionOut])
def list_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return db.query(CaptureSession).order_by(CaptureSession.start_time.desc()).all()

@router.get("/sessions/{id}", response_model=CaptureSessionOut)
def get_session(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    session = db.query(CaptureSession).filter(CaptureSession.id == id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")
    return session

@router.get("/sessions/{id}/download")
def download_session_pcap(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    session = db.query(CaptureSession).filter(CaptureSession.id == id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Capture session not found")

    pcap_path = session.pcap_path
    if not pcap_path or not os.path.exists(pcap_path):
        # Also check default path in PCAP_STORAGE_DIR
        candidate = os.path.join(settings.PCAP_STORAGE_DIR, f"{session.session_id}.pcap")
        if os.path.exists(candidate):
            pcap_path = candidate
        else:
            raise HTTPException(status_code=404, detail="PCAP file not found for this capture session")

    filename = f"{session.session_id}.pcap"
    return FileResponse(
        pcap_path,
        filename=filename,
        media_type="application/vnd.tcpdump.pcap",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )
