import os
import shutil
import uuid
from typing import List
from fastapi import (
    APIRouter, Depends, HTTPException, UploadFile, File, BackgroundTasks, status
)
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db, get_db_session
from app.models.entities import (
    PcapFile, ProcessingJob, User, UserRole, ProcessingStatus
)
from app.schemas.dtos import PcapFileOut, ProcessingJobOut
from app.api.v1.deps import get_current_user, require_roles
from app.processing.pcap_processor import pcap_processor
from app.indexing.fallback_storage import fallback_store

router = APIRouter(prefix="/pcap", tags=["PCAP Management"])

def run_background_pcap_processing(pcap_file_id: int, file_path: str, job_id: int):
    db = get_db_session()
    try:
        pcap_processor.process_pcap_file(
            pcap_file_id=pcap_file_id,
            file_path=file_path,
            db=db,
            job_id=job_id
        )
    finally:
        db.close()

@router.post("/upload", response_model=PcapFileOut, status_code=status.HTTP_201_CREATED)
async def upload_pcap(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN, UserRole.ANALYST]))
):
    original_name = file.filename or "capture.pcap"
    ext = os.path.splitext(original_name)[1].lower()
    if ext not in (".pcap", ".pcapng", ".cap"):
        raise HTTPException(status_code=400, detail="Invalid file format. Allowed extensions: .pcap, .pcapng, .cap")

    # Generate unique stored filename
    unique_filename = f"{uuid.uuid4().hex}_{original_name}"
    saved_path = os.path.join(settings.PCAP_STORAGE_DIR, unique_filename)

    # Save to disk
    with open(saved_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    file_size = os.path.getsize(saved_path)
    if file_size > settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        os.remove(saved_path)
        raise HTTPException(
            status_code=400, 
            detail=f"File exceeds maximum upload size of {settings.MAX_UPLOAD_SIZE_MB}MB."
        )

    # Compute SHA-256
    file_hash = pcap_processor.calculate_file_hash(saved_path)

    # Check for duplicate
    existing = db.query(PcapFile).filter(PcapFile.file_hash == file_hash).first()
    if existing:
        os.remove(saved_path)
        raise HTTPException(
            status_code=409, 
            detail=f"This exact PCAP file has already been uploaded as '{existing.original_name}' (ID: {existing.id})."
        )

    pcap_rec = PcapFile(
        filename=unique_filename,
        original_name=original_name,
        file_path=saved_path,
        file_size=file_size,
        file_hash=file_hash,
        status=ProcessingStatus.PENDING,
        uploaded_by=current_user.id
    )
    db.add(pcap_rec)
    db.commit()
    db.refresh(pcap_rec)

    # Create job
    job = ProcessingJob(
        pcap_file_id=pcap_rec.id,
        status=ProcessingStatus.PENDING
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    # Dispatch background worker
    background_tasks.add_task(
        run_background_pcap_processing,
        pcap_rec.id,
        saved_path,
        job.id
    )

    return pcap_rec

@router.get("/files", response_model=List[PcapFileOut])
def list_pcap_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return db.query(PcapFile).order_by(PcapFile.upload_time.desc()).all()

@router.get("/files/{id}", response_model=PcapFileOut)
def get_pcap_file(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    pcap = db.query(PcapFile).filter(PcapFile.id == id).first()
    if not pcap:
        raise HTTPException(status_code=404, detail="PCAP file not found")
    return pcap

@router.get("/files/{id}/jobs", response_model=List[ProcessingJobOut])
def get_pcap_jobs(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return db.query(ProcessingJob).filter(ProcessingJob.pcap_file_id == id).all()

@router.get("/files/{id}/download")
def download_pcap(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    pcap = db.query(PcapFile).filter(PcapFile.id == id).first()
    if not pcap or not os.path.exists(pcap.file_path):
        raise HTTPException(status_code=404, detail="PCAP file not found on storage")

    # Detect proper media type
    lower_name = pcap.original_name.lower()
    media_type = "application/x-pcapng" if lower_name.endswith(".pcapng") else "application/vnd.tcpdump.pcap"

    return FileResponse(
        pcap.file_path, 
        filename=pcap.original_name, 
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{pcap.original_name}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )

@router.delete("/files/{id}", status_code=status.HTTP_200_OK)
def delete_pcap(
    id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN]))
):
    pcap = db.query(PcapFile).filter(PcapFile.id == id).first()
    if not pcap:
        raise HTTPException(status_code=404, detail="PCAP file not found")

    # Remove file on disk
    if os.path.exists(pcap.file_path):
        try:
            os.remove(pcap.file_path)
        except Exception:
            pass

    # Remove fallback indexed records
    fallback_store.delete_pcap_packets(id)

    db.delete(pcap)
    db.commit()
    return {"message": f"PCAP file {id} and associated indexed traffic deleted."}
