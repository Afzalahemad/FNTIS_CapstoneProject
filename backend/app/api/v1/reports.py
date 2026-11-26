import os
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db
from app.schemas.dtos import ReportGenerateRequest
from app.services.report_generator import report_generator
from app.analytics.analytics_service import analytics_service
from app.api.v1.deps import get_current_user
from app.models.entities import User

router = APIRouter(prefix="/reports", tags=["Reports"])

@router.get("/summary")
def get_report_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    overview = analytics_service.get_overview(db)
    protocols = analytics_service.get_protocol_distribution(db)
    top_ips = analytics_service.get_top_ips_and_ports(db)
    return {
        "overview": overview,
        "protocols": protocols,
        "top_ips": top_ips
    }

@router.post("/generate")
def generate_report(
    req: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    fmt = req.format.lower()
    if fmt == "csv":
        file_path = report_generator.generate_csv_report(
            db=db, 
            pcap_file_id=req.pcap_file_id
        )
    elif fmt == "pdf":
        file_path = report_generator.generate_pdf_report(
            db=db, 
            title=req.title, 
            pcap_file_id=req.pcap_file_id
        )
    else:
        raise HTTPException(status_code=400, detail="Invalid format. Supported formats: 'pdf', 'csv'")

    filename = os.path.basename(file_path)
    return {
        "message": f"Report generated successfully in {fmt.upper()} format.",
        "filename": filename,
        "download_url": f"/api/reports/download/{filename}"
    }

@router.get("/download/{filename}")
def download_report(
    filename: str,
    current_user: User = Depends(get_current_user)
):
    # Sanitize filename to prevent directory traversal
    safe_filename = os.path.basename(filename)
    file_path = os.path.join(settings.REPORTS_STORAGE_DIR, safe_filename)
    if not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Requested report file not found.")

    media_type = "application/pdf" if safe_filename.endswith(".pdf") else "text/csv"
    return FileResponse(
        file_path, 
        filename=safe_filename, 
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )
