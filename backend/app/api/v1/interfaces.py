from typing import List
from fastapi import APIRouter, Depends
from app.schemas.dtos import NetworkInterfaceOut
from app.capture.packet_capture import capture_manager
from app.api.v1.deps import get_current_user
from app.models.entities import User

router = APIRouter(prefix="/interfaces", tags=["Network Interfaces"])

@router.get("", response_model=List[NetworkInterfaceOut])
def list_interfaces(current_user: User = Depends(get_current_user)):
    return capture_manager.get_interfaces()
